use crate::configure::Config;
use crate::remote_sync::{is_temp_path, ActionDetermine, FileAction};
use crate::storage;
use crate::util::{normalize_abs, PathState};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

mod journal;
use journal::{Delta, Journal, State};

const JOURNAL: &str = ".handrel-sync-queue.json";
const LOG: &str = ".handrel-sync-queue.wal";
const LOCK: &str = ".handrel-sync.lock";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Destination {
    source: PathBuf,
    host: Option<String>,
    user: Option<String>,
    root: Option<String>,
    #[serde(default)]
    identity: Option<String>,
}

impl Destination {
    fn new(config: &Config) -> io::Result<Self> {
        for value in [
            &config.target.target_ip,
            &config.target.target_user,
            &config.target.target_working_dir,
        ] {
            if value.as_deref().is_none_or(|value| value.trim().is_empty()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "SSH target configuration is incomplete",
                ));
            }
        }
        Ok(Self {
            source: config.work_root()?,
            host: config.target.target_ip.as_ref().map(|host| match config.target.target_port.unwrap_or(22) {
                22 => host.clone(),
                port => format!("[{host}]:{port}"),
            }),
            user: config.target.target_user.clone(),
            root: config.target.target_working_dir.clone(),
            identity: Some(config.identity()?),
        })
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct QueuedAction {
    pub action: FileAction,
    pub due_at: SystemTime,
    #[serde(default)]
    pub after: Option<PathBuf>,
    #[serde(default)]
    observed: Option<SystemTime>,
    #[serde(default)]
    revision: u64,
    #[serde(default)]
    attempts: u32,
    #[serde(default)]
    retry_at: Option<SystemTime>,
    #[serde(default)]
    failed: Option<String>,
}

impl QueuedAction {
    fn new(action: FileAction, due_at: SystemTime) -> Self {
        Self {
            action, due_at, after: None, observed: None, revision: 0,
            attempts: 0, retry_at: None, failed: None,
        }
    }

    fn ready_at(&self) -> SystemTime {
        self.retry_at.map_or(self.due_at, |retry| retry.max(self.due_at))
    }

    pub fn deleting(&self) -> bool {
        self.action.act == ActionDetermine::Remove
    }
}

/// The status command never creates, repairs, or advances the journal.
#[derive(Default, Debug, Serialize)]
pub struct SyncStatus {
    pub pending: usize,
    pub delayed: usize,
    pub tracked: usize,
    pub failed: BTreeMap<PathBuf, String>,
}

pub fn sync_status(config: &Config) -> io::Result<SyncStatus> {
    let directory = directory(config)?;
    let destination = Destination::new(config)?;
    let _lock = match journal::lock(&directory, false) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound
            && !directory.join(JOURNAL).try_exists()? && !directory.join(LOG).try_exists()? =>
        {
            return Ok(SyncStatus::default());
        }
        Err(err) => return Err(err),
    };
    Ok(journal::load(&directory, destination, false)?.status())
}

/// Re-arm failures and connection backoffs, never the deletion grace period.
pub fn retry_failed_sync(config: &Config) -> io::Result<SyncStatus> {
    let mut queue = ActionQueue::open(config)?;
    queue.retry_now()?;
    Ok(queue.state.status())
}

fn directory(config: &Config) -> io::Result<PathBuf> {
    config.sync_directory.clone().map_or_else(std::env::current_dir, Ok)
}

pub(crate) struct ActionQueue {
    state: State,
    journal: Journal,
    _lock: File,
}

pub(crate) enum Work {
    Ready(QueuedAction),
    Blocked(QueuedAction),
    Idle(Duration),
}

impl ActionQueue {
    pub fn open(config: &Config) -> io::Result<Self> {
        config.target.authentication()?;
        let mut queue = Self::open_at(&directory(config)?, Destination::new(config)?)?;
        let roots = config.sync_roots()?;
        let delay = config.source.pending_delete_delay()
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
        let in_scope = |path: &Path| -> io::Result<bool> {
            if !path.is_absolute() || normalize_abs(path)? != path
                || !roots.iter().any(|root| path.starts_with(root))
                || path.ancestors().any(is_internal_path)
            {
                return Err(io::Error::new(io::ErrorKind::InvalidData,
                    format!("sync journal path outside configured scope: {}", path.display())));
            }
            Ok(config.source.reflect_temporary_file || !path.ancestors().any(is_temp_path))
        };
        let mut delta = Delta::default();
        for (path, entry) in &queue.state.tracked {
            if !in_scope(path)? {
                delta.forget.push(path.clone());
            }
            if matches!(entry, PathState::File(hash) if !crate::handoff::is_digest(hash)) {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid tracked sync hash"));
            }
        }
        for (path, item) in &queue.state.actions {
            let mut keep = in_scope(path)?;
            if let Some(after) = &item.after {
                keep &= in_scope(after)?;
            }
            if let Some(dest) = &item.action.dest {
                keep &= in_scope(dest)?;
            }
            if item.deleting() {
                keep &= config.source.reflect_delete && !roots.contains(path)
                    && queue.state.tracked.contains_key(path);
                if keep && fs::symlink_metadata(path).is_ok() {
                    delta.put.push(QueuedAction::new(
                        FileAction::new(ActionDetermine::ModifyFile, path.clone()), SystemTime::now(),
                    ));
                } else if keep {
                    if let Some(observed) = item.observed {
                        let due = deletion_due(observed, delay)?;
                        if due > item.due_at {
                            let mut updated = item.clone();
                            updated.due_at = due;
                            delta.put.push(updated);
                        }
                    }
                }
            }
            if !keep {
                delta.remove.push(path.clone());
            }
        }
        queue.commit(delta)?;
        Ok(queue)
    }

    fn open_at(directory: &Path, destination: Destination) -> io::Result<Self> {
        let lock = journal::lock(directory, true)?;
        let state = journal::load(directory, destination, true)?;
        let journal = Journal::open(directory, &state)?;
        Ok(Self { state, journal, _lock: lock })
    }

    fn commit(&mut self, delta: Delta) -> io::Result<()> {
        self.journal.commit(&mut self.state, delta)
    }

    pub fn checkpoint(&mut self) -> io::Result<()> {
        self.journal.checkpoint(&self.state)
    }

    pub fn bind_roots(&mut self, ids: BTreeMap<PathBuf, (u64, u64)>) -> io::Result<()> {
        if self.state.roots.is_empty() {
            self.state.roots = ids;
            self.checkpoint()?;
        } else if self.state.roots != ids {
            return Err(io::Error::new(io::ErrorKind::InvalidInput,
                "sync source root or volume was replaced; restore the original root before replay"));
        }
        Ok(())
    }

    pub fn roots(&self) -> &BTreeMap<PathBuf, (u64, u64)> {
        &self.state.roots
    }

    pub fn tracked(&self, path: &Path) -> Option<&PathState> {
        self.state.tracked.get(path)
    }

    pub fn track(&mut self, path: PathBuf, state: PathState) -> io::Result<()> {
        let mut delta = Delta::default();
        if self.state.actions.contains_key(&path) {
            delta.remove.push(path.clone());
        }
        delta.track.push((path, state));
        self.commit(delta)
    }

    // Only explicit comparison may reconcile parked conflicts. Unresolved,
    // one-sided paths remain protected and are never silently deleted.
    pub fn compare<'a>(&mut self, matched: impl Iterator<Item = (&'a PathBuf, &'a PathState)>) -> io::Result<()> {
        let mut delta = Delta::default();
        for (path, state) in matched {
            if self.tracked(path) != Some(state) {
                delta.track.push((path.clone(), state.clone()));
            }
            if self.state.actions.contains_key(path) {
                delta.remove.push(path.clone());
            }
        }
        self.commit(delta)
    }

    pub fn has_pending(&self) -> bool {
        !self.state.ready.is_empty()
    }

    pub fn retry_now(&mut self) -> io::Result<()> {
        self.rearm(true)
    }

    pub fn retry_failures(&mut self) -> io::Result<()> {
        self.rearm(false)
    }

    fn rearm(&mut self, include_backoff: bool) -> io::Result<()> {
        let mut delta = Delta::default();
        for item in self.state.actions.values() {
            if item.failed.is_some() || (include_backoff && item.retry_at.is_some()) {
                let mut item = item.clone();
                item.failed = None;
                item.attempts = 0;
                item.retry_at = None;
                delta.put.push(item);
            }
        }
        self.commit(delta)
    }

    pub fn push(&mut self, action: FileAction, due_at: SystemTime) -> io::Result<()> {
        // A burst of writes before the first deadline only needs one durable
        // intent. Never reuse a due or in-flight slot: its ack could race us.
        if matches!(action.act, ActionDetermine::CreateFile | ActionDetermine::ModifyFile)
            && self.state.actions.get(&action.path).is_some_and(|old| {
                matches!(old.action.act, ActionDetermine::CreateFile | ActionDetermine::ModifyFile)
                    && old.failed.is_none() && old.retry_at.is_none() && old.due_at > SystemTime::now()
                    && due_at.duration_since(old.due_at).is_ok_and(|d| d < Duration::from_millis(100))
            })
        {
            return self.journal.check();
        }
        self.enqueue(vec![action], due_at, None)
    }

    /// A move is a single durable transaction. Publish the new tree before
    /// retiring any tracked originals, never rename stale remote contents.
    pub fn enqueue(
        &mut self,
        uploads: Vec<FileAction>,
        due_at: SystemTime,
        removal: Option<(&Path, Duration, Option<&Path>)>,
    ) -> io::Result<()> {
        let mut delta = Delta::default();
        if let Some((from, delay, after)) = removal {
            let now = SystemTime::now();
            let due = deletion_due(now, delay)?;
            for path in subtree(&self.state.actions, from).map(|(path, _)| path) {
                if !self.state.tracked.contains_key(path) {
                    delta.remove.push(path.clone());
                }
            }
            for (path, _) in subtree(&self.state.tracked, from) {
                let mut item = QueuedAction::new(FileAction::new(ActionDetermine::Remove, path.clone()), due);
                item.observed = Some(now);
                item.after = after.map(Path::to_owned).or_else(|| {
                    self.state.actions.get(path).and_then(|old| old.after.clone())
                });
                delta.put.push(item);
            }
        }
        for action in uploads {
            for parent in action.path.ancestors().skip(1) {
                if self.state.actions.get(parent).is_some_and(QueuedAction::deleting) {
                    delta.remove.push(parent.to_owned());
                }
            }
            delta.put.push(QueuedAction::new(action, due_at));
        }
        self.commit(delta)
    }

    pub fn contains(&self, item: &QueuedAction) -> bool {
        self.state.actions.get(&item.action.path).is_some_and(|current| current.revision == item.revision)
    }

    pub fn removal_current(&self, item: &QueuedAction) -> bool {
        self.contains(item)
            && subtree(&self.state.actions, &item.action.path).nth(1).is_none()
            && item.after.as_ref().is_none_or(|dest| {
                self.state.tracked.contains_key(dest)
                    && subtree(&self.state.actions, dest).next().is_none()
            })
    }

    // One writer applies remote changes. A superseding watcher event may
    // replace its slot during I/O. Record what was published, not a stale ack.
    pub fn complete(&mut self, item: &QueuedAction, state: Option<PathState>) -> io::Result<()> {
        let mut delta = Delta::default();
        let path = &item.action.path;
        if self.contains(item) {
            delta.remove.push(path.clone());
        }
        if let Some(state) = state {
            if self.tracked(path) != Some(&state) {
                delta.track.push((path.clone(), state));
            }
        } else if item.deleting() {
            delta.forget.push(path.clone());
        }
        self.commit(delta)
    }

    pub fn defer(&mut self, item: &QueuedAction, error: &io::Error, transient: bool) -> io::Result<()> {
        if !self.contains(item) {
            return Ok(());
        }
        let mut item = item.clone();
        if transient {
            let seconds = (1_u64 << item.attempts.min(9)).min(300);
            item.attempts = item.attempts.saturating_add(1);
            item.retry_at = Some(SystemTime::now() + Duration::from_secs(seconds));
        } else {
            item.failed = Some(error.to_string());
        }
        self.commit(Delta { put: vec![item], ..Default::default() })
    }

    pub fn deletion_counts(&self) -> (usize, usize) {
        (self.state.deletes, self.state.tracked.len())
    }

    pub fn park_deletions(&mut self, reason: &str) -> io::Result<()> {
        let mut delta = Delta::default();
        for item in self.state.actions.values().filter(|item| item.deleting() && item.failed.is_none()) {
            let mut item = item.clone();
            item.failed = Some(reason.to_owned());
            delta.put.push(item);
        }
        self.commit(delta)
    }

    pub fn next(&self, now: SystemTime) -> io::Result<Work> {
        self.journal.check()?;
        for (due, path) in &self.state.ready {
            if *due > now {
                return Ok(Work::Idle(due.duration_since(now).unwrap_or_default()));
            }
            let item = &self.state.actions[path];
            let dependency = if item.deleting() {
                subtree(&self.state.actions, path).find(|(child, _)| *child != path)
                    .or_else(|| item.after.as_ref().and_then(|p| subtree(&self.state.actions, p).next()))
                    .map(|(_, pending)| pending)
            } else {
                path.ancestors().skip(1).find_map(|p| self.state.actions.get(p))
            };
            if let Some(pending) = dependency {
                if pending.failed.is_some() {
                    return Ok(Work::Blocked(item.clone()));
                }
                continue;
            }
            return Ok(Work::Ready(item.clone()));
        }
        Ok(Work::Idle(Duration::from_secs(1)))
    }

    #[cfg(test)]
    pub fn front(&self) -> io::Result<Option<QueuedAction>> {
        self.journal.check()?;
        Ok(self.state.actions.values().next().cloned())
    }

    #[cfg(test)]
    fn acknowledge(&mut self) -> io::Result<()> {
        if let Some(item) = self.front()? {
            self.complete(&item, None)?;
        }
        Ok(())
    }
}

fn subtree<'a, V>(
    map: &'a BTreeMap<PathBuf, V>,
    root: &'a Path,
) -> impl Iterator<Item = (&'a PathBuf, &'a V)> {
    map.range::<Path, _>((std::ops::Bound::Included(root), std::ops::Bound::Unbounded))
        .take_while(move |(path, _)| path.starts_with(root))
}

fn deletion_due(observed: SystemTime, delay: Duration) -> io::Result<SystemTime> {
    // Gather a burst even when the configured grace period is zero.
    observed.checked_add(delay.max(Duration::from_millis(750)))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "deletion delay overflows system time"))
}

pub(crate) fn is_internal_path(path: &Path) -> bool {
    if crate::retention::reserved(path) {
        return true;
    }
    match path.file_name().and_then(|name| name.to_str()) {
        Some(JOURNAL | LOG | LOCK | ".handrel-sync-queue.tmp") => true,
        Some(name) if name.starts_with(".handrel-download-") && name.ends_with(".tmp") => true,
        Some(name) if name.rsplit_once(".handrel-")
            .and_then(|(_, suffix)| suffix.strip_suffix(".tmp"))
            .and_then(|suffix| suffix.split_once('-'))
            .is_some_and(|(pid, serial)| pid.parse::<u32>().is_ok() && serial.parse::<u64>().is_ok()) => true,
        Some(name) if name.strip_prefix(".handrel-transfer-")
            .and_then(|s| s.strip_suffix(".tmp")).is_some_and(crate::handoff::is_digest) => true,
        Some("handrel.log") => {
            std::env::current_dir().is_ok_and(|cwd| path == cwd.join("log/handrel.log"))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    static ID: AtomicU64 = AtomicU64::new(0);
    struct Directory(PathBuf);
    impl Directory {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "handrel-queue-{}-{}",
                std::process::id(),
                ID.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path.canonicalize().expect("canonicalize fixture directory"))
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn destination(host: &str) -> Destination {
        Destination {
            source: PathBuf::from("/source"),
            host: Some(host.into()),
            user: Some("user".into()),
            root: Some("/backup".into()),
            identity: Some("fixture".into()),
        }
    }

    fn test_action(path: PathBuf) -> FileAction {
        serde_json::from_value(serde_json::json!({
            "act": "CreateFile", "path": path, "dest": null, "tracker": null
        }))
        .unwrap()
    }

    fn config(directory: &Path) -> Config {
        let mut config: Config = toml::from_str(r#"
            [source]
            reflect_temporary_file = false
            reflect_delete = true
            pending_delete_time = "1h"
            [target]
            target_ip = "host"
            target_user = "user"
            target_working_dir = "/backup"
            target_ssh_key = "key"
            [system]
        "#).unwrap();
        config.source.working_dir = Some(directory.to_str().unwrap().into());
        config.config_file = directory.join("config.toml");
        config.sync_directory = Some(directory.to_owned());
        config
    }

    fn ready(queue: &ActionQueue, at: SystemTime) -> QueuedAction {
        let Work::Ready(item) = queue.next(at).unwrap() else { panic!("no independent work ready") };
        item
    }

    #[test]
    fn restart_cancels_restored_and_disabled_deletes_and_rechecks_delay() {
        let directory = Directory::new();
        let mut config = config(&directory.0);
        let restored = directory.0.join("restored");
        let gone = directory.0.join("gone");
        let other = directory.0.join("never-synced");
        let mut queue = ActionQueue::open(&config).unwrap();
        for path in [&restored, &gone] {
            queue.track(path.clone(), PathState::File("a".repeat(64))).unwrap();
        }
        for path in [&restored, &gone, &other] {
            queue.enqueue(Vec::new(), SystemTime::now(), Some((path, Duration::ZERO, None))).unwrap();
        }
        drop(queue);
        fs::write(&restored, "restored while not watching").unwrap();
        let queue = ActionQueue::open(&config).unwrap();
        assert!(!queue.state.actions[&restored].deleting());
        assert!(!queue.state.actions.contains_key(&other));
        let removal = &queue.state.actions[&gone];
        assert_eq!(removal.due_at.duration_since(removal.observed.unwrap()).unwrap(), Duration::from_secs(3600));
        drop(queue);
        config.source.reflect_delete = false;
        let queue = ActionQueue::open(&config).unwrap();
        assert!(!queue.state.actions.contains_key(&gone));
        assert!(queue.tracked(&gone).is_some());
        drop(queue);
        config.source.reflect_delete = true;
        assert!(!ActionQueue::open(&config).unwrap().state.actions.contains_key(&gone));
    }

    #[test]
    fn independent_work_bypasses_delays_failures_and_backoffs_across_restart() {
        let dir = Directory::new();
        let config = config(&dir.0);
        assert_eq!(sync_status(&config).unwrap().pending, 0);
        assert!(!dir.0.join(LOCK).exists());
        let mut queue = ActionQueue::open(&config).unwrap();
        let delayed = dir.0.join("a");
        let denied = dir.0.join("b");
        let offline = dir.0.join("c");
        let next = dir.0.join("d");
        let now = SystemTime::now();
        queue.push(test_action(delayed.clone()), now + Duration::from_secs(3600)).unwrap();
        for path in [&denied, &offline, &next] {
            queue.push(test_action(path.clone()), now).unwrap();
        }
        let first = ready(&queue, now);
        assert_eq!(first.action.path, denied);
        queue.defer(&first, &io::Error::other("permission denied"), false).unwrap();
        let second = ready(&queue, now);
        assert_eq!(second.action.path, offline);
        queue.defer(&second, &io::Error::other("timed out"), true).unwrap();
        let backoff = queue.state.actions[&offline].retry_at.unwrap();
        drop(queue);
        let status = sync_status(&config).unwrap();
        assert_eq!(status.failed[&denied], "permission denied");
        let mut queue = ActionQueue::open(&config).unwrap();
        assert_eq!(queue.state.actions[&offline].retry_at, Some(backoff));
        assert_eq!(ready(&queue, now).action.path, next);
        queue.retry_now().unwrap();
        assert_eq!(ready(&queue, now).action.path, denied);
        assert_eq!(queue.state.actions[&delayed].due_at, now + Duration::from_secs(3600));
    }

    #[test]
    fn move_publishes_new_tree_before_retiring_only_tracked_originals_bottom_up() {
        let dir = Directory::new();
        let mut queue = ActionQueue::open_at(&dir.0, destination("host")).unwrap();
        let old = dir.0.join("old");
        let new = dir.0.join("new");
        let now = SystemTime::now();
        let later = now + Duration::from_secs(3600);
        queue.track(old.clone(), PathState::Directory).unwrap();
        queue.track(old.join("file"), PathState::File("old".into())).unwrap();
        queue.push(test_action(old.join("file")), later).unwrap();
        queue.enqueue(vec![
            FileAction::new(ActionDetermine::CreateDir, new.clone()), test_action(new.join("file")),
        ], now, Some((&old, Duration::ZERO, Some(&new)))).unwrap();
        drop(queue);
        let mut queue = ActionQueue::open_at(&dir.0, destination("host")).unwrap();
        let directory = ready(&queue, later);
        assert_eq!(directory.action.path, new);
        queue.complete(&directory, Some(PathState::Directory)).unwrap();
        let upload = ready(&queue, later);
        assert_eq!(upload.action.path, new.join("file"));
        queue.defer(&upload, &io::Error::other("cannot publish"), false).unwrap();
        assert!(matches!(queue.next(later).unwrap(), Work::Blocked(_)));
        queue.retry_failures().unwrap();
        let upload = ready(&queue, later);
        queue.complete(&upload, Some(PathState::File("new".into()))).unwrap();
        let leaf = ready(&queue, later);
        assert!(leaf.deleting());
        assert_eq!(leaf.action.path, old.join("file"));
        assert!(queue.removal_current(&leaf));
        queue.complete(&leaf, None).unwrap();
        let parent = ready(&queue, later);
        assert!(parent.deleting());
        assert_eq!(parent.action.path, old);
        queue.push(test_action(old.join("recreated")), now).unwrap();
        assert!(!queue.removal_current(&parent));
    }

    #[test]
    fn newer_edit_invalidates_a_delete_already_being_verified() {
        let dir = Directory::new();
        let mut queue = ActionQueue::open_at(&dir.0, destination("host")).unwrap();
        let path = dir.0.join("restored");
        let old = PathState::File("old".into());
        queue.track(path.clone(), old.clone()).unwrap();
        let later = SystemTime::now() + Duration::from_secs(3600);
        queue.enqueue(Vec::new(), later, Some((&path, Duration::ZERO, None))).unwrap();
        let removal = ready(&queue, later);
        assert!(queue.removal_current(&removal));
        queue.push(test_action(path.clone()), later).unwrap();
        assert!(!queue.removal_current(&removal));
        drop(queue);
        let queue = ActionQueue::open_at(&dir.0, destination("host")).unwrap();
        assert_eq!(queue.tracked(&path), Some(&old));
        assert!(!ready(&queue, later).deleting());
    }

    #[test]
    fn old_acknowledgement_does_not_discard_a_newer_change() {
        let dir = Directory::new();
        let mut queue = ActionQueue::open_at(&dir.0, destination("host")).unwrap();
        let path = dir.0.join("document");
        let now = SystemTime::UNIX_EPOCH;
        queue.push(test_action(path.clone()), now).unwrap();
        let in_flight = ready(&queue, now);
        queue.push(test_action(path.clone()), now).unwrap();
        let published = PathState::File("published".into());
        queue.complete(&in_flight, Some(published.clone())).unwrap();
        drop(queue);
        let queue = ActionQueue::open_at(&dir.0, destination("host")).unwrap();
        assert_eq!(queue.tracked(&path), Some(&published));
        let pending = ready(&queue, now);
        assert_eq!(pending.action.path, path);
        assert_ne!(pending.revision, in_flight.revision);
    }

    #[test]
    fn interrupted_log_tail_recovers_but_corrupt_complete_record_is_rejected() {
        use std::io::Write;
        let dir = Directory::new();
        let mut queue = ActionQueue::open_at(&dir.0, destination("host")).unwrap();
        let path = dir.0.join("live");
        queue.push(test_action(path.clone()), SystemTime::UNIX_EPOCH).unwrap();
        drop(queue);
        let append = |bytes: &[u8]| fs::OpenOptions::new().append(true).open(dir.0.join(LOG))
            .unwrap().write_all(bytes).unwrap();
        append(b"torn");
        let mut queue = ActionQueue::open_at(&dir.0, destination("host")).unwrap();
        assert_eq!(ready(&queue, SystemTime::now()).action.path, path);
        queue.acknowledge().unwrap();
        drop(queue);
        append(b"corrupt record\n");
        assert!(ActionQueue::open_at(&dir.0, destination("host")).is_err());
    }

    #[test]
    fn pending_actions_survive_restart_and_acknowledgement() {
        let directory = Directory::new();
        let due = SystemTime::UNIX_EPOCH + Duration::from_secs(42);
        {
            let mut queue = ActionQueue::open_at(&directory.0, destination("host")).unwrap();
            queue
                .push(test_action(PathBuf::from("/source/file")), due)
                .unwrap();
            assert!(ActionQueue::open_at(&directory.0, destination("host")).is_err());
        }
        fs::write(
            directory.0.join(".handrel-sync-queue.tmp"),
            b"interrupted write",
        )
        .unwrap();
        let mut queue = ActionQueue::open_at(&directory.0, destination("host")).unwrap();
        assert_eq!(queue.front().unwrap().unwrap().due_at, due);
        queue.acknowledge().unwrap();
        drop(queue);
        assert!(ActionQueue::open_at(&directory.0, destination("host"))
            .unwrap()
            .front()
            .unwrap()
            .is_none());
    }

    #[test]
    fn wrong_destination_and_corrupt_journal_are_rejected() {
        let directory = Directory::new();
        let mut queue = ActionQueue::open_at(&directory.0, destination("host")).unwrap();
        queue
            .push(
                test_action(PathBuf::from("/source/file")),
                SystemTime::now(),
            )
            .unwrap();
        drop(queue);
        assert!(ActionQueue::open_at(&directory.0, destination("other")).is_err());
        fs::write(directory.0.join(JOURNAL), b"broken").unwrap();
        assert!(ActionQueue::open_at(&directory.0, destination("host")).is_err());
    }

    #[test]
    fn failed_journal_write_keeps_previously_persisted_actions() {
        let directory = Directory::new();
        let mut queue = ActionQueue::open_at(&directory.0, destination("host")).unwrap();
        queue
            .push(
                test_action(PathBuf::from("/source/first")),
                SystemTime::UNIX_EPOCH,
            )
            .unwrap();
        let persisted = fs::read(directory.0.join(JOURNAL)).unwrap();
        let temporary = directory.0.join(".handrel-sync-queue.tmp");
        fs::create_dir(&temporary).unwrap();
        assert!(queue.checkpoint().is_err());
        assert_eq!(fs::read(directory.0.join(JOURNAL)).unwrap(), persisted);
        drop(queue);
        fs::remove_dir(temporary).unwrap();
        let mut queue = ActionQueue::open_at(&directory.0, destination("host")).unwrap();
        assert_eq!(queue.front().unwrap().unwrap().action.path, PathBuf::from("/source/first"));
        queue.acknowledge().unwrap();
        assert!(queue.front().unwrap().is_none());
    }

    #[test]
    fn published_sync_failure_stops_worker_until_restart() {
        let directory = Directory::new();
        let mut queue = ActionQueue::open_at(&directory.0, destination("host")).unwrap();
        queue.journal.fail_after_publish = true;
        assert!(queue.push(test_action(directory.0.join("file")), SystemTime::UNIX_EPOCH).is_err());
        assert!(queue.front().is_err());
        assert!(queue.acknowledge().is_err());
        drop(queue);
        let mut queue = ActionQueue::open_at(&directory.0, destination("host")).unwrap();
        assert!(queue.front().unwrap().is_some());
        queue.journal.fail_after_publish = true;
        assert!(queue.acknowledge().is_err());
        assert!(queue.front().is_err());
        drop(queue);
        assert!(ActionQueue::open_at(&directory.0, destination("host")).unwrap().front().unwrap().is_none());
    }
}
