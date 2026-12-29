use crate::configure::Config;
use crate::remote_sync::FileAction;
use crate::util::normalize_abs;
use crate::storage::PublishError;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

const JOURNAL: &str = ".handrel-sync-queue.json";
const LOCK: &str = ".handrel-sync.lock";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Destination {
    source: PathBuf,
    host: Option<String>,
    user: Option<String>,
    root: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct QueuedAction {
    pub action: FileAction,
    pub due_at: SystemTime,
}

#[derive(Serialize, Deserialize)]
struct State {
    destination: Destination,
    actions: VecDeque<QueuedAction>,
}

pub(crate) struct ActionQueue {
    path: PathBuf,
    state: State,
    _lock: File,
    poisoned: bool,
    #[cfg(test)]
    fail_after_publish: bool,
}

impl ActionQueue {
    pub fn open(config: &Config) -> io::Result<Self> {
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
        config.target.authentication()?;
        let destination = Destination {
            source: normalize_abs(Path::new(
                config
                    .source
                    .working_dir
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("."),
            ))?,
            host: config.target.target_ip.as_ref().map(|host| match config.target.target_port.unwrap_or(22) {
                22 => host.clone(),
                port => format!("[{host}]:{port}"),
            }),
            user: config.target.target_user.clone(),
            root: config.target.target_working_dir.clone(),
        };
        match &config.sync_directory {
            Some(directory) => Self::open_at(directory, destination),
            None => Self::open_at(&std::env::current_dir()?, destination),
        }
    }

    fn open_at(directory: &Path, destination: Destination) -> io::Result<Self> {
        let path = directory.join(JOURNAL);
        let lock_path = directory.join(LOCK);
        let temporary = path.with_extension("tmp");
        for file in [&path, &lock_path, &temporary] {
            if fs::symlink_metadata(file).is_ok_and(|meta| meta.file_type().is_symlink()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "sync journal and lock must not be symlinks",
                ));
            }
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock_path)?;
        lock.try_lock().map_err(|err| match err {
            fs::TryLockError::WouldBlock => io::Error::new(
                io::ErrorKind::WouldBlock,
                "another sync process holds the journal",
            ),
            fs::TryLockError::Error(err) => err,
        })?;
        match fs::remove_file(&temporary) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        let mut state: State = match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?,
            Err(err) if err.kind() == io::ErrorKind::NotFound => State {
                destination: destination.clone(),
                actions: VecDeque::new(),
            },
            Err(err) => return Err(err),
        };
        if state.destination != destination {
            if !state.actions.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "pending sync actions belong to a different source or remote destination",
                ));
            }
            state.destination = destination;
        }
        Ok(Self {
            path,
            state,
            _lock: lock,
            poisoned: false,
            #[cfg(test)]
            fail_after_publish: false,
        })
    }

    pub fn push(&mut self, action: FileAction, due_at: SystemTime) -> io::Result<()> {
        self.check_healthy()?;
        self.state
            .actions
            .push_back(QueuedAction { action, due_at });
        if let Err(err) = self.save() {
            match err {
                PublishError::NotPublished(err) => {
                    self.state.actions.pop_back();
                    return Err(err);
                }
                PublishError::PublishedDurabilityUnknown(err) => {
                    self.poisoned = true;
                    return Err(err);
                }
            }
        }
        Ok(())
    }

    pub fn front(&self) -> io::Result<Option<QueuedAction>> {
        self.check_healthy()?;
        Ok(self.state.actions.front().cloned())
    }

    fn check_healthy(&self) -> io::Result<()> {
        if self.poisoned {
            Err(io::Error::other("sync journal publication durability is unknown; restart required"))
        } else {
            Ok(())
        }
    }

    pub fn acknowledge(&mut self) -> io::Result<()> {
        self.check_healthy()?;
        let action = self.state.actions.pop_front();
        if let Err(err) = self.save() {
            match err {
                PublishError::NotPublished(err) => {
                    if let Some(action) = action {
                        self.state.actions.push_front(action);
                    }
                    return Err(err);
                }
                PublishError::PublishedDurabilityUnknown(err) => {
                    self.poisoned = true;
                    return Err(err);
                }
            }
        }
        Ok(())
    }

    fn save(&mut self) -> Result<(), PublishError> {
        #[cfg(test)]
        if std::mem::take(&mut self.fail_after_publish) {
            return crate::storage::write_json_with_sync(&self.path, &self.state, |_| {
                Err(io::Error::other("injected directory sync failure"))
            });
        }
        crate::storage::write_json(&self.path, &self.state)
    }
}

pub(crate) fn is_internal_path(path: &Path) -> bool {
    match path.file_name().and_then(|name| name.to_str()) {
        Some(JOURNAL | LOCK | ".handrel-sync-queue.tmp") => true,
        Some(name) if name.starts_with(".handrel-download-") && name.ends_with(".tmp") => true,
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
        }
    }

    fn test_action(path: PathBuf) -> FileAction {
        serde_json::from_value(serde_json::json!({
            "act": "CreateFile", "path": path, "dest": null, "tracker": null
        }))
        .unwrap()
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
        assert!(queue
            .push(
                test_action(PathBuf::from("/source/second")),
                SystemTime::UNIX_EPOCH
            )
            .is_err());
        assert_eq!(fs::read(directory.0.join(JOURNAL)).unwrap(), persisted);
        drop(queue);
        fs::remove_dir(temporary).unwrap();
        let mut queue = ActionQueue::open_at(&directory.0, destination("host")).unwrap();
        queue.acknowledge().unwrap();
        assert!(queue.front().unwrap().is_none());
    }

    #[test]
    fn published_sync_failure_stops_worker_until_restart() {
        let directory = Directory::new();
        let mut queue = ActionQueue::open_at(&directory.0, destination("host")).unwrap();
        queue.fail_after_publish = true;
        assert!(queue.push(test_action(directory.0.join("file")), SystemTime::UNIX_EPOCH).is_err());
        assert!(queue.front().is_err());
        assert!(queue.acknowledge().is_err());
        drop(queue);
        let mut queue = ActionQueue::open_at(&directory.0, destination("host")).unwrap();
        assert!(queue.front().unwrap().is_some());
        queue.fail_after_publish = true;
        assert!(queue.acknowledge().is_err());
        assert!(queue.front().is_err());
        drop(queue);
        assert!(ActionQueue::open_at(&directory.0, destination("host")).unwrap().front().unwrap().is_none());
    }
}
