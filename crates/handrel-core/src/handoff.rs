use crate::configure::{Config, DeletePolicy};
use crate::session::{Record, Store, Transfer};
use crate::util::{normalize_abs, PathState, RemoteSync};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Component, Path, PathBuf};
use crate::{Event, Job};
use std::time::{Duration, Instant};
use unicode_normalization::UnicodeNormalization;

pub(crate) type Snapshot = BTreeMap<String, PathState>;

pub fn digest(value: &impl Serialize) -> io::Result<String> {
    Ok(format!("{:x}", Sha256::digest(serde_json::to_vec(value).map_err(io::Error::other)?)))
}

pub fn is_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[derive(Debug)]
struct Failure { code: u8, message: String }
impl std::fmt::Display for Failure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { formatter.write_str(&self.message) }
}
impl std::error::Error for Failure {}

pub fn failure(code: u8, message: impl Into<String>) -> io::Error {
    io::Error::other(Failure { code, message: message.into() })
}

pub fn error_code(error: &io::Error) -> u8 {
    error.get_ref().and_then(|error| error.downcast_ref::<Failure>()).map_or_else(
        || if matches!(error.kind(), io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData | io::ErrorKind::PermissionDenied | io::ErrorKind::Unsupported) { 2 } else { 1 },
        |failure| failure.code)
}

fn retryable(error: &io::Error) -> bool {
    error.get_ref().and_then(|error| error.downcast_ref::<Failure>()).is_none()
        && (matches!(error.kind(), io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted | io::ErrorKind::NotConnected | io::ErrorKind::TimedOut | io::ErrorKind::BrokenPipe | io::ErrorKind::UnexpectedEof)
            || error.get_ref().and_then(|error| error.downcast_ref::<ssh2::Error>()).is_some_and(|error| matches!(error.code(), ssh2::ErrorCode::Session(-7 | -9 | -13 | -30 | -37 | -43)))
            || error.get_ref().and_then(|error| error.downcast_ref::<crate::storage::PublishError>())
                .is_some_and(|error| matches!(error, crate::storage::PublishError::PublishedDurabilityUnknown(_))))
}

fn validate_path(path: &str) -> io::Result<()> {
    if path.is_empty() { return Ok(()); } // The empty key represents the configured working directory itself.
    for name in path.split('/') {
        let stem = name.split('.').next().unwrap_or_default().to_ascii_uppercase();
        if name.is_empty() || matches!(name, "." | "..") || name.contains(['\\', '\0', ':'])
            || name.nfc().ne(name.chars()) || name.ends_with(['.', ' '])
            || name.chars().any(|character| character <= '\u{1f}' || "<>\"|?*".contains(character))
            || name == ".handrel-transfer"
            || matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
            || ((stem.starts_with("COM") || stem.starts_with("LPT"))
                && matches!(&stem[3..], "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"))
        {
            return Err(failure(2, format!("unsafe or nonportable transfer name: {path:?}")));
        }
    }
    Ok(())
}

pub(crate) fn validate_snapshot(snapshot: &Snapshot) -> io::Result<()> {
    let mut names = BTreeMap::new();
    for (path, state) in snapshot {
        validate_path(path)?;
        if let PathState::File(hash) = state {
            if !is_digest(hash) { return Err(failure(2, "invalid saved file SHA-256")); }
            if path.is_empty() { return Err(failure(2, "working directory cannot be a file")); }
        }
        for prefix in Path::new(path).ancestors() {
            let prefix = prefix.to_str().ok_or_else(|| failure(2, "non-UTF8 transfer name"))?;
            let folded = prefix.to_uppercase().to_lowercase();
            if names.insert(folded, prefix).is_some_and(|previous| previous != prefix) {
                return Err(failure(3, format!("case/Unicode filename collision: {path}")));
            }
            if prefix != path && snapshot.get(prefix).is_some_and(|state| *state != PathState::Directory) {
                return Err(failure(2, "file used as a manifest parent"));
            }
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Operation {
    pub path: String,
    pub old: Option<PathState>,
    pub new: Option<PathState>,
}

impl Operation {
    pub fn validate(&self) -> io::Result<()> {
        validate_path(&self.path)?;
        if self.old == self.new || (self.path.is_empty() && self.new != Some(PathState::Directory)) {
            return Err(failure(2, "invalid saved transfer operation"));
        }
        for state in self.old.iter().chain(self.new.iter()) {
            if let PathState::File(hash) = state {
                if !is_digest(hash) { return Err(failure(2, "invalid operation file SHA-256")); }
            }
        }
        Ok(())
    }
    pub fn apply(&self, snapshot: &mut Snapshot) {
        if let Some(state) = &self.new { snapshot.insert(self.path.clone(), state.clone()); }
        else { snapshot.remove(&self.path); }
    }
}

fn plan_changes(baseline: Option<&Snapshot>, source: &Snapshot, target: &Snapshot, policy: DeletePolicy) -> (Vec<Operation>, Vec<String>) {
    let mut operations = Vec::new();
    let mut conflicts = Vec::new();
    let paths: BTreeSet<_> = source.keys().chain(target.keys()).chain(baseline.into_iter().flat_map(|old| old.keys())).collect();
    for path in paths {
        let new = source.get(path);
        let old = target.get(path);
        let tracked = baseline.and_then(|baseline| baseline.get(path));
        if new == old { continue; }
        if new.is_none() && tracked.is_none() { continue; } // Receiver-only data is never ours to delete.
        if new.is_none() && policy == DeletePolicy::None { continue; }
        if baseline.is_some() && old != tracked {
            conflicts.push(format!("{path}: destination changed independently"));
            continue;
        }
        if matches!((new, old), (Some(new), Some(old)) if std::mem::discriminant(new) != std::mem::discriminant(old)) {
            conflicts.push(format!("{path}: file/directory type conflict requires manual resolution"));
            continue;
        }
        if new.is_none() && path.is_empty() {
            conflicts.push("configured working directory disappeared".into());
            continue;
        }
        operations.push(Operation { path: path.clone(), old: old.cloned(), new: new.cloned() });
    }
    for operation in &operations {
        if operation.new.is_none() && operation.old == Some(PathState::Directory) {
            let prefix = format!("{}/", operation.path);
            if target.keys().any(|child| child.starts_with(&prefix) && !operations.iter().any(|operation| &operation.path == child && operation.new.is_none())) {
                conflicts.push(format!("{}: untracked or preserved children prevent directory deletion", operation.path));
            }
        }
    }
    operations.sort_by(|left, right| {
        let rank = |operation: &Operation| if operation.new.is_none() { 0 } else if operation.new == Some(PathState::Directory) { 1 } else { 2 };
        let depth = |operation: &Operation| operation.path.split('/').count();
        rank(left).cmp(&rank(right)).then_with(|| if rank(left) == 0 { depth(right).cmp(&depth(left)) } else { depth(left).cmp(&depth(right)) }).then_with(|| left.path.cmp(&right.path))
    });
    (operations, conflicts)
}

struct Scope {
    root: PathBuf,
    roots: Vec<PathBuf>,
    excludes: GlobSet,
    key: String,
}

impl Scope {
    fn new(config: &Config) -> io::Result<Self> {
        let root = normalize_abs(Path::new(config.source.working_dir.as_deref().unwrap_or(".")))?;
        let mut roots = config.source.path_list.as_ref().filter(|paths| !paths.is_empty()).map_or_else(
            || Ok(vec![root.clone()]),
            |paths| paths.iter().map(|path| normalize_abs(&root.join(path))).collect::<io::Result<Vec<_>>>())?;
        roots.sort();
        roots.dedup();
        let mut builder = GlobSetBuilder::new();
        for pattern in &config.handoff.exclude {
            builder.add(GlobBuilder::new(pattern).literal_separator(true).build().map_err(|error| failure(2, error.to_string()))?);
        }
        let excludes = builder.build().map_err(|error| failure(2, error.to_string()))?;
        let key = digest(&("direct-sftp-v1", &root, &roots, &config.target.target_ip, config.target.target_port.unwrap_or(22),
            &config.target.target_user, &config.target.target_working_dir, &config.target.target_known_hosts,
            &config.handoff.exclude, config.handoff.delete_policy, config.source.reflect_temporary_file))?;
        Ok(Self { root, roots, excludes, key })
    }

    fn relative(&self, path: &Path) -> io::Result<String> {
        path.strip_prefix(&self.root).map_err(|_| failure(2, "path outside configured source root"))?
            .components().map(|component| match component {
                Component::Normal(name) => name.to_str().map(str::to_owned).ok_or_else(|| failure(2, "non-UTF8 transfer name")),
                _ => Err(failure(2, "invalid relative transfer path")),
            }).collect::<io::Result<Vec<_>>>().map(|parts| parts.join("/"))
    }

    fn excluded(&self, path: &Path) -> io::Result<bool> {
        let relative = self.relative(path)?;
        for ancestor in Path::new(&relative).ancestors() {
            let name = ancestor.to_str().ok_or_else(|| failure(2, "non-UTF8 transfer name"))?;
            if self.excludes.is_match(name) || self.excludes.is_match(format!("{name}/")) { return Ok(true); }
        }
        validate_path(&relative)?;
        Ok(false)
    }

    fn snapshots(&self, config: &Config, remote: &RemoteSync, pull: bool, active: Option<&Transfer>) -> io::Result<(Snapshot, Snapshot)> {
        remote.job().check()?;
        let convert = |entries: BTreeMap<PathBuf, PathState>| entries.into_iter().map(|(path, state)| self.relative(&path).map(|path| (path, state))).collect::<io::Result<Snapshot>>();
        let mut staging = BTreeSet::new();
        if let Some(active) = active {
            for operation in &active.operations {
                if matches!(operation.new, Some(PathState::File(_))) {
                    let path = self.root.join(&operation.path);
                    let token = digest(&(&active.staging_id, operation))?;
                    staging.insert(path.parent().ok_or_else(|| failure(2, "staging file has no parent"))?.join(format!(".handrel-transfer-{token}.tmp")));
                }
            }
        }
        let excluded = |path: &Path| if staging.contains(path) { Ok(true) } else { self.excluded(path) };
        let local = convert(crate::full_sync::local_snapshot_filtered(&self.roots, config.source.reflect_temporary_file, remote.job(), excluded)?)?;
        let target = convert(remote.snapshot_filtered(&self.roots, excluded)?)?;
        validate_snapshot(&local)?;
        validate_snapshot(&target)?;
        let mut union = local.clone();
        for (path, state) in &target { union.entry(path.clone()).or_insert_with(|| state.clone()); }
        validate_snapshot(&union)?;
        Ok(if pull { (target, local) } else { (local, target) })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction { Handoff, Pull }

impl Direction {
    pub fn as_str(self) -> &'static str {
        match self { Self::Handoff => "handoff", Self::Pull => "pull" }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TransferState { Failed, NeedsApproval, Conflict, Cancelled, Completed }

#[derive(Default)]
pub struct TransferOptions<'a> {
    pub approve_initial: Option<&'a str>,
    pub wait: bool,
    pub shutdown_source: bool,
}

#[derive(Debug, Serialize)]
pub struct TransferReport {
    #[serde(skip)]
    pub code: u8,
    pub state: TransferState,
    pub direction: Direction,
    pub changed: usize,
    pub deleted: usize,
    pub conflicts: usize,
    pub approval_digest: Option<String>,
    pub shutdown: Option<String>,
    pub error: Option<String>,
}

/// Configuration errors are returned directly. Once started, even interrupted jobs
/// return a report so callers can distinguish a verified transfer from a failed shutdown.
pub fn run_transfer(config_path: &Path, direction: Direction, options: TransferOptions<'_>, job: &Job) -> io::Result<TransferReport> {
    let config = crate::configure::get_transfer_config(config_path)?;
    let mut report = TransferReport {
        code: 0, state: TransferState::Failed, direction, changed: 0, deleted: 0, conflicts: 0,
        approval_digest: None, shutdown: None, error: None,
    };
    let result = (|| {
        job.check()?;
        if options.approve_initial.is_some_and(|approval| !is_digest(approval)) {
            return Err(failure(2, "--approve-initial requires the complete lowercase SHA-256 digest"));
        }
        let scope = Scope::new(&config)?;
        let (store, mut record) = Store::open(&config.handoff.state_dir, &scope.key)?;
        let delay = config.handoff.reconnect_delay()?;
        loop {
            job.check()?;
            let mut remote = RemoteSync::new(config.clone(), job.clone());
            let attempt = connect(&mut remote).and_then(|()| {
                transfer(&config, config_path, &scope, &store, &mut record, &remote, &options, &mut report)
            });
            match attempt {
                Err(error) if options.wait && retryable(&error) => {
                    job.emit(Event::Retrying { error: &error, delay });
                    let start = Instant::now();
                    while start.elapsed() < delay {
                        job.check()?;
                        std::thread::sleep(Duration::from_millis(100).min(delay.saturating_sub(start.elapsed())));
                    }
                }
                result => return result,
            }
        }
    })();
    report.code = match result {
        Ok(code) => code,
        Err(error) => {
            let code = error_code(&error);
            report.state = match code {
                3 => TransferState::Conflict,
                5 | 130 => TransferState::Cancelled,
                6 => report.state,
                _ => TransferState::Failed,
            };
            if code == 3 && report.conflicts == 0 { report.conflicts = 1; }
            report.error = Some(error.to_string());
            code
        }
    };
    Ok(report)
}

fn connect(remote: &mut RemoteSync) -> io::Result<()> {
    remote.connect().map_err(|error| {
        if remote.job().is_cancelled() { return failure(130, "operation cancelled"); }
        if let Some(error) = error.downcast_ref::<crate::ssh::ConnectError>() {
            if error.kind == crate::ssh::ConnectErrorKind::Unavailable {
                return io::Error::new(io::ErrorKind::ConnectionRefused, error.to_string());
            }
            return failure(if error.kind == crate::ssh::ConnectErrorKind::Protocol { 1 } else { 2 }, error.to_string());
        }
        failure(2, error.to_string())
    })
}

fn transfer(config: &Config, config_path: &Path, scope: &Scope, store: &Store, record: &mut Record, remote: &RemoteSync, options: &TransferOptions<'_>, report: &mut TransferReport) -> io::Result<u8> {
    let job = remote.job();
    let pull = report.direction == Direction::Pull;
    let shutdown = options.shutdown_source;
    job.emit(Event::Scanning);
    let (source, target) = scope.snapshots(config, remote, pull, record.active.as_ref())?;
    if source.is_empty() && record.baseline.is_none() { return Err(failure(2, "initial sending scope is missing or entirely excluded; no baseline or shutdown was authorized")); }
    if let Some(active) = &mut record.active {
        if active.pull != pull { return Err(failure(3, "resume the interrupted transfer in its original direction before reversing")); }
        active.reconcile(&target)?;
        if active.source != source { return Err(failure(4, "source changed since the approved interrupted snapshot; restore it before resuming")); }
        store.save(record)?;
    } else {
        let (operations, conflicts) = plan_changes(record.baseline.as_ref(), &source, &target, config.handoff.delete_policy);
        report.conflicts = conflicts.len();
        if !conflicts.is_empty() { return Err(failure(3, conflicts.join("\n"))); }
        report.changed = operations.iter().filter(|operation| operation.new.is_some()).count();
        report.deleted = operations.len() - report.changed;
        if record.baseline.is_none() {
            let required = digest(&(&scope.key, pull, &source, &target))?;
            if options.approve_initial != Some(required.as_str()) {
                report.state = TransferState::NeedsApproval;
                job.emit(Event::Approval {
                    direction: report.direction, local: &scope.root,
                    user: config.target.target_user.as_deref().unwrap_or(""),
                    host: config.target.target_ip.as_deref().unwrap_or(""),
                    remote: config.target.target_working_dir.as_deref().unwrap_or(""),
                    operations: &operations,
                });
                report.approval_digest = Some(required);
                return Ok(3);
            }
        }
        let staging_id = digest(&(&scope.key, std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(io::Error::other)?.as_nanos()))?;
        record.active = Some(Transfer { pull, source, original_target: target, operations, cursor: 0, pending: false, shutdown_requested: shutdown, staging_id });
        store.save(record)?;
    }
    {
        let active = record.active.as_ref().unwrap();
        report.changed = active.operations.iter().filter(|operation| operation.new.is_some()).count();
        report.deleted = active.operations.len() - report.changed;
    }
    while record.active.as_ref().unwrap().cursor < record.active.as_ref().unwrap().operations.len() {
        job.check()?;
        record.active.as_mut().unwrap().pending = true;
        store.save(record)?;
        let active = record.active.as_mut().unwrap();
        let operation = &active.operations[active.cursor];
        let token = digest(&(&active.staging_id, operation))?;
        apply(remote, scope, operation, pull, &token)?;
        active.cursor += 1;
        active.pending = false;
        store.save(record)?;
        let active = record.active.as_ref().unwrap();
        job.emit(Event::Progress {
            path: Path::new(&active.operations[active.cursor - 1].path),
            completed: active.cursor, total: active.operations.len(),
        });
    }
    job.check()?;
    job.emit(Event::Verifying);
    let (source, target) = scope.snapshots(config, remote, pull, record.active.as_ref())?;
    let active = record.active.as_ref().unwrap();
    if source != active.source || target != active.expected_target() {
        return Err(failure(4, "final SHA-256 verification differs from approved source/destination snapshots; baseline not advanced"));
    }
    let shutdown = shutdown && active.shutdown_requested;
    record.baseline = Some(source);
    record.active = None;
    store.save(record)?;
    report.state = TransferState::Completed;
    if shutdown {
        let shutdown_snapshot = digest(&(pull, record.baseline.as_ref().unwrap()))?;
        if record.shutdown_snapshot.as_ref() == Some(&shutdown_snapshot) {
            report.shutdown = record.shutdown.clone();
            return Err(failure(6, "transfer verified; shutdown for this exact source snapshot/direction was already attempted and will not be replayed"));
        }
        let platform = if pull { remote.shutdown_platform().map(Some) } else {
            crate::configure::get_transfer_config(config_path).and_then(|fresh| {
                if !fresh.handoff.allow_source_shutdown { return Err(io::Error::new(io::ErrorKind::PermissionDenied, "fresh [handoff].allow_source_shutdown is not enabled")); }
                if Scope::new(&fresh)?.key != scope.key { return Err(io::Error::new(io::ErrorKind::PermissionDenied, "transfer configuration changed before source shutdown")); }
                Ok(None)
            })
        };
        let platform = match platform {
            Ok(platform) => platform,
            Err(error) => {
                report.shutdown = Some("DENIED".into());
                return Err(failure(6, format!("transfer verified; source shutdown unavailable: {error}")));
            }
        };
        job.check()?;
        record.shutdown = Some("UNKNOWN".into());
        record.shutdown_snapshot = Some(shutdown_snapshot);
        store.save(record).map_err(|error| failure(6, format!("transfer verified; shutdown fence durability is unknown, no native request was made: {error}")))?;
        report.shutdown = record.shutdown.clone();
        match if let Some(os) = platform { remote.shutdown_remote(os) } else { crate::platform::request_shutdown() } {
            Ok(()) => {
                record.shutdown = Some("REQUESTED".into());
                report.shutdown = record.shutdown.clone();
                store.save(record).map_err(|error| failure(6, format!("shutdown requested; recording outcome failed, it will not be retried: {error}")))?;
            }
            Err(error) => return Err(failure(6, format!("transfer verified; shutdown failed or acceptance is unknown, and will not be retried: {error}"))),
        }
    }
    Ok(0)
}

fn apply(remote: &RemoteSync, scope: &Scope, operation: &Operation, pull: bool, token: &str) -> io::Result<()> {
    let path = scope.root.join(&operation.path);
    let actual = if pull { crate::full_sync::local_state(&path, remote.job())? } else { remote.path_state(&path)? };
    remote.job().check()?;
    if actual != operation.old { return Err(failure(3, format!("destination changed before publication: {}", path.display()))); }
    match &operation.new {
        Some(PathState::File(hash)) if pull => remote.download_file_staged(&path, hash, operation.old.as_ref(), token),
        Some(PathState::File(hash)) => remote.upload_file_staged(&path, hash, operation.old.as_ref(), token),
        Some(PathState::Directory) if pull => crate::platform::create_dir_all(&path),
        Some(PathState::Directory) => remote.create_remote_dir(&path),
        None if pull => {
            let parent = path.parent().ok_or_else(|| failure(2, "delete has no parent"))?;
            let directory = crate::storage::open_directory(parent)?;
            let name = path.file_name().ok_or_else(|| failure(2, "delete has no filename"))?;
            match operation.old.as_ref().unwrap() {
                PathState::Directory => directory.remove_dir(name)?,
                PathState::File(_) => directory.remove_file(name)?,
            }
            // Windows has no directory fsync. The next journal write uses write-through.
            #[cfg(unix)]
            crate::platform::sync_directory_handle(&directory)?;
            Ok(())
        }
        None => remote.remove_verified(&path, operation.old.as_ref().unwrap()),
    }.map_err(|error| {
        if error_code(&error) == 3 || error_code(&error) == 130 { error }
        else if error.kind() == io::ErrorKind::InvalidData { failure(4, error.to_string()) }
        else { error }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn file(value: &str) -> PathState { PathState::File(digest(&value).unwrap()) }
    fn tree(entries: &[(&str, PathState)]) -> Snapshot { entries.iter().map(|(path, value)| ((*path).into(), value.clone())).collect() }

    #[test]
    fn baseline_changes_never_clobber_independent_receiver_edits() {
        let old = tree(&[("x", file("old"))]);
        let source = tree(&[("x", file("new"))]);
        assert_eq!(plan_changes(Some(&old), &source, &old, DeletePolicy::TrackedOnly).0.len(), 1);
        assert_eq!(plan_changes(Some(&old), &source, &tree(&[("x", file("independent"))]), DeletePolicy::TrackedOnly).1.len(), 1);
        assert_eq!(plan_changes(Some(&old), &Snapshot::new(), &old, DeletePolicy::TrackedOnly).0.len(), 1);
        assert!(plan_changes(Some(&old), &Snapshot::new(), &old, DeletePolicy::None).0.is_empty());
        assert!(plan_changes(None, &Snapshot::new(), &old, DeletePolicy::TrackedOnly).0.is_empty());
    }

    #[test]
    fn untracked_children_block_tracked_directory_deletion() {
        let old = tree(&[("dir", PathState::Directory), ("dir/known", file("old"))]);
        let mut target = old.clone();
        target.insert("dir/unknown".into(), file("keep"));
        assert!(!plan_changes(Some(&old), &Snapshot::new(), &target, DeletePolicy::TrackedOnly).1.is_empty());
        let operations = plan_changes(Some(&old), &Snapshot::new(), &old, DeletePolicy::TrackedOnly).0;
        assert_eq!(operations.iter().map(|operation| operation.path.as_str()).collect::<Vec<_>>(), ["dir/known", "dir"]);
    }

    #[test]
    fn approval_binds_direction_scope_and_both_snapshots() {
        let source = tree(&[("x", file("new"))]);
        let target = tree(&[("x", file("old"))]);
        let approval = digest(&("scope", false, &source, &target)).unwrap();
        assert_ne!(approval, digest(&("scope", true, &source, &target)).unwrap());
        assert_ne!(approval, digest(&("other scope", false, &source, &target)).unwrap());
        assert_ne!(approval, digest(&("scope", false, &target, &target)).unwrap());
    }

    #[test]
    fn remote_and_recovery_names_reject_aliases_traversal_and_devices() {
        for path in ["../outside", "a//b", "a\\b", "C:drive", "e\u{301}", "CON.txt", "x."] {
            assert!(validate_path(path).is_err(), "{path}");
        }
        assert!(validate_snapshot(&tree(&[("Name/a", file("a")), ("name/b", file("b"))])).is_err());
        assert!(validate_snapshot(&tree(&[("parent", file("a")), ("parent/child", file("b"))])).is_err());
        assert!(validate_path("한글/space ' quote").is_ok());
    }
}
