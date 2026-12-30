use crate::configure::{Config, DeletePolicy};
use crate::session::{Record, Store, Transfer};
use crate::util::{PathState, RemoteSync};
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
    let mut hash = Sha256::new();
    serde_json::to_writer(&mut hash, value).map_err(io::Error::other)?;
    Ok(format!("{:x}", hash.finalize()))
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

pub(crate) fn validate_path(path: &str) -> io::Result<()> {
    if path.is_empty() { return Ok(()); } // The empty key represents the configured working directory itself.
    if crate::retention::reserved(Path::new(path)) {
        return Err(failure(2, "reserved retention path in transfer manifest"));
    }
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
    validate_snapshots(snapshot, None)
}

fn validate_snapshots(snapshot: &Snapshot, other: Option<&Snapshot>) -> io::Result<()> {
    let mut names = BTreeMap::new();
    for (path, state) in snapshot.iter().chain(other.into_iter().flatten()) {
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
            if prefix != path && (snapshot.get(prefix).is_some_and(|state| *state != PathState::Directory)
                || other.and_then(|tree| tree.get(prefix)).is_some_and(|state| *state != PathState::Directory)) {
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
        if self.old == self.new || (self.path.is_empty() && self.new != Some(PathState::Directory))
            || matches!((&self.old, &self.new), (Some(old), Some(new)) if std::mem::discriminant(old) != std::mem::discriminant(new))
        {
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
    // Baseline-only names have disappeared on both sides; they need no work.
    let paths: BTreeSet<_> = source.keys().chain(target.keys()).collect();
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
    let deleting_directory = |op: &Operation| op.new.is_none() && op.old == Some(PathState::Directory);
    if operations.iter().any(deleting_directory) {
        // One ordered index of surviving paths instead of a full manifest
        // and operation-list scan for every directory to be removed.
        let mut survivors: BTreeSet<_> = target.keys().map(String::as_str).collect();
        for op in &operations {
            if op.new.is_none() { survivors.remove(op.path.as_str()); }
        }
        for operation in operations.iter().filter(|op| deleting_directory(op)) {
            let prefix = format!("{}/", operation.path);
            if survivors.range::<&str, _>(prefix.as_str()..).next().is_some_and(|child| child.starts_with(&prefix)) {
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
        let root = config.work_root()?;
        let roots = config.sync_roots()?;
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
        if crate::retention::reserved(path) || crate::sync_queue::is_internal_path(path) { return Ok(true); }
        let relative = self.relative(path)?;
        for ancestor in Path::new(&relative).ancestors() {
            let name = ancestor.to_str().ok_or_else(|| failure(2, "non-UTF8 transfer name"))?;
            if self.excludes.is_match(name) || self.excludes.is_match(format!("{name}/")) { return Ok(true); }
        }
        validate_path(&relative)?;
        Ok(false)
    }

    fn require_roots(&self, source: &Snapshot) -> io::Result<()> {
        for root in &self.roots {
            if source.get(&self.relative(root)?) != Some(&PathState::Directory) {
                return Err(failure(3, format!("sending root is missing, excluded, or not a directory: {}; no deletions authorized", root.display())));
            }
        }
        Ok(())
    }

    fn check_local_roots(&self) -> io::Result<()> {
        for root in &self.roots {
            crate::storage::open_directory(root).map_err(|error| failure(3,
                format!("cannot access sending root {}: {error}; no deletions authorized", root.display())))?;
        }
        Ok(())
    }

    fn snapshots(&self, config: &Config, remote: &RemoteSync, pull: bool) -> io::Result<(Snapshot, Snapshot)> {
        remote.job().check()?;
        if pull && self.roots.len() > 1 {
            // Probe all remote sending roots before hashing even the first
            // subtree. The scan below still checks for races after this probe.
            let sftp = remote.sftp()?;
            for root in &self.roots {
                remote.job().check()?;
                let path = remote.remote_path(root)?;
                crate::util::validate_remote_parents(sftp, &path)?;
                match sftp.lstat(Path::new(&path)) {
                    Ok(stat) if stat.is_dir() => continue,
                    Err(error) if error.code() != ssh2::ErrorCode::SFTP(2) => return Err(crate::util::ssh_io(error)),
                    _ => return Err(failure(3, format!("remote sending root is missing or not a directory: {path}; no deletions authorized"))),
                }
            }
        }
        let scan = |local: bool| -> io::Result<Snapshot> {
            let excluded = |path: &Path| self.excluded(path);
            let entries = if local {
                crate::full_sync::local_snapshot_filtered(&self.roots, config.source.reflect_temporary_file, remote.job(), excluded)?
            } else {
                remote.snapshot_filtered(&self.roots, excluded)?
            };
            entries.into_iter().map(|(path, state)| self.relative(&path).map(|path| (path, state))).collect()
        };
        // In either direction fail on *any* absent sending root, even on a
        // resume, before reading/hashing the receiver or touching retention.
        let source = scan(!pull)?;
        self.require_roots(&source)?;
        let target = scan(pull)?;
        validate_snapshots(&source, Some(&target))?;
        Ok((source, target))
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

#[derive(Debug, Default, Serialize)]
pub struct SessionStatus {
    pub active: bool,
    pub direction: Option<Direction>,
    pub completed: usize,
    pub total: usize,
    pub pending: bool,
    pub next_path: Option<String>,
    pub baseline_entries: Option<usize>,
    pub shutdown_requested: bool,
    pub shutdown: Option<String>,
    pub operations: Vec<Operation>,
    pub approval_digest: Option<String>,
}

fn approval_digest(scope: &str, active: &Transfer) -> io::Result<String> {
    digest(&(scope, active.pull, &active.source, &active.original_target))
}

fn status(record: Record) -> io::Result<SessionStatus> {
    let mut status = SessionStatus {
        baseline_entries: record.baseline.as_ref().map(Snapshot::len),
        shutdown: record.shutdown,
        ..SessionStatus::default()
    };
    if let Some(active) = record.active {
        if active.approval_required { status.approval_digest = Some(approval_digest(&record.scope, &active)?); }
        status.active = true;
        status.direction = Some(if active.pull { Direction::Pull } else { Direction::Handoff });
        status.completed = active.cursor;
        status.total = active.operations.len();
        status.pending = active.pending;
        status.next_path = active.operations.get(active.cursor).map(|op| op.path.clone());
        status.shutdown_requested = active.shutdown_requested;
        status.operations = active.operations;
    }
    Ok(status)
}

fn session_config(path: &Path) -> io::Result<(Config, Scope)> {
    let config = crate::configure::get_transfer_config(path).map_err(|error| failure(2, error.to_string()))?;
    let scope = Scope::new(&config).map_err(|error| failure(2, error.to_string()))?;
    Ok((config, scope))
}

/// Inspect local state without opening an SSH connection or creating a journal.
pub fn session_status(config_path: &Path) -> io::Result<SessionStatus> {
    let (config, scope) = session_config(config_path)?;
    status(Store::inspect(&config.handoff.state_dir, &scope.key)?)
}

/// Forget authorization to continue. Published files, the last verified
/// baseline, and the durable shutdown fence are not rolled back or adopted.
pub fn session_abort(config_path: &Path) -> io::Result<SessionStatus> {
    let (config, scope) = session_config(config_path)?;
    let (mut store, mut record) = Store::open(&config.handoff.state_dir, &scope.key)?;
    if record.active.take().is_none() { return Err(failure(3, "no interrupted transfer to abort")); }
    store.save(&record)?;
    status(record)
}

fn new_staging_id(scope: &str) -> io::Result<String> {
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(io::Error::other)?.as_nanos();
    digest(&(scope, std::process::id(), nonce))
}

fn replan(mut record: Record, source: Snapshot, target: Snapshot, policy: DeletePolicy) -> io::Result<Record> {
    let mut previous = record.active.take().ok_or_else(|| failure(3, "no interrupted transfer to replan"))?;
    // Require exact agreement even on paths the new source no longer mentions.
    // A pending publication can explain only its own before/after state.
    previous.reconcile(&target)?;
    let effective = record.baseline.as_ref().map(|baseline| previous.planning_baseline(baseline));
    let (operations, conflicts) = plan_changes(effective.as_ref(), &source, &target, policy);
    if !conflicts.is_empty() { return Err(failure(3, conflicts.join("\n"))); }
    let mut published = previous.published;
    if record.baseline.is_some() {
        published.extend(previous.operations.into_iter().take(previous.cursor).map(|op| op.path));
    }
    record.active = Some(Transfer {
        pull: previous.pull, source, original_target: target, operations,
        cursor: 0, pending: false, shutdown_requested: false, staging_id: new_staging_id(&record.scope)?,
        published, approval_required: record.baseline.is_none(),
    });
    Ok(record)
}

/// Recheck both sides and replace only the plan. No transfers, deletions,
/// retention cleanup, or shutdown requests are issued by this command.
pub fn session_replan(config_path: &Path, job: &Job) -> io::Result<SessionStatus> {
    let (config, scope) = session_config(config_path)?;
    job.check_config(&config)?;
    job.check()?;
    let (mut store, record) = Store::open(&config.handoff.state_dir, &scope.key)?;
    let pull = record.active.as_ref().ok_or_else(|| failure(3, "no interrupted transfer to replan"))?.pull;
    if !pull { scope.check_local_roots()?; }
    let mut remote = RemoteSync::new(config.clone(), job.clone());
    connect(&mut remote)?;
    job.emit(Event::Scanning);
    let (source, target) = scope.snapshots(&config, &remote, pull)?;
    let record = replan(record, source, target, config.handoff.delete_policy)?;
    job.check()?;
    store.save(&record)?;
    status(record)
}

/// Configuration errors are returned directly. Once started, even interrupted jobs
/// return a report so callers can distinguish a verified transfer from a failed shutdown.
pub fn run_transfer(config_path: &Path, direction: Direction, options: TransferOptions<'_>, job: &Job) -> io::Result<TransferReport> {
    let config = crate::configure::get_transfer_config(config_path)?;
    job.check_config(&config)?;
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
        let (mut store, mut record) = Store::open(&config.handoff.state_dir, &scope.key)?;
        if record.active.as_ref().is_some_and(|active| active.pull != (direction == Direction::Pull)) {
            return Err(failure(3, "resume the interrupted transfer in its original direction, or use session abort before reversing"));
        }
        let delay = config.handoff.reconnect_delay()?;
        loop {
            job.check()?;
            if direction == Direction::Handoff { scope.check_local_roots()?; }
            let mut remote = RemoteSync::new(config.clone(), job.clone());
            let attempt = connect(&mut remote).and_then(|()| {
                transfer(&config, config_path, &scope, &mut store, &mut record, &remote, &options, &mut report)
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

fn transfer(config: &Config, config_path: &Path, scope: &Scope, store: &mut Store, record: &mut Record, remote: &RemoteSync, options: &TransferOptions<'_>, report: &mut TransferReport) -> io::Result<u8> {
    let job = remote.job();
    let pull = report.direction == Direction::Pull;
    let shutdown = options.shutdown_source;
    job.emit(Event::Scanning);
    let (source, target) = scope.snapshots(config, remote, pull)?;
    let fresh = record.active.is_none();
    let mut progress_changed = false;
    if let Some(active) = &mut record.active {
        if active.source != source {
            return Err(failure(4, "source changed since the interrupted snapshot; restore it or run session replan"));
        }
        let cursor = active.cursor;
        active.reconcile(&target)?;
        progress_changed = active.cursor != cursor;
    } else {
        let (operations, conflicts) = plan_changes(record.baseline.as_ref(), &source, &target, config.handoff.delete_policy);
        report.conflicts = conflicts.len();
        if !conflicts.is_empty() { return Err(failure(3, conflicts.join("\n"))); }
        if operations.is_empty() && !shutdown && record.baseline.as_ref() == Some(&source) {
            // Both sides were just hashed. There is no publication to verify,
            // baseline to advance, or shutdown to authorize on this path.
            crate::retention::heartbeat(remote, pull)?;
            job.check()?;
            report.state = TransferState::Completed;
            return Ok(0);
        }
        record.active = Some(Transfer {
            pull, source, original_target: target, operations, cursor: 0, pending: false,
            shutdown_requested: shutdown, staging_id: new_staging_id(&scope.key)?,
            published: BTreeSet::new(), approval_required: record.baseline.is_none(),
        });
    }
    let active = record.active.as_mut().unwrap();
    report.changed = active.operations.iter().filter(|operation| operation.new.is_some()).count();
    report.deleted = active.operations.len() - report.changed;
    if active.approval_required {
        let required = approval_digest(&scope.key, active)?;
        if options.approve_initial != Some(required.as_str()) {
            report.state = TransferState::NeedsApproval;
            job.emit(Event::Approval {
                direction: report.direction, local: &scope.root,
                user: config.target.target_user.as_deref().unwrap_or(""),
                host: config.target.target_ip.as_deref().unwrap_or(""),
                remote: config.target.target_working_dir.as_deref().unwrap_or(""),
                operations: &active.operations,
            });
            report.approval_digest = Some(required);
            return Ok(3);
        }
        active.approval_required = false;
        progress_changed = true;
    }
    if report.deleted != 0 && !job.mass_delete_approved()
        && active.operations[active.cursor..].iter().any(|op| op.new.is_none())
    {
        let tracked = record.baseline.as_ref().map_or(0, |tree| tree.len().saturating_sub(scope.roots.len()));
        if config.retention.mass_delete(report.deleted, tracked) {
            return Err(failure(3, format!("{} tracked deletions require explicit --approve-mass-delete; no changes made by this attempt", report.deleted)));
        }
    }
    job.check()?;
    if fresh { store.save(record)?; }
    else if progress_changed { store.save_progress(active)?; }

    crate::retention::heartbeat(remote, pull)?;
    let active = record.active.as_mut().unwrap();
    while let Some(operation) = active.operations.get(active.cursor) {
        job.check()?;
        if !active.pending {
            active.pending = true;
            store.save_progress(active)?;
        }
        apply(remote, scope, operation, pull, &active.staging_id)?;
        active.cursor += 1;
        active.pending = false;
        store.save_progress(active)?;
        job.emit(Event::Progress {
            path: Path::new(&operation.path),
            completed: active.cursor, total: active.operations.len(),
        });
    }
    job.check()?;
    job.emit(Event::Verifying);
    let (source, target) = scope.snapshots(config, remote, pull)?;
    if source != active.source || target != active.expected_target() {
        return Err(failure(4, "final SHA-256 verification differs from approved source/destination snapshots; baseline not advanced"));
    }
    job.check()?;
    let shutdown = shutdown && active.shutdown_requested;
    record.baseline = Some(source);
    record.active = None;
    store.save(record)?;
    report.state = TransferState::Completed;
    crate::retention::heartbeat(remote, pull).map_err(|error| {
        if job.is_cancelled() { failure(130, "operation cancelled after verification") }
        else { failure(error_code(&error), format!("transfer verified; retention check failed: {error}")) }
    })?;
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

fn apply(remote: &RemoteSync, scope: &Scope, operation: &Operation, pull: bool, staging_id: &str) -> io::Result<()> {
    let path = scope.root.join(&operation.path);
    // Staged transfers and quarantine each check the exact old state before
    // mutation. Do not re-read an entire destination file here as well.
    match &operation.new {
        Some(PathState::File(hash)) => {
            let token = digest(&(staging_id, operation))?;
            if pull { remote.download_file_staged(&path, hash, operation.old.as_ref(), &token) }
            else { remote.upload_file_staged(&path, hash, operation.old.as_ref(), &token) }
        }
        Some(PathState::Directory) => {
            let actual = if pull { crate::full_sync::local_state(&path, remote.job())? } else { remote.path_state(&path)? };
            remote.job().check()?;
            if actual != operation.old { return Err(failure(3, format!("destination changed before publication: {}", path.display()))); }
            if pull { crate::platform::create_dir_all(&path) } else { remote.create_remote_dir(&path) }
        }
        None => crate::retention::quarantine(remote, pull, &path, operation.old.as_ref().unwrap()),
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
    fn one_missing_or_replaced_root_blocks_the_entire_scope() {
        let scope = Scope {
            root: "work".into(), roots: vec!["work/one".into(), "work/two".into()],
            excludes: GlobSetBuilder::new().build().unwrap(), key: digest(&"scope").unwrap(),
        };
        let mut source = tree(&[("one", PathState::Directory), ("one/a", file("still here"))]);
        assert!(scope.require_roots(&source).is_err());
        source.insert("two".into(), file("not a directory"));
        assert!(scope.require_roots(&source).is_err());
        source.insert("two".into(), PathState::Directory);
        scope.require_roots(&source).unwrap();
        assert!(scope.excluded(Path::new("work/one/.handrel-retention/data")).unwrap());
        assert!(validate_path("one/.handrel-retention/data").is_err());
    }

    fn interrupted() -> Record {
        let baseline = tree(&[("x", file("old"))]);
        let original_target = tree(&[("x", file("old")), ("other", file("receiver-only"))]);
        let source = tree(&[("x", file("sent"))]);
        let (operations, _) = plan_changes(Some(&baseline), &source, &original_target, DeletePolicy::TrackedOnly);
        Record {
            scope: digest(&"scope").unwrap(), baseline: Some(baseline),
            active: Some(Transfer {
                pull: true, source, original_target, operations, cursor: 0, pending: true,
                shutdown_requested: true, staging_id: digest(&"previous").unwrap(),
                published: BTreeSet::new(), approval_required: false,
            }),
            shutdown: Some("UNKNOWN".into()), shutdown_snapshot: Some(digest(&"fence").unwrap()),
            ..Record::default()
        }
    }

    #[test]
    fn repeated_replans_trust_only_proven_publications_and_do_not_advance_baseline() {
        let target = tree(&[("x", file("sent")), ("other", file("receiver-only"))]);
        let mut record = interrupted();
        for revision in ["updated", "updated again"] {
            let source = tree(&[("x", file(revision))]);
            record = replan(record, source, target.clone(), DeletePolicy::TrackedOnly).unwrap();
            let active = record.active.as_ref().unwrap();
            assert_eq!(active.operations[0].old, Some(file("sent")));
            assert_eq!(active.operations[0].new, Some(file(revision)));
            assert!(!active.shutdown_requested);
            assert_eq!(record.baseline.as_ref().unwrap()["x"], file("old"));
            assert_eq!(record.shutdown.as_deref(), Some("UNKNOWN"));
        }
        let changed = tree(&[("x", file("sent")), ("other", file("new source file"))]);
        assert!(replan(record, changed, target, DeletePolicy::TrackedOnly).is_err());
    }

    #[test]
    fn replan_rejects_independent_edits_even_when_the_new_source_matches_them() {
        let target = tree(&[("x", file("independent")), ("other", file("receiver-only"))]);
        assert!(replan(interrupted(), target.clone(), target, DeletePolicy::TrackedOnly).is_err());
        let target = tree(&[("x", file("sent")), ("other", file("external edit"))]);
        assert!(replan(interrupted(), Snapshot::new(), target, DeletePolicy::TrackedOnly).is_err());
    }

    #[test]
    fn initial_replan_requires_a_new_snapshot_bound_approval() {
        let mut record = interrupted();
        record.baseline = None;
        let target = tree(&[("x", file("sent")), ("other", file("receiver-only"))]);
        let source = tree(&[("x", file("latest"))]);
        let required = digest(&(&record.scope, true, &source, &target)).unwrap();
        let record = replan(record, source, target, DeletePolicy::TrackedOnly).unwrap();
        let status = status(record).unwrap();
        assert_eq!(status.approval_digest, Some(required));
        assert_eq!(status.completed, 0);
        assert!(!status.pending);
        assert_eq!(status.direction, Some(Direction::Pull));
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
