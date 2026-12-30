//! Receiver-owned retention. A single immutable intent precedes each non-replacing
//! rename. The quarantined object, not a mutable cursor, commits the operation.
//! Recovery never moves or deletes a live name just because a record exists.
mod disk;
mod policy;
#[cfg(test)]
mod tests;

use crate::{
    handoff::{digest, failure, is_digest},
    util::RemoteSync,
    Config, Job, PathState,
};
pub(crate) use disk::local_space;
use disk::Disk;
pub(crate) use policy::{plan, Candidate, Space};
pub use policy::{RetentionConfig, RetentionPolicy, RetentionSafety};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const ROOT: &str = ".handrel-retention";

pub(crate) fn reserved(path: &Path) -> bool {
    path.components().any(|part| part.as_os_str().eq_ignore_ascii_case(std::ffi::OsStr::new(ROOT)))
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TrashSide {
    Remote,
    Local,
}

#[derive(Clone, Debug)]
pub enum TrashAction {
    List,
    Status,
    Restore(String),
    Clean { dry_run: bool },
    CleanApproved(Vec<String>),
    Delete(String),
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct TrashReport {
    pub items: Vec<TrashItem>,
    pub bytes: u64,
    pub eligible_bytes: u64,
    pub affected: Vec<String>,
    pub available: Option<u64>,
    pub total: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TrashItem {
    pub id: String,
    pub path: String,
    pub bytes: u64,
    pub deleted_at: u64,
    pub eligible: bool,
    pub state: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u8,
    scope: String,
    path: String,
    expected: PathState,
    bytes: u64,
    deleted_at: SystemTime,
    // Sync and direct transfers share a target, but not authorization to purge.
    sync: bool,
    filters: String,
}

struct Stored {
    id: String,
    record: Record,
    state: &'static str,
    metadata: PathBuf,
}

struct Vault<'a> {
    remote: &'a RemoteSync,
    receiver: Disk<'a>,
    pull: bool,
    scope: String,
    root: PathBuf,
    roots: Vec<PathBuf>,
    dir: PathBuf,
}

fn conflict(message: impl Into<String>) -> io::Error {
    failure(3, message)
}

#[cfg(unix)]
fn machine_name() -> io::Result<Vec<u8>> {
    let mut name = [0u8; 256];
    // SAFETY: gethostname receives the size of the writable buffer.
    if unsafe { libc::gethostname(name.as_mut_ptr().cast(), name.len()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let len = name.iter().position(|c| *c == 0).ok_or_else(|| conflict("host name too long"))?;
    Ok(name[..len].to_vec())
}

#[cfg(windows)]
fn machine_name() -> io::Result<Vec<u16>> {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetComputerNameW(name: *mut u16, size: *mut u32) -> i32;
    }
    let mut name = [0u16; 256];
    let mut len = name.len() as u32;
    // SAFETY: len is the size of the writable buffer in UTF-16 code units.
    if unsafe { GetComputerNameW(name.as_mut_ptr(), &mut len) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(name[..len as usize].to_vec())
}

fn relative(root: &Path, local: &Path) -> io::Result<String> {
    let path = local.strip_prefix(root).map_err(|_| conflict("retention path outside work tree"))?;
    let mut parts = Vec::new();
    for part in path.components() {
        let Component::Normal(name) = part else { return Err(conflict("invalid retention path")) };
        let text = name.to_str().ok_or_else(|| conflict("non-UTF8 trash name"))?;
        if text.contains(['\\', ':', '\0']) || text.chars().any(char::is_control) {
            return Err(conflict("invalid trash path component"));
        }
        crate::storage::validate_component(name)?;
        parts.push(text);
    }
    if parts.is_empty() || reserved(path) {
        return Err(conflict("reserved retention path"));
    }
    Ok(parts.join("/"))
}

impl<'a> Vault<'a> {
    fn open(remote: &'a RemoteSync, pull: bool) -> io::Result<Self> {
        let config = remote.config();
        let root = config.work_root()?;
        let roots = config.sync_roots()?;
        let scope = digest(&(config.identity()?, pull, machine_name()?))?;
        let dir = root.join(ROOT).join(&scope);
        let receiver = Disk::new(remote, pull)?;
        Ok(Self { remote, receiver, pull, scope, root, roots, dir })
    }

    // Advisory kernel locks disappear on process death. Atomic no-replace
    // publication and verification also protect against other SSH clients.
    fn lock(&self) -> io::Result<std::fs::File> {
        let config = self.remote.config();
        let file = std::fs::File::open(&config.config_file)?;
        file.try_lock()
            .map_err(|error| io::Error::new(io::ErrorKind::WouldBlock, format!("retention queue busy: {error}")))?;
        Ok(file)
    }

    fn original(&self, name: &str) -> io::Result<PathBuf> {
        if name.is_empty() || name.starts_with('/') || name.contains(['\\', ':', '\0']) {
            return Err(conflict("invalid stored retention path"));
        }
        let mut path = self.root.clone();
        for component in name.split('/') {
            crate::storage::validate_component(component.as_ref())?;
            path.push(component);
        }
        if relative(&self.root, &path)? != name || !self.roots.iter().any(|r| path != *r && path.starts_with(r)) {
            return Err(conflict("retention record is outside the approved scope"));
        }
        Ok(path)
    }

    fn source(&self) -> io::Result<Disk<'a>> {
        let source = Disk::new(self.remote, !self.pull)?;
        for root in &self.roots {
            if !source.stat(root)?.is_some_and(|s| s.dir || !self.remote.config().transfer_mode) {
                return Err(conflict(format!("missing source root; deletion blocked: {}", root.display())));
            }
        }
        Ok(source)
    }

    fn blob(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.data"))
    }
    fn metadata(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    fn filters(&self, sync: bool) -> io::Result<String> {
        let config = self.remote.config();
        digest(&(config.source.reflect_temporary_file, (!sync).then_some(&config.handoff.exclude)))
    }

    fn quarantine(
        &self,
        path: &Path,
        expected: &PathState,
        authorize: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let config = self.remote.config();
        let name = relative(&self.root, path)?;
        self.original(&name)?;
        let source = self.source()?;
        // The digest is needed immediately before and after the rename, not
        // for sizing the intent. Disabled retention has no rename to verify.
        let entry =
            if config.retention.enabled { self.receiver.stat(path)? } else { self.receiver.check(path, expected)? }
                .ok_or_else(|| conflict(format!("missing or modified receiver entry: {name}")))?;
        if source.stat(path)?.is_some() {
            return Err(conflict("source reappeared; deletion cancelled"));
        }
        if !config.retention.enabled {
            authorize()?;
            return self.receiver.remove(path, entry.dir);
        }
        let record = Record {
            version: 1,
            scope: self.scope.clone(),
            path: name,
            expected: expected.clone(),
            bytes: entry.bytes,
            deleted_at: SystemTime::now(),
            sync: !config.transfer_mode,
            filters: self.filters(!config.transfer_mode)?,
        };
        let id = digest(&record)?;
        let staged = self.dir.join(format!("{id}.tmp"));
        let metadata = self.metadata(&id);
        self.receiver.mkdir(&self.root.join(ROOT), true)?;
        self.receiver.mkdir(&self.dir, true)?;
        self.receiver.create(&staged, &serde_json::to_vec(&record).map_err(io::Error::other)?)?;
        self.receiver.move_new(&staged, &metadata)?;
        let blob = self.blob(&id);
        if self.receiver.check(path, expected)?.is_none_or(|current| current.bytes != entry.bytes)
            || self.source()?.stat(path)?.is_some()
        {
            self.receiver.remove(&metadata, false)?;
            return Err(conflict("live file changed before quarantine; deletion cancelled"));
        }
        if let Err(error) = authorize() {
            self.receiver.remove(&metadata, false)?;
            return Err(error);
        }
        self.receiver.move_new(path, &blob)?;
        // No recursive removal, even if a child or replacement arrived during rename.
        if self.receiver.check(&blob, expected)?.is_none() {
            self.receiver.move_new(&blob, path)?;
            return Err(conflict("entry changed during quarantine; restored without overwriting"));
        }
        Ok(())
    }

    fn records(&self, source: Option<&Disk<'_>>, inspect_all: bool) -> io::Result<Vec<Stored>> {
        let mut entries = Vec::new();
        let Some(dir) = self.receiver.stat(&self.dir)? else { return Ok(entries) };
        if !dir.dir {
            return Err(conflict("invalid retention scope directory"));
        }
        let names: HashSet<_> = self.receiver.names(&self.dir)?.into_iter().collect();
        let config = self.remote.config();
        for name in &names {
            self.remote.job().check()?;
            let Some(id) = name.strip_suffix(".data") else { continue };
            let cancelled = names.contains(&format!("{id}.cancelled"));
            if !is_digest(id) || cancelled == names.contains(&format!("{id}.json")) {
                return Err(conflict("unpaired trash object; no automatic cleanup is safe"));
            }
            let metadata = if cancelled { self.dir.join(format!("{id}.cancelled")) } else { self.metadata(id) };
            let raw = self.receiver.read(&metadata)?;
            let record: Record =
                serde_json::from_slice(&raw).map_err(|_| conflict("corrupt retention record; cleanup blocked"))?;
            if record.version != 1 || record.scope != self.scope || digest(&record)? != id {
                return Err(conflict("damaged or foreign retention record; cleanup blocked"));
            }
            let original = self.original(&record.path)?;
            let state = if inspect_all && self.receiver.check(&self.blob(id), &record.expected)?.is_none() {
                "conflict"
            } else if cancelled {
                "cancelled"
            } else if record.filters != self.filters(record.sync)? {
                "scope-changed"
            } else if (record.sync && !config.source.reflect_delete)
                || (!record.sync && config.handoff.delete_policy == crate::DeletePolicy::None)
            {
                "deletion-disabled"
            } else if let Some(source) = source {
                if source.stat(&original)?.is_some() {
                    "source-present"
                } else {
                    "quarantined"
                }
            } else {
                "protected"
            };
            entries.push(Stored { id: id.to_owned(), record, state, metadata });
        }
        entries.sort_by(|a, b| (a.record.deleted_at, &a.id).cmp(&(b.record.deleted_at, &b.id)));
        Ok(entries)
    }

    fn restore(&self, item: &Stored) -> io::Result<()> {
        let path = self.original(&item.record.path)?;
        let blob = self.blob(&item.id);
        if self.receiver.stat(&path)?.is_some() {
            return Err(conflict("restore destination already exists; nothing was overwritten"));
        }
        if self.receiver.check(&blob, &item.record.expected)?.is_none() {
            return Err(conflict("trash contents changed; recover manually"));
        }
        self.receiver.mkdir(path.parent().unwrap(), false)?;
        self.receiver.move_new(&blob, &path)?;
        self.receiver.remove(&item.metadata, false)
    }

    fn purge(&self, item: &Stored) -> io::Result<()> {
        let path = self.original(&item.record.path)?;
        let blob = self.blob(&item.id);
        let entry = self
            .receiver
            .check(&blob, &item.record.expected)?
            .ok_or_else(|| conflict(format!("trash entry changed: {}", item.record.path)))?;
        if self.source()?.stat(&path)?.is_some() {
            return Err(conflict("source reappeared during cleanup; preserving trash"));
        }
        self.receiver.remove(&blob, entry.dir)?;
        self.receiver.remove(&item.metadata, false)
    }

    fn available(&self) -> io::Result<Option<Space>> {
        if !self.receiver.stat(&self.root)?.is_some_and(|s| s.dir) {
            return Ok(None);
        }
        self.receiver.space(&self.root)
    }

    fn run(&self, action: TrashAction, incoming: u64, automatic: bool) -> io::Result<TrashReport> {
        let config = &self.remote.config().retention;
        let now = SystemTime::now();
        let mut space = self.available()?;
        let mut report = TrashReport::default();
        let inspecting = matches!(
            action,
            TrashAction::List | TrashAction::Status | TrashAction::Restore(_) | TrashAction::Delete(_)
        );
        let source = if inspecting {
            if self.pull && !self.remote.is_connected() {
                None
            } else {
                self.source().ok()
            }
        } else {
            Some(self.source()?)
        };
        let mut records = self.records(source.as_ref(), !automatic)?;
        // Once a heartbeat observes the sender's file again, later disappearance
        // must not silently reactivate the old deletion timestamp.
        if automatic {
            for item in records.iter_mut().filter(|item| item.state == "source-present") {
                let cancelled = self.dir.join(format!("{}.cancelled", item.id));
                self.receiver.move_new(&item.metadata, &cancelled)?;
                item.metadata = cancelled;
                item.state = "cancelled";
            }
        }
        let candidates = records
            .iter()
            .filter(|item| item.state == "quarantined")
            .map(|item| Candidate { id: item.id.clone(), deleted_at: item.record.deleted_at, bytes: item.record.bytes })
            .collect::<Vec<_>>();
        let selected = plan(config, now, space, incoming, &candidates)?;
        let selected_ids: HashSet<_> = selected.iter().map(String::as_str).collect();
        match &action {
            TrashAction::List | TrashAction::Status => {}
            TrashAction::Restore(id) | TrashAction::Delete(id) => {
                let item = records
                    .iter()
                    .find(|item| &item.id == id)
                    .ok_or_else(|| conflict("unknown trash ID in this profile"))?;
                if matches!(action, TrashAction::Restore(_)) {
                    self.restore(item)?;
                } else {
                    let age = now.duration_since(item.record.deleted_at).unwrap_or_default();
                    if age < config.minimum()? {
                        return Err(conflict("minimum retention has not elapsed"));
                    }
                    self.purge(item)?;
                }
                report.affected.push(id.clone());
                records.retain(|item| &item.id != id);
                space = self.available()?;
            }
            TrashAction::Clean { dry_run: true } => report.affected.clone_from(&selected),
            TrashAction::Clean { dry_run: false } | TrashAction::CleanApproved(_) => {
                if let TrashAction::CleanApproved(approved) = &action {
                    if approved != &selected {
                        return Err(conflict("cleanup plan changed; preview it again"));
                    }
                }
                // Percentage is measured against live tracked paths at quarantine time,
                // not against the trash (where a normal cleanup could easily be 100%).
                if config.mass_delete(selected.len(), 0)
                    && !self.remote.job().mass_delete_approved()
                    && !matches!(action, TrashAction::CleanApproved(_))
                {
                    return Err(conflict(
                        "mass purge blocked; review trash clean --dry-run, then use --approve-mass-delete",
                    ));
                }
                let goal = space.and_then(|s| config.threshold_goal(s));
                let minimum = config.minimum()?;
                let demand = matches!(config.policy, RetentionPolicy::Hybrid | RetentionPolicy::OnDemand);
                for item in &records {
                    let selected_now = selected_ids.contains(item.id.as_str());
                    if !selected_now
                        && (!automatic
                            || item.state != "quarantined"
                            || item.record.bytes == 0
                            || !now.duration_since(item.record.deleted_at).is_ok_and(|age| age >= minimum))
                    {
                        continue;
                    }
                    let expired = config.expired(item.record.deleted_at, now);
                    if !expired {
                        let Some(s) = space else { break };
                        let pressure = goal.is_some_and(|target| s.available < target)
                            || (demand && config.space_needed(s, incoming)? > 0);
                        if !pressure {
                            break;
                        }
                    }
                    // Hard links and sparse files can release less than their logical
                    // sizes. Only automatic runs may continue beyond the preview.
                    if !selected_now
                        && !self.remote.job().mass_delete_approved()
                        && config.mass_delete(report.affected.len() + 1, 0)
                    {
                        break;
                    }
                    self.purge(item)?;
                    report.affected.push(item.id.clone());
                    if space.is_some() {
                        space = self.available()?;
                    }
                }
                if let Some(s) = space {
                    if config.space_needed(s, incoming)? > 0 {
                        return Err(policy::full());
                    }
                }
                let removed: HashSet<_> = report.affected.iter().map(String::as_str).collect();
                records.retain(|item| !removed.contains(item.id.as_str()));
            }
        }
        if !automatic {
            report.total = space.map(|s| s.total);
            report.available = space.map(|s| s.available);
            for item in records {
                let eligible = selected_ids.contains(item.id.as_str());
                report.bytes = report.bytes.saturating_add(item.record.bytes);
                if eligible {
                    report.eligible_bytes = report.eligible_bytes.saturating_add(item.record.bytes);
                }
                report.items.push(TrashItem {
                    id: item.id,
                    path: item.record.path,
                    bytes: item.record.bytes,
                    state: item.state.into(),
                    eligible,
                    deleted_at: item.record.deleted_at.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
                });
            }
        }
        Ok(report)
    }
}

pub fn trash(config: &Config, side: TrashSide, action: TrashAction, job: &Job) -> io::Result<TrashReport> {
    job.check()?;
    config.retention.validate()?;
    let pull = side == TrashSide::Local;
    let mut remote = RemoteSync::new(config.clone(), job.clone());
    if pull && matches!(action, TrashAction::Clean { .. }) {
        let vault = Vault::open(&remote, true)?;
        if vault.receiver.stat(&vault.dir)?.is_none() {
            return vault.run(TrashAction::List, 0, false);
        }
    }
    if !pull || matches!(action, TrashAction::Clean { .. } | TrashAction::CleanApproved(_) | TrashAction::Delete(_)) {
        remote.connect().map_err(|err| io::Error::other(err.to_string()))?;
    }
    let vault = Vault::open(&remote, pull)?;
    let _lock = match action {
        TrashAction::List | TrashAction::Status | TrashAction::Clean { dry_run: true } => None,
        _ => Some(vault.lock()?),
    };
    vault.run(action, 0, false)
}

pub(crate) fn quarantine(remote: &RemoteSync, pull: bool, local: &Path, expected: &PathState) -> io::Result<()> {
    let vault = Vault::open(remote, pull)?;
    let _lock = vault.lock()?;
    vault.quarantine(local, expected, || Ok(()))
}

pub(crate) fn quarantine_sync(
    remote: &RemoteSync,
    local: &Path,
    expected: &PathState,
    authorize: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let vault = Vault::open(remote, false)?;
    let _lock = vault.lock()?;
    vault.quarantine(local, expected, authorize)
}

pub(crate) fn heartbeat(remote: &RemoteSync, pull: bool) -> io::Result<()> {
    let config = remote.config();
    if !config.retention.enabled || (!config.transfer_mode && !config.source.reflect_delete) {
        return Ok(());
    }
    let vault = Vault::open(remote, pull)?;
    if vault.receiver.stat(&vault.dir)?.is_none() {
        return Ok(());
    }
    let _lock = vault.lock()?;
    vault.run(TrashAction::Clean { dry_run: false }, 0, true).map(drop)
}

pub(crate) fn ensure_space(
    remote: &RemoteSync,
    pull: bool,
    local: &Path,
    bytes: u64,
    verify: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let config = remote.config();
    if !config.retention.enabled || bytes == 0 {
        return Ok(());
    }
    let parent = local.parent().ok_or_else(|| conflict("file has no parent"))?;
    let Some((space, device)) = disk::capacity(remote, pull, parent)? else { return Ok(()) };
    if config.retention.space_needed(space, bytes)? == 0 {
        return Ok(());
    }
    if !config.transfer_mode && !config.source.reflect_delete {
        return Err(policy::full());
    }
    let vault = Vault::open(remote, pull)?;
    if disk::capacity(remote, pull, &vault.root)?.is_none_or(|(s, id)| id != device || s.total != space.total) {
        return Err(policy::full());
    }
    verify()?;
    let _lock = vault.lock()?;
    vault.run(TrashAction::Clean { dry_run: false }, bytes, true)?;
    let after = vault.receiver.space(parent)?.ok_or_else(policy::full)?;
    if config.retention.space_needed(after, bytes)? != 0 {
        return Err(policy::full());
    }
    Ok(())
}
