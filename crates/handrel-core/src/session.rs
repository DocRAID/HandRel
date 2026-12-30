use crate::handoff::{digest, failure, is_digest, validate_path, validate_snapshot, Operation, Snapshot};
use crate::{platform, storage};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Transfer {
    pub pull: bool,
    pub source: Snapshot,
    pub original_target: Snapshot,
    pub operations: Vec<Operation>,
    pub cursor: usize,
    pub pending: bool,
    pub shutdown_requested: bool,
    pub staging_id: String,
    // Only paths actually published and subsequently verified by a replan.
    // Never promote the rest of original_target to the previous baseline.
    #[serde(default)]
    pub published: BTreeSet<String>,
    #[serde(default)]
    pub approval_required: bool,
}

impl Transfer {
    pub fn expected_target(&self) -> Snapshot {
        let mut expected = self.original_target.clone();
        for operation in &self.operations[..self.cursor] { operation.apply(&mut expected); }
        expected
    }

    pub fn planning_baseline(&self, baseline: &Snapshot) -> Snapshot {
        let mut effective = baseline.clone();
        for path in &self.published {
            match self.original_target.get(path) {
                Some(state) => { effective.insert(path.clone(), state.clone()); }
                None => { effective.remove(path); }
            }
        }
        for operation in &self.operations[..self.cursor] { operation.apply(&mut effective); }
        effective
    }

    pub fn reconcile(&mut self, target: &Snapshot) -> io::Result<()> {
        let expected = self.expected_target();
        if target == &expected { return Ok(()); }
        if self.pending {
            let mut published = expected;
            self.operations[self.cursor].apply(&mut published);
            if target == &published {
                self.cursor += 1;
                self.pending = false;
                return Ok(());
            }
        }
        Err(failure(3, "destination changed outside the durable transfer journal; independent edits were preserved"))
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    pub version: u32,
    pub scope: String,
    pub baseline: Option<Snapshot>,
    pub active: Option<Transfer>,
    pub shutdown: Option<String>,
    pub shutdown_snapshot: Option<String>,
}

const VERSION: u32 = 2;

// The scope JSON is the atomic commit point. While active it is immutable;
// its digest selects exactly one sidecar, including after a crashed replan.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Progress {
    cursor: usize,
    pending: bool,
    approval_required: bool,
    checksum: String,
}

impl Progress {
    fn checksum(&self, plan: &str) -> io::Result<String> {
        digest(&(VERSION, plan, self.cursor, self.pending, self.approval_required))
    }

    fn restore(self, active: &mut Transfer, plan: &str) -> io::Result<()> {
        if self.checksum != self.checksum(plan)?
            || self.cursor < active.cursor
            || (self.cursor == active.cursor && active.pending && !self.pending)
            || (self.approval_required && !active.approval_required)
        {
            return Err(failure(2, "corrupt or unrelated transfer progress"));
        }
        active.cursor = self.cursor;
        active.pending = self.pending;
        active.approval_required = self.approval_required;
        Ok(())
    }
}

pub(crate) struct Store {
    path: PathBuf,
    plan: Option<String>,
    _lock: File,
}

fn read_private<T: serde::de::DeserializeOwned>(path: &Path) -> io::Result<T> {
    platform::validate_private_path(path, false)?;
    let parent = storage::open_directory(path.parent().unwrap())?;
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true);
    let file = storage::open_file_nofollow(&parent, path.file_name().unwrap(), &options)?;
    serde_json::from_reader(io::BufReader::new(file))
        .map_err(|error| failure(2, format!("corrupt transfer journal {}: {error}", path.display())))
}

fn publish(path: &Path, value: &impl Serialize) -> io::Result<()> {
    match platform::validate_private_path(path, false) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    // A killed writer cannot block the next save with a stale fixed-name .tmp.
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(io::Error::other)?.as_nanos();
    let staged = path.with_file_name(format!(".direct-{}-{nonce}.json", std::process::id()));
    storage::write_json(&staged, value).map_err(io::Error::from)?;
    storage::publish_file(&staged, path).map_err(Into::into)
}

fn progress_path(path: &Path, plan: &str) -> PathBuf {
    path.with_file_name(format!("{plan}.progress.json"))
}

fn write_progress(path: &Path, plan: &str, active: &Transfer) -> io::Result<()> {
    let mut progress = Progress {
        cursor: active.cursor, pending: active.pending, approval_required: active.approval_required,
        checksum: String::new(),
    };
    progress.checksum = progress.checksum(plan)?;
    publish(&progress_path(path, plan), &progress)
}

// Never retry a journal error in --wait using the possibly ahead-of-disk
// in-memory cursor. Reopening under the lock resolves uncertain publication.
fn journal_error(error: io::Error) -> io::Error {
    failure(1, format!("cannot durably save transfer journal; reopen the session: {error}"))
}

impl Store {
    pub fn inspect(root: &Path, scope: &str) -> io::Result<Record> {
        if !is_digest(scope) { return Err(failure(2, "invalid transfer scope digest")); }
        match platform::validate_private_path(root, true) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Record::default()),
            Err(error) => return Err(error),
        }
        // No lock, writes, directory creation, or migration for status. A
        // concurrent plan replacement may invalidate the sidecar; fail closed.
        Self::load(&root.join(format!("{scope}.json")), scope).map(|(record, _)| record)
    }
    pub fn open(root: &Path, scope: &str) -> io::Result<(Self, Record)> {
        if !is_digest(scope) { return Err(failure(2, "invalid transfer scope digest")); }
        platform::ensure_private_directory(root)?;
        let directory = storage::open_directory(root)?;
        let mut options = cap_std::fs::OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        { use cap_std::fs::OpenOptionsExt; options.mode(0o600); }
        let lock = storage::open_file_nofollow(&directory, std::ffi::OsStr::new(&format!("{scope}.lock")), &options)?.into_std();
        lock.try_lock().map_err(|error| failure(2, format!("another foreground transfer owns this scope: {error}")))?;
        let path = root.join(format!("{scope}.json"));
        let (mut record, plan) = Self::load(&path, scope)?;
        let mut store = Self { path, plan, _lock: lock };
        if record.version == 1 {
            record.version = VERSION;
            store.save(&record)?;
        }
        Ok((store, record))
    }

    fn load(path: &Path, scope: &str) -> io::Result<(Record, Option<String>)> {
        let mut record: Record = match read_private(path) {
            Ok(record) => record,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Record { version: VERSION, scope: scope.into(), ..Record::default() },
            Err(error) => return Err(error),
        };
        if !matches!(record.version, 1 | VERSION) || record.scope != scope { return Err(failure(2, "transfer journal schema/scope mismatch")); }
        if record.shutdown.as_deref().is_some_and(|outcome| !matches!(outcome, "UNKNOWN" | "REQUESTED"))
            || record.shutdown.is_some() != record.shutdown_snapshot.is_some()
            || record.shutdown_snapshot.as_deref().is_some_and(|snapshot| !is_digest(snapshot)) {
            return Err(failure(2, "invalid durable shutdown fence"));
        }
        if let Some(baseline) = &record.baseline { validate_snapshot(baseline)?; }
        let mut plan = None;
        if record.version == VERSION && record.active.is_some() {
            let hash = digest(&record)?;
            let progress: Progress = read_private(&progress_path(path, &hash))
                .map_err(|error| failure(2, format!("cannot recover progress for this transfer plan: {error}")))?;
            progress.restore(record.active.as_mut().unwrap(), &hash)?;
            plan = Some(hash);
        }
        if let Some(active) = &record.active {
            validate_snapshot(&active.source)?;
            validate_snapshot(&active.original_target)?;
            if !is_digest(&active.staging_id) { return Err(failure(2, "invalid staging ownership identity")); }
            if active.cursor > active.operations.len() || (active.pending && active.cursor == active.operations.len()) {
                return Err(failure(2, "invalid transfer progress cursor"));
            }
            if (active.approval_required && (record.baseline.is_some() || active.cursor != 0 || active.pending))
                || (!active.published.is_empty() && (record.version == 1 || record.baseline.is_none()))
            {
                return Err(failure(2, "invalid transfer authorization state"));
            }
            for path in &active.published { validate_path(path)?; }
            let mut expected = active.original_target.clone();
            for operation in &active.operations {
                operation.validate()?;
                if expected.get(&operation.path) != operation.old.as_ref()
                    || active.source.get(&operation.path) != operation.new.as_ref()
                {
                    return Err(failure(2, "journal operation does not match saved snapshots"));
                }
                if let Some(baseline) = &record.baseline {
                    if !active.published.contains(&operation.path) && baseline.get(&operation.path) != operation.old.as_ref() {
                        return Err(failure(2, "journal operation targets an independent change"));
                    }
                } else if operation.new.is_none() {
                    return Err(failure(2, "initial transfer cannot delete receiver data"));
                }
                operation.apply(&mut expected);
            }
            validate_snapshot(&expected)?;
        }
        Ok((record, plan))
    }

    /// Commit an entire plan, completed baseline, or shutdown fence. The new
    /// progress must be durable before publishing the plan that refers to it.
    pub fn save(&mut self, record: &Record) -> io::Result<()> {
        let plan = if let Some(active) = &record.active {
            let hash = digest(record)?;
            write_progress(&self.path, &hash, active).map_err(journal_error)?;
            Some(hash)
        } else { None };
        publish(&self.path, record).map_err(journal_error)?;
        if let Some(previous) = self.plan.take().filter(|previous| Some(previous) != plan.as_ref()) {
            let path = progress_path(&self.path, &previous);
            if let Err(error) = fs::remove_file(&path) {
                log::warn!("cannot remove retired progress file {}: {error}", path.display());
            }
        }
        self.plan = plan;
        Ok(())
    }

    pub fn save_progress(&self, active: &Transfer) -> io::Result<()> {
        let plan = self.plan.as_deref().ok_or_else(|| failure(2, "no durable transfer plan"))?;
        write_progress(&self.path, plan, active).map_err(journal_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::PathState;

    #[test]
    fn reopen_ignores_incomplete_staging_and_retains_the_published_baseline() {
        let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let temp = std::env::temp_dir().canonicalize().expect("resolve temporary directory");
        let root = temp.join(format!("handrel-direct-journal-{}-{nonce}", std::process::id()));
        let key = digest(&"journal test").unwrap();
        let (mut store, mut record) = Store::open(&root, &key).unwrap();
        record.baseline = Some(Snapshot::from([("x".into(), file("verified"))]));
        store.save(&record).unwrap();
        assert!(Store::open(&root, &key).is_err());
        fs::write(root.join(".direct-interrupted.tmp"), b"{\"partial").unwrap();
        drop(store);
        let (store, reopened) = Store::open(&root, &key).unwrap();
        assert_eq!(reopened.baseline, record.baseline);
        assert_eq!(fs::read(root.join(".direct-interrupted.tmp")).unwrap(), b"{\"partial");
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }

    fn file(value: &str) -> PathState { PathState::File(digest(&value).unwrap()) }
    fn transfer() -> Transfer {
        Transfer { pull: false, source: Snapshot::from([("x".into(), file("new"))]),
            original_target: Snapshot::from([("x".into(), file("old"))]),
            operations: vec![Operation { path: "x".into(), old: Some(file("old")), new: Some(file("new")) }],
            cursor: 0, pending: false, shutdown_requested: false, staging_id: digest(&"test stage").unwrap(),
            published: BTreeSet::new(), approval_required: false }
    }

    #[test]
    fn legacy_pending_publication_migrates_and_recovers_without_rewriting_the_plan() {
        let key = digest(&"migration").unwrap();
        let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!("handrel-migrate-{}-{nonce}", std::process::id()));
        platform::ensure_private_directory(&root).unwrap();
        let path = root.join(format!("{key}.json"));
        // Real v1 shape: the cursor, pending publication, and shutdown fence
        // all lived in one file; neither replan field existed.
        let mut active = transfer();
        active.pending = true;
        let mut legacy = serde_json::to_value(&active).unwrap();
        let fields = legacy.as_object_mut().unwrap();
        fields.remove("published");
        fields.remove("approval_required");
        let fence = digest(&"shutdown").unwrap();
        storage::write_json(&path, &serde_json::json!({
            "version": 1, "scope": key, "baseline": active.original_target, "active": legacy,
            "shutdown": "UNKNOWN", "shutdown_snapshot": fence,
        })).unwrap();
        let (store, mut record) = Store::open(&root, &key).unwrap();
        let plan = fs::read(&path).unwrap();
        let session = record.active.as_mut().unwrap();
        session.reconcile(&active.source).unwrap();
        store.save_progress(session).unwrap();
        assert_eq!(fs::read(&path).unwrap(), plan);
        drop(store);
        let (mut store, mut record) = Store::open(&root, &key).unwrap();
        assert_eq!(record.active.as_ref().unwrap().cursor, 1);
        assert!(!record.active.as_ref().unwrap().pending);
        assert_eq!(record.shutdown_snapshot.as_ref(), Some(&fence));
        assert_eq!(record.baseline.as_ref(), Some(&active.original_target));
        record.active = None;
        store.save(&record).unwrap();
        drop(store);
        let idle = Store::inspect(&root, &key).unwrap();
        assert!(idle.active.is_none());
        assert_eq!(idle.shutdown.as_deref(), Some("UNKNOWN"));
        assert_eq!(idle.baseline.as_ref(), Some(&active.original_target));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn wrong_or_missing_progress_never_resets_an_interrupted_plan() {
        let key = digest(&"replan progress").unwrap();
        let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!("handrel-stale-{}-{nonce}", std::process::id()));
        let (mut store, mut record) = Store::open(&root, &key).unwrap();
        record.active = Some(transfer());
        store.save(&record).unwrap();
        let previous = fs::read(progress_path(&store.path, store.plan.as_ref().unwrap())).unwrap();
        let active = record.active.as_mut().unwrap();
        active.staging_id = digest(&"replacement").unwrap();
        active.approval_required = true;
        store.save(&record).unwrap();
        let path = progress_path(&store.path, store.plan.as_ref().unwrap());
        drop(store);
        fs::write(&path, previous).unwrap();
        assert!(Store::open(&root, &key).is_err());
        fs::remove_file(path).unwrap();
        assert!(Store::open(&root, &key).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn only_a_durably_pending_publication_can_be_reconciled() {
        let mut active = transfer();
        let published = active.source.clone();
        assert!(active.reconcile(&published).is_err());
        active.pending = true;
        active.reconcile(&published).unwrap();
        assert_eq!(active.cursor, 1);
        assert!(!active.pending);
        assert!(active.reconcile(&Snapshot::from([("x".into(), file("external"))])).is_err());
        assert!(active.reconcile(&Snapshot::from([("x".into(), file("new")), ("untracked".into(), file("other"))])).is_err());
    }

    #[test]
    fn pending_unpublished_operation_keeps_its_old_precondition() {
        let mut active = transfer();
        active.pending = true;
        active.reconcile(&active.original_target.clone()).unwrap();
        assert_eq!(active.cursor, 0);
        assert!(active.pending);
    }
}
