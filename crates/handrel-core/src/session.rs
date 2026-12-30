use crate::handoff::{failure, is_digest, validate_snapshot, Operation, Snapshot};
use crate::{platform, storage};
use serde::{Deserialize, Serialize};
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
}

impl Transfer {
    pub fn expected_target(&self) -> Snapshot {
        let mut expected = self.original_target.clone();
        for operation in &self.operations[..self.cursor] { operation.apply(&mut expected); }
        expected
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

pub(crate) struct Store {
    path: PathBuf,
    _lock: File,
}

impl Store {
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
        let record = match platform::validate_private_path(&path, false) {
            Ok(()) => serde_json::from_slice::<Record>(&fs::read(&path)?).map_err(|error| failure(2, format!("corrupt transfer journal {}: {error}", path.display())))?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Record { version: 1, scope: scope.into(), ..Record::default() },
            Err(error) => return Err(error),
        };
        if record.version != 1 || record.scope != scope { return Err(failure(2, "transfer journal schema/scope mismatch")); }
        if record.shutdown.as_deref().is_some_and(|outcome| !matches!(outcome, "UNKNOWN" | "REQUESTED"))
            || record.shutdown.is_some() != record.shutdown_snapshot.is_some()
            || record.shutdown_snapshot.as_deref().is_some_and(|snapshot| !is_digest(snapshot)) {
            return Err(failure(2, "invalid durable shutdown fence"));
        }
        if let Some(baseline) = &record.baseline { validate_snapshot(baseline)?; }
        if let Some(active) = &record.active {
            validate_snapshot(&active.source)?;
            validate_snapshot(&active.original_target)?;
            if !is_digest(&active.staging_id) { return Err(failure(2, "invalid staging ownership identity")); }
            if active.cursor > active.operations.len() || (active.pending && active.cursor == active.operations.len()) {
                return Err(failure(2, "invalid transfer progress cursor"));
            }
            let mut expected = active.original_target.clone();
            for operation in &active.operations {
                operation.validate()?;
                if expected.get(&operation.path) != operation.old.as_ref() { return Err(failure(2, "journal operation expected-old mismatch")); }
                operation.apply(&mut expected);
            }
            validate_snapshot(&expected)?;
        }
        Ok((Self { path, _lock: lock }, record))
    }

    pub fn save(&self, record: &Record) -> io::Result<()> {
        if self.path.exists() { platform::validate_private_path(&self.path, false)?; }
        // Unique staging leaves interrupted partial writes inert instead of mistaking them for progress.
        let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(io::Error::other)?.as_nanos();
        let staged = self.path.with_file_name(format!(".direct-{}-{nonce}.json", std::process::id()));
        storage::write_json(&staged, record).map_err(io::Error::from)?;
        storage::publish_file(&staged, &self.path).map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::PathState;
    use crate::handoff::digest;

    #[test]
    fn reopen_ignores_incomplete_staging_and_retains_the_published_baseline() {
        let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let temp = std::env::temp_dir().canonicalize().expect("resolve temporary directory");
        let root = temp.join(format!("handrel-direct-journal-{}-{nonce}", std::process::id()));
        let key = digest(&"journal test").unwrap();
        let (store, mut record) = Store::open(&root, &key).unwrap();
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
            cursor: 0, pending: false, shutdown_requested: false, staging_id: digest(&"test stage").unwrap() }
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
