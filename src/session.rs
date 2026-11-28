use crate::handoff::{digest, invalid, is_digest, valid_id, Manifest, Operation, Plan};
use crate::{platform, storage};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const VERSION: u32 = 1;
static NEXT_ID: AtomicU64 = AtomicU64::new(0);
const DIRECTORIES: &[&str] = &["requests", "sessions", "manifests", "plans", "progress", "baselines", "cancel", "peers", "locks"];

pub fn now() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() }

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum State {
    Created, NeedsApproval, WaitingForPeer, Connected, Scanning, Transferring, Verifying,
    ReceiverCommitted, Acknowledged, Completed, RetryPending, Conflict, Failed,
    CancelRequested, Cancelled, ShutdownRequested,
}
impl State {
    pub fn label(self) -> &'static str {
        use State::*;
        match self {
            Created => "CREATED", NeedsApproval => "NEEDS_APPROVAL", WaitingForPeer => "WAITING_FOR_PEER",
            Connected => "CONNECTED", Scanning => "SCANNING", Transferring => "TRANSFERRING", Verifying => "VERIFYING",
            ReceiverCommitted => "RECEIVER_COMMITTED", Acknowledged => "ACKNOWLEDGED", Completed => "COMPLETED",
            RetryPending => "RETRY_PENDING", Conflict => "CONFLICT", Failed => "FAILED", CancelRequested => "CANCEL_REQUESTED",
            Cancelled => "CANCELLED", ShutdownRequested => "SHUTDOWN_REQUESTED",
        }
    }
    pub fn terminal(self) -> bool { matches!(self, Self::Completed | Self::Conflict | Self::Failed | Self::Cancelled | Self::ShutdownRequested | Self::NeedsApproval) }
    fn allows(self, next: Self) -> bool {
        use State::*;
        if self == next { return true; }
        match (self, next) {
            (Created, WaitingForPeer | Connected | RetryPending | CancelRequested | Cancelled | Failed) => true,
            (WaitingForPeer | RetryPending, Connected | RetryPending | CancelRequested | Cancelled | Failed) => true,
            (Connected, Scanning | ReceiverCommitted | Acknowledged | Completed | RetryPending | Failed | CancelRequested | Cancelled) => true,
            (Scanning, NeedsApproval | Conflict | Transferring | Verifying | RetryPending | Failed | CancelRequested | Cancelled) => true,
            (Transferring, Verifying | RetryPending | Conflict | Failed | CancelRequested | Cancelled) => true,
            (Verifying, ReceiverCommitted | Acknowledged | RetryPending | Conflict | Failed | CancelRequested | Cancelled) => true,
            (ReceiverCommitted, Acknowledged | Completed | RetryPending | Failed | Conflict | CancelRequested | Cancelled) => true,
            (Acknowledged, Completed | RetryPending | Failed | Cancelled) => true,
            (CancelRequested, Cancelled | Conflict | Failed | Completed) => true,
            (Completed, ShutdownRequested | Conflict | Failed | Cancelled) => true,
            (Failed | Conflict | NeedsApproval, CancelRequested | Cancelled) => true,
            (NeedsApproval, Conflict | Failed) => true,
            _ => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub session_id: String,
    pub attempt: u64,
    pub source: String,
    pub target: String,
    pub profile_fingerprint: String,
    pub parent_baseline_id: Option<String>,
    pub manifest_id: String,
}
impl Binding {
    pub fn validate(&self) -> io::Result<()> {
        if !is_digest(&self.session_id) || self.attempt == 0 || !valid_id(&self.source) || !valid_id(&self.target)
            || self.source == self.target || !is_digest(&self.profile_fingerprint) || !is_digest(&self.manifest_id)
            || self.parent_baseline_id.as_deref().is_some_and(|id| !is_digest(id)) {
            return Err(invalid("invalid completion binding"));
        }
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt { pub binding: Binding, pub committed_at: u64 }
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ack { pub binding: Binding, pub acknowledged_at: u64 }

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub schema_version: u32,
    pub session_id: String,
    pub requester: String,
    pub connector: String,
    pub source: String,
    pub target: String,
    pub peer: String,
    pub profile: String,
    pub created_at: u64,
    pub shutdown_requested: bool,
    pub approve_initial: Option<String>,
    pub wait: bool,
    pub verify_only: bool,
}
impl Request {
    pub fn validate(&self) -> io::Result<()> {
        if self.schema_version != VERSION || !is_digest(&self.session_id)
            || [&self.requester, &self.connector, &self.source, &self.target, &self.peer, &self.profile].into_iter().any(|id| !valid_id(id))
            || self.source == self.target || ![&self.source, &self.target].contains(&&self.requester)
            || ![&self.source, &self.target].contains(&&self.connector)
            || self.approve_initial.as_deref().is_some_and(|id| !is_digest(id)) {
            return Err(invalid("invalid request identity, approval or schema version"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transition { pub at: u64, pub state: State, pub message: String }

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Session {
    pub schema_version: u32,
    pub session_id: String,
    pub attempt: u64,
    pub requester: String,
    pub connector: String,
    pub source: String,
    pub target: String,
    pub peer: String,
    pub profile: String,
    pub profile_fingerprint: Option<String>,
    pub created_at: u64,
    pub state: State,
    pub baseline_id: Option<String>,
    pub source_manifest_id: Option<String>,
    pub target_manifest_id: Option<String>,
    pub plan_id: Option<String>,
    pub next_retry_at: Option<u64>,
    pub last_error: Option<String>,
    pub result_code: Option<u8>,
    pub bytes: u64,
    pub changed: u64,
    pub deleted: u64,
    pub conflicts: u64,
    pub shutdown_requested: bool,
    pub receiver_receipt: Option<Receipt>,
    pub source_ack: Option<Ack>,
    pub shutdown_outcome: Option<String>,
    #[serde(default)]
    pub completion_confirmed: bool,
    pub completion_epoch: Option<String>,
    pub cancel_generation: Option<u64>,
    pub history: Vec<Transition>,
}
impl Session {
    pub fn new(request: &Request) -> io::Result<Self> {
        request.validate()?;
        Ok(Self {
            schema_version: VERSION, session_id: request.session_id.clone(), attempt: 1,
            requester: request.requester.clone(), connector: request.connector.clone(), source: request.source.clone(), target: request.target.clone(),
            peer: request.peer.clone(), profile: request.profile.clone(), profile_fingerprint: None, created_at: request.created_at,
            state: State::Created, baseline_id: None, source_manifest_id: None, target_manifest_id: None, plan_id: None,
            next_retry_at: None, last_error: None, result_code: None, bytes: 0, changed: 0, deleted: 0, conflicts: 0,
            shutdown_requested: request.shutdown_requested, receiver_receipt: None, source_ack: None, shutdown_outcome: None, history: Vec::new(),
            completion_confirmed: false, completion_epoch: None, cancel_generation: None,
        })
    }
    pub fn exit_code(&self) -> u8 {
        self.result_code.unwrap_or(match self.state {
            State::Completed | State::ShutdownRequested => 0,
            State::NeedsApproval | State::Conflict => 3,
            State::Cancelled | State::CancelRequested => 5,
            _ => 1,
        })
    }
    pub fn binding(&self) -> io::Result<Binding> {
        let binding = Binding {
            session_id: self.session_id.clone(), attempt: self.attempt, source: self.source.clone(), target: self.target.clone(),
            profile_fingerprint: self.profile_fingerprint.clone().ok_or_else(|| invalid("session has no profile fingerprint"))?,
            parent_baseline_id: self.baseline_id.clone(), manifest_id: self.source_manifest_id.clone().ok_or_else(|| invalid("session has no Source snapshot"))?,
        };
        binding.validate()?;
        Ok(binding)
    }
    pub fn validate(&self) -> io::Result<()> {
        if self.schema_version != VERSION || !is_digest(&self.session_id) || self.attempt == 0 || self.source == self.target
            || [&self.requester, &self.connector, &self.source, &self.target, &self.peer, &self.profile].into_iter().any(|id| !valid_id(id))
            || ![&self.source, &self.target].contains(&&self.requester) || ![&self.source, &self.target].contains(&&self.connector)
            || [&self.profile_fingerprint, &self.baseline_id, &self.source_manifest_id, &self.target_manifest_id, &self.plan_id, &self.completion_epoch].into_iter().flatten().any(|id| !is_digest(id)) {
            return Err(invalid("invalid session identity or schema version"));
        }
        for binding in self.receiver_receipt.iter().map(|receipt| &receipt.binding).chain(self.source_ack.iter().map(|ack| &ack.binding)) {
            if *binding != self.binding()? { return Err(invalid("receipt belongs to another session/attempt/snapshot")); }
        }
        if matches!(self.state, State::ReceiverCommitted | State::Acknowledged | State::Completed | State::ShutdownRequested) && self.receiver_receipt.is_none() {
            return Err(invalid("committed session has no receiver receipt"));
        }
        if matches!(self.state, State::Acknowledged | State::Completed | State::ShutdownRequested) && self.source_ack.is_none() {
            return Err(invalid("acknowledged session has no Source ack"));
        }
        Ok(())
    }
    pub fn result(&self) -> serde_json::Value {
        serde_json::json!({"session_id":self.session_id,"state":self.state,"source":self.source,"target":self.target,
            "bytes":self.bytes,"changed":self.changed,"deleted":self.deleted,"conflicts":self.conflicts,
            "error":self.last_error,"shutdown":self.shutdown_outcome})
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision { Prepared, Acknowledged, Committed, AbortRequested, Aborted }
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselinePointer { pub session_id: String, pub manifest_id: String }
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActiveCommit { pub binding: Binding, pub decision: Decision, pub receipt: Option<Receipt>, pub source_ack: Option<Ack>, pub abort_code: Option<u8> }
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileRecord { pub schema_version: u32, pub baseline: Option<BaselinePointer>, pub active_commit: Option<ActiveCommit> }
impl Default for ProfileRecord { fn default() -> Self { Self { schema_version: VERSION, baseline: None, active_commit: None } } }
impl ProfileRecord {
    fn validate(&self) -> io::Result<()> {
        if self.schema_version != VERSION { return Err(invalid("unknown profile record version")); }
        if let Some(baseline) = &self.baseline {
            if !is_digest(&baseline.session_id) || !is_digest(&baseline.manifest_id) { return Err(invalid("invalid Baseline pointer")); }
        }
        if let Some(active) = &self.active_commit {
            active.binding.validate()?;
            if active.abort_code.is_some_and(|code| !matches!(code, 3..=5) || !matches!(active.decision, Decision::AbortRequested | Decision::Aborted)) {
                return Err(invalid("invalid terminal abort result"));
            }
            if active.receipt.as_ref().is_some_and(|receipt| receipt.binding != active.binding)
                || active.source_ack.as_ref().is_some_and(|ack| ack.binding != active.binding)
                || (matches!(active.decision, Decision::Acknowledged | Decision::Committed) && (active.receipt.is_none() || active.source_ack.is_none())) {
                return Err(invalid("invalid profile commit decision or receipt"));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Progress {
    pub schema_version: u32, pub session_id: String, pub attempt: u64, pub index: usize,
    pub plan_id: String, pub operation: Operation, pub quarantine: Option<String>, pub applied: bool,
    pub native_path: PathBuf,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerStatus { pub schema_version: u32, pub last_seen: Option<u64>, pub last_error: Option<String>, pub os: Option<String> }
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CancelMarker {
    schema_version: u32, session_id: String, created_at: u64,
    #[serde(default = "first_generation")]
    generation: u64,
}
fn first_generation() -> u64 { 1 }
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Immutable<T> { schema_version: u32, content: T }

pub struct Store { pub root: PathBuf }
pub struct Lock { _file: File }
impl Store {
    pub fn open(root: &Path) -> io::Result<Self> {
        platform::ensure_private_directory(root)?;
        for directory in DIRECTORIES { platform::ensure_private_directory(&root.join(directory))?; }
        Ok(Self { root: root.to_owned() })
    }
    pub fn existing(root: &Path) -> io::Result<Option<Self>> {
        match fs::symlink_metadata(root) {
            Ok(_) => { platform::validate_private_path(root, true)?; Ok(Some(Self { root: root.to_owned() })) }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }
    fn path(&self, namespace: &str, id: &str) -> io::Result<PathBuf> {
        if !DIRECTORIES.contains(&namespace) || !is_digest(id) { return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid state namespace or ID")); }
        Ok(self.root.join(namespace).join(format!("{id}.json")))
    }
    pub fn read<T: DeserializeOwned>(&self, namespace: &str, id: &str) -> io::Result<Option<T>> {
        let path = self.path(namespace, id)?;
        match platform::validate_private_path(&path, false) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        }
        let bytes = fs::read(&path)?;
        serde_json::from_slice(&bytes).map(Some).map_err(|err| invalid(format!("corrupt state {}: {err}", path.display())))
    }
    pub fn write(&self, namespace: &str, id: &str, value: &impl Serialize) -> io::Result<()> {
        let path = self.path(namespace, id)?;
        platform::validate_private_path(path.parent().unwrap(), true)?;
        if path.exists() { platform::validate_private_path(&path, false)?; }
        storage::write_json(&path, value).map_err(Into::into)
    }
    pub fn lock(&self, name: &str) -> io::Result<Lock> {
        if name != "agent" && !is_digest(name) { return Err(invalid("invalid lock name")); }
        let directory = storage::open_directory(&self.root.join("locks"))?;
        platform::validate_private_path(&self.root.join("locks"), true)?;
        let mut options = cap_std::fs::OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        { use cap_std::fs::OpenOptionsExt; options.mode(0o600); }
        let file = storage::open_file_nofollow(&directory, std::ffi::OsStr::new(&format!("{name}.lock")), &options)?.into_std();
        file.try_lock().map_err(|err| match err {
            fs::TryLockError::WouldBlock => io::Error::new(io::ErrorKind::WouldBlock, "BUSY: state lock held"),
            fs::TryLockError::Error(err) => err,
        })?;
        Ok(Lock { _file: file })
    }
    pub fn new_id(&self, device: &str) -> io::Result<String> {
        if !valid_id(device) { return Err(invalid("invalid device ID")); }
        loop {
            let id = digest(&(device, SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos(), std::process::id(), NEXT_ID.fetch_add(1, Ordering::Relaxed)))?;
            let path = self.root.join("requests").join(format!("{id}.reserve"));
            let mut options = fs::OpenOptions::new(); options.write(true).create_new(true);
            #[cfg(unix)]
            { use std::os::unix::fs::OpenOptionsExt; options.mode(0o600); }
            match options.open(&path) {
                Ok(file) => { file.sync_all()?; drop(file); return Ok(id); }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
    }
    pub fn request(&self, id: &str) -> io::Result<Option<Request>> {
        let request: Option<Request> = self.read("requests", id)?;
        if let Some(request) = &request {
            request.validate()?;
            if request.session_id != id { return Err(invalid("request filename and ID differ")); }
        }
        Ok(request)
    }
    pub fn submit(&self, request: &Request) -> io::Result<()> {
        request.validate()?;
        let _lock = self.lock(&digest(&("request", &request.session_id))?)?;
        self.cleanup_temporary("requests", &request.session_id)?;
        if let Some(existing) = self.request(&request.session_id)? {
            if serde_json::to_vec(&existing).map_err(io::Error::other)? != serde_json::to_vec(request).map_err(io::Error::other)? {
                return Err(invalid("session ID reused with another request"));
            }
            return Ok(());
        }
        self.write("requests", &request.session_id, request)
    }
    pub fn session(&self, id: &str) -> io::Result<Option<Session>> {
        let session: Option<Session> = self.read("sessions", id)?;
        if let Some(session) = &session {
            session.validate()?;
            if session.session_id != id { return Err(invalid("session filename/ID mismatch")); }
        }
        Ok(session)
    }
    pub fn save_session(&self, session: &Session) -> io::Result<()> {
        session.validate()?;
        if let Some(old) = self.session(&session.session_id)? {
            if (&old.requester, &old.connector, &old.source, &old.target, &old.peer, &old.profile, old.created_at, old.shutdown_requested)
                != (&session.requester, &session.connector, &session.source, &session.target, &session.peer, &session.profile, session.created_at, session.shutdown_requested)
                || session.attempt < old.attempt || session.attempt > old.attempt + 1
                || (old.completion_confirmed && !session.completion_confirmed && session.attempt == old.attempt)
                || (old.completion_epoch.is_some() && old.completion_epoch != session.completion_epoch && session.attempt == old.attempt)
                || (session.attempt != old.attempt && session.state != State::Scanning) {
                return Err(invalid("impossible session role, attempt or state transition"));
            }
            if session.attempt == old.attempt && !old.state.allows(session.state) {
                let binding = session.binding()?;
                let key = crate::handoff::baseline_key(&session.source, &session.target, &binding.profile_fingerprint)?;
                let profile = self.profile(&key)?;
                if session.state != State::Completed || !profile.active_commit.as_ref().is_some_and(|active| active.decision == Decision::Committed && active.binding == binding) {
                    return Err(invalid("impossible session state transition without an authoritative committed decision"));
                }
            }
        }
        self.write("sessions", &session.session_id, session)
    }
    pub fn transition(&self, session: &mut Session, state: State, error: Option<String>) -> io::Result<()> {
        if session.state == state { session.last_error = error; return self.save_session(session); }
        let mut next = session.clone(); next.state = state; next.last_error = error;
        let message = format!("{} {}→{} {} bytes={} changed={} deleted={} conflicts={}{}", next.session_id, next.source, next.target, state.label(),
            next.bytes, next.changed, next.deleted, next.conflicts, next.last_error.as_ref().map(|err| format!(" cause={err}")).unwrap_or_default());
        next.history.push(Transition { at: now(), state, message: message.clone() });
        self.save_session(&next)?;
        *session = next;
        eprintln!("{message}");
        Ok(())
    }
    pub fn ids(&self, namespace: &str) -> io::Result<Vec<String>> {
        if !DIRECTORIES.contains(&namespace) { return Err(invalid("invalid state namespace")); }
        let directory = self.root.join(namespace);
        match platform::validate_private_path(&directory, true) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(err),
        }
        let mut ids = Vec::new();
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().is_some_and(|extension| extension == "json") {
                let id = path.file_stem().and_then(|id| id.to_str()).filter(|id| is_digest(id)).ok_or_else(|| invalid("invalid state filename"))?;
                ids.push(id.to_owned());
            }
        }
        ids.sort(); Ok(ids)
    }
    pub fn sessions(&self) -> io::Result<Vec<Session>> {
        let mut sessions: BTreeMap<String, Session> = self.ids("sessions")?.into_iter().map(|id| self.session(&id)?.map(|saved| (id, saved)).ok_or_else(|| invalid("session disappeared during status"))).collect::<io::Result<_>>()?;
        for id in self.ids("requests")? {
            if sessions.contains_key(&id) { continue; }
            let request = self.request(&id)?.ok_or_else(|| invalid("request disappeared during status"))?;
            let mut saved = Session::new(&request)?;
            if request.wait { saved.state = State::WaitingForPeer; }
            sessions.insert(id, saved);
        }
        Ok(sessions.into_values().collect())
    }
    pub fn cancel(&self, id: &str) -> io::Result<Session> {
        let mut session = match self.session(id)? {
            Some(saved) => saved,
            None => Session::new(&self.request(id)?.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "unknown session ID"))?)?,
        };
        if session.state == State::ShutdownRequested { return Err(io::Error::new(io::ErrorKind::InvalidInput, "shutdown already requested; cancellation cannot undo it")); }
        if session.state == State::Completed && !session.shutdown_requested {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "transfer is already completed; no shutdown is pending"));
        }
        let _lock = self.lock(&digest(&("cancel", id))?)?;
        self.cleanup_temporary("cancel", id)?;
        if session.state == State::Cancelled { return Ok(session); }
        let generation = self.cancel_generation(id)?.unwrap_or(0).checked_add(1).ok_or_else(|| invalid("cancellation generation exhausted"))?;
        self.write("cancel", id, &CancelMarker { schema_version: VERSION, session_id: id.into(), created_at: now(), generation })?;
        session.state = State::CancelRequested;
        Ok(session)
    }
    pub fn cancelled(&self, id: &str) -> io::Result<bool> { Ok(self.cancel_generation(id)?.is_some()) }
    pub fn cancel_generation(&self, id: &str) -> io::Result<Option<u64>> {
        let marker: Option<CancelMarker> = self.read("cancel", id)?;
        if let Some(marker) = marker {
            if marker.schema_version != VERSION || marker.session_id != id || marker.generation == 0 { return Err(invalid("invalid cancellation marker")); }
            return Ok(Some(marker.generation));
        }
        Ok(None)
    }
    pub fn put_immutable<T: Serialize + DeserializeOwned>(&self, namespace: &str, content: &T) -> io::Result<String> {
        if !matches!(namespace, "manifests" | "plans") { return Err(invalid("not an immutable namespace")); }
        let id = digest(content)?;
        let _lock = self.lock(&digest(&("immutable", namespace, &id))?)?;
        self.cleanup_temporary(namespace, &id)?;
        if let Some(old) = self.read::<Immutable<T>>(namespace, &id)? {
            if old.schema_version != VERSION || digest(&old.content)? != id { return Err(invalid("immutable state digest/version mismatch")); }
        } else {
            self.write(namespace, &id, &Immutable { schema_version: VERSION, content })?;
        }
        Ok(id)
    }
    pub fn immutable<T: Serialize + DeserializeOwned>(&self, namespace: &str, id: &str) -> io::Result<T> {
        let record: Immutable<T> = self.read(namespace, id)?.ok_or_else(|| invalid("missing immutable state"))?;
        if record.schema_version != VERSION || digest(&record.content)? != id { return Err(invalid("immutable state digest/version mismatch")); }
        Ok(record.content)
    }
    pub fn profile(&self, key: &str) -> io::Result<ProfileRecord> {
        let record: ProfileRecord = self.read("baselines", key)?.unwrap_or_default(); record.validate()?; Ok(record)
    }
    pub fn save_profile(&self, key: &str, record: &ProfileRecord) -> io::Result<()> {
        record.validate()?;
        let old = self.profile(key)?;
        let baseline = |record: &ProfileRecord| record.baseline.as_ref().map(|baseline| (baseline.session_id.clone(), baseline.manifest_id.clone()));
        if baseline(&old) != baseline(record) {
            let active = record.active_commit.as_ref().ok_or_else(|| invalid("Baseline change requires a committed decision"))?;
            if active.decision != Decision::Committed || baseline(record) != Some((active.binding.session_id.clone(), active.binding.manifest_id.clone()))
                || active.binding.parent_baseline_id != old.baseline.as_ref().map(|baseline| baseline.session_id.clone()) {
                return Err(invalid("Baseline advance does not match the committed binding"));
            }
        }
        if old.active_commit.as_ref().is_some_and(|active| !matches!(active.decision, Decision::Committed | Decision::Aborted)) && record.active_commit.is_none() {
            return Err(invalid("cannot discard an unresolved commit decision"));
        }
        if let (Some(old), Some(next)) = (&old.active_commit, &record.active_commit) {
            if old.binding == next.binding {
                let permitted = old.decision == next.decision || matches!((old.decision, next.decision),
                    (Decision::Prepared, Decision::Acknowledged | Decision::AbortRequested)
                    | (Decision::Acknowledged, Decision::Committed)
                    | (Decision::AbortRequested, Decision::Aborted));
                if !permitted { return Err(invalid("commit and abort decisions are mutually exclusive")); }
            } else if !matches!(old.decision, Decision::Committed | Decision::Aborted) {
                return Err(invalid("another commit is unresolved"));
            }
        }
        self.write("baselines", key, record)
    }
    pub fn peer(&self, peer: &str, error: Option<String>, os: Option<&str>) -> io::Result<()> {
        if !valid_id(peer) { return Err(invalid("invalid peer ID")); }
        if os.is_some_and(|os| !matches!(os, "linux" | "windows" | "macos")) { return Err(invalid("unsupported peer OS")); }
        let key = digest(&peer)?;
        let _lock = self.lock(&digest(&("peer", peer))?)?; self.cleanup_temporary("peers", &key)?;
        let previous: Option<PeerStatus> = self.read("peers", &key)?;
        if previous.as_ref().is_some_and(|old| old.schema_version != VERSION) { return Err(invalid("unknown peer status version")); }
        let last_seen = if error.is_none() { Some(now()) } else { previous.as_ref().and_then(|old| old.last_seen) };
        let os = os.map(str::to_owned).or_else(|| previous.and_then(|old| old.os));
        self.write("peers", &key, &PeerStatus { schema_version: VERSION, last_seen, last_error: error, os })
    }
    pub fn peer_status(&self, peers: impl Iterator<Item = String>) -> io::Result<BTreeMap<String, PeerStatus>> {
        let mut result = BTreeMap::new();
        for peer in peers {
            if let Some(status) = self.read::<PeerStatus>("peers", &digest(&peer)?)? {
                if status.schema_version != VERSION || status.os.as_deref().is_some_and(|os| !matches!(os, "linux" | "windows" | "macos")) { return Err(invalid("unknown peer status version/OS")); }
                result.insert(peer, status);
            }
        }
        Ok(result)
    }
    fn progress_path(&self, session: &Session, index: usize, create: bool) -> io::Result<PathBuf> {
        session.validate()?;
        let directory = self.root.join("progress").join(&session.session_id);
        let attempt = directory.join(session.attempt.to_string());
        if create {
            platform::ensure_private_directory(&directory)?;
            platform::ensure_private_directory(&attempt)?;
        }
        Ok(attempt.join(format!("{index}.json")))
    }
    fn validate_progress(&self, session: &Session, progress: &Progress, expected: &Operation) -> io::Result<()> {
        if progress.schema_version != VERSION || progress.session_id != session.session_id || progress.attempt != session.attempt
            || session.plan_id.as_ref() != Some(&progress.plan_id) {
            return Err(invalid("progress belongs to another session/attempt/plan"));
        }
        if &progress.operation != expected {
            return Err(invalid("progress operation differs from immutable plan"));
        }
        let normalized = progress.native_path.components().map(|component| match component {
            std::path::Component::Normal(name) => name.to_str().map(|name| unicode_normalization::UnicodeNormalization::nfc(name).collect::<String>()).ok_or_else(|| invalid("non-UTF8 journal path")),
            _ => Err(invalid("journal path is not relative")),
        }).collect::<io::Result<Vec<_>>>()?.join("/");
        if normalized != progress.operation.path { return Err(invalid("journal native path differs from approved wire path")); }
        if let Some(name) = &progress.quarantine { storage::validate_component(std::ffi::OsStr::new(name))?; }
        Ok(())
    }
    // The transaction supplies an operation from its once-digest-verified Plan, not a whole-Plan reload per record.
    pub fn save_progress(&self, session: &Session, progress: &Progress, expected: &Operation) -> io::Result<()> {
        self.validate_progress(session, progress, expected)?;
        let path = self.progress_path(session, progress.index, true)?;
        Self::cleanup_file(&path.with_extension("tmp"))?;
        storage::write_json(&path, progress).map_err(Into::into)
    }
    pub fn progress(&self, session: &Session, index: usize, expected: &Operation) -> io::Result<Option<Progress>> {
        let path = self.progress_path(session, index, false)?;
        match platform::validate_private_path(&path, false) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        }
        let progress: Progress = serde_json::from_slice(&fs::read(path)?).map_err(io::Error::other)?;
        if progress.index != index { return Err(invalid("progress filename/index mismatch")); }
        self.validate_progress(session, &progress, expected)?;
        Ok(Some(progress))
    }
    /// Caller holds the matching profile/session lock; immutable objects use their own lock.
    pub fn cleanup_temporary(&self, namespace: &str, id: &str) -> io::Result<()> {
        Self::cleanup_file(&self.path(namespace, id)?.with_extension("tmp"))
    }
    fn cleanup_file(path: &Path) -> io::Result<()> {
        match platform::validate_private_path(path, false) {
            Ok(()) => fs::remove_file(path),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        }
    }
}

pub fn validate_saved_plan(plan: &Plan, manifest: &Manifest) -> io::Result<()> {
    if &plan.expected_manifest != manifest { return Err(invalid("plan/snapshot binding mismatch")); }
    crate::handoff::validate_manifest(manifest, cfg!(windows))
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!("filedrust-session-{}-{}", std::process::id(), NEXT_ID.fetch_add(1, Ordering::Relaxed)));
            fs::create_dir(&root).unwrap(); Self(fs::canonicalize(root).unwrap())
        }
        fn store(&self) -> Store { Store::open(&self.0.join("state")).unwrap() }
    }
    impl Drop for Fixture { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }
    fn request(store: &Store) -> Request {
        Request { schema_version: 1, session_id: store.new_id("a").unwrap(), requester: "a".into(), connector: "a".into(),
            source: "a".into(), target: "b".into(), peer: "b".into(), profile: "dev".into(), created_at: now(), shutdown_requested: true,
            approve_initial: None, wait: true, verify_only: false }
    }
    #[test]
    fn durable_roles_attempt_and_cancel_survive_reopen() {
        let fixture = Fixture::new(); let store = fixture.store(); let request = request(&store);
        store.submit(&request).unwrap(); let mut session = Session::new(&request).unwrap(); store.save_session(&session).unwrap();
        store.transition(&mut session, State::WaitingForPeer, None).unwrap();
        assert_eq!(session.history.len(), 1); store.transition(&mut session, State::WaitingForPeer, None).unwrap(); assert_eq!(session.history.len(), 1);
        let store = fixture.store(); let saved = store.session(&request.session_id).unwrap().unwrap();
        assert_eq!((&*saved.source, &*saved.target, saved.attempt), ("a", "b", 1));
        assert_eq!(store.cancel(&saved.session_id).unwrap().state, State::CancelRequested);
        store.transition(&mut session, State::Connected, None).unwrap();
        assert!(fixture.store().cancelled(&session.session_id).unwrap());
        let mut changed = session.clone(); changed.source = "b".into(); changed.target = "a".into();
        assert!(store.save_session(&changed).is_err());
    }
    #[test]
    fn invalid_ids_corruption_versions_and_locks_fail_closed() {
        let fixture = Fixture::new(); let store = fixture.store(); let request = request(&store);
        let session = Session::new(&request).unwrap(); store.save_session(&session).unwrap();
        assert!(store.cancel("../outside").is_err()); assert!(store.cancel(&"0".repeat(64)).is_err()); assert!(store.ids("cancel").unwrap().is_empty());
        let lock = store.lock("agent").unwrap(); assert!(store.lock("agent").is_err()); drop(lock); store.lock("agent").unwrap();
        let path = store.path("sessions", &session.session_id).unwrap();
        fs::write(&path, b"broken").unwrap(); assert!(store.session(&session.session_id).is_err());
        let mut bad = session.clone(); bad.schema_version = 99; storage::write_json(&path, &bad).unwrap();
        assert!(store.session(&session.session_id).is_err());
    }
    #[test]
    fn immutable_digests_and_commit_abort_decisions_are_bound() {
        let fixture = Fixture::new(); let store = fixture.store(); let request = request(&store);
        let manifest: Manifest = BTreeMap::from([("work".into(), BTreeMap::new())]);
        let manifest_id = store.put_immutable("manifests", &manifest).unwrap();
        assert_eq!(store.immutable::<Manifest>("manifests", &manifest_id).unwrap(), manifest);
        let mut session = Session::new(&request).unwrap(); session.profile_fingerprint = Some("1".repeat(64)); session.source_manifest_id = Some(manifest_id.clone());
        let binding = session.binding().unwrap(); let key = "2".repeat(64);
        let mut record = ProfileRecord { active_commit: Some(ActiveCommit { binding: binding.clone(), decision: Decision::Prepared,
            receipt: Some(Receipt { binding: binding.clone(), committed_at: now() }), source_ack: None, abort_code: None }), ..Default::default() };
        store.save_profile(&key, &record).unwrap();
        record.active_commit.as_mut().unwrap().decision = Decision::AbortRequested; store.save_profile(&key, &record).unwrap();
        record.active_commit.as_mut().unwrap().decision = Decision::Acknowledged;
        record.active_commit.as_mut().unwrap().source_ack = Some(Ack { binding, acknowledged_at: now() });
        assert!(store.save_profile(&key, &record).is_err()); assert!(store.profile(&key).unwrap().baseline.is_none());
        let mut bad = manifest.clone(); bad.insert("different".into(), BTreeMap::new());
        let path = store.path("manifests", &manifest_id).unwrap(); storage::write_json(&path, &Immutable { schema_version: 1, content: bad }).unwrap();
        assert!(store.immutable::<Manifest>("manifests", &manifest_id).is_err());
    }
    #[test]
    fn progress_is_bound_to_the_immutable_plan_and_attempt() {
        let fixture = Fixture::new(); let store = fixture.store();
        let mut session = Session::new(&request(&store)).unwrap();
        let operation = Operation { kind: crate::handoff::OperationKind::CreateDir, mapping: "work".into(), path: "empty".into(),
            expected_old: None, new: Some(crate::handoff::Entry { kind: crate::handoff::EntryKind::Directory, size: 0, sha256: None, unix_mode: None }) };
        let plan = Plan { operations: vec![operation.clone()], conflicts: Vec::new(), expected_manifest: BTreeMap::new(), approval_digest: "0".repeat(64) };
        let plan_id = store.put_immutable("plans", &plan).unwrap(); session.plan_id = Some(plan_id.clone());
        let mut progress = Progress { schema_version: 1, session_id: session.session_id.clone(), attempt: 1, index: 0, plan_id, operation, quarantine: None, applied: false, native_path: "empty".into() };
        store.save_progress(&session, &progress, &plan.operations[0]).unwrap();
        assert!(!fixture.store().progress(&session, 0, &plan.operations[0]).unwrap().unwrap().applied);
        progress.attempt = 2; assert!(store.save_progress(&session, &progress, &plan.operations[0]).is_err());
        progress.attempt = 1; progress.operation.path = "different".into(); assert!(store.save_progress(&session, &progress, &plan.operations[0]).is_err());
        assert_eq!(store.progress(&session, 0, &plan.operations[0]).unwrap().unwrap().operation.path, "empty");
    }
    #[cfg(unix)]
    #[test]
    fn private_state_rejects_links_and_exposed_permissions() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let fixture = Fixture::new(); let store = fixture.store();
        assert_eq!(fs::metadata(&store.root).unwrap().permissions().mode() & 0o777, 0o700);
        fs::set_permissions(&store.root, fs::Permissions::from_mode(0o777)).unwrap(); assert!(Store::open(&store.root).is_err());
        symlink(&store.root, fixture.0.join("alias")).unwrap(); assert!(Store::open(&fixture.0.join("alias")).is_err());
    }
}
