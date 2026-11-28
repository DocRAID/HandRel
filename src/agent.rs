use crate::configure::{HandoffConfig, ProfileConfig, SshAuthentication};
use crate::handoff::{self, invalid, Scan};
use crate::protocol::{self, Body, Envelope, Hello, ProfileHello, Rpc};
use crate::session::{self, Store};
use crate::{ssh, storage};
use cap_std::fs::{Dir, File, OpenOptions};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path};
use std::time::{Duration, Instant};

const AGENT_COMMAND: &str = "fileDRust-agent-v1";

pub struct Negotiated { pub peer: Hello, pub fingerprints: BTreeMap<String, String>, pub unix_mode: bool }
pub fn hello(config: &HandoffConfig, peer: &str) -> io::Result<Hello> {
    let endpoint = config.peers.get(peer).ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "unregistered bound peer"))?;
    let profiles = config.profiles.iter().filter(|(_, profile)| profile.peer == peer).map(|(name, profile)| {
        (name.clone(), ProfileHello { peer: profile.peer.clone(),
            roots: profile.paths.iter().map(|path| (path.id.clone(), path.local_path.clone())).collect(),
            remote_paths: profile.paths.iter().map(|path| (path.id.clone(), path.remote_path.clone())).collect(),
            exclude: profile.exclude.clone(), conflict_policy: profile.conflict_policy.clone(), delete_policy: profile.delete_policy })
    }).collect();
    Ok(Hello { device: config.device.name.clone(), connect: endpoint.connect, os: std::env::consts::OS.into(), unix_mode: cfg!(unix), profiles })
}

pub fn validate_hello(config: &HandoffConfig, config_path: &Path, bound_peer: &str, remote: Hello) -> io::Result<Negotiated> {
    let endpoint = config.peers.get(bound_peer).ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "unregistered bound peer"))?;
    if remote.device != bound_peer || remote.connect == endpoint.connect || !matches!(remote.os.as_str(), "linux" | "macos" | "windows")
        || (remote.os == "windows" && remote.unix_mode) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "bound peer/device/Connector/capability mismatch"));
    }
    let local = hello(config, bound_peer)?;
    if local.profiles.is_empty() || local.profiles.keys().ne(remote.profiles.keys()) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "peer has no reciprocal authorized profiles"));
    }
    let base = std::fs::canonicalize(config_path.parent().ok_or_else(|| invalid("configuration has no parent"))?)?;
    let mut fingerprints = BTreeMap::new();
    for (name, profile) in &local.profiles {
        let other = &remote.profiles[name];
        if other.peer != config.device.name || profile.roots.keys().ne(other.roots.keys()) || profile.roots.keys().ne(other.remote_paths.keys())
            || profile.conflict_policy != other.conflict_policy || profile.delete_policy != other.delete_policy
            || profile.exclude.iter().collect::<BTreeSet<_>>() != other.exclude.iter().collect::<BTreeSet<_>>() {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "profile identity, mapping IDs or policies differ"));
        }
        for (id, root) in &profile.roots {
            let declared = crate::configure::resolve_local_path(&base, Path::new(&other.remote_paths[id]), true)?;
            if &declared != root { return Err(io::Error::new(io::ErrorKind::PermissionDenied, "peer remote_path does not match the approved local mapping")); }
        }
        fingerprints.insert(name.clone(), config.profile_fingerprint(name, &other.roots)?);
    }
    let unix_mode = local.unix_mode && remote.unix_mode;
    Ok(Negotiated { peer: remote, fingerprints, unix_mode })
}

pub struct SshStream { pub session: ssh2::Session, channel: ssh2::Channel }
impl SshStream {
    fn drain(&mut self) -> io::Result<()> {
        let mut buffer = [0; 4096];
        for _ in 0..16 {
            match self.channel.stderr().read(&mut buffer) {
                Ok(0) => break,
                Ok(length) => io::stderr().write_all(&buffer[..length])?,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) => return Err(err),
            }
        }
        match self.session.keepalive_send() {
            Ok(_) => Ok(()),
            Err(err) if err.code() == ssh2::ErrorCode::Session(-37) => Ok(()),
            Err(err) => Err(io::Error::other(err.to_string())),
        }
    }
    fn wait(&mut self, deadline: Instant) -> io::Result<()> {
        self.drain()?;
        if Instant::now() >= deadline { return Err(io::Error::new(io::ErrorKind::TimedOut, "SSH Agent protocol deadline exceeded")); }
        std::thread::sleep(Duration::from_millis(5)); Ok(())
    }
}
impl Read for SshStream {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop { match self.channel.read(bytes) {
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => self.wait(deadline)?,
            result => return result,
        } }
    }
}
impl Write for SshStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop { match self.channel.write(bytes) {
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => self.wait(deadline)?,
            result => return result,
        } }
    }
    fn flush(&mut self) -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop { match self.channel.flush() {
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => self.wait(deadline)?,
            result => return result,
        } }
    }
}
pub fn connect_peer(config: &HandoffConfig, peer: &str) -> Result<Rpc<SshStream>, ssh::ConnectError> {
    let endpoint = config.peers.get(peer).filter(|peer| peer.connect)
        .ok_or_else(|| ssh::configuration_error("this device is not the configured Connector"))?;
    let host = endpoint.host.as_deref().ok_or_else(|| ssh::configuration_error("missing peer host"))?;
    let user = endpoint.user.as_deref().ok_or_else(|| ssh::configuration_error("missing peer user"))?;
    let key = endpoint.ssh_key.as_deref().ok_or_else(|| ssh::configuration_error("missing peer key"))?;
    let known_hosts = endpoint.known_hosts.as_deref().ok_or_else(|| ssh::configuration_error("missing known_hosts"))?;
    let session = ssh::connect(ssh::SshEndpoint { host, port: endpoint.port, user,
        authentication: SshAuthentication::PrivateKey(key.into()), known_hosts })?;
    let mut channel = session.channel_session().map_err(ssh::protocol_error)?;
    channel.exec(AGENT_COMMAND).map_err(ssh::protocol_error)?;
    session.set_blocking(false);
    Ok(Rpc::new(SshStream { session, channel }))
}

pub struct StdioStream;
impl Read for StdioStream { fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> { io::stdin().read(bytes) } }
impl Write for StdioStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> { io::stdout().write(bytes) }
    fn flush(&mut self) -> io::Result<()> { io::stdout().flush() }
}

pub fn serve<S: Read + Write>(
    stream: &mut S, config: &HandoffConfig, config_path: &Path, bound_peer: &str, store: &Store,
    mut handler: impl FnMut(&Envelope, &Negotiated, &mut Vec<u8>) -> io::Result<Body>,
) -> io::Result<()> {
    if config.peers.get(bound_peer).is_none_or(|peer| peer.connect) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "forced-command peer is not a configured listener relationship"));
    }
    match store.lock("agent") {
        Ok(_) => return Err(io::Error::new(io::ErrorKind::NotConnected, "AgentUnavailable: start agent run on this PC")),
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
        Err(err) => return Err(err),
    }
    let mut next_sequence = 1u64; let mut negotiated = None; let mut binding = None;
    let mut buffer = Vec::with_capacity(protocol::MAX_CHUNK);
    loop {
        let request = protocol::read_control(stream)?;
        if request.request_seq != next_sequence { return Err(invalid("replayed or out-of-order request")); }
        next_sequence = next_sequence.checked_add(1).ok_or_else(|| invalid("sequence exhausted"))?;
        let response = match &request.body {
            Body::Hello { hello: remote } if negotiated.is_none() && request.session_id.is_none() => {
                negotiated = Some(validate_hello(config, config_path, bound_peer, remote.clone())?);
                store.peer(bound_peer, None, Some(&remote.os))?;
                Body::Hello { hello: hello(config, bound_peer)? }
            }
            _ => {
                let negotiated = negotiated.as_ref().ok_or_else(|| invalid("Hello is required before requests"))?;
                if request.body.unbound() {
                    if !matches!(request.body, Body::Poll {}) || request.session_id.is_some() { return Err(invalid("invalid unbound request")); }
                } else {
                    let id = request.session_id.as_ref().ok_or_else(|| invalid("session binding required"))?;
                    if let Body::OpenSession { request: open } = &request.body {
                        open.validate()?;
                        if &open.session_id != id || request.attempt == 0
                            || ![&open.source, &open.target].contains(&&config.device.name)
                            || ![&open.source, &open.target].contains(&&negotiated.peer.device) {
                            return Err(invalid("open_session identity/binding mismatch"));
                        }
                        binding = Some((id.clone(), request.attempt));
                    } else if binding.as_ref() != Some(&(id.clone(), request.attempt)) {
                        return Err(invalid("request belongs to another session or attempt"));
                    }
                }
                if let Body::WriteChunk { length, .. } = &request.body { protocol::read_chunk(stream, &mut buffer, *length)?; }
                match handler(&request, negotiated, &mut buffer) {
                    Ok(body) => body,
                    Err(err) => Body::Error { code: handoff::error_code(&err), retryable: handoff::retryable(&err),
                        message: format!("device={} peer={} config={}: {}", config.device.name, bound_peer, config_path.display(), crate::logging::diagnostic(&err)) },
                }
            }
        };
        let chunk_length = match &response {
            Body::Chunk { length, .. } if matches!(request.body, Body::ReadChunk { .. }) => Some(*length as usize),
            _ => None,
        };
        protocol::write_control(stream, &request.response(response))?;
        if let Some(length) = chunk_length {
            if length > buffer.len() { return Err(invalid("handler returned an invalid chunk length")); }
            protocol::write_chunk(stream, &buffer[..length])?;
        }
    }
}

pub fn read_file_chunk(profile: &ProfileConfig, scan: &Scan, mapping: &str, path: &str, offset: u64, length: u32, buffer: &mut Vec<u8>) -> io::Result<()> {
    handoff::validate_wire_path(path, cfg!(windows))?;
    if length as usize > protocol::MAX_CHUNK { return Err(invalid("chunk exceeds limit")); }
    let root = &profile.paths.iter().find(|map| map.id == mapping).ok_or_else(|| invalid("unapproved mapping ID"))?.local_path;
    let entry = scan.manifest.get(mapping).and_then(|entries| entries.get(path)).filter(|entry| entry.kind == handoff::EntryKind::File).ok_or_else(|| invalid("file is not in the Source snapshot"))?;
    if offset.checked_add(length as u64).is_none_or(|end| end > entry.size) { return Err(invalid("read exceeds snapshot size")); }
    let relative = scan.native_paths.get(mapping).and_then(|paths| paths.get(path)).ok_or_else(|| invalid("missing native name index"))?;
    let root = storage::open_directory(root)?;
    let mut directory = root.try_clone()?;
    let mut components = relative.components().peekable();
    while let Some(component) = components.next() {
        let Component::Normal(name) = component else { return Err(invalid("invalid native relative path")); };
        if components.peek().is_some() { directory = storage::open_dir_nofollow(&directory, name)?; }
        else {
            let mut options = OpenOptions::new(); options.read(true);
            let mut file = storage::open_file_nofollow(&directory, name, &options)?;
            if file.metadata()?.len() != entry.size { return Err(invalid("Source size changed since snapshot")); }
            file.seek(SeekFrom::Start(offset))?; buffer.resize(length as usize, 0); return file.read_exact(buffer);
        }
    }
    Err(invalid("empty native file path"))
}

pub fn write_file_chunk(file: &mut File, offset: u64, bytes: &[u8], expected_size: u64) -> io::Result<bool> {
    if bytes.len() > protocol::MAX_CHUNK || offset.checked_add(bytes.len() as u64).is_none_or(|end| end > expected_size)
        || file.stream_position()? != offset {
        return Err(invalid("invalid file chunk offset or length"));
    }
    file.write_all(bytes)?;
    let complete = offset + bytes.len() as u64 == expected_size;
    if complete { file.flush()?; file.sync_all()?; }
    Ok(complete)
}

static STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub fn interrupt_handler() -> io::Result<()> {
    ctrlc::set_handler(|| STOP.store(true, std::sync::atomic::Ordering::SeqCst)).map_err(io::Error::other)
}
fn require_agent(store: &Store) -> io::Result<()> {
    match store.lock("agent") {
        Ok(_) => Err(io::Error::new(io::ErrorKind::NotConnected, "AgentUnavailable: run agent run on this PC")),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(()),
        Err(error) => Err(error),
    }
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentLease { schema_version: u32, device: String, epoch: String }
fn start_agent(store: &Store, device: &str) -> io::Result<(session::Lock, String)> {
    let _generation = store.lock(&handoff::digest(&"agent-generation")?)?;
    let agent = store.lock("agent")?; let epoch = store.new_id(device)?;
    let temporary = store.root.join("agent.tmp");
    if temporary.exists() { crate::platform::validate_private_path(&temporary, false)?; std::fs::remove_file(temporary)?; }
    storage::write_json(&store.root.join("agent.json"), &AgentLease { schema_version: 1, device: device.into(), epoch: epoch.clone() }).map_err(io::Error::from)?;
    Ok((agent, epoch))
}
fn agent_epoch(store: &Store, device: &str) -> io::Result<String> {
    require_agent(store)?; let path = store.root.join("agent.json"); crate::platform::validate_private_path(&path, false)?;
    let lease: AgentLease = serde_json::from_slice(&std::fs::read(path)?).map_err(|error| invalid(format!("invalid Agent lease: {error}")))?;
    if lease.schema_version != 1 || lease.device != device || !handoff::is_digest(&lease.epoch) { return Err(invalid("Agent lease identity/version differs")); }
    Ok(lease.epoch)
}
fn recover_shutdown(store: &Store, ids: &mut Vec<String>) -> io::Result<()> {
    let mut busy = Vec::new();
    for id in ids.drain(..) {
        let _lock = match store.lock(&handoff::digest(&("session", &id))?) { Ok(lock) => lock, Err(error) if error.kind() == io::ErrorKind::WouldBlock => { busy.push(id); continue; }, Err(error) => return Err(error) };
        let mut saved = store.session(&id)?.ok_or_else(|| invalid("shutdown recovery session disappeared"))?;
        saved.shutdown_outcome = Some("unknown after Agent restart; shutdown will not be repeated".into()); saved.result_code = Some(6); saved.last_error = saved.shutdown_outcome.clone(); store.cleanup_temporary("sessions", &id)?; store.save_session(&saved)?;
    }
    *ids = busy; Ok(())
}
struct Incoming { header: protocol::ManifestHeader, manifest: handoff::Manifest, cursor: u64 }
pub struct Engine<'a> {
    config: &'a HandoffConfig, config_path: &'a Path, store: &'a Store, peer: &'a str,
    pub request: session::Request, pub session: session::Session, pub key: String,
    _lock: session::Lock, _session_lock: session::Lock, modes: bool, scan: Option<Scan>, incoming: Option<Incoming>,
    plan: Option<handoff::Plan>, target: Option<handoff::TargetTransaction>,
    reader: Option<(String, String, File, u64)>,
    epoch: String, live_completion: bool, shutdown_roots: Option<BTreeMap<String, std::path::PathBuf>>,
}
impl<'a> Engine<'a> {
    pub fn open(config: &'a HandoffConfig, config_path: &'a Path, store: &'a Store, peer: &'a str, mut request: session::Request, attempt: u64, negotiated: &Negotiated) -> io::Result<Self> {
        use session::{Decision, State};
        request.validate()?;
        let profile = config.profiles.get(&request.profile).filter(|profile| profile.peer == peer).ok_or_else(|| handoff::failure(2, "unapproved profile/peer relationship"))?;
        if request.source == request.target || ![&request.source, &request.target].contains(&&config.device.name) || ![&request.source, &request.target].contains(&&peer.to_owned()) {
            return Err(handoff::failure(2, "session identities do not match this authenticated pair"));
        }
        let connector = if config.peers[peer].connect { &config.device.name } else { &negotiated.peer.device };
        if &request.connector != connector { return Err(handoff::failure(2, "session Connector contradicts reciprocal configuration")); }
        let epoch = agent_epoch(store, &config.device.name)?;
        let fingerprint = negotiated.fingerprints.get(&request.profile).ok_or_else(|| handoff::failure(2, "profile was not negotiated"))?.clone();
        let key = handoff::baseline_key(&request.source, &request.target, &fingerprint)?;
        let lock = store.lock(&key)?;
        let session_lock = store.lock(&handoff::digest(&("session", &request.session_id))?)?;
        store.cleanup_temporary("baselines", &key)?;
        store.cleanup_temporary("sessions", &request.session_id)?;
        request.peer = peer.into();
        if request.requester == config.device.name && store.request(&request.session_id)?.is_none() {
            return Err(handoff::failure(2, "peer cannot invent a locally requested session"));
        }
        store.submit(&request)?;
        let record = store.profile(&key)?;
        if record.active_commit.as_ref().is_some_and(|active| active.binding.session_id != request.session_id && !matches!(active.decision, Decision::Committed | Decision::Aborted)) {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "BUSY: another profile commit is unresolved"));
        }
        let mut saved = match store.session(&request.session_id)? { Some(saved) => saved, None => session::Session::new(&request)? };
        if saved.profile_fingerprint.as_ref().is_some_and(|old| old != &fingerprint) { return Err(handoff::failure(2, "profile fingerprint changed during a session")); }
        if attempt == saved.attempt + 1 {
            if store.cancelled(&saved.session_id)? || !record.active_commit.as_ref().is_some_and(|active| active.binding.session_id == saved.session_id && active.binding.attempt == saved.attempt && active.decision == Decision::Aborted) {
                return Err(handoff::failure(2, "new attempt requires a mutually aborted previous attempt"));
            }
            saved.attempt = attempt; saved.state = State::Scanning; saved.source_manifest_id = None; saved.target_manifest_id = None;
            saved.plan_id = None; saved.receiver_receipt = None; saved.source_ack = None; saved.result_code = None; saved.last_error = None;
            saved.bytes = 0; saved.changed = 0; saved.deleted = 0; saved.conflicts = 0; saved.completion_confirmed = false;
        } else if attempt != saved.attempt { return Err(handoff::failure(2, "stale session attempt")); }
        saved.profile_fingerprint = Some(fingerprint);
        if let Some(active) = record.active_commit.as_ref().filter(|active| active.binding.session_id == saved.session_id && active.binding.attempt == saved.attempt) {
            if saved.source_manifest_id.as_ref() != Some(&active.binding.manifest_id) || saved.baseline_id != active.binding.parent_baseline_id { return Err(invalid("profile/session commit binding differs")); }
            saved.receiver_receipt = active.receipt.clone(); saved.source_ack = active.source_ack.clone();
        }
        store.save_session(&saved)?;
        if matches!(saved.state, State::Created | State::WaitingForPeer | State::RetryPending) {
            saved.result_code = None; saved.next_retry_at = None;
            store.transition(&mut saved, State::Connected, None)?;
        }
        let _ = profile;
        let shutdown_roots = (request.shutdown_requested && request.source == config.device.name).then(|| negotiated.peer.profiles[&request.profile].roots.clone());
        Ok(Self { config, config_path, store, peer, request, session: saved, key, _lock: lock, _session_lock: session_lock, modes: negotiated.unix_mode,
            scan: None, incoming: None, plan: None, target: None, reader: None, epoch, live_completion: false, shutdown_roots })
    }
    fn source(&self) -> bool { self.session.source == self.config.device.name }
    fn check_cancel(&self) -> io::Result<()> {
        if STOP.load(std::sync::atomic::Ordering::SeqCst) { return Err(io::Error::new(io::ErrorKind::NotConnected, "Agent stopping; durable session retained")); }
        if self.store.cancelled(&self.session.session_id)? { return Err(handoff::failure(5, "session cancellation requested")); }
        Ok(())
    }
    pub fn info(&self) -> io::Result<protocol::SessionInfo> {
        let record = self.store.profile(&self.key)?; let mut info = protocol::SessionInfo::from(&self.session);
        if let Some(active) = record.active_commit.filter(|active| active.binding.session_id == self.session.session_id && active.binding.attempt == self.session.attempt) {
            info.decision = Some(active.decision); info.receipt = active.receipt; info.source_ack = active.source_ack; info.abort_code = active.abort_code;
        }
        info.baseline = record.baseline;
        if !matches!(info.state, session::State::ShutdownRequested | session::State::Cancelled) && self.store.cancelled(&self.session.session_id)? { info.state = session::State::CancelRequested; }
        Ok(info)
    }
    fn scan_begin(&mut self, incoming: Option<protocol::ManifestHeader>) -> io::Result<Body> {
        self.check_cancel()?;
        if let Some(header) = incoming {
            let expected: BTreeSet<_> = self.config.profiles[&self.session.profile].paths.iter().map(|path| path.id.as_str()).collect();
            if !handoff::is_digest(&header.manifest_id) || header.mappings.len() != expected.len() || header.mappings.iter().map(String::as_str).collect::<BTreeSet<_>>() != expected {
                return Err(handoff::failure(2, "incoming manifest header is not scoped to approved mappings"));
            }
            let manifest = header.mappings.iter().map(|mapping| (mapping.clone(), BTreeMap::new())).collect();
            self.incoming = Some(Incoming { header: header.clone(), manifest, cursor: 0 });
            return Ok(Body::ScanInfo { header });
        }
        if self.session.state == session::State::Connected { self.store.transition(&mut self.session, session::State::Scanning, None)?; }
        #[cfg(windows)]
        if !self.source() && !self.request.verify_only { handoff::restore_windows_directories(self.config, self.config_path, self.store, &self.session)?; }
        let scan = handoff::scan_owned(self.config, self.config_path, self.store, &self.session.profile, self.source(), self.modes)?;
        let id = self.store.put_immutable("manifests", &scan.manifest)?;
        let header = protocol::ManifestHeader { manifest_id: id, mappings: scan.manifest.keys().cloned().collect(), entries: scan.manifest.values().map(|entries| entries.len() as u64).sum() };
        self.scan = Some(scan); self.reader = None;
        Ok(Body::ScanInfo { header })
    }
    fn scan_page(&mut self, cursor: u64, entries: Option<Vec<protocol::ManifestItem>>, done: bool) -> io::Result<Body> {
        self.check_cancel()?;
        if let Some(entries) = entries {
            let incoming = self.incoming.as_mut().ok_or_else(|| invalid("no incoming manifest"))?;
            if cursor != incoming.cursor || entries.len() > protocol::MAX_PAGE { return Err(invalid("incoming manifest page cursor/size mismatch")); }
            for item in entries {
                handoff::validate_wire_path(&item.path, cfg!(windows))?;
                let map = incoming.manifest.get_mut(&item.mapping).ok_or_else(|| invalid("unknown incoming mapping"))?;
                if map.insert(item.path, item.entry).is_some() { return Err(invalid("duplicate incoming manifest entry")); }
                incoming.cursor = incoming.cursor.checked_add(1).ok_or_else(|| invalid("manifest cursor overflow"))?;
                if incoming.cursor > incoming.header.entries { return Err(invalid("incoming manifest exceeds declared length")); }
            }
            if done {
                if incoming.cursor != incoming.header.entries { return Err(invalid("incomplete incoming manifest")); }
                handoff::validate_manifest(&incoming.manifest, cfg!(windows))?;
                if !self.modes && incoming.manifest.values().flat_map(|entries| entries.values()).any(|entry| entry.unix_mode.is_some()) { return Err(handoff::failure(2, "unsupported attributes in manifest")); }
                let id = self.store.put_immutable("manifests", &incoming.manifest)?;
                if id != incoming.header.manifest_id { return Err(handoff::failure(4, "incoming manifest digest mismatch")); }
                self.incoming = None;
            }
            Ok(Body::Applied {})
        } else {
            let scan = self.scan.as_ref().ok_or_else(|| invalid("scan_begin required"))?;
            let (entries, next) = protocol::manifest_page(&scan.manifest, cursor)?;
            Ok(Body::Page { entries, next })
        }
    }
    fn active(&self) -> io::Result<Option<session::ActiveCommit>> {
        Ok(self.store.profile(&self.key)?.active_commit.filter(|active| active.binding.session_id == self.session.session_id && active.binding.attempt == self.session.attempt))
    }
    pub fn prepare(&mut self, source_id: &str, target_id: &str, baseline_id: Option<String>, approval: Option<String>) -> io::Result<Body> {
        use session::{ActiveCommit, Decision, State};
        self.check_cancel()?;
        if approval != self.request.approve_initial { return Err(handoff::failure(2, "peer cannot replace the requester's immutable initial approval")); }
        let source: handoff::Manifest = self.store.immutable("manifests", source_id)?;
        let target: handoff::Manifest = self.store.immutable("manifests", target_id)?;
        handoff::validate_manifest(&source, !self.source() && cfg!(windows))?;
        handoff::validate_manifest(&target, cfg!(windows))?;
        let baseline_pointer = self.store.profile(&self.key)?.baseline;
        let current_baseline = baseline_pointer.as_ref().map(|pointer| pointer.session_id.clone());
        if current_baseline != baseline_id { return Err(handoff::failure(2, "Baseline pointers differ; recover pending completion before a new session")); }
        if self.session.source_manifest_id.as_ref().is_some_and(|old| old != source_id) { return Err(handoff::failure(4, "Source snapshot changed; abort previous attempt before rescanning")); }
        let fingerprint = self.session.profile_fingerprint.as_deref().unwrap();
        let baseline: Option<handoff::Manifest> = baseline_pointer.as_ref().map(|pointer| self.store.immutable("manifests", &pointer.manifest_id)).transpose()?;
        if self.source() && self.scan.as_ref().map(|scan| handoff::digest(&scan.manifest)).transpose()?.as_deref() != Some(source_id) {
            return Err(handoff::source_changed("Source snapshot/index differs from prepared manifest"));
        }
        let mut plan = handoff::plan_changes(baseline.as_ref(), &source, &target, self.config.profiles[&self.session.profile].delete_policy);
        plan.approval_digest = handoff::approval_digest(&self.session.source, &self.session.target, fingerprint, &source, &target)?;
        self.session.changed = plan.operations.iter().filter(|operation| matches!(operation.kind, handoff::OperationKind::PutFile | handoff::OperationKind::CreateDir)).count() as u64;
        self.session.deleted = plan.operations.iter().filter(|operation| matches!(operation.kind, handoff::OperationKind::DeleteFile | handoff::OperationKind::DeleteDir)).count() as u64;
        self.session.conflicts = plan.conflicts.len() as u64;
        self.session.source_manifest_id = Some(source_id.into()); self.session.target_manifest_id = Some(target_id.into()); self.session.baseline_id = baseline_id;
        if self.request.verify_only {
            self.session.plan_id = None;
            self.store.save_session(&self.session)?;
            if source != target { return Err(handoff::failure(4, "verification only: Source and Target manifests differ; no files or Baseline changed")); }
            self.store.transition(&mut self.session, State::Verifying, None)?;
            return Ok(Body::Prepared { plan_id: String::new(), approval_digest: plan.approval_digest, conflicts: 0, needs_approval: false });
        }
        let plan_id = self.store.put_immutable("plans", &plan)?;
        if self.session.plan_id.as_ref().is_some_and(|old| old != &plan_id) { return Err(handoff::failure(4, "approved plan changed within the same attempt")); }
        self.session.plan_id = Some(plan_id.clone()); self.store.save_session(&self.session)?;
        let needs_approval = baseline.is_none() && approval.as_deref() != Some(&plan.approval_digest);
        let response = Body::Prepared { plan_id: plan_id.clone(), approval_digest: plan.approval_digest.clone(), conflicts: plan.conflicts.len() as u64, needs_approval };
        if plan.conflicts.is_empty() && !self.source() {
            for mapping in &self.config.profiles[&self.session.profile].paths { handoff::probe_names(&mapping.local_path, &source[&mapping.id], &target[&mapping.id])?; }
        }
        if !plan.conflicts.is_empty() {
            self.session.result_code = Some(3);
            self.store.transition(&mut self.session, State::Conflict, Some(format!("CONFLICT: {} paths preserved; plan {plan_id}", plan.conflicts.len())))?;
            self.plan = Some(plan); return Ok(response);
        }
        if needs_approval {
            self.session.result_code = Some(3);
            self.store.transition(&mut self.session, State::NeedsApproval, Some(format!("NEEDS_APPROVAL: rerun with --approve-initial {}", plan.approval_digest)))?;
            self.plan = Some(plan); return Ok(response);
        }
        if let Some(active) = self.active()? {
            if active.binding != self.session.binding()? || matches!(active.decision, Decision::AbortRequested | Decision::Aborted) { return Err(handoff::failure(2, "attempt cannot be prepared after an abort decision")); }
        } else {
            let mut record = self.store.profile(&self.key)?;
            record.active_commit = Some(ActiveCommit { binding: self.session.binding()?, decision: Decision::Prepared, receipt: None, source_ack: None, abort_code: None });
            self.store.save_profile(&self.key, &record)?;
        }
        self.session.result_code = None;
        if self.source() { self.plan = Some(plan); }
        else {
            let current = self.scan.take().ok_or_else(|| invalid("Target scan required before prepare"))?;
            let mut transaction = handoff::TargetTransaction::recover(self.config, self.config_path, &self.session, plan, current, self.modes)?;
            transaction.prepare(self.config, self.store, &self.session, &target)?;
            self.session.bytes = transaction.verified_bytes(); self.target = Some(transaction);
        }
        if self.session.state == State::Scanning { self.store.transition(&mut self.session, State::Transferring, None)?; }
        else { self.store.save_session(&self.session)?; }
        Ok(response)
    }
    fn plan(&self) -> io::Result<&handoff::Plan> { self.target.as_ref().map(|target| &target.plan).or(self.plan.as_ref()).ok_or_else(|| invalid("no approved plan")) }
    fn read_chunk(&mut self, mapping: &str, path: &str, offset: u64, length: u32, buffer: &mut Vec<u8>) -> io::Result<()> {
        self.check_cancel()?;
        if !self.source() || self.request.verify_only || self.session.plan_id.is_none() { return Err(handoff::failure(2, "file read requires the prepared Source role")); }
        handoff::validate_wire_path(path, cfg!(windows))?;
        let scan = self.scan.as_ref().ok_or_else(|| invalid("Source index missing"))?;
        let entry = scan.manifest.get(mapping).and_then(|entries| entries.get(path)).filter(|entry| entry.kind == handoff::EntryKind::File).ok_or_else(|| invalid("file is not in Source snapshot"))?;
        if length as usize > protocol::MAX_CHUNK || offset.checked_add(length as u64).is_none_or(|end| end > entry.size) { return Err(invalid("read exceeds Source snapshot")); }
        if offset == 0 {
            let root_path = &self.config.profiles[&self.session.profile].paths.iter().find(|root| root.id == mapping).ok_or_else(|| invalid("unknown mapping"))?.local_path;
            let root = storage::open_directory(root_path)?; let (parent, name) = handoff::native_parent(&root, &scan.native_paths[mapping][path])?;
            let mut options = OpenOptions::new(); options.read(true);
            self.reader = Some((mapping.into(), path.into(), storage::open_file_nofollow(&parent, &name, &options)?, 0));
        }
        let (active_map, active_path, file, next) = self.reader.as_mut().ok_or_else(|| invalid("file must restart at offset zero"))?;
        if active_map != mapping || active_path != path || *next != offset || file.metadata()?.len() != entry.size { return Err(handoff::source_changed("Source read identity/offset/size changed")); }
        buffer.resize(length as usize, 0); file.read_exact(buffer)?; *next += length as u64;
        if *next == entry.size { self.reader = None; }
        Ok(())
    }
    fn write_chunk(&mut self, mapping: &str, path: &str, offset: u64, bytes: &[u8]) -> io::Result<bool> {
        self.check_cancel()?;
        if self.source() || self.request.verify_only { return Err(handoff::failure(2, "writes require the prepared Target role")); }
        let target = self.target.as_mut().ok_or_else(|| invalid("Target is not prepared"))?;
        let already = target.has_staged(mapping, path); let complete = target.receive(mapping, path, offset, bytes)?;
        if complete && !already { self.session.bytes = target.verified_bytes(); self.store.save_session(&self.session)?; }
        Ok(complete)
    }
    fn apply(&mut self, index: usize) -> io::Result<()> {
        self.check_cancel()?;
        if self.source() || self.request.verify_only { return Err(handoff::failure(2, "apply requires the Target transfer role")); }
        self.target.as_mut().ok_or_else(|| invalid("no Target transaction"))?.apply(self.store, &self.session, index)
    }
    pub fn verify(&mut self) -> io::Result<String> {
        self.check_cancel()?; require_agent(self.store)?;
        let expected = self.session.source_manifest_id.as_ref().ok_or_else(|| invalid("no agreed Source snapshot"))?.clone();
        if !self.source() && !self.request.verify_only && self.target.is_none() {
            let plan = self.store.immutable("plans", self.session.plan_id.as_deref().ok_or_else(|| invalid("missing Target verification plan"))?)?;
            let scan = handoff::scan_owned(self.config, self.config_path, self.store, &self.session.profile, false, self.modes)?;
            self.target = Some(handoff::TargetTransaction::recover(self.config, self.config_path, &self.session, plan, scan, self.modes)?);
        }
        if self.source() || self.request.verify_only {
            if !self.source() { for mapping in &self.config.profiles[&self.session.profile].paths { storage::open_directory(&mapping.local_path).map_err(|error| handoff::failure(4, format!("Target root is missing/unreadable: {error}")))?; } }
            let current = handoff::scan_owned(self.config, self.config_path, self.store, &self.session.profile, self.source(), self.modes)?;
            if handoff::digest(&current.manifest)? != expected {
                return Err(if self.source() { handoff::source_changed("full Source snapshot changed since agreement") } else { handoff::failure(4, "full Target snapshot changed since agreement") });
            }
        } else { self.target.as_ref().unwrap().verify(self.config, self.config_path, self.store, &self.session)?; }
        if matches!(self.session.state, session::State::Transferring | session::State::Scanning) { self.store.transition(&mut self.session, session::State::Verifying, None)?; }
        Ok(expected)
    }
    fn receiver_commit(&mut self) -> io::Result<session::Receipt> {
        use session::{Decision, State};
        if self.source() { return Err(handoff::failure(2, "receiver_commit is Target-only")); }
        self.verify()?;
        let binding = self.session.binding()?;
        let receipt = self.session.receiver_receipt.clone().unwrap_or(session::Receipt { binding: binding.clone(), committed_at: session::now() });
        if receipt.binding != binding { return Err(invalid("receipt binding mismatch")); }
        if !self.request.verify_only {
            let mut record = self.store.profile(&self.key)?;
            let active = record.active_commit.as_mut().filter(|active| active.binding == binding).ok_or_else(|| invalid("missing prepared Target commit"))?;
            if matches!(active.decision, Decision::AbortRequested | Decision::Aborted) { return Err(handoff::failure(2, "aborted attempt cannot commit")); }
            active.receipt = Some(receipt.clone()); self.store.save_profile(&self.key, &record)?;
        }
        self.session.receiver_receipt = Some(receipt.clone());
        if !matches!(self.session.state, State::Acknowledged | State::Completed) { self.store.transition(&mut self.session, State::ReceiverCommitted, None)?; }
        else { self.store.save_session(&self.session)?; }
        Ok(receipt)
    }
    fn acknowledge_source(&mut self, receipt: session::Receipt) -> io::Result<session::Ack> {
        use session::{Decision, State};
        require_agent(self.store)?;
        if !self.source() || receipt.binding != self.session.binding()? { return Err(handoff::failure(2, "Source ack/receipt binding mismatch")); }
        let active = self.active()?;
        if active.as_ref().is_some_and(|active| matches!(active.decision, Decision::AbortRequested | Decision::Aborted)) { return Err(handoff::failure(2, "Source has durably chosen abort, not acknowledge")); }
        let existing = active.as_ref().and_then(|active| active.source_ack.clone()).or(self.session.source_ack.clone());
        if existing.is_none() { self.verify()?; }
        let ack = existing.unwrap_or(session::Ack { binding: receipt.binding.clone(), acknowledged_at: session::now() });
        if ack.binding != receipt.binding { return Err(invalid("Source ack binding differs")); }
        if !self.request.verify_only {
            let mut record = self.store.profile(&self.key)?;
            let active = record.active_commit.as_mut().filter(|active| active.binding == receipt.binding).ok_or_else(|| invalid("missing prepared Source commit"))?;
            active.receipt = Some(receipt.clone()); active.source_ack = Some(ack.clone());
            if active.decision != Decision::Committed { active.decision = Decision::Acknowledged; }
            self.store.save_profile(&self.key, &record)?;
        }
        if !self.request.verify_only {
            let plan: handoff::Plan = self.store.immutable("plans", self.session.plan_id.as_deref().ok_or_else(|| invalid("missing acknowledged plan"))?)?;
            self.session.bytes = plan.operations.iter().filter(|operation| handoff::needs_file_data(operation)).try_fold(0u64, |total, operation| total.checked_add(operation.new.as_ref().unwrap().size).ok_or_else(|| invalid("verified byte count overflow")))?;
        }
        self.session.receiver_receipt = Some(receipt); self.session.source_ack = Some(ack.clone());
        if matches!(self.session.state, State::Verifying | State::ReceiverCommitted | State::Connected) { self.store.transition(&mut self.session, State::Acknowledged, None)?; }
        else { self.store.save_session(&self.session)?; }
        Ok(ack)
    }
    fn advance_committed(&mut self, receipt: session::Receipt, ack: session::Ack) -> io::Result<()> {
        use session::{BaselinePointer, Decision};
        let binding = self.session.binding()?;
        if receipt.binding != binding || ack.binding != binding { return Err(handoff::failure(2, "completion binding mismatch")); }
        require_agent(self.store)?;
        if !self.request.verify_only {
            let mut record = self.store.profile(&self.key)?;
            let active = record.active_commit.as_mut().filter(|active| active.binding == binding).ok_or_else(|| invalid("missing authoritative commit"))?;
            if matches!(active.decision, Decision::AbortRequested | Decision::Aborted) { return Err(handoff::failure(2, "abort decision excludes commit")); }
            active.receipt = Some(receipt.clone()); active.source_ack = Some(ack.clone());
            if active.decision == Decision::Prepared { active.decision = Decision::Acknowledged; self.store.save_profile(&self.key, &record)?; }
            record.active_commit.as_mut().unwrap().decision = Decision::Committed;
            record.baseline = Some(BaselinePointer { session_id: binding.session_id.clone(), manifest_id: binding.manifest_id.clone() });
            self.store.save_profile(&self.key, &record)?;
        }
        self.session.receiver_receipt = Some(receipt); self.session.source_ack = Some(ack);
        Ok(())
    }
    fn acknowledge_target(&mut self, receipt: session::Receipt, ack: session::Ack) -> io::Result<()> {
        if self.source() || self.session.receiver_receipt.as_ref() != Some(&receipt) { return Err(handoff::failure(2, "Target receipt was not durably created here")); }
        self.advance_committed(receipt, ack)?;
        self.session.result_code = Some(0);
        self.store.transition(&mut self.session, session::State::Completed, None)
    }
    fn finish_source(&mut self) -> io::Result<u8> {
        if !self.source() { return Err(handoff::failure(2, "Source confirmation is role restricted")); }
        let receipt = self.session.receiver_receipt.clone().ok_or_else(|| invalid("missing receiver receipt"))?;
        let ack = self.session.source_ack.clone().ok_or_else(|| invalid("missing Source ack"))?;
        self.advance_committed(receipt, ack)?;
        let was_completed = matches!(self.session.state, session::State::Completed | session::State::ShutdownRequested);
        let outcome = self.verify();
        let code = match &outcome { Ok(_) => if self.session.shutdown_outcome.is_some() { self.session.result_code.unwrap_or(6) } else { 0 }, Err(error) => handoff::error_code(error) };
        if code == 0 && !was_completed && self.session.completion_epoch.is_none() { self.session.completion_epoch = Some(self.epoch.clone()); }
        self.session.result_code = Some(code);
        let error = if code == 6 { self.session.last_error.clone().or(self.session.shutdown_outcome.clone()) } else { outcome.err().map(|error| error.to_string()) };
        let state = if self.session.state == session::State::ShutdownRequested { session::State::ShutdownRequested } else { match code { 0 | 6 => session::State::Completed, 5 => session::State::Cancelled, _ => session::State::Failed } };
        self.store.transition(&mut self.session, state, error)?; Ok(code)
    }
    fn confirm(&mut self, binding: &session::Binding, source_result: Option<u8>) -> io::Result<Body> {
        if &self.session.binding()? != binding { return Err(handoff::failure(2, "final confirmation binding mismatch")); }
        let code = if self.source() {
            if source_result.is_some() { return Err(handoff::failure(2, "peer cannot assign the Source result")); }
            self.finish_source()?
        } else {
            let code = source_result.filter(|code| *code <= 6).ok_or_else(|| invalid("Source completion result required"))?;
            if self.session.source_ack.is_none() || !matches!(self.active()?.map(|active| active.decision), Some(session::Decision::Committed)) && !self.request.verify_only { return Err(invalid("Target has not committed Source ack")); }
            self.session.completion_confirmed = true;
            if code == 0 { self.cleanup()?; }
            else {
                self.session.result_code = Some(code);
                if code == 6 { self.session.shutdown_outcome = Some("Source shutdown failed or unknown; transfer committed".into()); self.store.save_session(&self.session)?; }
                else if self.session.state == session::State::ShutdownRequested { self.session.last_error = Some("Source final verification/cancellation failed after shutdown intent".into()); self.store.save_session(&self.session)?; }
                else { self.store.transition(&mut self.session, if code == 5 { session::State::Cancelled } else { session::State::Failed }, Some("committed transfer retained; Source final verification/cancellation failed; quarantine preserved".into()))?; }
            }
            code
        };
        if self.source() && code == 0 { self.live_completion = true; }
        self.session.completion_confirmed = true; self.store.save_session(&self.session)?;
        Ok(Body::Confirmed { binding: binding.clone(), result_code: code, error: self.session.last_error.clone() })
    }
    fn cleanup(&mut self) -> io::Result<()> {
        if self.source() || self.request.verify_only { return Ok(()); }
        if self.target.is_none() {
            let plan_id = self.session.plan_id.as_ref().ok_or_else(|| invalid("missing cleanup plan"))?;
            let plan = self.store.immutable("plans", plan_id)?;
            let scan = handoff::scan_owned(self.config, self.config_path, self.store, &self.session.profile, false, self.modes)?;
            self.target = Some(handoff::TargetTransaction::recover(self.config, self.config_path, &self.session, plan, scan, self.modes)?);
        }
        self.target.as_mut().unwrap().cleanup(self.store, &self.session)
    }
    fn shutdown_intent(&mut self, binding: &session::Binding) -> io::Result<()> {
        self.check_cancel()?;
        if &self.session.binding()? != binding || !self.request.shutdown_requested || self.request.verify_only || self.session.source_ack.is_none()
            || !self.active()?.is_some_and(|active| active.binding == *binding && active.decision == session::Decision::Committed) { return Err(handoff::failure(2, "shutdown intent requires this committed, explicitly requested session")); }
        self.session.shutdown_outcome = Some("unknown: Source shutdown request pending".into()); self.session.result_code = None;
        self.store.transition(&mut self.session, session::State::ShutdownRequested, None)
    }
    fn shutdown_result(&mut self, binding: &session::Binding, code: u8, outcome: String) -> io::Result<Body> {
        if &self.session.binding()? != binding || !self.request.shutdown_requested || code > 6 || self.session.source_ack.is_none() { return Err(handoff::failure(2, "shutdown result binding differs")); }
        self.session.shutdown_outcome = Some(outcome.clone()); self.session.result_code = Some(code);
        self.session.last_error = (code != 0).then(|| outcome.clone()); self.session.completion_confirmed = true;
        self.session.cancel_generation = self.store.cancel_generation(&self.session.session_id)?;
        self.store.save_session(&self.session)?;
        Ok(Body::ShutdownResult { binding: binding.clone(), result_code: code, outcome })
    }
    fn shutdown_with(&mut self, binding: &session::Binding, adapter: impl FnOnce() -> io::Result<()>) -> io::Result<Body> {
        if !self.source() || &self.session.binding()? != binding || !self.request.shutdown_requested || self.request.verify_only { return Err(handoff::failure(2, "only the explicitly requested Source may shut down")); }
        if let Some(outcome) = self.session.shutdown_outcome.clone() { return self.shutdown_result(binding, self.session.result_code.unwrap_or(6), outcome); }
        if self.session.state != session::State::Completed || !self.session.completion_confirmed || !self.live_completion || self.session.exit_code() != 0 || self.session.conflicts != 0 { return Err(handoff::failure(2, "shutdown requires successful completion confirmed on this connection")); }
        let generation = self.store.lock(&handoff::digest(&"agent-generation")?);
        let checks = (|| -> io::Result<()> {
            self.check_cancel()?;
            let _ = generation.as_ref().map_err(|error| io::Error::new(error.kind(), error.to_string()))?;
            if agent_epoch(self.store, &self.config.device.name)? != self.epoch || self.session.completion_epoch.as_ref() != Some(&self.epoch) { return Err(handoff::failure(6, "completion belongs to a previous Agent execution; shutdown disarmed")); }
            if std::fs::canonicalize(self.config_path)? != self.config_path { return Err(handoff::failure(6, "Source configuration path changed")); }
            // This outcome reaches the peer; TOML error excerpts may contain unrelated legacy credentials.
            let fresh = crate::configure::get_handoff_config(self.config_path).map_err(|error| handoff::failure(6,
                format!("Source configuration no longer validates at {} [kind={:?} os_error={:?}]; run local fileDRust --config <this config> status for parser details",
                    self.config_path.display(), error.kind(), error.raw_os_error())))?;
            let profile = fresh.profiles.get(&self.session.profile).ok_or_else(|| handoff::failure(6, "Source profile removed"))?;
            if fresh.device.name != self.session.source || fresh.agent.state_dir != self.store.root || profile.peer != self.peer
                || !self.config.profiles[&self.session.profile].allow_source_shutdown || !profile.allow_source_shutdown
                || fresh.peers.get(self.peer).map(|peer| peer.connect) != self.config.peers.get(self.peer).map(|peer| peer.connect)
                || profile.paths.iter().any(|mapping| !self.config.profiles[&self.session.profile].paths.iter().any(|old| old.id == mapping.id && old.remote_path == mapping.remote_path))
                || fresh.profile_fingerprint(&self.session.profile, self.shutdown_roots.as_ref().ok_or_else(|| invalid("missing negotiated shutdown roots"))?)? != binding.profile_fingerprint {
                return Err(handoff::failure(6, "Source shutdown denied by current local approval/identity/profile policy"));
            }
            let record = self.store.profile(&self.key)?;
            let active = record.active_commit.ok_or_else(|| invalid("missing shutdown commit"))?;
            if active.binding != *binding || active.decision != session::Decision::Committed || active.receipt != self.session.receiver_receipt || active.source_ack != self.session.source_ack
                || record.baseline.as_ref().map(|pointer| (&pointer.session_id, &pointer.manifest_id)) != Some((&binding.session_id, &binding.manifest_id)) { return Err(handoff::failure(6, "shutdown receipt/ack/Baseline proof differs")); }
            let plan: handoff::Plan = self.store.immutable("plans", self.session.plan_id.as_deref().ok_or_else(|| invalid("shutdown plan missing"))?)?;
            if !plan.conflicts.is_empty() || handoff::digest(&plan.expected_manifest)? != binding.manifest_id { return Err(handoff::failure(6, "shutdown plan is not verified/conflict-free")); }
            self.verify()?; self.check_cancel()
        })();
        if let Err(error) = checks {
            let code = match handoff::error_code(&error) { 4 => 4, 5 => 5, _ => 6 };
            let diagnostic = crate::logging::diagnostic(&error);
            if code == 4 || code == 5 { self.session.result_code = Some(code); self.store.transition(&mut self.session, if code == 5 { session::State::Cancelled } else { session::State::Failed }, Some(diagnostic.clone()))?; }
            return self.shutdown_result(binding, code, format!("not requested: {diagnostic}"));
        }
        self.shutdown_intent(binding)?;
        let result = self.check_cancel().and_then(|_| adapter());
        match result {
            Ok(()) => self.shutdown_result(binding, 0, "accepted by OS; physical power-off not observed".into()),
            Err(error) => self.shutdown_result(binding, if handoff::error_code(&error) == 5 { 5 } else { 6 }, format!("shutdown failed or not requested: {}", crate::logging::diagnostic(&error))),
        }
    }
    fn shutdown_message(&mut self, binding: &session::Binding) -> io::Result<Body> {
        if &self.session.binding()? != binding || !self.request.shutdown_requested { return Err(handoff::failure(2, "shutdown message binding/request differs")); }
        if self.source() { return self.shutdown_with(binding, crate::platform::request_shutdown); }
        if self.session.state != session::State::Completed || self.session.exit_code() != 0 || !self.session.completion_confirmed { return Err(handoff::failure(2, "Target is not successfully confirmed")); }
        self.verify()?; self.shutdown_intent(binding)?;
        Ok(Body::ShutdownReady { binding: binding.clone() })
    }
    fn adopt_unprepared_target(&mut self, remote: &protocol::SessionInfo) -> io::Result<()> {
        if self.source() || self.session.plan_id.is_some() || remote.plan_id.is_none() { return Ok(()); }
        let source_id = remote.source_manifest_id.as_deref().ok_or_else(|| invalid("prepared Source manifest missing"))?;
        let target_id = remote.target_manifest_id.as_deref().ok_or_else(|| invalid("prepared Target manifest missing"))?;
        let pointer = self.store.profile(&self.key)?.baseline;
        if pointer.as_ref().map(|pointer| &pointer.session_id) != remote.baseline_id.as_ref() { return Err(invalid("prepared Source parent differs from local Baseline")); }
        let source = self.store.immutable("manifests", source_id)?; let target = self.store.immutable("manifests", target_id)?;
        let baseline: Option<handoff::Manifest> = pointer.as_ref().map(|pointer| self.store.immutable("manifests", &pointer.manifest_id)).transpose()?;
        let mut plan = handoff::plan_changes(baseline.as_ref(), &source, &target, self.config.profiles[&self.session.profile].delete_policy);
        plan.approval_digest = handoff::approval_digest(&self.session.source, &self.session.target, self.session.profile_fingerprint.as_deref().unwrap(), &source, &target)?;
        let id = self.store.put_immutable("plans", &plan)?;
        if remote.plan_id.as_ref() != Some(&id) { return Err(invalid("prepared Source plan differs from independently reconstructed plan")); }
        self.session.source_manifest_id = Some(source_id.into()); self.session.target_manifest_id = Some(target_id.into());
        self.session.plan_id = Some(id); self.session.baseline_id = remote.baseline_id.clone(); self.store.save_session(&self.session)
    }
    fn abort(&mut self, binding: &session::Binding, finished: bool, result_code: Option<u8>) -> io::Result<Body> {
        use session::{ActiveCommit, Decision, State};
        if result_code.is_some_and(|code| !matches!(code, 3..=5)) { return Err(handoff::failure(2, "invalid abort result")); }
        if self.session.source_manifest_id.is_none() && self.session.plan_id.is_none() && !self.source() {
            if binding.session_id != self.session.session_id || binding.attempt != self.session.attempt || binding.source != self.session.source || binding.target != self.session.target
                || self.session.profile_fingerprint.as_ref() != Some(&binding.profile_fingerprint) { return Err(handoff::failure(2, "unprepared abort identity differs")); }
            let _: handoff::Manifest = self.store.immutable("manifests", &binding.manifest_id)?;
            self.session.source_manifest_id = Some(binding.manifest_id.clone()); self.session.baseline_id = binding.parent_baseline_id.clone();
            self.store.save_session(&self.session)?;
        }
        if &self.session.binding()? != binding || self.request.verify_only { return Err(handoff::failure(2, "abort_attempt binding mismatch")); }
        let mut record = self.store.profile(&self.key)?;
        if record.active_commit.as_ref().is_some_and(|active| active.binding != *binding && matches!(active.decision, Decision::Committed | Decision::Aborted)) { record.active_commit = None; }
        if record.active_commit.as_ref().is_some_and(|active| active.binding != *binding || matches!(active.decision, Decision::Acknowledged | Decision::Committed)) { return Err(handoff::failure(2, "acknowledged commit cannot be rolled back")); }
        if record.active_commit.is_none() { record.active_commit = Some(ActiveCommit { binding: binding.clone(), decision: Decision::Prepared, receipt: None, source_ack: None, abort_code: None }); }
        let decision = record.active_commit.as_ref().unwrap().decision;
        if matches!(decision, Decision::AbortRequested | Decision::Aborted) && record.active_commit.as_ref().unwrap().abort_code != result_code {
            return Err(handoff::failure(2, "abort result differs from the durable decision"));
        }
        // None permits a new Source snapshot; terminal corruption/conflict must survive a lost reply.
        record.active_commit.as_mut().unwrap().abort_code = result_code;
        if self.source() && !finished {
            if decision == Decision::Aborted { return Ok(Body::Aborted {}); }
            record.active_commit.as_mut().unwrap().decision = Decision::AbortRequested; self.store.save_profile(&self.key, &record)?;
            return Ok(Body::AbortReady { binding: binding.clone() });
        }
        if self.source() && decision != Decision::AbortRequested && decision != Decision::Aborted { return Err(handoff::failure(2, "Target rollback cannot finalize an unrequested Source abort")); }
        if !self.source() {
            if finished { return Err(handoff::failure(2, "Target abort phase is invalid")); }
            if decision != Decision::Aborted {
                record.active_commit.as_mut().unwrap().decision = Decision::AbortRequested; self.store.save_profile(&self.key, &record)?;
                if self.target.is_none() && self.session.plan_id.is_some() {
                    let plan: handoff::Plan = self.store.immutable("plans", self.session.plan_id.as_deref().ok_or_else(|| invalid("missing rollback plan"))?)?;
                    let scan = handoff::scan_owned(self.config, self.config_path, self.store, &self.session.profile, false, self.modes)?;
                    self.target = Some(handoff::TargetTransaction::recover(self.config, self.config_path, &self.session, plan, scan, self.modes)?);
                }
                if let Some(target) = &mut self.target { target.rollback(self.store, &self.session)?; }
            }
        }
        record.active_commit.as_mut().unwrap().decision = Decision::Aborted; self.store.save_profile(&self.key, &record)?;
        if self.store.cancelled(&self.session.session_id)? {
            self.session.result_code = Some(5); self.session.completion_confirmed = self.source() || self.session.connector != self.config.device.name;
            self.session.cancel_generation = self.store.cancel_generation(&self.session.session_id)?;
            self.store.transition(&mut self.session, session::State::Cancelled, Some("cancellation confirmed; prior Target attempt restored".into()))?;
        }
        else if let Some(code) = result_code {
            self.session.result_code = Some(code); self.session.completion_confirmed = self.source() || self.session.connector != self.config.device.name;
            self.store.transition(&mut self.session, if code == 3 { State::Conflict } else if code == 5 { State::Cancelled } else { State::Failed }, Some("terminal abort confirmed; prior Target attempt restored".into()))?;
        }
        Ok(Body::Aborted {})
    }
    pub fn fail(&mut self, error: &io::Error) -> io::Result<()> {
        if self.session.state == session::State::ShutdownRequested { return Ok(()); }
        let message = format!("device={} peer={} profile={} phase={} attempt={} config={} state_dir={}: {}",
            self.config.device.name, self.peer, self.session.profile, self.session.state.label(), self.session.attempt,
            self.config_path.display(), self.store.root.display(), crate::logging::diagnostic(error));
        let code = handoff::error_code(error); self.session.result_code = Some(code); self.session.last_error = Some(message.clone());
        self.session.cancel_generation = self.store.cancel_generation(&self.session.session_id)?;
        if self.session.state == session::State::Completed {
            if handoff::retryable(error) { return self.store.save_session(&self.session); }
            if self.source() || self.session.completion_confirmed { self.session.completion_confirmed = true; }
            return self.store.transition(&mut self.session, if code == 3 { session::State::Conflict } else if code == 5 { session::State::Cancelled } else { session::State::Failed }, Some(message));
        }
        if self.session.state == session::State::Cancelled && code == 5 { return self.store.save_session(&self.session); }
        let next = if code == 5 { session::State::CancelRequested } else if code == 3 { session::State::Conflict }
            else if handoff::retryable(error) { self.session.next_retry_at = Some(session::now() + self.config.agent.reconnect_delay()?.as_secs()); session::State::RetryPending }
            else { session::State::Failed };
        self.store.transition(&mut self.session, next, Some(message))
    }
    pub fn dispatch(&mut self, envelope: &Envelope, buffer: &mut Vec<u8>) -> io::Result<Body> {
        let result = match &envelope.body {
            Body::ScanBegin { incoming } => self.scan_begin(incoming.clone()),
            Body::ScanPage { cursor, entries, done } => self.scan_page(*cursor, entries.clone(), *done),
            Body::Prepare { source_manifest_id, target_manifest_id, baseline_id, approval } => self.prepare(source_manifest_id, target_manifest_id, baseline_id.clone(), approval.clone()),
            Body::ReadChunk { mapping, path, offset, length } => self.read_chunk(mapping, path, *offset, *length, buffer).map(|_| Body::Chunk { length: *length, complete: false }),
            Body::WriteChunk { mapping, path, offset, length } => self.write_chunk(mapping, path, *offset, buffer).map(|complete| Body::Chunk { length: *length, complete }),
            Body::Apply { index } => self.apply(*index).map(|_| Body::Applied {}),
            Body::Verify {} => self.verify().map(|manifest_id| Body::Verified { manifest_id }),
            Body::ReceiverCommit {} => self.receiver_commit().map(|receipt| Body::Receipt { receipt }),
            Body::Acknowledge { receipt, source_ack } => if self.source() {
                if source_ack.is_some() { Err(handoff::failure(2, "Target cannot provide Source ack")) }
                else { self.acknowledge_source(receipt.clone()).map(|source_ack| Body::Ack { source_ack }) }
            } else { self.acknowledge_target(receipt.clone(), source_ack.clone().ok_or_else(|| invalid("Source ack required"))?).map(|_| Body::Confirmed { binding: receipt.binding.clone(), result_code: 0, error: None }) },
            Body::Confirm { binding, source_result } => self.confirm(binding, *source_result),
            Body::Shutdown { binding } => self.shutdown_message(binding),
            Body::ShutdownResult { binding, result_code, outcome } if !self.source() && self.session.state == session::State::ShutdownRequested => self.shutdown_result(binding, *result_code, outcome.clone()),
            Body::AbortAttempt { binding, finished, result_code } => self.abort(binding, *finished, *result_code),
            Body::Status {} => self.info().map(|session| Body::SessionInfo { session }),
            Body::Cancel {} => {
                self.store.cancel(&self.session.session_id)?;
                if self.session.plan_id.is_none() && self.session.receiver_receipt.is_none() && self.session.source_ack.is_none() && self.active()?.is_none() {
                    self.session.cancel_generation = self.store.cancel_generation(&self.session.session_id)?; self.session.result_code = Some(5); self.session.completion_confirmed = true;
                    self.store.transition(&mut self.session, session::State::Cancelled, Some("cancellation confirmed before preparation".into()))?;
                }
                Ok(Body::Cancelled {})
            }
            _ => Err(handoff::failure(2, "message is not an allowed request for the active session")),
        };
        if let Err(error) = &result { if let Err(persist) = self.fail(error) { return Err(io::Error::other(format!("{error}; recording failure also failed: {persist}"))); } }
        result
    }
}

fn checked(body: Body) -> io::Result<Body> {
    match body {
        Body::Error { code, message, retryable } => Err(io::Error::new(io::ErrorKind::Other, handoff::Failure { code, retryable, message })),
        body => Ok(body),
    }
}
fn call<S: Read + Write>(rpc: &mut Rpc<S>, body: Body) -> io::Result<Body> { checked(rpc.request(body)?) }
fn expect_confirmed(body: Body, binding: &session::Binding) -> io::Result<(u8, Option<String>)> {
    match checked(body)? {
        Body::Confirmed { binding: actual, result_code, error } if &actual == binding && result_code <= 5 => Ok((result_code, error)),
        _ => Err(invalid("unexpected final confirmation/binding")),
    }
}
fn get_info<S: Read + Write>(rpc: &mut Rpc<S>) -> io::Result<protocol::SessionInfo> {
    match call(rpc, Body::Status {})? { Body::SessionInfo { session } => Ok(session), _ => Err(invalid("expected session status")) }
}
fn fetch_manifest<S: Read + Write>(rpc: &mut Rpc<S>, store: &Store, header: &protocol::ManifestHeader, profile: &ProfileConfig) -> io::Result<handoff::Manifest> {
    let expected: BTreeSet<_> = profile.paths.iter().map(|mapping| mapping.id.as_str()).collect();
    if !handoff::is_digest(&header.manifest_id) || header.mappings.len() != expected.len() || header.mappings.iter().map(String::as_str).collect::<BTreeSet<_>>() != expected { return Err(invalid("remote scan mappings/digest differ")); }
    let mut manifest: handoff::Manifest = header.mappings.iter().map(|mapping| (mapping.clone(), BTreeMap::new())).collect();
    let mut cursor = 0u64;
    loop {
        let Body::Page { entries, next } = call(rpc, Body::ScanPage { cursor, entries: None, done: false })? else { return Err(invalid("expected manifest page")); };
        if entries.len() > protocol::MAX_PAGE { return Err(invalid("oversized manifest page")); }
        for item in entries {
            if manifest.get_mut(&item.mapping).ok_or_else(|| invalid("unapproved manifest mapping"))?.insert(item.path, item.entry).is_some() { return Err(invalid("duplicate remote manifest entry")); }
            cursor = cursor.checked_add(1).ok_or_else(|| invalid("manifest cursor overflow"))?;
            if cursor > header.entries { return Err(invalid("remote scan exceeds declared entries")); }
        }
        match next { Some(next) if next == cursor && next < header.entries => {}, Some(_) => return Err(invalid("remote scan cursor is not progressing")), None => break }
    }
    handoff::validate_manifest(&manifest, cfg!(windows))?;
    if cursor != header.entries || handoff::digest(&manifest)? != header.manifest_id { return Err(handoff::failure(4, "remote manifest count/digest verification failed")); }
    store.put_immutable("manifests", &manifest)?; Ok(manifest)
}
fn send_manifest<S: Read + Write>(rpc: &mut Rpc<S>, manifest: &handoff::Manifest) -> io::Result<()> {
    let header = protocol::ManifestHeader { manifest_id: handoff::digest(manifest)?, mappings: manifest.keys().cloned().collect(), entries: manifest.values().map(|entries| entries.len() as u64).sum() };
    match call(rpc, Body::ScanBegin { incoming: Some(header.clone()) })? { Body::ScanInfo { header: actual } if actual.manifest_id == header.manifest_id => {}, _ => return Err(invalid("incoming scan was not accepted")) }
    let mut cursor = 0;
    loop {
        let (entries, next) = protocol::manifest_page(manifest, cursor)?;
        if !matches!(call(rpc, Body::ScanPage { cursor, entries: Some(entries), done: next.is_none() })?, Body::Applied {}) { return Err(invalid("manifest page was not acknowledged")); }
        if let Some(next) = next { cursor = next; } else { return Ok(()); }
    }
}
fn same_baseline(left: &Option<session::BaselinePointer>, right: &Option<session::BaselinePointer>) -> bool {
    left.as_ref().map(|pointer| (&pointer.session_id, &pointer.manifest_id)) == right.as_ref().map(|pointer| (&pointer.session_id, &pointer.manifest_id))
}
fn cancel_pair<S: Read + Write>(engine: &mut Engine<'_>, rpc: &mut Rpc<S>) -> io::Result<()> {
    if engine.session.state != session::State::ShutdownRequested { engine.store.cancel(&engine.session.session_id)?; }
    match call(rpc, Body::Cancel {})? { Body::Cancelled {} => Ok(()), _ => Err(invalid("peer did not confirm cancellation request")) }
}
fn abort_pair<S: Read + Write>(engine: &mut Engine<'_>, rpc: &mut Rpc<S>, result_code: Option<u8>) -> io::Result<()> {
    let binding = engine.session.binding()?;
    if engine.source() {
        engine.abort(&binding, false, result_code)?;
        if !matches!(call(rpc, Body::AbortAttempt { binding: binding.clone(), finished: false, result_code })?, Body::Aborted {}) { return Err(invalid("Target rollback was not confirmed")); }
        engine.abort(&binding, true, result_code)?;
    } else {
        match call(rpc, Body::AbortAttempt { binding: binding.clone(), finished: false, result_code })? {
            Body::AbortReady { binding: actual } if actual == binding => {}, Body::Aborted {} => {}, _ => return Err(invalid("Source abort decision was not acknowledged")),
        }
        engine.abort(&binding, false, result_code)?;
        if !matches!(call(rpc, Body::AbortAttempt { binding, finished: true, result_code })?, Body::Aborted {}) { return Err(invalid("Source did not finalize abort decision")); }
    }
    engine.session.completion_confirmed = true; engine.store.save_session(&engine.session)?;
    Ok(())
}
fn finish_shutdown<S: Read + Write>(engine: &mut Engine<'_>, rpc: &mut Rpc<S>, binding: &session::Binding, code: u8) -> io::Result<u8> {
    if !engine.request.shutdown_requested || code != 0 { return Ok(code); }
    if engine.source() {
        let readiness = call(rpc, Body::Shutdown { binding: binding.clone() });
        let result = match readiness {
            Ok(Body::ShutdownReady { binding: actual }) if actual == *binding => { engine.live_completion = true; engine.shutdown_with(binding, crate::platform::request_shutdown)? },
            other => engine.shutdown_result(binding, 6, format!("not requested: live Target readiness was not confirmed: {other:?}"))?,
        };
        let Body::ShutdownResult { result_code, .. } = &result else { return Err(invalid("Source shutdown outcome missing")); }; let result_code = *result_code;
        if let Err(error) = call(rpc, result) { eprintln!("{}: Source outcome saved locally; Target notification failed: {error}", binding.session_id); }
        Ok(result_code)
    } else {
        engine.verify()?; engine.shutdown_intent(binding)?;
        if let Err(error) = engine.check_cancel() { engine.shutdown_result(binding, 5, format!("not requested: {error}"))?; call(rpc, Body::Cancel {})?; return Ok(5); }
        let result = call(rpc, Body::Shutdown { binding: binding.clone() });
        let (code, outcome) = match result {
            Ok(Body::ShutdownResult { binding: actual, result_code, outcome }) if actual == *binding => (result_code, outcome),
            Ok(_) => (6, "unknown: Source shutdown response binding/type differs; not repeated".into()),
            Err(error) => (6, format!("unknown: Source shutdown response lost; not repeated: {error}")),
        };
        engine.shutdown_result(binding, code, outcome)?; Ok(code)
    }
}
fn finish_pair<S: Read + Write>(engine: &mut Engine<'_>, rpc: &mut Rpc<S>, remote: &protocol::SessionInfo) -> io::Result<u8> {
    let receipt = if engine.source() {
        match remote.receipt.clone().or(engine.session.receiver_receipt.clone()) {
            Some(receipt) => receipt,
            None => match call(rpc, Body::ReceiverCommit {})? { Body::Receipt { receipt } => receipt, _ => return Err(invalid("Target receipt missing")) },
        }
    } else { match engine.session.receiver_receipt.clone() { Some(receipt) => receipt, None => engine.receiver_commit()? } };
    if receipt.binding != engine.session.binding()? { return Err(invalid("receiver receipt belongs to another snapshot/attempt")); }
    let binding = receipt.binding.clone();
    if engine.source() {
        let ack = engine.acknowledge_source(receipt.clone())?;
        expect_confirmed(call(rpc, Body::Acknowledge { receipt, source_ack: Some(ack) })?, &binding)?;
        let mut code = engine.finish_source()?;
        if code == 0 {
            if let Err(error) = call(rpc, Body::Verify {}) {
                code = handoff::error_code(&error); engine.session.result_code = Some(code);
                engine.store.transition(&mut engine.session, if code == 5 { session::State::Cancelled } else { session::State::Failed }, Some(error.to_string()))?;
            }
        }
        let (remote_code, _) = expect_confirmed(call(rpc, Body::Confirm { binding: binding.clone(), source_result: Some(code) })?, &binding)?;
        if remote_code != code { return Err(invalid("peer final result differs")); }
        engine.session.completion_confirmed = true; engine.store.save_session(&engine.session)?;
        if code == 0 {
            if let Err(error) = engine.verify() {
                code = handoff::error_code(&error); engine.session.result_code = Some(code);
                engine.store.transition(&mut engine.session, if code == 5 { session::State::Cancelled } else { session::State::Failed }, Some(error.to_string()))?;
            }
        }
        finish_shutdown(engine, rpc, &binding, code)
    } else {
        let ack = match call(rpc, Body::Acknowledge { receipt: receipt.clone(), source_ack: None })? { Body::Ack { source_ack } => source_ack, _ => return Err(invalid("Source acknowledgement missing")) };
        engine.acknowledge_target(receipt, ack)?;
        let (code, error) = expect_confirmed(call(rpc, Body::Confirm { binding: binding.clone(), source_result: None })?, &binding)?;
        engine.session.completion_confirmed = true;
        if code == 0 || code == 6 {
            engine.verify()?; engine.cleanup()?;
            if code == 6 { engine.session.result_code = Some(6); engine.session.shutdown_outcome = Some(error.clone().unwrap_or_else(|| "Source shutdown failed or unknown".into())); engine.session.last_error = error; }
        } else { engine.session.result_code = Some(code); engine.store.transition(&mut engine.session, if code == 5 { session::State::Cancelled } else { session::State::Failed }, error)?; }
        engine.session.completion_confirmed = true; engine.store.save_session(&engine.session)?;
        finish_shutdown(engine, rpc, &binding, code)
    }
}
fn transfer_attempt<S: Read + Write>(engine: &mut Engine<'_>, rpc: &mut Rpc<S>, remote: protocol::SessionInfo) -> io::Result<u8> {
    use session::Decision;
    let active = engine.active()?;
    let local_abort = active.as_ref().filter(|active| matches!(active.decision, Decision::AbortRequested | Decision::Aborted));
    let remote_abort = matches!(remote.decision, Some(Decision::AbortRequested | Decision::Aborted));
    if local_abort.is_some() || remote_abort {
        if local_abort.is_some_and(|active| remote_abort && active.abort_code != remote.abort_code) { return Err(handoff::failure(2, "peer abort outcomes differ")); }
        let code = local_abort.map_or(remote.abort_code, |active| active.abort_code);
        return Err(match code { Some(code @ 3..=5) => handoff::failure(code, "terminal aborted attempt; prior Target contents retained"), Some(_) => handoff::failure(2, "invalid peer abort result"), None => handoff::source_changed("previous aborted attempt requires a fresh Source snapshot") });
    }
    if engine.session.source_ack.is_some() || remote.source_ack.is_some() || engine.session.receiver_receipt.is_some() || remote.receipt.is_some() {
        return finish_pair(engine, rpc, &remote);
    }
    if engine.store.cancelled(&engine.session.session_id)? || remote.state == session::State::CancelRequested {
        cancel_pair(engine, rpc)?;
        if engine.session.plan_id.is_some() { abort_pair(engine, rpc, Some(5))?; }
        engine.session.result_code = Some(5); engine.session.completion_confirmed = true;
        engine.session.cancel_generation = engine.store.cancel_generation(&engine.session.session_id)?;
        engine.store.transition(&mut engine.session, session::State::Cancelled, Some("cancelled before transfer".into()))?;
        return Ok(5);
    }
    if !same_baseline(&engine.info()?.baseline, &remote.baseline) { return Err(handoff::failure(2, "Baseline pointers disagree; pending completion must be recovered first")); }
    let Body::ScanInfo { header: local_header } = engine.scan_begin(None)? else { return Err(invalid("local scan failed")); };
    let Body::ScanInfo { header: remote_header } = call(rpc, Body::ScanBegin { incoming: None })? else { return Err(invalid("peer scan failed")); };
    let remote_manifest = fetch_manifest(rpc, engine.store, &remote_header, &engine.config.profiles[&engine.session.profile])?;
    let source_id = if engine.source() { local_header.manifest_id.clone() } else { remote_header.manifest_id.clone() };
    engine.adopt_unprepared_target(&remote)?;
    let original_source = engine.session.source_manifest_id.as_ref().or(remote.source_manifest_id.as_ref());
    if original_source.is_some_and(|old| old != &source_id) && engine.session.plan_id.is_some() {
        return Err(handoff::source_changed("Source snapshot changed across reconnect; prior Target attempt safely restored"));
    }
    let current_target_id = if engine.source() { &remote_header.manifest_id } else { &local_header.manifest_id };
    let target_id = engine.session.target_manifest_id.as_ref().or(remote.target_manifest_id.as_ref()).unwrap_or(current_target_id).clone();
    let source: handoff::Manifest = engine.store.immutable("manifests", &source_id)?;
    let target: handoff::Manifest = engine.store.immutable("manifests", &target_id)?;
    let _ = remote_manifest;
    send_manifest(rpc, &source)?; send_manifest(rpc, &target)?;
    let baseline_id = engine.info()?.baseline.as_ref().map(|baseline| baseline.session_id.clone());
    let remote_prepare = Body::Prepare { source_manifest_id: source_id.clone(), target_manifest_id: target_id.clone(), baseline_id: baseline_id.clone(), approval: engine.request.approve_initial.clone() };
    let (local_prepared, remote_prepared) = if engine.source() {
        let local = engine.prepare(&source_id, &target_id, baseline_id, engine.request.approve_initial.clone())?;
        (local, call(rpc, remote_prepare)?)
    } else {
        let remote = call(rpc, remote_prepare)?;
        (engine.prepare(&source_id, &target_id, baseline_id, engine.request.approve_initial.clone())?, remote)
    };
    let Body::Prepared { plan_id, approval_digest, conflicts, needs_approval } = local_prepared else { return Err(invalid("local prepare response invalid")); };
    let Body::Prepared { plan_id: other_plan, approval_digest: other_digest, conflicts: other_conflicts, needs_approval: other_approval } = remote_prepared else { return Err(invalid("remote prepare response invalid")); };
    if plan_id != other_plan || approval_digest != other_digest || conflicts != other_conflicts || needs_approval != other_approval { return Err(handoff::failure(2, "peers computed different plans or initial approvals")); }
    if conflicts != 0 { return Ok(3); }
    if needs_approval { return Ok(3); }
    if !engine.request.verify_only {
        let operations = engine.plan()?.operations.len(); let mut buffer = Vec::with_capacity(protocol::MAX_CHUNK); let mut verified_bytes = 0u64;
        for index in 0..operations {
            let operation = engine.plan()?.operations[index].clone();
            if !handoff::needs_file_data(&operation) { continue; }
            engine.check_cancel()?;
            let expected = operation.new.as_ref().unwrap();
            if engine.source() {
                let status = checked(rpc.upload(&operation.mapping, &operation.path, 0, &[])?)?;
                let Body::Chunk { complete, .. } = status else { return Err(invalid("Target staging probe failed")); };
                if !complete {
                    let mut offset = 0;
                    while offset < expected.size {
                        let length = (expected.size - offset).min(protocol::MAX_CHUNK as u64) as u32;
                        engine.read_chunk(&operation.mapping, &operation.path, offset, length, &mut buffer)?;
                        let Body::Chunk { complete, .. } = checked(rpc.upload(&operation.mapping, &operation.path, offset, &buffer)?)? else { return Err(invalid("write_chunk was not acknowledged")); };
                        offset += length as u64;
                        if complete != (offset == expected.size) { return Err(invalid("Target file completion length mismatch")); }
                    }
                }
                verified_bytes += expected.size; engine.session.bytes = verified_bytes; engine.store.save_session(&engine.session)?;
            } else {
                let complete = engine.write_chunk(&operation.mapping, &operation.path, 0, &[])?;
                if !complete {
                    let mut offset = 0;
                    while offset < expected.size {
                        engine.check_cancel()?; let length = (expected.size - offset).min(protocol::MAX_CHUNK as u64) as u32;
                        let Body::Chunk { .. } = checked(rpc.download(&operation.mapping, &operation.path, offset, length, &mut buffer)?)? else { return Err(invalid("read_chunk response invalid")); };
                        let complete = engine.write_chunk(&operation.mapping, &operation.path, offset, &buffer)?;
                        offset += length as u64;
                        if complete != (offset == expected.size) { return Err(invalid("local staged completion length mismatch")); }
                    }
                }
            }
        }
        for index in 0..operations {
            engine.check_cancel()?;
            if engine.source() { if !matches!(call(rpc, Body::Apply { index })?, Body::Applied {}) { return Err(invalid("Target operation not applied")); } }
            else { engine.apply(index)?; }
        }
    }
    if engine.source() { engine.verify()?; if !matches!(call(rpc, Body::Verify {})?, Body::Verified { manifest_id } if manifest_id == source_id) { return Err(invalid("Target final manifest mismatch")); } }
    else { if !matches!(call(rpc, Body::Verify {})?, Body::Verified { manifest_id } if manifest_id == source_id) { return Err(invalid("Source final manifest mismatch")); } engine.verify()?; }
    let remote = get_info(rpc)?;
    finish_pair(engine, rpc, &remote)
}

pub fn execute<S: Read + Write>(config: &HandoffConfig, config_path: &Path, store: &Store, peer: &str, request: &session::Request, rpc: &mut Rpc<S>, negotiated: &Negotiated) -> io::Result<u8> {
    let mut attempt = store.session(&request.session_id)?.map_or(1, |session| session.attempt);
    loop {
        rpc.bind(&request.session_id, attempt)?;
        let mut engine = Engine::open(config, config_path, store, peer, request.clone(), attempt, negotiated)?;
        let opened = call(rpc, Body::OpenSession { request: request.clone() });
        let remote = match opened { Ok(Body::SessionInfo { session }) => session, Ok(_) => return Err(invalid("peer did not open the bound session")), Err(error) => { engine.fail(&error)?; return Err(error); } };
        if remote.session_id != request.session_id || remote.attempt != attempt || remote.fingerprint != engine.session.profile_fingerprint { return Err(invalid("opened session identity/attempt/fingerprint mismatch")); }
        let remote_terminal_abort = remote.abort_code.is_some() && matches!(remote.decision, Some(session::Decision::AbortRequested | session::Decision::Aborted));
        match transfer_attempt(&mut engine, rpc, remote) {
            Ok(code) => return Ok(code),
            Err(mut error) => {
                let active = engine.active()?;
                let committed = engine.session.source_ack.is_some() || active.as_ref().is_some_and(|active| matches!(active.decision, session::Decision::Acknowledged | session::Decision::Committed));
                if !committed && !remote_terminal_abort && active.as_ref().is_none_or(|active| active.abort_code.is_none()) && handoff::error_code(&error) == 4 && !handoff::retryable(&error) {
                    let verification = if engine.source() { engine.verify().map(|_| ()) } else { call(rpc, Body::Verify {}).map(|_| ()) };
                    if let Err(snapshot) = verification {
                        if handoff::error_code(&snapshot) == 5 || handoff::error_code(&snapshot) == 4 && handoff::retryable(&snapshot) { error = snapshot; }
                    }
                }
                let code = handoff::error_code(&error);
                if !committed && engine.session.plan_id.is_some() && engine.active()?.is_some() && matches!(code, 3 | 4 | 5) {
                    if code == 5 { cancel_pair(&mut engine, rpc)?; }
                    if let Err(rollback) = abort_pair(&mut engine, rpc, (!handoff::retryable(&error)).then_some(code)) { engine.fail(&rollback)?; return Err(rollback); }
                    if code == 4 && handoff::retryable(&error) {
                        drop(engine); attempt = attempt.checked_add(1).ok_or_else(|| invalid("attempt exhausted"))?;
                        continue;
                    }
                    engine.session.completion_confirmed = true;
                }
                engine.fail(&error)?;
                if code == 5 && !committed { engine.store.transition(&mut engine.session, session::State::Cancelled, Some("cancellation confirmed; Target originals restored".into()))?; }
                return Err(error);
            }
        }
    }
}

pub fn serve_stream<S: Read + Write>(stream: &mut S, config: &HandoffConfig, config_path: &Path, peer: &str, store: &Store) -> io::Result<()> {
    let mut engine: Option<Engine<'_>> = None;
    let result = serve(stream, config, config_path, peer, store, |envelope, negotiated, buffer| {
        match &envelope.body {
            Body::Poll {} => {
                let mut next = None;
                for id in store.ids("requests")? {
                    let request = store.request(&id)?.ok_or_else(|| invalid("request disappeared"))?;
                    if request.requester != config.device.name || !config.profiles.get(&request.profile).is_some_and(|profile| profile.peer == peer) || !pending(store, &request)? { continue; }
                    let priority = store.session(&id)?.map_or(1, |saved| u8::from(matches!(saved.state, session::State::Created | session::State::WaitingForPeer)));
                    let key = (priority, request.created_at, id);
                    if next.as_ref().is_none_or(|(old, _)| key < *old) { next = Some((key, request)); }
                }
                Ok(Body::Pending { requests: next.into_iter().map(|(_, request)| request).collect() })
            }
            Body::OpenSession { request } => {
                engine = None;
                engine = Some(Engine::open(config, config_path, &store, peer, request.clone(), envelope.attempt, negotiated)?);
                Ok(Body::SessionInfo { session: engine.as_ref().unwrap().info()? })
            }
            _ => engine.as_mut().ok_or_else(|| invalid("open_session required"))?.dispatch(envelope, buffer),
        }
    });
    if let Some(engine) = &mut engine {
        if engine.request.shutdown_requested && (engine.session.state == session::State::ShutdownRequested && engine.session.result_code.is_none() || engine.source() && engine.session.state == session::State::Completed && engine.session.shutdown_outcome.is_none()) {
            let code = if engine.store.cancelled(&engine.session.session_id)? { 5 } else { 6 };
            engine.shutdown_result(&engine.session.binding()?, code, "unknown or not requested: connection closed before shutdown outcome confirmation; not repeated".into())?;
        }
    }
    result
}
pub fn serve_stdio(config: &HandoffConfig, config_path: &Path, peer: &str) -> io::Result<()> {
    let store = Store::open(&config.agent.state_dir)?;
    serve_stream(&mut StdioStream, config, config_path, peer, &store)
}
fn pending(store: &Store, request: &session::Request) -> io::Result<bool> {
    let Some(session) = store.session(&request.session_id)? else { return Ok(true); };
    if store.cancel_generation(&session.session_id)?.is_some_and(|generation| Some(generation) != session.cancel_generation) && session.state != session::State::ShutdownRequested { return Ok(true); }
    if session.state == session::State::Completed && !session.completion_confirmed { return Ok(true); }
    if session.state == session::State::Completed && session.shutdown_requested && session.shutdown_outcome.is_none() { return Ok(true); }
    if session.source_ack.is_some() && !session.completion_confirmed { return Ok(true); }
    if !session.completion_confirmed {
        if let Some(fingerprint) = &session.profile_fingerprint {
            let record = store.profile(&handoff::baseline_key(&session.source, &session.target, fingerprint)?)?;
            if record.active_commit.is_some_and(|active| active.binding.session_id == session.session_id && active.binding.attempt == session.attempt && (active.receipt.is_some() || active.source_ack.is_some() || matches!(active.decision, session::Decision::AbortRequested | session::Decision::Aborted))) { return Ok(true); }
        }
    }
    Ok(!session.state.terminal())
}
fn initialize_waiting(store: &Store, request: &session::Request) -> io::Result<()> {
    if !request.wait || store.session(&request.session_id)?.is_some() { return Ok(()); }
    let _lock = match store.lock(&handoff::digest(&("session", &request.session_id))?) {
        Ok(lock) => lock, Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()), Err(error) => return Err(error),
    };
    if store.session(&request.session_id)?.is_some() { return Ok(()); }
    store.cleanup_temporary("sessions", &request.session_id)?;
    let mut saved = session::Session::new(request)?; store.save_session(&saved)?;
    store.transition(&mut saved, session::State::WaitingForPeer, None)
}
fn restart_delay(now: u64, next: Option<u64>, interval: Duration) -> Duration {
    Duration::from_secs(next.unwrap_or(now).saturating_sub(now).min(interval.as_secs()))
}
pub fn run(config: &HandoffConfig, config_path: &Path) -> io::Result<()> {
    let store = Store::open(&config.agent.state_dir)?; let (_agent, _) = start_agent(&store, &config.device.name)?;
    let interval = config.agent.reconnect_delay()?;
    let mut blocked = BTreeMap::<String, String>::new();
    let mut restart_deadlines = BTreeMap::new();
    let mut shutdown_recovery = Vec::new();
    for saved in store.sessions()? {
        if saved.shutdown_requested && (saved.state == session::State::ShutdownRequested || saved.source == config.device.name && saved.state == session::State::Completed && saved.shutdown_outcome.is_none() || saved.shutdown_outcome.is_some() && saved.result_code.is_none()) { shutdown_recovery.push(saved.session_id.clone()); }
        if saved.state == session::State::RetryPending { restart_deadlines.insert(saved.session_id, Instant::now() + restart_delay(session::now(), saved.next_retry_at, interval)); }
    }
    while !STOP.load(std::sync::atomic::Ordering::SeqCst) {
        recover_shutdown(&store, &mut shutdown_recovery)?;
        for (peer, endpoint) in &config.peers {
            let mut requests = Vec::new();
            for id in store.ids("requests")? {
                let request = store.request(&id)?.ok_or_else(|| invalid("request disappeared"))?;
                if restart_deadlines.get(&id).is_some_and(|deadline| *deadline > Instant::now()) { continue; }
                restart_deadlines.remove(&id);
                if config.profiles.get(&request.profile).is_some_and(|profile| &profile.peer == peer) && pending(&store, &request)? {
                    initialize_waiting(&store, &request)?;
                    let priority = store.session(&id)?.map_or(1, |saved| u8::from(matches!(saved.state, session::State::Created | session::State::WaitingForPeer)));
                    requests.push((priority, request.created_at, request));
                }
            }
            requests.sort_by_key(|(priority, created, _)| (*priority, *created));
            let mut requests: Vec<_> = requests.into_iter().map(|(_, _, request)| request).collect();
            if !endpoint.connect { continue; }
            let result = (|| -> io::Result<()> {
                if let Some(message) = blocked.get(peer) { return Err(handoff::failure(2, message.clone())); }
                let mut rpc = connect_peer(config, peer).map_err(|error| {
                    if error.kind == ssh::ConnectErrorKind::Unavailable { io::Error::new(io::ErrorKind::NotConnected, error) }
                    else { handoff::failure(2, error.to_string()) }
                })?;
                let negotiated = match call(&mut rpc, Body::Hello { hello: hello(config, peer)? })? {
                    Body::Hello { hello } => validate_hello(config, config_path, peer, hello)?,
                    _ => return Err(invalid("peer did not return Hello")),
                };
                store.peer(peer, None, Some(&negotiated.peer.os))?;
                if requests.is_empty() {
                    match call(&mut rpc, Body::Poll {})? { Body::Pending { requests: pending } => requests = pending, _ => return Err(invalid("peer Poll response invalid")) }
                }
                if let Some(request) = requests.first() {
                    if let Err(error) = execute(config, config_path, &store, peer, request, &mut rpc, &negotiated) {
                        eprintln!("{} peer={peer} profile={}: {}", request.session_id, request.profile, crate::logging::diagnostic(&error));
                        let mut local_request = request.clone(); local_request.peer = peer.clone(); store.submit(&local_request)?;
                        let mut saved = match store.session(&request.session_id)? { Some(saved) => saved, None => session::Session::new(&local_request)? };
                        if matches!(saved.state, session::State::Created | session::State::WaitingForPeer) {
                            saved.result_code = Some(handoff::error_code(&error)); saved.next_retry_at = handoff::retryable(&error).then(|| session::now() + interval.as_secs());
                            store.save_session(&saved)?; store.transition(&mut saved, if handoff::retryable(&error) { session::State::RetryPending } else { session::State::Failed }, Some(error.to_string()))?;
                        }
                    }
                }
                Ok(())
            })();
            if let Err(error) = result {
                let diagnostic = format!("device={} peer={peer} config={} state_dir={}: {}", config.device.name, config_path.display(), store.root.display(), crate::logging::diagnostic(&error));
                eprintln!("{diagnostic}");
                store.peer(peer, Some(diagnostic.clone()), None)?;
                if handoff::error_code(&error) == 2 { blocked.insert(peer.clone(), error.to_string()); }
                for request in requests {
                    let mut saved = match store.session(&request.session_id)? { Some(saved) => saved, None => session::Session::new(&request)? };
                    if saved.state.terminal() && !pending(&store, &request)? { continue; }
                    let retry = handoff::retryable(&error); saved.result_code = Some(handoff::error_code(&error));
                    saved.next_retry_at = retry.then(|| session::now() + interval.as_secs()); store.save_session(&saved)?;
                    let state = if !retry { session::State::Failed } else if saved.state == session::State::CancelRequested { session::State::CancelRequested }
                        else if saved.profile_fingerprint.is_some() { session::State::RetryPending } else if request.wait { session::State::WaitingForPeer } else { session::State::Failed };
                    store.transition(&mut saved, state, Some(diagnostic.clone()))?;
                }
            }
        }
        let deadline = Instant::now() + interval;
        while Instant::now() < deadline && !STOP.load(std::sync::atomic::Ordering::SeqCst) { std::thread::sleep(Duration::from_millis(50)); }
    }
    Ok(())
}

pub fn submit(config: &HandoffConfig, config_path: &Path, profile_name: &str, selected_peer: Option<&str>, pull: bool, verify_only: bool, approval: Option<String>, wait: bool, shutdown_source: bool, json: bool) -> io::Result<u8> {
    let profile = config.profiles.get(profile_name).ok_or_else(|| handoff::failure(2, "unknown profile"))?;
    if selected_peer.is_some_and(|peer| peer != profile.peer) || approval.as_deref().is_some_and(|id| !handoff::is_digest(id)) { return Err(handoff::failure(2, "peer override or initial approval digest is invalid")); }
    let store = Store::open(&config.agent.state_dir)?;
    let local = &config.device.name; let peer = &profile.peer;
    let request = session::Request { schema_version: 1, session_id: store.new_id(local)?, requester: local.clone(), connector: if config.peers[peer].connect { local.clone() } else { peer.clone() },
        source: if pull { peer.clone() } else { local.clone() }, target: if pull { local.clone() } else { peer.clone() }, peer: peer.clone(), profile: profile_name.into(), created_at: session::now(),
        shutdown_requested: shutdown_source, approve_initial: approval, wait, verify_only };
    store.submit(&request)?;
    let availability = require_agent(&store);
    if let Err(error) = &availability { if error.kind() != io::ErrorKind::NotConnected { return Err(availability.unwrap_err()); } }
    if wait || availability.is_err() {
        let mut result = session::Session::new(&request)?;
        if wait { result.state = session::State::WaitingForPeer; }
        if availability.is_err() { result.last_error = Some(format!("AgentUnavailable: run agent run --config {}; request is durable but not completed", config_path.display())); }
        print_result(&result, json)?; return Ok(if wait { 0 } else { 1 });
    }
    let dispatch_deadline = Instant::now() + config.agent.reconnect_delay()? + Duration::from_secs(30);
    loop {
        if STOP.load(std::sync::atomic::Ordering::SeqCst) {
            match store.cancel(&request.session_id) { Ok(session) => print_result(&session, json)?, Err(error) => eprintln!("Cancel not confirmed: {error}") }
            return Ok(130);
        }
        if let Some(session) = store.session(&request.session_id)? {
            let shutdown_pending = session.shutdown_requested && matches!(session.state, session::State::Completed | session::State::ShutdownRequested) && (session.shutdown_outcome.is_none() || session.result_code.is_none());
            if session.state.terminal() && (session.state != session::State::Completed || session.completion_confirmed) && !shutdown_pending || session.state == session::State::RetryPending {
                print_result(&session, json)?; return Ok(session.exit_code());
            }
        }
        if Instant::now() >= dispatch_deadline && store.session(&request.session_id)?.is_none_or(|saved| matches!(saved.state, session::State::Created | session::State::WaitingForPeer)) {
            let mut result = store.cancel(&request.session_id)?; result.last_error = Some("Connector did not claim request before deadline; cancellation requested, not confirmed".into());
            print_result(&result, json)?; return Ok(1);
        }
        if let Err(error) = require_agent(&store) {
            eprintln!("{}: {}; request remains durable, not completed", request.session_id, crate::logging::diagnostic(&error)); return Ok(1);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}
fn print_result(session: &session::Session, json: bool) -> io::Result<()> {
    eprintln!("{}: {}", session.session_id, handoff::UNSUPPORTED_ATTRIBUTES);
    if json { println!("{}", serde_json::to_string(&session.result()).map_err(io::Error::other)?); }
    else { println!("{} {} {}→{} bytes={} changed={} deleted={} conflicts={} error={:?} shutdown={:?}", session.session_id, session.state.label(), session.source, session.target, session.bytes, session.changed, session.deleted, session.conflicts, session.last_error, session.shutdown_outcome); }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Fixture(std::path::PathBuf);
    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("filedrust-agent-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
            fs::create_dir(&path).unwrap(); Self(fs::canonicalize(path).unwrap())
        }
        fn config(&self, device: &str, peer: &str, connect: bool) -> (HandoffConfig, std::path::PathBuf) {
            let path = self.0.join(format!("{device}.toml"));
            fs::write(&path, format!(r#"
[device]
name = "{device}"
[agent]
state_dir = "./state-{device}"
[peers.{peer}]
connect = {connect}
{}
[profiles.dev]
peer = "{peer}"
allow_protected_paths = {}
[[profiles.dev.paths]]
id = "work"
local_path = "./{device}"
remote_path = "./{peer}"
"#, if connect { "host='localhost'\nuser='test'\nssh_key='./key'\nknown_hosts='./known_hosts'" } else { "" }, cfg!(target_os = "macos"))).unwrap();
            (crate::configure::get_handoff_config(&path).unwrap(), path)
        }
    }
    impl Drop for Fixture { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }
    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap(); let server = listener.accept().unwrap().0;
        for stream in [&client, &server] { stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap(); stream.set_write_timeout(Some(Duration::from_secs(3))).unwrap(); }
        (client, server)
    }
    #[test]
    fn forced_identity_reciprocal_roots_and_policies_are_checked_before_scanning() {
        let fixture = Fixture::new(); let (a, ap) = fixture.config("a", "b", true); let (b, bp) = fixture.config("b", "a", false);
        let ah = hello(&a, "b").unwrap(); let bh = hello(&b, "a").unwrap();
        assert_eq!(validate_hello(&a, &ap, "b", bh.clone()).unwrap().fingerprints, validate_hello(&b, &bp, "a", ah.clone()).unwrap().fingerprints);
        let mut bad = ah.clone(); bad.device = "intruder".into(); assert!(validate_hello(&b, &bp, "a", bad).is_err());
        let mut bad = ah.clone(); bad.connect = false; assert!(validate_hello(&b, &bp, "a", bad).is_err());
        let mut bad = ah.clone(); bad.profiles.get_mut("dev").unwrap().remote_paths.insert("work".into(), "./outside".into()); assert!(validate_hello(&b, &bp, "a", bad).is_err());
        let mut bad = ah; bad.profiles.get_mut("dev").unwrap().delete_policy = crate::configure::DeletePolicy::None; assert!(validate_hello(&b, &bp, "a", bad).is_err());
        assert!(!fixture.0.join("a").exists()); assert!(!fixture.0.join("b").exists());
    }
    #[test]
    fn authenticated_protocol_streams_real_scoped_files_and_refuses_escape() {
        let fixture = Fixture::new(); let (a, _) = fixture.config("a", "b", true); let (b, bp) = fixture.config("b", "a", false);
        fs::create_dir(fixture.0.join("b")).unwrap();
        let data: Vec<u8> = (0..100_000).map(|index| (index % 251) as u8).collect(); fs::write(fixture.0.join("b/source"), &data).unwrap(); fs::write(fixture.0.join("outside"), b"untouched").unwrap();
        let store = Store::open(&b.agent.state_dir).unwrap(); let (_agent, _) = start_agent(&store, "b").unwrap();
        let scan = handoff::scan_profile(&b.profiles["dev"], true, false).unwrap();
        let root = storage::open_directory(&fixture.0.join("b")).unwrap(); let mut options = OpenOptions::new(); options.write(true).create_new(true);
        let mut staged = storage::open_file_nofollow(&root, OsStr::new("stage"), &options).unwrap();
        let (client, mut server) = pair();
        let thread = std::thread::spawn(move || {
            serve(&mut server, &b, &bp, "a", &store, |envelope, _, buffer| match &envelope.body {
                Body::OpenSession { .. } => Ok(Body::Applied {}),
                Body::ReadChunk { mapping, path, offset, length } => { read_file_chunk(&b.profiles["dev"], &scan, mapping, path, *offset, *length, buffer)?; Ok(Body::Chunk { length: *length, complete: false }) }
                Body::WriteChunk { offset, length, .. } => { let complete = write_file_chunk(&mut staged, *offset, buffer, 100_000)?; Ok(Body::Chunk { length: *length, complete }) }
                _ => Err(invalid("request is not accepted by this test session")),
            })
        });
        let mut rpc = Rpc::new(client); assert!(matches!(rpc.request(Body::Hello { hello: hello(&a, "b").unwrap() }).unwrap(), Body::Hello { .. }));
        let id = "a".repeat(64); rpc.bind(&id, 1).unwrap();
        let request = session::Request { schema_version: 1, session_id: id, requester: "a".into(), connector: "a".into(), source: "b".into(), target: "a".into(), peer: "b".into(), profile: "dev".into(), created_at: session::now(), shutdown_requested: false, approve_initial: None, wait: false, verify_only: false };
        rpc.request(Body::OpenSession { request }).unwrap(); let mut output = Vec::new(); let mut buffer = Vec::new();
        for offset in [0, protocol::MAX_CHUNK] {
            let length = (data.len() - offset).min(protocol::MAX_CHUNK) as u32;
            assert!(matches!(rpc.download("work", "source", offset as u64, length, &mut buffer).unwrap(), Body::Chunk { .. })); output.extend_from_slice(&buffer);
            assert!(matches!(rpc.upload("work", "stage", offset as u64, &buffer).unwrap(), Body::Chunk { .. }));
        }
        assert_eq!(output, data);
        assert!(matches!(rpc.download("work", "../outside", 0, 1, &mut buffer).unwrap(), Body::Error { .. }));
        drop(rpc); assert!(thread.join().unwrap().is_err());
        assert_eq!(fs::read(fixture.0.join("b/stage")).unwrap(), data); assert_eq!(fs::read(fixture.0.join("outside")).unwrap(), b"untouched");
    }
    #[test]
    fn server_without_a_live_local_agent_refuses_before_reading_frames() {
        let fixture = Fixture::new(); let (config, path) = fixture.config("b", "a", false); let store = Store::open(&config.agent.state_dir).unwrap();
        assert_eq!(serve(&mut io::Cursor::new(Vec::new()), &config, &path, "a", &store, |_, _, _| unreachable!()).unwrap_err().kind(), io::ErrorKind::NotConnected);
    }

    fn request(store: &Store, pull: bool, approval: Option<String>) -> session::Request {
        session::Request { schema_version: 1, session_id: store.new_id("a").unwrap(), requester: "a".into(), connector: "a".into(),
            source: if pull { "b" } else { "a" }.into(), target: if pull { "a" } else { "b" }.into(), peer: "b".into(), profile: "dev".into(),
            created_at: session::now(), shutdown_requested: false, approve_initial: approval, wait: false, verify_only: false }
    }
    fn transfer(fixture: &Fixture, request: &session::Request) -> io::Result<u8> {
        let (a, ap) = fixture.config("a", "b", true); let (b, bp) = fixture.config("b", "a", false);
        let sa = Store::open(&a.agent.state_dir).unwrap(); let sb = Store::open(&b.agent.state_dir).unwrap();
        let (_aa, _) = start_agent(&sa, "a").unwrap(); let (_ab, _) = start_agent(&sb, "b").unwrap(); sa.submit(request).unwrap();
        let (client, mut server) = pair();
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| serve_stream(&mut server, &b, &bp, "a", &sb));
            let mut rpc = Rpc::new(client);
            let Body::Hello { hello: peer } = rpc.request(Body::Hello { hello: hello(&a, "b").unwrap() }).unwrap() else { panic!("Hello missing") };
            let negotiated = validate_hello(&a, &ap, "b", peer).unwrap();
            let result = execute(&a, &ap, &sa, "b", request, &mut rpc, &negotiated);
            drop(rpc); assert!(worker.join().unwrap().is_err()); result
        })
    }
    #[test]
    fn verified_push_then_pull_preserves_unchanged_files_and_advances_shared_baseline() {
        let fixture = Fixture::new(); fs::create_dir(fixture.0.join("a")).unwrap();
        fs::create_dir(fixture.0.join("a/empty")).unwrap(); fs::write(fixture.0.join("a/file"), b"first").unwrap();
        let (a, _) = fixture.config("a", "b", true); let sa = Store::open(&a.agent.state_dir).unwrap();
        let first = request(&sa, false, None); assert_eq!(transfer(&fixture, &first).unwrap(), 3);
        assert!(!fixture.0.join("b").exists());
        let saved = sa.session(&first.session_id).unwrap().unwrap();
        let plan: handoff::Plan = sa.immutable("plans", saved.plan_id.as_deref().unwrap()).unwrap();
        let approved = request(&sa, false, Some(plan.approval_digest)); assert_eq!(transfer(&fixture, &approved).unwrap(), 0);
        assert_eq!(fs::read(fixture.0.join("b/file")).unwrap(), b"first"); assert!(fixture.0.join("b/empty").is_dir());
        assert!(crate::sync_queue::is_internal_path(&fixture.0.join("b/.filedrust-handoff")));
        let old = fs::metadata(fixture.0.join("b/file")).unwrap();
        let noop = request(&sa, false, None); assert_eq!(transfer(&fixture, &noop).unwrap(), 0);
        assert_eq!(old.modified().unwrap(), fs::metadata(fixture.0.join("b/file")).unwrap().modified().unwrap());
        #[cfg(unix)] { use std::os::unix::fs::MetadataExt; assert_eq!(old.ino(), fs::metadata(fixture.0.join("b/file")).unwrap().ino()); }
        fs::write(fixture.0.join("b/file"), b"reverse").unwrap(); fs::remove_dir(fixture.0.join("b/empty")).unwrap();
        let reverse = request(&sa, true, None); assert_eq!(transfer(&fixture, &reverse).unwrap(), 0);
        assert_eq!(fs::read(fixture.0.join("a/file")).unwrap(), b"reverse"); assert!(!fixture.0.join("a/empty").exists());
        let (b, _) = fixture.config("b", "a", false); let sb = Store::open(&b.agent.state_dir).unwrap();
        let result = sa.session(&reverse.session_id).unwrap().unwrap();
        let key = handoff::baseline_key("a", "b", result.profile_fingerprint.as_deref().unwrap()).unwrap();
        assert_eq!(sa.profile(&key).unwrap().baseline.unwrap().session_id, reverse.session_id);
        assert_eq!(serde_json::to_value(sa.profile(&key).unwrap()).unwrap(), serde_json::to_value(sb.profile(&key).unwrap()).unwrap());
        assert!(result.completion_confirmed); assert_eq!(result.bytes, 7);
        fs::write(fixture.0.join("a/file"), b"own-a").unwrap(); fs::write(fixture.0.join("b/file"), b"own-b").unwrap();
        let conflict = request(&sa, false, None); assert_eq!(transfer(&fixture, &conflict).unwrap(), 3);
        assert_eq!(fs::read(fixture.0.join("a/file")).unwrap(), b"own-a"); assert_eq!(fs::read(fixture.0.join("b/file")).unwrap(), b"own-b");
        assert_eq!(sa.profile(&key).unwrap().baseline.unwrap().session_id, reverse.session_id);
    }
    #[test]
    fn corrupted_stage_never_replaces_target_and_abort_restores_verified_original() {
        for corrupt in [true, false] {
            let fixture = Fixture::new(); fs::create_dir(fixture.0.join("a")).unwrap(); fs::create_dir(fixture.0.join("b")).unwrap();
            fs::write(fixture.0.join("a/file"), b"new").unwrap(); fs::write(fixture.0.join("b/file"), b"old").unwrap();
            let (a, _) = fixture.config("a", "b", true); let (b, bp) = fixture.config("b", "a", false);
            let store = Store::open(&b.agent.state_dir).unwrap(); let (_agent, _) = start_agent(&store, "b").unwrap();
            let negotiated = validate_hello(&b, &bp, "a", hello(&a, "b").unwrap()).unwrap();
            let source = handoff::scan_profile(&a.profiles["dev"], true, negotiated.unix_mode).unwrap().manifest;
            let target = handoff::scan_profile(&b.profiles["dev"], false, negotiated.unix_mode).unwrap().manifest;
            let approval = handoff::approval_digest("a", "b", &negotiated.fingerprints["dev"], &source, &target).unwrap();
            let mut request = request(&store, false, Some(approval.clone())); request.requester = "a".into();
            let mut engine = Engine::open(&b, &bp, &store, "a", request, 1, &negotiated).unwrap();
            engine.scan_begin(None).unwrap();
            let source_id = store.put_immutable("manifests", &source).unwrap(); let target_id = store.put_immutable("manifests", &target).unwrap();
            assert_eq!(handoff::error_code(&engine.prepare(&source_id, &target_id, None, None).unwrap_err()), 2);
            assert_eq!(fs::read(fixture.0.join("b/file")).unwrap(), b"old");
            engine.prepare(&source_id, &target_id, None, Some(approval)).unwrap();
            if corrupt {
                assert_eq!(handoff::error_code(&engine.write_chunk("work", "file", 0, b"bad").unwrap_err()), 4);
                assert!(store.profile(&engine.key).unwrap().baseline.is_none());
            } else {
                assert!(engine.write_chunk("work", "file", 0, b"new").unwrap()); engine.apply(0).unwrap();
                assert_eq!(fs::read(fixture.0.join("b/file")).unwrap(), b"new");
                let binding = engine.session.binding().unwrap(); engine.abort(&binding, false, Some(4)).unwrap();
                assert_eq!(store.profile(&engine.key).unwrap().active_commit.unwrap().decision, session::Decision::Aborted);
            }
            assert_eq!(fs::read(fixture.0.join("b/file")).unwrap(), b"old");
            assert_ne!(store.session(&engine.session.session_id).unwrap().unwrap().state, session::State::Completed);
        }
    }
    #[cfg(windows)]
    #[test]
    fn interrupted_directory_republication_restores_identity_and_preserves_concurrent_child() {
        let fixture = Fixture::new(); fs::create_dir(fixture.0.join("a")).unwrap(); fs::create_dir(fixture.0.join("b")).unwrap();
        fs::create_dir(fixture.0.join("a/new")).unwrap();
        let (a, _) = fixture.config("a", "b", true); let (b, bp) = fixture.config("b", "a", false);
        let store = Store::open(&b.agent.state_dir).unwrap(); let (_agent, _) = start_agent(&store, "b").unwrap();
        let negotiated = validate_hello(&b, &bp, "a", hello(&a, "b").unwrap()).unwrap();
        let source = handoff::scan_profile(&a.profiles["dev"], true, false).unwrap().manifest;
        let target = handoff::scan_profile(&b.profiles["dev"], false, false).unwrap().manifest;
        let approval = handoff::approval_digest("a", "b", &negotiated.fingerprints["dev"], &source, &target).unwrap();
        let request = request(&store, false, Some(approval.clone()));
        let mut engine = Engine::open(&b, &bp, &store, "a", request.clone(), 1, &negotiated).unwrap(); engine.scan_begin(None).unwrap();
        let source_id = store.put_immutable("manifests", &source).unwrap(); let target_id = store.put_immutable("manifests", &target).unwrap();
        engine.prepare(&source_id, &target_id, None, Some(approval.clone())).unwrap(); engine.apply(0).unwrap();
        let plan: handoff::Plan = store.immutable("plans", engine.session.plan_id.as_deref().unwrap()).unwrap(); assert_eq!(plan.operations.len(), 1);
        let mut progress = store.progress(&engine.session, 0, &plan.operations[0]).unwrap().unwrap();
        progress.applied = false; store.save_progress(&engine.session, &progress, &plan.operations[0]).unwrap();
        let root = storage::open_directory(&fixture.0.join("b")).unwrap();
        let recovery_path = fixture.0.join("b/.filedrust-handoff").join(&engine.session.session_id).join("1/staging");
        let staging = storage::open_directory(&recovery_path).unwrap();
        storage::publish_new_entry(&root, OsStr::new("new"), &staging, OsStr::new("recovery-0")).unwrap();
        fs::write(recovery_path.join("recovery-0/user"), b"concurrent data").unwrap(); drop(staging); drop(root); drop(engine);
        let mut recovered = Engine::open(&b, &bp, &store, "a", request, 1, &negotiated).unwrap(); recovered.scan_begin(None).unwrap();
        assert_eq!(fs::read(fixture.0.join("b/new/user")).unwrap(), b"concurrent data");
        assert_eq!(handoff::error_code(&recovered.prepare(&source_id, &target_id, None, Some(approval)).unwrap_err()), 3);
        assert!(store.profile(&recovered.key).unwrap().baseline.is_none()); assert!(!recovery_path.join("recovery-0").exists());
    }
    #[test]
    fn scheduled_request_is_durable_waiting_and_clock_jump_cannot_extend_retry_interval() {
        let fixture = Fixture::new(); let (config, _) = fixture.config("a", "b", true); let store = Store::open(&config.agent.state_dir).unwrap();
        let mut request = request(&store, false, None); request.wait = true; store.submit(&request).unwrap(); initialize_waiting(&store, &request).unwrap();
        let reopened = Store::existing(&config.agent.state_dir).unwrap().unwrap(); let saved = reopened.session(&request.session_id).unwrap().unwrap();
        assert_eq!(saved.state, session::State::WaitingForPeer); assert_eq!((saved.source.as_str(), saved.target.as_str()), ("a", "b"));
        assert_eq!(restart_delay(100, Some(90), Duration::from_secs(30)), Duration::ZERO);
        assert_eq!(restart_delay(100, Some(u64::MAX), Duration::from_secs(30)), Duration::from_secs(30));
        assert!(!fixture.0.join("a").exists()); assert!(!fixture.0.join("b").exists());
    }
    #[test]
    fn cancelled_offline_request_finishes_on_both_peers_without_scanning_or_retrying() {
        let fixture = Fixture::new(); fs::create_dir(fixture.0.join("a")).unwrap(); fs::write(fixture.0.join("a/keep"), b"keep").unwrap();
        let (a, _) = fixture.config("a", "b", true); let store = Store::open(&a.agent.state_dir).unwrap();
        let request = request(&store, false, None); store.submit(&request).unwrap(); store.cancel(&request.session_id).unwrap();
        assert_eq!(transfer(&fixture, &request).unwrap(), 5);
        let (b, _) = fixture.config("b", "a", false); let target = Store::open(&b.agent.state_dir).unwrap();
        for store in [&store, &target] { assert_eq!(store.session(&request.session_id).unwrap().unwrap().state, session::State::Cancelled); assert!(!pending(store, &request).unwrap()); }
        assert_eq!(fs::read(fixture.0.join("a/keep")).unwrap(), b"keep"); assert!(!fixture.0.join("b").exists());
    }
    #[test]
    fn shutdown_requires_live_local_source_proofs_and_never_replays_after_restart() {
        for case in ["success", "adapter_error", "denied", "revoked", "changed", "cancel", "no_request", "no_live", "incomplete", "conflict", "stale_binding", "wrong_target", "old_completion", "crash", "requester_target"] {
            let fixture = Fixture::new();
            for device in ["a", "b"] { fs::create_dir(fixture.0.join(device)).unwrap(); fs::write(fixture.0.join(device).join("file"), b"value").unwrap(); }
            let (mut a, ap) = fixture.config("a", "b", true); let (b, bp) = fixture.config("b", "a", false);
            if case != "denied" { a.profiles.get_mut("dev").unwrap().allow_source_shutdown = true; fs::write(&ap, fs::read_to_string(&ap).unwrap().replace("[profiles.dev]", "[profiles.dev]\nallow_source_shutdown=true")).unwrap(); }
            let sa = Store::open(&a.agent.state_dir).unwrap(); let sb = Store::open(&b.agent.state_dir).unwrap();
            let (aa, _) = start_agent(&sa, "a").unwrap(); let (_ab, _) = start_agent(&sb, "b").unwrap();
            let na = validate_hello(&a, &ap, "b", hello(&b, "a").unwrap()).unwrap(); let nb = validate_hello(&b, &bp, "a", hello(&a, "b").unwrap()).unwrap();
            let initial = handoff::scan_profile(&a.profiles["dev"], true, na.unix_mode).unwrap().manifest;
            let mut request = request(&sa, false, None); request.shutdown_requested = case != "no_request";
            request.approve_initial = Some(handoff::approval_digest("a", "b", &na.fingerprints["dev"], &initial, &initial).unwrap());
            if case == "requester_target" { request.requester = "b".into(); let mut original = request.clone(); original.peer = "a".into(); sb.submit(&original).unwrap(); }
            sa.submit(&request).unwrap();
            let mut source = Engine::open(&a, &ap, &sa, "b", request.clone(), 1, &na).unwrap(); let mut target = Engine::open(&b, &bp, &sb, "a", request.clone(), 1, &nb).unwrap();
            source.scan_begin(None).unwrap(); target.scan_begin(None).unwrap();
            let manifest = source.scan.as_ref().unwrap().manifest.clone(); let id = sa.put_immutable("manifests", &manifest).unwrap(); sb.put_immutable("manifests", &manifest).unwrap();
            let approval = handoff::approval_digest("a", "b", source.session.profile_fingerprint.as_deref().unwrap(), &manifest, &manifest).unwrap();
            source.prepare(&id, &id, None, Some(approval.clone())).unwrap(); target.prepare(&id, &id, None, Some(approval)).unwrap();
            source.verify().unwrap(); target.verify().unwrap(); let receipt = target.receiver_commit().unwrap(); let ack = source.acknowledge_source(receipt.clone()).unwrap();
            target.acknowledge_target(receipt, ack).unwrap(); let binding = source.session.binding().unwrap(); source.confirm(&binding, None).unwrap(); target.confirm(&binding, Some(0)).unwrap();
            let mut calls = 0;
            if case == "old_completion" || case == "crash" {
                if case == "crash" { source.shutdown_intent(&binding).unwrap(); }
                drop(source); drop(aa); let (_new_agent, _) = start_agent(&sa, "a").unwrap();
                if case == "crash" { let mut ids = vec![request.session_id.clone()]; recover_shutdown(&sa, &mut ids).unwrap(); assert!(ids.is_empty()); }
                let mut recovered = Engine::open(&a, &ap, &sa, "b", request.clone(), 1, &na).unwrap();
                if case == "old_completion" { target.verify().unwrap(); recovered.confirm(&binding, None).unwrap(); }
                let Body::ShutdownResult { result_code, .. } = recovered.shutdown_with(&binding, || { calls += 1; Ok(()) }).unwrap() else { panic!("missing outcome") };
                assert_eq!(result_code, 6); assert_eq!(calls, 0); continue;
            }
            if case == "revoked" { fs::write(&ap, fs::read_to_string(&ap).unwrap().replace("allow_source_shutdown=true", "allow_source_shutdown=false")).unwrap(); }
            if case == "changed" { fs::write(fixture.0.join("a/file"), b"changed").unwrap(); }
            if case == "cancel" { sa.cancel(&request.session_id).unwrap(); }
            if case == "no_live" { source.live_completion = false; }
            if case == "incomplete" { source.session.state = session::State::Verifying; }
            if case == "conflict" { source.session.conflicts = 1; }
            let mut supplied = binding.clone(); if case == "stale_binding" { supplied.attempt += 1; }
            let result = if case == "wrong_target" { target.shutdown_with(&supplied, || { calls += 1; Ok(()) }) }
                else { source.shutdown_with(&supplied, || { calls += 1;
                    let saved = sa.session(&request.session_id)?.unwrap(); assert_eq!(saved.state, session::State::ShutdownRequested); assert!(saved.result_code.is_none());
                    if case == "adapter_error" { Err(io::Error::new(io::ErrorKind::PermissionDenied, "native shutdown denied")) } else { Ok(()) }
                }) };
            let code = match result { Ok(Body::ShutdownResult { result_code, .. }) => result_code, Err(error) => handoff::error_code(&error), _ => panic!("missing shutdown outcome") };
            let expected = match case { "success" | "requester_target" => 0, "adapter_error" | "denied" | "revoked" => 6, "changed" => 4, "cancel" => 5, _ => 2 };
            assert_eq!(code, expected, "{case}"); assert_eq!(calls, usize::from(matches!(case, "success" | "requester_target" | "adapter_error")), "{case}");
            assert_eq!(sa.profile(&source.key).unwrap().baseline.unwrap().session_id, request.session_id);
            if matches!(case, "success" | "requester_target" | "adapter_error") { source.shutdown_with(&binding, || { calls += 1; Ok(()) }).unwrap(); assert_eq!(calls, 1); }
            assert_eq!(fs::read(fixture.0.join("b/file")).unwrap(), b"value");
        }
    }
}
