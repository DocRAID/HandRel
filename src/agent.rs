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
                store.peer(bound_peer, None)?;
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
                    Err(err) => Body::Error { code: if matches!(err.kind(), io::ErrorKind::PermissionDenied | io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData) { 2 } else { 1 },
                        retryable: matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe), message: err.to_string() },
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
        let store = Store::open(&b.agent.state_dir).unwrap(); let _agent = store.lock("agent").unwrap();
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
}
