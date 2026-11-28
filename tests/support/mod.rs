use std::fs::{self, File};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

mod process;
pub use process::Process;
use process::{checked, executable, path_text, user, OpenSsh};
pub struct Lab { pub root: PathBuf, pub address: SocketAddr, pub connector: &'static str, _sshd: OpenSsh }
fn quote(path: &Path) -> String {
    let text = path_text(path);
    if cfg!(windows) { assert!(!text.contains('"')); format!("\"{text}\"") }
    else { format!("'{}'", text.replace('\'', "'\\''")) }
}
impl Lab {
    pub fn new(connector: &'static str) -> Self {
        let root = process::sandbox("handoff"); process::keys(&root);
        let listener_device = if connector == "a" { "b" } else { "a" };
        let forced = format!("{} --config {} agent serve --peer {connector}", quote(Path::new(env!("CARGO_BIN_EXE_fileDRust"))), quote(&root.join(format!("{listener_device}.toml"))));
        let forced = forced.replace('\\', "\\\\").replace('"', "\\\"");
        fs::write(root.join("authorized_keys"), format!("restrict,command=\"{forced}\" {}", fs::read_to_string(root.join("client_key.pub")).unwrap())).unwrap();
        #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; fs::set_permissions(root.join("authorized_keys"), fs::Permissions::from_mode(0o600)).unwrap(); }
        let server = OpenSsh::start(&root, ""); let address = server.address;
        let username = user();
        for (device, peer) in [("a", "b"), ("b", "a")] {
            let outbound = device == connector;
            fs::write(root.join(format!("{device}.toml")), format!("[device]\nname={device:?}\n[agent]\nstate_dir=\"./state-{device}\"\nreconnect_interval=\"1s\"\n[peers.{peer}]\nconnect={outbound}\n{}[profiles.dev]\npeer={peer:?}\nallow_source_shutdown=false\nallow_protected_paths={}\n[[profiles.dev.paths]]\nid=\"work\"\nlocal_path=\"./{device}\"\nremote_path=\"./{peer}\"\n", if outbound { format!("host=\"127.0.0.1\"\nport={}\nuser={}\nssh_key=\"./client_key\"\nknown_hosts=\"./known_hosts\"\n", address.port(), toml::Value::String(username.clone())) } else { String::new() }, cfg!(target_os="macos"))).unwrap();
        }
        Self { root, address, connector, _sshd: server }
    }
    pub fn agent(&self, device: &str) -> Process {
        let child = Command::new(env!("CARGO_BIN_EXE_fileDRust")).args(["--config", &format!("{device}.toml"), "agent", "run"]).current_dir(&self.root).stdin(Stdio::null()).stdout(Stdio::null()).stderr(File::create(self.root.join(format!("agent-{device}.log"))).unwrap()).spawn().unwrap();
        let mut process = Process(child); let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(lock) = File::open(self.root.join(format!("state-{device}/locks/agent.lock"))) {
                if matches!(lock.try_lock(), Err(fs::TryLockError::WouldBlock)) { return process; }
            }
            assert!(process.0.try_wait().unwrap().is_none() && Instant::now() < deadline, "agent startup: {}", self.logs()); std::thread::sleep(Duration::from_millis(10));
        }
    }
    pub fn cli(&self, device: &str, args: &[&str]) -> (i32, serde_json::Value) {
        let out = self.root.join("cli.out"); let err = self.root.join("cli.err");
        let mut command = Command::new(env!("CARGO_BIN_EXE_fileDRust")); command.args(["--config", &format!("{device}.toml"), "--json"]).args(args).current_dir(&self.root).stdin(Stdio::null()).stdout(File::create(&out).unwrap()).stderr(File::create(&err).unwrap());
        let mut process = Process(command.spawn().unwrap()); let deadline = Instant::now() + Duration::from_secs(12);
        let status = loop { if let Some(status) = process.0.try_wait().unwrap() { break status; } assert!(Instant::now() < deadline, "CLI deadline: {}", self.logs()); std::thread::sleep(Duration::from_millis(10)); };
        let bytes = fs::read(out).unwrap(); let value = serde_json::from_slice(&bytes).unwrap_or_else(|error| panic!("CLI JSON: {error}; stdout={}; {}", String::from_utf8_lossy(&bytes), self.logs()));
        (status.code().unwrap(), value)
    }
    pub fn logs(&self) -> String { ["sshd.log", "agent-a.log", "agent-b.log", "cli.err"].iter().map(|name| format!("{name}: {}", fs::read_to_string(self.root.join(name)).unwrap_or_default())).collect::<Vec<_>>().join("\n") }
}
impl Drop for Lab { fn drop(&mut self) { let _ = self._sshd.child.0.kill(); let _ = self._sshd.child.0.wait(); let _ = fs::remove_dir_all(&self.root); } }

impl Lab {
    pub fn wait_session(&self, device: &str, id: &str, state: &str) -> serde_json::Value {
        let path = self.root.join(format!("state-{device}/sessions/{id}.json"));
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match fs::read(&path) {
                Ok(bytes) => {
                    let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    if value["state"] == state && (state != "COMPLETED" || value["completion_confirmed"] == true) { return value; }
                    assert!(!matches!(value["state"].as_str(), Some("FAILED" | "CONFLICT")), "{value}; {}", self.logs());
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {},
                Err(error) => panic!("session read: {error}"),
            }
            assert!(Instant::now() < deadline, "session {id} never reached {state}; {}", self.logs());
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Lab {
    pub fn wait_result(&self, device: &str, id: &str, code: u8) -> serde_json::Value {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let path = self.root.join(format!("state-{device}/sessions/{id}.json"));
            let value: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
            if value["result_code"] == code { return value; }
            assert!(Instant::now() < deadline, "missing result {code}: {value}; {}", self.logs());
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Lab {
    pub fn fault(&self, phase: &str) {
        let proxy = self.root.join(if cfg!(windows) { "proxy.exe" } else { "proxy" });
        let mut compiler = Command::new(executable("rustc"));
        compiler.arg("--edition=2021").arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/proxy.rs")).arg("-o").arg(&proxy);
        checked(compiler);
        let listener = if self.connector == "a" { "b" } else { "a" };
        let command = [proxy, PathBuf::from(env!("CARGO_BIN_EXE_fileDRust")), self.root.join(format!("{listener}.toml")), PathBuf::from(self.connector), PathBuf::from(phase), self.root.clone()]
            .iter().map(|path| quote(path)).collect::<Vec<_>>().join(" ");
        let command = command.replace('\\', "\\\\").replace('"', "\\\"");
        fs::write(self.root.join("authorized_keys"), format!("restrict,command=\"{command}\" {}", fs::read_to_string(self.root.join("client_key.pub")).unwrap())).unwrap();
    }
    pub fn barrier(&self) -> serde_json::Value {
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            match fs::read(self.root.join("fault.reached")) {
                Ok(bytes) => return serde_json::from_slice(&bytes).unwrap(),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {},
                Err(error) => panic!("barrier read: {error}"),
            }
            assert!(Instant::now() < deadline, "fault barrier deadline; {}", self.logs());
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    pub fn resume(&self) {
        fs::write(self.root.join("fault.release"), "kill").unwrap();
        fs::write(self.root.join("fault.resume"), "resume").unwrap();
    }
}

impl Lab {
    pub fn login(&self, key: &Path) -> Result<ssh2::Session, ssh2::Error> {
        let socket = std::net::TcpStream::connect_timeout(&self.address, Duration::from_secs(2)).unwrap();
        let mut session = ssh2::Session::new().unwrap(); session.set_tcp_stream(socket); session.set_timeout(5000); session.handshake().unwrap();
        let mut hosts = session.known_hosts().unwrap(); hosts.read_file(&self.root.join("known_hosts"), ssh2::KnownHostFileKind::OpenSSH).unwrap();
        assert!(matches!(hosts.check_port("127.0.0.1", self.address.port(), session.host_key().unwrap().0), ssh2::CheckResult::Match));
        session.userauth_pubkey_file(&user(), None, key, None)?; Ok(session)
    }
    pub fn ssh(&self) -> ssh2::Session { self.login(&self.root.join("client_key")).unwrap() }
}
pub fn control(channel: &mut ssh2::Channel, value: &serde_json::Value) -> serde_json::Value {
    use std::io::{Read, Write};
    let bytes = serde_json::to_vec(value).unwrap(); let mut header = [1u8; 5]; header[1..].copy_from_slice(&(bytes.len() as u32).to_be_bytes());
    channel.write_all(&header).unwrap(); channel.write_all(&bytes).unwrap(); channel.flush().unwrap();
    channel.read_exact(&mut header).unwrap(); assert_eq!(header[0], 1);
    let size = u32::from_be_bytes(header[1..].try_into().unwrap()) as usize; assert!(size <= 1024 * 1024);
    let mut bytes = vec![0; size]; channel.read_exact(&mut bytes).unwrap(); serde_json::from_slice(&bytes).unwrap()
}
