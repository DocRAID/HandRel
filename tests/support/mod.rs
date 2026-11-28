use std::fs::{self, File};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub struct Process(pub Child);
impl Drop for Process { fn drop(&mut self) { let _ = self.0.kill(); let _ = self.0.wait(); } }
pub struct Lab { pub root: PathBuf, pub address: SocketAddr, pub connector: &'static str, _sshd: Process }
fn executable(name: &str) -> PathBuf {
    if name == "sshd" { if let Some(path) = std::env::var_os("FILEDRUST_TEST_SSHD") { return fs::canonicalize(path).expect("FILEDRUST_TEST_SSHD must exist"); } }
    for directory in std::env::split_paths(&std::env::var_os("PATH").expect("test requires PATH")) {
        let path = directory.join(if cfg!(windows) { format!("{name}.exe") } else { name.into() });
        if path.is_file() { return fs::canonicalize(path).unwrap(); }
    }
    panic!("real SSH test prerequisite missing: {name} on PATH");
}
fn user() -> String {
    if let Ok(user) = std::env::var("FILEDRUST_TEST_SSH_USER") { return user; }
    #[cfg(unix)] unsafe {
        let mut record = std::mem::zeroed::<libc::passwd>(); let mut buffer = [0u8; 16384]; let mut result = std::ptr::null_mut();
        assert_eq!(libc::getpwuid_r(libc::geteuid(), &mut record, buffer.as_mut_ptr().cast(), buffer.len(), &mut result), 0);
        assert!(!result.is_null(), "native current user not found");
        std::ffi::CStr::from_ptr(record.pw_name).to_str().unwrap().into()
    }
    #[cfg(windows)] {
        let output = Command::new("whoami").output().expect("native whoami required"); assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap().trim().rsplit('\\').next().unwrap().into()
    }
}
fn path_text(path: &Path) -> String {
    let text = path.to_str().expect("fixture paths must be UTF-8");
    text.strip_prefix("\\\\?\\").unwrap_or(text).to_owned()
}
fn ssh_path(path: &Path) -> String { path_text(path).replace('\\', "/") }
fn quote(path: &Path) -> String {
    let text = path_text(path);
    if cfg!(windows) { assert!(!text.contains('"')); format!("\"{text}\"") }
    else { format!("'{}'", text.replace('\'', "'\\''")) }
}
fn checked(mut command: Command) {
    let output = command.output().unwrap(); assert!(output.status.success(), "{:?}: {}", command, String::from_utf8_lossy(&output.stderr));
}
impl Lab {
    pub fn new(connector: &'static str) -> Self {
        let root = std::env::temp_dir().join(format!("filedrust handoff-{}-{}", std::process::id(), SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()));
        fs::create_dir(&root).unwrap(); let root = fs::canonicalize(root).unwrap();
        #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap(); }
        #[cfg(windows)] {
            let account = String::from_utf8(Command::new("whoami").output().unwrap().stdout).unwrap();
            let mut acl = Command::new("icacls"); acl.arg(&root).args(["/inheritance:r", "/grant:r", &format!("{}:(OI)(CI)(F)", account.trim()), "*S-1-5-18:(OI)(CI)(F)"]); checked(acl);
        }
        for name in ["host_key", "client_key"] {
            let mut command = Command::new(executable("ssh-keygen")); command.args(["-q", "-t", "ed25519", "-N", "", "-f"]).arg(root.join(name)); checked(command);
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap(); let address = listener.local_addr().unwrap();
        let listener_device = if connector == "a" { "b" } else { "a" };
        let forced = format!("{} --config {} agent serve --peer {connector}", quote(Path::new(env!("CARGO_BIN_EXE_fileDRust"))), quote(&root.join(format!("{listener_device}.toml"))));
        let forced = forced.replace('\\', "\\\\").replace('"', "\\\"");
        fs::write(root.join("authorized_keys"), format!("restrict,command=\"{forced}\" {}", fs::read_to_string(root.join("client_key.pub")).unwrap())).unwrap();
        #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; fs::set_permissions(root.join("authorized_keys"), fs::Permissions::from_mode(0o600)).unwrap(); }
        fs::write(root.join("known_hosts"), format!("[127.0.0.1]:{} {}", address.port(), fs::read_to_string(root.join("host_key.pub")).unwrap())).unwrap();
        let unix = if cfg!(unix) { "StrictModes no\nUsePAM no\nPermitRootLogin no\n" } else { "" };
        fs::write(root.join("sshd_config"), format!("ListenAddress 127.0.0.1\nPort {}\nHostKey \"{}\"\nAuthorizedKeysFile \"{}\"\nPubkeyAuthentication yes\nAuthenticationMethods publickey\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nUseDNS no\nLogLevel VERBOSE\n{unix}", address.port(), ssh_path(&root.join("host_key")), ssh_path(&root.join("authorized_keys")))).unwrap();
        let username = user();
        for (device, peer) in [("a", "b"), ("b", "a")] {
            let outbound = device == connector;
            fs::write(root.join(format!("{device}.toml")), format!("[device]\nname={device:?}\n[agent]\nstate_dir=\"./state-{device}\"\nreconnect_interval=\"1s\"\n[peers.{peer}]\nconnect={outbound}\n{}[profiles.dev]\npeer={peer:?}\nallow_source_shutdown=false\nallow_protected_paths={}\n[[profiles.dev.paths]]\nid=\"work\"\nlocal_path=\"./{device}\"\nremote_path=\"./{peer}\"\n", if outbound { format!("host=\"127.0.0.1\"\nport={}\nuser={}\nssh_key=\"./client_key\"\nknown_hosts=\"./known_hosts\"\n", address.port(), toml::Value::String(username.clone())) } else { String::new() }, cfg!(target_os="macos"))).unwrap();
        }
        drop(listener);
        let child = Command::new(executable("sshd")).args(["-D", "-e", "-f"]).arg(root.join("sshd_config")).stdin(Stdio::null()).stdout(Stdio::null()).stderr(File::create(root.join("sshd.log")).unwrap()).spawn().expect("cannot start system sshd");
        let mut server = Process(child); let deadline = Instant::now() + Duration::from_secs(5);
        while TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_err() {
            assert!(server.0.try_wait().unwrap().is_none() && Instant::now() < deadline, "sshd startup: {}", fs::read_to_string(root.join("sshd.log")).unwrap()); std::thread::sleep(Duration::from_millis(10));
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
impl Drop for Lab { fn drop(&mut self) { let _ = self._sshd.0.kill(); let _ = self._sshd.0.wait(); let _ = fs::remove_dir_all(&self.root); } }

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
