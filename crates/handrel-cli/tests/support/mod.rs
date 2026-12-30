use std::fs::{self, File};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

mod process;
pub use process::Process;
use process::{executable, path_text, sftp_path, user, OpenSsh};

pub struct Lab { pub root: PathBuf, server: OpenSsh }
impl Lab {
    pub fn new() -> Self {
        let root = process::sandbox("direct-sftp");
        fs::create_dir(root.join("local")).unwrap();
        fs::create_dir(root.join("remote")).unwrap();
        let server = OpenSsh::sftp(&root, false);
        let text = |path: &str| toml::Value::String(path_text(&root.join(path))).to_string();
        fs::write(root.join("config.toml"), format!(r#"
[source]
working_dir = {}
path_list = ["."]
reflect_temporary_file = true
reflect_delete = false
[target]
target_ip = "127.0.0.1"
target_port = {}
target_user = {}
target_ssh_key = {}
target_known_hosts = {}
target_working_dir = {}
[system]
applier_thread = 1
[handoff]
state_dir = "./state"
reconnect_interval = "1s"
allow_source_shutdown = false
allow_protected_paths = true
"#, text("local"), server.address.port(), toml::Value::String(user()), text("client_key"), text("known_hosts"), toml::Value::String(sftp_path(&root.join("remote"))))).unwrap();
        Self { root, server }
    }
    pub fn spawn(&self, args: &[&str]) -> Process {
        Process(Command::new(env!("CARGO_BIN_EXE_handrel")).args(["--config", "config.toml", "--json"]).args(args)
            .current_dir(&self.root).stdin(Stdio::null()).stdout(File::create(self.root.join("cli.out")).unwrap())
            .stderr(File::create(self.root.join("cli.err")).unwrap()).spawn().unwrap())
    }
    pub fn finish(&mut self, process: &mut Process) -> (i32, serde_json::Value) {
        let deadline = Instant::now() + Duration::from_secs(12);
        let status = loop {
            if let Some(status) = process.0.try_wait().unwrap() { break status; }
            assert!(Instant::now() < deadline, "CLI deadline: {}", self.logs());
            std::thread::sleep(Duration::from_millis(10));
        };
        let bytes = fs::read(self.root.join("cli.out")).unwrap();
        let result = serde_json::from_slice(&bytes).unwrap_or_else(|error| panic!("CLI JSON: {error}; stdout={}; {}", String::from_utf8_lossy(&bytes), self.logs()));
        (status.code().unwrap(), result)
    }
    pub fn cli(&mut self, args: &[&str]) -> (i32, serde_json::Value) {
        let mut process = self.spawn(args);
        self.finish(&mut process)
    }
    pub fn approve(&mut self, direction: &str) -> serde_json::Value {
        let (code, initial) = self.cli(&[direction]);
        assert_eq!(code, 3, "{initial}; {}", self.logs());
        assert_eq!(initial["state"], "NEEDS_APPROVAL");
        let digest = initial["approval_digest"].as_str().expect("approval digest");
        assert_eq!(digest.len(), 64);
        let (code, result) = self.cli(&[direction, "--approve-initial", digest]);
        assert_eq!(code, 0, "{result}; {}", self.logs());
        assert_eq!(result["state"], "COMPLETED"); assert_eq!(result["direction"], direction);
        result
    }
    #[cfg(unix)]
    pub fn restrict_shutdown_commands(&self) {
        // The forced command accepts only SFTP and uname. Keep this fixture's audit
        // log specific to shutdown requests, not attempts to negotiate remote hashing.
        let config = self.root.join("config.toml");
        let text = fs::read_to_string(&config).unwrap();
        fs::write(config, text.replace("[target]", "[target]\nremote_hash = 'sftp'")).unwrap();
        use std::os::unix::fs::PermissionsExt;
        let sshd = executable("sshd");
        let prefix = sshd.parent().unwrap().parent().unwrap();
        let server = ["lib/ssh/sftp-server", "lib/openssh/sftp-server", "libexec/sftp-server"]
            .into_iter().map(|path| prefix.join(path)).find(|path| path.is_file())
            .expect("native OpenSSH package must provide an external SFTP server");
        let quote = |text: &str| format!("'{}'", text.replace('\'', "'\\''"));
        let script = self.root.join("ssh-policy");
        fs::write(&script, format!("#!/bin/sh\ncase \"$SSH_ORIGINAL_COMMAND\" in\n  internal-sftp) exec {} ;;\n  'uname -s') exec uname -s ;;\n  *) printf '%s\\n' \"$SSH_ORIGINAL_COMMAND\" >> {}; printf '%s\\n' 'SSH account denies shutdown' >&2; exit 77 ;;\nesac\n",
            quote(&path_text(&server)), quote(&path_text(&self.root.join("shutdown.requests"))))).unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
        let command = quote(&path_text(&script)).replace('\\', "\\\\").replace('"', "\\\"");
        let key = fs::read_to_string(self.root.join("client_key.pub")).unwrap();
        fs::write(self.root.join("authorized_keys"), format!("restrict,command=\"{command}\" {key}")).unwrap();
    }
    pub fn stop_server(&mut self) { self.server.child.0.kill().unwrap(); self.server.child.0.wait().unwrap(); }
    pub fn restart_server(&mut self) {
        self.server.child = Process(Command::new(executable("sshd")).args(["-D", "-e", "-f"]).arg(self.root.join("sshd_config"))
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(File::create(self.root.join("sshd.log")).unwrap()).spawn().unwrap());
        let deadline = Instant::now() + Duration::from_secs(4);
        while TcpStream::connect_timeout(&self.server.address, Duration::from_millis(100)).is_err() {
            assert!(self.server.child.0.try_wait().unwrap().is_none() && Instant::now() < deadline, "sshd restart: {}", self.logs());
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    pub fn logs(&mut self) -> String {
        let address = self.server.address;
        let pid = self.server.child.0.id();
        let status = match self.server.child.0.try_wait() {
            Ok(None) => "running".to_owned(),
            Ok(Some(status)) => format!("exited ({status})"),
            Err(error) => format!("status unavailable ({error})"),
        };
        let sshd = fs::read_to_string(self.root.join("sshd.log")).unwrap_or_default();
        let cli = fs::read_to_string(self.root.join("cli.err")).unwrap_or_default();
        format!("sshd {address} (pid {pid}): {status}\nsshd.log: {sshd}\ncli.err: {cli}")
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        let _ = self.server.child.0.kill(); let _ = self.server.child.0.wait();
        let _ = fs::remove_dir_all(&self.root);
    }
}
