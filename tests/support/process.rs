use std::fs::{self, File};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub struct Process(pub Child);
impl Drop for Process { fn drop(&mut self) { let _ = self.0.kill(); let _ = self.0.wait(); } }
pub fn executable(name: &str) -> PathBuf {
    if name == "sshd" { if let Some(path) = std::env::var_os("HANDREL_TEST_SSHD") { return fs::canonicalize(path).expect("HANDREL_TEST_SSHD must exist"); } }
    for directory in std::env::split_paths(&std::env::var_os("PATH").expect("test requires PATH")) {
        let path = directory.join(if cfg!(windows) { format!("{name}.exe") } else { name.into() });
        if path.is_file() { return if path.is_absolute() { path } else { std::env::current_dir().unwrap().join(path) }; }
    }
    panic!("real SSH test prerequisite missing: {name} on PATH");
}
pub fn user() -> String {
    if let Ok(user) = std::env::var("HANDREL_TEST_SSH_USER") { return user; }
    #[cfg(unix)] unsafe {
        let mut record = std::mem::zeroed::<libc::passwd>(); let mut buffer = [0u8; 16384]; let mut result = std::ptr::null_mut();
        assert_eq!(libc::getpwuid_r(libc::geteuid(), &mut record, buffer.as_mut_ptr().cast(), buffer.len(), &mut result), 0);
        assert!(!result.is_null(), "native current user not found");
        std::ffi::CStr::from_ptr(record.pw_name).to_str().unwrap().into()
    }
    #[cfg(windows)] unsafe {
        #[link(name="advapi32")] extern "system" { fn GetUserNameW(name: *mut u16, length: *mut u32) -> i32; }
        let mut buffer = [0u16; 257]; let mut length = buffer.len() as u32;
        assert_ne!(GetUserNameW(buffer.as_mut_ptr(), &mut length), 0, "native username: {}", std::io::Error::last_os_error());
        String::from_utf16(&buffer[..length as usize - 1]).unwrap()
    }
}
pub fn path_text(path: &Path) -> String {
    let text = path.to_str().expect("fixture paths must be UTF-8"); text.strip_prefix("\\\\?\\").unwrap_or(text).to_owned()
}
pub fn ssh_path(path: &Path) -> String {
    let text = path_text(path); if cfg!(windows) { text.replace('\\', "/") } else { text.replace('\\', "\\\\").replace('"', "\\\"") }
}
pub fn sftp_path(path: &Path) -> String { let text = path_text(path); if cfg!(windows) { format!("/{}", text.replace('\\', "/")) } else { text } }
pub fn sandbox(prefix: &str) -> PathBuf {
    static NEXT_SANDBOX: AtomicU64 = AtomicU64::new(0);
    let parent = std::env::temp_dir();
    let pid = std::process::id();
    let timestamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let root = loop {
        let id = NEXT_SANDBOX.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!("handrel {prefix}-{pid}-{timestamp}-{id}"));
        match fs::create_dir(&path) {
            Ok(()) => break fs::canonicalize(path).unwrap(),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => panic!("create sandbox {}: {error}", path.display()),
        }
    };
    #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap(); }
    #[cfg(windows)] {
        let output = Command::new("whoami").args(["/user", "/fo", "csv", "/nh"]).output().unwrap(); assert!(output.status.success());
        let sid = output.stdout.split(|byte| *byte == b'"').find(|field| field.starts_with(b"S-1-")).expect("native user SID");
        let sid = std::str::from_utf8(sid).unwrap();
        let mut acl = Command::new("icacls"); acl.arg(&root).args(["/inheritance:r", "/grant:r", &format!("*{sid}:(OI)(CI)(F)"), "*S-1-5-18:(OI)(CI)(F)"]); checked(acl);
    }
    root
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::sync::Barrier;

    #[test]
    fn parallel_sandboxes_are_distinct() {
        let start = Barrier::new(4);
        let roots: HashSet<_> = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..4)
                .map(|_| scope.spawn(|| {
                    start.wait();
                    sandbox("parallel")
                }))
                .collect();
            threads.into_iter().map(|thread| thread.join().unwrap()).collect()
        });
        for root in &roots {
            fs::remove_dir(root).unwrap();
        }
        assert_eq!(roots.len(), 4, "parallel callers must not share a sandbox");
    }
}

pub fn checked(mut command: Command) {
    command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut process = Process(command.spawn().unwrap()); let deadline = Instant::now() + Duration::from_secs(45);
    let status = loop { if let Some(status) = process.0.try_wait().unwrap() { break status; } assert!(Instant::now() < deadline, "command deadline: {command:?}"); std::thread::sleep(Duration::from_millis(5)); };
    let mut error = String::new(); std::io::Read::read_to_string(&mut process.0.stderr.take().unwrap(), &mut error).unwrap();
    assert!(status.success(), "{command:?}: {error}");
}
pub fn keys(root: &Path) {
    for name in ["host_key", "client_key"] {
        let mut command = Command::new(executable("ssh-keygen"));
        if cfg!(windows) && name == "client_key" {
            command.args(["-q", "-t", "ed25519"]);
        } else {
            command.args(["-q", "-t", "rsa", "-b", "3072", "-m", "PEM"]);
        }
        command.args(["-N", "", "-f"]).arg(root.join(name));
        checked(command);
    }
}
pub struct OpenSsh { pub child: Process, pub address: SocketAddr }
impl OpenSsh {
    pub fn start(root: &Path, subsystem: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap(); let address = listener.local_addr().unwrap();
        fs::write(root.join("known_hosts"), format!("[127.0.0.1]:{} {}", address.port(), fs::read_to_string(root.join("host_key.pub")).unwrap())).unwrap();
        let unix = if cfg!(unix) { format!("StrictModes no\nUsePAM no\nPermitRootLogin no\nPidFile \"{}\"\n", ssh_path(&root.join("sshd.pid"))) } else { String::new() };
        fs::write(root.join("sshd_config"), format!("ListenAddress 127.0.0.1\nPort {}\nHostKey \"{}\"\nAuthorizedKeysFile \"{}\"\nPubkeyAuthentication yes\nAuthenticationMethods publickey\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nUseDNS no\nLogLevel VERBOSE\n{unix}{subsystem}\n", address.port(), ssh_path(&root.join("host_key")), ssh_path(&root.join("authorized_keys")))).unwrap();
        drop(listener);
        let child = Command::new(executable("sshd")).args(["-D", "-e", "-f"]).arg(root.join("sshd_config")).stdin(Stdio::null()).stdout(Stdio::null()).stderr(File::create(root.join("sshd.log")).unwrap()).spawn().expect("cannot start system sshd");
        let mut server = Self { child: Process(child), address }; let deadline = Instant::now() + Duration::from_secs(5);
        while TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_err() {
            assert!(server.child.0.try_wait().unwrap().is_none() && Instant::now() < deadline, "sshd startup: {}", fs::read_to_string(root.join("sshd.log")).unwrap()); std::thread::sleep(Duration::from_millis(10));
        }
        server
    }
    pub fn sftp(root: &Path, deny_rename: bool) -> Self {
        keys(root); fs::copy(root.join("client_key.pub"), root.join("authorized_keys")).unwrap();
        #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; fs::set_permissions(root.join("authorized_keys"), fs::Permissions::from_mode(0o600)).unwrap(); }
        let server = if cfg!(windows) { format!("\"{}\"", ssh_path(&executable("sshd").parent().unwrap().join("sftp-server.exe"))) } else { "internal-sftp".into() };
        Self::start(root, &format!("Subsystem sftp {server}{}", if deny_rename { " -P posix-rename" } else { "" }))
    }
}
