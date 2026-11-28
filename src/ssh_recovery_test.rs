use super::{apply_queue, ActionDetermine, FileAction};
use crate::configure::{Config, SourceConfig, SystemConfig, TargetConfig};
use crate::sync_queue::ActionQueue;
use crate::util::RemoteSync;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const TEST_NAME: &str =
    "remote_sync::ssh_recovery_test::interrupted_upload_replays_durable_queue";
const CHILD_ENV: &str = "FILEDRUST_SSH_RECOVERY_CHILD";

struct Sandbox(PathBuf);

impl Sandbox {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "filedrust-ssh-recovery-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        fs::create_dir(&path).unwrap();
        let sandbox = Self(path);
        fs::set_permissions(&sandbox.0, fs::Permissions::from_mode(0o700)).unwrap();
        sandbox
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct OpenSsh {
    child: Child,
    address: SocketAddr,
}

impl OpenSsh {
    fn start(root: &Path, deny_rename: bool) -> Self {
        for name in ["host_key", "client_key"] {
            let output = Command::new("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-f"])
                .arg(root.join(name))
                .output()
                .expect("real SSH test requires ssh-keygen on PATH");
            assert!(output.status.success(), "ssh-keygen: {}", String::from_utf8_lossy(&output.stderr));
        }
        fs::copy(root.join("client_key.pub"), root.join("authorized_keys")).unwrap();
        fs::set_permissions(root.join("authorized_keys"), fs::Permissions::from_mode(0o600)).unwrap();
        let host_key = fs::read_to_string(root.join("host_key.pub")).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        fs::write(root.join("known_hosts"), format!("[127.0.0.1]:{} {host_key}", address.port())).unwrap();
        // StrictModes rejects /tmp's writable ancestor; the fixture itself is private (0700).
        fs::write(
            root.join("sshd_config"),
            format!(
                "ListenAddress 127.0.0.1\nPort {}\nHostKey \"{}\"\n\
                 PidFile \"{}\"\nAuthorizedKeysFile \"{}\"\n\
                 StrictModes no\nPubkeyAuthentication yes\nAuthenticationMethods publickey\n\
                 PasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM no\n\
                 PermitRootLogin no\nUseDNS no\nLogLevel VERBOSE\nSubsystem sftp internal-sftp{}\n",
                address.port(),
                root.join("host_key").display(),
                root.join("sshd.pid").display(),
                root.join("authorized_keys").display(),
                if deny_rename { " -P posix-rename" } else { "" },
            ),
        ).unwrap();
        // OpenSSH re-execs itself and therefore requires an absolute executable path.
        let executable = Command::new("sh")
            .args(["-c", "command -v sshd"])
            .output()
            .expect("real SSH test requires sh and sshd on PATH");
        assert!(executable.status.success(), "real SSH test requires sshd on PATH");
        let executable = String::from_utf8(executable.stdout).unwrap();
        drop(listener);
        let child = Command::new(executable.trim())
            .args(["-D", "-e", "-f"])
            .arg(root.join("sshd_config"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(fs::File::create(root.join("sshd.log")).unwrap())
            .spawn()
            .expect("cannot start private sshd");
        let mut server = Self { child, address };
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_ok() {
                break;
            }
            assert!(
                server.child.try_wait().unwrap().is_none() && Instant::now() < deadline,
                "private sshd did not start: {}",
                fs::read_to_string(root.join("sshd.log")).unwrap()
            );
            thread::sleep(Duration::from_millis(10));
        }
        server
    }
}

impl Drop for OpenSsh {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct InterruptedProxy {
    address: SocketAddr,
    stopping: Arc<AtomicBool>,
    sockets: Arc<Mutex<Vec<TcpStream>>>,
    worker: Option<JoinHandle<io::Result<u64>>>,
}

impl InterruptedProxy {
    fn start(server: SocketAddr, remote_dir: PathBuf) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let stopping = Arc::new(AtomicBool::new(false));
        let sockets = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::clone(&stopping);
        let connections = Arc::clone(&sockets);
        let worker = thread::spawn(move || {
            let mut client = loop {
                if stop.load(Ordering::SeqCst) {
                    return Err(io::Error::other("proxy stopped before connection"));
                }
                match listener.accept() {
                    Ok((client, _)) => break client,
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(err) => return Err(err),
                }
            };
            // Refuse the worker's immediate reconnect, so the failed action stays queued.
            drop(listener);
            let mut upstream = TcpStream::connect_timeout(&server, Duration::from_secs(1))?;
            {
                let mut sockets = connections.lock().unwrap();
                sockets.push(client.try_clone()?);
                sockets.push(upstream.try_clone()?);
                if stop.load(Ordering::SeqCst) {
                    return Err(io::Error::other("proxy stopped"));
                }
            }
            let mut response_source = upstream.try_clone()?;
            let mut response_destination = client.try_clone()?;
            let response = thread::spawn(move || {
                io::copy(&mut response_source, &mut response_destination)
            });
            let result = (|| {
                let mut buffer = [0; 1024];
                loop {
                    let count = client.read(&mut buffer)?;
                    if count == 0 {
                        return Err(io::Error::other("SSH closed before a partial upload existed"));
                    }
                    upstream.write_all(&buffer[..count])?;
                    for entry in fs::read_dir(&remote_dir)? {
                        let entry = entry?;
                        if entry.file_name().to_string_lossy().starts_with("payload.filedrust-") {
                            let length = entry.metadata()?.len();
                            if length > 0 {
                                return Ok(length);
                            }
                        }
                    }
                    // Bound upload progress while observing the real server's temporary file.
                    thread::sleep(Duration::from_millis(2));
                }
            })();
            let _ = client.shutdown(Shutdown::Both);
            let _ = upstream.shutdown(Shutdown::Both);
            response.join().unwrap().ok();
            result
        });
        Self { address, stopping, sockets, worker: Some(worker) }
    }

    fn interrupted_bytes(&mut self) -> u64 {
        self.worker.take().unwrap().join().unwrap().unwrap()
    }
}

impl Drop for InterruptedProxy {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::SeqCst);
        for socket in self.sockets.lock().unwrap().iter() {
            let _ = socket.shutdown(Shutdown::Both);
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn verify_posix_rename(root: &Path, server: &OpenSsh, user: &str, available: bool) {
    use crate::configure::SshAuthentication;
    use crate::ssh::{connect, ConnectErrorKind, SshEndpoint};
    let missing = root.join("missing-key");
    let untrusted = connect(SshEndpoint {
        host: "127.0.0.1", port: server.address.port(), user,
        authentication: SshAuthentication::PrivateKey(missing.as_path().into()),
        known_hosts: &root.join("missing-known-hosts"),
    }).err().unwrap();
    assert_eq!(untrusted.kind, ConnectErrorKind::HostTrust);
    let session = connect(SshEndpoint {
        host: "127.0.0.1", port: server.address.port(), user,
        authentication: SshAuthentication::PrivateKey(root.join("client_key").into()),
        known_hosts: &root.join("known_hosts"),
    }).unwrap();
    let temporary = root.join("new '; touch injected; '.txt");
    let destination = root.join("old ' file.txt");
    fs::write(&temporary, b"new").unwrap();
    fs::write(&destination, b"old").unwrap();
    let result = crate::ssh::posix_rename(
        &session, temporary.to_str().unwrap(), destination.to_str().unwrap(),
    );
    if !available {
        let error = result.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{error}");
        assert!(error.to_string().contains("posix-rename@openssh.com"));
        assert_eq!(fs::read(&temporary).unwrap(), b"new");
        assert_eq!(fs::read(&destination).unwrap(), b"old");
        return;
    }
    result.unwrap();
    assert!(!temporary.exists());
    assert_eq!(fs::read(&destination).unwrap(), b"new");
    assert!(!root.join("injected").exists());
    fs::write(&temporary, b"retry").unwrap();
    let directory = root.join("preserved-directory");
    fs::create_dir(&directory).unwrap();
    fs::write(directory.join("keep"), b"preserved").unwrap();
    assert!(crate::ssh::posix_rename(
        &session, temporary.to_str().unwrap(), directory.to_str().unwrap(),
    ).is_err());
    assert_eq!(fs::read(&temporary).unwrap(), b"retry");
    assert_eq!(fs::read(&destination).unwrap(), b"new");
    assert_eq!(fs::read(directory.join("keep")).unwrap(), b"preserved");
    assert!(!directory.join(temporary.file_name().unwrap()).exists());
}

fn apply_until_stopped(remote: RemoteSync, queue: Arc<Mutex<ActionQueue>>) {
    let (sender, receiver) = mpsc::channel();
    sender.send(true).unwrap();
    apply_queue(remote, queue, receiver).unwrap();
}

fn run_recovery(root: &Path) {
    let source = root.join("source");
    let destination = root.join("remote");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&destination).unwrap();
    let payload: Vec<u8> = (0..512 * 1024).map(|index| (index % 251) as u8).collect();
    let local = source.join("payload");
    let old = b"last successful remote contents\n";
    fs::write(&local, &payload).unwrap();
    fs::write(destination.join("payload"), old).unwrap();
    let server = OpenSsh::start(root, false);
    let user = Command::new("id").arg("-un").output().unwrap();
    assert!(user.status.success());
    let user = String::from_utf8(user.stdout).unwrap().trim().to_owned();
    verify_posix_rename(root, &server, &user, true);
    let denied_root = root.join("rename-disabled");
    fs::create_dir(&denied_root).unwrap();
    let denied = OpenSsh::start(&denied_root, true);
    verify_posix_rename(&denied_root, &denied, &user, false);
    drop(denied);
    let config = Config {
        source: SourceConfig {
            working_dir: Some(source.to_str().unwrap().into()),
            reflect_temporary_file: false,
            reflect_delete: true,
            pending_delete_time: None,
            path_list: None,
        },
        target: TargetConfig {
            target_ip: Some("127.0.0.1".into()),
            target_user: Some(user),
            target_password: None,
            target_ssh_key: Some(root.join("client_key").to_str().unwrap().into()),
            target_working_dir: Some(destination.to_str().unwrap().into()),
            target_port: Some(server.address.port()),
            target_known_hosts: Some(root.join("known_hosts")),
        },
        system: SystemConfig { applier_thread: Some(1) },
        backup: None,
    };
    {
        let mut remote = RemoteSync::new(config.clone());
        remote.connect().unwrap();
        let hash = crate::util::calculate_hash(&local).unwrap();
        assert!(remote.upload_file_verified(&local, &hash, None).is_err());
        assert_eq!(fs::read(destination.join("payload")).unwrap(), old);
        assert!(remote.download_file(&local, &hash, None).is_err());
        assert_eq!(fs::read(&local).unwrap(), payload);
    }
    let queue = Arc::new(Mutex::new(ActionQueue::open(&config).unwrap()));
    queue.lock().unwrap().push(
        FileAction { act: ActionDetermine::ModifyFile, path: local.clone(), dest: None, tracker: None },
        SystemTime::now(),
    ).unwrap();
    let mut proxy = InterruptedProxy::start(server.address, destination.clone());
    let host_key = fs::read_to_string(root.join("host_key.pub")).unwrap();
    fs::OpenOptions::new().append(true).open(root.join("known_hosts")).unwrap()
        .write_all(format!("[127.0.0.1]:{} {host_key}", proxy.address.port()).as_bytes()).unwrap();
    let mut remote = RemoteSync::with_test_connection(
        config.clone(), proxy.address, root.join("known_hosts"),
    );
    remote.connect().unwrap_or_else(|err| {
        panic!(
            "private SSH authentication failed: {err}\n{}",
            fs::read_to_string(root.join("sshd.log")).unwrap()
        )
    });
    remote.validate_path_access().unwrap();
    apply_until_stopped(remote, Arc::clone(&queue));
    let partial = proxy.interrupted_bytes();
    assert!(partial > 0 && partial < payload.len() as u64, "interrupted bytes: {partial}");
    assert_eq!(fs::read(destination.join("payload")).unwrap(), old);
    assert_eq!(queue.lock().unwrap().front().unwrap().unwrap().action.path, local);
    let journal = root.join(".filedrust-sync-queue.json");
    let persisted: serde_json::Value = serde_json::from_slice(&fs::read(&journal).unwrap()).unwrap();
    assert_eq!(persisted["actions"].as_array().unwrap().len(), 1);
    eprintln!("real SSH interrupted at {partial} bytes; old destination and durable action preserved");
    drop(queue);
    drop(proxy);

    // Re-open the actual journal after dropping the first worker and its lock/session.
    let queue = Arc::new(Mutex::new(ActionQueue::open(&config).unwrap()));
    assert_eq!(queue.lock().unwrap().front().unwrap().unwrap().action.path, local);
    let remote = RemoteSync::with_test_connection(config.clone(), server.address, root.join("known_hosts"));
    assert!(!remote.is_connected());
    apply_until_stopped(remote, Arc::clone(&queue));
    assert_eq!(fs::read(destination.join("payload")).unwrap(), payload);
    assert!(queue.lock().unwrap().front().unwrap().is_none());
    drop(queue);
    let reopened = ActionQueue::open(&config).unwrap();
    assert!(reopened.front().unwrap().is_none());
    let persisted: serde_json::Value = serde_json::from_slice(&fs::read(journal).unwrap()).unwrap();
    assert!(persisted["actions"].as_array().unwrap().is_empty());
    eprintln!("restarted worker reconnected, replayed exact contents, and durably emptied the queue");
}

#[test]
#[ignore = "requires local OpenSSH sshd/ssh-keygen and an unprivileged account; launches a private loopback sshd"]
fn interrupted_upload_replays_durable_queue() {
    if std::env::var_os(CHILD_ENV).is_some() {
        run_recovery(&std::env::current_dir().unwrap());
        return;
    }
    // The journal uses cwd: isolate it in a child, never mutate process-wide cwd or HOME.
    let sandbox = Sandbox::new();
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", TEST_NAME, "--nocapture"])
        .env(CHILD_ENV, "1")
        .current_dir(&sandbox.0)
        .status()
        .unwrap();
    assert!(status.success(), "real SSH recovery subprocess failed: {status}");
}
