use super::{apply_queue, ActionDetermine, FileAction};
use crate::configure::{Config, SourceConfig, SystemConfig, TargetConfig};
use crate::sync_queue::ActionQueue;
use crate::util::RemoteSync;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime};

const TEST_NAME: &str =
    "remote_sync::ssh_recovery_test::interrupted_upload_replays_durable_queue";
const CHILD_ENV: &str = "HANDREL_SSH_RECOVERY_CHILD";
#[path = "../../handrel-cli/tests/support/process.rs"]
mod process;
use process::OpenSsh;

struct Sandbox(PathBuf);

impl Sandbox {
    fn new() -> Self {
        Self(process::sandbox("ssh-recovery"))
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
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
            // macOS accept() inherits the listener's nonblocking mode.
            client.set_nonblocking(false)?;
            // Refuse the worker's immediate reconnect, so the failed action stays queued.
            drop(listener);
            let mut upstream = TcpStream::connect_timeout(&server, Duration::from_secs(1))
                .inspect_err(|error| eprintln!("SSH recovery proxy could not connect to sshd at {server}: {error:?}"))?;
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
                match io::copy(&mut response_source, &mut response_destination) {
                    Ok(bytes) => eprintln!("SSH recovery proxy sshd -> client: EOF after forwarding {bytes} bytes"),
                    Err(error) => eprintln!("SSH recovery proxy sshd -> client: relay failed: {error:?}"),
                }
            });
            let result = (|| {
                let mut buffer = [0; 1024];
                loop {
                    let count = client.read(&mut buffer)
                        .inspect_err(|error| eprintln!("SSH recovery proxy read from client failed: {error:?}"))?;
                    if count == 0 {
                        return Err(io::Error::other("client sent EOF before a partial upload existed"));
                    }
                    upstream.write_all(&buffer[..count])
                        .inspect_err(|error| eprintln!("SSH recovery proxy write to sshd failed: {error:?}"))?;
                    for entry in fs::read_dir(&remote_dir)? {
                        let entry = entry?;
                        if entry.file_name().to_string_lossy().starts_with("payload.handrel-") {
                            // NTFS directory entries can report zero until sshd closes the writer.
                            #[cfg(windows)]
                            let length = {
                                use std::os::windows::fs::OpenOptionsExt;
                                fs::OpenOptions::new().access_mode(0).open(entry.path())?.metadata()?.len()
                            };
                            #[cfg(not(windows))]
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
            match &result {
                Ok(bytes) => eprintln!("SSH recovery proxy client -> sshd: interrupting upload at {bytes} bytes"),
                Err(error) => eprintln!("SSH recovery proxy client -> sshd: stopped before interruption: {error:?}"),
            }
            let _ = client.shutdown(Shutdown::Both);
            let _ = upstream.shutdown(Shutdown::Both);
            response.join().unwrap();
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
        if self.worker.is_some() {
            eprintln!("SSH recovery test is shutting down the proxy before collecting its result");
        }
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
        &session, &process::sftp_path(&temporary), &process::sftp_path(&destination),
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
        &session, &process::sftp_path(&temporary), &process::sftp_path(&directory),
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
    let server = OpenSsh::sftp(root, false);
    let user = process::user();
    verify_posix_rename(root, &server, &user, true);
    let denied_root = root.join("rename-disabled");
    fs::create_dir(&denied_root).unwrap();
    let denied = OpenSsh::sftp(&denied_root, true);
    verify_posix_rename(&denied_root, &denied, &user, false);
    let config = Config {
        sync_directory: None,
        config_file: Default::default(),
        revision: String::new(),
        transfer_mode: false,
        retention: Default::default(),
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
            target_use_keyring: false,
            target_ssh_key: Some(root.join("client_key").to_str().unwrap().into()),
            target_working_dir: Some(process::sftp_path(&destination)),
            target_port: Some(server.address.port()),
            target_known_hosts: Some(root.join("known_hosts")),
            remote_hash: Default::default(),
        },
        system: SystemConfig { applier_thread: Some(1) },
        backup: None,
        handoff: Default::default(),
    };
    {
        let mut remote = RemoteSync::new(config.clone(), crate::Job::default());
        remote.connect().unwrap();
        let hash = crate::util::calculate_hash(&local, remote.job()).unwrap();
        assert!(remote.upload_file_verified(&local, &hash, None).is_err());
        assert_eq!(fs::read(destination.join("payload")).unwrap(), old);
        assert!(remote.download_file(&local, &hash, None).is_err());
        assert_eq!(fs::read(&local).unwrap(), payload);
    }
    let queue = Arc::new(Mutex::new(ActionQueue::open(&config).unwrap()));
    let original = crate::util::calculate_hash(&destination.join("payload"), &crate::Job::default()).unwrap();
    queue.lock().unwrap().track(local.clone(), crate::util::PathState::File(original)).unwrap();
    queue.lock().unwrap().push(
        FileAction { act: ActionDetermine::ModifyFile, path: local.clone(), dest: None, tracker: None },
        SystemTime::now(),
    ).unwrap();
    // Test extension denial independently of the host OS, then retry on the normal server.
    let mut restricted = config.clone();
    restricted.target.target_port = Some(denied.address.port());
    restricted.target.target_known_hosts = Some(denied_root.join("known_hosts"));
    restricted.target.target_ssh_key = Some(denied_root.join("client_key").to_str().unwrap().into());
    let mut remote = RemoteSync::new(restricted, crate::Job::default());
    remote.connect().unwrap();
    let new_file = source.join("new-file");
    fs::write(&new_file, b"new").unwrap();
    remote.upload_file(&new_file).unwrap();
    assert_eq!(fs::read(destination.join("new-file")).unwrap(), b"new");
    apply_until_stopped(remote, Arc::clone(&queue));
    assert_eq!(fs::read(destination.join("payload")).unwrap(), old);
    assert!(queue.lock().unwrap().front().unwrap().is_some());
    drop(denied);
    drop(queue);
    let queue = Arc::new(Mutex::new(ActionQueue::open(&config).unwrap()));
    let mut proxy = InterruptedProxy::start(server.address, destination.clone());
    let host_key = fs::read_to_string(root.join("host_key.pub")).unwrap();
    fs::OpenOptions::new().append(true).open(root.join("known_hosts")).unwrap()
        .write_all(format!("[127.0.0.1]:{} {host_key}", proxy.address.port()).as_bytes()).unwrap();
    let mut remote = RemoteSync::with_test_connection(
        config.clone(), proxy.address, root.join("known_hosts"),
    );
    remote.connect().unwrap_or_else(|err| {
        panic!(
            "private SSH connection through proxy failed: {err}\n{}",
            fs::read_to_string(root.join("sshd.log")).unwrap()
        )
    });
    assert_eq!(remote.path_state(&local).unwrap().as_ref(), queue.lock().unwrap().tracked(&local));
    apply_until_stopped(remote, Arc::clone(&queue));
    let partial = proxy.interrupted_bytes();
    assert!(partial > 0 && partial < payload.len() as u64, "interrupted bytes: {partial}");
    assert_eq!(fs::read(destination.join("payload")).unwrap(), old);
    assert_eq!(queue.lock().unwrap().front().unwrap().unwrap().action.path, local);
    let journal = root.join(".handrel-sync-queue.json");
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
    queue.lock().unwrap().retry_now().unwrap();
    apply_until_stopped(remote, Arc::clone(&queue));
    assert_eq!(fs::read(destination.join("payload")).unwrap(), payload); assert!(queue.lock().unwrap().front().unwrap().is_none());
    drop(queue);
    let reopened = ActionQueue::open(&config).unwrap();
    let pending = reopened.front().unwrap();
    let persisted: serde_json::Value = serde_json::from_slice(&fs::read(journal).unwrap()).unwrap();
    assert!(pending.is_none()); assert!(persisted["actions"].as_array().unwrap().is_empty());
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
    let mut child = Command::new(std::env::current_exe().unwrap());
    child.args(["--ignored", "--exact", TEST_NAME, "--nocapture"]).env(CHILD_ENV, "1").current_dir(&sandbox.0);
    process::checked(child);
}
