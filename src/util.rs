use crate::configure::{Config, TargetAuthentication};
use log::info;
use sha2::{Digest, Sha256};
use ssh2::{CheckResult, KnownHostFileKind, KnownHosts, OpenFlags, OpenType, Session, Sftp};
use std::env;
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use std::{fs, io, thread};

static UPLOAD_ID: AtomicU64 = AtomicU64::new(0);

pub fn calculate_hash(path: &Path) -> io::Result<String> {
    let file = fs::File::open(path)?;
    let mut reader = io::BufReader::with_capacity(64 * 1024, file);
    let mut hasher = Sha256::new();
    io::copy(&mut reader, &mut hasher)?;
    Ok(format!("{:x}", hasher.finalize()))
}

pub struct RemoteSync {
    session: Option<Session>,
    config: Config,
}

impl RemoteSync {
    pub fn new(config: Config) -> Self {
        Self {
            session: None,
            config,
        }
    }

    pub fn is_connected(&self) -> bool {
        self.session.is_some()
    }

    fn ensure_connected(&self) -> io::Result<()> {
        if self.is_connected() {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "SSH session is not connected",
            ))
        }
    }

    pub fn connect(&mut self) -> std::result::Result<(), Box<dyn std::error::Error>> {
        let target_config = &self.config.target;
        let ip = required_str(&target_config.target_ip, "Target IP")?;
        let user = required_str(&target_config.target_user, "Target user")?;
        let authentication = target_config.authentication()?;
        let _working_dir = required_str(
            &target_config.target_working_dir,
            "Target working directory",
        )?;

        let addr = format!("{ip}:22")
            .to_socket_addrs()?
            .next()
            .ok_or("failed to resolve target IP")?;
        let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(10))?;
        tcp.set_read_timeout(Some(Duration::from_secs(30)))?;
        tcp.set_write_timeout(Some(Duration::from_secs(30)))?;

        let mut session = Session::new()?;
        session.set_tcp_stream(tcp);
        session.set_timeout(30_000);
        session.handshake()?;
        let method = match &authentication {
            TargetAuthentication::Password(_) => "password (target_password)",
            TargetAuthentication::PrivateKey(_) => "SSH private key (target_ssh_key)",
        };
        info!("SSH login method: {method}; verifying server identity before sending credentials");
        let home = env::var_os("HOME").ok_or(
            "SSH server identity verification failed: HOME is not set; login authentication was not attempted",
        )?;
        let mut hosts = session.known_hosts().map_err(|err| {
            format!("SSH server identity verification failed: {err}; login authentication was not attempted")
        })?;
        let known_hosts = PathBuf::from(home).join(".ssh/known_hosts");
        hosts.read_file(&known_hosts, KnownHostFileKind::OpenSSH).map_err(|err| {
            format!(
                "SSH server identity verification failed: cannot read {}: {err}; login authentication was not attempted. known_hosts is the server trust list, not a login key; verify the server fingerprint and register its key first",
                known_hosts.display()
            )
        })?;
        let (key, _) = session.host_key().ok_or(
            "SSH server identity verification failed: server did not provide a host key; login authentication was not attempted",
        )?;
        check_known_host(&hosts, ip, key).map_err(|err| {
            format!("SSH server identity verification failed: {err}; login authentication was not attempted")
        })?;
        authenticate(&session, user, ip, authentication)?;
        session.set_keepalive(true, 30);

        self.session = Some(session);
        info!("Successfully connected to remote server: {user}@{ip}");
        Ok(())
    }

    pub fn validate_path_access(&self) -> io::Result<()> {
        let root = required_str(
            &self.config.target.target_working_dir,
            "Target working directory",
        )
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
        let sftp = self.sftp()?;
        sftp_mkdir_all(&sftp, root)?;
        let stat = sftp.stat(Path::new(root)).map_err(ssh_io)?;
        if !stat.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("remote path is not a directory: {root}"),
            ));
        }
        info!("remote working dir ready: {root}");
        Ok(())
    }

    pub fn remote_path(&self, local: &Path) -> io::Result<String> {
        let source_root = PathBuf::from(
            self.config
                .source
                .working_dir
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("."),
        );
        let remote_root = required_str(
            &self.config.target.target_working_dir,
            "Target working directory",
        )
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
        map_local_to_remote(local, &source_root, remote_root)
    }

    pub fn create_remote_dir(&self, local: &Path) -> io::Result<()> {
        self.ensure_connected()?;
        let remote = self.remote_path(local)?;
        let sftp = self.sftp()?;
        sftp_mkdir_all(&sftp, &remote)
    }

    pub fn upload_file(&self, local: &Path) -> io::Result<()> {
        self.ensure_connected()?;
        wait_until_stable(local, Duration::from_secs(1))?;
        let remote = self.remote_path(local)?;
        let sftp = self.sftp()?;
        if let Some(parent) = parent_unix(&remote) {
            sftp_mkdir_all(&sftp, &parent)?;
        }
        let mut src = fs::File::open(local)?;
        let temporary = format!(
            "{remote}.filedrust-{}-{}.tmp",
            std::process::id(),
            UPLOAD_ID.fetch_add(1, Ordering::Relaxed)
        );
        let mut dst = sftp
            .open_mode(
                Path::new(&temporary),
                OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUSIVE,
                0o600,
                OpenType::File,
            )
            .map_err(ssh_io)?;
        let result = (|| {
            io::copy(&mut src, &mut dst)?;
            dst.fsync().map_err(ssh_io)?;
            dst.close().map_err(ssh_io)?;
            let mut channel = self
                .session
                .as_ref()
                .unwrap()
                .channel_session()
                .map_err(ssh_io)?;
            channel
                .exec(&replacement_command(&temporary, &remote))
                .map_err(ssh_io)?;
            io::copy(&mut channel, &mut io::sink())?;
            io::copy(&mut channel.stderr(), &mut io::sink())?;
            channel.wait_close().map_err(ssh_io)?;
            if channel.exit_status().map_err(ssh_io)? != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    "remote mv -fT failed; destination was not directly overwritten",
                ));
            }
            Ok(())
        })();
        if result.is_err() {
            drop(dst);
            if let Err(err) = sftp.unlink(Path::new(&temporary)) {
                log::warn!("cannot remove temporary upload {temporary}: {err}");
            }
        }
        result
    }

    pub fn remove_remote(&self, local: &Path) -> io::Result<()> {
        self.ensure_connected()?;
        let remote = self.remote_path(local)?;
        let sftp = self.sftp()?;
        remove_remote_path(&sftp, &remote)
    }

    pub fn rename_remote(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.ensure_connected()?;
        let src = self.remote_path(from)?;
        let dst = self.remote_path(to)?;
        let sftp = self.sftp()?;
        if let Some(parent) = parent_unix(&dst) {
            sftp_mkdir_all(&sftp, &parent)?;
        }
        match sftp.rename(Path::new(&src), Path::new(&dst), None) {
            Ok(()) => Ok(()),
            Err(_) if to.is_file() => {
                self.upload_file(to)?;
                remove_remote_path(&sftp, &src)?;
                Ok(())
            }
            Err(_) if matches!(sftp.lstat(Path::new(&src)), Err(err) if err.code() == ssh2::ErrorCode::SFTP(2)) => {
                match fs::metadata(to) {
                    Ok(metadata) if metadata.is_dir() => {
                        for entry in walkdir::WalkDir::new(to) {
                            let entry = entry.map_err(io::Error::other)?;
                            if entry.file_type().is_dir() {
                                self.create_remote_dir(entry.path())?;
                            } else if entry.file_type().is_file() {
                                self.upload_file(entry.path())?;
                            } else {
                                return Err(io::Error::new(io::ErrorKind::InvalidInput, "cannot replay a directory containing symlinks or special files"));
                            }
                        }
                        Ok(())
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                    Err(err) => Err(err),
                    Ok(_) => Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "unsupported rename destination",
                    )),
                }
            }
            Err(err) => Err(ssh_io(err)),
        }
    }

    fn sftp(&self) -> io::Result<Sftp> {
        self.session
            .as_ref()
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotConnected, "SSH session is not connected")
            })?
            .sftp()
            .map_err(ssh_io)
    }
}

fn authenticate(
    session: &Session,
    user: &str,
    host: &str,
    authentication: TargetAuthentication<'_>,
) -> io::Result<()> {
    let (result, method, setting) = match authentication {
        TargetAuthentication::Password(password) => (
            session.userauth_password(user, password),
            "password",
            "target_password",
        ),
        TargetAuthentication::PrivateKey(key) => (
            session.userauth_pubkey_file(user, None, key, None),
            "private-key",
            "target_ssh_key",
        ),
    };
    result.map_err(|err| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("SSH {method} authentication failed for {user}@{host} using {setting}: {err}"),
        )
    })
}

fn required_str<'a>(
    value: &'a Option<String>,
    name: &str,
) -> std::result::Result<&'a str, Box<dyn std::error::Error>> {
    match value.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => Ok(s),
        None => Err(format!("{name} not configured").into()),
    }
}

fn ssh_io(err: ssh2::Error) -> io::Error {
    io::Error::new(io::ErrorKind::Other, err.to_string())
}

fn check_known_host(hosts: &KnownHosts, host: &str, key: &[u8]) -> io::Result<()> {
    if host.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SSH host contains NUL",
        ));
    }
    match hosts.check_port(host, 22, key) {
        CheckResult::Match => Ok(()),
        CheckResult::Mismatch => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SSH host key changed; verify known_hosts out of band",
        )),
        CheckResult::NotFound => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SSH host is not in ~/.ssh/known_hosts; verify and register its key first",
        )),
        CheckResult::Failure => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SSH host key verification failed",
        )),
    }
}

fn replacement_command(temporary: &str, destination: &str) -> String {
    let quote = |path: &str| format!("'{}'", path.replace('\'', "'\\''"));
    format!("mv -fT -- {} {}", quote(temporary), quote(destination))
}

fn wait_until_stable(path: &Path, max: Duration) -> io::Result<()> {
    let start = Instant::now();
    let mut last = fs::metadata(path)?;
    loop {
        thread::sleep(Duration::from_millis(80));
        let meta = match fs::metadata(path) {
            Ok(meta) => meta,
            Err(err) => return Err(err),
        };
        if meta.len() == last.len() && meta.modified().ok() == last.modified().ok() {
            return Ok(());
        }
        if start.elapsed() >= max {
            return Ok(());
        }
        last = meta;
    }
}

pub(crate) fn normalize_abs(path: &Path) -> io::Result<PathBuf> {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()?.join(path)
    };
    let mut out = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(part) => out.push(part),
        }
    }
    Ok(out)
}

fn map_local_to_remote(local: &Path, source_root: &Path, remote_root: &str) -> io::Result<String> {
    let local = normalize_abs(local)?;
    let root = normalize_abs(source_root)?;
    let rel = local.strip_prefix(&root).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path {:?} is not under {:?}", local, root),
        )
    })?;

    let mut remote = remote_root.trim_end_matches('/').to_string();
    if remote.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "target_working_dir is empty",
        ));
    }
    for component in rel.components() {
        if let Component::Normal(part) = component {
            remote.push('/');
            remote.push_str(&part.to_string_lossy());
        }
    }
    Ok(remote)
}

fn parent_unix(path: &str) -> Option<String> {
    let path = path.trim_end_matches('/');
    let idx = path.rfind('/')?;
    if idx == 0 {
        Some("/".to_string())
    } else {
        Some(path[..idx].to_string())
    }
}

fn unix_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn sftp_mkdir_all(sftp: &Sftp, path: &str) -> io::Result<()> {
    let mut acc = String::new();
    for part in path.split('/') {
        if part.is_empty() {
            if acc.is_empty() {
                acc.push('/');
            }
            continue;
        }
        if acc == "/" {
            acc.push_str(part);
        } else if acc.is_empty() {
            acc.push_str(part);
        } else {
            acc.push('/');
            acc.push_str(part);
        }
        if acc == "/" {
            continue;
        }
        match sftp.stat(Path::new(&acc)) {
            Ok(_) => {}
            Err(_) => {
                sftp.mkdir(Path::new(&acc), 0o755).map_err(ssh_io)?;
            }
        }
    }
    Ok(())
}

fn remove_remote_path(sftp: &Sftp, remote: &str) -> io::Result<()> {
    let path = Path::new(remote);
    match sftp.lstat(path) {
        Ok(stat) if stat.is_dir() => {
            let entries = sftp.readdir(path).map_err(ssh_io)?;
            for (child, _) in entries {
                remove_remote_path(sftp, &unix_path(&child))?;
            }
            sftp.rmdir(path).map_err(ssh_io)
        }
        Ok(_) => sftp.unlink(path).map_err(ssh_io),
        Err(err) if err.code() == ssh2::ErrorCode::SFTP(2) => Ok(()),
        Err(err) => Err(ssh_io(err)),
    }
}

#[cfg(test)]
mod tests {
    use super::{map_local_to_remote, normalize_abs, parent_unix};
    use std::env;
    use std::path::Path;

    #[test]
    fn maps_local_path_under_working_dir() {
        let cwd = env::current_dir().unwrap();
        let local = cwd.join("TEMP").join("a.txt");
        let remote = map_local_to_remote(&local, Path::new("."), "/home/ubuntu/test").unwrap();
        assert_eq!(remote, "/home/ubuntu/test/TEMP/a.txt");
    }

    #[test]
    fn maps_deleted_relative_path() {
        let remote =
            map_local_to_remote(Path::new("TEMP/gone.txt"), Path::new("."), "/backup").unwrap();
        assert_eq!(remote, "/backup/TEMP/gone.txt");
    }

    #[test]
    fn rejects_path_outside_source_root() {
        let cwd = env::current_dir().unwrap();
        let err = map_local_to_remote(&cwd, Path::new("/tmp"), "/backup").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn parent_of_unix_path() {
        assert_eq!(parent_unix("/a/b/c.txt").as_deref(), Some("/a/b"));
        assert_eq!(parent_unix("/a").as_deref(), Some("/"));
        assert_eq!(parent_unix("a/b").as_deref(), Some("a"));
    }

    #[test]
    fn normalize_strips_dot_and_parent() {
        let path = normalize_abs(Path::new("./TEMP/../TEMP/x")).unwrap();
        assert!(path.ends_with("TEMP/x"));
    }

    #[test]
    fn host_verification_rejects_unknown_and_changed_keys() {
        let session = ssh2::Session::new().unwrap();
        let mut hosts = session.known_hosts().unwrap();
        assert!(super::check_known_host(&hosts, "example.test", b"key").is_err());
        hosts
            .add("example.test", b"key", "", ssh2::KnownHostKeyFormat::SshRsa)
            .unwrap();
        assert!(super::check_known_host(&hosts, "example.test", b"key").is_ok());
        assert!(super::check_known_host(&hosts, "example.test", b"changed").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn replacement_handles_shell_characters_and_refuses_directories() {
        let root = env::temp_dir().join(format!("filedrust-move-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let temporary = root.join("new '; touch injected; '.txt");
        let destination = root.join("old ' file.txt");
        std::fs::write(&temporary, b"new").unwrap();
        std::fs::write(&destination, b"old").unwrap();
        let status = std::process::Command::new("sh")
            .arg("-c")
            .arg(super::replacement_command(
                temporary.to_str().unwrap(),
                destination.to_str().unwrap(),
            ))
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(std::fs::read(&destination).unwrap(), b"new");
        std::fs::write(&temporary, b"retry").unwrap();
        let status = std::process::Command::new("sh")
            .arg("-c")
            .arg(super::replacement_command(
                temporary.to_str().unwrap(),
                root.to_str().unwrap(),
            ))
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(!status.success());
        assert_eq!(std::fs::read(&destination).unwrap(), b"new");
        std::fs::remove_dir_all(root).unwrap();
    }
}
