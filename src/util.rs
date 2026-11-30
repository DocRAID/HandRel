use crate::configure::Config;
use log::info;
use sha2::{Digest, Sha256};
use ssh2::{OpenFlags, OpenType, Session, Sftp};
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use std::{env, fs, io, thread};

static UPLOAD_ID: AtomicU64 = AtomicU64::new(0);

pub fn calculate_hash(path: &Path) -> io::Result<String> {
    let parent = crate::storage::open_directory(path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or(Path::new(".")))?;
    let name = path.file_name().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "hash path has no filename"))?;
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true);
    let file = crate::storage::open_file_nofollow(&parent, name, &options)?;
    let before = file.metadata()?;
    let mut reader = io::BufReader::with_capacity(64 * 1024, file);
    let hash = hash_reader(&mut reader)?;
    let after = reader.get_ref().metadata()?;
    if before.len() != after.len() || before.modified()? != after.modified()? {
        return Err(crate::handoff::failure(4, format!("file changed while hashing: {}", path.display())));
    }
    Ok(hash)
}

pub(crate) fn hash_reader(reader: &mut impl io::Read) -> io::Result<String> {
    let mut hasher = Sha256::new();
    copy_interruptibly(reader, &mut hasher)?;
    Ok(format!("{:x}", hasher.finalize()))
}

fn copy_interruptibly(reader: &mut impl io::Read, writer: &mut impl io::Write) -> io::Result<()> {
    let mut buffer = [0u8; 65536];
    loop {
        crate::handoff::interrupted()?;
        let count = reader.read(&mut buffer)?;
        if count == 0 { return Ok(()); }
        writer.write_all(&buffer[..count])?;
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) enum PathState {
    Directory,
    File(String),
}

pub struct RemoteSync {
    session: Option<Session>,
    config: Config,
    #[cfg(test)]
    test_connection: Option<(std::net::SocketAddr, PathBuf)>,
}

impl RemoteSync {
    pub fn new(config: Config) -> Self {
        Self {
            session: None,
            config,
            #[cfg(test)]
            test_connection: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_test_connection(
        config: Config,
        address: std::net::SocketAddr,
        known_hosts: PathBuf,
    ) -> Self {
        let mut remote = Self::new(config);
        remote.test_connection = Some((address, known_hosts));
        remote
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

        let host = ip;
        let port = target_config.target_port.unwrap_or(22);
        let known_hosts = match &target_config.target_known_hosts {
            Some(path) => crate::platform::expand_home(path)?,
            None => crate::platform::home_dir()?.join(".ssh/known_hosts"),
        };
        #[cfg(test)]
        let (host, port, known_hosts) = match &self.test_connection {
            Some((address, path)) => (address.ip().to_string(), address.port(), path.clone()),
            None => (host.to_owned(), port, known_hosts),
        };
        self.session = Some(crate::ssh::connect(crate::ssh::SshEndpoint {
            host: &host,
            port,
            user,
            authentication,
            known_hosts: &known_hosts,
        })?);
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
        self.upload_file_inner(local, None, None, None)
    }

    pub(crate) fn upload_file_verified(&self, local: &Path, expected_hash: &str, expected_target: Option<&PathState>) -> io::Result<()> {
        let local = validate_local_path(local)?;
        self.upload_file_inner(&local, Some(expected_hash), expected_target, None)
    }

    pub(crate) fn upload_file_staged(&self, local: &Path, hash: &str, old: Option<&PathState>, token: &str) -> io::Result<()> {
        let local = validate_local_path(local)?;
        self.upload_file_inner(&local, Some(hash), old, Some(token))
    }

    fn upload_file_inner(&self, local: &Path, expected_hash: Option<&str>, expected_target: Option<&PathState>, token: Option<&str>) -> io::Result<()> {
        self.ensure_connected()?;
        if expected_hash.is_none() {
            wait_until_stable(local, Duration::from_secs(1))?;
        }
        let remote = self.remote_path(local)?;
        let sftp = self.sftp()?;
        if expected_hash.is_some() {
            validate_remote_parents(&sftp, &remote)?;
            if remote_state(&sftp, &remote)?.as_ref() != expected_target {
                return Err(crate::handoff::failure(3, "remote destination changed since initial comparison"));
            }
        }
        if let Some(parent) = parent_unix(&remote) {
            sftp_mkdir_all(&sftp, &parent)?;
        }
        let parent = crate::storage::open_directory(local.parent().ok_or_else(|| io::Error::other("upload has no parent"))?)?;
        let mut options = cap_std::fs::OpenOptions::new();
        options.read(true);
        let mut src = crate::storage::open_file_nofollow(&parent, local.file_name().ok_or_else(|| io::Error::other("upload has no filename"))?, &options)?;
        let temporary = if let Some(token) = token {
            let temporary = format!("{}/.handrel-transfer-{token}.tmp", parent_unix(&remote).unwrap_or_default());
            match sftp.lstat(Path::new(&temporary)) {
                Ok(metadata) if metadata.is_file() => sftp.unlink(Path::new(&temporary)).map_err(ssh_io)?,
                Ok(_) => return Err(crate::handoff::failure(3, "owned upload staging path became a symlink or special file")),
                Err(error) if error.code() == ssh2::ErrorCode::SFTP(2) => {}
                Err(error) => return Err(ssh_io(error)),
            }
            temporary
        } else {
            format!("{remote}.handrel-{}-{}.tmp", std::process::id(), UPLOAD_ID.fetch_add(1, Ordering::Relaxed))
        };
        let mut dst = sftp
            .open_mode(
                Path::new(&temporary),
                OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUSIVE,
                0o600,
                OpenType::File,
            )
            .map_err(ssh_io)?;
        let result = (|| {
            copy_interruptibly(&mut src, &mut dst)?;
            dst.fsync().map_err(ssh_io)?;
            dst.close().map_err(ssh_io)?;
            if let Some(expected) = expected_hash {
                if hash_remote_file(&sftp, &temporary)? != expected {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "uploaded temporary file failed SHA-256 verification",
                    ));
                }
                validate_remote_parents(&sftp, &remote)?;
                if remote_state(&sftp, &remote)?.as_ref() != expected_target {
                    return Err(crate::handoff::failure(3, "remote destination changed during upload"));
                }
            }
            crate::handoff::interrupted()?;
            if expected_hash.is_some() && expected_target.is_none() {
                sftp.rename(Path::new(&temporary), Path::new(&remote), Some(ssh2::RenameFlags::empty())).map_err(ssh_io)
            } else {
                crate::ssh::posix_rename(self.session.as_ref().unwrap(), &temporary, &remote)
            }
        })();
        if result.is_err() {
            drop(dst);
            if let Err(err) = sftp.unlink(Path::new(&temporary)) {
                log::warn!("cannot remove temporary upload {temporary}: {err}");
            }
        }
        result
    }

    pub(crate) fn path_state(&self, local: &Path) -> io::Result<Option<PathState>> {
        let remote = self.remote_path(local)?;
        let sftp = self.sftp()?;
        validate_remote_parents(&sftp, &remote)?;
        remote_state(&sftp, &remote)
    }

    pub(crate) fn snapshot(&self, roots: &[PathBuf]) -> io::Result<BTreeMap<PathBuf, PathState>> {
        self.snapshot_filtered(roots, |_| Ok(false))
    }

    pub(crate) fn snapshot_filtered(
        &self, roots: &[PathBuf], excluded: impl Fn(&Path) -> io::Result<bool>,
    ) -> io::Result<BTreeMap<PathBuf, PathState>> {
        let sftp = self.sftp()?;
        let mut entries = BTreeMap::new();
        let mut pending = roots
            .iter()
            .map(|path| normalize_abs(path))
            .collect::<io::Result<Vec<_>>>()?;
        while let Some(local) = pending.pop() {
            if excluded(&local)? { continue; }
            if entries.contains_key(&local)
                || local.ancestors().any(|path| {
                    crate::sync_queue::is_internal_path(path)
                        || (!self.config.source.reflect_temporary_file
                            && crate::remote_sync::is_temp_path(path))
                })
            {
                continue;
            }
            let remote = self.remote_path(&local)?;
            validate_remote_parents(&sftp, &remote)?;
            let Some(state) = remote_state(&sftp, &remote)? else {
                continue;
            };
            if state == PathState::Directory {
                for (child, _) in sftp.readdir(Path::new(&remote)).map_err(ssh_io)? {
                    let name = child.file_name().ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "remote directory entry has no filename",
                        )
                    })?;
                    if Path::new(name).components().count() != 1
                        || !matches!(Path::new(name).components().next(), Some(Component::Normal(_)))
                        || child.parent() != Some(Path::new(&remote))
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid remote directory entry",
                        ));
                    }
                    pending.push(local.join(name));
                }
            }
            entries.insert(local, state);
        }
        Ok(entries)
    }

    pub(crate) fn download_file(&self, local: &Path, expected_hash: &str, expected_local: Option<&PathState>) -> io::Result<()> {
        self.download_file_inner(local, expected_hash, expected_local, None)
    }

    pub(crate) fn download_file_staged(&self, local: &Path, hash: &str, old: Option<&PathState>, token: &str) -> io::Result<()> {
        self.download_file_inner(local, hash, old, Some(token))
    }

    fn download_file_inner(&self, local: &Path, expected_hash: &str, expected_local: Option<&PathState>, token: Option<&str>) -> io::Result<()> {
        let local = validate_local_path(local)?;
        let remote = self.remote_path(&local)?;
        let sftp = self.sftp()?;
        validate_remote_parents(&sftp, &remote)?;
        if local_state(&local)?.as_ref() != expected_local {
            return Err(crate::handoff::failure(3, "local destination changed since initial comparison"));
        }
        if expected_local == Some(&PathState::Directory) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot replace a local directory with a file",
            ));
        }
        let parent = local.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "download path has no parent")
        })?;
        crate::platform::create_dir_all(parent)?;
        let temporary = parent.join(if let Some(token) = token {
            format!(".handrel-transfer-{token}.tmp")
        } else {
            format!(".handrel-download-{}-{}.tmp", std::process::id(), UPLOAD_ID.fetch_add(1, Ordering::Relaxed))
        });
        if token.is_some() {
            match fs::symlink_metadata(&temporary) {
                Ok(metadata) => {
                    crate::platform::validate_file_type(&metadata)?;
                    if !metadata.is_file() { return Err(crate::handoff::failure(3, "owned download staging path is not a regular file")); }
                    fs::remove_file(&temporary)?;
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let destination = options.open(&temporary)?;
        let result = (|| {
            let mut destination = destination;
            let mut source = sftp.open(Path::new(&remote)).map_err(ssh_io)?;
            copy_interruptibly(&mut source, &mut destination)?;
            if let Ok(metadata) = fs::metadata(&local) {
                destination.set_permissions(metadata.permissions())?;
            }
            destination.sync_all()?;
            drop(destination);
            if calculate_hash(&temporary)? != expected_hash {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "downloaded temporary file failed SHA-256 verification",
                ));
            }
            validate_local_path(&local)?;
            if local_state(&local)?.as_ref() != expected_local {
                return Err(crate::handoff::failure(3, "local destination changed during download"));
            }
            crate::handoff::interrupted()?;
            if expected_local.is_none() {
                let directory = crate::storage::open_directory(parent)?;
                crate::storage::publish_new_entry(&directory, temporary.file_name().unwrap(), &directory, local.file_name().unwrap()).map_err(io::Error::from)
            } else {
                crate::storage::publish_file(&temporary, &local).map_err(io::Error::from)
            }
        })();
        if result.is_err() {
            if let Err(err) = fs::remove_file(&temporary) {
                if err.kind() != io::ErrorKind::NotFound {
                    log::warn!(
                        "cannot remove temporary download {}: {err}",
                        temporary.display()
                    );
                }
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

    pub(crate) fn remove_verified(&self, local: &Path, expected: &PathState) -> io::Result<()> {
        let path = self.remote_path(local)?;
        let sftp = self.sftp()?;
        validate_remote_parents(&sftp, &path)?;
        if remote_state(&sftp, &path)?.as_ref() != Some(expected) {
            return Err(crate::handoff::failure(3, format!("remote deletion destination changed: {path}")));
        }
        // Never recursively remove a directory: excluded or untracked children must survive.
        match expected {
            PathState::Directory => sftp.rmdir(Path::new(&path)).map_err(ssh_io),
            PathState::File(_) => sftp.unlink(Path::new(&path)).map_err(ssh_io),
        }
    }

    pub(crate) fn shutdown_permission(&self) -> io::Result<String> {
        let (path, os, hash) = self.read_shutdown_permission()?;
        if os == "windows" { self.exec_fixed(&windows_shutdown_command(&path, &hash, false))?; }
        Ok(os)
    }

    fn read_shutdown_permission(&self) -> io::Result<(String, String, String)> {
        use io::Read;
        let root = self.config.target.target_working_dir.as_deref().ok_or_else(|| io::Error::other("missing remote root"))?;
        let path = format!("{}/.handrel-shutdown.toml", root.trim_end_matches('/'));
        let sftp = self.sftp()?;
        validate_remote_parents(&sftp, &path)?;
        let metadata = sftp.lstat(Path::new(&path)).map_err(ssh_io)?;
        if !metadata.is_file() || metadata.size.is_none_or(|size| size > 4096) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "remote shutdown permission must be a small regular non-symlink file"));
        }
        let mut bytes = Vec::new();
        sftp.open(Path::new(&path)).map_err(ssh_io)?.take(4097).read_to_end(&mut bytes)?;
        let after = sftp.lstat(Path::new(&path)).map_err(ssh_io)?;
        if bytes.len() > 4096 || (after.uid, after.perm, after.size, after.mtime) != (metadata.uid, metadata.perm, metadata.size, metadata.mtime) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "remote shutdown permission changed while reading"));
        }
        let os = parse_shutdown_permission(&bytes)?;
        if os != "windows" {
            let home = sftp.realpath(Path::new(".")).map_err(ssh_io)?;
            let owner = sftp.stat(&home).map_err(ssh_io)?.uid;
            validate_shutdown_metadata(metadata.uid, metadata.perm, owner)?;
        }
        let path = sftp.realpath(Path::new(&path)).map_err(ssh_io)?.to_str().ok_or_else(|| io::Error::other("non-UTF8 remote permission path"))?.to_owned();
        Ok((path, os, format!("{:x}", Sha256::digest(&bytes))))
    }

    pub(crate) fn shutdown_remote(&self) -> io::Result<()> {
        let (path, os, hash) = self.read_shutdown_permission()?;
        let command = match os.as_str() {
            "linux" => "/usr/bin/systemctl --no-ask-password poweroff".to_owned(),
            "macos" => "/sbin/shutdown -h now".to_owned(),
            "windows" => windows_shutdown_command(&path, &hash, true),
            _ => unreachable!("permission parser validates OS"),
        };
        self.exec_fixed(&command)
    }

    fn exec_fixed(&self, command: &str) -> io::Result<()> {
        use io::Read;
        let mut channel = self.session.as_ref().ok_or_else(|| io::Error::other("SSH disconnected"))?.channel_session().map_err(ssh_io)?;
        channel.exec(command).map_err(ssh_io)?;
        let mut output = String::new();
        channel.read_to_string(&mut output)?;
        channel.stderr().read_to_string(&mut output)?;
        channel.wait_close().map_err(ssh_io)?;
        let status = channel.exit_status().map_err(ssh_io)?;
        if status != 0 { return Err(io::Error::other(format!("remote native permission/shutdown command exited {status}: {output}"))); }
        Ok(())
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
    let kind = match err.code() {
        ssh2::ErrorCode::Session(-7 | -13 | -30 | -43) => io::ErrorKind::ConnectionAborted,
        ssh2::ErrorCode::Session(-9 | -37) => io::ErrorKind::TimedOut,
        ssh2::ErrorCode::SFTP(3) => io::ErrorKind::PermissionDenied,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, err)
}

pub(crate) fn validate_local_path(path: &Path) -> io::Result<PathBuf> {
    let absolute = normalize_abs(path)?;
    for ancestor in absolute.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(metadata) => crate::platform::validate_file_type(&metadata).map_err(|err| {
                io::Error::new(err.kind(), format!("{}: {err}", ancestor.display()))
            })?,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    Ok(absolute)
}

fn local_state(path: &Path) -> io::Result<Option<PathState>> {
    validate_local_path(path)?;
    match fs::metadata(path) {
        Ok(metadata) if metadata.is_dir() => Ok(Some(PathState::Directory)),
        Ok(_) => calculate_hash(path).map(|hash| Some(PathState::File(hash))),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

fn hash_remote_file(sftp: &Sftp, path: &str) -> io::Result<String> {
    let mut file = sftp.open(Path::new(path)).map_err(ssh_io)?;
    let before = file.stat().map_err(ssh_io)?;
    let mut hash = Sha256::new();
    copy_interruptibly(&mut file, &mut hash)?;
    let after = file.stat().map_err(ssh_io)?;
    if (before.size, before.mtime) != (after.size, after.mtime) {
        return Err(crate::handoff::failure(4, format!("remote file changed while hashing: {path}")));
    }
    Ok(format!("{:x}", hash.finalize()))
}

fn remote_state(sftp: &Sftp, path: &str) -> io::Result<Option<PathState>> {
    match sftp.lstat(Path::new(path)) {
        Ok(metadata) if metadata.is_dir() => Ok(Some(PathState::Directory)),
        Ok(metadata) if metadata.is_file() => {
            hash_remote_file(sftp, path).map(|hash| Some(PathState::File(hash)))
        }
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("remote symlinks and special files are unsupported: {path}"),
        )),
        Err(err) if err.code() == ssh2::ErrorCode::SFTP(2) => Ok(None),
        Err(err) => Err(ssh_io(err)),
    }
}

fn validate_remote_parents(sftp: &Sftp, path: &str) -> io::Result<()> {
    let mut current = String::new();
    let parent = parent_unix(path).unwrap_or_default();
    for part in parent.split('/') {
        if part.is_empty() {
            if current.is_empty() {
                current.push('/');
            }
            continue;
        }
        if part == "." {
            continue;
        }
        if !current.is_empty() && !current.ends_with('/') {
            current.push('/');
        }
        current.push_str(part);
        match sftp.lstat(Path::new(&current)) {
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("remote parent is not a real directory: {current}"),
                ))
            }
            Err(err) if err.code() == ssh2::ErrorCode::SFTP(2) => break,
            Err(err) => return Err(ssh_io(err)),
        }
    }
    Ok(())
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
            remote.push_str(part.to_str().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "remote filename is not UTF-8")
            })?);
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

fn unix_path(path: &Path) -> io::Result<&str> {
    path.to_str().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "remote filename is not UTF-8")
    })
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
        match sftp.lstat(Path::new(&acc)) {
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("remote parent is not a real directory: {acc}"))),
            Err(error) if error.code() == ssh2::ErrorCode::SFTP(2) => {
                sftp.mkdir(Path::new(&acc), 0o755).map_err(ssh_io)?;
            }
            Err(error) => return Err(ssh_io(error)),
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
                remove_remote_path(sftp, unix_path(&child)?)?;
            }
            sftp.rmdir(path).map_err(ssh_io)
        }
        Ok(_) => sftp.unlink(path).map_err(ssh_io),
        Err(err) if err.code() == ssh2::ErrorCode::SFTP(2) => Ok(()),
        Err(err) => Err(ssh_io(err)),
    }
}

fn validate_shutdown_metadata(uid: Option<u32>, mode: Option<u32>, owner: Option<u32>) -> io::Result<()> {
    if uid.is_none() || uid != owner || mode.is_none_or(|mode| mode & 0o022 != 0) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "remote shutdown permission must be owned by the SSH user and not group/other writable; unsupported ownership metadata is denied"));
    }
    Ok(())
}

fn parse_shutdown_permission(bytes: &[u8]) -> io::Result<String> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Permission { allow_shutdown: bool, os: String }
    let text = std::str::from_utf8(bytes).map_err(|error| io::Error::new(io::ErrorKind::PermissionDenied, error))?;
    let permission: Permission = toml::from_str(text).map_err(|error| io::Error::new(io::ErrorKind::PermissionDenied, error))?;
    if !permission.allow_shutdown || !matches!(permission.os.as_str(), "linux" | "macos" | "windows") {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "remote source has not explicitly approved a supported native shutdown"));
    }
    Ok(permission.os)
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let value = ((chunk[0] as u32) << 16) | ((chunk.get(1).copied().unwrap_or(0) as u32) << 8) | chunk.get(2).copied().unwrap_or(0) as u32;
        output.push(ALPHABET[((value >> 18) & 63) as usize] as char);
        output.push(ALPHABET[((value >> 12) & 63) as usize] as char);
        output.push(if chunk.len() > 1 { ALPHABET[((value >> 6) & 63) as usize] as char } else { '=' });
        output.push(if chunk.len() > 2 { ALPHABET[(value & 63) as usize] as char } else { '=' });
    }
    output
}

fn windows_shutdown_command(path: &str, hash: &str, shutdown: bool) -> String {
    // Only base64 path bytes and a checked digest enter this fixed script; never shell-quote user text.
    assert!(crate::handoff::is_digest(hash));
    let script = format!(r#"$ErrorActionPreference='Stop'
try {{
  $p=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{path}'))
  if ($p -match '^/[A-Za-z]:/') {{ $p=$p.Substring(1) }}
  $p=[IO.Path]::GetFullPath($p)
  $item=Get-Item -LiteralPath $p -Force
  if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {{ throw 'Permission marker is not a regular non-reparse file' }}
  $ancestor=$item.Directory
  while ($null -ne $ancestor) {{
    if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) {{ throw 'Permission marker has a reparse ancestor' }}
    $ancestor=$ancestor.Parent
  }}
  $stream=[IO.File]::Open($p,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
  try {{
    $me=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $allowed=@($me,'S-1-5-18')
    $acl=Get-Acl -LiteralPath $p
    if ($allowed -notcontains $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value) {{ throw 'Permission marker owner is not the SSH user or SYSTEM' }}
    foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {{
      if ($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and $allowed -notcontains $rule.IdentityReference.Value) {{ throw 'Permission marker grants access outside SSH user and SYSTEM; remove inherited/explicit Allow ACEs' }}
    }}
    $sha=[Security.Cryptography.SHA256]::Create()
    try {{ $actual=[BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','').ToLowerInvariant() }} finally {{ $sha.Dispose() }}
    if ($actual -ne '{hash}') {{ throw 'Permission marker changed after SFTP approval' }}
    {native}
  }} finally {{ $stream.Dispose() }}
  exit 0
}} catch {{ [Console]::Error.WriteLine($_.Exception.Message); exit 1 }}
"#, path = base64(path.as_bytes()), hash = hash,
        native = if shutdown { "& ([IO.Path]::Combine([Environment]::SystemDirectory,'shutdown.exe')) /s /t 0; if ($LASTEXITCODE -ne 0) { throw \"Native shutdown failed: $LASTEXITCODE\" }" } else { "" });
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    format!("powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand {}", base64(&bytes))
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
        let err = map_local_to_remote(&cwd, &cwd.join("different-root"), "/backup").unwrap_err();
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


    #[cfg(unix)]
    #[test]
    fn remote_names_preserve_backslashes_and_reject_non_utf8() {
        use std::os::unix::ffi::OsStrExt;
        let root = env::current_dir().unwrap();
        assert_eq!(
            map_local_to_remote(&root.join("name\\literal"), &root, "/backup").unwrap(),
            "/backup/name\\literal",
        );
        assert_eq!(super::unix_path(Path::new("name\\literal")).unwrap(), "name\\literal");
        let invalid = root.join(std::ffi::OsStr::from_bytes(b"invalid\xff"));
        assert_eq!(
            map_local_to_remote(&invalid, &root, "/backup").unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput,
        );
    }

    #[test]
    fn shutdown_policy_rejects_injection_unknown_fields_and_unsafe_ownership() {
        for text in ["allow_shutdown=false\nos='linux'", "allow_shutdown=true\nos='linux; touch /tmp/pwn'", "allow_shutdown=true\nos='linux'\ncommand='poweroff'"] {
            assert!(super::parse_shutdown_permission(text.as_bytes()).is_err());
        }
        assert_eq!(super::parse_shutdown_permission(b"allow_shutdown=true\nos='linux'").unwrap(), "linux");
        assert!(super::validate_shutdown_metadata(Some(10), Some(0o100600), Some(10)).is_ok());
        assert!(super::validate_shutdown_metadata(Some(10), Some(0o100622), Some(10)).is_err());
        assert!(super::validate_shutdown_metadata(Some(0), Some(0o100600), Some(10)).is_err());
        assert!(super::validate_shutdown_metadata(None, None, None).is_err());
    }

    #[test]
    fn windows_native_command_encodes_untrusted_paths_as_data_only() {
        assert_eq!(super::base64(b""), "");
        assert_eq!(super::base64(b"f"), "Zg==");
        assert_eq!(super::base64(b"fo"), "Zm8=");
        assert_eq!(super::base64(b"foo"), "Zm9v");
        let path = "/C:/Users/자료/' ; shutdown.exe /s";
        let command = super::windows_shutdown_command(path, &"a".repeat(64), false);
        let payload = command.strip_prefix("powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand ").unwrap();
        assert!(payload.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"+/=".contains(&byte)));
        assert!(!command.contains(path));
        assert_ne!(command, super::windows_shutdown_command(path, &"a".repeat(64), true));
    }
}
