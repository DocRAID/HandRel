use crate::configure::Config;
use crate::{Event, Job};
use log::info;
use sha2::{Digest, Sha256};
use ssh2::{OpenFlags, OpenType, Session, Sftp};
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use std::{env, fs, io, thread};

static UPLOAD_ID: AtomicU64 = AtomicU64::new(0);

pub(crate) fn calculate_hash(path: &Path, job: &Job) -> io::Result<String> {
    job.check()?;
    let parent = crate::storage::open_directory(path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or(Path::new(".")))?;
    let name = path.file_name().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "hash path has no filename"))?;
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true);
    let file = crate::storage::open_file_nofollow(&parent, name, &options)?;
    let before = file.metadata()?;
    let mut reader = io::BufReader::with_capacity(64 * 1024, file);
    let hash = hash_reader(&mut reader, job)?;
    let after = reader.get_ref().metadata()?;
    if before.len() != after.len() || before.modified()? != after.modified()? {
        return Err(crate::handoff::failure(4, format!("file changed while hashing: {}", path.display())));
    }
    Ok(hash)
}

pub(crate) fn hash_reader(reader: &mut impl io::Read, job: &Job) -> io::Result<String> {
    let mut hasher = Sha256::new();
    copy_interruptibly(reader, &mut hasher, job, None)?;
    Ok(format!("{:x}", hasher.finalize()))
}

pub(crate) fn copy_interruptibly(
    reader: &mut impl io::Read, writer: &mut impl io::Write, job: &Job, path: Option<&Path>,
) -> io::Result<()> {
    let mut buffer = [0u8; 65536];
    let mut transferred = 0;
    loop {
        job.check()?;
        let count = reader.read(&mut buffer)?;
        if count == 0 { return job.check(); }
        writer.write_all(&buffer[..count])?;
        if let Some(path) = path {
            transferred += count as u64;
            job.emit(Event::Bytes { path, transferred });
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum PathState {
    Directory,
    File(String),
}

pub struct RemoteSync {
    job: Job,
    session: Option<Session>,
    config: Config,
    #[cfg(test)]
    test_connection: Option<(std::net::SocketAddr, PathBuf)>,
}

impl RemoteSync {
    pub fn job(&self) -> &Job { &self.job }

    pub fn new(config: Config, job: Job) -> Self {
        Self {
            job,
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
        let mut remote = Self::new(config, Job::default());
        remote.test_connection = Some((address, known_hosts));
        remote
    }


    pub fn is_connected(&self) -> bool {
        self.session.is_some()
    }

    fn ensure_connected(&self) -> io::Result<()> {
        self.job.check()?;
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
        self.job.emit(Event::Connecting);
        self.job.check()?;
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
            if remote_state(&sftp, &remote, &self.job)?.as_ref() != expected_target {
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
            copy_interruptibly(&mut src, &mut dst, &self.job, Some(local))?;
            dst.fsync().map_err(ssh_io)?;
            dst.close().map_err(ssh_io)?;
            if let Some(expected) = expected_hash {
                if hash_remote_file(&sftp, &temporary, &self.job)? != expected {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "uploaded temporary file failed SHA-256 verification",
                    ));
                }
                validate_remote_parents(&sftp, &remote)?;
                if remote_state(&sftp, &remote, &self.job)?.as_ref() != expected_target {
                    return Err(crate::handoff::failure(3, "remote destination changed during upload"));
                }
            }
            self.job.check()?;
            let publish_new = || sftp.rename(
                Path::new(&temporary), Path::new(&remote), Some(ssh2::RenameFlags::empty()),
            ).map_err(ssh_io);
            if expected_hash.is_some() && expected_target.is_none() {
                return publish_new();
            }
            let result = crate::ssh::posix_rename(self.session.as_ref().unwrap(), &temporary, &remote);
            // A plain SFTP rename is safe only for a new name, never as delete-and-replace.
            if expected_hash.is_none()
                && matches!(&result, Err(error) if error.kind() == io::ErrorKind::Unsupported)
                && matches!(sftp.lstat(Path::new(&remote)), Err(error) if error.code() == ssh2::ErrorCode::SFTP(2))
            {
                return publish_new();
            }
            result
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
        remote_state(&sftp, &remote, &self.job)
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
            self.job.check()?;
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
            let Some(state) = remote_state(&sftp, &remote, &self.job)? else {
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
        if local_state(&local, &self.job)?.as_ref() != expected_local {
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
            copy_interruptibly(&mut source, &mut destination, &self.job, Some(&local))?;
            if let Ok(metadata) = fs::metadata(&local) {
                destination.set_permissions(metadata.permissions())?;
            }
            destination.sync_all()?;
            drop(destination);
            if calculate_hash(&temporary, &self.job)? != expected_hash {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "downloaded temporary file failed SHA-256 verification",
                ));
            }
            validate_local_path(&local)?;
            if local_state(&local, &self.job)?.as_ref() != expected_local {
                return Err(crate::handoff::failure(3, "local destination changed during download"));
            }
            self.job.check()?;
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
        remove_remote_path(&sftp, &remote, &self.job)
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
                remove_remote_path(&sftp, &src, &self.job)?;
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
        if remote_state(&sftp, &path, &self.job)?.as_ref() != Some(expected) {
            return Err(crate::handoff::failure(3, format!("remote deletion destination changed: {path}")));
        }
        // Never recursively remove a directory: excluded or untracked children must survive.
        match expected {
            PathState::Directory => sftp.rmdir(Path::new(&path)).map_err(ssh_io),
            PathState::File(_) => sftp.unlink(Path::new(&path)).map_err(ssh_io),
        }
    }

    pub(crate) fn shutdown_platform(&self) -> io::Result<&'static str> {
        detect_shutdown_platform(|command| self.exec_fixed(command))
    }

    pub(crate) fn shutdown_remote(&self, os: &str) -> io::Result<()> {
        self.exec_fixed(shutdown_command(os)?).map(|_| ())
    }

    fn exec_fixed(&self, command: &str) -> io::Result<String> {
        use io::Read;
        let mut channel = self.session.as_ref().ok_or_else(|| io::Error::other("SSH disconnected"))?.channel_session().map_err(ssh_io)?;
        channel.exec(command).map_err(ssh_io)?;
        let mut output = String::new();
        channel.read_to_string(&mut output)?;
        channel.stderr().read_to_string(&mut output)?;
        channel.wait_close().map_err(ssh_io)?;
        let status = channel.exit_status().map_err(ssh_io)?;
        if status != 0 {
            return Err(io::Error::other(format!("remote command {command:?} exited {status}: {output}")));
        }
        Ok(output)
    }

    fn sftp(&self) -> io::Result<Sftp> {
        self.job.check()?;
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

fn local_state(path: &Path, job: &Job) -> io::Result<Option<PathState>> {
    validate_local_path(path)?;
    match fs::metadata(path) {
        Ok(metadata) if metadata.is_dir() => Ok(Some(PathState::Directory)),
        Ok(_) => calculate_hash(path, job).map(|hash| Some(PathState::File(hash))),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

fn hash_remote_file(sftp: &Sftp, path: &str, job: &Job) -> io::Result<String> {
    let mut file = sftp.open(Path::new(path)).map_err(ssh_io)?;
    let before = file.stat().map_err(ssh_io)?;
    let mut hash = Sha256::new();
    copy_interruptibly(&mut file, &mut hash, job, None)?;
    let after = file.stat().map_err(ssh_io)?;
    if (before.size, before.mtime) != (after.size, after.mtime) {
        return Err(crate::handoff::failure(4, format!("remote file changed while hashing: {path}")));
    }
    Ok(format!("{:x}", hash.finalize()))
}

fn remote_state(sftp: &Sftp, path: &str, job: &Job) -> io::Result<Option<PathState>> {
    job.check()?;
    match sftp.lstat(Path::new(path)) {
        Ok(metadata) if metadata.is_dir() => Ok(Some(PathState::Directory)),
        Ok(metadata) if metadata.is_file() => {
            hash_remote_file(sftp, path, job).map(|hash| Some(PathState::File(hash)))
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

// Windows watcher events and persisted actions may use canonical (verbatim) paths.
// Compare only the volume prefixes specially; never canonicalize a deleted file or
// follow symlinks to make an outside path appear to be inside the configured root.
#[cfg(windows)]
fn watcher_relative<'a>(local: &'a Path, root: &Path) -> Option<&'a Path> {
    use std::path::Prefix::{Disk, UNC, VerbatimDisk, VerbatimUNC};
    let mut path = local.components();
    let mut base = root.components();
    let (Some(Component::Prefix(a)), Some(Component::Prefix(b))) = (path.next(), base.next()) else {
        return None;
    };
    match (a.kind(), b.kind()) {
        (VerbatimDisk(x), Disk(y)) | (Disk(x), VerbatimDisk(y)) if x == y => {}
        (VerbatimUNC(s, x), UNC(t, y)) | (UNC(s, x), VerbatimUNC(t, y)) if (s, x) == (t, y) => {}
        _ => return None,
    }
    path.as_path().strip_prefix(base.as_path()).ok()
}

fn map_local_to_remote(local: &Path, source_root: &Path, remote_root: &str) -> io::Result<String> {
    let local = normalize_abs(local)?;
    let root = normalize_abs(source_root)?;
    let rel = local.strip_prefix(&root).ok();
    #[cfg(windows)]
    let rel = rel.or_else(|| watcher_relative(&local, &root));
    let rel = rel.ok_or_else(|| {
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

fn remove_remote_path(sftp: &Sftp, remote: &str, job: &Job) -> io::Result<()> {
    job.check()?;
    let path = Path::new(remote);
    match sftp.lstat(path) {
        Ok(stat) if stat.is_dir() => {
            let entries = sftp.readdir(path).map_err(ssh_io)?;
            for (child, _) in entries {
                remove_remote_path(sftp, unix_path(&child)?, job)?;
            }
            sftp.rmdir(path).map_err(ssh_io)
        }
        Ok(_) => sftp.unlink(path).map_err(ssh_io),
        Err(err) if err.code() == ssh2::ErrorCode::SFTP(2) => Ok(()),
        Err(err) => Err(ssh_io(err)),
    }
}

fn detect_shutdown_platform(mut exec: impl FnMut(&str) -> io::Result<String>) -> io::Result<&'static str> {
    let unix_error = match exec("uname -s") {
        Ok(output) => match output.trim() {
            "Linux" => return Ok("linux"),
            "Darwin" => return Ok("macos"),
            _ => format!("uname returned {output:?}"),
        },
        Err(error) => error.to_string(),
    };
    #[cfg(not(windows))]
    return Err(io::Error::new(io::ErrorKind::Unsupported, format!("cannot identify remote Unix OS through SSH: {unix_error}")));

    #[cfg(windows)]
    {
        let output = exec("powershell.exe -NoLogo -NoProfile -NonInteractive -Command \"[Environment]::OSVersion.Platform\"")
            .map_err(|windows_error| io::Error::new(io::ErrorKind::Unsupported, format!("cannot identify remote OS through SSH: {unix_error}; {windows_error}")))?;
        if output.trim() == "Win32NT" {
            Ok("windows")
        } else {
            Err(io::Error::new(io::ErrorKind::Unsupported, format!("unsupported remote OS: {unix_error}; PowerShell returned {output:?}")))
        }
    }
}

fn shutdown_command(os: &str) -> io::Result<&'static str> {
    match os {
        "linux" => Ok("/usr/bin/systemctl --no-ask-password poweroff"),
        "macos" => Ok("/sbin/shutdown -h now"),
        // Encoded so the fixed native shutdown script survives either cmd.exe or PowerShell as the SSH shell.
        #[cfg(windows)]
        "windows" => Ok(concat!(
            "powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand ",
            "JABFAHIAcgBvAHIAQQBjAHQAaQBvAG4AUAByAGUAZgBlAHIAZQBuAGMAZQA9ACcAUwB0AG8AcAAnADsAIAAmACAAKABbAEkATwAuAFAAYQB0AGgAXQA6ADoAQwBvAG0AYgBpAG4AZQAoAFsARQBuAHYAaQByAG8AbgBtAGUAbgB0AF0AOgA6AFMAeQBzAHQAZQBtAEQAaQByAGUAYwB0AG8AcgB5ACwAJwBzAGgAdQB0AGQAbwB3AG4ALgBlAHgAZQAnACkAKQAgAC8AcwAgAC8AdAAgADAAOwAgAGUAeABpAHQAIAAkAEwAQQBTAFQARQBYAEkAVABDAE8ARABFAA==",
        )),
        _ => Err(io::Error::new(io::ErrorKind::Unsupported, "unsupported remote shutdown OS")),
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

    #[cfg(windows)]
    #[test]
    fn queued_watcher_paths_match_only_the_configured_windows_volume_and_tree() {
        let root = Path::new(r"C:\Work");
        assert_eq!(
            map_local_to_remote(Path::new(r"\\?\C:\Work\deleted.txt"), root, "/backup").unwrap(),
            "/backup/deleted.txt",
        );
        for outside in [r"\\?\D:\Work\other", r"\\?\C:\Work2\other", r"\\?\C:\Work\..\other"] {
            assert!(map_local_to_remote(Path::new(outside), root, "/backup").is_err());
        }
        let share = Path::new(r"\\server\share\Work");
        assert_eq!(
            map_local_to_remote(Path::new(r"\\?\UNC\server\share\Work\file"), share, "/backup").unwrap(),
            "/backup/file",
        );
        assert!(map_local_to_remote(Path::new(r"\\?\UNC\server\other\Work\file"), share, "/backup").is_err());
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
    fn remote_shutdown_detects_native_platforms_without_a_permission_file() {
        for (output, expected) in [("Linux\n", "linux"), ("Darwin\r\n", "macos")] {
            assert_eq!(super::detect_shutdown_platform(|_| Ok(output.into())).unwrap(), expected);
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn failed_uname_never_triggers_a_windows_command() {
        for response in [Ok("MINGW64_NT-10.0\n".to_owned()), Err(std::io::Error::other("no uname"))] {
            let mut response = Some(response);
            let result = super::detect_shutdown_platform(|command| {
                assert_eq!(command, "uname -s");
                response.take().unwrap()
            });
            assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::Unsupported);
        }
        assert_eq!(super::shutdown_command("windows").unwrap_err().kind(), std::io::ErrorKind::Unsupported);
    }

    #[cfg(windows)]
    #[test]
    fn detects_windows_even_with_git_uname() {
        for git_uname in [false, true] {
            let mut calls = 0;
            let os = super::detect_shutdown_platform(|_| {
                calls += 1;
                if calls == 1 {
                    if git_uname { Ok("MINGW64_NT-10.0\n".into()) }
                    else { Err(std::io::Error::other("uname is unavailable")) }
                } else { Ok("Win32NT\r\n".into()) }
            }).unwrap();
            assert_eq!(os, "windows");
        }
    }

    #[test]
    fn remote_shutdown_rejects_unknown_platforms_and_propagates_ssh_denial() {
        for output in ["FreeBSD", "Linux; shutdown now", "", "Linux\nDarwin"] {
            assert_eq!(super::detect_shutdown_platform(|_| Ok(output.into())).unwrap_err().kind(), std::io::ErrorKind::Unsupported);
            assert!(super::shutdown_command(output).is_err());
        }
        let error = super::detect_shutdown_platform(|_| Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "SSH execution denied"))).unwrap_err();
        assert!(error.to_string().contains("SSH execution denied"));
    }
}
