mod remote_hash;

use crate::configure::Config;
use crate::full_sync::local_state;
use crate::{Event, Job};
use log::info;
use remote_hash::{check_file, windows_server};
use sha2::{Digest, Sha256};
use ssh2::{FileStat, OpenFlags, OpenType, Session, Sftp};
use std::cell::{Cell, OnceCell};
use std::collections::BTreeMap;
use std::io::Seek;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{env, fs, io};

static UPLOAD_ID: AtomicU64 = AtomicU64::new(0);

pub(crate) fn calculate_hash(path: &Path, job: &Job) -> io::Result<String> {
    job.check()?;
    let parent = crate::storage::open_directory(path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or(Path::new(".")))?;
    let name = path.file_name().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "hash path has no filename"))?;
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true);
    let mut file = crate::storage::open_file_nofollow(&parent, name, &options)?;
    let before = file.metadata()?;
    let hash = hash_reader(&mut file, job)?;
    let after = file.metadata()?;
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

struct RemoteFile<'a>(&'a Session, &'a mut ssh2::File);

impl io::Read for RemoteFile<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        io::Read::read(self.1, buffer).map_err(|error| crate::ssh::stream_error(self.0, error))
    }
}

impl io::Write for RemoteFile<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        io::Write::write(self.1, buffer).map_err(|error| crate::ssh::stream_error(self.0, error))
    }

    fn flush(&mut self) -> io::Result<()> {
        io::Write::flush(self.1).map_err(|error| crate::ssh::stream_error(self.0, error))
    }
}

pub struct RemoteSync {
    job: Job,
    sftp_channel: OnceCell<Sftp>,
    session: Option<Session>,
    hash_method: Cell<Option<remote_hash::Method>>,
    pub(crate) space_unsupported: Cell<bool>,
    config: Config,
    #[cfg(test)]
    test_connection: Option<(std::net::SocketAddr, PathBuf)>,
}

impl RemoteSync {
    pub fn job(&self) -> &Job { &self.job }

    pub(crate) fn config(&self) -> &Config { &self.config }

    pub fn new(config: Config, job: Job) -> Self {
        Self {
            job,
            sftp_channel: OnceCell::new(),
            session: None,
            hash_method: Cell::new(None),
            space_unsupported: Cell::new(false),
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

    pub(crate) fn session(&self) -> io::Result<&Session> {
        self.job.check()?;
        self.session.as_ref().ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotConnected, "SSH session is not connected")
        })
    }

    pub fn connect(&mut self) -> std::result::Result<(), Box<dyn std::error::Error>> {
        self.sftp_channel.take();
        self.session = None;
        self.hash_method.set(None);
        self.space_unsupported.set(false);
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

    pub fn remote_path(&self, local: &Path) -> io::Result<String> {
        let source_root = self.config.work_root()?;
        let remote_root = required_str(
            &self.config.target.target_working_dir,
            "Target working directory",
        )
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
        map_local_to_remote(local, &source_root, remote_root)
    }

    pub fn create_remote_dir(&self, local: &Path) -> io::Result<()> {
        let remote = self.remote_path(local)?;
        let sftp = self.sftp()?;
        sftp_mkdir_all(sftp, &remote)
    }

    #[cfg(test)]
    pub(crate) fn upload_file(&self, local: &Path) -> io::Result<()> {
        let hash = calculate_hash(local, &self.job)?;
        self.upload_file_verified(local, &hash, None)
    }

    pub(crate) fn upload_file_verified(&self, local: &Path, expected_hash: &str, expected_target: Option<&PathState>) -> io::Result<()> {
        self.upload_file_inner(local, expected_hash, expected_target, None)
    }

    pub(crate) fn upload_file_staged(&self, local: &Path, hash: &str, old: Option<&PathState>, token: &str) -> io::Result<()> {
        self.upload_file_inner(local, hash, old, Some(token))
    }

    fn upload_file_inner(&self, local: &Path, expected_hash: &str, expected_target: Option<&PathState>, token: Option<&str>) -> io::Result<()> {
        let session = self.session()?;
        let local = validate_local_path(local)?;
        let remote = self.remote_path(&local)?;
        let sftp = self.sftp()?;
        validate_remote_parents(sftp, &remote)?;
        if expected_target == Some(&PathState::Directory)
            || self.remote_state(sftp, &remote)?.as_ref() != expected_target
        {
            return Err(crate::handoff::failure(3, "remote destination changed since initial comparison"));
        }
        let parent = crate::storage::open_directory(local.parent().ok_or_else(|| io::Error::other("upload has no parent"))?)?;
        let mut options = cap_std::fs::OpenOptions::new();
        options.read(true);
        let name = local.file_name().ok_or_else(|| io::Error::other("upload has no filename"))?;
        let mut src = crate::storage::open_file_nofollow(&parent, name, &options)?.into_std();
        let before = src.metadata()?;
        let mtime = sftp_time(before.modified()?)?;
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            before.permissions().mode()
        };
        #[cfg(not(unix))]
        let mode = if expected_target.is_some() {
            sftp.lstat(Path::new(&remote)).map_err(ssh_io)?.perm.unwrap_or(0)
        } else { 0 };
        // A new target has not yet needed a remote hash. Check that the
        // configured verifier is available before any space-driven eviction.
        self.hash_method()?;
        let remote_parent = parent_unix(&remote).ok_or_else(|| io::Error::other("remote upload has no parent"))?;
        sftp_mkdir_all(sftp, &remote_parent)?;
        let temporary = match token {
            Some(token) => format!("{}/{}", remote_parent.trim_end_matches('/'), staging_name(token)?),
            None => format!("{remote}.handrel-{}-{}.tmp", std::process::id(), UPLOAD_ID.fetch_add(1, Ordering::Relaxed)),
        };
        match sftp.lstat(Path::new(&temporary)) {
            Ok(metadata) if token.is_some() && metadata.is_file() && temporary != remote => {
                sftp.unlink(Path::new(&temporary)).map_err(ssh_io)?;
            }
            Ok(_) => return Err(crate::handoff::failure(3, "upload staging path already exists or is unsafe")),
            Err(error) if error.code() == ssh2::ErrorCode::SFTP(2) => {}
            Err(error) => return Err(ssh_io(error)),
        }
        // Recheck the source digest only if a purge is actually necessary,
        // after removing the old stage so it cannot inflate the shortfall.
        crate::retention::ensure_space(self, false, &local, before.len(), || {
            if hash_reader(&mut src, &self.job)? != expected_hash {
                return Err(crate::handoff::failure(4, "upload source changed before space check"));
            }
            src.rewind()
        })?;
        self.job.check()?;
        let mut dst = sftp.open_mode(
            Path::new(&temporary),
            OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUSIVE,
            0o600,
            OpenType::File,
        ).map_err(ssh_io)?;
        let result = (|| {
            copy_interruptibly(&mut src, &mut RemoteFile(session, &mut dst), &self.job, Some(&local))?;
            let after = src.metadata()?;
            if before.len() != after.len() || before.modified()? != after.modified()? || before.permissions() != after.permissions() {
                return Err(crate::handoff::failure(4, "source file changed during upload"));
            }
            dst.setstat(FileStat {
                size: None, uid: None, gid: None,
                perm: (!windows_server(session)).then_some(private_mode(mode)),
                atime: Some(mtime), mtime: Some(mtime),
            }).map_err(ssh_io)?;
            dst.fsync().map_err(ssh_io)?;
            dst.close().map_err(ssh_io)?;
            validate_remote_parents(sftp, &remote)?;
            let stage = sftp.lstat(Path::new(&temporary)).map_err(ssh_io)?;
            if stage.size != Some(before.len()) || stage.mtime != Some(mtime)
                || (!windows_server(session) && stage.perm.map(|p| p & 0o7777) != Some(private_mode(mode)))
                || self.hash_checked(sftp, &temporary, &stage)? != expected_hash
            {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "uploaded temporary file failed metadata or SHA-256 verification"));
            }
            if self.remote_state(sftp, &remote)?.as_ref() != expected_target {
                return Err(crate::handoff::failure(3, "remote destination changed during upload"));
            }
            self.job.check()?;
            if expected_target.is_none() {
                sftp.rename(Path::new(&temporary), Path::new(&remote), Some(ssh2::RenameFlags::empty())).map_err(ssh_io)
            } else {
                crate::ssh::posix_rename(session, &temporary, &remote)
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

    fn remote_state(&self, sftp: &Sftp, path: &str) -> io::Result<Option<PathState>> {
        self.job.check()?;
        match sftp.lstat(Path::new(path)) {
            Ok(metadata) if metadata.is_dir() => Ok(Some(PathState::Directory)),
            Ok(metadata) if metadata.is_file() => {
                self.hash_checked(sftp, path, &metadata).map(|hash| Some(PathState::File(hash)))
            }
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("remote symlinks and special files are unsupported: {path}"),
            )),
            Err(err) if err.code() == ssh2::ErrorCode::SFTP(2) => Ok(None),
            Err(err) => Err(ssh_io(err)),
        }
    }

    pub(crate) fn path_state(&self, local: &Path) -> io::Result<Option<PathState>> {
        let remote = self.remote_path(local)?;
        let sftp = self.sftp()?;
        validate_remote_parents(sftp, &remote)?;
        self.remote_state(sftp, &remote)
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
            if crate::retention::reserved(&local) || excluded(&local)? { continue; }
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
            validate_remote_parents(sftp, &remote)?;
            let Some(state) = self.remote_state(sftp, &remote)? else {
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
        let session = self.session()?;
        let local = normalize_abs(local)?;
        let remote = self.remote_path(&local)?;
        let sftp = self.sftp()?;
        validate_remote_parents(sftp, &remote)?;
        if expected_local == Some(&PathState::Directory)
            || local_state(&local, &self.job)?.as_ref() != expected_local
        {
            return Err(crate::handoff::failure(3, "local destination changed since initial comparison"));
        }
        let before = sftp.lstat(Path::new(&remote)).map_err(ssh_io)?;
        if !before.is_file() {
            return Err(crate::handoff::failure(3, "download source is not a regular file"));
        }
        let size = before.size.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "SFTP file size missing"))?;
        let modified = before.mtime.and_then(|seconds| UNIX_EPOCH.checked_add(Duration::from_secs(seconds)))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "SFTP file modification time missing or invalid"))?;
        let mut source = sftp.open(Path::new(&remote)).map_err(ssh_io)?;
        let opened = remote_hash::opened_file(&mut source, &before, &remote)?;
        let parent = local.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "download path has no parent")
        })?;
        let name = local.file_name().ok_or_else(|| io::Error::other("download has no filename"))?;
        crate::platform::create_dir_all(parent)?;
        let directory = crate::storage::open_directory(parent)?;
        let stage = match token {
            Some(token) => staging_name(token)?,
            None => format!(".handrel-download-{}-{}.tmp", std::process::id(), UPLOAD_ID.fetch_add(1, Ordering::Relaxed)),
        };
        let temporary = parent.join(&stage);
        match fs::symlink_metadata(&temporary) {
            Ok(metadata) if token.is_some() && metadata.is_file() && temporary != local => {
                crate::platform::validate_file_type(&metadata)?;
                directory.remove_file(&stage)?;
            }
            Ok(_) => return Err(crate::handoff::failure(3, "download staging path already exists or is unsafe")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        crate::retention::ensure_space(self, true, &local, size, || {
            if self.hash_checked(sftp, &remote, &before)? != expected_hash {
                return Err(crate::handoff::failure(4, "download source changed before space check"));
            }
            Ok(())
        })?;
        self.job.check()?;
        let mut options = cap_std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let destination = crate::storage::open_file_nofollow(&directory, stage.as_ref(), &options)?.into_std();
        let result = (|| {
            let mut destination = destination;
            copy_interruptibly(&mut RemoteFile(session, &mut source), &mut destination, &self.job, Some(&local))?;
            remote_hash::check_handle(&opened, &source.stat().map_err(ssh_io)?, &remote)?;
            source.close().map_err(ssh_io)?;
            check_file(&before, &sftp.lstat(Path::new(&remote)).map_err(ssh_io)?, &remote)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = if !windows_server(session) {
                    before.perm.unwrap_or(0)
                } else if expected_local.is_some() {
                    fs::symlink_metadata(&local)?.permissions().mode()
                } else { 0 };
                destination.set_permissions(fs::Permissions::from_mode(private_mode(mode)))?;
            }
            destination.set_modified(modified)?;
            destination.sync_all()?;
            drop(destination);
            if calculate_hash(&temporary, &self.job)? != expected_hash {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "downloaded temporary file failed SHA-256 verification"));
            }
            if local_state(&local, &self.job)?.as_ref() != expected_local {
                return Err(crate::handoff::failure(3, "local destination changed during download"));
            }
            self.job.check()?;
            if expected_local.is_none() {
                crate::storage::publish_new_entry(&directory, stage.as_ref(), &directory, name)
            } else {
                crate::storage::publish_entry(&directory, stage.as_ref(), &directory, name)
            }.map_err(io::Error::from)
        })();
        if result.is_err() {
            if let Err(err) = directory.remove_file(&stage) {
                if err.kind() != io::ErrorKind::NotFound {
                    log::warn!("cannot remove temporary download {}: {err}", temporary.display());
                }
            }
        }
        result
    }

    pub(crate) fn shutdown_platform(&self) -> io::Result<&'static str> {
        detect_shutdown_platform(|command| self.exec_fixed(command))
    }

    pub(crate) fn shutdown_remote(&self, os: &str) -> io::Result<()> {
        self.exec_fixed(shutdown_command(os)?).map(|_| ())
    }

    fn exec_fixed(&self, command: &str) -> io::Result<String> {
        use io::Read;
        let mut channel = self.session()?.channel_session().map_err(ssh_io)?;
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

    pub(crate) fn sftp(&self) -> io::Result<&Sftp> {
        let session = self.session()?;
        if let Some(channel) = self.sftp_channel.get() { return Ok(channel); }
        let channel = session.sftp().map_err(ssh_io)?;
        Ok(self.sftp_channel.get_or_init(|| channel))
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

pub(crate) fn ssh_io(err: ssh2::Error) -> io::Error {
    let kind = match err.code() {
        ssh2::ErrorCode::SFTP(2 | 10) => io::ErrorKind::NotFound,
        ssh2::ErrorCode::SFTP(3) => io::ErrorKind::PermissionDenied,
        ssh2::ErrorCode::SFTP(8) => io::ErrorKind::Unsupported,
        ssh2::ErrorCode::SFTP(11) => io::ErrorKind::AlreadyExists,
        code => crate::ssh::transport_kind(code).unwrap_or(io::ErrorKind::Other),
    };
    io::Error::new(kind, err)
}

fn staging_name(token: &str) -> io::Result<String> {
    if !crate::handoff::is_digest(token) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid transfer staging token"));
    }
    Ok(format!(".handrel-transfer-{token}.tmp"))
}

// SFTP v3 timestamps are unsigned 32-bit seconds. Never silently wrap a date.
fn sftp_time(time: SystemTime) -> io::Result<u64> {
    time.duration_since(UNIX_EPOCH).ok().map(|elapsed| elapsed.as_secs())
        .filter(|seconds| *seconds <= u32::MAX as u64)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "file mtime outside SFTP v3 range"))
}

fn private_mode(mode: u32) -> u32 {
    0o600 | (mode & 0o100)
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

pub(crate) fn validate_remote_parents(sftp: &Sftp, path: &str) -> io::Result<()> {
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
pub(crate) fn watcher_relative<'a>(local: &'a Path, root: &Path) -> Option<&'a Path> {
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

pub(crate) fn sftp_mkdir_all(sftp: &Sftp, path: &str) -> io::Result<()> {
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
                sftp.mkdir(Path::new(&acc), 0o700).map_err(ssh_io)?;
            }
            Err(error) => return Err(ssh_io(error)),
        }
    }
    Ok(())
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
        let invalid = root.join(std::ffi::OsStr::from_bytes(b"invalid\xff"));
        assert_eq!(
            map_local_to_remote(&invalid, &root, "/backup").unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput,
        );
    }

    #[test]
    fn transfer_metadata_keeps_owner_execute_without_copying_unsafe_bits() {
        assert_eq!(super::private_mode(0o107755), 0o700);
        assert_eq!(super::private_mode(0o100677), 0o600);
        let epoch = std::time::UNIX_EPOCH;
        let seconds = std::time::Duration::from_secs(u32::MAX as u64);
        assert_eq!(super::sftp_time(epoch + seconds).unwrap(), seconds.as_secs());
        assert!(super::sftp_time(epoch + seconds + std::time::Duration::from_secs(1)).is_err());
        assert!(super::sftp_time(epoch - std::time::Duration::from_secs(1)).is_err());
    }

    #[test]
    fn staging_tokens_cannot_escape_the_transfer_directory() {
        for value in ["../../file", "token/with/slash", "other\\name", ""] {
            assert!(super::staging_name(value).is_err());
        }
        assert!(super::staging_name(&format!("{}.", "a".repeat(63))).is_err());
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
