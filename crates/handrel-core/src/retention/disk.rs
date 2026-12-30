use super::Space;
use crate::{
    platform, storage,
    util::{self, ssh_io, validate_remote_parents, RemoteSync},
    PathState,
};
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;

#[cfg(unix)]
pub(crate) fn local_space(path: &Path) -> io::Result<Space> {
    use std::os::unix::ffi::OsStrExt;
    let name = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: the path is NUL-terminated; statvfs initializes stats on success.
    let stats = unsafe {
        if libc::statvfs(name.as_ptr(), stats.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        stats.assume_init()
    };
    let unit = if stats.f_frsize == 0 { stats.f_bsize } else { stats.f_frsize } as u64;
    space(unit, stats.f_blocks as u64, stats.f_bavail as u64)
}

#[cfg(windows)]
pub(crate) fn local_space(path: &Path) -> io::Result<Space> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let name: Vec<_> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let (mut total, mut available) = (0, 0);
    // SAFETY: name is terminated and both output pointers are valid for this call.
    if unsafe { GetDiskFreeSpaceExW(name.as_ptr(), &mut available, &mut total, std::ptr::null_mut()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    space(1, total, available)
}

fn space(unit: u64, blocks: u64, available: u64) -> io::Result<Space> {
    let total = unit
        .checked_mul(blocks)
        .filter(|&n| n > 0 && available <= blocks)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid filesystem capacity"))?;
    Ok(Space { total, available: unit * available })
}

// ssh2 only exposes fstatvfs, which requires a regular file on OpenSSH. The
// path-based extension also works for empty directories, without a probe file.
fn remote_space(session: &ssh2::Session, path: &str) -> io::Result<Option<(Space, u64)>> {
    use libssh2_sys as raw;
    extern "C" {
        fn libssh2_sftp_statvfs(
            sftp: *mut raw::LIBSSH2_SFTP,
            path: *const std::ffi::c_char,
            path_len: usize,
            stats: *mut raw::LIBSSH2_SFTP_STATVFS,
        ) -> std::ffi::c_int;
    }
    let path = std::ffi::CString::new(path)?;
    let mut guard = session.raw();
    let mut stats = std::mem::MaybeUninit::uninit();
    // SAFETY: the blocking session guard outlives the SFTP handle. No safe ssh2
    // call (which would re-lock this session) is made while holding the guard.
    let stats = unsafe {
        let sftp = raw::libssh2_sftp_init(&mut *guard);
        if sftp.is_null() {
            return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "cannot open SFTP capacity channel"));
        }
        let rc = libssh2_sftp_statvfs(sftp, path.as_ptr(), path.as_bytes().len(), stats.as_mut_ptr());
        let status = raw::libssh2_sftp_last_error(sftp);
        raw::libssh2_sftp_shutdown(sftp);
        if rc != 0 {
            if rc == raw::LIBSSH2_ERROR_METHOD_NOT_SUPPORTED
                || rc == raw::LIBSSH2_FX_OP_UNSUPPORTED
                || status == raw::LIBSSH2_FX_OP_UNSUPPORTED as std::ffi::c_ulong
            {
                return Ok(None);
            }
            let kind = crate::ssh::transport_kind(ssh2::ErrorCode::Session(rc)).unwrap_or(io::ErrorKind::Other);
            return Err(io::Error::new(kind, format!("SFTP statvfs failed (SSH {rc}, SFTP {status})")));
        }
        stats.assume_init()
    };
    let result =
        space(if stats.f_frsize == 0 { stats.f_bsize } else { stats.f_frsize }, stats.f_blocks, stats.f_bavail)?;
    Ok(Some((result, stats.f_fsid)))
}

pub(super) fn capacity(remote: &RemoteSync, local: bool, directory: &Path) -> io::Result<Option<(Space, u64)>> {
    if local {
        let dir = storage::open_directory(directory)?;
        return Ok(Some((local_space(directory)?, platform::filesystem_id(&*dir)?)));
    }
    if remote.space_unsupported.get() {
        return Ok(None);
    }
    let result = remote_space(remote.session()?, &remote.remote_path(directory)?)?;
    if result.is_none() {
        remote.space_unsupported.set(true);
        remote.job().emit(crate::Event::Warning { message: "SFTP statvfs unavailable: space-driven cleanup disabled" });
    }
    Ok(result)
}

/// All paths are expressed in the local work tree namespace. RemoteSync maps
/// them to the configured SFTP root. Never follow links, overwrite or recurse.
pub(super) struct Disk<'a> {
    remote: &'a RemoteSync,
    sftp: Option<&'a ssh2::Sftp>,
}

#[derive(Clone, Copy)]
pub(super) struct Entry {
    pub dir: bool,
    pub bytes: u64,
}

impl<'a> Disk<'a> {
    pub fn new(remote: &'a RemoteSync, local: bool) -> io::Result<Self> {
        Ok(Self { remote, sftp: if local { None } else { Some(remote.sftp()?) } })
    }

    fn remote_path(&self, sftp: &ssh2::Sftp, path: &Path) -> io::Result<String> {
        let name = self.remote.remote_path(path)?;
        validate_remote_parents(sftp, &name)?;
        Ok(name)
    }

    pub fn stat(&self, path: &Path) -> io::Result<Option<Entry>> {
        self.remote.job().check()?;
        if let Some(sftp) = self.sftp {
            let name = self.remote_path(sftp, path)?;
            match sftp.lstat(Path::new(&name)) {
                Ok(s) if s.is_dir() => Ok(Some(Entry { dir: true, bytes: 0 })),
                Ok(s) if s.is_file() => Ok(Some(Entry {
                    dir: false,
                    bytes: s.size.ok_or_else(|| io::Error::other("SFTP did not report file size"))?,
                })),
                Ok(_) => Err(io::Error::new(io::ErrorKind::InvalidInput, "unsupported SFTP link or special file")),
                Err(e) if e.code() == ssh2::ErrorCode::SFTP(2) => Ok(None),
                Err(e) => Err(ssh_io(e)),
            }
        } else {
            util::validate_local_path(path)?;
            match fs::symlink_metadata(path) {
                Ok(m) => {
                    platform::validate_file_type(&m)?;
                    Ok(Some(Entry { dir: m.is_dir(), bytes: if m.is_dir() { 0 } else { m.len() } }))
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            }
        }
    }

    pub fn check(&self, path: &Path, expected: &PathState) -> io::Result<Option<Entry>> {
        let Some(entry) = self.stat(path)? else { return Ok(None) };
        let matches = match expected {
            PathState::Directory => entry.dir && self.names(path)?.is_empty(),
            PathState::File(hash) if !entry.dir => {
                let actual = if self.sftp.is_some() {
                    self.remote.hash_remote(&self.remote.remote_path(path)?)?
                } else {
                    util::calculate_hash(path, self.remote.job())?
                };
                actual == *hash
            }
            _ => false,
        };
        Ok(matches.then_some(entry))
    }

    pub fn space(&self, directory: &Path) -> io::Result<Option<Space>> {
        Ok(capacity(self.remote, self.sftp.is_none(), directory)?.map(|(space, _)| space))
    }

    pub fn names(&self, dir: &Path) -> io::Result<Vec<String>> {
        if let Some(sftp) = self.sftp {
            let path = self.remote_path(sftp, dir)?;
            sftp.readdir(Path::new(&path))
                .map_err(ssh_io)?
                .into_iter()
                .map(|(p, _)| {
                    if p.parent() != Some(Path::new(&path)) {
                        return Err(io::Error::other("invalid SFTP trash entry"));
                    }
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .map(str::to_owned)
                        .ok_or_else(|| io::Error::other("invalid SFTP filename"))
                })
                .collect()
        } else {
            storage::open_directory(dir)?
                .entries()?
                .map(|item| item?.file_name().into_string().map_err(|_| io::Error::other("invalid trash filename")))
                .collect()
        }
    }

    pub fn mkdir(&self, dir: &Path, private: bool) -> io::Result<()> {
        if let Some(sftp) = self.sftp {
            let name = self.remote_path(sftp, dir)?;
            if private {
                match self.stat(dir)? {
                    None => sftp.mkdir(Path::new(&name), 0o700).map_err(ssh_io)?,
                    Some(entry) if entry.dir => {}
                    _ => return Err(io::Error::other("expected private retention directory")),
                }
                // Windows OpenSSH synthesizes POSIX permissions; never chmod user directories.
                Ok(())
            } else {
                util::sftp_mkdir_all(sftp, &name)
            }
        } else if private {
            platform::ensure_private_directory(dir)
        } else {
            platform::create_dir_all(dir)
        }
    }

    pub fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        const MAX: u64 = 256 * 1024;
        let mut bytes = Vec::new();
        if !self.stat(path)?.is_some_and(|s| !s.dir && s.bytes <= MAX) {
            return Err(io::Error::other("missing, malformed or oversized retention record"));
        }
        if let Some(sftp) = self.sftp {
            let name = self.remote_path(sftp, path)?;
            sftp.open(Path::new(&name)).map_err(ssh_io)?.take(MAX + 1).read_to_end(&mut bytes)?;
        } else {
            let (dir, name) = split(path)?;
            let mut options = cap_std::fs::OpenOptions::new();
            options.read(true);
            storage::open_file_nofollow(&dir, name, &options)?.take(MAX + 1).read_to_end(&mut bytes)?;
        }
        if bytes.len() > MAX as usize {
            return Err(io::Error::other("oversized retention record"));
        }
        Ok(bytes)
    }

    pub fn create(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        if let Some(sftp) = self.sftp {
            let name = self.remote_path(sftp, path)?;
            let mut file = sftp
                .open_mode(
                    Path::new(&name),
                    ssh2::OpenFlags::WRITE | ssh2::OpenFlags::CREATE | ssh2::OpenFlags::EXCLUSIVE,
                    0o600,
                    ssh2::OpenType::File,
                )
                .map_err(ssh_io)?;
            file.write_all(bytes)?;
            file.fsync().map_err(ssh_io)?;
            file.close().map_err(ssh_io)
        } else {
            let (dir, name) = split(path)?;
            let mut options = cap_std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use cap_std::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = storage::open_file_nofollow(&dir, name, &options)?;
            file.write_all(bytes)?;
            file.sync_all()
        }
    }

    pub fn move_new(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.remote.job().check()?;
        if let Some(sftp) = self.sftp {
            let source = self.remote_path(sftp, from)?;
            let target = self.remote_path(sftp, to)?;
            sftp.rename(Path::new(&source), Path::new(&target), Some(ssh2::RenameFlags::empty())).map_err(ssh_io)
        } else {
            let (src, name) = split(from)?;
            let (dst, new_name) = split(to)?;
            storage::publish_new_entry(&src, name, &dst, new_name).map_err(Into::into)
        }
    }

    pub fn remove(&self, path: &Path, directory: bool) -> io::Result<()> {
        self.remote.job().check()?;
        if let Some(sftp) = self.sftp {
            let name = self.remote_path(sftp, path)?;
            if directory { sftp.rmdir(Path::new(&name)) } else { sftp.unlink(Path::new(&name)) }.map_err(ssh_io)
        } else {
            let (parent, name) = split(path)?;
            if directory {
                parent.remove_dir(name)?;
            } else {
                parent.remove_file(name)?;
            }
            #[cfg(unix)]
            platform::sync_directory_handle(&parent)?;
            Ok(())
        }
    }
}

fn split(path: &Path) -> io::Result<(storage::Directory, &std::ffi::OsStr)> {
    let parent = path.parent().ok_or_else(|| io::Error::other("no parent directory"))?;
    let name = path.file_name().ok_or_else(|| io::Error::other("no file name"))?;
    storage::validate_component(name)?;
    Ok((storage::open_directory(parent)?, name))
}
