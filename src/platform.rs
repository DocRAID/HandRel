use cap_std::fs::Dir;
use std::io;
use std::path::{Path, PathBuf};

pub fn home_dir() -> io::Result<PathBuf> {
    std::env::home_dir().ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "cannot determine the current user's home directory")
    })
}

pub fn expand_home(path: &Path) -> io::Result<PathBuf> {
    match path.strip_prefix("~") {
        Ok(suffix) => Ok(home_dir()?.join(suffix)),
        Err(_) => Ok(path.to_owned()),
    }
}

pub fn validate_file_type(metadata: &std::fs::Metadata) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & 0x400 != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "reparse points are unsupported"));
        }
    }
    if metadata.file_type().is_symlink() || (!metadata.is_file() && !metadata.is_dir()) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "only regular files and directories are supported"));
    }
    Ok(())
}

pub fn create_dir(path: &Path) -> io::Result<()> {
    let name = path.file_name().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "directory path has no final component")
    })?;
    let parent_path = path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let parent = crate::storage::open_directory(parent_path)?;
    crate::storage::create_directory(&parent, name)
}

pub fn create_dir_all(path: &Path) -> io::Result<()> {
    crate::storage::create_directory_tree(path)
}

pub fn sync_directory(path: &Path) -> io::Result<()> {
    let directory = crate::storage::open_directory(path)?;
    sync_directory_handle(&directory)
}

pub(crate) fn sync_directory_handle(directory: &Dir) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        // Capability directory handles may be O_PATH, which fsync cannot flush.
        let readable = directory.open(".")?;
        // In particular, macOS directories need fsync, not regular-file F_FULLFSYNC.
        if unsafe { libc::fsync(readable.as_raw_fd()) } == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        let _ = directory;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows has no supported directory fsync; use write-through publication",
        ))
    }
}

#[cfg(unix)]
pub fn filesystem_id(file: &impl std::os::fd::AsRawFd) -> io::Result<u64> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::fstat(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 { return Err(io::Error::last_os_error()); }
    Ok(unsafe { stat.assume_init() }.st_dev as u64)
}

#[cfg(windows)]
pub fn filesystem_id(file: &impl std::os::windows::io::AsRawHandle) -> io::Result<u64> {
    use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION};
    let mut info = std::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) } == 0 { return Err(io::Error::last_os_error()); }
    Ok(unsafe { info.assume_init() }.dwVolumeSerialNumber as u64)
}

pub fn validate_private_path(path: &Path, directory: bool) -> io::Result<()> {
    let metadata = std::fs::symlink_metadata(path)?;
    validate_file_type(&metadata)?;
    if metadata.is_dir() != directory {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected private state file type"));
    }
    let parent = if directory { path } else { path.parent().ok_or_else(|| io::Error::other("state file has no parent"))? };
    let _pinned = crate::storage::open_directory(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "private state must be owned by this user with no group/other permissions"));
        }
    }
    #[cfg(windows)]
    private_windows::validate_acl(path)?;
    Ok(())
}

pub fn ensure_private_directory(path: &Path) -> io::Result<()> {
    match validate_private_path(path, true) {
        Ok(()) => return Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    let parent_path = path.parent().ok_or_else(|| io::Error::other("state directory has no parent"))?;
    create_dir_all(parent_path)?;
    let parent = crate::storage::open_directory(parent_path)?;
    let name = path.file_name().ok_or_else(|| io::Error::other("state directory has no basename"))?;
    #[cfg(unix)]
    {
        use cap_std::fs::DirBuilderExt;
        let mut builder = cap_std::fs::DirBuilder::new();
        builder.mode(0o700);
        match parent.create_dir_with(name, &builder) {
            Ok(()) => sync_directory_handle(&parent)?,
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
    }
    #[cfg(windows)]
    private_windows::create(&parent, name)?;
    validate_private_path(path, true)
}

#[cfg(windows)]
mod private_windows {
    use super::*;
    use std::ffi::{c_void, OsStr};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicU64, Ordering};
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree};
    use windows_sys::Win32::Security::*;
    use windows_sys::Win32::Security::Authorization::*;
    use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;

    static NEXT: AtomicU64 = AtomicU64::new(0);
    fn wide(value: &OsStr) -> Vec<u16> { value.encode_wide().chain(Some(0)).collect() }
    unsafe fn sid_text(sid: *mut c_void) -> io::Result<String> {
        let mut text = null_mut();
        if ConvertSidToStringSidW(sid, &mut text) == 0 { return Err(io::Error::last_os_error()); }
        let mut length = 0;
        while *text.add(length) != 0 { length += 1; }
        let result = String::from_utf16(std::slice::from_raw_parts(text, length))
            .map_err(|_| io::Error::other("invalid SID string"));
        LocalFree(text.cast());
        result
    }
    pub(super) fn user_sid() -> io::Result<String> {
        unsafe {
            let mut token = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 { return Err(io::Error::last_os_error()); }
            let result = (|| {
                let mut length = 0;
                GetTokenInformation(token, TokenUser, null_mut(), 0, &mut length);
                if length == 0 { return Err(io::Error::last_os_error()); }
                let mut buffer = vec![0usize; (length as usize + size_of::<usize>() - 1) / size_of::<usize>()];
                if GetTokenInformation(token, TokenUser, buffer.as_mut_ptr().cast(), length, &mut length) == 0 { return Err(io::Error::last_os_error()); }
                sid_text((*(buffer.as_ptr().cast::<TOKEN_USER>())).User.Sid)
            })();
            CloseHandle(token);
            result
        }
    }
    pub fn validate_acl(path: &Path) -> io::Result<()> {
        let user = user_sid()?;
        unsafe {
            let mut owner = null_mut();
            let mut dacl = null_mut();
            let mut descriptor = null_mut();
            let code = GetNamedSecurityInfoW(wide(path.as_os_str()).as_ptr(), SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &mut owner, null_mut(), &mut dacl, null_mut(), &mut descriptor);
            if code != 0 { return Err(io::Error::from_raw_os_error(code as i32)); }
            let result = (|| {
                if owner.is_null() || dacl.is_null() || sid_text(owner)? != user {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, "private state owner/DACL is not restricted"));
                }
                let mut user_allowed = false;
                let mut system_allowed = false;
                for index in 0..(*dacl).AceCount {
                    let mut ace = null_mut();
                    if GetAce(dacl, index as u32, &mut ace) == 0 { return Err(io::Error::last_os_error()); }
                    if (*(ace.cast::<ACE_HEADER>())).AceType != ACCESS_ALLOWED_ACE_TYPE as u8 {
                        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "unsupported private state ACL entry"));
                    }
                    let entry = ace.cast::<ACCESS_ALLOWED_ACE>();
                    let sid = sid_text(std::ptr::addr_of_mut!((*entry).SidStart).cast())?;
                    if sid == user { user_allowed = true; }
                    else if sid == "S-1-5-18" { system_allowed = true; }
                    else { return Err(io::Error::new(io::ErrorKind::PermissionDenied, "private state ACL grants another principal access")); }
                }
                if !user_allowed || !system_allowed { return Err(io::Error::new(io::ErrorKind::PermissionDenied, "private state requires user and SYSTEM ACL entries")); }
                Ok(())
            })();
            LocalFree(descriptor);
            result
        }
    }
    pub fn create(parent: &Dir, name: &OsStr) -> io::Result<()> {
        let user = user_sid()?;
        let sddl = wide(OsStr::new(&format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{user})")));
        unsafe {
            let mut descriptor = null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut descriptor, null_mut()) == 0 { return Err(io::Error::last_os_error()); }
            let attributes = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: descriptor, bInheritHandle: 0 };
            let result = (|| {
                loop {
                    let temporary = format!(".handrel-private-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
                    let path = crate::storage::directory_path(parent)?.join(&temporary);
                    if CreateDirectoryW(wide(path.as_os_str()).as_ptr(), &attributes) == 0 {
                        let error = io::Error::last_os_error();
                        if error.kind() == io::ErrorKind::AlreadyExists { continue; }
                        return Err(error);
                    }
                    let result = crate::storage::publish_entry(parent, OsStr::new(&temporary), parent, name).map_err(io::Error::from);
                    if result.is_err() { let _ = parent.remove_dir(&temporary); }
                    return result;
                }
            })();
            LocalFree(descriptor);
            result
        }
    }
}


fn native_output(command: &mut std::process::Command) -> io::Result<Vec<u8>> {
    let output = command.output().map_err(|error| io::Error::new(error.kind(), format!("cannot start {command:?}: {}", crate::logging::diagnostic(&error))))?;
    if !output.status.success() {
        return Err(io::Error::other(format!("{command:?} failed status={}; stdout={:?}; stderr={:?}",
            output.status, String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr))));
    }
    Ok(output.stdout)
}
pub fn request_shutdown() -> io::Result<()> {
    #[cfg(target_os="linux")]
    { native_output(std::process::Command::new("systemctl").args(["--no-ask-password", "poweroff"]))?; }
    #[cfg(target_os="macos")]
    { native_output(std::process::Command::new("osascript").args(["-e", "tell application \"System Events\" to shut down"]))?; }
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, SetLastError, ERROR_NOT_ALL_ASSIGNED};
        use windows_sys::Win32::Security::*;
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        use windows_sys::Win32::System::Shutdown::*;
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token) == 0 { return Err(io::Error::last_os_error()); }
        let result = (|| {
            let mut luid = std::mem::zeroed();
            if LookupPrivilegeValueW(std::ptr::null(), SE_SHUTDOWN_NAME, &mut luid) == 0 { return Err(io::Error::last_os_error()); }
            let privileges = TOKEN_PRIVILEGES { PrivilegeCount: 1, Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }] };
            let mut previous: TOKEN_PRIVILEGES = std::mem::zeroed(); let mut length = 0;
            SetLastError(0);
            if AdjustTokenPrivileges(token, 0, &privileges, std::mem::size_of_val(&previous) as u32, &mut previous, &mut length) == 0 { return Err(io::Error::last_os_error()); }
            let grant_error = GetLastError();
            let requested = if grant_error == ERROR_NOT_ALL_ASSIGNED { Err(io::Error::from_raw_os_error(grant_error as i32)) }
                else if InitiateSystemShutdownExW(std::ptr::null(), std::ptr::null(), 0, 0, 0, SHTDN_REASON_MAJOR_APPLICATION | SHTDN_REASON_MINOR_MAINTENANCE | SHTDN_REASON_FLAG_PLANNED) == 0 { Err(io::Error::last_os_error()) } else { Ok(()) };
            SetLastError(0);
            let restored = AdjustTokenPrivileges(token, 0, &previous, 0, std::ptr::null_mut(), std::ptr::null_mut()); let restore_error = GetLastError();
            if restored == 0 || restore_error == ERROR_NOT_ALL_ASSIGNED { return Err(io::Error::other(format!("shutdown result {requested:?}; restoring shutdown privilege failed: {}", io::Error::from_raw_os_error(restore_error as i32)))); }
            requested
        })();
        CloseHandle(token); result?;
    }
    #[cfg(not(any(target_os="linux", target_os="macos", windows)))]
    return Err(io::Error::new(io::ErrorKind::Unsupported, "native shutdown is not supported on this OS"));
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_only_the_current_home_component() {
        let home = home_dir().unwrap();
        assert_eq!(expand_home(Path::new("~")).unwrap(), home);
        assert_eq!(expand_home(Path::new("~/folder")).unwrap(), home.join("folder"));
        for literal in ["~other/folder", "$HOME/folder", "folder/~", "ordinary"] {
            assert_eq!(expand_home(Path::new(literal)).unwrap(), Path::new(literal));
        }
    }

    #[test]
    fn regular_file_is_not_a_directory_barrier() {
        assert!(sync_directory(Path::new(file!())).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_special_files() {
        assert!(validate_file_type(&std::fs::metadata("/dev/null").unwrap()).is_err());
    }

    #[test]
    fn directory_creation_preserves_existing_names() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static ID: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "handrel-platform-{}-{}",
            std::process::id(),
            ID.fetch_add(1, Ordering::Relaxed),
        ));
        std::fs::create_dir(&root).unwrap();
        let root = std::fs::canonicalize(root).unwrap();
        let nested = root.join("one/two");
        create_dir_all(&nested).unwrap();
        assert!(nested.is_dir());
        create_dir_all(&nested).unwrap();
        assert_eq!(create_dir(&nested).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        create_dir(&root.join("new")).unwrap();
        assert!(root.join("new").is_dir());
        std::fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn missing_native_command_reports_program_and_original_error_kind() {
        let program = std::env::temp_dir().join(format!("handrel-missing-command-{}", std::process::id())).join("missing.exe");
        let error = native_output(&mut std::process::Command::new(&program)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound); assert!(error.to_string().contains("handrel-missing-command"));
        assert!(error.to_string().contains("os_error=Some("));
    }
    #[cfg(unix)]
    #[test]
    fn failed_native_command_keeps_status_and_both_output_channels() {
        let error = native_output(std::process::Command::new("sh").args(["-c", "printf 'manager diagnostic'; printf 'access refused' >&2; exit 7"])).unwrap_err();
        let report = error.to_string();
        assert!(report.contains("status=exit status: 7")); assert!(report.contains("stdout=\"manager diagnostic\"")); assert!(report.contains("stderr=\"access refused\""));
    }
}
