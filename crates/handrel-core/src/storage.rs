use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{Dir, File, OpenOptions};
use serde::Serialize;
use std::ffi::OsStr;
use std::fmt;
use std::io::{self, Write};
use std::ops::Deref;
use std::path::{Component, Path};
#[cfg(any(windows, test))]
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(any(windows, test))]
static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub enum PublishError {
    NotPublished(io::Error),
    PublishedDurabilityUnknown(io::Error),
}

impl fmt::Display for PublishError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotPublished(error) => write!(formatter, "not published: {error}"),
            Self::PublishedDurabilityUnknown(error) => {
                write!(formatter, "published, but durability is unknown: {error}")
            }
        }
    }
}

impl std::error::Error for PublishError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(match self {
            Self::NotPublished(error) | Self::PublishedDurabilityUnknown(error) => error,
        })
    }
}

impl From<PublishError> for io::Error {
    fn from(error: PublishError) -> Self {
        let kind = match &error {
            PublishError::NotPublished(error) | PublishError::PublishedDurabilityUnknown(error) => error.kind(),
        };
        Self::new(kind, error)
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

pub fn validate_component(name: &OsStr) -> io::Result<()> {
    let mut components = Path::new(name).components();
    if !matches!(components.next(), Some(Component::Normal(component)) if component == name)
        || components.next().is_some()
        || name.as_encoded_bytes().contains(&0)
    {
        return Err(invalid("expected one nonempty native path component"));
    }
    #[cfg(windows)]
    {
        let text = name.to_str().ok_or_else(|| invalid("invalid Windows filename"))?;
        let stem = text.split('.').next().unwrap().to_uppercase();
        if text.chars().any(|c| c <= '\u{1f}' || "<>:\"/\\|?*".contains(c))
            || text.ends_with(['.', ' '])
            || matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
            || ((stem.starts_with("COM") || stem.starts_with("LPT"))
                && matches!(&stem[3..], "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"))
        {
            return Err(invalid("unsupported Windows filename"));
        }
    }
    Ok(())
}

fn validate_cap_metadata(metadata: &cap_std::fs::Metadata) -> io::Result<()> {
    #[cfg(windows)]
    {
        use cap_std::fs::MetadataExt;
        if metadata.file_attributes() & 0x400 != 0 {
            return Err(invalid("reparse points are unsupported"));
        }
    }
    if metadata.is_symlink() || (!metadata.is_file() && !metadata.is_dir()) {
        return Err(invalid("only regular files and directories are supported"));
    }
    Ok(())
}

pub fn open_dir_nofollow(parent: &Dir, name: &OsStr) -> io::Result<Dir> {
    validate_component(name)?;
    validate_cap_metadata(&parent.symlink_metadata(name)?)?;
    let directory = parent.open_dir_nofollow(name)?;
    validate_cap_metadata(&directory.dir_metadata()?)?;
    Ok(directory)
}

pub fn open_file_nofollow(parent: &Dir, name: &OsStr, options: &OpenOptions) -> io::Result<File> {
    validate_component(name)?;
    match parent.symlink_metadata(name) {
        Ok(metadata) => validate_cap_metadata(&metadata)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut options = options.clone();
    options.follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        // A concurrent FIFO replacement must not block before its type is checked.
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = parent.open_with(name, &options)?;
    let metadata = file.metadata()?;
    validate_cap_metadata(&metadata)?;
    if !metadata.is_file() {
        return Err(invalid("expected a regular file"));
    }
    Ok(file)
}

/// Windows ancestor handles prevent native path operations from being redirected.
pub struct Directory {
    directory: Dir,
    #[cfg(windows)]
    _ancestors: Vec<Dir>,
}

impl Deref for Directory {
    type Target = Dir;

    fn deref(&self) -> &Dir {
        &self.directory
    }
}

pub fn open_directory(path: &Path) -> io::Result<Directory> {
    walk_directory(path, false)
}

pub(crate) fn create_directory_tree(path: &Path) -> io::Result<()> {
    walk_directory(path, true).map(drop)
}

fn walk_directory(path: &Path, create: bool) -> io::Result<Directory> {
    let absolute = std::path::absolute(path)?;
    let mut components = absolute.components();
    #[cfg(unix)]
    let root = {
        if !matches!(components.next(), Some(Component::RootDir)) {
            return Err(invalid("expected an absolute directory path"));
        }
        Path::new("/").to_owned()
    };
    #[cfg(windows)]
    let root = {
        use std::path::Prefix;
        let prefix = match components.next() {
            Some(Component::Prefix(prefix))
                if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)) => prefix,
            _ => return Err(invalid("expected a local absolute drive path")),
        };
        if !matches!(components.next(), Some(Component::RootDir)) {
            return Err(invalid("drive-relative directory paths are unsupported"));
        }
        let mut root = std::path::PathBuf::from(prefix.as_os_str());
        root.push("\\");
        root
    };
    let mut directory = Dir::open_ambient_dir(root, cap_std::ambient_authority())?;
    validate_cap_metadata(&directory.dir_metadata()?)?;
    #[cfg(windows)]
    let mut ancestors = Vec::new();
    for component in components {
        let name = match component {
            Component::Normal(name) => name,
            Component::CurDir => continue,
            _ => return Err(invalid("parent traversal is unsupported in scoped directory paths")),
        };
        let next = match open_dir_nofollow(&directory, name) {
            Ok(next) => next,
            Err(error) if create && error.kind() == io::ErrorKind::NotFound => {
                match create_directory(&directory, name) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(error),
                }
                open_dir_nofollow(&directory, name)?
            }
            Err(error) => return Err(error),
        };
        #[cfg(windows)]
        ancestors.push(directory);
        directory = next;
    }
    Ok(Directory {
        directory,
        #[cfg(windows)]
        _ancestors: ancestors,
    })
}

/// Create each parent name durably before creating descendants.
pub fn create_directory(parent: &Dir, name: &OsStr) -> io::Result<()> {
    validate_component(name)?;
    #[cfg(unix)]
    {
        parent.create_dir(name)?;
        crate::platform::sync_directory_handle(parent)
    }
    #[cfg(windows)]
    {
        let pinned = pin_directory(parent)?;
        loop {
            let temporary = format!(".handrel-dir-{}-{}", std::process::id(), NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed));
            match pinned.create_dir(&temporary) {
                Ok(()) => {
                    let result = native_rename(&pinned, OsStr::new(&temporary), &pinned, name, false);
                    if result.is_err() {
                        let _ = pinned.remove_dir(&temporary);
                    }
                    return result;
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
    }
}

/// Private staging must be flushed, synced (including attributes), and closed before publication.
/// Success means native sync/write-through succeeded, not a physical power-loss guarantee.
pub fn publish_entry(
    source_parent: &Dir,
    source_name: &OsStr,
    destination_parent: &Dir,
    destination_name: &OsStr,
) -> Result<(), PublishError> {
    publish_entry_using(source_parent, source_name, destination_parent, destination_name, sync_parents)
}

/// Publish a prepared entry without ever replacing a concurrently created name.
pub fn publish_new_entry(source: &Dir, source_name: &OsStr, destination: &Dir, destination_name: &OsStr) -> Result<(), PublishError> {
    let rename = || -> io::Result<()> {
        validate_component(source_name)?;
        validate_component(destination_name)?;
        let metadata = source.symlink_metadata(source_name)?;
        validate_cap_metadata(&metadata)?;
        #[cfg(unix)]
        if metadata.is_dir() { crate::platform::sync_directory_handle(&open_dir_nofollow(source, source_name)?)?; }
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            use std::os::unix::ffi::OsStrExt;
            let source_name = std::ffi::CString::new(source_name.as_bytes()).map_err(|_| invalid("NUL filename"))?;
            let destination_name = std::ffi::CString::new(destination_name.as_bytes()).map_err(|_| invalid("NUL filename"))?;
            #[cfg(target_os = "linux")]
            let result = unsafe { libc::renameat2(source.as_raw_fd(), source_name.as_ptr(), destination.as_raw_fd(), destination_name.as_ptr(), libc::RENAME_NOREPLACE) };
            #[cfg(target_os = "macos")]
            let result = unsafe { libc::renameatx_np(source.as_raw_fd(), source_name.as_ptr(), destination.as_raw_fd(), destination_name.as_ptr(), libc::RENAME_EXCL) };
            if result != 0 { return Err(io::Error::last_os_error()); }
        }
        #[cfg(windows)]
        {
            let source = pin_directory(source)?;
            let destination = pin_directory(destination)?;
            native_rename(&source, source_name, &destination, destination_name, false)?;
        }
        Ok(())
    };
    rename().map_err(PublishError::NotPublished)?;
    sync_parents(source, destination).map_err(PublishError::PublishedDurabilityUnknown)
}

fn sync_parents(source: &Dir, destination: &Dir) -> io::Result<()> {
    #[cfg(unix)]
    {
        crate::platform::sync_directory_handle(destination)?;
        if !std::ptr::eq(source, destination) {
            crate::platform::sync_directory_handle(source)?;
        }
    }
    #[cfg(windows)]
    let _ = (source, destination); // MoveFileExW already requested native write-through.
    Ok(())
}

fn publish_entry_using(
    source_parent: &Dir,
    source_name: &OsStr,
    destination_parent: &Dir,
    destination_name: &OsStr,
    sync: impl FnOnce(&Dir, &Dir) -> io::Result<()>,
) -> Result<(), PublishError> {
    use PublishError::{NotPublished, PublishedDurabilityUnknown};
    let prepare_and_rename = || -> io::Result<()> {
        validate_component(source_name)?;
        validate_component(destination_name)?;
        let metadata = source_parent.symlink_metadata(source_name)?;
        validate_cap_metadata(&metadata)?;
        match destination_parent.symlink_metadata(destination_name) {
            Ok(metadata) => validate_cap_metadata(&metadata)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        #[cfg(unix)]
        if metadata.is_dir() {
            crate::platform::sync_directory_handle(&open_dir_nofollow(source_parent, source_name)?)?;
        }
        #[cfg(unix)]
        source_parent.rename(source_name, destination_parent, destination_name)?;
        #[cfg(windows)]
        {
            let source = pin_directory(source_parent)?;
            let destination = pin_directory(destination_parent)?;
            native_rename(&source, source_name, &destination, destination_name, true)?;
        }
        Ok(())
    };
    prepare_and_rename().map_err(NotPublished)?;
    sync(source_parent, destination_parent).map_err(PublishedDurabilityUnknown)
}

pub fn publish_file(source: &Path, destination: &Path) -> Result<(), PublishError> {
    let (source_parent_path, source_name) = split_path(source).map_err(PublishError::NotPublished)?;
    let (destination_parent_path, destination_name) = split_path(destination).map_err(PublishError::NotPublished)?;
    let source_parent = open_directory(source_parent_path).map_err(PublishError::NotPublished)?;
    let destination_parent = open_directory(destination_parent_path).map_err(PublishError::NotPublished)?;
    publish_entry(&source_parent, source_name, &destination_parent, destination_name)
}

fn split_path(path: &Path) -> io::Result<(&Path, &OsStr)> {
    let name = path.file_name().ok_or_else(|| invalid("publication path has no filename"))?;
    validate_component(name)?;
    let parent = path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or(Path::new("."));
    Ok((parent, name))
}

pub fn write_json(path: &Path, value: &impl Serialize) -> Result<(), PublishError> {
    write_using(path, |writer| serde_json::to_writer(writer, value).map_err(io::Error::other), |parent, _| sync_parents(parent, parent))
}

pub fn write_bytes(path: &Path, bytes: &[u8]) -> Result<(), PublishError> {
    write_using(path, |writer| writer.write_all(bytes), |parent, _| sync_parents(parent, parent))
}

#[cfg(test)]
pub(crate) fn write_json_with_sync(
    path: &Path,
    value: &impl Serialize,
    sync: impl FnOnce(&Path) -> io::Result<()>,
) -> Result<(), PublishError> {
    write_using(path, |writer| serde_json::to_writer(writer, value).map_err(io::Error::other), |_, path| sync(path))
}

fn write_using(
    path: &Path,
    write: impl FnOnce(&mut io::BufWriter<File>) -> io::Result<()>,
    sync: impl FnOnce(&Dir, &Path) -> io::Result<()>,
) -> Result<(), PublishError> {
    let (parent_path, name) = split_path(path).map_err(PublishError::NotPublished)?;
    let temporary = path.with_extension("tmp");
    let (_, temporary_name) = split_path(&temporary).map_err(PublishError::NotPublished)?;
    if name == temporary_name {
        return Err(PublishError::NotPublished(invalid("temporary and destination names must differ")));
    }
    let parent = open_directory(parent_path).map_err(PublishError::NotPublished)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true).follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = parent.open_with(temporary_name, &options).map_err(PublishError::NotPublished)?;
    let result = (|| {
        let mut writer = io::BufWriter::new(file);
        write(&mut writer).map_err(PublishError::NotPublished)?;
        writer.flush().map_err(PublishError::NotPublished)?;
        writer.get_ref().sync_all().map_err(PublishError::NotPublished)?;
        drop(writer);
        publish_entry_using(&parent, temporary_name, &parent, name, |_, destination| sync(destination, parent_path))
    })();
    // Only remove a temporary file created by this call, never a pre-existing collision.
    let _ = parent.remove_file(temporary_name);
    result
}

#[cfg(windows)]
pub(crate) fn directory_path(directory: &Dir) -> io::Result<std::path::PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;
    let mut buffer = vec![0u16; 260];
    loop {
        let length = unsafe { GetFinalPathNameByHandleW(directory.as_raw_handle(), buffer.as_mut_ptr(), buffer.len() as u32, 0) };
        if length == 0 {
            return Err(io::Error::last_os_error());
        }
        if (length as usize) < buffer.len() {
            buffer.truncate(length as usize);
            return Ok(std::ffi::OsString::from_wide(&buffer).into());
        }
        buffer.resize(length as usize + 1, 0);
    }
}

#[cfg(windows)]
fn pin_directory(directory: &Dir) -> io::Result<Directory> {
    let path = directory_path(directory)?;
    let pinned = open_directory(&path)?;
    if directory_path(directory)? != directory_path(&pinned)? {
        return Err(io::Error::other("directory moved while pinning its ancestors"));
    }
    Ok(pinned)
}

#[cfg(windows)]
fn native_rename(source: &Dir, source_name: &OsStr, destination: &Dir, destination_name: &OsStr, replace: bool) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH};
    validate_component(source_name)?;
    validate_component(destination_name)?;
    let source = directory_path(source)?.join(source_name);
    let destination = directory_path(destination)?.join(destination_name);
    let source: Vec<u16> = source.as_os_str().encode_wide().chain(Some(0)).collect();
    let destination: Vec<u16> = destination.as_os_str().encode_wide().chain(Some(0)).collect();
    let flags = MOVEFILE_WRITE_THROUGH | if replace { MOVEFILE_REPLACE_EXISTING } else { 0 };
    // No COPY_ALLOWED: a cross-volume move must fail rather than become copy/delete.
    if unsafe { MoveFileExW(source.as_ptr(), destination.as_ptr(), flags) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {

    fn stage_file(path: &Path, bytes: &[u8]) {
        let mut file = fs::OpenOptions::new().write(true).create_new(true).open(path).unwrap();
        file.write_all(bytes).unwrap();
        file.sync_all().unwrap();
    }
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            loop {
                let path = std::env::temp_dir().join(format!("handrel-storage-{}-{}", std::process::id(), NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed)));
                match fs::create_dir(&path) {
                    Ok(()) => return Self(fs::canonicalize(path).unwrap()),
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(error) => panic!("create fixture: {error}"),
                }
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn publishes_file_and_json_without_leftover_stage() {
        let fixture = Fixture::new();
        let target = fixture.0.join("state.json");
        fs::write(&target, b"old").unwrap();
        write_json(&target, &vec![1, 2]).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"[1,2]");
        assert!(!target.with_extension("tmp").exists());
        write_bytes(&target, b"replacement").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"replacement");
    }

    #[test]
    fn failed_stage_creation_preserves_original_and_collision() {
        let fixture = Fixture::new();
        let target = fixture.0.join("state.json");
        fs::write(&target, b"old").unwrap();
        fs::write(target.with_extension("tmp"), b"other writer").unwrap();
        assert!(matches!(write_json(&target, &42), Err(PublishError::NotPublished(_))));
        assert_eq!(fs::read(&target).unwrap(), b"old");
        assert_eq!(fs::read(target.with_extension("tmp")).unwrap(), b"other writer");
    }

    #[test]
    fn failed_rename_preserves_source_and_destination() {
        let fixture = Fixture::new();
        let source = fixture.0.join("stage");
        let destination = fixture.0.join("destination");
        stage_file(&source, b"new");
        fs::create_dir(&destination).unwrap();
        fs::write(destination.join("old"), b"old").unwrap();
        assert!(matches!(publish_file(&source, &destination), Err(PublishError::NotPublished(_))));
        assert_eq!(fs::read(source).unwrap(), b"new");
        assert_eq!(fs::read(destination.join("old")).unwrap(), b"old");
    }

    #[test]
    fn post_rename_sync_failure_reports_actual_publication() {
        let fixture = Fixture::new();
        let target = fixture.0.join("state.json");
        fs::write(&target, b"old").unwrap();
        let result = write_json_with_sync(&target, &42, |_| Err(io::Error::other("injected directory sync failure")));
        assert!(matches!(result, Err(PublishError::PublishedDurabilityUnknown(_))));
        assert_eq!(fs::read(&target).unwrap(), b"42");
        assert!(!target.with_extension("tmp").exists());
        write_json(&target, &43).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"43");
    }

    #[test]
    fn moves_between_distinct_parent_capabilities() {
        let fixture = Fixture::new();
        fs::create_dir(fixture.0.join("stage")).unwrap();
        fs::create_dir(fixture.0.join("target")).unwrap();
        let source = open_directory(&fixture.0.join("stage")).unwrap();
        let destination = open_directory(&fixture.0.join("target")).unwrap();
        stage_file(&fixture.0.join("stage/file"), b"data");
        publish_entry(&source, OsStr::new("file"), &destination, OsStr::new("file")).unwrap();
        assert_eq!(fs::read(fixture.0.join("target/file")).unwrap(), b"data");
        assert!(!fixture.0.join("stage/file").exists());
    }

    #[test]
    fn rejects_non_components_and_parent_traversal() {
        for name in ["", ".", "..", "a/b", "/absolute", "a/", "nul\0name"] {
            assert!(validate_component(OsStr::new(name)).is_err(), "{name:?}");
        }
        let fixture = Fixture::new();
        assert!(open_directory(&fixture.0.join("../outside")).is_err());
    }

    #[test]
    fn serialization_failure_cleans_owned_stage() {
        struct Bad;
        impl Serialize for Bad {
            fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("injected serialization failure"))
            }
        }
        let fixture = Fixture::new();
        let target = fixture.0.join("state.json");
        fs::write(&target, b"old").unwrap();
        assert!(matches!(write_json(&target, &Bad), Err(PublishError::NotPublished(_))));
        assert_eq!(fs::read(&target).unwrap(), b"old");
        assert!(!target.with_extension("tmp").exists());
    }

    #[cfg(unix)]
    #[test]
    fn nofollow_rejects_file_and_parent_links() {
        use std::os::unix::fs::symlink;
        let fixture = Fixture::new();
        fs::create_dir(fixture.0.join("outside")).unwrap();
        fs::write(fixture.0.join("outside/file"), b"untouched").unwrap();
        symlink(fixture.0.join("outside"), fixture.0.join("link")).unwrap();
        assert!(open_directory(&fixture.0.join("link")).is_err());
        let parent = open_directory(&fixture.0).unwrap();
        symlink("outside/file", fixture.0.join("file-link")).unwrap();
        let mut options = OpenOptions::new();
        options.read(true);
        assert!(open_file_nofollow(&parent, OsStr::new("file-link"), &options).is_err());
        stage_file(&fixture.0.join("stage"), b"replacement");
        assert!(matches!(publish_entry(&parent, OsStr::new("stage"), &parent, OsStr::new("file-link")), Err(PublishError::NotPublished(_))));
        assert_eq!(fs::read(fixture.0.join("outside/file")).unwrap(), b"untouched");
    }

    #[cfg(unix)]
    #[test]
    fn opened_parent_stays_scoped_after_path_replacement() {
        use std::os::unix::fs::symlink;
        let fixture = Fixture::new();
        fs::create_dir(fixture.0.join("parent")).unwrap();
        fs::create_dir(fixture.0.join("outside")).unwrap();
        stage_file(&fixture.0.join("parent/stage"), b"new");
        fs::write(fixture.0.join("outside/file"), b"untouched").unwrap();
        let parent = open_directory(&fixture.0.join("parent")).unwrap();
        fs::rename(fixture.0.join("parent"), fixture.0.join("moved")).unwrap();
        symlink(fixture.0.join("outside"), fixture.0.join("parent")).unwrap();
        publish_entry(&parent, OsStr::new("stage"), &parent, OsStr::new("file")).unwrap();
        assert_eq!(fs::read(fixture.0.join("moved/file")).unwrap(), b"new");
        assert_eq!(fs::read(fixture.0.join("outside/file")).unwrap(), b"untouched");
    }

    #[cfg(windows)]
    #[test]
    fn pinned_ancestors_and_reparse_points_cannot_redirect_publication() {
        use std::os::windows::fs::symlink_dir;
        let fixture = Fixture::new();
        fs::create_dir_all(fixture.0.join("ancestor/parent")).unwrap();
        fs::create_dir(fixture.0.join("outside")).unwrap();
        fs::write(fixture.0.join("outside/file"), b"untouched").unwrap();
        let parent = open_directory(&fixture.0.join("ancestor/parent")).unwrap();
        assert!(fs::rename(fixture.0.join("ancestor"), fixture.0.join("moved")).is_err());
        match symlink_dir(fixture.0.join("outside"), fixture.0.join("link")) {
            Ok(()) => {}
            Err(error) if error.raw_os_error() == Some(1314) => {
                // A junction exercises the same reparse-point check without Developer Mode.
                let status = std::process::Command::new("cmd.exe")
                    .args(["/d", "/c", "mklink", "/J", "link", "outside"])
                    .current_dir(&fixture.0)
                    .status().unwrap();
                assert!(status.success());
            }
            Err(error) => panic!("create directory symlink: {error}"),
        }
        assert_eq!(fs::read(fixture.0.join("link/file")).unwrap(), b"untouched");
        assert!(open_directory(&fixture.0.join("link")).is_err());
        stage_file(&fixture.0.join("ancestor/parent/stage"), b"new");
        publish_entry(&parent, OsStr::new("stage"), &parent, OsStr::new("file")).unwrap();
        assert_eq!(fs::read(fixture.0.join("outside/file")).unwrap(), b"untouched");
    }

    #[cfg(unix)]
    #[test]
    fn publication_preserves_staged_file_permissions() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let fixture = Fixture::new();
        let source = fixture.0.join("stage");
        let destination = fixture.0.join("file");
        stage_file(&source, b"data");
        fs::set_permissions(&source, fs::Permissions::from_mode(0o640)).unwrap();
        fs::File::open(&source).unwrap().sync_all().unwrap();
        publish_file(&source, &destination).unwrap();
        assert_eq!(fs::metadata(destination).unwrap().mode() & 0o777, 0o640);
    }

    #[cfg(windows)]
    #[test]
    fn rejects_windows_aliases_and_reserved_names() {
        for name in ["CON", "con.txt", "COM¹.log", "LPT9", "file:stream", "trailing.", "trailing ", "C:relative", "\\rooted"] {
            assert!(validate_component(OsStr::new(name)).is_err(), "{name:?}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn readonly_or_held_open_destination_preserves_both_files() {
        use std::os::windows::fs::OpenOptionsExt;
        let fixture = Fixture::new();
        let source = fixture.0.join("stage");
        let destination = fixture.0.join("file");
        stage_file(&source, b"new");
        fs::write(&destination, b"old").unwrap();
        let mut permissions = fs::metadata(&destination).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&destination, permissions).unwrap();
        assert!(matches!(publish_file(&source, &destination), Err(PublishError::NotPublished(_))));
        assert_eq!(fs::read(&source).unwrap(), b"new");
        assert_eq!(fs::read(&destination).unwrap(), b"old");
        let mut permissions = fs::metadata(&destination).unwrap().permissions();
        permissions.set_readonly(false);
        fs::set_permissions(&destination, permissions).unwrap();
        let held = fs::OpenOptions::new().read(true).share_mode(0).open(&destination).unwrap();
        assert!(matches!(publish_file(&source, &destination), Err(PublishError::NotPublished(_))));
        assert_eq!(fs::read(&source).unwrap(), b"new");
        drop(held);
        assert_eq!(fs::read(&destination).unwrap(), b"old");
    }

    #[cfg(windows)]
    #[test]
    fn publishes_presynced_readonly_staging_without_reopening() {
        let fixture = Fixture::new();
        let source = fixture.0.join("stage");
        let destination = fixture.0.join("file");
        let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&source).unwrap();
        file.write_all(b"data").unwrap();
        let mut permissions = file.metadata().unwrap().permissions();
        permissions.set_readonly(true);
        file.set_permissions(permissions).unwrap();
        file.sync_all().unwrap();
        drop(file);
        publish_file(&source, &destination).unwrap();
        assert_eq!(fs::read(&destination).unwrap(), b"data");
        let mut permissions = fs::metadata(&destination).unwrap().permissions();
        assert!(permissions.readonly());
        permissions.set_readonly(false);
        fs::set_permissions(&destination, permissions).unwrap();
    }
}
