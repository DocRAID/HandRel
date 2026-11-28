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
            "filedrust-platform-{}-{}",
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
}
