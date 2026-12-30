use super::invalid;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{fs, io};

/// Store signed time relative to the epoch, including sub-second precision. Serde's
/// SystemTime representation alone cannot handle pre-1970 files.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(super) struct Attributes {
    modified: Duration,
    before_epoch: bool,
    readonly: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mode: Option<u32>,
}

impl Attributes {
    pub(super) fn capture(metadata: &fs::Metadata) -> io::Result<Self> {
        let (modified, before_epoch) = match metadata.modified()?.duration_since(UNIX_EPOCH) {
            Ok(duration) => (duration, false),
            Err(error) => (error.duration(), true),
        };
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            Some(metadata.permissions().mode() & 0o777)
        };
        #[cfg(not(unix))]
        let mode = None;
        Ok(Self { modified, before_epoch, readonly: metadata.permissions().readonly(), mode })
    }

    pub(super) fn modified(&self) -> io::Result<SystemTime> {
        if self.before_epoch {
            UNIX_EPOCH.checked_sub(self.modified)
        } else {
            UNIX_EPOCH.checked_add(self.modified)
        }
        .ok_or_else(|| invalid("invalid modification time in backup manifest"))
    }

    pub(super) fn apply(&self, file: &fs::File, directory: bool) -> io::Result<()> {
        file.set_times(fs::FileTimes::new().set_modified(self.modified()?))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Never restore ownership, setuid/setgid or sticky bits from a manifest.
            // With no Unix mode, use owner-only access rather than inventing rights.
            let fallback = if directory { 0o700 } else { 0o600 };
            let mode = self.mode.map_or_else(
                || if self.readonly { fallback & !0o200 } else { fallback },
                |mode| mode & 0o777,
            );
            file.set_permissions(fs::Permissions::from_mode(mode))?;
        }
        #[cfg(windows)]
        {
            let _ = directory;
            let mut permissions = file.metadata()?.permissions();
            permissions.set_readonly(self.readonly);
            file.set_permissions(permissions)?;
        }
        Ok(())
    }

    pub(super) fn apply_directory(&self, path: &Path) -> io::Result<()> {
        let mut options = fs::OpenOptions::new();
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
                FILE_READ_ATTRIBUTES, FILE_WRITE_ATTRIBUTES,
            };
            options.access_mode(FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.read(true).custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY);
        }
        let directory = options.open(path)?;
        let metadata = directory.metadata()?;
        crate::platform::validate_file_type(&metadata)?;
        if !metadata.is_dir() { return Err(invalid("expected restore directory")); }
        self.apply(&directory, true)?;
        #[cfg(unix)]
        crate::platform::sync_directory(path)?;
        Ok(())
    }
}
