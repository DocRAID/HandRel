use crate::configure::Config;
use crate::remote_sync::FileAction;
use crate::util::normalize_abs;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

const JOURNAL: &str = ".filedrust-sync-queue.json";
const LOCK: &str = ".filedrust-sync.lock";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Destination {
    source: PathBuf,
    host: Option<String>,
    user: Option<String>,
    root: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct QueuedAction {
    pub action: FileAction,
    pub due_at: SystemTime,
}

#[derive(Serialize, Deserialize)]
struct State {
    destination: Destination,
    actions: VecDeque<QueuedAction>,
}

pub(crate) struct ActionQueue {
    path: PathBuf,
    state: State,
    _lock: File,
}

impl ActionQueue {
    pub fn open(config: &Config) -> io::Result<Self> {
        for value in [
            &config.target.target_ip,
            &config.target.target_user,
            &config.target.target_working_dir,
        ] {
            if value.as_deref().is_none_or(|value| value.trim().is_empty()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "SSH target configuration is incomplete",
                ));
            }
        }
        config.target.authentication()?;
        let destination = Destination {
            source: normalize_abs(Path::new(
                config
                    .source
                    .working_dir
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("."),
            ))?,
            host: config.target.target_ip.clone(),
            user: config.target.target_user.clone(),
            root: config.target.target_working_dir.clone(),
        };
        Self::open_at(&std::env::current_dir()?, destination)
    }

    fn open_at(directory: &Path, destination: Destination) -> io::Result<Self> {
        let path = directory.join(JOURNAL);
        let lock_path = directory.join(LOCK);
        let temporary = path.with_extension("tmp");
        for file in [&path, &lock_path, &temporary] {
            if fs::symlink_metadata(file).is_ok_and(|meta| meta.file_type().is_symlink()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "sync journal and lock must not be symlinks",
                ));
            }
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock_path)?;
        lock.try_lock().map_err(|err| {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                format!("another sync process holds the journal: {err}"),
            )
        })?;
        match fs::remove_file(&temporary) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        let mut state: State = match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?,
            Err(err) if err.kind() == io::ErrorKind::NotFound => State {
                destination: destination.clone(),
                actions: VecDeque::new(),
            },
            Err(err) => return Err(err),
        };
        if state.destination != destination {
            if !state.actions.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "pending sync actions belong to a different source or remote destination",
                ));
            }
            state.destination = destination;
        }
        Ok(Self {
            path,
            state,
            _lock: lock,
        })
    }

    pub fn push(&mut self, action: FileAction, due_at: SystemTime) -> io::Result<()> {
        self.state
            .actions
            .push_back(QueuedAction { action, due_at });
        if let Err(err) = self.save() {
            self.state.actions.pop_back();
            return Err(err);
        }
        Ok(())
    }

    pub fn front(&self) -> Option<QueuedAction> {
        self.state.actions.front().cloned()
    }

    pub fn acknowledge(&mut self) -> io::Result<()> {
        let action = self.state.actions.pop_front();
        if let Err(err) = self.save() {
            if let Some(action) = action {
                self.state.actions.push_front(action);
            }
            return Err(err);
        }
        Ok(())
    }

    fn save(&self) -> io::Result<()> {
        let temporary = self.path.with_extension("tmp");
        let result = (|| {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let file = options.open(&temporary)?;
            let mut writer = io::BufWriter::new(&file);
            serde_json::to_writer(&mut writer, &self.state).map_err(io::Error::other)?;
            io::Write::flush(&mut writer)?;
            file.sync_all()?;
            fs::rename(&temporary, &self.path)?;
            #[cfg(unix)]
            File::open(self.path.parent().unwrap())?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }
}

pub(crate) fn is_internal_path(path: &Path) -> bool {
    match path.file_name().and_then(|name| name.to_str()) {
        Some(JOURNAL | LOCK | ".filedrust-sync-queue.tmp") => true,
        Some(name) if name.starts_with(".filedrust-download-") && name.ends_with(".tmp") => true,
        Some("fileDRust.log") => {
            std::env::current_dir().is_ok_and(|cwd| path == cwd.join("log/fileDRust.log"))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    static ID: AtomicU64 = AtomicU64::new(0);
    struct Directory(PathBuf);
    impl Directory {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "filedrust-queue-{}-{}",
                std::process::id(),
                ID.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn destination(host: &str) -> Destination {
        Destination {
            source: PathBuf::from("/source"),
            host: Some(host.into()),
            user: Some("user".into()),
            root: Some("/backup".into()),
        }
    }

    fn test_action(path: PathBuf) -> FileAction {
        serde_json::from_value(serde_json::json!({
            "act": "CreateFile", "path": path, "dest": null, "tracker": null
        }))
        .unwrap()
    }

    #[test]
    fn pending_actions_survive_restart_and_acknowledgement() {
        let directory = Directory::new();
        let due = SystemTime::UNIX_EPOCH + Duration::from_secs(42);
        {
            let mut queue = ActionQueue::open_at(&directory.0, destination("host")).unwrap();
            queue
                .push(test_action(PathBuf::from("/source/file")), due)
                .unwrap();
            assert!(ActionQueue::open_at(&directory.0, destination("host")).is_err());
        }
        fs::write(
            directory.0.join(".filedrust-sync-queue.tmp"),
            b"interrupted write",
        )
        .unwrap();
        let mut queue = ActionQueue::open_at(&directory.0, destination("host")).unwrap();
        assert_eq!(queue.front().unwrap().due_at, due);
        queue.acknowledge().unwrap();
        drop(queue);
        assert!(ActionQueue::open_at(&directory.0, destination("host"))
            .unwrap()
            .front()
            .is_none());
    }

    #[test]
    fn wrong_destination_and_corrupt_journal_are_rejected() {
        let directory = Directory::new();
        let mut queue = ActionQueue::open_at(&directory.0, destination("host")).unwrap();
        queue
            .push(
                test_action(PathBuf::from("/source/file")),
                SystemTime::now(),
            )
            .unwrap();
        drop(queue);
        assert!(ActionQueue::open_at(&directory.0, destination("other")).is_err());
        fs::write(directory.0.join(JOURNAL), b"broken").unwrap();
        assert!(ActionQueue::open_at(&directory.0, destination("host")).is_err());
    }

    #[test]
    fn failed_journal_write_keeps_previously_persisted_actions() {
        let directory = Directory::new();
        let mut queue = ActionQueue::open_at(&directory.0, destination("host")).unwrap();
        queue
            .push(
                test_action(PathBuf::from("/source/first")),
                SystemTime::UNIX_EPOCH,
            )
            .unwrap();
        let persisted = fs::read(directory.0.join(JOURNAL)).unwrap();
        let temporary = directory.0.join(".filedrust-sync-queue.tmp");
        fs::create_dir(&temporary).unwrap();
        assert!(queue
            .push(
                test_action(PathBuf::from("/source/second")),
                SystemTime::UNIX_EPOCH
            )
            .is_err());
        assert_eq!(fs::read(directory.0.join(JOURNAL)).unwrap(), persisted);
        drop(queue);
        fs::remove_dir(temporary).unwrap();
        let mut queue = ActionQueue::open_at(&directory.0, destination("host")).unwrap();
        queue.acknowledge().unwrap();
        assert!(queue.front().is_none());
    }
}
