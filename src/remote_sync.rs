use crate::configure::Config;
use crate::util::{normalize_abs, RemoteSync};
use log::{error, info, trace, warn};
use notify::event::{AccessKind, AccessMode, ModifyKind, RenameMode};
use notify::{Event, EventKind, RecursiveMode, Watcher};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use threadpool::ThreadPool;

const FILE_DEBOUNCE: Duration = Duration::from_millis(400);
const RENAME_PAIR_WAIT: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActionDetermine {
    CreateFile,
    CreateDir,
    Remove,
    ModifyFile,
    RenameFile,
    RenameDir,
    RenameFrom,
    RenameTo,
    FileReady,
}

#[derive(Debug, Clone)]
pub struct FileAction {
    act: ActionDetermine,
    path: PathBuf,
    dest: Option<PathBuf>,
    tracker: Option<usize>,
}

struct PendingRename {
    from: Option<PathBuf>,
    to: Option<PathBuf>,
    deadline: Instant,
}

pub fn remote_sync(config: Config) -> std::io::Result<()> {
    let running = Arc::new(AtomicBool::new(true));
    {
        let running = Arc::clone(&running);
        ctrlc::set_handler(move || {
            info!("Shutting down remote sync...");
            running.store(false, Ordering::SeqCst);
        })
        .expect("Error setting Ctrl-C handler");
    }

    info!("fileDRust remote agent started.");

    let delete_delay = config
        .source
        .pending_delete_delay()
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err))?;
    let applier_limit = config.system.applier_thread.filter(|&n| n > 0).unwrap_or(4);

    let mut ssh = RemoteSync::new(config.clone());
    ssh.connect().map_err(|err| {
        std::io::Error::new(std::io::ErrorKind::ConnectionRefused, err.to_string())
    })?;
    ssh.validate_path_access()?;
    let ssh = Arc::new(Mutex::new(ssh));

    let (action_sender, action_receiver) = mpsc::channel();
    let source = Arc::new(config.source.clone());
    let listen_path_list = listen_paths(&config);

    for dir in listen_path_list {
        let action_sender = action_sender.clone();
        let source = Arc::clone(&source);
        thread::spawn(move || {
            if let Err(err) = listener(action_sender, &dir, source) {
                error!("listener stopped on {}: {err}", dir.display());
            }
        });
    }
    drop(action_sender);

    let mut controller = Controller {
        ssh,
        pool: ThreadPool::new(applier_limit),
        reflect_delete: config.source.reflect_delete,
        reflect_temp: config.source.reflect_temporary_file,
        delete_delay,
        debounce: HashMap::new(),
        pending_delete: HashMap::new(),
        pending_rename: HashMap::new(),
        untracked_from: None,
        running,
    };

    while controller.running.load(Ordering::SeqCst) {
        match action_receiver.recv_timeout(controller.next_wait()) {
            Ok(action) => controller.ingest(action),
            Err(RecvTimeoutError::Timeout) => controller.flush_due(Instant::now()),
            Err(RecvTimeoutError::Disconnected) => {
                warn!("[SEND] listener channel closed");
                break;
            }
        }
    }

    controller.flush_all();
    controller.pool.join();
    info!("remote sync stopped.");
    Ok(())
}

struct Controller {
    ssh: Arc<Mutex<RemoteSync>>,
    pool: ThreadPool,
    reflect_delete: bool,
    reflect_temp: bool,
    delete_delay: Duration,
    debounce: HashMap<PathBuf, (FileAction, Instant)>,
    pending_delete: HashMap<PathBuf, Instant>,
    pending_rename: HashMap<usize, PendingRename>,
    untracked_from: Option<(PathBuf, Instant)>,
    running: Arc<AtomicBool>,
}

impl Controller {
    fn next_wait(&self) -> Duration {
        let now = Instant::now();
        let mut soonest: Option<Instant> = None;
        let consider = |soonest: &mut Option<Instant>, at: Instant| {
            *soonest = Some(match *soonest {
                Some(cur) => cur.min(at),
                None => at,
            });
        };
        for (_, at) in self.debounce.values() {
            consider(&mut soonest, *at);
        }
        for at in self.pending_delete.values() {
            consider(&mut soonest, *at);
        }
        for pending in self.pending_rename.values() {
            consider(&mut soonest, pending.deadline);
        }
        if let Some((_, at)) = &self.untracked_from {
            consider(&mut soonest, *at);
        }
        match soonest {
            Some(at) => at
                .saturating_duration_since(now)
                .max(Duration::from_millis(5)),
            None => Duration::from_millis(250),
        }
    }

    fn ingest(&mut self, mut action: FileAction) {
        action.path = normalize_abs(&action.path).unwrap_or(action.path);
        if let Some(dest) = action.dest.take() {
            action.dest = Some(normalize_abs(&dest).unwrap_or(dest));
        }

        match action.act {
            ActionDetermine::RenameFrom => self.on_rename_from(action),
            ActionDetermine::RenameTo => self.on_rename_to(action),
            ActionDetermine::RenameFile | ActionDetermine::RenameDir => {
                if let Some(dest) = action.dest.clone() {
                    self.finish_rename(action.path, dest);
                }
            }
            ActionDetermine::FileReady => {
                if let Some((_, at)) = self.debounce.get_mut(&action.path) {
                    *at = Instant::now();
                }
            }
            ActionDetermine::CreateFile | ActionDetermine::ModifyFile => {
                if self.skip_temp(&action.path) {
                    return;
                }
                self.pending_delete.remove(&action.path);
                let ready_at = Instant::now() + FILE_DEBOUNCE;
                self.debounce
                    .insert(action.path.clone(), (action, ready_at));
            }
            ActionDetermine::CreateDir => {
                if self.skip_temp(&action.path) {
                    return;
                }
                self.pending_delete.remove(&action.path);
                self.dispatch(action);
            }
            ActionDetermine::Remove => {
                if !self.reflect_delete || self.skip_temp(&action.path) {
                    return;
                }
                self.debounce.remove(&action.path);
                if self.delete_delay.is_zero() {
                    self.dispatch(action);
                } else {
                    self.pending_delete
                        .insert(action.path, Instant::now() + self.delete_delay);
                }
            }
        }
    }

    fn skip_temp(&self, path: &Path) -> bool {
        !self.reflect_temp && is_temp_path(path)
    }

    fn on_rename_from(&mut self, action: FileAction) {
        let path = action.path;
        if let Some(id) = action.tracker {
            let entry = self.pending_rename.entry(id).or_insert(PendingRename {
                from: None,
                to: None,
                deadline: Instant::now() + RENAME_PAIR_WAIT,
            });
            entry.from = Some(path);
            entry.deadline = Instant::now() + RENAME_PAIR_WAIT;
            if let (Some(from), Some(to)) = (entry.from.clone(), entry.to.clone()) {
                self.pending_rename.remove(&id);
                self.finish_rename(from, to);
            }
        } else {
            if let Some((from, _)) = self.untracked_from.take() {
                self.expire_rename_from(from);
            }
            self.untracked_from = Some((path, Instant::now() + RENAME_PAIR_WAIT));
        }
    }

    fn on_rename_to(&mut self, action: FileAction) {
        let to = action.path;
        if let Some(id) = action.tracker {
            let entry = self.pending_rename.entry(id).or_insert(PendingRename {
                from: None,
                to: None,
                deadline: Instant::now() + RENAME_PAIR_WAIT,
            });
            entry.to = Some(to);
            entry.deadline = Instant::now() + RENAME_PAIR_WAIT;
            if let (Some(from), Some(to)) = (entry.from.clone(), entry.to.clone()) {
                self.pending_rename.remove(&id);
                self.finish_rename(from, to);
            }
        } else if let Some((from, _)) = self.untracked_from.take() {
            self.finish_rename(from, to);
        } else {
            self.ingest(FileAction {
                act: if to.is_dir() {
                    ActionDetermine::CreateDir
                } else {
                    ActionDetermine::CreateFile
                },
                path: to,
                dest: None,
                tracker: None,
            });
        }
    }

    fn finish_rename(&mut self, from: PathBuf, to: PathBuf) {
        self.pending_delete.remove(&from);
        self.pending_delete.remove(&to);
        self.debounce.remove(&from);

        let from_temp = is_temp_path(&from);
        let to_temp = is_temp_path(&to);

        if from_temp && !self.reflect_temp && !to_temp {
            self.ingest(FileAction {
                act: if to.is_dir() {
                    ActionDetermine::CreateDir
                } else {
                    ActionDetermine::CreateFile
                },
                path: to,
                dest: None,
                tracker: None,
            });
            return;
        }
        if to_temp && !self.reflect_temp {
            if !from_temp && self.reflect_delete {
                self.ingest(FileAction {
                    act: ActionDetermine::Remove,
                    path: from,
                    dest: None,
                    tracker: None,
                });
            }
            return;
        }
        if self.skip_temp(&from) && self.skip_temp(&to) {
            return;
        }

        let act = if to.is_dir() || from.is_dir() {
            ActionDetermine::RenameDir
        } else {
            ActionDetermine::RenameFile
        };
        self.dispatch(FileAction {
            act,
            path: from,
            dest: Some(to),
            tracker: None,
        });
    }

    fn expire_rename_from(&mut self, from: PathBuf) {
        if self.reflect_delete && !self.skip_temp(&from) {
            self.ingest(FileAction {
                act: ActionDetermine::Remove,
                path: from,
                dest: None,
                tracker: None,
            });
        }
    }

    fn flush_due(&mut self, now: Instant) {
        let due_files: Vec<FileAction> = self
            .debounce
            .iter()
            .filter(|(_, (_, at))| *at <= now)
            .map(|(path, _)| path.clone())
            .collect::<Vec<_>>()
            .into_iter()
            .filter_map(|path| self.debounce.remove(&path).map(|(action, _)| action))
            .collect();
        for action in due_files {
            self.dispatch(action);
        }

        let due_deletes: Vec<PathBuf> = self
            .pending_delete
            .iter()
            .filter(|(_, at)| **at <= now)
            .map(|(path, _)| path.clone())
            .collect();
        for path in due_deletes {
            self.pending_delete.remove(&path);
            self.dispatch(FileAction {
                act: ActionDetermine::Remove,
                path,
                dest: None,
                tracker: None,
            });
        }

        let due_renames: Vec<usize> = self
            .pending_rename
            .iter()
            .filter(|(_, pending)| pending.deadline <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in due_renames {
            if let Some(pending) = self.pending_rename.remove(&id) {
                match (pending.from, pending.to) {
                    (Some(from), Some(to)) => self.finish_rename(from, to),
                    (Some(from), None) => self.expire_rename_from(from),
                    (None, Some(to)) => self.ingest(FileAction {
                        act: if to.is_dir() {
                            ActionDetermine::CreateDir
                        } else {
                            ActionDetermine::CreateFile
                        },
                        path: to,
                        dest: None,
                        tracker: None,
                    }),
                    (None, None) => {}
                }
            }
        }

        if let Some((from, at)) = self.untracked_from.take() {
            if at <= now {
                self.expire_rename_from(from);
            } else {
                self.untracked_from = Some((from, at));
            }
        }
    }

    fn flush_all(&mut self) {
        let files: Vec<FileAction> = self
            .debounce
            .drain()
            .map(|(_, (action, _))| action)
            .collect();
        for action in files {
            self.dispatch(action);
        }
        let deletes: Vec<PathBuf> = self.pending_delete.drain().map(|(path, _)| path).collect();
        for path in deletes {
            self.dispatch(FileAction {
                act: ActionDetermine::Remove,
                path,
                dest: None,
                tracker: None,
            });
        }
        let renames: Vec<PendingRename> = self.pending_rename.drain().map(|(_, p)| p).collect();
        for pending in renames {
            match (pending.from, pending.to) {
                (Some(from), Some(to)) => self.finish_rename(from, to),
                (Some(from), None) if self.reflect_delete && !self.skip_temp(&from) => {
                    self.dispatch(FileAction {
                        act: ActionDetermine::Remove,
                        path: from,
                        dest: None,
                        tracker: None,
                    });
                }
                (None, Some(to)) => self.dispatch(FileAction {
                    act: if to.is_dir() {
                        ActionDetermine::CreateDir
                    } else {
                        ActionDetermine::CreateFile
                    },
                    path: to,
                    dest: None,
                    tracker: None,
                }),
                _ => {}
            }
        }
        if let Some((from, _)) = self.untracked_from.take() {
            if self.reflect_delete && !self.skip_temp(&from) {
                self.dispatch(FileAction {
                    act: ActionDetermine::Remove,
                    path: from,
                    dest: None,
                    tracker: None,
                });
            }
        }
    }

    fn dispatch(&self, action: FileAction) {
        let ssh = Arc::clone(&self.ssh);
        self.pool.execute(move || {
            trace!("[SEND] Running {:?} at {:?}", action.act, action.path);
            match ssh.lock() {
                Ok(mut remote) => apply_with_retry(&mut remote, &action),
                Err(err) => error!("[SEND] SSH mutex poisoned: {err}"),
            }
            trace!("[SEND] Finish {:?} at {:?}", action.act, action.path);
        });
    }
}

fn apply_with_retry(remote: &mut RemoteSync, action: &FileAction) {
    let result = apply_file_action(remote, action).or_else(|err| {
        warn!(
            "[SEND] apply failed {:?}: {err}; reconnecting once",
            action.path
        );
        remote.connect().map_err(|conn_err| {
            std::io::Error::new(std::io::ErrorKind::ConnectionRefused, conn_err.to_string())
        })?;
        remote.validate_path_access()?;
        apply_file_action(remote, action)
    });
    match result {
        Ok(()) => info!("[SEND] applied {:?} -> {:?}", action.act, action.path),
        Err(err) => error!(
            "[SEND] apply failed {:?} {:?}: {err}",
            action.act, action.path
        ),
    }
}

fn apply_file_action(remote: &RemoteSync, action: &FileAction) -> std::io::Result<()> {
    match action.act {
        ActionDetermine::CreateDir => remote.create_remote_dir(&action.path),
        ActionDetermine::CreateFile | ActionDetermine::ModifyFile => {
            if action.path.is_dir() {
                remote.create_remote_dir(&action.path)
            } else {
                remote.upload_file(&action.path)
            }
        }
        ActionDetermine::Remove => remote.remove_remote(&action.path),
        ActionDetermine::RenameFile | ActionDetermine::RenameDir => {
            let dest = action.dest.as_ref().ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "rename missing dest")
            })?;
            remote.rename_remote(&action.path, dest)
        }
        ActionDetermine::RenameFrom | ActionDetermine::RenameTo | ActionDetermine::FileReady => {
            Ok(())
        }
    }
}

fn listen_paths(config: &Config) -> Vec<PathBuf> {
    let root = config
        .source
        .working_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(".");
    match &config.source.path_list {
        Some(list) if !list.is_empty() => list
            .iter()
            .map(|p| {
                let p = PathBuf::from(p);
                if p.is_absolute() {
                    p
                } else {
                    Path::new(root).join(p)
                }
            })
            .collect(),
        _ => vec![PathBuf::from(root)],
    }
}

fn listener(
    action_sender: Sender<FileAction>,
    path: &Path,
    config: Arc<crate::configure::SourceConfig>,
) -> notify::Result<()> {
    if !path.exists() {
        warn!("listen path missing, creating {}", path.display());
        std::fs::create_dir_all(path)?;
    }
    let watch_path = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    info!("watching {}", watch_path.display());

    let (tx, rx) = mpsc::channel();
    let mut watcher = notify::recommended_watcher(tx)?;
    watcher.watch(&watch_path, RecursiveMode::Recursive)?;

    for res in rx {
        match res {
            Ok(event) => {
                trace!("event: {:?}", event);
                for action in actions_from_event(event, &config) {
                    if action_sender.send(action).is_err() {
                        return Ok(());
                    }
                }
            }
            Err(e) => warn!("watch error: {e}"),
        }
    }
    Ok(())
}

fn actions_from_event(event: Event, config: &crate::configure::SourceConfig) -> Vec<FileAction> {
    let tracker = event.attrs.tracker();
    match event.kind {
        EventKind::Create(_) => event
            .paths
            .last()
            .map(|path| {
                let act = if path.is_dir() {
                    ActionDetermine::CreateDir
                } else {
                    ActionDetermine::CreateFile
                };
                FileAction {
                    act,
                    path: path.clone(),
                    dest: None,
                    tracker,
                }
            })
            .into_iter()
            .filter(|action| config.reflect_temporary_file || !is_temp_path(&action.path))
            .collect(),
        EventKind::Modify(ModifyKind::Name(RenameMode::From)) => event
            .paths
            .last()
            .map(|path| FileAction {
                act: ActionDetermine::RenameFrom,
                path: path.clone(),
                dest: None,
                tracker,
            })
            .into_iter()
            .collect(),
        EventKind::Modify(ModifyKind::Name(RenameMode::To)) => event
            .paths
            .last()
            .map(|path| FileAction {
                act: ActionDetermine::RenameTo,
                path: path.clone(),
                dest: None,
                tracker,
            })
            .into_iter()
            .collect(),
        EventKind::Modify(ModifyKind::Name(RenameMode::Both)) => {
            if event.paths.len() >= 2 {
                let from = event.paths[0].clone();
                let to = event.paths[1].clone();
                let act = if to.is_dir() {
                    ActionDetermine::RenameDir
                } else {
                    ActionDetermine::RenameFile
                };
                vec![FileAction {
                    act,
                    path: from,
                    dest: Some(to),
                    tracker,
                }]
            } else {
                Vec::new()
            }
        }
        EventKind::Modify(ModifyKind::Name(RenameMode::Any)) => {
            if event.paths.len() >= 2 {
                let from = event.paths[0].clone();
                let to = event.paths[1].clone();
                vec![FileAction {
                    act: ActionDetermine::RenameFile,
                    path: from,
                    dest: Some(to),
                    tracker,
                }]
            } else if let Some(path) = event.paths.last().filter(|p| p.is_file()) {
                if config.reflect_temporary_file || !is_temp_path(path) {
                    vec![FileAction {
                        act: ActionDetermine::ModifyFile,
                        path: path.clone(),
                        dest: None,
                        tracker,
                    }]
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            }
        }
        EventKind::Modify(ModifyKind::Data(_))
        | EventKind::Modify(ModifyKind::Any)
        | EventKind::Modify(ModifyKind::Metadata(_)) => event
            .paths
            .last()
            .filter(|path| path.is_file())
            .filter(|path| config.reflect_temporary_file || !is_temp_path(path))
            .map(|path| FileAction {
                act: ActionDetermine::ModifyFile,
                path: path.clone(),
                dest: None,
                tracker,
            })
            .into_iter()
            .collect(),
        EventKind::Access(AccessKind::Close(AccessMode::Write)) => event
            .paths
            .last()
            .filter(|path| path.is_file())
            .map(|path| FileAction {
                act: ActionDetermine::FileReady,
                path: path.clone(),
                dest: None,
                tracker,
            })
            .into_iter()
            .collect(),
        EventKind::Remove(_) => {
            if !config.reflect_delete {
                return Vec::new();
            }
            event
                .paths
                .last()
                .filter(|path| config.reflect_temporary_file || !is_temp_path(path))
                .map(|path| FileAction {
                    act: ActionDetermine::Remove,
                    path: path.clone(),
                    dest: None,
                    tracker,
                })
                .into_iter()
                .collect()
        }
        _ => {
            trace!("Unknown event at listen process: {:?}", event);
            Vec::new()
        }
    }
}

fn is_temp_path(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    name.starts_with('~')
        || name.starts_with(".#")
        || name.ends_with('~')
        || lower.ends_with(".tmp")
        || lower.ends_with(".swp")
        || lower.ends_with(".swx")
        || lower.ends_with(".bak")
}

#[cfg(test)]
mod tests {
    use super::{actions_from_event, is_temp_path, ActionDetermine};
    use crate::configure::SourceConfig;
    use notify::event::{CreateKind, ModifyKind, RemoveKind, RenameMode};
    use notify::{Event, EventKind};
    use std::path::{Path, PathBuf};

    fn source(reflect_delete: bool, reflect_temp: bool) -> SourceConfig {
        SourceConfig {
            working_dir: Some("./".into()),
            reflect_temporary_file: reflect_temp,
            reflect_delete,
            pending_delete_time: Some("".into()),
            path_list: Some(vec!["./TEMP".into()]),
        }
    }

    #[test]
    fn detects_editor_temp_names() {
        assert!(is_temp_path(Path::new("TEMP/file.txt~")));
        assert!(is_temp_path(Path::new("TEMP/~$doc.docx")));
        assert!(is_temp_path(Path::new("TEMP/.file.txt.swp")));
        assert!(is_temp_path(Path::new("TEMP/file.tmp")));
        assert!(!is_temp_path(Path::new("TEMP/file.txt")));
    }

    #[test]
    fn create_event_becomes_create_file() {
        let event = Event::new(EventKind::Create(CreateKind::File))
            .add_path(PathBuf::from("TEMP/a.txt"));
        let actions = actions_from_event(event, &source(false, false));
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0].act, ActionDetermine::CreateFile);
    }

    #[test]
    fn skips_temp_create_when_disabled() {
        let event = Event::new(EventKind::Create(CreateKind::File))
            .add_path(PathBuf::from("TEMP/a.txt~"));
        let actions = actions_from_event(event, &source(false, false));
        assert!(actions.is_empty());
    }

    #[test]
    fn rename_from_to_events() {
        let from = Event::new(EventKind::Modify(ModifyKind::Name(RenameMode::From)))
            .add_path(PathBuf::from("TEMP/a.txt"));
        let to = Event::new(EventKind::Modify(ModifyKind::Name(RenameMode::To)))
            .add_path(PathBuf::from("TEMP/b.txt"));
        assert_eq!(
            actions_from_event(from, &source(true, false))[0].act,
            ActionDetermine::RenameFrom
        );
        assert_eq!(
            actions_from_event(to, &source(true, false))[0].act,
            ActionDetermine::RenameTo
        );
    }

    #[test]
    fn remove_respects_flag() {
        let event = Event::new(EventKind::Remove(RemoveKind::File))
            .add_path(PathBuf::from("TEMP/a.txt"));
        assert!(actions_from_event(event.clone(), &source(false, false)).is_empty());
        assert_eq!(
            actions_from_event(event, &source(true, false))[0].act,
            ActionDetermine::Remove
        );
    }
}
