use crate::configure::Config;
use crate::sync_queue::{is_internal_path, ActionQueue};
use crate::util::{calculate_hash, normalize_abs, validate_local_path, PathState, RemoteSync};
use log::{error, info, trace, warn};
use notify::event::{AccessKind, AccessMode, ModifyKind, RenameMode};
use notify::{Event, EventKind, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

const FILE_DEBOUNCE: Duration = Duration::from_millis(400);
const RENAME_PAIR_WAIT: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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

pub fn remote_sync(config: Config, all: bool) -> std::io::Result<()> {
    let running = Arc::new(AtomicBool::new(true));
    let initial_phase = Arc::new(AtomicBool::new(all));
    {
        let running = Arc::clone(&running);
        let initial_phase = Arc::clone(&initial_phase);
        ctrlc::set_handler(move || {
            if initial_phase.load(Ordering::SeqCst) {
                // A blocking stdin prompt cannot participate in graceful watcher shutdown.
                std::process::exit(130);
            }
            running.store(false, Ordering::SeqCst);
        })
        .map_err(std::io::Error::other)?;
    }
    let delete_delay = config
        .source
        .pending_delete_delay()
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err))?;
    let queue = ActionQueue::open(&config)?;
    if all && queue.front()?.is_some() {
        return Err(std::io::Error::other(
            "sync --all requires an empty pending journal; run ordinary sync first to resolve queued actions",
        ));
    }
    let queue = Arc::new(Mutex::new(queue));
    let roots = listen_paths(&config)
        .into_iter()
        .map(|path| {
            if all {
                validate_local_path(&path)
            } else {
                Ok(path)
            }
        })
        .collect::<std::io::Result<Vec<_>>>()?;
    let mut remote = RemoteSync::new(config.clone());
    if all {
        remote.connect().map_err(|err| {
            std::io::Error::new(std::io::ErrorKind::ConnectionRefused, err.to_string())
        })?;
    }
    let (action_sender, action_receiver) = mpsc::channel();
    let (ready_sender, ready_receiver) = mpsc::channel();
    let source = Arc::new(config.source.clone());
    let mut listeners = Vec::new();
    for dir in &roots {
        let dir = dir.clone();
        let sender = action_sender.clone();
        let ready = all.then(|| ready_sender.clone());
        let source = Arc::clone(&source);
        let running = Arc::clone(&running);
        listeners.push(thread::spawn(move || {
            watch_loop(sender, dir, source, running, ready)
        }));
    }
    drop(action_sender);
    drop(ready_sender);
    let initial_result = if all {
        (|| {
            for _ in &roots {
                ready_receiver
                    .recv()
                    .map_err(|_| std::io::Error::other("watcher stopped before registration"))??;
            }
            crate::full_sync::run(&remote, &roots, &config.source)
        })()
    } else {
        Ok(BTreeMap::new())
    };
    let mut synchronized = match initial_result {
        Ok(synchronized) => synchronized,
        Err(err) => {
            running.store(false, Ordering::SeqCst);
            for listener in listeners {
                let _ = listener.join();
            }
            return Err(err);
        }
    };
    initial_phase.store(false, Ordering::SeqCst);
    let (wake_sender, wake_receiver) = mpsc::channel();
    let worker_queue = Arc::clone(&queue);
    let worker_running = Arc::clone(&running);
    let worker = thread::spawn(move || {
        let result = apply_queue(remote, worker_queue, wake_receiver);
        if result.is_err() {
            worker_running.store(false, Ordering::SeqCst);
        }
        result
    });
    let mut controller = Controller {
        queue,
        wake_sender,
        failure: None,
        reflect_delete: config.source.reflect_delete,
        reflect_temp: config.source.reflect_temporary_file,
        delete_delay,
        debounce: HashMap::new(),
        pending_delete: HashMap::new(),
        pending_rename: HashMap::new(),
        untracked_from: None,
        running,
    };
    if all {
        for action in action_receiver.try_iter() {
            if !suppress_initial_action(&action, &mut synchronized) {
                controller.ingest(action);
            }
        }
    }
    drop(synchronized);
    while controller.running.load(Ordering::SeqCst) {
        match action_receiver.recv_timeout(controller.next_wait()) {
            Ok(action) => controller.ingest(action),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        controller.flush_due(Instant::now());
    }
    controller.running.store(false, Ordering::SeqCst);
    for listener in listeners {
        listener
            .join()
            .map_err(|_| std::io::Error::other("watcher thread panicked"))?;
    }
    for action in action_receiver.try_iter() {
        controller.ingest(action);
    }
    controller.flush_all();
    let _ = controller.wake_sender.send(true);
    let result = worker
        .join()
        .map_err(|_| std::io::Error::other("sync worker panicked"))?;
    if let Some(err) = controller.failure {
        return Err(err);
    }
    result?;
    info!("remote sync stopped; unapplied actions remain in the journal");
    Ok(())
}

fn suppress_initial_action(
    action: &FileAction,
    synchronized: &mut BTreeMap<PathBuf, PathState>,
) -> bool {
    let suppressible = matches!(
        action.act,
        ActionDetermine::CreateFile
            | ActionDetermine::CreateDir
            | ActionDetermine::ModifyFile
            | ActionDetermine::FileReady
    );
    if suppressible {
        if let Some(expected) = synchronized.get(&action.path) {
            let matches = validate_local_path(&action.path)
                .and_then(|path| std::fs::symlink_metadata(&path).map(|metadata| (path, metadata)))
                .and_then(|(path, metadata)| match expected {
                    PathState::Directory => Ok(metadata.is_dir()),
                    PathState::File(hash) if metadata.is_file() => {
                        calculate_hash(&path).map(|actual| actual == *hash)
                    }
                    PathState::File(_) => Ok(false),
                })
                .unwrap_or(false);
            if matches {
                return true;
            }
        }
    }
    // A delete/rename followed by recreation must not suppress the required replacement.
    synchronized.retain(|path, _| {
        !path.starts_with(&action.path)
            && !action
                .dest
                .as_ref()
                .is_some_and(|dest| path.starts_with(dest))
    });
    false
}

struct Controller {
    queue: Arc<Mutex<ActionQueue>>,
    wake_sender: Sender<bool>,
    failure: Option<std::io::Error>,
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
        let deletes: Vec<(PathBuf, Instant)> = self.pending_delete.drain().collect();
        for (path, at) in deletes {
            self.dispatch_at(
                FileAction {
                    act: ActionDetermine::Remove,
                    path,
                    dest: None,
                    tracker: None,
                },
                SystemTime::now() + at.saturating_duration_since(Instant::now()),
            );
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

    fn dispatch(&mut self, action: FileAction) {
        self.dispatch_at(action, SystemTime::now());
    }

    fn dispatch_at(&mut self, action: FileAction, due_at: SystemTime) {
        if self.failure.is_some() {
            return;
        }
        let result = self
            .queue
            .lock()
            .map_err(|_| std::io::Error::other("sync journal mutex poisoned"))
            .and_then(|mut queue| queue.push(action, due_at));
        match result {
            Ok(()) => {
                let _ = self.wake_sender.send(false);
            }
            Err(err) => {
                self.failure = Some(err);
                self.running.store(false, Ordering::SeqCst);
            }
        }
    }
}

fn apply_with_retry(remote: &mut RemoteSync, action: &FileAction) -> std::io::Result<()> {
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
    if result.is_ok() {
        info!("[SEND] applied {:?} -> {:?}", action.act, action.path);
    }
    result
}

fn apply_queue(
    mut remote: RemoteSync,
    queue: Arc<Mutex<ActionQueue>>,
    wake: mpsc::Receiver<bool>,
) -> std::io::Result<()> {
    let mut stopping = false;
    let mut retry_at = Instant::now();
    loop {
        for stop in wake.try_iter() {
            stopping |= stop;
        }
        let action = queue
            .lock()
            .map_err(|_| std::io::Error::other("sync journal mutex poisoned"))?
            .front()?;
        if let Some(queued) = action {
            if queued.due_at <= SystemTime::now() && Instant::now() >= retry_at {
                match apply_with_retry(&mut remote, &queued.action) {
                    Ok(()) => {
                        queue
                            .lock()
                            .map_err(|_| std::io::Error::other("sync journal mutex poisoned"))?
                            .acknowledge()?;
                        continue;
                    }
                    Err(err) => {
                        error!("[SEND] retained {:?} for retry: {err}", queued.action.path);
                        retry_at = Instant::now() + Duration::from_secs(5);
                    }
                }
            }
        }
        if stopping {
            return Ok(());
        }
        let now = Instant::now();
        let wait = if retry_at > now {
            retry_at - now
        } else {
            Duration::from_secs(5)
        };
        match wake.recv_timeout(wait) {
            Ok(stop) => stopping |= stop,
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => stopping = true,
        }
    }
}

fn apply_file_action(remote: &RemoteSync, action: &FileAction) -> std::io::Result<()> {
    match action.act {
        ActionDetermine::CreateDir => remote.create_remote_dir(&action.path),
        ActionDetermine::CreateFile | ActionDetermine::ModifyFile => {
            match std::fs::metadata(&action.path) {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(err) => return Err(err),
                Ok(_) => {}
            }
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

fn watch_loop(
    sender: Sender<FileAction>,
    path: PathBuf,
    config: Arc<crate::configure::SourceConfig>,
    running: Arc<AtomicBool>,
    mut ready: Option<Sender<std::io::Result<PathBuf>>>,
) {
    let mut known = HashSet::new();
    let mut recovering = false;
    let full = ready.is_some();
    while running.load(Ordering::SeqCst) {
        if let Err(err) = listener(
            &sender, &path, &config, &running, &mut known, recovering, full, &mut ready,
        ) {
            if let Some(ready) = ready.take() {
                let _ = ready.send(Err(std::io::Error::other(err.to_string())));
                return;
            }
            error!("watcher on {} will restart: {err}", path.display());
            recovering = true;
            for _ in 0..4 {
                if !running.load(Ordering::SeqCst) {
                    return;
                }
                thread::sleep(Duration::from_millis(250));
            }
        } else {
            return;
        }
    }
}

fn scan_paths(root: &Path) -> std::io::Result<HashSet<PathBuf>> {
    let mut paths = HashSet::new();
    for entry in walkdir::WalkDir::new(root) {
        let entry = entry.map_err(std::io::Error::other)?;
        if entry.path() != root && !is_internal_path(entry.path()) {
            paths.insert(entry.path().to_path_buf());
        }
    }
    Ok(paths)
}

fn recovery_actions(
    known: &HashSet<PathBuf>,
    current: &HashSet<PathBuf>,
    config: &crate::configure::SourceConfig,
) -> Vec<FileAction> {
    let mut actions = Vec::new();
    if config.reflect_delete {
        for path in known.difference(current) {
            if config.reflect_temporary_file || !is_temp_path(path) {
                actions.push(FileAction {
                    act: ActionDetermine::Remove,
                    path: path.clone(),
                    dest: None,
                    tracker: None,
                });
            }
        }
    }
    let mut paths: Vec<_> = current.iter().collect();
    paths.sort();
    for path in paths {
        if config.reflect_temporary_file || !is_temp_path(path) {
            actions.push(FileAction {
                act: if path.is_dir() {
                    ActionDetermine::CreateDir
                } else {
                    ActionDetermine::CreateFile
                },
                path: path.clone(),
                dest: None,
                tracker: None,
            });
        }
    }
    actions
}

fn listener(
    sender: &Sender<FileAction>,
    path: &Path,
    config: &crate::configure::SourceConfig,
    running: &AtomicBool,
    known: &mut HashSet<PathBuf>,
    recovering: bool,
    full: bool,
    ready: &mut Option<Sender<std::io::Result<PathBuf>>>,
) -> notify::Result<()> {
    let root = if full {
        validate_local_path(path)?
    } else {
        if !path.exists() {
            std::fs::create_dir_all(path)?;
        }
        path.canonicalize()?
    };
    // Missing roots are observed through their existing ancestor, never pre-created.
    let mut watch_path = root.clone();
    if full && watch_path.is_file() {
        watch_path.pop();
    }
    while !watch_path.exists() {
        if !watch_path.pop() {
            return Err(notify::Error::generic("no existing watcher ancestor"));
        }
    }
    let (tx, rx) = mpsc::channel();
    let mut watcher = notify::recommended_watcher(tx)?;
    watcher.watch(&watch_path, RecursiveMode::Recursive)?;
    let mut current = if root.exists() {
        scan_paths(&root)?
    } else {
        HashSet::new()
    };
    if full && root.exists() {
        current.insert(root.clone());
    }
    if recovering && root.exists() {
        sender
            .send(FileAction {
                act: if root.is_dir() {
                    ActionDetermine::CreateDir
                } else {
                    ActionDetermine::CreateFile
                },
                path: root.clone(),
                dest: None,
                tracker: None,
            })
            .map_err(|_| notify::Error::generic("sync controller stopped"))?;
    }
    if recovering {
        for action in recovery_actions(known, &current, config) {
            sender
                .send(action)
                .map_err(|_| notify::Error::generic("sync controller stopped"))?;
        }
    }
    *known = current;
    info!("watching {}", watch_path.display());
    if let Some(ready) = ready.take() {
        ready
            .send(Ok(root.clone()))
            .map_err(|_| notify::Error::generic("sync startup stopped"))?;
    }
    while running.load(Ordering::SeqCst) {
        let mut event = match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(event) => event?,
            Err(RecvTimeoutError::Timeout) => {
                if !watch_path.exists() {
                    return Err(notify::Error::generic("watched directory disappeared"));
                }
                continue;
            }
            Err(RecvTimeoutError::Disconnected) => {
                return Err(notify::Error::generic("watch channel closed"))
            }
        };
        if event.need_rescan() {
            return Err(notify::Error::generic(
                "watch events were lost; rescan required",
            ));
        }
        if full {
            if event
                .paths
                .iter()
                .any(|path| path != &root && root.starts_with(path))
            {
                return Err(notify::Error::generic(
                    "watched root ancestor changed; rescan required",
                ));
            }
            let included = |path: &Path| path.starts_with(&root) && !is_internal_path(path);
            if event.paths.len() >= 2
                && matches!(
                    event.kind,
                    EventKind::Modify(ModifyKind::Name(RenameMode::Both | RenameMode::Any))
                )
            {
                match (included(&event.paths[0]), included(&event.paths[1])) {
                    (true, false) => {
                        event.kind = EventKind::Modify(ModifyKind::Name(RenameMode::From));
                    }
                    (false, true) => {
                        event.kind = if is_internal_path(&event.paths[0]) {
                            EventKind::Create(notify::event::CreateKind::Any)
                        } else {
                            EventKind::Modify(ModifyKind::Name(RenameMode::To))
                        };
                    }
                    _ => {}
                }
            }
            event.paths.retain(|path| included(path));
        } else {
            event.paths.retain(|path| !is_internal_path(path));
        }
        if matches!(event.kind, EventKind::Remove(_)) {
            for removed in &event.paths {
                known.retain(|path| !path.starts_with(removed));
            }
        }
        for action in actions_from_event(event, config) {
            match action.act {
                ActionDetermine::Remove | ActionDetermine::RenameFrom => {
                    known.retain(|path| !path.starts_with(&action.path))
                }
                ActionDetermine::RenameFile | ActionDetermine::RenameDir => {
                    known.retain(|path| !path.starts_with(&action.path));
                    if let Some(dest) = &action.dest {
                        known.insert(dest.clone());
                        if dest.is_dir() {
                            known.extend(scan_paths(dest)?);
                        }
                    }
                }
                ActionDetermine::CreateDir | ActionDetermine::RenameTo => {
                    known.insert(action.path.clone());
                    if action.path.is_dir() {
                        known.extend(scan_paths(&action.path)?);
                    }
                }
                _ => {
                    known.insert(action.path.clone());
                }
            }
            sender
                .send(action)
                .map_err(|_| notify::Error::generic("sync controller stopped"))?;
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

pub(crate) fn is_temp_path(path: &Path) -> bool {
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
        let event =
            Event::new(EventKind::Create(CreateKind::File)).add_path(PathBuf::from("TEMP/a.txt"));
        let actions = actions_from_event(event, &source(false, false));
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0].act, ActionDetermine::CreateFile);
    }

    #[test]
    fn skips_temp_create_when_disabled() {
        let event =
            Event::new(EventKind::Create(CreateKind::File)).add_path(PathBuf::from("TEMP/a.txt~"));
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
        let event =
            Event::new(EventKind::Remove(RemoveKind::File)).add_path(PathBuf::from("TEMP/a.txt"));
        assert!(actions_from_event(event.clone(), &source(false, false)).is_empty());
        assert_eq!(
            actions_from_event(event, &source(true, false))[0].act,
            ActionDetermine::Remove
        );
    }

    #[test]
    fn recovery_replays_current_files_and_respects_delete_and_temp_flags() {
        use std::collections::HashSet;
        let gone = PathBuf::from("/handrel-test/gone");
        let present = PathBuf::from("/handrel-test/present");
        let temporary = PathBuf::from("/handrel-test/editor.tmp");
        let known = HashSet::from([gone.clone(), present.clone()]);
        let current = HashSet::from([present.clone(), temporary.clone()]);
        let actions = super::recovery_actions(&known, &current, &source(true, false));
        assert!(actions
            .iter()
            .any(|action| action.act == ActionDetermine::Remove && action.path == gone));
        assert!(actions
            .iter()
            .any(|action| action.act == ActionDetermine::CreateFile && action.path == present));
        assert!(!actions.iter().any(|action| action.path == temporary));
        let actions = super::recovery_actions(&known, &current, &source(false, true));
        assert!(!actions
            .iter()
            .any(|action| action.act == ActionDetermine::Remove));
        assert!(actions.iter().any(|action| action.path == temporary));
    }

    #[test]
    fn initial_buffer_only_suppresses_unchanged_content_and_preserves_recreation() {
        use super::{calculate_hash, suppress_initial_action, FileAction, PathState};
        use std::collections::BTreeMap;

        let directory = std::env::temp_dir().join(format!(
            "handrel-initial-buffer-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let directory = directory.canonicalize().expect("canonicalize fixture directory");
        let path = directory.join("file");
        std::fs::write(&path, b"original").unwrap();
        let state = PathState::File(calculate_hash(&path).unwrap());
        let mut synchronized = BTreeMap::from([(path.clone(), state.clone())]);
        let mut action = FileAction {
            act: ActionDetermine::CreateFile,
            path: path.clone(),
            dest: None,
            tracker: None,
        };
        assert!(suppress_initial_action(&action, &mut synchronized));

        std::fs::write(&path, b"concurrent edit").unwrap();
        assert!(!suppress_initial_action(&action, &mut synchronized));
        assert!(synchronized.is_empty());

        std::fs::write(&path, b"original").unwrap();
        synchronized.insert(path.clone(), state.clone());
        action.act = ActionDetermine::Remove;
        assert!(!suppress_initial_action(&action, &mut synchronized));
        action.act = ActionDetermine::CreateFile;
        assert!(!suppress_initial_action(&action, &mut synchronized));

        synchronized.insert(path.clone(), state);
        action.act = ActionDetermine::RenameFile;
        action.path = directory.join("previous-name");
        action.dest = Some(path.clone());
        assert!(!suppress_initial_action(&action, &mut synchronized));
        assert!(synchronized.is_empty());
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        synchronized.insert(path.clone(), PathState::File("not-a-directory".into()));
        action.act = ActionDetermine::CreateDir;
        action.path = path;
        action.dest = None;
        assert!(!suppress_initial_action(&action, &mut synchronized));
        std::fs::remove_dir_all(directory).unwrap();
    }
}

#[cfg(test)]
#[path = "ssh_recovery_test.rs"]
mod ssh_recovery_test;
