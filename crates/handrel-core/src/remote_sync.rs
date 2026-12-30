use crate::configure::Config;
use crate::sync_queue::{is_internal_path, ActionQueue};
use crate::util::{calculate_hash, validate_local_path, PathState, RemoteSync};
use log::{error, info, trace, warn};
use notify::event::{AccessKind, AccessMode, ModifyKind, RenameMode};
use notify::{Event, EventKind, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

mod worker;
use worker::{apply_queue, connect, root_ids};
pub(crate) use worker::ensure_roots;

const CANCEL_POLL: Duration = Duration::from_millis(250);
const FILE_DEBOUNCE: Duration = Duration::from_millis(400);
const RENAME_PAIR_WAIT: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum ActionDetermine {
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
    pub(crate) act: ActionDetermine,
    pub(crate) path: PathBuf,
    pub(crate) dest: Option<PathBuf>,
    tracker: Option<usize>,
}

impl FileAction {
    pub(crate) fn new(act: ActionDetermine, path: PathBuf) -> Self {
        Self { act, path, dest: None, tracker: None }
    }
}

struct Observed {
    action: FileAction,
    children: Vec<FileAction>,
}

struct PendingRename {
    from: Option<PathBuf>,
    to: Option<Observed>,
    deadline: Instant,
}

/// Watch for local changes until cancelled. Supplying a chooser performs an
/// initial two-sided comparison before processing buffered watcher events.
pub fn remote_sync(
    config: Config,
    job: &crate::Job,
    initial: Option<&mut crate::ChooseSync<'_>>,
) -> std::io::Result<()> {
    job.check()?;
    let all = initial.is_some();
    let running = job.running();
    let delete_delay = config
        .source
        .pending_delete_delay()
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err))?;
    config.retention.validate()?;
    let roots = config.sync_roots()?;
    let identities = root_ids(&roots)?;
    let mut queue = ActionQueue::open(&config)?;
    queue.bind_roots(identities.clone())?;
    if all && queue.has_pending() {
        return Err(std::io::Error::other(
            "sync --all requires an empty pending journal; run ordinary sync first to resolve queued actions",
        ));
    }
    let queue = Arc::new(Mutex::new(queue));
    let source = Arc::new(config.source.clone());
    let mut remote = RemoteSync::new(config, job.clone());
    if all {
        connect(&mut remote)?;
    }
    job.check()?;
    let (action_sender, action_receiver) = mpsc::channel();
    let (ready_sender, ready_receiver) = mpsc::channel();
    let mut listeners = Vec::with_capacity(roots.len());
    for dir in &roots {
        let dir = dir.clone();
        let identity = identities[&dir];
        let sender = action_sender.clone();
        let ready = ready_sender.clone();
        let source = Arc::clone(&source);
        let job = job.clone();
        listeners.push(thread::spawn(move || {
            watch_loop(sender, dir, source, job, identity, ready)
        }));
    }
    drop(action_sender);
    drop(ready_sender);
    let mut registering = roots.len();
    let initial_result = (|| {
        while registering > 0 {
            job.check()?;
            match ready_receiver.recv_timeout(CANCEL_POLL) {
                Ok(result) => {
                    result?;
                    registering -= 1;
                }
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => {
                    job.check()?;
                    return Err(io::Error::other("watcher stopped before registration"));
                }
            }
        }
        ensure_roots(&identities)?;
        if let Some(choose) = initial {
            let mut queue = worker::lock(&queue)?;
            crate::full_sync::run(&remote, &roots, &source, choose, &mut queue)
        } else {
            Ok(BTreeMap::new())
        }
    })();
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
    // Wakeups are hints; the durable queue, not the channel, holds the work.
    let (wake_sender, wake_receiver) = mpsc::sync_channel(1);
    let worker_queue = Arc::clone(&queue);
    let worker_running = Arc::clone(&running);
    let worker = thread::spawn(move || {
        let result = if all {
            worker::run(remote, worker_queue, wake_receiver)
        } else {
            apply_queue(remote, worker_queue, wake_receiver)
        };
        if result.is_err() {
            worker_running.store(false, Ordering::SeqCst);
        }
        result
    });
    let mut controller = Controller {
        queue,
        wake_sender,
        failure: None,
        reflect_delete: source.reflect_delete,
        reflect_temp: source.reflect_temporary_file,
        delete_delay,
        pending_rename: HashMap::new(),
        untracked_from: None,
        running,
    };
    if all {
        for event in action_receiver.try_iter() {
            match event {
                Ok(event) if suppress_initial_action(&event.action, &mut synchronized, job) => {
                    for action in event.children {
                        if !suppress_initial_action(&action, &mut synchronized, job) {
                            controller.ingest(Ok(Observed { action, children: Vec::new() }));
                        }
                    }
                }
                event => controller.ingest(event),
            }
            if job.is_cancelled() {
                break;
            }
        }
    }
    drop(synchronized);
    if !job.is_cancelled() {
        job.emit(crate::Event::Watching);
    }
    while controller.running.load(Ordering::SeqCst) {
        match action_receiver.recv_timeout(controller.next_wait()) {
            Ok(action) => controller.ingest(action),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        controller.flush_due(Instant::now());
    }
    controller.running.store(false, Ordering::SeqCst);
    let _ = controller.wake_sender.try_send(true);
    for listener in listeners {
        listener
            .join()
            .map_err(|_| std::io::Error::other("watcher thread panicked"))?;
    }
    for action in action_receiver.try_iter() {
        controller.ingest(action);
    }
    controller.flush_all();
    let result = worker
        .join()
        .map_err(|_| std::io::Error::other("sync worker panicked"))?;
    if let Some(err) = controller.failure {
        return Err(err);
    }
    info!("remote sync stopped; unapplied actions remain in the journal");
    result
}

fn suppress_initial_action(
    action: &FileAction,
    synchronized: &mut BTreeMap<PathBuf, PathState>,
    job: &crate::Job,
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
                        calculate_hash(&path, job).map(|actual| actual == *hash)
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
    wake_sender: SyncSender<bool>,
    failure: Option<std::io::Error>,
    reflect_delete: bool,
    reflect_temp: bool,
    delete_delay: Duration,
    pending_rename: HashMap<usize, PendingRename>,
    untracked_from: Option<(PathBuf, Instant)>,
    running: Arc<AtomicBool>,
}

impl Controller {
    fn next_wait(&self) -> Duration {
        let now = Instant::now();
        self.pending_rename.values().map(|pending| pending.deadline)
            .chain(self.untracked_from.as_ref().map(|(_, at)| *at))
            .min().map_or(CANCEL_POLL, |at| at.saturating_duration_since(now).min(CANCEL_POLL))
    }

    fn fail(&mut self, err: io::Error) {
        self.failure.get_or_insert(err);
        self.running.store(false, Ordering::SeqCst);
    }

    fn ingest(&mut self, event: io::Result<Observed>) {
        let event = match event {
            Ok(event) => event,
            Err(err) => return self.fail(err),
        };
        let action = &event.action;
        match action.act {
            ActionDetermine::RenameFrom | ActionDetermine::RenameTo => {
                let from = action.act == ActionDetermine::RenameFrom;
                let deadline = Instant::now() + RENAME_PAIR_WAIT;
                if let Some(id) = action.tracker {
                    let mut pair = self.pending_rename.remove(&id).unwrap_or(PendingRename {
                        from: None, to: None, deadline,
                    });
                    if from {
                        pair.from = Some(event.action.path);
                    } else {
                        pair.to = Some(event);
                    }
                    if pair.from.is_some() && pair.to.is_some() {
                        self.publish(pair.from, pair.to);
                    } else {
                        self.pending_rename.insert(id, pair);
                    }
                } else if from {
                    if let Some((previous, _)) = self.untracked_from.replace((event.action.path, deadline)) {
                        self.publish(Some(previous), None);
                    }
                } else {
                    let from = self.untracked_from.take().map(|(path, _)| path);
                    self.publish(from, Some(event));
                }
            }
            ActionDetermine::RenameFile | ActionDetermine::RenameDir => {
                if let Some(dest) = event.action.dest {
                    let from = event.action.path;
                    let to = Observed {
                        action: FileAction::new(ActionDetermine::RenameTo, dest),
                        children: event.children,
                    };
                    self.publish(Some(from), Some(to));
                }
            }
            ActionDetermine::Remove => self.publish(Some(event.action.path), None),
            ActionDetermine::CreateFile | ActionDetermine::ModifyFile | ActionDetermine::CreateDir => {
                self.publish(None, Some(event));
            }
            // The journal owns debounce deadlines even across a crash. A close
            // cannot prove that another writer isn't still changing the file.
            ActionDetermine::FileReady => {}
        }
    }

    fn flush_due(&mut self, now: Instant) {
        let expired = self.pending_rename.iter()
            .filter_map(|(id, pair)| (pair.deadline <= now).then_some(*id))
            .collect::<Vec<_>>();
        for id in expired {
            if let Some(pair) = self.pending_rename.remove(&id) {
                self.publish(pair.from, pair.to);
            }
        }
        if let Some((from, _)) = self.untracked_from.take_if(|(_, at)| *at <= now) {
            self.publish(Some(from), None);
        }
    }

    fn flush_all(&mut self) {
        for pair in std::mem::take(&mut self.pending_rename).into_values() {
            self.publish(pair.from, pair.to);
        }
        if let Some((from, _)) = self.untracked_from.take() {
            self.publish(Some(from), None);
        }
    }

    fn publish(&mut self, from: Option<PathBuf>, event: Option<Observed>) {
        if self.failure.is_some() {
            return;
        }
        let allowed = |path: &Path| {
            !path.ancestors().any(is_internal_path)
                && (self.reflect_temp || !path.ancestors().any(is_temp_path))
        };
        let from = from.filter(|path| self.reflect_delete && allowed(path));
        let mut uploads = Vec::new();
        if let Some(mut event) = event.filter(|event| allowed(&event.action.path)) {
            event.action.tracker = None;
            if event.action.act == ActionDetermine::RenameTo {
                event.action.act = if event.action.path.is_dir() {
                    ActionDetermine::CreateDir
                } else {
                    ActionDetermine::CreateFile
                };
            }
            uploads.push(event.action);
            uploads.extend(event.children);
        }
        let due = SystemTime::now() + FILE_DEBOUNCE;
        let after = from.as_ref().and_then(|_| uploads.first().map(|action| action.path.clone()));
        let result = worker::lock(&self.queue).and_then(|mut queue| {
            if from.is_none() && uploads.len() == 1 {
                return queue.push(uploads.pop().unwrap(), due);
            }
            queue.enqueue(uploads, due, from.as_deref().map(|path| (path, self.delete_delay, after.as_deref())))
        });
        if let Err(err) = result {
            self.fail(err);
        } else {
            let _ = self.wake_sender.try_send(false);
        }
    }
}

type WatchSender = Sender<io::Result<Observed>>;
type Stamp = (bool, u64, SystemTime);
type Known = BTreeMap<PathBuf, Stamp>;

fn watch_loop(
    sender: WatchSender,
    path: PathBuf,
    config: Arc<crate::configure::SourceConfig>,
    job: crate::Job,
    identity: (u64, u64),
    ready: Sender<io::Result<()>>,
) {
    let mut known = Known::new();
    let mut ready = Some(ready);
    while !job.is_cancelled() {
        let Err(err) = listener(&sender, &path, &config, &job, &mut known, identity, &mut ready) else {
            return;
        };
        if job.is_cancelled() {
            return;
        }
        if let Some(ready) = ready.take() {
            let _ = ready.send(Err(io::Error::other(err.to_string())));
            return;
        }
        if !worker::root_id(&path).is_ok_and(|current| current == identity) {
            let _ = sender.send(Err(io::Error::other(format!(
                "sync root unavailable or replaced; stopping without mirroring removals: {}", path.display()
            ))));
            return;
        }
        let message = format!("watcher on {} will restart: {err}", path.display());
        error!("{message}");
        job.emit(crate::Event::Warning { message: &message });
        for _ in 0..4 {
            if job.is_cancelled() {
                return;
            }
            thread::sleep(CANCEL_POLL);
        }
    }
}

fn stamp(path: &Path) -> io::Result<Stamp> {
    let metadata = std::fs::symlink_metadata(path)?;
    crate::platform::validate_file_type(&metadata)?;
    Ok((metadata.is_dir(), metadata.len(), metadata.modified()?))
}

fn scan_paths(root: &Path, config: &crate::configure::SourceConfig, job: &crate::Job) -> io::Result<Known> {
    let mut paths = Known::new();
    validate_local_path(root)?;
    for entry in walkdir::WalkDir::new(root).follow_root_links(false).into_iter()
        .filter_entry(|entry| !is_internal_path(entry.path())
            && (config.reflect_temporary_file || !is_temp_path(entry.path())))
    {
        job.check()?;
        let entry = entry.map_err(io::Error::other)?;
        match stamp(entry.path()) {
            Ok(state) => { paths.insert(entry.into_path(), state); }
            Err(err) if err.kind() == io::ErrorKind::InvalidData && entry.path() != root => {
                job.emit(crate::Event::Warning { message: &format!("{}: {err}", entry.path().display()) });
            }
            Err(err) => return Err(err),
        }
    }
    Ok(paths)
}

fn create_action(path: PathBuf, directory: bool) -> FileAction {
    FileAction::new(if directory { ActionDetermine::CreateDir } else { ActionDetermine::CreateFile }, path)
}

fn tree_actions(root: &Path, config: &crate::configure::SourceConfig, job: &crate::Job) -> io::Result<Vec<FileAction>> {
    Ok(scan_paths(root, config, job)?.into_iter()
        .filter(|(path, _)| path != root)
        .map(|(path, state)| create_action(path, state.0)).collect())
}

fn recovery_actions(
    known: &Known,
    current: &Known,
    config: &crate::configure::SourceConfig,
    job: &crate::Job,
) -> io::Result<Vec<FileAction>> {
    let mut actions = Vec::new();
    if config.reflect_delete {
        for path in known.keys() {
            job.check()?;
            if !current.contains_key(path) && (config.reflect_temporary_file || !is_temp_path(path))
                && !path.ancestors().skip(1).any(|p| known.contains_key(p) && !current.contains_key(p))
            {
                actions.push(FileAction::new(ActionDetermine::Remove, path.clone()));
            }
        }
    }
    for (path, state) in current {
        job.check()?;
        if (config.reflect_temporary_file || !is_temp_path(path)) && known.get(path) != Some(state) {
            actions.push(create_action(path.clone(), state.0));
        }
    }
    Ok(actions)
}

fn listener(
    sender: &WatchSender,
    path: &Path,
    config: &crate::configure::SourceConfig,
    job: &crate::Job,
    known: &mut Known,
    identity: (u64, u64),
    ready: &mut Option<Sender<io::Result<()>>>,
) -> notify::Result<()> {
    let root = validate_local_path(path)?;
    let check_root = || -> notify::Result<()> {
        if worker::root_id(&root)? != identity {
            return Err(notify::Error::generic("watched root was replaced"));
        }
        Ok(())
    };
    check_root()?;
    let file = root.is_file();
    let watch_path = if file {
        root.parent().ok_or_else(|| notify::Error::generic("watched file has no parent"))?
    } else {
        &root
    };
    let (tx, rx) = mpsc::channel();
    let mut watcher = notify::recommended_watcher(tx)?;
    watcher.watch(watch_path, if file { RecursiveMode::NonRecursive } else { RecursiveMode::Recursive })?;
    let current = scan_paths(&root, config, job)?;
    check_root()?;
    if ready.is_none() {
        for action in recovery_actions(known, &current, config, job)? {
            job.check()?;
            sender.send(Ok(Observed { action, children: Vec::new() }))
                .map_err(|_| notify::Error::generic("sync controller stopped"))?;
        }
    }
    *known = current;
    info!("watching {}", watch_path.display());
    if let Some(ready) = ready.take() {
        ready.send(Ok(())).map_err(|_| notify::Error::generic("sync startup stopped"))?;
    }
    let mut last_check = Instant::now();
    while !job.is_cancelled() {
        if last_check.elapsed() >= CANCEL_POLL {
            check_root()?;
            last_check = Instant::now();
        }
        let mut event = match rx.recv_timeout(CANCEL_POLL) {
            Ok(event) => event?,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => return Err(notify::Error::generic("watch channel closed")),
        };
        if event.need_rescan() {
            return Err(notify::Error::generic("watch events were lost; rescan required"));
        }
        // Watchers may return canonical Windows paths with a verbatim prefix.
        // Keep persisted keys in the configuration's namespace, even on delete.
        #[cfg(windows)]
        for path in &mut event.paths {
            if let Some(relative) = crate::util::watcher_relative(path, watch_path) {
                *path = watch_path.join(relative);
            }
        }
        if event.paths.iter().any(|p| p != &root && root.starts_with(p)) {
            return Err(notify::Error::generic("watched root ancestor changed; rescan required"));
        }
        let included = |path: &Path| path.starts_with(&root) && !path.ancestors().any(is_internal_path);
        if event.paths.len() >= 2
            && matches!(event.kind, EventKind::Modify(ModifyKind::Name(RenameMode::Both | RenameMode::Any)))
        {
            match (included(&event.paths[0]), included(&event.paths[1])) {
                (true, false) => event.kind = EventKind::Modify(ModifyKind::Name(RenameMode::From)),
                (false, true) => event.kind = EventKind::Create(notify::event::CreateKind::Any),
                _ => {}
            }
        }
        event.paths.retain(|p| included(p));
        if matches!(event.kind, EventKind::Remove(_)) && !config.reflect_delete {
            for path in &event.paths {
                forget(known, path);
            }
        }
        for action in actions_from_event(event, config) {
            let mut children = Vec::new();
            if matches!(action.act, ActionDetermine::Remove | ActionDetermine::RenameFrom
                | ActionDetermine::RenameFile | ActionDetermine::RenameDir)
            {
                if action.path == root {
                    check_root()?;
                    // An editor's atomic replacement of a single watched file
                    // must not grant permission to remove that root.
                    continue;
                }
                forget(known, &action.path);
            }
            if !matches!(action.act, ActionDetermine::Remove | ActionDetermine::RenameFrom | ActionDetermine::FileReady) {
                let path = action.dest.as_ref().unwrap_or(&action.path);
                if config.reflect_temporary_file || !path.ancestors().any(is_temp_path) {
                    match stamp(path) {
                        Ok(state) if state.0 => {
                            for (child, state) in scan_paths(path, config, job)? {
                                if &child != path {
                                    children.push(create_action(child.clone(), state.0));
                                }
                                known.insert(child, state);
                            }
                        }
                        Ok(state) => { known.insert(path.clone(), state); }
                        Err(err) if matches!(err.kind(), io::ErrorKind::NotFound | io::ErrorKind::InvalidData) => {}
                        Err(err) => return Err(err.into()),
                    }
                }
            }
            sender.send(Ok(Observed { action, children }))
                .map_err(|_| notify::Error::generic("sync controller stopped"))?;
        }
    }
    Ok(())
}

fn forget(known: &mut Known, path: &Path) {
    if known.remove(path).is_some_and(|state| state.0) {
        known.retain(|child, _| !child.starts_with(path));
    }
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
            } else if let Some(path) = event.paths.last() {
                if path.exists() {
                    vec![create_action(path.clone(), path.is_dir())]
                } else if config.reflect_delete {
                    vec![FileAction::new(ActionDetermine::RenameFrom, path.clone())]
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
    fn moved_tree_includes_nested_files_and_empty_directories_but_not_internal_subtrees() {
        let root = std::env::temp_dir().join(format!("handrel-moved-tree-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let root = root.canonicalize().unwrap();
        std::fs::create_dir_all(root.join("project/empty")).unwrap();
        std::fs::write(root.join("project/edited"), "newest contents").unwrap();
        std::fs::create_dir_all(root.join(".handrel-retention/sub")).unwrap();
        std::fs::write(root.join(".handrel-retention/sub/secret"), b"hidden").unwrap();
        std::fs::create_dir_all(root.join("editor.tmp")).unwrap();
        std::fs::write(root.join("editor.tmp/child"), "temporary").unwrap();
        let children = super::tree_actions(&root, &source(true, false), &crate::Job::default()).unwrap();
        assert!(children.iter().any(|item| item.act == ActionDetermine::CreateFile
            && item.path == root.join("project/edited")));
        assert!(children.iter().any(|item| item.act == ActionDetermine::CreateDir
            && item.path == root.join("project/empty")));
        assert!(children.iter().all(|item| item.path.starts_with(root.join("project"))));
        let children = super::tree_actions(&root, &source(true, true), &crate::Job::default()).unwrap();
        assert!(children.iter().any(|item| item.path == root.join("editor.tmp/child")));
        assert!(children.iter().all(|item| !item.path.starts_with(root.join(".handrel-retention"))));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn recovery_replays_current_files_and_respects_delete_and_temp_flags() {
        use std::{collections::BTreeMap, time::SystemTime};
        let gone = PathBuf::from("/handrel-test/gone");
        let present = PathBuf::from("/handrel-test/present");
        let temporary = PathBuf::from("/handrel-test/editor.tmp");
        let unchanged = PathBuf::from("/handrel-test/unchanged");
        let original = (false, 1, SystemTime::UNIX_EPOCH);
        let known = BTreeMap::from([(gone.clone(), original), (present.clone(), original), (unchanged.clone(), original)]);
        let current = BTreeMap::from([(present.clone(), (false, 2, SystemTime::UNIX_EPOCH)),
            (temporary.clone(), original), (unchanged.clone(), original)]);
        let job = crate::Job::default();
        let actions = super::recovery_actions(&known, &current, &source(true, false), &job).unwrap();
        assert!(actions
            .iter()
            .any(|action| action.act == ActionDetermine::Remove && action.path == gone));
        assert!(actions
            .iter()
            .any(|action| action.act == ActionDetermine::CreateFile && action.path == present));
        assert!(!actions.iter().any(|action| action.path == temporary));
        assert!(!actions.iter().any(|action| action.path == unchanged));
        let actions = super::recovery_actions(&known, &current, &source(false, true), &job).unwrap();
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
        let job = crate::Job::default();
        let state = PathState::File(calculate_hash(&path, &job).unwrap());
        let mut synchronized = BTreeMap::from([(path.clone(), state.clone())]);
        let mut action = FileAction {
            act: ActionDetermine::CreateFile,
            path: path.clone(),
            dest: None,
            tracker: None,
        };
        assert!(suppress_initial_action(&action, &mut synchronized, &job));

        std::fs::write(&path, b"concurrent edit").unwrap();
        assert!(!suppress_initial_action(&action, &mut synchronized, &job));
        assert!(synchronized.is_empty());

        std::fs::write(&path, b"original").unwrap();
        synchronized.insert(path.clone(), state.clone());
        action.act = ActionDetermine::Remove;
        assert!(!suppress_initial_action(&action, &mut synchronized, &job));
        action.act = ActionDetermine::CreateFile;
        assert!(!suppress_initial_action(&action, &mut synchronized, &job));

        synchronized.insert(path.clone(), state);
        action.act = ActionDetermine::RenameFile;
        action.path = directory.join("previous-name");
        action.dest = Some(path.clone());
        assert!(!suppress_initial_action(&action, &mut synchronized, &job));
        assert!(synchronized.is_empty());
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        synchronized.insert(path.clone(), PathState::File("not-a-directory".into()));
        action.act = ActionDetermine::CreateDir;
        action.path = path;
        action.dest = None;
        assert!(!suppress_initial_action(&action, &mut synchronized, &job));
        std::fs::remove_dir_all(directory).unwrap();
    }
}

#[cfg(test)]
#[path = "ssh_recovery_test.rs"]
mod ssh_recovery_test;
