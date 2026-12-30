use super::*;
use crate::ssh::{ConnectError, ConnectErrorKind};
use crate::sync_queue::{QueuedAction, Work};
use std::collections::VecDeque;
use std::fs;
use std::sync::MutexGuard;

pub(super) fn lock(queue: &Mutex<ActionQueue>) -> io::Result<MutexGuard<'_, ActionQueue>> {
    queue.lock().map_err(|_| io::Error::other("sync journal mutex poisoned"))
}

pub(super) fn root_id(path: &Path) -> io::Result<(u64, u64)> {
    let path = validate_local_path(path)?;
    let metadata = fs::symlink_metadata(&path).map_err(|err| io::Error::new(err.kind(),
        format!("sync source root unavailable: {}: {err}", path.display())))?;
    crate::platform::validate_file_type(&metadata)?;
    // Saving a watched file atomically can replace its inode. For a watched
    // directory, however, a different inode is not the same monitored tree.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok((metadata.dev(), if metadata.is_dir() { metadata.ino() } else { 0 }))
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        let volume = if metadata.is_dir() {
            crate::platform::filesystem_id(&*crate::storage::open_directory(&path)?)?
        } else {
            crate::platform::filesystem_id(&fs::File::open(&path)?)?
        };
        Ok((volume, if metadata.is_dir() { metadata.creation_time() } else { 0 }))
    }
}

pub(super) fn root_ids(roots: &[PathBuf]) -> io::Result<BTreeMap<PathBuf, (u64, u64)>> {
    roots.iter().map(|path| Ok((path.clone(), root_id(path)?))).collect()
}

pub(crate) fn ensure_roots(roots: &BTreeMap<PathBuf, (u64, u64)>) -> io::Result<()> {
    for (path, expected) in roots {
        if root_id(path)? != *expected {
            return Err(io::Error::other(format!("sync source root was replaced: {}", path.display())));
        }
    }
    Ok(())
}

pub(super) fn connect(remote: &mut RemoteSync) -> io::Result<()> {
    remote.job().check()?;
    let result = remote.connect();
    remote.job().check()?;
    result.map_err(|err| {
        let kind = match err.downcast_ref::<ConnectError>().map(|err| err.kind) {
            Some(ConnectErrorKind::Unavailable) => io::ErrorKind::ConnectionRefused,
            Some(ConnectErrorKind::Authentication | ConnectErrorKind::HostTrust) => io::ErrorKind::PermissionDenied,
            _ => io::ErrorKind::InvalidInput,
        };
        io::Error::new(kind, err.to_string())
    })
}

fn connection_lost(err: &io::Error) -> bool {
    matches!(err.kind(), io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted | io::ErrorKind::NotConnected | io::ErrorKind::TimedOut
        | io::ErrorKind::BrokenPipe | io::ErrorKind::UnexpectedEof | io::ErrorKind::NetworkUnreachable
        | io::ErrorKind::HostUnreachable)
        || err.get_ref().and_then(|error| error.downcast_ref::<ssh2::Error>()).is_some_and(|error| {
            matches!(error.code(), ssh2::ErrorCode::Session(-7 | -9 | -13 | -30 | -37 | -43)
                | ssh2::ErrorCode::SFTP(6 | 7))
        })
}

fn transient(err: &io::Error) -> bool {
    connection_lost(err) || matches!(err.kind(), io::ErrorKind::WouldBlock
        | io::ErrorKind::Interrupted | io::ErrorKind::ResourceBusy | io::ErrorKind::ExecutableFileBusy)
}

fn warning(job: &crate::Job, message: &str) {
    warn!("{message}");
    job.emit(crate::Event::Warning { message });
}

pub(super) fn apply_queue(
    remote: RemoteSync,
    queue: Arc<Mutex<ActionQueue>>,
    wake: mpsc::Receiver<bool>,
) -> io::Result<()> {
    lock(&queue)?.retry_failures()?;
    run(remote, queue, wake)
}

pub(super) fn run(
    mut remote: RemoteSync,
    queue: Arc<Mutex<ActionQueue>>,
    wake: mpsc::Receiver<bool>,
) -> io::Result<()> {
    let mut stopping = false;
    let mut reconnect = !remote.is_connected();
    let mut reconnect_at = Instant::now();
    let mut connection_failures = 0u32;
    let mut heartbeat_at = Instant::now();
    let retention = remote.config().retention.enabled && remote.config().source.reflect_delete;
    let roots = lock(&queue)?.roots().clone();
    let mut recent = VecDeque::new();
    loop {
        remote.job().check()?;
        if let Ok(stop) = wake.try_recv() {
            stopping |= stop;
        }
        let mut wait = CANCEL_POLL;
        if Instant::now() >= reconnect_at {
            let work = lock(&queue)?.next(SystemTime::now())?;
            if let Work::Ready(item) = &work {
                if item.deleting() {
                    ensure_roots(&roots)?;
                    while recent.front().is_some_and(|at: &Instant| at.elapsed() >= Duration::from_secs(60)) {
                        recent.pop_front();
                    }
                    let mut journal = lock(&queue)?;
                    let (count, tracked) = journal.deletion_counts();
                    if !remote.job().mass_delete_approved() && remote.config().retention
                        .mass_delete(count + recent.len(), tracked + recent.len())
                    {
                        let reason = "mass deletion blocked; review sync --status and restart with --approve-mass-delete only if intended";
                        journal.park_deletions(reason)?;
                        drop(journal);
                        warning(remote.job(), reason);
                        continue;
                    }
                }
            }
            let heartbeat = retention && Instant::now() >= heartbeat_at && !stopping;
            if heartbeat {
                ensure_roots(&roots)?;
                heartbeat_at = Instant::now() + remote.config().retention.heartbeat();
            }
            let needs_connection = matches!(work, Work::Ready(_)) || heartbeat;
            let connection = if reconnect && needs_connection {
                connect(&mut remote).map(|()| reconnect = false)
            } else {
                Ok(())
            };
            if connection.is_err() {
                reconnect_at = Instant::now() + Duration::from_secs((1_u64 << connection_failures.min(9)).min(300));
                connection_failures = connection_failures.saturating_add(1);
            } else if needs_connection {
                connection_failures = 0;
            }
            if heartbeat && connection.is_ok() {
                if let Err(err) = crate::retention::heartbeat(&remote, false) {
                    remote.job().check()?;
                    warning(remote.job(), &format!("sync retention heartbeat: {err}"));
                    reconnect = connection_lost(&err);
                }
                heartbeat_at = Instant::now() + remote.config().retention.heartbeat();
                // Re-select and re-authorize the batch after a slow heartbeat.
                continue;
            }
            match work {
                Work::Idle(delay) => {
                    wait = wait.min(delay);
                    if let Err(err) = connection {
                        if !connection_lost(&err) {
                            return Err(err);
                        }
                        warning(remote.job(), &format!("sync retention connection deferred: {err}"));
                    }
                }
                Work::Blocked(item) => {
                    let err = io::Error::other("a required parent, child or move destination failed; inspect sync --status");
                    lock(&queue)?.defer(&item, &err, false)?;
                    remote.job().emit(crate::Event::Deferred { path: &item.action.path, error: &err });
                    continue;
                }
                Work::Ready(item) => {
                    let connecting = connection.is_err();
                    let result = connection.and_then(|()| apply(&remote, &queue, &item));
                    match result {
                        Ok(Outcome::Applied(state)) => {
                            if item.deleting() {
                                recent.push_back(Instant::now());
                            }
                            lock(&queue)?.complete(&item, state)?;
                            remote.job().emit(crate::Event::Applied { path: &item.action.path });
                            continue;
                        }
                        Ok(Outcome::Superseded) => continue,
                        Err(err) => {
                            remote.job().check()?;
                            let retry = transient(&err);
                            lock(&queue)?.defer(&item, &err, retry)?;
                            error!("[SEND] {}: {}: {err}", if retry { "deferred" } else { "parked" }, item.action.path.display());
                            remote.job().emit(crate::Event::Deferred { path: &item.action.path, error: &err });
                            if !retry {
                                warning(remote.job(), &format!("{}: {err}; parked until restart or a new change; inspect sync --status", item.action.path.display()));
                            }
                            if connecting && !retry {
                                return Err(err);
                            }
                            if connection_lost(&err) {
                                reconnect = true;
                                if !connecting {
                                    reconnect_at = Instant::now() + Duration::from_secs(1);
                                }
                            }
                            if !stopping {
                                continue;
                            }
                        }
                    }
                }
            }
        }
        if stopping {
            lock(&queue)?.checkpoint()?;
            return remote.job().check();
        }
        match wake.recv_timeout(wait) {
            Ok(stop) => stopping |= stop,
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => stopping = true,
        }
    }
}

enum Outcome {
    Applied(Option<PathState>),
    Superseded,
}

fn apply(remote: &RemoteSync, queue: &Mutex<ActionQueue>, item: &QueuedAction) -> io::Result<Outcome> {
    let path = &item.action.path;
    let tracked = {
        let journal = lock(queue)?;
        if !journal.contains(item) {
            return Ok(Outcome::Superseded);
        }
        journal.tracked(path).cloned()
    };
    if item.deleting() {
        if !remote.config().source.reflect_delete {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "deletion reflection is disabled"));
        }
        let expected = tracked.ok_or_else(|| io::Error::other("refusing untracked sync removal"))?;
        if let Some(destination) = &item.after {
            if lock(queue)?.tracked(destination).is_none() || !validate_local_path(destination)?.try_exists()? {
                return Err(io::Error::other("move destination is not synchronized; original retained"));
            }
        }
        if validate_local_path(path)?.try_exists()? {
            let mut journal = lock(queue)?;
            if journal.contains(item) {
                journal.push(FileAction::new(ActionDetermine::ModifyFile, path.clone()), SystemTime::now())?;
            }
            return Ok(Outcome::Superseded);
        }
        match remote.path_state(path)? {
            None => return Ok(Outcome::Applied(None)),
            Some(actual) if actual == expected => {}
            Some(_) => return Err(conflict(path)),
        }
        // The remote hashes may have taken minutes. Re-authorize at the
        // final move/unlink boundary without blocking concurrent enqueues.
        crate::retention::quarantine_sync(remote, path, &expected, || {
            let journal = lock(queue)?;
            ensure_roots(journal.roots())?;
            if !journal.removal_current(item) {
                return Err(io::Error::new(io::ErrorKind::WouldBlock, "newer sync action supersedes removal"));
            }
            let (count, tracked) = journal.deletion_counts();
            if !remote.job().mass_delete_approved() && remote.config().retention.mass_delete(count, tracked) {
                return Err(io::Error::new(io::ErrorKind::WouldBlock, "recheck mass deletion authorization"));
            }
            Ok(())
        })?;
        return Ok(Outcome::Applied(None));
    }
    if let Some(dest) = &item.action.dest {
        // Upgrade a pre-tracking rename as a verified upload only. Older
        // clients supplied no ownership proof for the original name.
        let mut uploads = vec![FileAction::new(ActionDetermine::CreateFile, dest.clone())];
        if dest.is_dir() {
            uploads.extend(tree_actions(dest, &remote.config().source, remote.job())?);
        }
        let mut journal = lock(queue)?;
        if journal.contains(item) {
            journal.enqueue(uploads, SystemTime::now(), None)?;
            journal.complete(item, None)?;
        }
        return Ok(Outcome::Superseded);
    }
    let Some(local) = stable_state(path, remote.job())? else {
        return Ok(Outcome::Applied(None));
    };
    let current = remote.path_state(path)?;
    if current.as_ref() == Some(&local) {
        return Ok(Outcome::Applied(Some(local)));
    }
    if current.is_some() && current != tracked {
        return Err(conflict(path));
    }
    if !lock(queue)?.contains(item) {
        return Ok(Outcome::Superseded);
    }
    match (&local, &current) {
        (PathState::Directory, None) => remote.create_remote_dir(path)?,
        (PathState::File(hash), None | Some(PathState::File(_))) => {
            remote.upload_file_verified(path, hash, current.as_ref())?;
        }
        _ => return Err(conflict(path)),
    }
    Ok(Outcome::Applied(Some(local)))
}

fn conflict(path: &Path) -> io::Error {
    io::Error::new(io::ErrorKind::AlreadyExists, format!(
        "remote path is untracked, changed independently or has another type: {}; review with sync --all", path.display()))
}

fn stable_state(path: &Path, job: &crate::Job) -> io::Result<Option<PathState>> {
    let path = validate_local_path(path)?;
    let before = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    crate::platform::validate_file_type(&before)?;
    if before.is_dir() {
        return Ok(Some(PathState::Directory));
    }
    let modified = before.modified()?;
    // Events have already debounced in the journal. For a newly rewritten
    // file (including restored work) also require a stable metadata interval.
    if modified.elapsed().is_ok_and(|age| age < Duration::from_millis(80)) {
        thread::sleep(Duration::from_millis(80));
    }
    job.check()?;
    let hash = calculate_hash(&path, job).map_err(|err| {
        if crate::handoff::error_code(&err) == 4 {
            io::Error::new(io::ErrorKind::WouldBlock, err)
        } else {
            err
        }
    })?;
    let after = fs::symlink_metadata(validate_local_path(&path)?)?;
    if !after.is_file() || before.len() != after.len() || modified != after.modified()? {
        return Err(io::Error::new(io::ErrorKind::WouldBlock, "source changed while preparing verified upload"));
    }
    Ok(Some(PathState::File(hash)))
}
