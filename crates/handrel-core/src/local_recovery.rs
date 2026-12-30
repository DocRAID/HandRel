#[cfg(not(windows))]
use crate::platform::sync_directory;
use crate::util::{calculate_hash, copy_interruptibly};
use crate::{storage, Event, Job, RetentionConfig};
use chrono::Local;
use log::{info, trace, warn};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use std::{fs, io};
use unicode_normalization::UnicodeNormalization;

mod metadata;
mod restore;
mod rotation;

use metadata::Attributes;

const MANIFEST_NAME: &str = ".handrel-manifest.json";
const PREFIX: &str = ".handrel-generation-";
const COMPLETE: &str = ".handrel-complete";
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

#[derive(Default, Serialize, Deserialize, PartialEq)]
struct Manifest {
    files: Vec<ManifestFile>,
    directories: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    generation: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    snapshot: Option<Snapshot>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    directory_metadata: BTreeMap<PathBuf, Attributes>,
}

#[derive(Serialize, Deserialize, PartialEq)]
struct Snapshot {
    id: String,
    scope: String,
    completed_at: SystemTime,
}

#[derive(Default, Serialize, Deserialize, PartialEq)]
struct ManifestFile {
    path: PathBuf,
    hash: String,
    #[serde(default)]
    size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    metadata: Option<Attributes>,
}

impl Manifest {
    fn total_bytes(&self) -> io::Result<u64> {
        self.files.iter().try_fold(0u64, |sum, file| {
            sum.checked_add(file.size).ok_or_else(|| invalid("backup size overflow"))
        })
    }
}

fn unique_id() -> io::Result<String> {
    Ok(format!("{}-{}-{}", SystemTime::now().duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?.as_nanos(), std::process::id(),
        NEXT_TEMP.fetch_add(1, Ordering::Relaxed)))
}

pub fn perform_backup(
    source: PathBuf,
    targets: Vec<PathBuf>,
    thread_limit: Option<usize>,
    job: &Job,
) -> io::Result<()> {
    perform_backup_with_retention(source, targets, thread_limit, &RetentionConfig::disabled(), job)
}

pub fn perform_backup_with_retention(
    source: PathBuf,
    targets: Vec<PathBuf>,
    thread_limit: Option<usize>,
    retention: &RetentionConfig,
    job: &Job,
) -> io::Result<()> {
    if retention.enabled { retention.validate()?; }
    let timer = Instant::now();
    job.check()?;
    job.emit(Event::Scanning);
    job.check()?;
    if targets.is_empty() {
        return Err(invalid("at least one backup target is required"));
    }
    let source = checked_root(&source)?;
    let mut targets = targets;
    for target in &mut targets {
        job.check()?;
        *target = checked_root(target)?;
    }
    for (index, target) in targets.iter().enumerate() {
        reject_overlap(&source, target)?;
        for previous in &targets[..index] {
            job.check()?;
            reject_overlap(previous, target)?;
        }
    }

    let mut manifest = collect_file_jobs(&source, job)?;
    validate_manifest(&manifest, false, job)?;
    let source_root = if source.is_file() {
        source.parent().ok_or_else(|| invalid("source file has no parent"))?
    } else {
        source.as_path()
    };
    let scope = rotation::scope(&source, source_root)?;
    // Hold the lock across rotation, staging and selector publication. Use a
    // permanent lock name: unlinking it while someone else opens it would split
    // the lock into two distinct files. Locks release automatically on exit.
    let mut locks = Vec::with_capacity(targets.len());
    let mut previous = Vec::with_capacity(targets.len());
    for target in &targets {
        job.check()?;
        check_destination(target, true)?;
        crate::platform::create_dir_all(target)?;
        let parent = storage::open_directory(target)?;
        let mut options = cap_std::fs::OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let lock = storage::open_file_nofollow(&parent, ".handrel-backup.lock".as_ref(), &options)?.into_std();
        lock.try_lock().map_err(|error| io::Error::other(format!("cannot lock backup {}: {error}", target.display())))?;
        locks.push(lock);
        previous.push(root_digest(target, job)?);
    }
    manifest.files.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    manifest.directories.sort_unstable();
    if retention.enabled {
        let incoming = manifest.total_bytes()?.checked_add(
            // Both the inner manifest and the root selector are full copies.
            (serde_json::to_vec(&manifest).map_err(io::Error::other)?.len() as u64
                + manifest.files.len() as u64 * 64 + 512) * 2,
        ).ok_or_else(|| invalid("backup size overflow"))?;
        rotation::rotate(&targets, &source, &scope, incoming, retention, job)?;
    }
    let mut staged = StagedBackups::create(&targets, job)?;
    staged.manifest = manifest;
    let manifest = &mut staged.manifest;
    prepare_target_dirs(manifest, &staged.paths, job)?;

    let total = manifest.files.len();
    let pool_size = resolve_pool_size(thread_limit, total).min(total);
    info!("backup thread pool size: {pool_size} (files: {total})");
    let jobs = Mutex::new(manifest.files.iter_mut());
    let targets_ref = staged.paths.as_slice();
    std::thread::scope(|scope| {
        // Workers own distinct manifest entries; report completions in order as they arrive.
        let (tx, rx) = mpsc::sync_channel(pool_size);
        for _ in 0..pool_size {
            job.check()?;
            let tx = tx.clone();
            let jobs = &jobs;
            scope.spawn(move || {
                while !job.is_cancelled() {
                    let Some(file) = jobs.lock().unwrap().next() else {
                        break;
                    };
                    let result = match backup_prepared_file(file, source_root, targets_ref, job) {
                        Ok(hash) => {
                            file.hash = hash;
                            Ok(file.path.as_path())
                        }
                        Err(err) => Err(err),
                    };
                    if tx.send(result).is_err() {
                        break;
                    }
                }
            });
        }
        drop(tx);

        let mut first_err = None;
        let mut completed = 0;
        for result in rx {
            job.check()?;
            match result {
                Ok(path) => {
                    completed += 1;
                    job.emit(Event::Progress { path, completed, total });
                }
                Err(err) => {
                    warn!("Cannot backup: {err}");
                    first_err.get_or_insert(err);
                }
            }
        }
        job.check()?;
        first_err.map_or(Ok(()), Err)
    })?;

    verify_source(source_root, manifest, job)?;
    manifest.snapshot = Some(Snapshot {
        id: staged.id.clone(),
        scope: scope.clone(),
        completed_at: SystemTime::now(),
    });
    let mut bytes = serde_json::to_vec(manifest).map_err(io::Error::other)?;
    let digest = Sha256::digest(&bytes);
    for generation in &staged.paths {
        job.check()?;
        write_manifest(generation, &bytes)?;
        #[cfg(not(windows))]
        {
            for directory in manifest.directories.iter().rev() {
                job.check()?;
                sync_directory(&generation.join(directory))?;
            }
            sync_directory(generation)?;
        }
    }
    #[cfg(not(windows))]
    for target in &targets {
        job.check()?;
        sync_directory(target)?;
    }
    // A published root may reference a generation even if its durability sync fails.
    // From here on retain the generations and finish publishing all roots without cancellation.
    job.check()?;
    staged.complete = true;
    manifest.generation = Some(format!("{PREFIX}{}", staged.id).into());
    bytes.clear();
    serde_json::to_writer(&mut bytes, manifest).map_err(io::Error::other)?;
    let mut failures = Vec::new();
    let publish_job = Job::default();
    for ((target, generation), prior) in targets.iter().zip(&staged.paths).zip(previous) {
        let publish = || -> io::Result<()> {
            if root_digest(target, &publish_job)? != prior {
                return Err(invalid("backup selector changed during staging"));
            }
            write_manifest(target, &bytes)?;
            // Only a published, durable root makes the generation eligible for rotation.
            let seal = rotation::receipt(target, &digest)?;
            storage::write_bytes(&generation.join(COMPLETE), seal.as_bytes())
                .map_err(|error| io::Error::other(format!("published but not sealed: {error}")))
        };
        if let Err(error) = publish() {
            job.emit(Event::Deferred { path: generation, error: &error });
            failures.push(format!("{}: {error}", generation.display()));
        } else {
            info!("백업 세대: {}", generation.display());
            job.emit(Event::Applied { path: generation });
        }
    }
    if !failures.is_empty() {
        return Err(io::Error::other(format!(
            "backup {}: published and sealed {}/{} targets; verified generations retained for direct restore: {}",
            staged.id, targets.len() - failures.len(), targets.len(), failures.join("; ")
        )));
    }
    if retention.enabled && !job.is_cancelled() {
        if let Err(error) = rotation::rotate(&targets, &source, &scope, 0, retention, job) {
            job.emit(Event::Warning { message: &format!("Backup published; cleanup incomplete: {error}") });
        }
    }
    info!(
        "백업 완료: {} files, {}",
        manifest.files.len(),
        Local::now()
    );
    trace!("Backup elapse : {:.2?}", timer.elapsed());
    Ok(())
}

fn resolve_pool_size(thread_limit: Option<usize>, work_count: usize) -> usize {
    let configured = thread_limit.filter(|&n| n > 0).unwrap_or_else(|| {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
    });
    configured.min(work_count.max(1)).max(1)
}

fn collect_file_jobs(root: &Path, job: &Job) -> io::Result<Manifest> {
    let mut manifest = Manifest::default();
    let mut pending = vec![PathBuf::new()];
    while let Some(path) = pending.pop() {
        job.check()?;
        let source = root.join(&path);
        let metadata = fs::symlink_metadata(if path.as_os_str().is_empty() { root } else { &source })?;
        crate::platform::validate_file_type(&metadata)?;
        let attributes = Attributes::capture(&metadata)?;
        if metadata.is_dir() {
            for entry in fs::read_dir(&source)? {
                job.check()?;
                let name = entry?.file_name();
                let relative = path.join(name);
                // New manifests use portable separators, including on Windows.
                #[cfg(windows)]
                let relative = PathBuf::from(relative.to_str().ok_or_else(|| invalid("non-UTF8 path"))?.replace('\\', "/"));
                pending.push(relative);
            }
            if !path.as_os_str().is_empty() {
                manifest.directories.push(path.clone());
            }
            manifest.directory_metadata.insert(path, attributes);
        } else {
            let path = if path.as_os_str().is_empty() {
                root.file_name().ok_or_else(|| invalid("source file has no basename"))?.into()
            } else {
                path
            };
            manifest.files.push(ManifestFile {
                path, size: metadata.len(), metadata: Some(attributes), ..Default::default()
            });
        }
    }
    Ok(manifest)
}

fn verify_source(root: &Path, manifest: &Manifest, job: &Job) -> io::Result<()> {
    for (path, expected) in manifest.directory_metadata.iter()
        .chain(manifest.files.iter().filter_map(|f| f.metadata.as_ref().map(|meta| (&f.path, meta))))
    {
        job.check()?;
        let metadata = fs::symlink_metadata(root.join(path))?;
        crate::platform::validate_file_type(&metadata)?;
        if Attributes::capture(&metadata)? != *expected {
            return Err(invalid(format!("source changed during backup: {}", path.display())));
        }
    }
    Ok(())
}

fn prepare_target_dirs(manifest: &Manifest, targets: &[PathBuf], job: &Job) -> io::Result<()> {
    for target in targets {
        job.check()?;
        crate::platform::create_dir_all(target)?;
        for directory in &manifest.directories {
            job.check()?;
            crate::platform::create_dir_all(&target.join(directory))?;
        }
    }
    Ok(())
}

fn backup_prepared_file(
    file: &ManifestFile,
    source_root: &Path,
    targets: &[PathBuf],
    job: &Job,
) -> io::Result<String> {
    job.check()?;
    let source = source_root.join(&file.path);
    checked_root(&source)?;
    let hash = calculate_hash(&source, job)?;
    for target in targets {
        let destination = target.join(&file.path);
        if let Err(error) = atomic_copy(&source, &destination, &hash, &file.path, CopyMode::Backup, job) {
            job.check()?;
            return Err(io::Error::new(error.kind(), format!(
                "backup staging failed at {}: {error}; selectors unchanged", destination.display()
            )));
        }
    }
    trace!("{:?} => {}", file.path, hash);
    Ok(hash)
}

fn create_stage(path: &Path) -> io::Result<()> {
    crate::platform::create_dir(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let directory = fs::File::options().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW).open(path)?;
        directory.set_permissions(fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

struct StagedBackups {
    id: String,
    paths: Vec<PathBuf>,
    manifest: Manifest,
    complete: bool,
}

impl StagedBackups {
    fn create(targets: &[PathBuf], job: &Job) -> io::Result<Self> {
        let mut staged = Self {
            id: unique_id()?,
            paths: Vec::with_capacity(targets.len()),
            manifest: Manifest::default(),
            complete: false,
        };
        for target in targets {
            job.check()?;
            crate::platform::create_dir_all(target)?;
            let generation = target.join(format!("{PREFIX}{}", staged.id));
            create_stage(&generation)?;
            staged.paths.push(generation);
        }
        Ok(staged)
    }
}

impl Drop for StagedBackups {
    fn drop(&mut self) {
        if !self.complete {
            for path in &self.paths {
                discard_stage(path, &self.manifest, true);
            }
        }
    }
}

// Staging roots are exclusively created by this process. Never recursively erase
// other entries that someone may have placed alongside our own work.
fn discard_stage(root: &Path, manifest: &Manifest, backup: bool) {
    for file in &manifest.files {
        let path = root.join(&file.path);
        if checked_root(&path).is_ok() {
            drop(TemporaryFile { path, published: false });
        }
    }
    if backup {
        let _ = fs::remove_file(root.join(MANIFEST_NAME));
    }
    for directory in manifest.directories.iter().rev() {
        let path = root.join(directory);
        if checked_root(&path).is_ok() { let _ = fs::remove_dir(path); }
    }
    if let Err(error) = fs::remove_dir(root) {
        warn!("Could not remove staging directory {}: {error}", root.display());
    }
}

fn read_regular(path: &Path) -> io::Result<Vec<u8>> {
    let parent = storage::open_directory(path.parent().ok_or_else(|| invalid("missing parent"))?)?;
    let name = path.file_name().ok_or_else(|| invalid("missing filename"))?;
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true);
    let mut file = storage::open_file_nofollow(&parent, name, &options)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn root_digest(target: &Path, job: &Job) -> io::Result<Option<[u8; 32]>> {
    let bytes = match read_regular(&target.join(MANIFEST_NAME)) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let manifest: Manifest = serde_json::from_slice(&bytes).map_err(|error|
        invalid(format!("refusing to overwrite unrecognized manifest in {}: {error}", target.display())))?;
    validate_manifest(&manifest, true, job)?;
    if manifest.snapshot.is_some() && manifest.generation.is_none() {
        return Err(invalid("a backup generation cannot be used as a backup target"));
    }
    Ok(Some(Sha256::digest(bytes).into()))
}

fn write_manifest(root: &Path, bytes: &[u8]) -> io::Result<()> {
    let destination = root.join(MANIFEST_NAME);
    check_destination(&destination, false)?;
    crate::storage::write_bytes(&destination, bytes).map_err(Into::into)
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

// shortcut: path checks assume no untrusted concurrent writer; use directory handles and no-follow opens if that changes.
fn checked_root(path: &Path) -> io::Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut normalized = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::Prefix(prefix) => {
                normalized.push(prefix.as_os_str());
                // A drive prefix alone is not a directory; check it with its root separator.
                continue;
            }
            Component::CurDir => continue,
            Component::ParentDir => {
                normalized.pop();
                continue;
            }
            _ => normalized.push(component.as_os_str()),
        }
        match fs::symlink_metadata(&normalized) {
            Ok(metadata) => crate::platform::validate_file_type(&metadata)?,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    let mut ancestor = normalized.as_path();
    let mut missing = Vec::new();
    loop {
        match fs::canonicalize(ancestor) {
            Ok(mut resolved) => {
                for name in missing.iter().rev() {
                    resolved.push(name);
                }
                return Ok(resolved);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                missing.push(
                    ancestor
                        .file_name()
                        .ok_or_else(|| invalid("path has no existing ancestor"))?
                        .to_owned(),
                );
                ancestor = ancestor
                    .parent()
                    .ok_or_else(|| invalid("path has no existing ancestor"))?;
            }
            Err(err) => return Err(err),
        }
    }
}

fn alias_key(text: &str) -> String {
    text.nfkc().flat_map(char::to_uppercase).collect()
}

fn reject_overlap(left: &Path, right: &Path) -> io::Result<()> {
    // Also handle two not-yet-created paths on a case-insensitive volume.
    if left.components().zip(right.components()).all(|(a, b)| {
        a == b || matches!((a.as_os_str().to_str(), b.as_os_str().to_str()),
            (Some(a), Some(b)) if alias_key(a) == alias_key(b))
    }) {
        return Err(invalid(format!(
            "backup/restore paths must not overlap: {} and {}",
            left.display(),
            right.display()
        )));
    }
    Ok(())
}

fn validate_manifest(manifest: &Manifest, require_hashes: bool, job: &Job) -> io::Result<()> {
    if let Some(generation) = &manifest.generation {
        storage::validate_component(generation.as_os_str())
            .map_err(|_| invalid("invalid backup generation path"))?;
        if !generation.to_str().is_some_and(|name| name.starts_with(PREFIX)) {
            return Err(invalid("invalid backup generation name"));
        }
    }
    if let Some(snapshot) = &manifest.snapshot {
        if snapshot.id.is_empty() || !snapshot.id.bytes().all(|c| c.is_ascii_digit() || c == b'-')
            || manifest.generation.as_ref().is_some_and(|name|
                name.to_str().and_then(|s| s.strip_prefix(PREFIX)) != Some(snapshot.id.as_str()))
        {
            return Err(invalid("generation does not match backup manifest"));
        }
    }
    let mut aliases = HashMap::<String, &Path>::new();
    let mut paths = HashSet::new();
    let mut files = HashSet::new();
    let mut reserved = vec![alias_key(MANIFEST_NAME)];
    if !require_hashes || manifest.snapshot.is_some() {
        reserved.extend([alias_key(COMPLETE), alias_key(".handrel-complete.tmp"), alias_key(".handrel-manifest.tmp")]);
    }
    for (path, file) in manifest.directories.iter().map(|path| (path, None))
        .chain(manifest.files.iter().map(|file| (&file.path, Some(file))))
    {
        job.check()?;
        let text = path.to_str().ok_or_else(|| invalid("non-UTF8 manifest path"))?;
        if text.split(['/', '\\']).any(|part| matches!(part, "" | "." | ".."))
            || !paths.insert(path.as_path())
        {
            return Err(invalid(format!("invalid or duplicate manifest path: {}", path.display())));
        }
        for part in path.components() {
            let Component::Normal(name) = part else { return Err(invalid("unsafe manifest path")); };
            let text = name.to_str().ok_or_else(|| invalid("non-UTF8 manifest path"))?;
            storage::validate_component(name).map_err(|_| invalid("invalid manifest path component"))?;
            if text.contains(['\\', ':']) || text.ends_with(['.', ' ']) {
                return Err(invalid("non-portable manifest path"));
            }
        }
        for parent in path.ancestors().take_while(|p| !p.as_os_str().is_empty()) {
            let key = alias_key(parent.to_str().unwrap()).replace('\\', "/");
            if reserved.contains(&key) {
                return Err(invalid(format!("reserved manifest path: {}", path.display())));
            }
            if let Some(previous) = aliases.insert(key, parent) {
                if previous != parent {
                    return Err(invalid(format!("aliased manifest path: {}", path.display())));
                }
                // This exact parent and all its ancestors were already checked.
                break;
            }
        }
        if let Some(file) = file {
            files.insert(path.as_path());
            if require_hashes && (file.hash.len() != 64 || !file.hash.bytes().all(|byte| byte.is_ascii_hexdigit())) {
                return Err(invalid(format!("invalid SHA256 for {}", path.display())));
            }
            if let Some(attributes) = &file.metadata { attributes.modified()?; }
        }
    }
    for path in paths.iter().copied() {
        job.check()?;
        if path.ancestors().skip(1).any(|parent| files.contains(parent)) {
            return Err(invalid(format!("file/directory collision: {}", path.display())));
        }
        if manifest.snapshot.is_some() && path.parent().is_some_and(|parent|
            !parent.as_os_str().is_empty() && !paths.contains(parent))
        {
            return Err(invalid("missing parent directory in backup manifest"));
        }
    }
    for (path, attributes) in &manifest.directory_metadata {
        if !path.as_os_str().is_empty() && (!paths.contains(path.as_path()) || files.contains(path.as_path())) {
            return Err(invalid("unmatched directory metadata"));
        }
        attributes.modified()?;
    }
    Ok(())
}

fn check_destination(path: &Path, directory: bool) -> io::Result<()> {
    checked_root(path)?;
    match fs::metadata(path) {
        Ok(metadata) if (directory && metadata.is_dir()) || (!directory && metadata.is_file()) => {
            Ok(())
        }
        Ok(_) => Err(invalid(format!("unexpected file type: {}", path.display()))),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn validate_destinations(root: &Path, manifest: &Manifest, job: &Job) -> io::Result<()> {
    job.check()?;
    check_destination(root, true)?;
    for directory in &manifest.directories {
        job.check()?;
        check_destination(&root.join(directory), true)?;
    }
    for file in &manifest.files {
        job.check()?;
        check_destination(&root.join(&file.path), false)?;
    }
    Ok(())
}

struct TemporaryFile {
    path: PathBuf,
    published: bool,
}

impl TemporaryFile {
    fn create(destination: &Path, job: &Job) -> io::Result<(Self, fs::File)> {
        let parent = destination
            .parent()
            .ok_or_else(|| invalid("destination has no parent"))?;
        loop {
            job.check()?;
            let path = parent.join(format!(
                ".handrel-{}-{}.tmp",
                std::process::id(),
                NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
            ));
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            match options.open(&path) {
                Ok(file) => return Ok((Self { path, published: false }, file)),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
    }

    fn publish(mut self, destination: &Path) -> io::Result<()> {
        // All copy destinations are inside a newly created staging tree.
        let parent = storage::open_directory(destination.parent().unwrap())?;
        let result = storage::publish_new_entry(
            &parent, self.path.file_name().unwrap(), &parent, destination.file_name().unwrap(),
        );
        self.published = !matches!(result, Err(crate::storage::PublishError::NotPublished(_)));
        result.map_err(Into::into)
    }
}

impl Drop for TemporaryFile {
    fn drop(&mut self) {
        if self.published {
            return;
        }
        let Err(err) = fs::remove_file(&self.path) else {
            return;
        };
        if err.kind() == io::ErrorKind::NotFound {
            return;
        }
        // Cancellation during verification can leave a copy with the source's read-only bit.
        #[cfg(windows)]
        if err.kind() == io::ErrorKind::PermissionDenied {
            if let Ok(metadata) = fs::symlink_metadata(&self.path) {
                let mut permissions = metadata.permissions();
                if metadata.is_file()
                    && permissions.readonly()
                    && crate::platform::validate_file_type(&metadata).is_ok()
                {
                    permissions.set_readonly(false);
                    if fs::set_permissions(&self.path, permissions)
                        .and_then(|()| fs::remove_file(&self.path))
                        .is_ok()
                    {
                        return;
                    }
                }
            }
        }
        warn!("Cannot remove temporary file {}: {err}", self.path.display());
    }
}

enum CopyMode<'a> {
    Backup,
    Restore(Option<&'a Attributes>),
}

fn atomic_copy(
    source: &Path,
    destination: &Path,
    hash: &str,
    relative_path: &Path,
    mode: CopyMode<'_>,
    job: &Job,
) -> io::Result<()> {
    job.check()?;
    checked_root(source)?;
    check_destination(destination, false)?;
    let directory = storage::open_directory(source.parent().ok_or_else(|| invalid("missing source parent"))?)?;
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true);
    let mut source_file = storage::open_file_nofollow(
        &directory, source.file_name().ok_or_else(|| invalid("missing source filename"))?, &options,
    )?.into_std();
    let (temporary, mut file) = TemporaryFile::create(destination, job)?;
    copy_interruptibly(&mut source_file, &mut file, job, Some(relative_path))?;
    job.check()?;
    if calculate_hash(&temporary.path, job)? != hash {
        return Err(invalid(format!(
            "SHA256 mismatch copying {}",
            source.display()
        )));
    }
    // Keep archive payloads private and writable for safe rotation. Restoration
    // uses the original attributes, not the backup volume's permission model.
    match mode {
        CopyMode::Backup => file.set_modified(source_file.metadata()?.modified()?)?,
        CopyMode::Restore(Some(attributes)) => attributes.apply(&file, false)?,
        CopyMode::Restore(None) => Attributes::capture(&source_file.metadata()?)?.apply(&file, false)?,
    }
    file.sync_all()?;
    drop(file);
    check_destination(destination, false)?;
    job.check()?;
    temporary.publish(destination)
}

pub fn perform_restore(backup_path: PathBuf, restore_to: PathBuf, job: &Job) -> io::Result<()> {
    job.check()?;
    job.emit(Event::Scanning);
    job.check()?;
    let backup_path = checked_root(&backup_path)?;
    let restore_to = checked_root(&restore_to)?;
    reject_overlap(&backup_path, &restore_to)?;
    let manifest_path = backup_path.join(MANIFEST_NAME);
    let bytes = read_regular(&manifest_path).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            invalid("backup manifest is missing; legacy backups without SHA256 manifests cannot be restored")
        } else {
            err
        }
    })?;
    job.check()?;
    let mut manifest: Manifest = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
    drop(bytes);
    validate_manifest(&manifest, true, job)?;
    let backup_path = if let Some(generation) = manifest.generation.take() {
        let root = checked_root(&backup_path.join(generation))?;
        if manifest.snapshot.is_some() {
            let inner: Manifest = serde_json::from_slice(&read_regular(&root.join(MANIFEST_NAME))?)
                .map_err(io::Error::other)?;
            if inner != manifest { return Err(invalid("backup selector and generation disagree")); }
        }
        root
    } else {
        backup_path
    };
    // Flat manifests may omit explicit file parents. Include those directories
    // in merge, rollback and empty staging cleanup too.
    if manifest.snapshot.is_none() {
        let mut parents = HashSet::new();
        for path in manifest.files.iter().map(|f| &f.path).chain(&manifest.directories) {
            for ancestor in path.ancestors().skip(1).take_while(|p| !p.as_os_str().is_empty()) {
                parents.insert(ancestor.to_owned());
            }
        }
        manifest.directories.extend(parents);
    }
    manifest.directories.sort_unstable();
    manifest.directories.dedup();
    validate_destinations(&backup_path, &manifest, job)?;
    validate_destinations(&restore_to, &manifest, job)?;
    for directory in &manifest.directories {
        job.check()?;
        if !fs::metadata(backup_path.join(directory))?.is_dir() {
            return Err(invalid(format!(
                "missing backup directory: {}",
                directory.display()
            )));
        }
    }
    restore::restore(&backup_path, &restore_to, &manifest, job)?;
    info!("복원 완료: {}", Local::now());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            loop {
                let path = std::env::temp_dir().join(format!(
                    "handrel-recovery-{}-{}",
                    std::process::id(),
                    NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
                ));
                match fs::create_dir(&path) {
                    Ok(()) => return Self(fs::canonicalize(path).expect("canonicalize fixture directory")),
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(err) => panic!("create fixture: {err}"),
                }
            }
        }

        fn path(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn selected(target: &Path) -> PathBuf {
        let manifest: Manifest = serde_json::from_slice(&fs::read(target.join(MANIFEST_NAME)).unwrap()).unwrap();
        target.join(manifest.generation.unwrap())
    }

    fn immediate_rotation(keep_last: usize) -> RetentionConfig {
        RetentionConfig {
            enabled: true,
            policy: crate::RetentionPolicy::Time,
            retention_time: "0s".into(),
            keep_last,
            ..Default::default()
        }
    }

    #[test]
    fn only_verified_completed_generations_rotate() {
        let fixture = Fixture::new();
        let source = fixture.path("source");
        let target = fixture.path("target");
        fs::create_dir_all(source.join("nested/empty")).unwrap();
        fs::write(source.join("nested/file"), "contents").unwrap();
        let job = Job::default();
        let backup = || {
            perform_backup(source.clone(), vec![target.clone()], Some(1), &job).unwrap();
            selected(&target)
        };
        let modified = backup();
        fs::write(modified.join("nested/file"), "tampered").unwrap();
        let extra = backup();
        fs::write(extra.join("nested/empty/.personal"), "hidden").unwrap();
        let incomplete = backup();
        fs::remove_file(incomplete.join(COMPLETE)).unwrap();
        let valid = backup();
        let previous = backup();
        assert!(valid.exists(), "the unconfigured API must not rotate backups");
        perform_backup_with_retention(
            source.clone(), vec![target.clone()], Some(1), &immediate_rotation(2), &job,
        ).unwrap();
        assert!(!valid.exists());
        assert!(previous.is_dir());
        let current = selected(&target);
        assert_ne!(previous, current);
        assert!(current.is_dir());
        assert_eq!(fs::read(modified.join("nested/file")).unwrap(), b"tampered");
        assert_eq!(fs::read(extra.join("nested/empty/.personal")).unwrap(), b"hidden");
        assert!(incomplete.join("nested/file").is_file());
    }

    #[cfg(windows)]
    #[test]
    fn generation_with_alternate_data_stream_is_preserved() {
        let fixture = Fixture::new();
        let source = fixture.path("file");
        let target = fixture.path("backup");
        let job = Job::default();
        fs::write(&source, "contents").unwrap();
        perform_backup(source.clone(), vec![target.clone()], None, &job).unwrap();
        let previous = selected(&target);
        let stream = previous.join("file:personal");
        match fs::write(&stream, "hidden") {
            Ok(()) => {}
            Err(error) if matches!(error.raw_os_error(), Some(87 | 123)) => return, // Non-NTFS volume.
            Err(error) => panic!("write alternate data stream: {error}"),
        }
        perform_backup_with_retention(source, vec![target], None, &immediate_rotation(1), &job).unwrap();
        assert_eq!(fs::read(stream).unwrap(), b"hidden");
    }

    #[test]
    fn rotation_does_not_adopt_other_sources() {
        let fixture = Fixture::new();
        let target = fixture.path("target");
        let first = fixture.path("first");
        let second = fixture.path("second");
        let job = Job::default();
        fs::write(&first, "one").unwrap();
        fs::write(&second, "two").unwrap();
        perform_backup(first, vec![target.clone()], None, &job).unwrap();
        let foreign = selected(&target);
        for _ in 0..2 {
            perform_backup_with_retention(second.clone(), vec![target.clone()], None, &immediate_rotation(1), &job).unwrap();
        }
        assert_eq!(fs::read(foreign.join("first")).unwrap(), b"one");
    }

    #[test]
    fn file_and_empty_directory_times_roundtrip_from_manifest() {
        let fixture = Fixture::new();
        let source = fixture.path("source");
        let target = fixture.path("target");
        let output = fixture.path("output");
        fs::create_dir_all(source.join("empty")).unwrap();
        fs::write(source.join("script"), "file").unwrap();
        let stamp = UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
        fs::File::options().write(true).open(source.join("script")).unwrap().set_modified(stamp).unwrap();
        let job = Job::default();
        perform_backup(source.clone(), vec![target.clone()], None, &job).unwrap();
        fs::File::options().write(true).open(selected(&target).join("script")).unwrap()
            .set_modified(stamp + std::time::Duration::from_secs(100)).unwrap();
        perform_restore(target, output.clone(), &job).unwrap();
        for name in ["", "empty", "script"] {
            assert_eq!(fs::metadata(source.join(name)).unwrap().modified().unwrap(),
                fs::metadata(output.join(name)).unwrap().modified().unwrap(), "{name}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_permissions_omit_privileged_bits_and_keep_executability() {
        use std::os::unix::fs::PermissionsExt;
        let fixture = Fixture::new();
        let source = fixture.path("source");
        let target = fixture.path("target");
        let output = fixture.path("output");
        fs::create_dir_all(source.join("private")).unwrap();
        fs::write(source.join("private/run"), "script").unwrap();
        fs::set_permissions(source.join("private"), fs::Permissions::from_mode(0o750)).unwrap();
        fs::set_permissions(source.join("private/run"), fs::Permissions::from_mode(0o6751)).unwrap();
        let job = Job::default();
        perform_backup(source, vec![target.clone()], None, &job).unwrap();
        perform_restore(target, output.clone(), &job).unwrap();
        assert_eq!(fs::metadata(output.join("private")).unwrap().permissions().mode() & 0o7777, 0o750);
        assert_eq!(fs::metadata(output.join("private/run")).unwrap().permissions().mode() & 0o7777, 0o751);
    }

    #[test]
    fn alias_collisions_are_rejected_before_restore() {
        let fixture = Fixture::new();
        let backup = fixture.path("backup");
        let restored = fixture.path("restored");
        fs::create_dir(&backup).unwrap();
        for names in [["Case", "case"], ["é", "e\u{301}"], ["dir/file", "DIR/other"], [".HANDREL-MANIFEST.JSON", "data"]] {
            let manifest = Manifest {
                files: names.into_iter().map(|name| ManifestFile {
                    path: name.into(), hash: "0".repeat(64), ..Default::default()
                }).collect(),
                ..Default::default()
            };
            fs::write(backup.join(MANIFEST_NAME), serde_json::to_vec(&manifest).unwrap()).unwrap();
            let error = perform_restore(backup.clone(), restored.clone(), &Job::default()).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert!(!restored.exists());
        }
    }

    #[test]
    fn cancelled_merge_never_installs_a_partial_tree() {
        let fixture = Fixture::new();
        let source = fixture.path("source");
        let target = fixture.path("target");
        let output = fixture.path("output");
        fs::create_dir_all(source.join("sub")).unwrap();
        fs::create_dir(&output).unwrap();
        fs::write(source.join("a"), "new").unwrap();
        fs::write(source.join("sub/b"), "second").unwrap();
        fs::write(output.join("a"), "original").unwrap();
        fs::write(output.join("unrelated"), "untouched").unwrap();
        perform_backup(source, vec![target.clone()], None, &Job::default()).unwrap();
        let token = Job::default();
        let job = token.clone().with_observer(move |event| {
            if matches!(event, Event::Progress { completed: 1, .. }) { token.cancel(); }
        });
        let error = perform_restore(target.clone(), output.clone(), &job).unwrap_err();
        assert_eq!(crate::handoff::error_code(&error), 130);
        assert_eq!(fs::read(output.join("a")).unwrap(), b"original");
        assert!(!output.join("sub").exists());
        perform_restore(target, output.clone(), &Job::default()).unwrap();
        assert_eq!(fs::read(output.join("sub/b")).unwrap(), b"second");
        assert_eq!(fs::read(output.join("a")).unwrap(), b"new");
        assert_eq!(fs::read(output.join("unrelated")).unwrap(), b"untouched");
    }

    #[test]
    fn merge_rolls_back_if_a_new_destination_appears() {
        let fixture = Fixture::new();
        let source = fixture.path("source");
        let target = fixture.path("target");
        let output = fixture.path("output");
        fs::create_dir(&source).unwrap();
        fs::create_dir(&output).unwrap();
        fs::write(source.join("a"), "replacement").unwrap();
        fs::write(source.join("b"), "second").unwrap();
        fs::write(output.join("a"), "original").unwrap();
        perform_backup(source, vec![target.clone()], None, &Job::default()).unwrap();
        let conflict = output.join("b");
        let job = Job::default().with_observer(move |event| {
            if matches!(event, Event::Progress { completed: 2, .. }) {
                fs::write(&conflict, "other writer").unwrap();
            }
        });
        assert!(perform_restore(target, output.clone(), &job).is_err());
        assert_eq!(fs::read(output.join("a")).unwrap(), b"original");
        assert_eq!(fs::read(output.join("b")).unwrap(), b"other writer");
    }

    #[test]
    fn one_failed_root_does_not_block_other_publications() {
        let fixture = Fixture::new();
        let source = fixture.path("file");
        let first = fixture.path("first");
        let second = fixture.path("second");
        fs::write(&source, "old").unwrap();
        perform_backup(source.clone(), vec![first.clone(), second.clone()], None, &Job::default()).unwrap();
        let old = selected(&first);
        fs::write(&source, "new").unwrap();
        // A colliding temporary file prevents replacing only the first selector.
        fs::write(first.join(MANIFEST_NAME).with_extension("tmp"), "other writer").unwrap();
        let error = perform_backup(source, vec![first.clone(), second.clone()], None, &Job::default()).unwrap_err();
        assert!(error.to_string().contains(&first.display().to_string()));
        assert_eq!(selected(&first), old);
        assert_eq!(fs::read(selected(&second).join("file")).unwrap(), b"new");
        let unpublished = first.join(selected(&second).file_name().unwrap());
        assert!(!unpublished.join(COMPLETE).exists());
        let recovered = fixture.path("recovered");
        perform_restore(unpublished, recovered.clone(), &Job::default()).unwrap();
        assert_eq!(fs::read(recovered.join("file")).unwrap(), b"new");
    }

    #[test]
    fn nested_and_empty_directories_roundtrip() {
        let fixture = Fixture::new();
        let source = fixture.path("source");
        let backup = fixture.path("backup");
        let restored = fixture.path("restored");
        fs::create_dir_all(source.join("nested/empty")).unwrap();
        fs::write(source.join("nested/file"), b"contents").unwrap();
        let job = Job::default();
        perform_backup(source.clone(), vec![backup.clone()], Some(2), &job).unwrap();
        perform_restore(backup, restored.clone(), &job).unwrap();
        assert_eq!(fs::read(restored.join("nested/file")).unwrap(), b"contents");
        assert!(restored.join("nested/empty").is_dir());
        assert!(!restored.join(MANIFEST_NAME).exists());

        let empty_source = fixture.path("empty");
        fs::create_dir(&empty_source).unwrap();
        let empty_backup = fixture.path("empty-backup");
        let empty_restored = fixture.path("empty-restored");
        perform_backup(empty_source, vec![empty_backup.clone()], None, &job).unwrap();
        perform_restore(empty_backup, empty_restored.clone(), &job).unwrap();
        assert!(empty_restored.is_dir());
        assert_eq!(fs::read_dir(empty_restored).unwrap().count(), 0);
    }

    #[test]
    fn tampered_backup_does_not_overwrite_restore() {
        let fixture = Fixture::new();
        let source = fixture.path("source");
        let backup = fixture.path("backup");
        let restored = fixture.path("restored");
        fs::create_dir(&source).unwrap();
        fs::create_dir(&restored).unwrap();
        fs::write(source.join("a"), b"new a").unwrap();
        fs::write(source.join("z"), b"new z").unwrap();
        fs::write(restored.join("a"), b"old a").unwrap();
        fs::write(restored.join("z"), b"old z").unwrap();
        let job = Job::default();
        perform_backup(source, vec![backup.clone()], None, &job).unwrap();
        let manifest: Manifest =
            serde_json::from_slice(&fs::read(backup.join(MANIFEST_NAME)).unwrap()).unwrap();
        fs::write(backup.join(manifest.generation.unwrap()).join("z"), b"tampered").unwrap();
        assert!(perform_restore(backup, restored.clone(), &job).is_err());
        assert_eq!(fs::read(restored.join("a")).unwrap(), b"old a");
        assert_eq!(fs::read(restored.join("z")).unwrap(), b"old z");
    }

    #[test]
    fn invalid_manifest_traversal_is_rejected() {
        let fixture = Fixture::new();
        let backup = fixture.path("backup");
        let restored = fixture.path("restored");
        fs::create_dir(&backup).unwrap();
        for path in ["../outside", "/absolute", ".handrel-manifest.json"] {
            let manifest = Manifest {
                files: vec![ManifestFile {
                    path: path.into(),
                    hash: "0".repeat(64),
                    ..Default::default()
                }],
                ..Default::default()
            };
            fs::write(
                backup.join(MANIFEST_NAME),
                serde_json::to_vec(&manifest).unwrap(),
            )
            .unwrap();
            let err = perform_restore(backup.clone(), restored.clone(), &Job::default()).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(!restored.exists());
        }
    }

    #[test]
    fn failed_copy_preserves_existing_destination() {
        let fixture = Fixture::new();
        let source = fixture.path("source");
        let destination = fixture.path("destination");
        fs::write(&source, b"new contents").unwrap();
        fs::write(&destination, b"old contents").unwrap();
        let err = atomic_copy(&source, &destination, &"0".repeat(64), Path::new("source"), CopyMode::Restore(None), &Job::default())
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(fs::read(&destination).unwrap(), b"old contents");
        assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 2);
    }

    #[test]
    fn single_file_uses_basename() {
        let fixture = Fixture::new();
        let source = fixture.path("file.txt");
        let backup = fixture.path("backup");
        let restored = fixture.path("restored");
        fs::write(&source, b"one file").unwrap();
        let job = Job::default();
        perform_backup(source, vec![backup.clone()], None, &job).unwrap();
        perform_restore(backup, restored.clone(), &job).unwrap();
        assert_eq!(fs::read(restored.join("file.txt")).unwrap(), b"one file");
    }

    #[test]
    fn successive_backups_restore_latest_and_previous_generations() {
        let fixture = Fixture::new();
        let source = fixture.path("source");
        let targets = vec![fixture.path("backup1"), fixture.path("backup2")];
        fs::create_dir(&source).unwrap();
        fs::write(source.join("file"), b"first").unwrap();
        let job = Job::default();
        perform_backup(source.clone(), targets.clone(), Some(1), &job).unwrap();
        let previous: Vec<PathBuf> = targets
            .iter()
            .map(|target| {
                let manifest: Manifest =
                    serde_json::from_slice(&fs::read(target.join(MANIFEST_NAME)).unwrap()).unwrap();
                target.join(manifest.generation.unwrap())
            })
            .collect();
        fs::write(source.join("file"), b"second").unwrap();
        perform_backup(source, targets.clone(), Some(1), &job).unwrap();
        for (index, (target, old)) in targets.into_iter().zip(previous).enumerate() {
            let latest_restore = fixture.path(&format!("latest-{index}"));
            let previous_restore = fixture.path(&format!("previous-{index}"));
            perform_restore(target, latest_restore.clone(), &job).unwrap();
            perform_restore(old, previous_restore.clone(), &job).unwrap();
            assert_eq!(fs::read(latest_restore.join("file")).unwrap(), b"second");
            assert_eq!(fs::read(previous_restore.join("file")).unwrap(), b"first");
        }
    }

    #[test]
    fn cancellation_during_copy_or_before_publication_preserves_previous_generation() {
        let fixture = Fixture::new();
        let source = fixture.path("file");
        let backup = fixture.path("backup");
        fs::write(&source, b"old").unwrap();
        perform_backup(source.clone(), vec![backup.clone()], Some(1), &Job::default()).unwrap();
        let previous_manifest = fs::read(backup.join(MANIFEST_NAME)).unwrap();
        let entries = || fs::read_dir(&backup).unwrap().map(|entry| entry.unwrap().file_name()).collect::<HashSet<_>>();
        let original_entries = entries();
        const SIZE: u64 = 1024 * 1024;
        fs::File::create(&source).unwrap().set_len(SIZE).unwrap();

        for during_copy in [true, false] {
            let token = Job::default();
            let job = token.clone().with_observer(move |event| match event {
                Event::Bytes { path, transferred } if during_copy => {
                    assert_eq!(path, Path::new("file"));
                    assert!((1..SIZE).contains(&transferred));
                    token.cancel();
                }
                Event::Progress { path, completed: 1, total: 1 } if !during_copy => {
                    assert_eq!(path, Path::new("file"));
                    token.cancel();
                }
                _ => {}
            });
            let error = perform_backup(source.clone(), vec![backup.clone()], Some(1), &job)
                .unwrap_err();
            assert!(job.is_cancelled());
            assert_eq!(crate::handoff::error_code(&error), 130);
            assert_eq!(fs::read(backup.join(MANIFEST_NAME)).unwrap(), previous_manifest);
            assert_eq!(entries(), original_entries);
        }
        let restored = fixture.path("restored");
        perform_restore(backup, restored.clone(), &Job::default()).unwrap();
        assert_eq!(fs::read(restored.join("file")).unwrap(), b"old");
    }

    #[test]
    fn cancelling_restore_during_copy_leaves_original_file_and_no_temporary() {
        let fixture = Fixture::new();
        let source = fixture.path("file");
        let backup = fixture.path("backup");
        let restored = fixture.path("restored");
        fs::write(&source, b"new").unwrap();
        fs::create_dir(&restored).unwrap();
        fs::write(restored.join("file"), b"original").unwrap();
        perform_backup(source, vec![backup.clone()], None, &Job::default()).unwrap();

        let token = Job::default();
        let job = token.clone().with_observer(move |event| {
            if matches!(event, Event::Bytes { .. }) {
                token.cancel();
            }
        });
        let error = perform_restore(backup, restored.clone(), &job).unwrap_err();
        assert_eq!(crate::handoff::error_code(&error), 130);
        assert!(job.is_cancelled());
        assert_eq!(fs::read(restored.join("file")).unwrap(), b"original");
        assert_eq!(fs::read_dir(restored).unwrap().count(), 1);
    }

    #[test]
    fn interrupted_staging_preserves_last_successful_backup() {
        let fixture = Fixture::new();
        let source = fixture.path("source");
        let backup = fixture.path("backup");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("file"), b"old").unwrap();
        let job = Job::default();
        perform_backup(source.clone(), vec![backup.clone()], Some(1), &job).unwrap();
        let previous_manifest = fs::read(backup.join(MANIFEST_NAME)).unwrap();
        fs::write(source.join("file"), b"new").unwrap();
        let incomplete;
        {
            let mut staged = StagedBackups::create(std::slice::from_ref(&backup), &job).unwrap();
            staged.manifest = collect_file_jobs(&source, &job).unwrap();
            incomplete = staged.paths[0].clone();
            backup_prepared_file(
                &staged.manifest.files[0],
                &source,
                &staged.paths,
                &job,
            )
            .unwrap();
            assert!(backup_prepared_file(
                &ManifestFile { path: "missing".into(), ..Default::default() },
                &source,
                &staged.paths,
                &job,
            )
            .is_err());
        }
        assert!(!incomplete.exists());
        assert_eq!(fs::read(backup.join(MANIFEST_NAME)).unwrap(), previous_manifest);
        let restored = fixture.path("restored");
        perform_restore(backup, restored.clone(), &job).unwrap();
        assert_eq!(fs::read(restored.join("file")).unwrap(), b"old");
    }

    #[test]
    fn flat_manifest_backups_remain_restorable() {
        let fixture = Fixture::new();
        let backup = fixture.path("backup");
        let restored = fixture.path("restored");
        fs::create_dir(&backup).unwrap();
        fs::write(backup.join("file"), b"legacy").unwrap();
        let job = Job::default();
        let hash = calculate_hash(&backup.join("file"), &job).unwrap();
        fs::write(
            backup.join(MANIFEST_NAME),
            format!(r#"{{"files":[{{"path":"file","hash":"{hash}"}}],"directories":[]}}"#),
        )
        .unwrap();
        perform_restore(backup, restored.clone(), &job).unwrap();
        assert_eq!(fs::read(restored.join("file")).unwrap(), b"legacy");
    }

    #[test]
    fn restore_rejects_generation_path_escape() {
        let fixture = Fixture::new();
        let backup = fixture.path("backup");
        fs::create_dir(&backup).unwrap();
        for generation in ["../outside", "/absolute", "nested/generation", "."] {
            let manifest = Manifest {
                files: Vec::new(),
                directories: Vec::new(),
                generation: Some(generation.into()),
                ..Default::default()
            };
            fs::write(backup.join(MANIFEST_NAME), serde_json::to_vec(&manifest).unwrap()).unwrap();
            let restored = fixture.path("restored");
            let err = perform_restore(backup.clone(), restored.clone(), &Job::default()).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(!restored.exists());
        }
    }

    #[cfg(unix)]
    #[test]
    fn rejects_overlaps_and_symlinks() {
        use std::os::unix::fs::symlink;
        let fixture = Fixture::new();
        let source = fixture.path("source");
        let backup = fixture.path("backup");
        fs::create_dir(&source).unwrap();
        let job = Job::default();
        assert!(perform_backup(source.clone(), vec![source.join("backup")], None, &job).is_err());
        let alias = fixture.path("alias");
        symlink(&source, &alias).unwrap();
        assert!(perform_backup(alias, vec![backup.clone()], None, &job).is_err());
        symlink(&fixture.0, source.join("link")).unwrap();
        assert!(perform_backup(source, vec![backup.clone()], None, &job).is_err());
        assert!(!backup.exists());
    }

    #[cfg(unix)]
    #[test]
    fn atomic_copy_preserves_private_file_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let fixture = Fixture::new();
        let source = fixture.path("private");
        let destination = fixture.path("copy");
        fs::write(&source, b"secret").unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o600)).unwrap();
        let job = Job::default();
        let hash = calculate_hash(&source, &job).unwrap();
        atomic_copy(&source, &destination, &hash, Path::new("private"), CopyMode::Restore(None), &job).unwrap();
        assert_eq!(
            fs::metadata(destination).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
