#[cfg(not(windows))]
use crate::platform::sync_directory;
use crate::util::{calculate_hash, copy_interruptibly};
use crate::{Event, Job};
use chrono::Local;
use log::{info, trace, warn};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Mutex};
use std::time::Instant;
use std::{fs, io};

const MANIFEST_NAME: &str = ".handrel-manifest.json";
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

#[derive(Serialize, Deserialize)]
struct Manifest {
    files: Vec<ManifestFile>,
    directories: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    generation: Option<PathBuf>,
}

#[derive(Serialize, Deserialize)]
struct ManifestFile {
    path: PathBuf,
    hash: String,
}

pub fn perform_backup(
    source: PathBuf,
    targets: Vec<PathBuf>,
    thread_limit: Option<usize>,
    job: &Job,
) -> io::Result<()> {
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

    let (jobs, directories) = collect_file_jobs(&source, job)?;
    let mut manifest = Manifest {
        files: jobs,
        directories,
        generation: None,
    };
    validate_manifest(&manifest, false, job)?;
    for target in &targets {
        job.check()?;
        check_destination(target, true)?;
        check_destination(&target.join(MANIFEST_NAME), false)?;
    }
    let mut staged = StagedBackups::create(&targets, job)?;
    prepare_target_dirs(&manifest, &staged.paths, job)?;

    let total = manifest.files.len();
    let pool_size = resolve_pool_size(thread_limit, total).min(total);
    info!("backup thread pool size: {pool_size} (files: {total})");
    let jobs = Mutex::new(manifest.files.iter_mut());
    let targets_ref = staged.paths.as_slice();
    let source_root = if source.is_file() {
        source
            .parent()
            .ok_or_else(|| invalid("source file has no parent"))?
    } else {
        source.as_path()
    };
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

    manifest.files.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    job.check()?;
    manifest.directories.sort_unstable();
    job.check()?;
    let mut bytes = serde_json::to_vec(&manifest).map_err(io::Error::other)?;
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
    for (target, generation) in targets.iter().zip(&staged.paths) {
        manifest.generation = Some(
            generation
                .file_name()
                .ok_or_else(|| invalid("backup generation has no basename"))?
                .into(),
        );
        bytes.clear();
        serde_json::to_writer(&mut bytes, &manifest).map_err(io::Error::other)?;
        write_manifest(target, &bytes)?;
        info!("백업 세대: {}", generation.display());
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

fn collect_file_jobs(root: &Path, job: &Job) -> io::Result<(Vec<ManifestFile>, Vec<PathBuf>)> {
    job.check()?;
    if fs::metadata(root)?.is_file() {
        let rel_path = PathBuf::from(
            root.file_name()
                .ok_or_else(|| invalid("source file has no basename"))?,
        );
        return Ok((
            vec![ManifestFile {
                path: rel_path,
                hash: String::new(),
            }],
            Vec::new(),
        ));
    }
    let mut jobs = Vec::new();
    let mut dirs = vec![PathBuf::new()];
    let mut index = 0;
    while index < dirs.len() {
        job.check()?;
        for entry in fs::read_dir(root.join(&dirs[index]))? {
            job.check()?;
            let entry = entry?;
            let path = entry.path();
            let rel_path = path
                .strip_prefix(root)
                .map_err(|_| invalid("source entry is outside its root"))?
                .to_owned();
            let file_type = entry.file_type()?;
            if file_type.is_dir() {
                dirs.push(rel_path);
            } else if file_type.is_file() {
                jobs.push(ManifestFile {
                    path: rel_path,
                    hash: String::new(),
                });
            } else {
                return Err(invalid(format!(
                    "symlinks and special files are unsupported: {}",
                    path.display()
                )));
            }
        }
        index += 1;
    }
    dirs.remove(0);
    Ok((jobs, dirs))
}

fn prepare_target_dirs(manifest: &Manifest, targets: &[PathBuf], job: &Job) -> io::Result<()> {
    for target in targets {
        job.check()?;
        crate::platform::create_dir_all(target)?;
        for directory in &manifest.directories {
            job.check()?;
            crate::platform::create_dir_all(&target.join(directory))?;
        }
        for file in &manifest.files {
            job.check()?;
            if let Some(parent) = file.path.parent() {
                crate::platform::create_dir_all(&target.join(parent))?;
            }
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
        atomic_copy(&source, &target.join(&file.path), &hash, &file.path, job)?;
    }
    trace!("{:?} => {}", file.path, hash);
    Ok(hash)
}

struct StagedBackups {
    paths: Vec<PathBuf>,
    complete: bool,
}

impl StagedBackups {
    fn create(targets: &[PathBuf], job: &Job) -> io::Result<Self> {
        let mut staged = Self {
            paths: Vec::with_capacity(targets.len()),
            complete: false,
        };
        for target in targets {
            job.check()?;
            crate::platform::create_dir_all(target)?;
            loop {
                job.check()?;
                let generation = target.join(format!(
                    ".handrel-generation-{}-{}",
                    std::process::id(),
                    NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
                ));
                match crate::platform::create_dir(&generation) {
                    Ok(()) => {
                        staged.paths.push(generation);
                        break;
                    }
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(err) => return Err(err),
                }
            }
        }
        Ok(staged)
    }
}

impl Drop for StagedBackups {
    fn drop(&mut self) {
        if !self.complete {
            for path in &self.paths {
                if let Err(err) = fs::remove_dir_all(path) {
                    warn!("Cannot remove incomplete backup {}: {err}", path.display());
                }
            }
        }
    }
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

fn reject_overlap(left: &Path, right: &Path) -> io::Result<()> {
    if left.starts_with(right) || right.starts_with(left) {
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
        let mut components = generation.components();
        if !matches!(components.next(), Some(Component::Normal(_)))
            || components.next().is_some()
        {
            return Err(invalid("invalid backup generation path"));
        }
    }
    let mut paths = HashSet::new();
    let mut files: HashSet<&Path> = HashSet::new();
    for (path, hash) in manifest.directories.iter().map(|path| (path, None)).chain(
        manifest
            .files
            .iter()
            .map(|file| (&file.path, Some(&file.hash))),
    ) {
        job.check()?;
        if path.as_os_str().is_empty()
            || path.to_str().is_none()
            || path
                .components()
                .any(|part| !matches!(part, Component::Normal(_)))
            || path.components().next() == Some(Component::Normal(MANIFEST_NAME.as_ref()))
            || !paths.insert(path)
        {
            return Err(invalid(format!(
                "invalid or duplicate manifest path: {}",
                path.display()
            )));
        }
        if let Some(hash) = hash {
            files.insert(path.as_path());
            if require_hashes
                && (hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()))
            {
                return Err(invalid(format!("invalid SHA256 for {}", path.display())));
            }
        }
    }
    for path in paths {
        job.check()?;
        if path
            .ancestors()
            .skip(1)
            .any(|parent| files.contains(parent))
        {
            return Err(invalid(format!(
                "file/directory collision: {}",
                path.display()
            )));
        }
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
        let result = crate::storage::publish_file(&self.path, destination);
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

fn atomic_copy(
    source: &Path,
    destination: &Path,
    hash: &str,
    relative_path: &Path,
    job: &Job,
) -> io::Result<()> {
    job.check()?;
    checked_root(source)?;
    check_destination(destination, false)?;
    let mut source_file = fs::File::open(source)?;
    if !source_file.metadata()?.is_file() {
        return Err(invalid(format!("not a regular file: {}", source.display())));
    }
    let (temporary, mut file) = TemporaryFile::create(destination, job)?;
    copy_interruptibly(&mut source_file, &mut file, job, Some(relative_path))?;
    job.check()?;
    file.set_permissions(source_file.metadata()?.permissions())?;
    file.sync_all()?;
    drop(file);
    if calculate_hash(&temporary.path, job)? != hash {
        return Err(invalid(format!(
            "SHA256 mismatch copying {}",
            source.display()
        )));
    }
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
    checked_root(&manifest_path)?;
    let bytes = fs::read(&manifest_path).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            invalid("backup manifest is missing; legacy backups without SHA256 manifests cannot be restored")
        } else {
            err
        }
    })?;
    job.check()?;
    let manifest: Manifest = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
    drop(bytes);
    validate_manifest(&manifest, true, job)?;
    let backup_path = if let Some(generation) = &manifest.generation {
        checked_root(&backup_path.join(generation))?
    } else {
        backup_path
    };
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
    for file in &manifest.files {
        job.check()?;
        if calculate_hash(&backup_path.join(&file.path), job)? != file.hash {
            return Err(invalid(format!(
                "backup SHA256 mismatch: {}",
                file.path.display()
            )));
        }
    }
    prepare_target_dirs(&manifest, std::slice::from_ref(&restore_to), job)?;
    for (index, file) in manifest.files.iter().enumerate() {
        atomic_copy(
            &backup_path.join(&file.path),
            &restore_to.join(&file.path),
            &file.hash,
            &file.path,
            job,
        )?;
        job.emit(Event::Progress {
            path: &file.path,
            completed: index + 1,
            total: manifest.files.len(),
        });
    }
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
                }],
                generation: None,
                directories: Vec::new(),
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
        let err = atomic_copy(&source, &destination, &"0".repeat(64), Path::new("source"), &Job::default())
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
            assert_eq!(fs::read_dir(&backup).unwrap().count(), 2);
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
            let staged = StagedBackups::create(std::slice::from_ref(&backup), &job).unwrap();
            incomplete = staged.paths[0].clone();
            backup_prepared_file(
                &ManifestFile { path: "file".into(), hash: String::new() },
                &source,
                &staged.paths,
                &job,
            )
            .unwrap();
            assert!(backup_prepared_file(
                &ManifestFile { path: "missing".into(), hash: String::new() },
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
        atomic_copy(&source, &destination, &hash, Path::new("private"), &job).unwrap();
        assert_eq!(
            fs::metadata(destination).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
