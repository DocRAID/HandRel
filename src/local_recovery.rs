use crate::util::calculate_hash;
use chrono::Local;
use log::{info, trace, warn};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
#[cfg(not(windows))]
use crate::platform::sync_directory;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Mutex};
use std::time::Instant;
use std::{fs, io};

const BACKUP_JOB_BATCH: usize = 32;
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
) -> io::Result<()> {
    let timer = Instant::now();
    if targets.is_empty() {
        return Err(invalid("at least one backup target is required"));
    }
    let source = checked_root(&source)?;
    let targets = targets
        .iter()
        .map(|target| checked_root(target))
        .collect::<io::Result<Vec<_>>>()?;
    for (index, target) in targets.iter().enumerate() {
        reject_overlap(&source, target)?;
        for previous in &targets[..index] {
            reject_overlap(previous, target)?;
        }
    }

    let (jobs, directories) = collect_file_jobs(&source)?;
    let mut manifest = Manifest {
        files: jobs,
        directories,
        generation: None,
    };
    validate_manifest(&manifest, false)?;
    for target in &targets {
        check_destination(target, true)?;
        check_destination(&target.join(MANIFEST_NAME), false)?;
    }
    let mut staged = StagedBackups::create(&targets)?;
    prepare_target_dirs(&manifest, &staged.paths)?;

    let pool_size = resolve_pool_size(thread_limit, manifest.files.len()).min(manifest.files.len());
    info!(
        "backup thread pool size: {} (files: {})",
        pool_size,
        manifest.files.len()
    );
    let (tx, rx) = mpsc::channel();
    let jobs = Mutex::new((0..manifest.files.len()).collect());
    let targets_ref = staged.paths.as_slice();
    let manifest_ref = &manifest;
    let source_root = if source.is_file() {
        source
            .parent()
            .ok_or_else(|| invalid("source file has no parent"))?
    } else {
        source.as_path()
    };
    std::thread::scope(|scope| {
        for _ in 0..pool_size {
            let tx = tx.clone();
            let jobs = &jobs;
            scope.spawn(move || loop {
                let batch = take_jobs(jobs, BACKUP_JOB_BATCH);
                if batch.is_empty() {
                    break;
                }
                for index in batch {
                    let result =
                        backup_prepared_file(&manifest_ref.files[index], source_root, targets_ref)
                            .map(|hash| (index, hash));
                    if tx.send(result).is_err() {
                        return;
                    }
                }
            });
        }
    });
    drop(tx);

    let mut first_err = None;
    for result in rx {
        match result {
            Ok((index, hash)) => manifest.files[index].hash = hash,
            Err(err) => {
                warn!("Cannot backup: {err}");
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
    }
    if let Some(err) = first_err {
        return Err(err);
    }
    manifest.files.sort_by(|a, b| a.path.cmp(&b.path));
    manifest.directories.sort();
    let bytes = serde_json::to_vec(&manifest).map_err(io::Error::other)?;
    for (target, generation) in targets.iter().zip(&staged.paths) {
        write_manifest(generation, &bytes)?;
        #[cfg(not(windows))]
        {
            for directory in manifest.directories.iter().rev() {
                sync_directory(&generation.join(directory))?;
            }
            sync_directory(generation)?;
            sync_directory(target)?;
        }
    }
    staged.complete = true;
    for (target, generation) in targets.iter().zip(&staged.paths) {
        manifest.generation = Some(
            generation
                .file_name()
                .ok_or_else(|| invalid("backup generation has no basename"))?
                .into(),
        );
        write_manifest(target, &serde_json::to_vec(&manifest).map_err(io::Error::other)?)?;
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

fn collect_file_jobs(root: &Path) -> io::Result<(Vec<ManifestFile>, Vec<PathBuf>)> {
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
        for entry in fs::read_dir(root.join(&dirs[index]))? {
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

fn prepare_target_dirs(manifest: &Manifest, targets: &[PathBuf]) -> io::Result<()> {
    for target in targets {
        crate::platform::create_dir_all(target)?;
        for directory in &manifest.directories {
            crate::platform::create_dir_all(&target.join(directory))?;
        }
        for file in &manifest.files {
            if let Some(parent) = file.path.parent() {
                crate::platform::create_dir_all(&target.join(parent))?;
            }
        }
    }
    Ok(())
}

fn take_jobs(jobs: &Mutex<Vec<usize>>, n: usize) -> Vec<usize> {
    let mut jobs = jobs.lock().unwrap();
    let mut batch = Vec::with_capacity(n.min(jobs.len()));
    for _ in 0..n {
        match jobs.pop() {
            Some(job) => batch.push(job),
            None => break,
        }
    }
    batch
}

fn backup_prepared_file(
    file: &ManifestFile,
    source_root: &Path,
    targets: &[PathBuf],
) -> io::Result<String> {
    let source = source_root.join(&file.path);
    checked_root(&source)?;
    let hash = calculate_hash(&source)?;
    for target in targets {
        atomic_copy(&source, &target.join(&file.path), &hash)?;
    }
    trace!("{:?} => {}", file.path, hash);
    Ok(hash)
}

struct StagedBackups {
    paths: Vec<PathBuf>,
    complete: bool,
}

impl StagedBackups {
    fn create(targets: &[PathBuf]) -> io::Result<Self> {
        let mut staged = Self {
            paths: Vec::with_capacity(targets.len()),
            complete: false,
        };
        for target in targets {
            crate::platform::create_dir_all(target)?;
            loop {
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

fn validate_manifest(manifest: &Manifest, require_hashes: bool) -> io::Result<()> {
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

fn validate_destinations(root: &Path, manifest: &Manifest) -> io::Result<()> {
    check_destination(root, true)?;
    for directory in &manifest.directories {
        check_destination(&root.join(directory), true)?;
    }
    for file in &manifest.files {
        check_destination(&root.join(&file.path), false)?;
    }
    Ok(())
}

struct TemporaryFile {
    path: PathBuf,
}

impl TemporaryFile {
    fn create(destination: &Path) -> io::Result<(fs::File, Self)> {
        let parent = destination
            .parent()
            .ok_or_else(|| invalid("destination has no parent"))?;
        loop {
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
                Ok(file) => return Ok((file, Self { path })),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
    }
}

impl Drop for TemporaryFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn atomic_copy(source: &Path, destination: &Path, hash: &str) -> io::Result<()> {
    checked_root(source)?;
    check_destination(destination, false)?;
    let mut source_file = fs::File::open(source)?;
    if !source_file.metadata()?.is_file() {
        return Err(invalid(format!("not a regular file: {}", source.display())));
    }
    let (mut file, temporary) = TemporaryFile::create(destination)?;
    io::copy(&mut source_file, &mut file)?;
    file.set_permissions(source_file.metadata()?.permissions())?;
    file.sync_all()?;
    drop(file);
    if calculate_hash(&temporary.path)? != hash {
        return Err(invalid(format!(
            "SHA256 mismatch copying {}",
            source.display()
        )));
    }
    check_destination(destination, false)?;
    crate::storage::publish_file(&temporary.path, destination).map_err(Into::into)
}

pub fn perform_restore(backup_path: PathBuf, restore_to: PathBuf) -> io::Result<()> {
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
    let manifest: Manifest = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
    validate_manifest(&manifest, true)?;
    let backup_path = if let Some(generation) = &manifest.generation {
        checked_root(&backup_path.join(generation))?
    } else {
        backup_path
    };
    validate_destinations(&backup_path, &manifest)?;
    validate_destinations(&restore_to, &manifest)?;
    for directory in &manifest.directories {
        if !fs::metadata(backup_path.join(directory))?.is_dir() {
            return Err(invalid(format!(
                "missing backup directory: {}",
                directory.display()
            )));
        }
    }
    for file in &manifest.files {
        if calculate_hash(&backup_path.join(&file.path))? != file.hash {
            return Err(invalid(format!(
                "backup SHA256 mismatch: {}",
                file.path.display()
            )));
        }
    }
    prepare_target_dirs(&manifest, std::slice::from_ref(&restore_to))?;
    for file in &manifest.files {
        atomic_copy(
            &backup_path.join(&file.path),
            &restore_to.join(&file.path),
            &file.hash,
        )?;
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
        perform_backup(source.clone(), vec![backup.clone()], Some(2)).unwrap();
        perform_restore(backup, restored.clone()).unwrap();
        assert_eq!(fs::read(restored.join("nested/file")).unwrap(), b"contents");
        assert!(restored.join("nested/empty").is_dir());
        assert!(!restored.join(MANIFEST_NAME).exists());

        let empty_source = fixture.path("empty");
        fs::create_dir(&empty_source).unwrap();
        let empty_backup = fixture.path("empty-backup");
        let empty_restored = fixture.path("empty-restored");
        perform_backup(empty_source, vec![empty_backup.clone()], None).unwrap();
        perform_restore(empty_backup, empty_restored.clone()).unwrap();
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
        perform_backup(source, vec![backup.clone()], None).unwrap();
        let manifest: Manifest =
            serde_json::from_slice(&fs::read(backup.join(MANIFEST_NAME)).unwrap()).unwrap();
        fs::write(backup.join(manifest.generation.unwrap()).join("z"), b"tampered").unwrap();
        assert!(perform_restore(backup, restored.clone()).is_err());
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
            let err = perform_restore(backup.clone(), restored.clone()).unwrap_err();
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
        let err = atomic_copy(&source, &destination, &"0".repeat(64)).unwrap_err();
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
        perform_backup(source, vec![backup.clone()], None).unwrap();
        perform_restore(backup, restored.clone()).unwrap();
        assert_eq!(fs::read(restored.join("file.txt")).unwrap(), b"one file");
    }

    #[test]
    fn successive_backups_restore_latest_and_previous_generations() {
        let fixture = Fixture::new();
        let source = fixture.path("source");
        let targets = vec![fixture.path("backup1"), fixture.path("backup2")];
        fs::create_dir(&source).unwrap();
        fs::write(source.join("file"), b"first").unwrap();
        perform_backup(source.clone(), targets.clone(), Some(1)).unwrap();
        let previous: Vec<PathBuf> = targets
            .iter()
            .map(|target| {
                let manifest: Manifest =
                    serde_json::from_slice(&fs::read(target.join(MANIFEST_NAME)).unwrap()).unwrap();
                target.join(manifest.generation.unwrap())
            })
            .collect();
        fs::write(source.join("file"), b"second").unwrap();
        perform_backup(source, targets.clone(), Some(1)).unwrap();
        for (index, (target, old)) in targets.into_iter().zip(previous).enumerate() {
            let latest_restore = fixture.path(&format!("latest-{index}"));
            let previous_restore = fixture.path(&format!("previous-{index}"));
            perform_restore(target, latest_restore.clone()).unwrap();
            perform_restore(old, previous_restore.clone()).unwrap();
            assert_eq!(fs::read(latest_restore.join("file")).unwrap(), b"second");
            assert_eq!(fs::read(previous_restore.join("file")).unwrap(), b"first");
        }
    }

    #[test]
    fn interrupted_staging_preserves_last_successful_backup() {
        let fixture = Fixture::new();
        let source = fixture.path("source");
        let backup = fixture.path("backup");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("file"), b"old").unwrap();
        perform_backup(source.clone(), vec![backup.clone()], Some(1)).unwrap();
        let previous_manifest = fs::read(backup.join(MANIFEST_NAME)).unwrap();
        fs::write(source.join("file"), b"new").unwrap();
        let incomplete;
        {
            let staged = StagedBackups::create(std::slice::from_ref(&backup)).unwrap();
            incomplete = staged.paths[0].clone();
            backup_prepared_file(
                &ManifestFile { path: "file".into(), hash: String::new() },
                &source,
                &staged.paths,
            )
            .unwrap();
            assert!(backup_prepared_file(
                &ManifestFile { path: "missing".into(), hash: String::new() },
                &source,
                &staged.paths,
            )
            .is_err());
        }
        assert!(!incomplete.exists());
        assert_eq!(fs::read(backup.join(MANIFEST_NAME)).unwrap(), previous_manifest);
        let restored = fixture.path("restored");
        perform_restore(backup, restored.clone()).unwrap();
        assert_eq!(fs::read(restored.join("file")).unwrap(), b"old");
    }

    #[test]
    fn flat_manifest_backups_remain_restorable() {
        let fixture = Fixture::new();
        let backup = fixture.path("backup");
        let restored = fixture.path("restored");
        fs::create_dir(&backup).unwrap();
        fs::write(backup.join("file"), b"legacy").unwrap();
        let hash = calculate_hash(&backup.join("file")).unwrap();
        fs::write(
            backup.join(MANIFEST_NAME),
            format!(r#"{{"files":[{{"path":"file","hash":"{hash}"}}],"directories":[]}}"#),
        )
        .unwrap();
        perform_restore(backup, restored.clone()).unwrap();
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
            let err = perform_restore(backup.clone(), restored.clone()).unwrap_err();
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
        assert!(perform_backup(source.clone(), vec![source.join("backup")], None).is_err());
        let alias = fixture.path("alias");
        symlink(&source, &alias).unwrap();
        assert!(perform_backup(alias, vec![backup.clone()], None).is_err());
        symlink(&fixture.0, source.join("link")).unwrap();
        assert!(perform_backup(source, vec![backup.clone()], None).is_err());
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
        atomic_copy(&source, &destination, &calculate_hash(&source).unwrap()).unwrap();
        assert_eq!(
            fs::metadata(destination).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
