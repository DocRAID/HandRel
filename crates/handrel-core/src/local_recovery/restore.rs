use super::{
    atomic_copy, checked_root, create_stage, discard_stage, invalid, prepare_target_dirs, unique_id,
    validate_destinations, Attributes, CopyMode, Manifest,
};
use crate::{platform, storage, Event, Job};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::{fs, io};

/// A missing destination is published in one no-replace rename. For a merge,
/// publish each missing subtree as a unit and save only files being overwritten.
struct Change<'a> {
    path: &'a Path,
    previous: Option<(u64, Attributes)>,
    saved: bool,
    installed: bool,
}

fn move_new(from: &Path, to: &Path, moved: &mut bool) -> io::Result<()> {
    let from_parent = storage::open_directory(from.parent().ok_or_else(|| invalid("missing source parent"))?)?;
    let to_parent = storage::open_directory(to.parent().ok_or_else(|| invalid("missing destination parent"))?)?;
    let result = storage::publish_new_entry(
        &from_parent, from.file_name().ok_or_else(|| invalid("missing source name"))?,
        &to_parent, to.file_name().ok_or_else(|| invalid("missing destination name"))?,
    );
    *moved = !matches!(result, Err(storage::PublishError::NotPublished(_)));
    result.map_err(Into::into)
}

fn merge(
    stage: &Path,
    destination: &Path,
    originals: &Path,
    manifest: &Manifest,
    changes: &mut [Change<'_>],
    job: &Job,
) -> io::Result<()> {
    let replacing = changes.iter().any(|change| change.previous.is_some());
    if replacing {
        create_stage(originals)?;
        for change in changes.iter().filter(|change| change.previous.is_some()) {
            platform::create_dir_all(&originals.join(change.path.parent().unwrap()))?;
        }
    }
    // Do not interrupt the short commit section halfway through a merge. Both
    // staging directories keep the original relative paths for crash recovery.
    let result = changes.iter_mut().try_for_each(|change| {
        let live = destination.join(change.path);
        if let Some((size, attributes)) = &change.previous {
            checked_root(&live)?;
            let metadata = fs::symlink_metadata(&live)?;
            if !metadata.is_file() || metadata.len() != *size || Attributes::capture(&metadata)? != *attributes {
                return Err(invalid(format!("restore destination changed: {}", live.display())));
            }
            move_new(&live, &originals.join(change.path), &mut change.saved)?;
        }
        move_new(&stage.join(change.path), &live, &mut change.installed)
    });
    if let Err(error) = &result {
        let mut failed = Vec::new();
        for change in changes.iter().rev().filter(|c| c.installed || c.saved) {
            let live = destination.join(change.path);
            let rollback = || -> io::Result<()> {
                if change.installed { move_new(&live, &stage.join(change.path), &mut false)?; }
                if change.saved { move_new(&originals.join(change.path), &live, &mut false)?; }
                Ok(())
            };
            if let Err(failure) = rollback() {
                failed.push(format!("{}: {failure}", live.display()));
            }
        }
        if !failed.is_empty() {
            return Err(io::Error::other(format!(
                "restore failed: {error}; rollback incomplete ({}); recover originals from {}",
                failed.join("; "), originals.display()
            )));
        }
    }
    if replacing {
        for change in changes.iter().filter(|c| c.saved && result.is_ok()) {
            let path = originals.join(change.path);
            if let Err(error) = fs::remove_file(&path) {
                job.emit(Event::Warning { message: &format!("Previous file retained at {}: {error}", path.display()) });
            }
        }
        for directory in manifest.directories.iter().rev() {
            let _ = fs::remove_dir(originals.join(directory));
        }
        if let Err(error) = fs::remove_dir(originals) {
            job.emit(Event::Warning { message: &format!("Recovery directory retained at {}: {error}", originals.display()) });
        }
    }
    result
}

pub(super) fn restore(
    backup: &Path,
    destination: &Path,
    manifest: &Manifest,
    job: &Job,
) -> io::Result<()> {
    let parent = destination.parent().ok_or_else(|| invalid("cannot restore over a filesystem root"))?;
    platform::create_dir_all(parent)?;
    let id = unique_id()?;
    let stage = parent.join(format!(".handrel-restore-{id}"));
    let originals = parent.join(format!(".handrel-original-{id}"));
    let fresh = !destination.try_exists()?;
    let mut changes = Vec::new();
    let mut missing = HashSet::new();
    if !fresh {
        for path in &manifest.directories {
            job.check()?;
            if !destination.join(path).try_exists()? {
                missing.insert(path.as_path());
                if !missing.contains(path.parent().unwrap()) {
                    changes.push(Change { path, previous: None, saved: false, installed: false });
                }
            }
        }
        for file in &manifest.files {
            job.check()?;
            if !missing.contains(file.path.parent().unwrap()) {
                let previous = match fs::symlink_metadata(destination.join(&file.path)) {
                    Ok(metadata) => Some((metadata.len(), Attributes::capture(&metadata)?)),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                    Err(error) => return Err(error),
                };
                changes.push(Change { path: &file.path, previous, saved: false, installed: false });
            }
        }
    }
    create_stage(&stage)?;
    let mut published = false;
    let result = (|| -> io::Result<()> {
        prepare_target_dirs(manifest, std::slice::from_ref(&stage), job)?;
        for (index, file) in manifest.files.iter().enumerate() {
            atomic_copy(
                &backup.join(&file.path), &stage.join(&file.path), &file.hash, &file.path,
                CopyMode::Restore(file.metadata.as_ref()), job,
            )?;
            job.emit(Event::Progress { path: &file.path, completed: index + 1, total: manifest.files.len() });
        }
        // Descendants first: creating a child changes its parent's mtime. Never
        // chmod existing merge directories, which can contain unrelated data.
        for path in manifest.directories.iter().rev().map(PathBuf::as_path).chain([Path::new("")]) {
            job.check()?;
            if fresh || missing.contains(path) {
                if let Some(attributes) = manifest.directory_metadata.get(path) {
                    attributes.apply_directory(&stage.join(path))?;
                }
            }
        }
        validate_destinations(destination, manifest, job)?;
        job.check()?;
        if fresh {
            move_new(&stage, destination, &mut published)
        } else {
            merge(&stage, destination, &originals, manifest, &mut changes, job)
        }
    })();
    if !published { discard_stage(&stage, manifest, false); }
    result
}
