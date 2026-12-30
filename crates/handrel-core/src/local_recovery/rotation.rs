use super::{invalid, read_regular, validate_manifest, Manifest, Snapshot, COMPLETE, MANIFEST_NAME, PREFIX};
use crate::retention::{local_space, plan, Candidate};
use crate::util::calculate_hash;
use crate::{storage, Event, Job, RetentionConfig, RetentionPolicy};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use std::{fs, io};

// Ordinary directory traversal and SHA-256 of the unnamed payload cannot see
// NTFS alternate data streams. Removing the file would remove those too.
#[cfg(windows)]
fn reject_extra_streams(path: &Path, directory: bool) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{ERROR_HANDLE_EOF, ERROR_INVALID_PARAMETER, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        FindClose, FindFirstStreamW, FindNextStreamW, FindStreamInfoStandard, WIN32_FIND_STREAM_DATA,
    };

    let path: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut record = std::mem::MaybeUninit::<WIN32_FIND_STREAM_DATA>::uninit();
    // SAFETY: path is NUL-terminated, record is the required output structure,
    // and the search handle is closed exactly once after successful creation.
    unsafe {
        let handle = FindFirstStreamW(path.as_ptr(), FindStreamInfoStandard, record.as_mut_ptr().cast(), 0);
        if handle == INVALID_HANDLE_VALUE {
            let error = io::Error::last_os_error();
            return match error.raw_os_error().map(|code| code as u32) {
                Some(ERROR_HANDLE_EOF | ERROR_INVALID_PARAMETER) => Ok(()), // No streams or unsupported volume.
                _ => Err(error),
            };
        }
        // The first stream is the unnamed payload for a file. Directories
        // have no unnamed payload, so any result is a foreign stream.
        let extra = directory || FindNextStreamW(handle, record.as_mut_ptr().cast()) != 0;
        let error = io::Error::last_os_error();
        FindClose(handle);
        if extra { return Err(invalid("alternate data stream in generation")); }
        if error.raw_os_error() != Some(ERROR_HANDLE_EOF as i32) { return Err(error); }
    }
    Ok(())
}

fn volume(root: &Path) -> io::Result<u64> {
    crate::platform::filesystem_id(&*storage::open_directory(root)?)
}

pub(super) fn scope(source: &Path, root: &Path) -> io::Result<String> {
    let mut hash = Sha256::new();
    hash.update(volume(root)?.to_le_bytes());
    hash.update(source.as_os_str().as_encoded_bytes());
    Ok(format!("{:x}", hash.finalize()))
}

/// A completed generation belongs to a particular target. Moving an archive to a
/// different target or editing its manifest must never opt it into auto-removal.
pub(super) fn receipt(target: &Path, digest: &[u8]) -> io::Result<String> {
    let mut hash = Sha256::new();
    hash.update(volume(target)?.to_le_bytes());
    hash.update(target.as_os_str().as_encoded_bytes());
    hash.update(digest);
    Ok(format!("{:x}", hash.finalize()))
}

fn warn_preserved(job: &Job, path: &Path, error: &io::Error) {
    job.emit(Event::Warning { message: &format!("Keeping backup {}: {error}", path.display()) });
}

struct Generation<'a> {
    target: &'a Path,
    name: String,
    snapshot: Snapshot,
    bytes: u64,
    seal: String,
}

fn load_generation(target: &Path, name: &str, scope: &str, job: &Job) -> io::Result<(Manifest, String)> {
    let root = target.join(name);
    let bytes = read_regular(&root.join(MANIFEST_NAME))?;
    let seal = receipt(target, &Sha256::digest(&bytes))?;
    if read_regular(&root.join(COMPLETE))? != seal.as_bytes() {
        return Err(invalid("unrecognized or changed completion receipt"));
    }
    let manifest: Manifest = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
    let snapshot = manifest.snapshot.as_ref().ok_or_else(|| invalid("legacy generation"))?;
    if manifest.generation.is_some() || name.strip_prefix(PREFIX) != Some(snapshot.id.as_str())
        || snapshot.scope != scope
    {
        return Err(invalid("not a completed generation of this source"));
    }
    validate_manifest(&manifest, true, job)?;
    Ok((manifest, seal))
}

fn current(target: &Path, job: &Job) -> io::Result<PathBuf> {
    let data = read_regular(&target.join(MANIFEST_NAME))?;
    let manifest: Manifest = serde_json::from_slice(&data).map_err(io::Error::other)?;
    validate_manifest(&manifest, true, job)?;
    manifest.generation.ok_or_else(|| invalid("no active generation"))
}

fn collect<'a>(
    target: &'a Path,
    scope: &str,
    keep: usize,
    job: &Job,
    eligible: &mut Vec<Generation<'a>>,
) -> io::Result<()> {
    let head = match current(target, job) {
        Ok(head) => head,
        Err(error) => {
            job.check()?;
            if error.kind() != io::ErrorKind::NotFound { warn_preserved(job, target, &error); }
            return Ok(());
        }
    };
    let mut generations = Vec::new();
    for entry in fs::read_dir(target)? {
        job.check()?;
        let entry = entry?;
        let Ok(name) = entry.file_name().into_string() else { continue };
        if name.starts_with(".handrel-purging-") {
            warn_preserved(job, &entry.path(), &invalid("interrupted retirement; inspect manually"));
            continue;
        }
        if !name.starts_with(PREFIX) { continue; }
        let (manifest, seal) = match load_generation(target, &name, scope, job) {
            Ok(verified) => verified,
            Err(error) => {
                job.check()?;
                warn_preserved(job, &entry.path(), &error);
                continue;
            }
        };
        generations.push(Generation {
            target,
            name,
            bytes: manifest.total_bytes()?,
            snapshot: manifest.snapshot.expect("verified generation"),
            seal,
        });
    }
    generations.sort_unstable_by(|a, b| {
        b.snapshot.completed_at.cmp(&a.snapshot.completed_at).then_with(|| b.name.cmp(&a.name))
    });
    eligible.extend(generations.into_iter().skip(keep.max(1)).filter(|g| head != Path::new(&g.name)));
    Ok(())
}

impl Generation<'_> {
    /// Walk the actual tree as well as the manifest: a matching set of hashes is
    /// not enough if there is another file, empty directory, mount or symlink.
    fn verify(&self, job: &Job) -> io::Result<Manifest> {
        let (manifest, seal) = load_generation(self.target, &self.name, &self.snapshot.scope, job)?;
        if self.seal != seal || current(self.target, job)? == Path::new(&self.name) {
            return Err(invalid("generation changed or is now active"));
        }
        let root = self.target.join(&self.name);
        let device = volume(self.target)?;
        #[cfg(windows)]
        reject_extra_streams(&root, true)?;
        let mut expected: HashSet<_> = manifest.directories.iter().map(PathBuf::as_path)
            .chain(manifest.files.iter().map(|f| f.path.as_path()))
            .chain([Path::new(COMPLETE), Path::new(MANIFEST_NAME)])
            .collect();
        for relative in std::iter::once(Path::new("")).chain(manifest.directories.iter().map(PathBuf::as_path)) {
            job.check()?;
            let directory = root.join(relative);
            if volume(&directory)? != device { return Err(invalid("generation crosses a filesystem boundary")); }
            for entry in fs::read_dir(directory)? {
                job.check()?;
                let entry = entry?;
                let path = relative.join(entry.file_name());
                if !expected.remove(path.as_path()) {
                    return Err(invalid(format!("unexpected entry: {}", path.display())));
                }
                let metadata = fs::symlink_metadata(entry.path())?;
                crate::platform::validate_file_type(&metadata)?;
                #[cfg(windows)]
                reject_extra_streams(&entry.path(), metadata.is_dir())?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if metadata.dev() != device
                        || (metadata.is_file() && (metadata.nlink() != 1 || metadata.mode() & 0o7777 != 0o600))
                    {
                        return Err(invalid("linked, mounted or permission-changed generation entry"));
                    }
                }
            }
        }
        if !expected.is_empty() { return Err(invalid("incomplete generation")); }
        for file in &manifest.files {
            let path = root.join(&file.path);
            let metadata = fs::symlink_metadata(&path)?;
            let modified = file.metadata.as_ref().ok_or_else(|| invalid("missing file metadata"))?.modified()?;
            if metadata.len() != file.size || metadata.modified()? != modified
                || metadata.permissions().readonly() || calculate_hash(&path, job)? != file.hash
            {
                return Err(invalid(format!("modified file: {}", path.display())));
            }
        }
        Ok(manifest)
    }

    fn purge(&self, manifest: &Manifest, job: &Job) -> io::Result<()> {
        // Retire the entire generation atomically before unlinking individual
        // files. A crash cannot leave a half-deleted tree advertised as restorable.
        let target = storage::open_directory(self.target)?;
        let retired = format!(".handrel-purging-{}", self.snapshot.id);
        if current(self.target, job)? == Path::new(&self.name)
            || read_regular(&self.target.join(&self.name).join(COMPLETE))? != self.seal.as_bytes()
        {
            return Err(invalid("generation changed before cleanup"));
        }
        job.check()?;
        storage::publish_new_entry(&target, self.name.as_ref(), &target, retired.as_ref())?;
        let root = self.target.join(&retired);
        let directory = storage::open_directory(&root)?;
        for file in &manifest.files {
            let parent = storage::open_directory(&root.join(file.path.parent().unwrap()))?;
            parent.remove_file(file.path.file_name().unwrap())?;
        }
        for path in manifest.directories.iter().rev() {
            let parent = storage::open_directory(&root.join(path.parent().unwrap()))?;
            parent.remove_dir(path.file_name().unwrap())?;
        }
        directory.remove_file(MANIFEST_NAME)?;
        directory.remove_file(COMPLETE)?;
        drop(directory);
        target.remove_dir(&retired)?;
        #[cfg(unix)]
        crate::platform::sync_directory(self.target)?;
        job.emit(Event::Applied { path: &self.target.join(&self.name) });
        Ok(())
    }
}

fn require_source(source: &Path, expected_scope: &str) -> io::Result<()> {
    let metadata = fs::symlink_metadata(source)?;
    crate::platform::validate_file_type(&metadata)?;
    let root = if metadata.is_dir() {
        source
    } else {
        let parent = source.parent().ok_or_else(|| invalid("no source parent"))?;
        let directory = storage::open_directory(parent)?;
        let mut options = cap_std::fs::OpenOptions::new();
        options.read(true);
        storage::open_file_nofollow(&directory, source.file_name().unwrap(), &options)?;
        parent
    };
    if scope(source, root)? != expected_scope {
        return Err(invalid("source filesystem changed during backup"));
    }
    Ok(())
}

pub(super) fn rotate(
    targets: &[PathBuf],
    source: &Path,
    scope: &str,
    incoming: u64,
    config: &RetentionConfig,
    job: &Job,
) -> io::Result<()> {
    if !config.enabled { return Ok(()); }
    let mut groups = BTreeMap::<u64, Vec<&Path>>::new();
    for target in targets {
        job.check()?;
        groups.entry(volume(target)?).or_default().push(target);
    }
    // Several destinations can draw from the same free space. Budget for every
    // full copy and choose the oldest eligible generation on that volume first.
    'volumes: for group in groups.values() {
        let incoming = incoming.checked_mul(group.len() as u64).ok_or_else(|| invalid("backup size overflow"))?;
        let initial = local_space(group[0])?;
        let goal = config.threshold_goal(initial);
        if matches!(config.policy, RetentionPolicy::Threshold | RetentionPolicy::OnDemand)
            && goal.is_none() && config.space_needed(initial, incoming)? == 0
        {
            continue;
        }
        let mut entries = Vec::new();
        for target in group {
            collect(target, scope, config.keep_last, job, &mut entries)?;
        }
        let now = SystemTime::now();
        let mut space = initial;
        let mut candidates: Vec<_> = entries.iter().enumerate().map(|(index, entry)| Candidate {
            id: index.to_string(), deleted_at: entry.snapshot.completed_at, bytes: entry.bytes,
        }).collect();
        loop {
            // Keep the original high-water trigger active throughout this pass,
            // even if reclaiming fewer physical bytes than expected requires a
            // second plan. The actual free space is checked before each purge.
            let holding = goal.is_some_and(|g| space.available < g) && space.available > initial.available;
            let (planning_space, pending) = if holding {
                (initial, incoming.saturating_sub(space.available - initial.available))
            } else {
                (space, incoming)
            };
            let selected = plan(config, now, Some(planning_space), pending, &candidates)?;
            if selected.is_empty() {
                if config.space_needed(space, incoming)? > 0 {
                    return Err(io::Error::new(io::ErrorKind::StorageFull, "not enough space for the backup and reserve"));
                }
                break;
            }
            let mut attempted = HashSet::new();
            if config.space_needed(space, incoming)? > 0 && selected.len() > 1 {
                // Do not sacrifice a good generation for a transfer which cannot
                // fit because some of the other selected generations are damaged.
                for id in &selected {
                    let entry = &entries[id.parse::<usize>().map_err(io::Error::other)?];
                    if let Err(error) = entry.verify(job) {
                        job.check()?;
                        warn_preserved(job, &entry.target.join(&entry.name), &error);
                        attempted.insert(id.clone());
                    }
                }
                if !attempted.is_empty() {
                    candidates.retain(|c| !attempted.contains(&c.id));
                    continue;
                }
            }
            for id in selected {
                let entry = &entries[id.parse::<usize>().map_err(io::Error::other)?];
                attempted.insert(id);
                if !config.expired(entry.snapshot.completed_at, now)
                    && config.space_needed(space, incoming)? == 0
                    && goal.is_none_or(|available| space.available >= available)
                {
                    continue 'volumes;
                }
                job.check()?;
                match entry.verify(job) {
                    Ok(manifest) => {
                        space = local_space(group[0])?;
                        if !config.expired(entry.snapshot.completed_at, now)
                            && config.space_needed(space, incoming)? == 0
                            && goal.is_none_or(|available| space.available >= available)
                        {
                            continue 'volumes;
                        }
                        require_source(source, scope)?;
                        if let Err(error) = entry.purge(&manifest, job) {
                            job.check()?;
                            return Err(io::Error::new(error.kind(), format!(
                                "could not retire {}: {error}; check {} for interrupted cleanup",
                                entry.name, entry.target.display()
                            )));
                        }
                    }
                    Err(error) => {
                        job.check()?;
                        warn_preserved(job, &entry.target.join(&entry.name), &error);
                    }
                }
                space = local_space(group[0])?;
            }
            candidates.retain(|c| !attempted.contains(&c.id));
            if candidates.is_empty() && config.space_needed(space, incoming)? == 0 { break; }
        }
    }
    Ok(())
}

