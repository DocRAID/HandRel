use crate::configure::SourceConfig;
use crate::remote_sync::is_temp_path;
use crate::sync_queue::is_internal_path;
use crate::util::{calculate_hash, validate_local_path, PathState, RemoteSync};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Difference {
    Contents,
    SourceOnly,
    TargetOnly,
    TypeConflict,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    Source,
    Target,
    Skip,
}

/// Called with the complete comparison, including empty or conflicting results.
/// Return immediately in those two cases: the choice is ignored. For interactive
/// selection, the caller is responsible for unblocking the callback on cancellation.
pub type ChooseSync<'a> = dyn FnMut(&BTreeMap<PathBuf, Difference>) -> io::Result<Choice> + 'a;

fn initial_choice(
    differences: &BTreeMap<PathBuf, Difference>,
    job: &crate::Job,
    choose: &mut ChooseSync<'_>,
) -> io::Result<Choice> {
    job.check()?;
    let choice = choose(differences)?;
    job.check()?;
    if differences.values().any(|d| *d == Difference::TypeConflict) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "file/directory conflicts must be resolved before initial sync; nothing was changed",
        ));
    }
    Ok(choice)
}

pub(crate) fn run(
    remote: &RemoteSync,
    roots: &[PathBuf],
    source: &SourceConfig,
    choose: &mut ChooseSync<'_>,
    queue: &mut crate::sync_queue::ActionQueue,
) -> io::Result<BTreeMap<PathBuf, PathState>> {
    let job = remote.job();
    for root in roots {
        job.check()?;
        job.emit(crate::Event::Comparing {
            local: root,
            remote: &remote.remote_path(root)?,
        });
    }
    job.check()?;
    job.emit(crate::Event::Scanning);
    let mut local = local_snapshot_filtered(roots, source.reflect_temporary_file, job, |_| Ok(false))?;
    job.check()?;
    let mut target = remote.snapshot(roots)?;
    job.check()?;
    filter_snapshot(&mut target, roots, source.reflect_temporary_file);
    let differences = differences(&local, &target, job)?;
    let choice = initial_choice(&differences, job, choose)?;
    // Only matching entries establish ownership. Never adopt a target-only
    // path, even if the user skips the initial transfer.
    crate::remote_sync::ensure_roots(queue.roots())?;
    queue.compare(local.iter().filter(|(path, _)| !differences.contains_key(*path)))?;
    if differences.is_empty() {
        return Ok(local);
    }
    let (basis, preserved) = match choice {
        Choice::Source => (&local, Difference::TargetOnly),
        Choice::Target => (&target, Difference::SourceOnly),
        Choice::Skip => {
            local.retain(|path, _| !differences.contains_key(path));
            return Ok(local);
        }
    };
    let changes = differences.iter().filter(|(_, kind)| **kind != preserved);
    let total = changes.clone().count();
    for (index, (path, _)) in changes.enumerate() {
        job.check()?;
        let state = &basis[path];
        ensure_unchanged(path, target.get(path), remote.path_state(path)?.as_ref())?;
        ensure_unchanged(path, local.get(path), local_state(path, job)?.as_ref())?;
        job.check()?;
        match state {
            PathState::Directory => {
                if choice == Choice::Source {
                    remote.create_remote_dir(path)?;
                } else {
                    // Creating a missing directory never replaces existing data.
                    if let Some(parent) = path.parent() {
                        fs::create_dir_all(validate_local_path(parent)?)?;
                    }
                    fs::create_dir(validate_local_path(path)?)?;
                }
            }
            PathState::File(hash) => {
                if choice == Choice::Source {
                    remote.upload_file_verified(path, hash, target.get(path))?;
                } else {
                    remote.download_file(path, hash, local.get(path))?;
                }
            }
        }
        queue.track(path.clone(), state.clone())?;
        job.emit(crate::Event::Progress {
            path,
            completed: index + 1,
            total,
        });
    }
    job.check()?;
    // Every item on the chosen side now matches, including unchanged entries.
    Ok(if choice == Choice::Source { local } else { target })
}

fn differences(
    source: &BTreeMap<PathBuf, PathState>,
    target: &BTreeMap<PathBuf, PathState>,
    job: &crate::Job,
) -> io::Result<BTreeMap<PathBuf, Difference>> {
    let mut result = BTreeMap::new();
    for (path, state) in source {
        job.check()?;
        let difference = match target.get(path) {
            Some(other) if other == state => continue,
            Some(PathState::File(_)) if matches!(state, PathState::File(_)) => Difference::Contents,
            Some(_) => Difference::TypeConflict,
            None => Difference::SourceOnly,
        };
        result.insert(path.clone(), difference);
    }
    for path in target.keys() {
        job.check()?;
        if !source.contains_key(path) {
            result.insert(path.clone(), Difference::TargetOnly);
        }
    }
    Ok(result)
}

fn excluded(path: &Path, reflect_temporary: bool) -> bool {
    path.ancestors().any(|ancestor| {
        is_internal_path(ancestor) || (!reflect_temporary && is_temp_path(ancestor))
    })
}

fn filter_snapshot(
    snapshot: &mut BTreeMap<PathBuf, PathState>,
    roots: &[PathBuf],
    reflect_temporary: bool,
) {
    snapshot.retain(|path, _| {
        roots.iter().any(|root| path.starts_with(root)) && !excluded(path, reflect_temporary)
    });
}

pub(crate) fn local_snapshot_filtered(
    roots: &[PathBuf],
    reflect_temporary: bool,
    job: &crate::Job,
    excluded_extra: impl Fn(&Path) -> io::Result<bool>,
) -> io::Result<BTreeMap<PathBuf, PathState>> {
    let mut snapshot = BTreeMap::new();
    for root in roots {
        scan_local_filtered(root, reflect_temporary, true, &mut snapshot, job, &excluded_extra)?;
    }
    Ok(snapshot)
}

fn scan_local_filtered(
    path: &Path,
    reflect_temporary: bool,
    allow_missing: bool,
    snapshot: &mut BTreeMap<PathBuf, PathState>,
    job: &crate::Job,
    excluded_extra: &impl Fn(&Path) -> io::Result<bool>,
) -> io::Result<()> {
    job.check()?;
    if excluded_extra(path)? || excluded(path, reflect_temporary) || snapshot.contains_key(path) {
        return Ok(());
    }
    let Some(state) = local_state(path, job)? else {
        return if allow_missing {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("entry disappeared during initial scan: {}", path.display()),
            ))
        };
    };
    let directory = state == PathState::Directory;
    snapshot.insert(path.to_path_buf(), state);
    if directory {
        for entry in fs::read_dir(path)? {
            scan_local_filtered(
                &entry?.path(),
                reflect_temporary,
                false,
                snapshot,
                job,
                excluded_extra,
            )?;
        }
    }
    Ok(())
}

pub(crate) fn local_state(path: &Path, job: &crate::Job) -> io::Result<Option<PathState>> {
    job.check()?;
    let path = validate_local_path(path)?;
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_dir() => Ok(Some(PathState::Directory)),
        Ok(metadata) if metadata.is_file() => Ok(Some(PathState::File(calculate_hash(&path, job)?))),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "symlink or special file is not supported: {}",
                path.display()
            ),
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn ensure_unchanged(
    path: &Path,
    expected: Option<&PathState>,
    current: Option<&PathState>,
) -> io::Result<()> {
    if expected != current {
        return Err(io::Error::other(format!(
            "path changed since initial comparison; stopping without overwriting it: {}",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            loop {
                let path = std::env::temp_dir().join(format!(
                    "handrel-full-{}-{}",
                    std::process::id(),
                    NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
                ));
                match fs::create_dir(&path) {
                    Ok(()) => return Self(fs::canonicalize(path).expect("canonicalize fixture directory")),
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(error) => panic!("create fixture: {error}"),
                }
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn file(hash: &str) -> PathState {
        PathState::File(hash.into())
    }

    fn local_snapshot(
        roots: &[PathBuf],
        reflect_temporary: bool,
    ) -> io::Result<BTreeMap<PathBuf, PathState>> {
        local_snapshot_filtered(roots, reflect_temporary, &crate::Job::default(), |_| Ok(false))
    }

    #[test]
    fn classifies_hashes_one_sided_paths_and_type_conflicts() {
        let source = BTreeMap::from([
            (PathBuf::from("equal"), file("same")),
            (PathBuf::from("directory"), PathState::Directory),
            (PathBuf::from("different"), file("source")),
            (PathBuf::from("source-only"), file("source")),
            (PathBuf::from("conflict"), PathState::Directory),
        ]);
        let target = BTreeMap::from([
            (PathBuf::from("equal"), file("same")),
            (PathBuf::from("directory"), PathState::Directory),
            (PathBuf::from("different"), file("target")),
            (PathBuf::from("target-only"), PathState::Directory),
            (PathBuf::from("conflict"), file("target")),
        ]);
        let job = crate::Job::default();
        assert_eq!(
            differences(&source, &target, &job).unwrap(),
            BTreeMap::from([
                (PathBuf::from("conflict"), Difference::TypeConflict),
                (PathBuf::from("different"), Difference::Contents),
                (PathBuf::from("source-only"), Difference::SourceOnly),
                (PathBuf::from("target-only"), Difference::TargetOnly),
            ])
        );
        assert_eq!(
            differences(&target, &source, &job).unwrap()[Path::new("conflict")],
            Difference::TypeConflict
        );
    }

    #[test]
    fn scans_only_watched_files_and_directories_including_empty_dirs() {
        let fixture = Fixture::new();
        let directory = fixture.0.join("watched");
        let single = fixture.0.join("single");
        fs::create_dir_all(directory.join("empty")).unwrap();
        fs::write(directory.join("file"), b"abc").unwrap();
        fs::write(&single, b"abc").unwrap();
        fs::write(fixture.0.join("unwatched"), b"other").unwrap();
        let roots = [directory.clone(), single.clone(), directory.join("file")];
        let snapshot = local_snapshot(&roots, false).unwrap();
        assert_eq!(snapshot.len(), 4);
        assert_eq!(snapshot[&directory], PathState::Directory);
        assert_eq!(snapshot[&directory.join("empty")], PathState::Directory);
        assert_eq!(
            snapshot[&single],
            file("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert!(!snapshot.contains_key(&fixture.0.join("unwatched")));
        assert!(local_snapshot(&[fixture.0.join("absent")], false)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn filters_temporary_subtrees_and_internal_entries_on_both_sides() {
        let fixture = Fixture::new();
        fs::create_dir_all(fixture.0.join("cache.tmp/nested")).unwrap();
        fs::write(fixture.0.join("cache.tmp/nested/ordinary"), b"ignored").unwrap();
        fs::write(fixture.0.join("draft~"), b"ignored").unwrap();
        fs::write(fixture.0.join(".handrel-sync-queue.json"), b"internal").unwrap();
        fs::write(fixture.0.join("kept"), b"kept").unwrap();
        let roots = [fixture.0.clone(), fixture.0.join("cache.tmp/nested")];
        let snapshot = local_snapshot(&roots, false).unwrap();
        assert_eq!(snapshot.len(), 2);
        let mut remote = local_snapshot(&roots, true).unwrap();
        assert_eq!(remote.len(), 6);
        remote.insert(
            fixture.0.join(".handrel-sync-queue.json"),
            file("internal"),
        );
        remote.insert(fixture.0.with_extension("outside"), file("outside"));
        filter_snapshot(&mut remote, &roots, false);
        assert_eq!(remote, snapshot);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinks_but_never_traverses_excluded_subtrees_or_siblings() {
        use std::os::unix::fs::symlink;
        let fixture = Fixture::new();
        let watched = fixture.0.join("watched");
        fs::create_dir_all(watched.join("ignored.tmp")).unwrap();
        symlink("missing", watched.join("ignored.tmp/link")).unwrap();
        symlink("missing", fixture.0.join("unwatched-link")).unwrap();
        assert!(local_snapshot(std::slice::from_ref(&watched), false).is_ok());
        assert!(local_snapshot(std::slice::from_ref(&watched), true).is_err());
        symlink("missing", watched.join("link")).unwrap();
        assert!(local_snapshot(std::slice::from_ref(&watched), false).is_err());
        assert!(local_snapshot(&[watched.join("link/child")], false).is_err());
        let mut snapshot = BTreeMap::new();
        assert_eq!(
            scan_local_filtered(
                &watched.join("vanished"),
                false,
                false,
                &mut snapshot,
                &crate::Job::default(),
                &|_| Ok(false),
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn conflicting_comparison_is_visible_but_cannot_be_applied() {
        let conflicts = BTreeMap::from([(PathBuf::from("path"), Difference::TypeConflict)]);
        let mut reported = None;
        let error = initial_choice(&conflicts, &crate::Job::default(), &mut |items| {
            reported = items.get(Path::new("path")).copied();
            Ok(Choice::Source)
        })
        .unwrap_err();
        assert_eq!(reported, Some(Difference::TypeConflict));
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn cancellation_while_choosing_prevents_copy() {
        let job = crate::Job::default();
        let changes = BTreeMap::from([(PathBuf::from("path"), Difference::Contents)]);
        let result = initial_choice(&changes, &job, &mut |_| {
            job.cancel();
            Ok(Choice::Target)
        });
        assert!(result.is_err());
    }

    #[test]
    fn concurrent_change_checks_include_new_destinations_and_type_changes() {
        let path = Path::new("file");
        let original = file("old");
        let changed = file("new");
        assert!(ensure_unchanged(path, None, None).is_ok());
        assert!(ensure_unchanged(path, Some(&original), Some(&original)).is_ok());
        assert!(ensure_unchanged(path, None, Some(&original)).is_err());
        assert!(ensure_unchanged(path, Some(&original), None).is_err());
        assert!(ensure_unchanged(path, Some(&original), Some(&changed)).is_err());
        assert!(ensure_unchanged(path, Some(&original), Some(&PathState::Directory)).is_err());
    }
}
