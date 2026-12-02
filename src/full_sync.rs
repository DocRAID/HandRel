use crate::configure::SourceConfig;
use crate::remote_sync::is_temp_path;
use crate::sync_queue::is_internal_path;
use crate::util::{calculate_hash, validate_local_path, PathState, RemoteSync};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, PartialEq, Eq)]
enum Difference {
    Contents,
    SourceOnly,
    TargetOnly,
    TypeConflict,
}

#[derive(Debug, PartialEq, Eq)]
enum Choice {
    Source,
    Target,
    Skip,
}

pub(crate) fn run(
    remote: &RemoteSync,
    roots: &[PathBuf],
    source: &SourceConfig,
) -> io::Result<BTreeMap<PathBuf, PathState>> {
    let stdout = io::stdout();
    let mut output = stdout.lock();
    writeln!(
        output,
        "Initial full SHA256 comparison (extra files are preserved):"
    )?;
    for root in roots {
        writeln!(
            output,
            "  {} -> {}",
            root.display(),
            remote.remote_path(root)?
        )?;
    }
    let local = local_snapshot(roots, source.reflect_temporary_file)?;
    let mut target = remote.snapshot(roots)?;
    filter_snapshot(&mut target, roots, source.reflect_temporary_file);
    let differences = differences(&local, &target);
    let mut synchronized: BTreeMap<_, _> = local
        .iter()
        .filter(|(path, state)| target.get(*path) == Some(*state))
        .map(|(path, state)| (path.clone(), state.clone()))
        .collect();
    if differences.is_empty() {
        writeln!(output, "No differences in the watched scope.")?;
        return Ok(synchronized);
    }
    for (path, difference) in &differences {
        let label = match difference {
            Difference::Contents => "contents differ",
            Difference::SourceOnly => "source only",
            Difference::TargetOnly => "target only",
            Difference::TypeConflict => "file/directory conflict",
        };
        writeln!(output, "  {label}: {}", path.display())?;
    }
    if differences
        .values()
        .any(|value| *value == Difference::TypeConflict)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "file/directory conflicts must be resolved before initial sync; nothing was changed",
        ));
    }
    let choice = select(&mut io::stdin().lock(), &mut output)?;
    if choice == Choice::Skip {
        return Ok(BTreeMap::new());
    }
    drop(output);
    let (basis, destination) = if choice == Choice::Source {
        (&local, &target)
    } else {
        (&target, &local)
    };
    for (path, state) in basis {
        if destination.get(path) == Some(state) {
            continue;
        }
        ensure_unchanged(path, target.get(path), remote.path_state(path)?.as_ref())?;
        ensure_unchanged(path, local.get(path), local_state(path)?.as_ref())?;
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
        synchronized.insert(path.clone(), state.clone());
    }
    Ok(synchronized)
}

fn differences(
    source: &BTreeMap<PathBuf, PathState>,
    target: &BTreeMap<PathBuf, PathState>,
) -> BTreeMap<PathBuf, Difference> {
    let mut result = BTreeMap::new();
    for (path, state) in source {
        let difference = match target.get(path) {
            Some(other) if other == state => continue,
            Some(PathState::File(_)) if matches!(state, PathState::File(_)) => Difference::Contents,
            Some(_) => Difference::TypeConflict,
            None => Difference::SourceOnly,
        };
        result.insert(path.clone(), difference);
    }
    for path in target.keys() {
        if !source.contains_key(path) {
            result.insert(path.clone(), Difference::TargetOnly);
        }
    }
    result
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

fn local_snapshot(
    roots: &[PathBuf],
    reflect_temporary: bool,
) -> io::Result<BTreeMap<PathBuf, PathState>> {
    local_snapshot_filtered(roots, reflect_temporary, |_| Ok(false))
}

pub(crate) fn local_snapshot_filtered(
    roots: &[PathBuf], reflect_temporary: bool,
    excluded_extra: impl Fn(&Path) -> io::Result<bool>,
) -> io::Result<BTreeMap<PathBuf, PathState>> {
    let mut snapshot = BTreeMap::new();
    for root in roots {
        scan_local_filtered(root, reflect_temporary, true, &mut snapshot, &excluded_extra)?;
    }
    Ok(snapshot)
}

#[cfg(test)]
fn scan_local(
    path: &Path,
    reflect_temporary: bool,
    allow_missing: bool,
    snapshot: &mut BTreeMap<PathBuf, PathState>,
) -> io::Result<()> {
    scan_local_filtered(path, reflect_temporary, allow_missing, snapshot, &|_| Ok(false))
}

fn scan_local_filtered(
    path: &Path, reflect_temporary: bool, allow_missing: bool,
    snapshot: &mut BTreeMap<PathBuf, PathState>,
    excluded_extra: &impl Fn(&Path) -> io::Result<bool>,
) -> io::Result<()> {
    if excluded_extra(path)? { return Ok(()); }
    if excluded(path, reflect_temporary) || snapshot.contains_key(path) {
        return Ok(());
    }
    let Some(state) = local_state(path)? else {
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
            scan_local_filtered(&entry?.path(), reflect_temporary, false, snapshot, excluded_extra)?;
        }
    }
    Ok(())
}

pub(crate) fn local_state(path: &Path) -> io::Result<Option<PathState>> {
    let path = validate_local_path(path)?;
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_dir() => Ok(Some(PathState::Directory)),
        Ok(metadata) if metadata.is_file() => Ok(Some(PathState::File(calculate_hash(&path)?))),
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

fn select(input: &mut impl BufRead, output: &mut impl Write) -> io::Result<Choice> {
    let mut line = String::new();
    loop {
        write!(
            output,
            "Initial sync basis: 1 source [Enter], 2 target, 3 skip: "
        )?;
        output.flush()?;
        line.clear();
        if input.read_line(&mut line)? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "initial sync selection requires explicit input",
            ));
        }
        match line.trim() {
            "" if line.ends_with('\n') => return Ok(Choice::Source),
            "1" => return Ok(Choice::Source),
            "" => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "press Enter to select the source basis",
                ));
            }
            "2" => return Ok(Choice::Target),
            "3" => return Ok(Choice::Skip),
            _ => writeln!(output, "Choose 1, 2, or 3.")?,
        }
    }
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
        assert_eq!(
            differences(&source, &target),
            BTreeMap::from([
                (PathBuf::from("conflict"), Difference::TypeConflict),
                (PathBuf::from("different"), Difference::Contents),
                (PathBuf::from("source-only"), Difference::SourceOnly),
                (PathBuf::from("target-only"), Difference::TargetOnly),
            ])
        );
        assert_eq!(
            differences(&target, &source)[Path::new("conflict")],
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
            scan_local(&watched.join("vanished"), false, false, &mut snapshot)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn selection_requires_input_and_repeats_invalid_choices() {
        let mut output = Vec::new();
        for input in ["", " ", "invalid\n"] {
            assert_eq!(
                select(&mut input.as_bytes(), &mut output)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::UnexpectedEof
            );
        }
        for (input, expected) in [
            ("\n", Choice::Source),
            ("1\n", Choice::Source),
            ("2\n", Choice::Target),
            ("3\n", Choice::Skip),
            ("invalid\n2\n", Choice::Target),
        ] {
            assert_eq!(
                select(&mut input.as_bytes(), &mut output).unwrap(),
                expected
            );
        }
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
