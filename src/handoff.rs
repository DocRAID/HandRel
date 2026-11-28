use crate::configure::{DeletePolicy, ProfileConfig};
use crate::storage;
use cap_std::fs::{Dir, OpenOptions};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use unicode_normalization::UnicodeNormalization;

pub const UNSUPPORTED_ATTRIBUTES: &str = "UID/GID, ACL and xattr are not transferred; POSIX modes only when both peers support them";
static PROBE_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntryKind { File, Directory }

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub kind: EntryKind,
    pub size: u64,
    pub sha256: Option<String>,
    pub unix_mode: Option<u32>,
}

pub type Manifest = BTreeMap<String, BTreeMap<String, Entry>>;

pub struct Scan {
    pub manifest: Manifest,
    pub native_paths: BTreeMap<String, BTreeMap<String, PathBuf>>,
}

pub fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

pub fn is_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

pub fn valid_id(value: &str) -> bool {
    (1..=64).contains(&value.len()) && value.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

fn validate_wire_component(name: &str, windows: bool) -> io::Result<()> {
    if name.is_empty() || matches!(name, "." | "..") || name.contains(['/', '\\', '\0'])
        || (name.as_bytes().get(1) == Some(&b':') && name.as_bytes()[0].is_ascii_alphabetic())
        || name.nfc().ne(name.chars())
    {
        return Err(invalid("wire names must be NFC relative components without separators or drive prefixes"));
    }
    if windows {
        let stem = name.split('.').next().unwrap().to_ascii_uppercase();
        if name.chars().any(|c| c <= '\u{1f}' || "<>:\"|?*".contains(c))
            || name.ends_with(['.', ' '])
            || matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
            || ((stem.starts_with("COM") || stem.starts_with("LPT"))
                && matches!(&stem[3..], "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"))
        {
            return Err(invalid(format!("unsupported Windows name: {name}")));
        }
    }
    Ok(())
}

pub fn validate_wire_path(path: &str, windows: bool) -> io::Result<()> {
    if path.is_empty() { return Err(invalid("empty wire path")); }
    for component in path.split('/') { validate_wire_component(component, windows)?; }
    Ok(())
}

pub fn validate_manifest(manifest: &Manifest, windows: bool) -> io::Result<()> {
    for (mapping, entries) in manifest {
        if !valid_id(mapping) { return Err(invalid("invalid mapping ID")); }
        for (path, entry) in entries {
            validate_wire_path(path, windows)?;
            match entry.kind {
                EntryKind::Directory if entry.size != 0 || entry.sha256.is_some() => return Err(invalid("invalid directory entry")),
                EntryKind::File if !entry.sha256.as_deref().is_some_and(is_digest) => return Err(invalid("invalid file digest")),
                _ => {}
            }
            if entry.unix_mode.is_some_and(|mode| mode & !0o777 != 0) { return Err(invalid("invalid POSIX mode")); }
            if let Some((parent, _)) = path.rsplit_once('/') {
                if !entries.get(parent).is_some_and(|entry| entry.kind == EntryKind::Directory) {
                    return Err(invalid("manifest parent directory is missing"));
                }
            }
        }
    }
    Ok(())
}

fn exclusions(profile: &ProfileConfig) -> io::Result<GlobSet> {
    let mut builder = GlobSetBuilder::new();
    for pattern in &profile.exclude {
        builder.add(GlobBuilder::new(pattern).literal_separator(true).build().map_err(|err| invalid(err.to_string()))?);
    }
    builder.build().map_err(|err| invalid(err.to_string()))
}

pub fn scan_profile(profile: &ProfileConfig, source: bool, unix_mode: bool) -> io::Result<Scan> {
    let excludes = exclusions(profile)?;
    let mut scan = Scan { manifest: BTreeMap::new(), native_paths: BTreeMap::new() };
    for mapping in &profile.paths {
        let mut entries = BTreeMap::new();
        let mut native = BTreeMap::new();
        match storage::open_directory(&mapping.local_path) {
            Ok(root) => scan_directory(&root, Path::new(""), "", &excludes, unix_mode, &mut entries, &mut native)?,
            Err(err) if !source && err.kind() == io::ErrorKind::NotFound => {
                existing_parent(&mapping.local_path)?;
            }
            Err(err) => return Err(err),
        }
        scan.manifest.insert(mapping.id.clone(), entries);
        scan.native_paths.insert(mapping.id.clone(), native);
    }
    validate_manifest(&scan.manifest, cfg!(windows))?;
    Ok(scan)
}

fn scan_directory(
    directory: &Dir, native_parent: &Path, wire_parent: &str, excludes: &GlobSet,
    modes: bool, entries: &mut BTreeMap<String, Entry>, native: &mut BTreeMap<String, PathBuf>,
) -> io::Result<()> {
    for item in directory.entries()? {
        let item = item?;
        let name = item.file_name();
        let text = name.to_str().ok_or_else(|| invalid("non-UTF8 filename"))?;
        let component: String = text.nfc().collect();
        validate_wire_component(&component, cfg!(windows))?;
        let path = if wire_parent.is_empty() { component } else { format!("{wire_parent}/{component}") };
        if excludes.is_match(&path) || excludes.is_match(format!("{path}/")) { continue; }
        if entries.contains_key(&path) { return Err(invalid(format!("NFC filename collision: {path}"))); }
        let relative = native_parent.join(&name);
        let metadata = directory.symlink_metadata(&name)?;
        if metadata.is_symlink() || (!metadata.is_file() && !metadata.is_dir()) {
            return Err(invalid(format!("links and special files are unsupported: {path}")));
        }
        #[cfg(windows)]
        {
            use cap_std::fs::MetadataExt;
            if metadata.file_attributes() & 0x400 != 0 { return Err(invalid("reparse point")); }
        }
        if path.split('/').any(|part| part == ".git") {
            if text.ends_with(".lock") || matches!(text, "MERGE_HEAD" | "CHERRY_PICK_HEAD" | "REVERT_HEAD" | "rebase-merge" | "rebase-apply") {
                return Err(invalid("Git operation in progress; stop Git/editor activity before handoff"));
            }
            if text == ".git" {
                if !metadata.is_dir() { return Err(invalid("Git worktree pointers cannot be snapshotted within this root")); }
                eprintln!("Handoff includes .git: stop Git/editor activity; no atomic Git snapshot is guaranteed");
            }
        }
        let mode = {
            #[cfg(unix)]
            {
                use cap_std::fs::PermissionsExt;
                modes.then(|| metadata.permissions().mode() & 0o777)
            }
            #[cfg(not(unix))]
            { let _ = modes; None }
        };
        let entry = if metadata.is_dir() {
            let child = storage::open_dir_nofollow(directory, &name)?;
            let entry = Entry { kind: EntryKind::Directory, size: 0, sha256: None, unix_mode: mode };
            entries.insert(path.clone(), entry.clone());
            native.insert(path.clone(), relative.clone());
            scan_directory(&child, &relative, &path, excludes, modes, entries, native)?;
            continue;
        } else {
            let mut options = OpenOptions::new();
            options.read(true);
            let file = storage::open_file_nofollow(directory, &name, &options)?;
            let before = file.metadata()?;
            let mut reader = io::BufReader::with_capacity(64 * 1024, file);
            let hash = crate::util::hash_reader(&mut reader)?;
            let after = reader.get_ref().metadata()?;
            if before.len() != after.len() || before.modified()? != after.modified()? {
                return Err(invalid(format!("file changed during scan: {path}")));
            }
            Entry { kind: EntryKind::File, size: after.len(), sha256: Some(hash), unix_mode: mode }
        };
        entries.insert(path.clone(), entry);
        native.insert(path, relative);
    }
    Ok(())
}

fn existing_parent(root: &Path) -> io::Result<PathBuf> {
    let mut parent = root.to_owned();
    loop {
        match storage::open_directory(&parent) {
            Ok(_) => return Ok(parent),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if !parent.pop() { return Err(err); }
            }
            Err(err) => return Err(err),
        }
    }
}

pub fn ensure_mapping_root(root: &Path) -> io::Result<()> { crate::platform::create_dir_all(root) }

pub fn probe_names(root: &Path, source: &BTreeMap<String, Entry>, target: &BTreeMap<String, Entry>) -> io::Result<()> {
    let parent_path = existing_parent(root)?;
    let parent = storage::open_directory(&parent_path)?;
    let name = loop {
        let name = format!(".filedrust-probe-{}-{}", std::process::id(), PROBE_ID.fetch_add(1, Ordering::Relaxed));
        let mut builder = cap_std::fs::DirBuilder::new();
        #[cfg(unix)]
        { use cap_std::fs::DirBuilderExt; builder.mode(0o700); }
        match parent.create_dir_with(&name, &builder) {
            Ok(()) => break name,
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    };
    let result = (|| {
        let probe = storage::open_dir_nofollow(&parent, OsStr::new(&name))?;
        let paths: BTreeSet<&str> = source.keys().chain(target.keys()).map(String::as_str).collect();
        let mut created = BTreeSet::new();
        for path in paths {
            validate_wire_path(path, cfg!(windows))?;
            let mut directory = probe.try_clone()?;
            let mut prefix = String::new();
            for component in path.split('/') {
                if !prefix.is_empty() { prefix.push('/'); }
                prefix.push_str(component);
                if created.insert(prefix.clone()) {
                    directory.create_dir(component).map_err(|err| {
                        if err.kind() == io::ErrorKind::AlreadyExists { invalid(format!("filesystem filename alias collision: {prefix}")) } else { err }
                    })?;
                }
                directory = storage::open_dir_nofollow(&directory, OsStr::new(component))?;
            }
        }
        Ok(())
    })();
    let cleanup = parent.remove_dir_all(&name);
    result.and(cleanup)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OperationKind { CreateDir, PutFile, DeleteFile, DeleteDir }
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Operation {
    pub kind: OperationKind,
    pub mapping: String,
    pub path: String,
    pub expected_old: Option<Entry>,
    pub new: Option<Entry>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conflict { pub mapping: String, pub path: String, pub reason: String }
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub operations: Vec<Operation>,
    pub conflicts: Vec<Conflict>,
    pub expected_manifest: Manifest,
    pub approval_digest: String,
}

pub fn digest(value: &impl Serialize) -> io::Result<String> {
    Ok(format!("{:x}", Sha256::digest(serde_json::to_vec(value).map_err(io::Error::other)?)))
}

pub fn approval_digest(source_id: &str, target_id: &str, fingerprint: &str, source: &Manifest, target: &Manifest) -> io::Result<String> {
    digest(&(source_id, target_id, fingerprint, source, target))
}

pub fn baseline_key(device_a: &str, device_b: &str, fingerprint: &str) -> io::Result<String> {
    let devices = if device_a < device_b { [device_a, device_b] } else { [device_b, device_a] };
    digest(&(devices, fingerprint))
}

pub fn plan_changes(baseline: Option<&Manifest>, source: &Manifest, target: &Manifest, delete_policy: DeletePolicy) -> Plan {
    let mut plan = Plan { operations: Vec::new(), conflicts: Vec::new(), expected_manifest: source.clone(), approval_digest: String::new() };
    let mappings: BTreeSet<_> = source.keys().chain(target.keys()).chain(baseline.into_iter().flat_map(|manifest| manifest.keys())).collect();
    for mapping in mappings {
        let empty = BTreeMap::new();
        let source = source.get(mapping).unwrap_or(&empty);
        let target = target.get(mapping).unwrap_or(&empty);
        let old = baseline.and_then(|manifest| manifest.get(mapping)).unwrap_or(&empty);
        let paths: BTreeSet<_> = source.keys().chain(target.keys()).chain(old.keys()).collect();
        for path in paths {
            let s = source.get(path);
            let t = target.get(path);
            let b = old.get(path);
            if s == t { continue; }
            let conflict = if baseline.is_some() {
                if t != b { Some("Target changed independently since Baseline") }
                else if s.is_none() && delete_policy == DeletePolicy::None { Some("Source deletion is disabled; Target preserved") }
                else { None }
            } else if s.is_none() {
                Some("untracked Target entry is preserved")
            } else if t.is_some_and(|target| target.kind != s.unwrap().kind) {
                Some("initial file/directory conflict requires manual resolution")
            } else { None };
            if let Some(reason) = conflict {
                plan.conflicts.push(Conflict { mapping: mapping.clone(), path: path.clone(), reason: reason.into() });
                continue;
            }
            let replacing_type = matches!((s, t), (Some(s), Some(t)) if s.kind != t.kind);
            if s.is_none() || replacing_type {
                if let Some(t) = t {
                    plan.operations.push(Operation {
                        kind: if t.kind == EntryKind::File { OperationKind::DeleteFile } else { OperationKind::DeleteDir },
                        mapping: mapping.clone(), path: path.clone(), expected_old: Some(t.clone()), new: None,
                    });
                }
            }
            if let Some(s) = s {
                plan.operations.push(Operation {
                    kind: if s.kind == EntryKind::File { OperationKind::PutFile } else { OperationKind::CreateDir },
                    mapping: mapping.clone(), path: path.clone(), expected_old: if replacing_type { None } else { t.cloned() }, new: Some(s.clone()),
                });
            }
        }
    }
    // Any conflict blocks all operations at the application boundary.
    plan.operations.sort_by(|a, b| {
        let rank = |operation: &Operation| match operation.kind { OperationKind::DeleteFile | OperationKind::DeleteDir => 0, OperationKind::CreateDir => 1, OperationKind::PutFile => 2 };
        let depth = |operation: &Operation| operation.path.split('/').count();
        rank(a).cmp(&rank(b)).then_with(|| if rank(a) == 0 { depth(b).cmp(&depth(a)) } else { depth(a).cmp(&depth(b)) })
            .then_with(|| a.mapping.cmp(&b.mapping)).then_with(|| a.path.cmp(&b.path))
    });
    // Manifests contain only string keys and integers, so serialization cannot fail.
    plan.approval_digest = digest(&(baseline, source, target, delete_policy)).expect("serializable manifests");
    plan
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::configure::PathMapping;
    use std::fs;

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("filedrust-handoff-{}-{}", std::process::id(), PROBE_ID.fetch_add(1, Ordering::Relaxed)));
            fs::create_dir(&path).unwrap();
            Self(fs::canonicalize(path).unwrap())
        }
        fn profile(&self) -> ProfileConfig {
            ProfileConfig { peer: "b".into(), exclude: vec!["**/.cache/**".into()], conflict_policy: "abort".into(), delete_policy: DeletePolicy::TrackedOnly,
                allow_source_shutdown: false, allow_protected_paths: true,
                paths: vec![PathMapping { id: "work".into(), local_path: self.0.join("work"), remote_path: "work".into() }] }
        }
    }
    impl Drop for Fixture { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }
    fn file(text: &str) -> Entry { Entry { kind: EntryKind::File, size: text.len() as u64, sha256: Some(format!("{:x}", Sha256::digest(text))), unix_mode: None } }
    fn dir() -> Entry { Entry { kind: EntryKind::Directory, size: 0, sha256: None, unix_mode: None } }
    fn tree(items: &[(&str, Entry)]) -> Manifest { BTreeMap::from([("work".into(), items.iter().map(|(path, entry)| ((*path).into(), entry.clone())).collect())]) }

    #[test]
    fn baseline_decision_table_protects_target_changes_and_untracked_data() {
        let a = file("a"); let b = file("b"); let c = file("c");
        for (old, source, target, conflicts, operations) in [
            (Some(a.clone()), Some(a.clone()), Some(a.clone()), 0, 0),
            (Some(a.clone()), Some(b.clone()), Some(a.clone()), 0, 1),
            (Some(a.clone()), Some(a.clone()), Some(b.clone()), 1, 0),
            (Some(a.clone()), Some(b.clone()), Some(c.clone()), 1, 0),
            (Some(a.clone()), Some(b.clone()), Some(b.clone()), 0, 0),
            (Some(a.clone()), None, Some(a.clone()), 0, 1),
            (Some(a.clone()), Some(a.clone()), None, 1, 0),
            (Some(a.clone()), None, None, 0, 0),
            (None, Some(a.clone()), None, 0, 1),
            (None, None, Some(a.clone()), 1, 0),
        ] {
            let make = |entry: Option<Entry>| tree(&entry.into_iter().map(|entry| ("x", entry)).collect::<Vec<_>>());
            let plan = plan_changes(Some(&make(old)), &make(source), &make(target), DeletePolicy::TrackedOnly);
            assert_eq!((plan.conflicts.len(), plan.operations.len()), (conflicts, operations));
        }
        let old = tree(&[("x", a)]);
        assert_eq!(plan_changes(Some(&old), &tree(&[]), &old, DeletePolicy::None).conflicts.len(), 1);
    }

    #[test]
    fn initial_approval_digest_binds_roles_policies_and_exact_snapshots() {
        let source = tree(&[("x", file("new"))]);
        let target = tree(&[("x", file("old"))]);
        assert_eq!(plan_changes(None, &source, &target, DeletePolicy::TrackedOnly).operations.len(), 1);
        assert!(plan_changes(None, &target, &target, DeletePolicy::TrackedOnly).operations.is_empty());
        let digest = approval_digest("a", "b", "policy", &source, &target).unwrap();
        assert_ne!(digest, approval_digest("b", "a", "policy", &source, &target).unwrap());
        assert_ne!(digest, approval_digest("a", "b", "changed", &source, &target).unwrap());
        assert_ne!(digest, approval_digest("a", "b", "policy", &target, &target).unwrap());
        assert_eq!(baseline_key("a", "b", "policy").unwrap(), baseline_key("b", "a", "policy").unwrap());
    }

    #[test]
    fn type_conversion_removes_tracked_subtree_child_first_but_unknown_child_conflicts() {
        let old = tree(&[("x", dir()), ("x/y", file("old"))]);
        let source = tree(&[("x", file("new"))]);
        let plan = plan_changes(Some(&old), &source, &old, DeletePolicy::TrackedOnly);
        assert!(plan.conflicts.is_empty());
        assert_eq!(plan.operations.iter().map(|op| (&*op.path, op.kind)).collect::<Vec<_>>(), vec![("x/y", OperationKind::DeleteFile), ("x", OperationKind::DeleteDir), ("x", OperationKind::PutFile)]);
        assert!(plan.operations[2].expected_old.is_none());
        let target = tree(&[("x", dir()), ("x/y", file("old")), ("x/unknown", file("keep"))]);
        assert!(!plan_changes(Some(&old), &source, &target, DeletePolicy::TrackedOnly).conflicts.is_empty());
        assert!(!plan_changes(None, &source, &old, DeletePolicy::TrackedOnly).conflicts.is_empty());
        let reverse = plan_changes(Some(&source), &old, &source, DeletePolicy::TrackedOnly);
        assert_eq!(reverse.operations.iter().map(|op| op.kind).collect::<Vec<_>>(), vec![OperationKind::DeleteFile, OperationKind::CreateDir, OperationKind::PutFile]);
    }

    #[test]
    fn scans_empty_maps_directories_native_nfc_index_and_excludes() {
        let fixture = Fixture::new(); let mut profile = fixture.profile();
        fs::create_dir_all(fixture.0.join("work/empty")).unwrap();
        fs::create_dir_all(fixture.0.join("work/.cache/nested")).unwrap();
        fs::write(fixture.0.join("work/.cache/nested/skip"), b"ignored").unwrap();
        fs::write(fixture.0.join("work/e\u{301}"), b"abc").unwrap();
        let scan = scan_profile(&profile, true, false).unwrap();
        assert_eq!(scan.manifest["work"].len(), 2);
        assert_eq!(scan.manifest["work"]["é"], file("abc"));
        assert!(scan.native_paths["work"]["é"].is_relative());
        assert!(scan.native_paths["work"]["é"].to_string_lossy().contains('e') || cfg!(target_os = "macos"));
        profile.paths.push(PathMapping { id: "empty-map".into(), local_path: fixture.0.join("missing"), remote_path: "other".into() });
        assert!(scan_profile(&profile, true, false).is_err());
        let scan = scan_profile(&profile, false, false).unwrap();
        assert!(scan.manifest["empty-map"].is_empty());
        assert!(!fixture.0.join("missing").exists());
        probe_names(&fixture.0.join("missing"), &scan.manifest["work"], &BTreeMap::new()).unwrap();
        assert!(!fixture.0.join("missing").exists());
    }

    #[test]
    fn validates_wire_windows_names_and_manifest_shape() {
        for name in ["", ".", "..", "/x", "a//b", "a/../b", "C:foo", "\\server", "bad\0name", "e\u{301}"] { assert!(validate_wire_path(name, false).is_err(), "{name:?}"); }
        for name in ["CON.txt", "prn", "COM¹.x", "LPT9", "name.", "name ", "bad*name", "bad\u{1f}"] { assert!(validate_wire_path(name, true).is_err(), "{name:?}"); }
        validate_wire_path("한글/space ' quote", true).unwrap();
        assert!(validate_manifest(&tree(&[("parent/child", file("x"))]), false).is_err());
        assert!(validate_manifest(&tree(&[("x", Entry { sha256: None, ..file("x") })]), false).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_links_non_utf8_nfc_collisions_and_active_git() {
        use std::os::unix::{ffi::OsStrExt, fs::symlink};
        let fixture = Fixture::new(); let profile = fixture.profile();
        fs::create_dir(fixture.0.join("work")).unwrap();
        symlink(fixture.0.join("outside"), fixture.0.join("work/link")).unwrap();
        assert!(scan_profile(&profile, true, false).is_err());
        fs::remove_file(fixture.0.join("work/link")).unwrap();
        let bad = fixture.0.join("work").join(OsStr::from_bytes(b"bad\xff"));
        fs::write(&bad, b"bad").unwrap();
        assert!(scan_profile(&profile, true, false).is_err()); fs::remove_file(bad).unwrap();
        fs::create_dir(fixture.0.join("work/.git")).unwrap();
        fs::write(fixture.0.join("work/.git/index.lock"), b"lock").unwrap();
        assert!(scan_profile(&profile, true, false).is_err());
        fs::remove_file(fixture.0.join("work/.git/index.lock")).unwrap();
        fs::write(fixture.0.join("work/é"), b"one").unwrap();
        let decomposed = fixture.0.join("work/e\u{301}");
        match fs::OpenOptions::new().create_new(true).write(true).open(&decomposed) {
            Ok(_) => assert!(scan_profile(&profile, true, false).is_err()),
            Err(err) => assert_eq!(err.kind(), io::ErrorKind::AlreadyExists),
        }
    }

    #[test]
    fn alias_probe_uses_the_actual_filesystem_and_cleans_its_tree() {
        let fixture = Fixture::new();
        fs::create_dir(fixture.0.join("A")).unwrap();
        let distinct = match fs::create_dir(fixture.0.join("a")) {
            Ok(()) => true,
            Err(err) => { assert_eq!(err.kind(), io::ErrorKind::AlreadyExists); false }
        };
        let source = BTreeMap::from([("A".into(), file("a"))]);
        let target = BTreeMap::from([("a".into(), file("b"))]);
        assert_eq!(probe_names(&fixture.0, &source, &target).is_ok(), distinct);
        assert!(!fs::read_dir(&fixture.0).unwrap().any(|entry| entry.unwrap().file_name().to_string_lossy().starts_with(".filedrust-probe-")));
    }
}
