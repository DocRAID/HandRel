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

pub const UNSUPPORTED_ATTRIBUTES: &str = "UID/GID, ACL, xattr, Windows attributes/ADS and hardlink relationships are not transferred; POSIX modes only when both peers support them";
static PROBE_ID: AtomicU64 = AtomicU64::new(0);
pub const INTERNAL: &str = ".filedrust-handoff";
const INIT_PREFIX: &str = ".filedrust-handoff-new-";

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
            if path.split('/').next().is_some_and(|name| name == INTERNAL || name.starts_with(INIT_PREFIX)) {
                return Err(invalid("reserved internal path in manifest"));
            }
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
    scan_profile_with_internal(profile, source, unix_mode, |_, _, _| Ok(false))
}

pub fn scan_profile_with_internal(
    profile: &ProfileConfig, source: bool, unix_mode: bool,
    mut internal: impl FnMut(&str, &Dir, &OsStr) -> io::Result<bool>,
) -> io::Result<Scan> {
    let excludes = exclusions(profile)?;
    let mut scan = Scan { manifest: BTreeMap::new(), native_paths: BTreeMap::new() };
    for mapping in &profile.paths {
        let mut entries = BTreeMap::new();
        let mut native = BTreeMap::new();
        match storage::open_directory(&mapping.local_path) {
            Ok(root) => {
                let filesystem = crate::platform::filesystem_id(&*root)?;
                let mut authorized = |directory: &Dir, name: &OsStr| internal(&mapping.id, directory, name);
                scan_directory(&root, Path::new(""), "", &excludes, unix_mode, source, &mut entries, &mut native, filesystem, &mut authorized)?;
            }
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
    modes: bool, source: bool, entries: &mut BTreeMap<String, Entry>, native: &mut BTreeMap<String, PathBuf>,
    filesystem: u64, internal: &mut impl FnMut(&Dir, &OsStr) -> io::Result<bool>,
) -> io::Result<()> {
    for item in directory.entries()? {
        let item = item?;
        let name = item.file_name();
        let text = name.to_str().ok_or_else(|| invalid("non-UTF8 filename"))?;
        if wire_parent.is_empty() && (text == INTERNAL || text.starts_with(INIT_PREFIX)) {
            if internal(directory, &name)? { continue; }
            return Err(invalid("unowned reserved Handoff directory; preserve it and resolve ownership before transfer"));
        }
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
            if crate::platform::filesystem_id(&child)? != filesystem {
                return Err(io::Error::new(io::ErrorKind::Unsupported, "sub-mount mapping cannot use atomic same-filesystem staging"));
            }
            let entry = Entry { kind: EntryKind::Directory, size: 0, sha256: None, unix_mode: mode };
            entries.insert(path.clone(), entry);
            native.insert(path.clone(), relative.clone());
            scan_directory(&child, &relative, &path, excludes, modes, source, entries, native, filesystem, internal)?;
            continue;
        } else {
            let mut options = OpenOptions::new();
            options.read(true);
            let file = storage::open_file_nofollow(directory, &name, &options)?;
            if crate::platform::filesystem_id(&file)? != filesystem {
                return Err(io::Error::new(io::ErrorKind::Unsupported, "cross-filesystem mapped file"));
            }
            let before = file.metadata()?;
            let mut reader = io::BufReader::with_capacity(64 * 1024, file);
            let hash = crate::util::hash_reader(&mut reader)?;
            let after = reader.get_ref().metadata()?;
            if before.len() != after.len() || before.modified()? != after.modified()? {
                let message = format!("file changed during scan: {path}");
                return Err(if source { source_changed(message) } else { failure(3, message) });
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
                        if err.kind() == io::ErrorKind::AlreadyExists { failure(3, format!("filesystem filename alias collision: {prefix}")) } else { err }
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

#[derive(Debug)]
pub struct Failure { pub code: u8, pub retryable: bool, pub(crate) message: String }
impl std::fmt::Display for Failure { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(&self.message) } }
impl std::error::Error for Failure {}
pub fn failure(code: u8, message: impl Into<String>) -> io::Error {
    io::Error::new(match code { 2 => io::ErrorKind::PermissionDenied, 3 => io::ErrorKind::AlreadyExists, 4 => io::ErrorKind::InvalidData, 5 => io::ErrorKind::Interrupted, _ => io::ErrorKind::Other },
        Failure { code, retryable: false, message: message.into() })
}
pub fn source_changed(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, Failure { code: 4, retryable: true, message: message.into() })
}
pub fn error_code(error: &io::Error) -> u8 {
    error.get_ref().and_then(|error| error.downcast_ref::<Failure>()).map(|error| error.code)
        .unwrap_or(if matches!(error.kind(), io::ErrorKind::PermissionDenied | io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData | io::ErrorKind::Unsupported) { 2 } else { 1 })
}
pub fn retryable(error: &io::Error) -> bool {
    error.get_ref().and_then(|error| error.downcast_ref::<Failure>()).is_some_and(|error| error.retryable)
        || error.get_ref().and_then(|error| error.downcast_ref::<crate::storage::PublishError>()).is_some_and(|error| matches!(error, crate::storage::PublishError::PublishedDurabilityUnknown(_)))
        || matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted | io::ErrorKind::BrokenPipe | io::ErrorKind::UnexpectedEof | io::ErrorKind::NotConnected)
}

const OWNER: &str = ".filedrust-owner.json";
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Owner {
    schema_version: u32, device: String, root: PathBuf, config_id: String, state_dir: PathBuf,
    creator: crate::session::Binding, profile: String, plan_id: String,
}
fn read_owner(parent: &Dir, name: &OsStr) -> io::Result<Owner> {
    use std::io::Read;
    let directory = storage::open_dir_nofollow(parent, name)?;
    let mut options = OpenOptions::new(); options.read(true);
    let file = storage::open_file_nofollow(&directory, OsStr::new(OWNER), &options)?;
    let mut bytes = Vec::new(); file.take(16_385).read_to_end(&mut bytes)?;
    if bytes.len() > 16_384 { return Err(invalid("oversized ownership marker")); }
    serde_json::from_slice(&bytes).map_err(|error| invalid(format!("invalid internal ownership marker: {error}")))
}
fn owner_record_valid(owner: &Owner, store: &crate::session::Store, root: &Path) -> io::Result<()> {
    owner.creator.validate()?;
    let saved = store.session(&owner.creator.session_id)?.ok_or_else(|| invalid("internal directory has no local session ownership record"))?;
    let plan: Plan = store.immutable("plans", &owner.plan_id)?;
    if owner.schema_version != 1 || owner.root != root || ![&owner.creator.source, &owner.creator.target].contains(&&owner.device)
        || saved.profile != owner.profile || saved.attempt < owner.creator.attempt || saved.source != owner.creator.source || saved.target != owner.creator.target
        || saved.profile_fingerprint.as_ref() != Some(&owner.creator.profile_fingerprint) || digest(&plan.expected_manifest)? != owner.creator.manifest_id {
        return Err(invalid("internal directory ownership/session binding mismatch"));
    }
    Ok(())
}
fn owner_valid(owner: &Owner, config: &crate::configure::HandoffConfig, config_id: &str, store: &crate::session::Store, profile: &str, root: &Path) -> io::Result<()> {
    owner_record_valid(owner, store, root)?;
    if owner.device != config.device.name || owner.config_id != config_id || owner.state_dir != config.agent.state_dir || owner.profile != profile { return Err(invalid("internal directory belongs to another configuration")); }
    Ok(())
}
pub fn owned_internal(path: &Path) -> bool {
    if !path.file_name().and_then(OsStr::to_str).is_some_and(|name| name == INTERNAL || name.starts_with(INIT_PREFIX)) { return false; }
    (|| -> io::Result<()> {
        let path = std::path::absolute(path)?;
        crate::platform::validate_private_path(&path, true)?; crate::platform::validate_private_path(&path.join(OWNER), false)?;
        let root = path.parent().ok_or_else(|| invalid("internal path has no root"))?;
        let directory = storage::open_directory(root)?;
        let owner = read_owner(&directory, path.file_name().unwrap())?;
        let store = crate::session::Store::existing(&owner.state_dir)?.ok_or_else(|| invalid("internal ownership store missing"))?;
        owner_record_valid(&owner, &store, root)
    })().is_ok()
}
pub fn scan_owned(config: &crate::configure::HandoffConfig, config_path: &Path, store: &crate::session::Store, profile_name: &str, source: bool, modes: bool) -> io::Result<Scan> {
    let profile = config.profiles.get(profile_name).ok_or_else(|| invalid("unknown profile"))?;
    let config_id = digest(&config_path)?;
    scan_profile_with_internal(profile, source, modes, |mapping, directory, name| {
        let root = &profile.paths.iter().find(|path| path.id == mapping).ok_or_else(|| invalid("unknown mapping"))?.local_path;
        crate::platform::validate_private_path(&root.join(name), true)?;
        crate::platform::validate_private_path(&root.join(name).join(OWNER), false)?;
        let owner = read_owner(directory, name)?;
        owner_valid(&owner, config, &config_id, store, profile_name, root)?;
        Ok(true)
    })
}

pub fn native_parent(root: &Dir, relative: &Path) -> io::Result<(Dir, std::ffi::OsString)> {
    let name = relative.file_name().ok_or_else(|| invalid("relative destination has no name"))?.to_owned();
    storage::validate_component(&name)?;
    let mut parent = root.try_clone()?;
    for component in relative.parent().unwrap_or(Path::new("")).components() {
        let std::path::Component::Normal(component) = component else { return Err(invalid("invalid relative native parent")); };
        parent = storage::open_dir_nofollow(&parent, component)?;
    }
    Ok((parent, name))
}
fn entry_at(parent: &Dir, name: &OsStr, modes: bool) -> io::Result<Option<Entry>> {
    let metadata = match parent.symlink_metadata(name) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let mode = {
        #[cfg(unix)] { use cap_std::fs::PermissionsExt; modes.then(|| metadata.permissions().mode() & 0o777) }
        #[cfg(not(unix))] { let _ = modes; None }
    };
    if metadata.is_dir() {
        let _directory = storage::open_dir_nofollow(parent, name)?;
        Ok(Some(Entry { kind: EntryKind::Directory, size: 0, sha256: None, unix_mode: mode }))
    } else {
        let mut options = OpenOptions::new(); options.read(true);
        let file = storage::open_file_nofollow(parent, name, &options)?;
        let size = file.metadata()?.len();
        let hash = crate::util::hash_reader(&mut io::BufReader::with_capacity(64 * 1024, file))?;
        Ok(Some(Entry { kind: EntryKind::File, size, sha256: Some(hash), unix_mode: mode }))
    }
}
fn set_mode(file: &cap_std::fs::File, mode: Option<u32>) -> io::Result<()> {
    #[cfg(unix)]
    if let Some(mode) = mode {
        use cap_std::fs::PermissionsExt;
        file.set_permissions(cap_std::fs::Permissions::from_mode(mode & 0o777))?;
    }
    #[cfg(not(unix))]
    if mode.is_some() { return Err(failure(2, "POSIX mode was not negotiated on this Target")); }
    file.sync_all()
}
fn same_contents(old: Option<&Entry>, new: Option<&Entry>) -> bool {
    matches!((old, new), (Some(old), Some(new)) if old.kind == EntryKind::File && new.kind == EntryKind::File && old.size == new.size && old.sha256 == new.sha256)
}
pub fn needs_file_data(operation: &Operation) -> bool {
    operation.kind == OperationKind::PutFile && !same_contents(operation.expected_old.as_ref(), operation.new.as_ref())
}
fn apply_to_manifest(manifest: &mut Manifest, operation: &Operation) {
    let entries = manifest.entry(operation.mapping.clone()).or_default();
    if let Some(entry) = &operation.new { entries.insert(operation.path.clone(), entry.clone()); } else { entries.remove(&operation.path); }
}

pub struct TargetTransaction {
    pub plan: Plan, pub scan: Scan,
    roots: BTreeMap<String, PathBuf>, owners: BTreeMap<String, Owner>, modes: bool,
    files: BTreeMap<String, BTreeMap<String, usize>>, staged: BTreeSet<usize>,
    writer: Option<(usize, cap_std::fs::File)>,
    required_files: usize, next_operation: usize, verified_bytes: u64,
}
#[cfg(windows)]
pub fn restore_windows_directories(config: &crate::configure::HandoffConfig, config_path: &Path, store: &crate::session::Store, session: &crate::session::Session) -> io::Result<()> {
    let Some(plan_id) = &session.plan_id else { return Ok(()); };
    let plan: Plan = store.immutable("plans", plan_id)?; let binding = session.binding()?; let config_id = digest(&config_path)?;
    if &digest(&plan)? != plan_id { return Err(invalid("directory recovery plan digest mismatch")); }
    for (index, operation) in plan.operations.iter().enumerate() {
        if operation.new.as_ref().is_none_or(|entry| entry.kind != EntryKind::Directory) { continue; }
        let Some(progress) = store.progress(session, index, operation)? else { continue; };
        if progress.applied { continue; }
        if session.source_ack.is_some() { return Err(invalid("acknowledged session has an incomplete directory journal")); }
        let mapping = config.profiles[&session.profile].paths.iter().find(|mapping| mapping.id == operation.mapping).ok_or_else(|| invalid("unknown recovery mapping"))?;
        let owner = Owner { schema_version: 1, device: config.device.name.clone(), root: mapping.local_path.clone(), config_id: config_id.clone(), state_dir: config.agent.state_dir.clone(), creator: binding.clone(), profile: session.profile.clone(), plan_id: plan_id.clone() };
        let attempt = owned_attempt(&mapping.local_path, &owner)?;
        let staging = storage::open_dir_nofollow(&attempt, OsStr::new("staging"))?; let recovery = format!("recovery-{index}");
        let Some(entry) = entry_at(&staging, OsStr::new(&recovery), false)? else { continue; };
        if entry.kind != EntryKind::Directory { return Err(failure(3, "directory recovery artifact has another type")); }
        let root = storage::open_directory(&mapping.local_path)?; let (parent, name) = native_parent(&root, &progress.native_path)?;
        // Restore the whole identity before scanning; an interrupted move may include a concurrent user's child.
        storage::publish_new_entry(&staging, OsStr::new(&recovery), &parent, &name)
            .map_err(|error| failure(3, format!("directory recovery preserved both entries at {}: {error}", mapping.local_path.join(INTERNAL).join(&session.session_id).join(session.attempt.to_string()).display())))?;
    }
    Ok(())
}
fn owned_attempt(root: &Path, owner: &Owner) -> io::Result<storage::Directory> {
    let path = root.join(INTERNAL).join(&owner.creator.session_id).join(owner.creator.attempt.to_string());
    let parent = storage::open_directory(path.parent().unwrap())?;
    if read_owner(&parent, path.file_name().unwrap())? != *owner { return Err(invalid("attempt owner changed")); }
    crate::platform::validate_private_path(&path, true)?;
    storage::open_directory(&path)
}
impl TargetTransaction {
    pub fn recover(config: &crate::configure::HandoffConfig, config_path: &Path, session: &crate::session::Session, plan: Plan, scan: Scan, modes: bool) -> io::Result<Self> {
        let profile = config.profiles.get(&session.profile).ok_or_else(|| invalid("unknown session profile"))?;
        if session.plan_id.as_ref() != Some(&digest(&plan)?) { return Err(invalid("Target plan digest differs from the bound session")); }
        let mut owners = BTreeMap::new(); let mut roots = BTreeMap::new(); let mut files: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
        let binding = session.binding()?; let config_id = digest(&config_path)?;
        for mapping in &profile.paths {
            roots.insert(mapping.id.clone(), mapping.local_path.clone());
            owners.insert(mapping.id.clone(), Owner { schema_version: 1, device: config.device.name.clone(), root: mapping.local_path.clone(), config_id: config_id.clone(), state_dir: config.agent.state_dir.clone(),
                creator: binding.clone(), profile: session.profile.clone(), plan_id: session.plan_id.clone().ok_or_else(|| invalid("missing plan"))? });
        }
        for (index, operation) in plan.operations.iter().enumerate() {
            if needs_file_data(operation) { files.entry(operation.mapping.clone()).or_default().insert(operation.path.clone(), index); }
        }
        let required_files = files.values().map(BTreeMap::len).sum();
        Ok(Self { plan, scan, roots, owners, modes, files, staged: BTreeSet::new(), writer: None, required_files, next_operation: 0, verified_bytes: 0 })
    }
    pub fn prepare(&mut self, config: &crate::configure::HandoffConfig, store: &crate::session::Store, session: &crate::session::Session, original_target: &Manifest) -> io::Result<()> {
        if !self.plan.conflicts.is_empty() { return Err(failure(3, "conflicted plan cannot be applied")); }
        self.reconcile(store, session, original_target)?;
        for (mapping, root) in &self.roots {
            ensure_mapping_root(root)?;
            self.ensure_base(config, store, mapping)?;
            self.ensure_attempt(mapping)?;
        }
        for (index, operation) in self.plan.operations.iter().enumerate() {
            if !needs_file_data(operation) { continue; }
            if index < self.next_operation {
                if self.staged.insert(index) { self.verified_bytes = self.verified_bytes.checked_add(operation.new.as_ref().unwrap().size).ok_or_else(|| invalid("verified byte count overflow"))?; }
                continue;
            }
            let directory = self.private_dir(&operation.mapping, "staging")?;
            let name = index.to_string();
            if let Some(entry) = entry_at(&directory, OsStr::new(&name), false)? {
                let expected = operation.new.as_ref().unwrap();
                if entry.size == expected.size && entry.sha256 == expected.sha256 {
                    let mut options = OpenOptions::new(); options.read(true);
                    #[cfg(windows)] options.write(true);
                    let file = storage::open_file_nofollow(&directory, OsStr::new(&name), &options)?;
                    set_mode(&file, expected.unix_mode)?;
                    if self.staged.insert(index) { self.verified_bytes = self.verified_bytes.checked_add(expected.size).ok_or_else(|| invalid("verified byte count overflow"))?; }
                }
                else if entry.size >= expected.size { return Err(failure(4, "staged temporary file failed actual size/SHA-256 verification")); }
            }
        }
        Ok(())
    }
    pub fn has_staged(&self, mapping: &str, path: &str) -> bool {
        self.files.get(mapping).and_then(|files| files.get(path)).is_some_and(|index| self.staged.contains(index))
    }
    pub fn verified_bytes(&self) -> u64 {
        self.verified_bytes
    }
    fn ensure_base(&self, config: &crate::configure::HandoffConfig, store: &crate::session::Store, mapping: &str) -> io::Result<()> {
        let root_path = &self.roots[mapping]; let root = storage::open_directory(root_path)?;
        match root.symlink_metadata(INTERNAL) {
            Ok(_) => {
                crate::platform::validate_private_path(&root_path.join(INTERNAL), true)?;
                let old = read_owner(&root, OsStr::new(INTERNAL))?;
                return owner_valid(&old, config, &self.owners[mapping].config_id, store, &self.owners[mapping].profile, root_path);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let owner = &self.owners[mapping];
        let temporary = format!("{INIT_PREFIX}{}-{}", owner.creator.session_id, owner.creator.attempt);
        match root.symlink_metadata(&temporary) {
            Ok(_) => { if read_owner(&root, OsStr::new(&temporary))? != *owner { return Err(invalid("incomplete internal initialization has another owner")); } }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                crate::platform::ensure_private_directory(&root_path.join(&temporary))?;
                storage::write_json(&root_path.join(&temporary).join(OWNER), owner).map_err(io::Error::from)?;
            }
            Err(error) => return Err(error),
        }
        storage::publish_new_entry(&root, OsStr::new(&temporary), &root, OsStr::new(INTERNAL)).map_err(Into::into)
    }
    fn attempt_path(&self, mapping: &str) -> PathBuf {
        let binding = &self.owners[mapping].creator;
        self.roots[mapping].join(INTERNAL).join(&binding.session_id).join(binding.attempt.to_string())
    }
    fn ensure_attempt(&self, mapping: &str) -> io::Result<()> {
        let owner = &self.owners[mapping]; let path = self.attempt_path(mapping);
        crate::platform::ensure_private_directory(path.parent().unwrap())?;
        crate::platform::ensure_private_directory(&path)?;
        let directory = storage::open_directory(&path)?;
        match directory.symlink_metadata(OWNER) {
            Ok(_) => {
                let parent = storage::open_directory(path.parent().unwrap())?;
                if read_owner(&parent, path.file_name().unwrap())? != *owner { return Err(invalid("attempt directory belongs to another binding")); }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                for entry in directory.entries()? {
                    if entry?.file_name() != OsStr::new(".filedrust-owner.tmp") { return Err(invalid("unmarked attempt contains unowned entries")); }
                }
                match directory.remove_file(".filedrust-owner.tmp") { Ok(()) => {}, Err(error) if error.kind() == io::ErrorKind::NotFound => {}, Err(error) => return Err(error) }
                storage::write_json(&path.join(OWNER), owner).map_err(io::Error::from)?;
            }
            Err(error) => return Err(error),
        }
        for child in ["staging", "quarantine"] { crate::platform::ensure_private_directory(&path.join(child))?; }
        Ok(())
    }
    fn private_dir(&self, mapping: &str, kind: &str) -> io::Result<storage::Directory> {
        let attempt = owned_attempt(&self.roots[mapping], &self.owners[mapping])?;
        crate::platform::validate_private_path(&self.attempt_path(mapping).join(kind), true)?;
        let directory = storage::open_directory(&self.attempt_path(mapping).join(kind))?; drop(attempt); Ok(directory)
    }
    fn relative(&self, mapping: &str, path: &str) -> PathBuf {
        let mut relative = PathBuf::new(); let mut prefix = String::new();
        for component in path.split('/') {
            if !prefix.is_empty() { prefix.push('/'); } prefix.push_str(component);
            if let Some(native) = self.scan.native_paths.get(mapping).and_then(|paths| paths.get(&prefix)) { relative = native.clone(); }
            else { relative.push(component); }
        }
        relative
    }
    fn current(&self, mapping: &str, relative: &Path) -> io::Result<Option<Entry>> {
        let root = match storage::open_directory(&self.roots[mapping]) { Ok(root) => root, Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None), Err(error) => return Err(error) };
        match native_parent(&root, relative) {
            Ok((parent, name)) => {
                if crate::platform::filesystem_id(&parent)? != crate::platform::filesystem_id(&*root)? { return Err(failure(2, "destination moved to another filesystem")); }
                entry_at(&parent, &name, self.modes)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }
    fn reconcile(&mut self, store: &crate::session::Store, session: &crate::session::Session, original: &Manifest) -> io::Result<()> {
        let mut expected = original.clone(); let mut pending = false;
        for index in 0..self.plan.operations.len() {
            let operation = &self.plan.operations[index];
            if let Some(mut progress) = store.progress(session, index, operation)? {
                if pending { return Err(invalid("non-contiguous application journal")); }
                if !progress.applied {
                    let current = self.current(&operation.mapping, &progress.native_path)?;
                    if current == operation.new && current != operation.expected_old {
                        self.check_quarantine(&progress)?;
                        #[cfg(not(windows))]
                        {
                            let root = storage::open_directory(&self.roots[&operation.mapping])?;
                            let (parent, name) = native_parent(&root, &progress.native_path)?;
                            if current.as_ref().is_some_and(|entry| entry.kind == EntryKind::File) { let mut options = OpenOptions::new(); options.read(true); storage::open_file_nofollow(&parent, &name, &options)?.sync_all()?; }
                            crate::platform::sync_directory_handle(&parent)?;
                            crate::platform::sync_directory_handle(&*root)?;
                            if progress.quarantine.is_some() { crate::platform::sync_directory_handle(&*self.private_dir(&operation.mapping, "quarantine")?)?; }
                        }
                        #[cfg(windows)]
                        self.republish_recovered(&progress)?;
                        progress.applied = true; store.save_progress(session, &progress, operation)?;
                    } else if current != operation.expected_old {
                        return Err(failure(3, format!("Target changed outside the journal; originals preserved in {}", self.attempt_path(&operation.mapping).join("quarantine").display())));
                    }
                }
                if progress.applied { apply_to_manifest(&mut expected, operation); self.next_operation = index + 1; } else { pending = true; }
            } else { pending = true; }
        }
        if self.scan.manifest != expected { return Err(failure(3, "Target has independent additions, deletions or modifications since planning")); }
        Ok(())
    }
    fn check_quarantine(&self, progress: &crate::session::Progress) -> io::Result<()> {
        if let Some(name) = &progress.quarantine {
            let directory = self.private_dir(&progress.operation.mapping, "quarantine")?;
            if entry_at(&directory, OsStr::new(name), self.modes)? != progress.operation.expected_old { return Err(failure(3, "quarantined original is missing or changed; no rollback or completion is safe")); }
        }
        Ok(())
    }
    #[cfg(windows)]
    fn republish_recovered(&self, progress: &crate::session::Progress) -> io::Result<()> {
        let operation = &progress.operation; let root = storage::open_directory(&self.roots[&operation.mapping])?;
        let (parent, name) = native_parent(&root, &progress.native_path)?;
        let staging = self.private_dir(&operation.mapping, "staging")?;
        let recovery = format!("recovery-{}", progress.index);
        if let Some(new) = &operation.new {
            if new.kind == EntryKind::File {
                use std::io::{Seek, SeekFrom};
                let mut read = OpenOptions::new(); read.read(true); let mut source = storage::open_file_nofollow(&parent, &name, &read)?;
                let mut write = OpenOptions::new(); write.read(true).write(true).create_new(true);
                if let Some(existing) = entry_at(&staging, OsStr::new(&recovery), false)? {
                    if existing.kind != EntryKind::File { return Err(failure(3, "recovered file artifact has another type")); }
                    staging.remove_file(&recovery)?;
                }
                let mut copy = storage::open_file_nofollow(&staging, OsStr::new(&recovery), &write)?;
                io::copy(&mut source, &mut copy)?;
                copy.seek(SeekFrom::Start(0))?;
                if copy.metadata()?.len() != new.size || crate::util::hash_reader(&mut copy)? != *new.sha256.as_ref().unwrap() { return Err(failure(4, "recovered staging copy failed verification")); }
                copy.sync_all()?; drop(copy);
                if self.current(&operation.mapping, &progress.native_path)? != operation.new { return Err(failure(3, "Target changed during publication recovery")); }
                storage::publish_entry(&staging, OsStr::new(&recovery), &parent, &name).map_err(io::Error::from)?;
            } else {
                let directory = storage::open_dir_nofollow(&parent, &name)?;
                if directory.entries()?.next().is_some() { return Err(failure(3, "recovered directory contains independent entries")); }
                drop(directory);
                storage::publish_new_entry(&parent, &name, &staging, OsStr::new(&recovery)).map_err(io::Error::from)?;
                storage::publish_new_entry(&staging, OsStr::new(&recovery), &parent, &name).map_err(io::Error::from)?;
            }
        } else if let Some(original) = &progress.quarantine {
            let quarantine = self.private_dir(&operation.mapping, "quarantine")?;
            storage::publish_new_entry(&quarantine, OsStr::new(original), &parent, &name).map_err(io::Error::from)?;
            storage::publish_new_entry(&parent, &name, &quarantine, OsStr::new(original)).map_err(io::Error::from)?;
        }
        Ok(())
    }
    pub fn receive(&mut self, mapping: &str, path: &str, offset: u64, bytes: &[u8]) -> io::Result<bool> {
        use std::io::{Seek, SeekFrom};
        let index = *self.files.get(mapping).and_then(|files| files.get(path)).ok_or_else(|| failure(2, "file is not an approved PutFile operation"))?;
        if self.staged.contains(&index) { return Ok(true); }
        let expected = self.plan.operations[index].new.as_ref().unwrap();
        if offset == 0 && self.writer.is_none() {
            let directory = self.private_dir(mapping, "staging")?; let name = index.to_string();
            if let Some(old) = entry_at(&directory, OsStr::new(&name), false)? {
                if old.kind != EntryKind::File || old.size >= expected.size { return Err(failure(4, "unexpected or corrupt staged file")); }
                directory.remove_file(&name)?;
            }
            let mut options = OpenOptions::new(); options.read(true).write(true).create_new(true);
            #[cfg(unix)] { use cap_std::fs::OpenOptionsExt; options.mode(0o600); }
            self.writer = Some((index, storage::open_file_nofollow(&directory, OsStr::new(&name), &options)?));
        }
        let (active, file) = self.writer.as_mut().ok_or_else(|| invalid("file transfer must restart at offset zero"))?;
        if *active != index { return Err(invalid("another staged file is still open")); }
        if !crate::agent::write_file_chunk(file, offset, bytes, expected.size)? { return Ok(false); }
        if file.metadata()?.len() != expected.size { return Err(failure(4, "staged file size mismatch")); }
        file.seek(SeekFrom::Start(0))?;
        if crate::util::hash_reader(file)? != *expected.sha256.as_ref().unwrap() { return Err(failure(4, "staged file SHA-256 mismatch")); }
        set_mode(file, expected.unix_mode)?;
        self.writer.take(); self.staged.insert(index);
        self.verified_bytes = self.verified_bytes.checked_add(expected.size).ok_or_else(|| invalid("verified byte count overflow"))?; Ok(true)
    }
    fn preserve_file(&self, operation: &Operation, relative: &Path, name: &str) -> io::Result<()> {
        let root = storage::open_directory(&self.roots[&operation.mapping])?; let (parent, source_name) = native_parent(&root, relative)?;
        let quarantine = self.private_dir(&operation.mapping, "quarantine")?;
        let expected = operation.expected_old.as_ref().unwrap();
        if let Some(existing) = entry_at(&quarantine, OsStr::new(name), self.modes)? {
            if existing == *expected { return Ok(()); }
            if existing.kind != EntryKind::File || existing.size >= expected.size { return Err(failure(3, "quarantined original is corrupt; originals preserved")); }
            quarantine.remove_file(name)?;
        }
        let mut read = OpenOptions::new(); read.read(true); let mut source = storage::open_file_nofollow(&parent, &source_name, &read)?;
        let mut write = OpenOptions::new(); write.read(true).write(true).create_new(true);
        #[cfg(unix)] { use cap_std::fs::OpenOptionsExt; write.mode(0o600); }
        let mut copy = storage::open_file_nofollow(&quarantine, OsStr::new(name), &write)?;
        io::copy(&mut source, &mut copy)?;
        copy.set_permissions(source.metadata()?.permissions())?; copy.sync_all()?; drop(copy);
        if entry_at(&quarantine, OsStr::new(name), self.modes)?.as_ref() != Some(expected) { return Err(failure(3, "Target changed while preserving its original")); }
        #[cfg(not(windows))]
        crate::platform::sync_directory_handle(&*quarantine)?;
        Ok(())
    }
    pub fn apply(&mut self, store: &crate::session::Store, session: &crate::session::Session, index: usize) -> io::Result<()> {
        if store.cancelled(&session.session_id)? { return Err(failure(5, "session cancelled before publication")); }
        if index >= self.plan.operations.len() { return Err(invalid("operation index exceeds approved plan")); }
        if index < self.next_operation { return Ok(()); }
        if index != self.next_operation { return Err(invalid("operations must apply in plan order")); }
        let operation = self.plan.operations[index].clone();
        if self.staged.len() != self.required_files { return Err(failure(4, "all changed files must be staged before application")); }
        let relative = self.relative(&operation.mapping, &operation.path);
        if self.current(&operation.mapping, &relative)? != operation.expected_old { return Err(failure(3, "Target destination differs from the approved expected-old state")); }
        let quarantine_name = if operation.expected_old.is_some() && !(operation.kind == OperationKind::CreateDir || same_contents(operation.expected_old.as_ref(), operation.new.as_ref())) { Some(index.to_string()) } else { None };
        let mut progress = crate::session::Progress { schema_version: 1, session_id: session.session_id.clone(), attempt: session.attempt, index,
            plan_id: session.plan_id.clone().ok_or_else(|| invalid("missing plan ID"))?, operation: operation.clone(), quarantine: quarantine_name.clone(), applied: false, native_path: relative.clone() };
        store.save_progress(session, &progress, &operation)?;
        let root = storage::open_directory(&self.roots[&operation.mapping])?; let (parent, name) = native_parent(&root, &relative)?;
        if operation.kind == OperationKind::PutFile && operation.expected_old.is_some() && needs_file_data(&operation) { self.preserve_file(&operation, &relative, quarantine_name.as_ref().unwrap())?; }
        if store.cancelled(&session.session_id)? { return Err(failure(5, "session cancelled before replacement")); }
        if self.current(&operation.mapping, &relative)? != operation.expected_old { return Err(failure(3, "Target changed immediately before replacement")); }
        match operation.kind {
            OperationKind::CreateDir => {
                if operation.expected_old.is_none() { crate::platform::create_dir(&self.roots[&operation.mapping].join(&relative))?; }
                let directory = storage::open_dir_nofollow(&parent, &name)?;
                #[cfg(unix)]
                { use cap_std::fs::PermissionsExt; if let Some(mode) = operation.new.as_ref().unwrap().unix_mode { directory.set_permissions(".", cap_std::fs::Permissions::from_mode(mode))?; } crate::platform::sync_directory_handle(&directory)?; }
            }
            OperationKind::PutFile if !needs_file_data(&operation) => {
                let mut options = OpenOptions::new(); options.read(true);
                let file = storage::open_file_nofollow(&parent, &name, &options)?; set_mode(&file, operation.new.as_ref().unwrap().unix_mode)?;
            }
            OperationKind::PutFile => {
                let staging = self.private_dir(&operation.mapping, "staging")?; let staged_name = index.to_string();
                if entry_at(&staging, OsStr::new(&staged_name), self.modes)? != operation.new { return Err(failure(4, "staged file changed before publication")); }
                if operation.expected_old.is_some() { storage::publish_entry(&staging, OsStr::new(&staged_name), &parent, &name) }
                else { storage::publish_new_entry(&staging, OsStr::new(&staged_name), &parent, &name) }.map_err(io::Error::from)?;
            }
            OperationKind::DeleteFile | OperationKind::DeleteDir => {
                if operation.kind == OperationKind::DeleteDir && storage::open_dir_nofollow(&parent, &name)?.entries()?.next().is_some() {
                    return Err(failure(3, "directory contains untracked or excluded entries; deletion refused"));
                }
                let quarantine = self.private_dir(&operation.mapping, "quarantine")?;
                storage::publish_new_entry(&parent, &name, &quarantine, OsStr::new(quarantine_name.as_ref().unwrap())).map_err(io::Error::from)?;
            }
        }
        progress.applied = true; store.save_progress(session, &progress, &operation)?;
        self.next_operation = index + 1;
        if let Some(entry) = &operation.new {
            self.scan.manifest.entry(operation.mapping.clone()).or_default().insert(operation.path.clone(), entry.clone());
            self.scan.native_paths.entry(operation.mapping.clone()).or_default().insert(operation.path, relative);
        } else {
            self.scan.manifest.entry(operation.mapping.clone()).or_default().remove(&operation.path);
            self.scan.native_paths.entry(operation.mapping).or_default().remove(&operation.path);
        }
        Ok(())
    }
    pub fn verify(&self, config: &crate::configure::HandoffConfig, config_path: &Path, store: &crate::session::Store, session: &crate::session::Session) -> io::Result<()> {
        if self.writer.is_some() { return Err(failure(4, "a staged writer remains open")); }
        for (index, operation) in self.plan.operations.iter().enumerate() { if !store.progress(session, index, operation)?.is_some_and(|progress| progress.applied) { return Err(failure(4, "unfinished application operation")); } }
        for root in self.roots.values() { storage::open_directory(root)?; }
        let current = scan_owned(config, config_path, store, &session.profile, false, self.modes)?;
        if current.manifest != self.plan.expected_manifest { return Err(failure(4, "full Target manifest differs from the agreed Source snapshot")); }
        #[cfg(not(windows))]
        for (mapping, root) in &self.roots {
            let directory = storage::open_directory(root)?;
            crate::platform::sync_directory_handle(&*directory)?;
            for (path, entry) in &current.manifest[mapping] {
                if entry.kind == EntryKind::Directory {
                    let (parent, name) = native_parent(&directory, &current.native_paths[mapping][path])?;
                    crate::platform::sync_directory_handle(&storage::open_dir_nofollow(&parent, &name)?)?;
                }
            }
            match self.private_dir(mapping, "quarantine") {
                Ok(quarantine) => crate::platform::sync_directory_handle(&*quarantine)?,
                Err(error) if error.kind() == io::ErrorKind::NotFound && session.source_ack.is_some() => {},
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
    pub fn rollback(&mut self, store: &crate::session::Store, session: &crate::session::Session) -> io::Result<()> {
        self.writer.take();
        for index in (0..self.plan.operations.len()).rev() {
            let Some(progress) = store.progress(session, index, &self.plan.operations[index])? else { continue; };
            let operation = &progress.operation;
            let current = self.current(&operation.mapping, &progress.native_path)?;
            if current == operation.expected_old { continue; }
            if current != operation.new { return Err(failure(3, format!("external Target edit prevents rollback; both contents preserved, originals at {}", self.attempt_path(&operation.mapping).join("quarantine").display()))); }
            self.check_quarantine(&progress)?;
            let root = storage::open_directory(&self.roots[&operation.mapping])?; let (parent, name) = native_parent(&root, &progress.native_path)?;
            if let Some(original) = &progress.quarantine {
                let quarantine = self.private_dir(&operation.mapping, "quarantine")?;
                if current.is_some() { storage::publish_entry(&quarantine, OsStr::new(original), &parent, &name) }
                else { storage::publish_new_entry(&quarantine, OsStr::new(original), &parent, &name) }.map_err(io::Error::from)?;
            } else if let Some(old) = &operation.expected_old {
                if old.kind == EntryKind::Directory {
                    let directory = storage::open_dir_nofollow(&parent, &name)?;
                    #[cfg(unix)] { use cap_std::fs::PermissionsExt; if let Some(mode) = old.unix_mode { directory.set_permissions(".", cap_std::fs::Permissions::from_mode(mode))?; } crate::platform::sync_directory_handle(&directory)?; }
                } else { let mut options = OpenOptions::new(); options.read(true); set_mode(&storage::open_file_nofollow(&parent, &name, &options)?, old.unix_mode)?; }
            } else if let Some(new) = &operation.new {
                if new.kind == EntryKind::Directory && storage::open_dir_nofollow(&parent, &name)?.entries()?.next().is_some() { return Err(failure(3, "new directory contains independent data; rollback preserved it")); }
                let staging = self.private_dir(&operation.mapping, "staging")?;
                storage::publish_new_entry(&parent, &name, &staging, OsStr::new(&format!("discard-{index}"))).map_err(io::Error::from)?;
            }
        }
        Ok(())
    }
    pub fn cleanup(&mut self, store: &crate::session::Store, session: &crate::session::Session) -> io::Result<()> {
        self.writer.take();
        for mapping in self.roots.keys() {
            let path = self.attempt_path(mapping);
            let attempt = match owned_attempt(&self.roots[mapping], &self.owners[mapping]) { Ok(attempt) => attempt, Err(error) if error.kind() == io::ErrorKind::NotFound => continue, Err(error) => return Err(error) };
            let conflict = || failure(3, format!("cleanup preserved unexpected/changed data at {}", path.display()));
            for entry in attempt.entries()? { if !matches!(entry?.file_name().to_str(), Some(OWNER | "staging" | "quarantine")) { return Err(conflict()); } }
            let mut originals = Vec::new();
            for kind in ["staging", "quarantine"] {
                let directory = match storage::open_dir_nofollow(&attempt, OsStr::new(kind)) { Ok(directory) => directory, Err(error) if error.kind() == io::ErrorKind::NotFound => continue, Err(error) => return Err(error) };
                for entry in directory.entries()? {
                    let name = entry?.file_name(); let text = name.to_str().ok_or_else(conflict)?;
                    if kind == "staging" { return Err(conflict()); }
                    let index: usize = text.parse().map_err(|_| conflict())?;
                    let operation = self.plan.operations.get(index).filter(|operation| operation.mapping == *mapping).ok_or_else(conflict)?;
                    let progress = store.progress(session, index, operation)?.ok_or_else(conflict)?;
                    if progress.quarantine.as_deref() != Some(text) || entry_at(&directory, &name, self.modes)? != operation.expected_old { return Err(conflict()); }
                    let directory_entry = operation.expected_old.as_ref().is_some_and(|entry| entry.kind == EntryKind::Directory);
                    if directory_entry && storage::open_dir_nofollow(&directory, &name)?.entries()?.next().is_some() { return Err(conflict()); }
                    originals.push((name, directory_entry));
                }
            }
            if !originals.is_empty() {
                let quarantine = storage::open_dir_nofollow(&attempt, OsStr::new("quarantine"))?;
                for (name, directory) in originals { if directory { quarantine.remove_dir(&name).map_err(|_| conflict())?; } else { quarantine.remove_file(&name)?; } }
            }
            for kind in ["staging", "quarantine"] { match attempt.remove_dir(kind) { Ok(()) => {}, Err(error) if error.kind() == io::ErrorKind::NotFound => {}, Err(_) => return Err(conflict()) } }
            attempt.remove_file(OWNER)?; drop(attempt);
            let parent = storage::open_directory(path.parent().unwrap())?; parent.remove_dir(path.file_name().unwrap())?;
            #[cfg(not(windows))] crate::platform::sync_directory_handle(&*parent)?;
        }
        Ok(())
    }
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
