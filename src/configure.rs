use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::option::Option;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;
use std::{fs, io};

#[derive(Debug, Deserialize, Clone)]
pub struct Config {
    pub source: SourceConfig,
    pub target: TargetConfig,
    pub system: SystemConfig,
    pub backup: Option<BackupConfig>,
}

#[derive(Debug, Default, Deserialize, Clone)]
pub struct BackupConfig {
    pub source: Option<PathBuf>,
    #[serde(default)]
    pub targets: Vec<PathBuf>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct SourceConfig {
    //Local environment to detect change points
    pub working_dir: Option<String>,  //Working directory
    pub reflect_temporary_file: bool, //Whether it reflects temporary files (as sample.txt~, ~$n sample.docx)
    pub reflect_delete: bool,         // Whether it reflects file deletion and path deletion
    /// Delay before a local delete is applied remotely. Empty = immediate.
    /// Examples: "30s", "5m", "1h". A bare number is minutes.
    pub pending_delete_time: Option<String>,
    pub path_list: Option<Vec<String>>, //(optional) Path to detect under the working directory. Default: <working_dir>/
}
#[derive(Debug, Deserialize, Clone)]
pub struct TargetConfig {
    //External to apply change points
    pub target_ip: Option<String>,          // target connection ip
    pub target_user: Option<String>,        // target connection user
    pub target_password: Option<String>,    //target connection password
    pub target_ssh_key: Option<String>,     // SSH private key file path
    pub target_working_dir: Option<String>, // Working directory
    pub target_port: Option<u16>,
    pub target_known_hosts: Option<PathBuf>,
}

pub enum SshAuthentication<'a> {
    Password(&'a str),
    PrivateKey(Cow<'a, Path>),
}

impl TargetConfig {
    pub fn authentication(&self) -> io::Result<SshAuthentication<'_>> {
        if let Some(password) = self
            .target_password
            .as_deref()
            .filter(|value| !value.trim().is_empty())
        {
            return Ok(SshAuthentication::Password(password));
        }
        if let Some(key) = self
            .target_ssh_key
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            let path = Path::new(key);
            let path = if let Ok(relative) = path.strip_prefix("~") {
                Cow::Owned(crate::platform::home_dir()?.join(relative))
            } else {
                Cow::Borrowed(path)
            };
            return Ok(SshAuthentication::PrivateKey(path));
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SSH 인증 정보가 없습니다: [target].target_password 또는 [target].target_ssh_key를 지정하세요.",
        ))
    }
}
#[derive(Debug, Deserialize, Clone)]
pub struct SystemConfig {
    pub applier_thread: Option<usize>,
}

pub(crate) fn get_config(path: &Path) -> io::Result<Config> {
    let config_contents = fs::read_to_string(path).map_err(|err| {
        io::Error::new(
            err.kind(),
            format!("Cannot read configuration {}: {err}", path.display()),
        )
    })?;
    toml::from_str(&config_contents).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Cannot parse configuration {}: {err}", path.display()),
        )
    })
}

impl SourceConfig {
    pub fn pending_delete_delay(&self) -> Result<Duration, String> {
        parse_pending_delete_time(self.pending_delete_time.as_deref())
    }
}

pub fn parse_pending_delete_time(raw: Option<&str>) -> Result<Duration, String> {
    let Some(original) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(Duration::ZERO);
    };
    let compact: String = original
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    let split = compact
        .find(|c: char| c.is_ascii_alphabetic())
        .unwrap_or(compact.len());
    let (num, unit) = compact.split_at(split);
    let n: u64 = num
        .parse()
        .map_err(|_| format!("invalid pending_delete_time: {original}"))?;
    let secs = match unit {
        "" | "m" | "min" | "mins" | "minute" | "minutes" => n.saturating_mul(60),
        "s" | "sec" | "secs" | "second" | "seconds" => n,
        "h" | "hr" | "hrs" | "hour" | "hours" => n.saturating_mul(3600),
        "d" | "day" | "days" => n.saturating_mul(86400),
        "ms" => return Ok(Duration::from_millis(n)),
        _ => return Err(format!("invalid pending_delete_time unit: {original}")),
    };
    Ok(Duration::from_secs(secs))
}

#[derive(Debug, Deserialize, Clone)]
pub struct HandoffConfig {
    pub device: DeviceConfig,
    pub agent: AgentConfig,
    pub peers: BTreeMap<String, PeerConfig>,
    pub profiles: BTreeMap<String, ProfileConfig>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct DeviceConfig {
    pub name: String,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    pub state_dir: PathBuf,
    #[serde(default = "default_reconnect_interval")]
    pub reconnect_interval: String,
}

fn default_reconnect_interval() -> String {
    "30s".into()
}

impl AgentConfig {
    pub fn reconnect_delay(&self) -> io::Result<Duration> {
        let delay = parse_pending_delete_time(Some(&self.reconnect_interval))
            .map_err(config_error)?;
        if !(Duration::from_secs(1)..=Duration::from_secs(3600)).contains(&delay) {
            return Err(config_error("reconnect_interval must be between 1s and 1h"));
        }
        Ok(delay)
    }
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct PeerConfig {
    pub connect: bool,
    pub host: Option<String>,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    pub user: Option<String>,
    pub ssh_key: Option<PathBuf>,
    pub known_hosts: Option<PathBuf>,
}

fn default_ssh_port() -> u16 {
    22
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct ProfileConfig {
    pub peer: String,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default = "default_conflict_policy")]
    pub conflict_policy: String,
    #[serde(default)]
    pub delete_policy: DeletePolicy,
    #[serde(default)]
    pub allow_source_shutdown: bool,
    #[serde(default)]
    pub allow_protected_paths: bool,
    pub paths: Vec<PathMapping>,
}

fn default_conflict_policy() -> String {
    "abort".into()
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeletePolicy {
    #[default]
    TrackedOnly,
    None,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct PathMapping {
    pub id: String,
    pub local_path: PathBuf,
    pub remote_path: String,
}

fn config_error(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

pub(crate) fn get_handoff_config(path: &Path) -> io::Result<HandoffConfig> {
    let contents = fs::read_to_string(path).map_err(|err| {
        io::Error::new(
            err.kind(),
            format!("Cannot read configuration {}: {err}", path.display()),
        )
    })?;
    let mut config: HandoffConfig = toml::from_str(&contents).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Cannot parse configuration {}: {err}", path.display()),
        )
    })?;
    let absolute = std::path::absolute(path)?;
    let parent = fs::canonicalize(absolute.parent().ok_or_else(|| {
        config_error("configuration path has no parent directory")
    })?)?;
    config.resolve_and_validate(&parent).map_err(|err| {
        io::Error::new(
            err.kind(),
            format!("Invalid configuration {}: {err}", path.display()),
        )
    })?;
    Ok(config)
}

impl HandoffConfig {
    fn resolve_and_validate(&mut self, base: &Path) -> io::Result<()> {
        validate_identifier(&self.device.name)?;
        self.agent.reconnect_delay()?;
        self.agent.state_dir = resolve_local_path(base, &self.agent.state_dir, true)?;
        if self.peers.is_empty() || self.profiles.is_empty() {
            return Err(config_error("peers and profiles must not be empty"));
        }
        for (id, peer) in &mut self.peers {
            validate_identifier(id)?;
            if id == &self.device.name {
                return Err(config_error("a peer must be a different device"));
            }
            if peer.port == 0 {
                return Err(config_error("peer port must be between 1 and 65535"));
            }
            for value in [&peer.host, &peer.user].into_iter().flatten() {
                if value.trim().is_empty() || value.chars().any(char::is_control) {
                    return Err(config_error("peer host/user must not be blank or contain controls"));
                }
            }
            if peer.connect && (peer.host.is_none() || peer.user.is_none() || peer.ssh_key.is_none()) {
                return Err(config_error("connect=true requires host, user, and ssh_key"));
            }
            if let Some(key) = &mut peer.ssh_key {
                *key = resolve_local_path(base, key, false)?;
            }
            if let Some(hosts) = &mut peer.known_hosts {
                *hosts = resolve_local_path(base, hosts, false)?;
            } else if peer.connect {
                peer.known_hosts = Some(resolve_local_path(
                    base,
                    &crate::platform::home_dir()?.join(".ssh/known_hosts"),
                    false,
                )?);
            }
        }
        for (name, profile) in &mut self.profiles {
            validate_identifier(name)?;
            validate_identifier(&profile.peer)?;
            if !self.peers.contains_key(&profile.peer) {
                return Err(config_error(format!("profile {name} references an unknown peer")));
            }
            if profile.conflict_policy != "abort" {
                return Err(config_error("conflict_policy must be 'abort'"));
            }
            if profile.paths.is_empty() {
                return Err(config_error("profile paths must not be empty"));
            }
            if profile.exclude.iter().any(|pattern| {
                pattern.is_empty() || pattern.chars().any(char::is_control)
            }) {
                return Err(config_error("exclude patterns must not be empty or contain controls"));
            }
            let mut ids = BTreeSet::new();
            let mut remote_roots = Vec::with_capacity(profile.paths.len());
            for mapping in &mut profile.paths {
                validate_identifier(&mapping.id)?;
                if !ids.insert(mapping.id.clone()) {
                    return Err(config_error("mapping IDs must be unique within a profile"));
                }
                mapping.local_path = resolve_local_path(base, &mapping.local_path, true)?;
                if paths_overlap(&self.agent.state_dir, &mapping.local_path) {
                    return Err(config_error("state_dir must be outside every work root"));
                }
                if !profile.allow_protected_paths && protected_root(&mapping.local_path)? {
                    return Err(config_error(format!(
                        "protected work root {} requires local allow_protected_paths=true",
                        mapping.local_path.display(),
                    )));
                }
                remote_roots.push(remote_components(&mapping.remote_path)?);
            }
            for (index, left) in profile.paths.iter().enumerate() {
                for (other_index, right) in profile.paths.iter().enumerate().skip(index + 1) {
                    if paths_overlap(&left.local_path, &right.local_path) {
                        return Err(config_error("local mapping roots must not overlap"));
                    }
                    let left_remote = &remote_roots[index];
                    let right_remote = &remote_roots[other_index];
                    if left_remote.starts_with(&right_remote) || right_remote.starts_with(&left_remote) {
                        return Err(config_error("remote mapping roots must not overlap"));
                    }
                }
            }
            // Only native absolute literals can prove a cycle before the peer's Hello.
            let next: Vec<Option<usize>> = profile.paths.iter().enumerate().map(|(index, mapping)| {
                let remote = Path::new(&mapping.remote_path);
                if !remote.is_absolute() {
                    return Ok(None);
                }
                let remote = lexical_absolute(remote)?;
                Ok(profile.paths.iter().position(|candidate| candidate.local_path == remote)
                    .filter(|next| *next != index))
            }).collect::<io::Result<_>>()?;
            for start in 0..next.len() {
                let mut current = Some(start);
                for _ in 0..next.len() {
                    current = current.and_then(|index| next[index]);
                    if current.is_none() {
                        break;
                    }
                }
                if current.is_some() {
                    return Err(config_error("mapping roots form a cycle"));
                }
            }
        }
        Ok(())
    }

    pub fn profile_fingerprint(
        &self,
        profile_name: &str,
        peer_roots: &BTreeMap<String, PathBuf>,
    ) -> io::Result<String> {
        let profile = self.profiles.get(profile_name)
            .ok_or_else(|| config_error("unknown profile"))?;
        if peer_roots.len() != profile.paths.len()
            || profile.paths.iter().any(|mapping| !peer_roots.contains_key(&mapping.id))
        {
            return Err(config_error("peer roots must contain exactly the profile mapping IDs"));
        }
        let local: BTreeMap<_, _> = profile.paths.iter()
            .map(|mapping| (mapping.id.clone(), mapping.local_path.clone()))
            .collect();
        let roots = BTreeMap::from([
            (self.device.name.as_str(), &local),
            (profile.peer.as_str(), peer_roots),
        ]);
        let exclude: BTreeSet<_> = profile.exclude.iter().collect();
        let bytes = serde_json::to_vec(&(
            roots, exclude, &profile.conflict_policy, profile.delete_policy,
        )).map_err(|err| config_error(format!("cannot encode profile fingerprint: {err}")))?;
        Ok(format!("{:x}", Sha256::digest(bytes)))
    }
}

fn validate_identifier(value: &str) -> io::Result<()> {
    if !(1..=64).contains(&value.len())
        || !value.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        return Err(config_error("identifiers must match [A-Za-z0-9_-]{1,64}"));
    }
    Ok(())
}

fn lexical_absolute(path: &Path) -> io::Result<PathBuf> {
    let mut result = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !result.pop() {
                    return Err(config_error("path traverses above its volume root"));
                }
            }
            _ => result.push(component.as_os_str()),
        }
    }
    if !result.is_absolute() {
        return Err(config_error("expected an absolute local path"));
    }
    Ok(result)
}

pub(crate) fn resolve_local_path(base: &Path, path: &Path, directory: bool) -> io::Result<PathBuf> {
    if path.as_os_str().is_empty() {
        return Err(config_error("local paths must not be empty"));
    }
    let expanded = crate::platform::expand_home(path)?;
    #[cfg(windows)]
    if expanded.has_root() != expanded.is_absolute()
        || (matches!(expanded.components().next(), Some(Component::Prefix(_))) && !expanded.is_absolute())
    {
        return Err(config_error("drive-relative and root-relative paths are unsupported"));
    }
    let absolute = lexical_absolute(&base.join(expanded))?;
    let mut ancestor = absolute.clone();
    let mut missing = Vec::new();
    loop {
        match fs::symlink_metadata(&ancestor) {
            Ok(metadata) => {
                crate::platform::validate_file_type(&metadata)?;
                let parent = if metadata.is_dir() {
                    ancestor.as_path()
                } else if directory || !missing.is_empty() {
                    return Err(config_error("work roots and parent paths must be directories"));
                } else {
                    ancestor.parent().ok_or_else(|| config_error("file path has no parent"))?
                };
                // Configuration checks never follow a link in an existing ancestor.
                let _pinned = crate::storage::open_directory(parent)?;
                let mut resolved = fs::canonicalize(&ancestor)?;
                for component in missing.iter().rev() {
                    resolved.push(component);
                }
                return Ok(resolved);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                missing.push(ancestor.file_name()
                    .ok_or_else(|| config_error("local path has no existing ancestor"))?
                    .to_os_string());
                if !ancestor.pop() {
                    return Err(config_error("local path has no existing ancestor"));
                }
            }
            Err(error) => return Err(error),
        }
    }
}

fn paths_overlap(left: &Path, right: &Path) -> bool {
    left.starts_with(right) || right.starts_with(left)
}

fn protected_root(path: &Path) -> io::Result<bool> {
    if path.parent().is_none() {
        return Ok(true);
    }
    let home = fs::canonicalize(crate::platform::home_dir()?)?;
    if path == home {
        return Ok(true);
    }
    #[cfg(target_os = "linux")]
    let system = ["/etc", "/proc", "/sys", "/dev", "/boot", "/usr", "/bin", "/sbin"]
        .into_iter().map(PathBuf::from).collect::<Vec<_>>();
    #[cfg(target_os = "macos")]
    let system = ["/System", "/Library", "/Applications", "/private/etc", "/private/var"]
        .into_iter().map(PathBuf::from).collect::<Vec<_>>();
    #[cfg(windows)]
    let system = ["SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData"]
        .into_iter().filter_map(std::env::var_os).map(PathBuf::from).collect::<Vec<_>>();
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let system = Vec::<PathBuf>::new();
    for root in system {
        match fs::canonicalize(&root) {
            Ok(root) if paths_overlap(path, &root) => return Ok(true),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(false)
}

fn remote_components(path: &str) -> io::Result<Vec<String>> {
    if path.trim().is_empty() || path.chars().any(char::is_control) {
        return Err(config_error("remote_path must not be empty or contain controls"));
    }
    let windows = path.starts_with("\\\\")
        || (path.as_bytes().get(1) == Some(&b':') && path.as_bytes()[0].is_ascii_alphabetic());
    let normalized = if windows { path.replace('\\', "/").to_ascii_lowercase() } else { path.to_owned() };
    let mut components: Vec<String> = if normalized.starts_with('/') {
        vec![String::new()]
    } else if windows || normalized == "~" || normalized.starts_with("~/") {
        Vec::new()
    } else {
        vec![".".into()]
    };
    for component in normalized.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                match components.last().map(String::as_str) {
                    Some("") => return Err(config_error("remote_path traverses above its root")),
                    Some(last) if last.ends_with(':') => {
                        return Err(config_error("remote_path traverses above its volume root"));
                    }
                    Some("." | ".." | "~") | None => components.push("..".into()),
                    Some(_) => { components.pop(); }
                }
            }
            _ => components.push(component.to_owned()),
        }
    }
    Ok(components)
}

#[cfg(test)]
mod tests {
    use super::parse_pending_delete_time;
    use std::time::Duration;

    const LEGACY_CONFIG: &str = r#"
        [source]
        reflect_temporary_file = false
        reflect_delete = false
        [target]
        [system]
    "#;

    #[test]
    fn config_without_backup_remains_valid() {
        let config: super::Config = toml::from_str(LEGACY_CONFIG).unwrap();
        assert!(config.backup.is_none());
    }

    #[test]
    fn parses_backup_defaults() {
        let raw = format!(
            "{LEGACY_CONFIG}\n[backup]\nsource = './TEMP'\ntargets = ['./backup1', './backup2']"
        );
        let config: super::Config = toml::from_str(&raw).unwrap();
        let backup = config.backup.unwrap();
        assert_eq!(backup.source, Some("./TEMP".into()));
        assert_eq!(
            backup.targets,
            vec![std::path::PathBuf::from("./backup1"), "./backup2".into()]
        );
    }

    #[test]
    fn partial_backup_defaults_remain_valid() {
        for fields in ["", "source = './TEMP'", "targets = ['./backup1']"] {
            let raw = format!("{LEGACY_CONFIG}\n[backup]\n{fields}");
            let config: super::Config = toml::from_str(&raw).unwrap();
            let backup = config.backup.unwrap();
            assert_eq!(backup.source.is_some(), fields.starts_with("source"));
            assert_eq!(backup.targets.is_empty(), !fields.starts_with("targets"));
        }
    }

    #[test]
    fn empty_is_immediate() {
        assert_eq!(parse_pending_delete_time(None).unwrap(), Duration::ZERO);
        assert_eq!(parse_pending_delete_time(Some("")).unwrap(), Duration::ZERO);
        assert_eq!(
            parse_pending_delete_time(Some("  ")).unwrap(),
            Duration::ZERO
        );
    }

    #[test]
    fn parses_units() {
        assert_eq!(
            parse_pending_delete_time(Some("30s")).unwrap(),
            Duration::from_secs(30)
        );
        assert_eq!(
            parse_pending_delete_time(Some("5m")).unwrap(),
            Duration::from_secs(300)
        );
        assert_eq!(
            parse_pending_delete_time(Some("5")).unwrap(),
            Duration::from_secs(300)
        );
        assert_eq!(
            parse_pending_delete_time(Some("1h")).unwrap(),
            Duration::from_secs(3600)
        );
        assert_eq!(
            parse_pending_delete_time(Some("500ms")).unwrap(),
            Duration::from_millis(500)
        );
    }

    #[test]
    fn rejects_bad_unit() {
        assert!(parse_pending_delete_time(Some("3w")).is_err());
        assert!(parse_pending_delete_time(Some("abc")).is_err());
    }

    #[test]
    fn repo_config_parses() {
        let raw = std::fs::read_to_string("config.toml").expect("config.toml");
        let cfg: super::Config = toml::from_str(&raw).expect("valid config.toml");
        assert_eq!(cfg.source.pending_delete_delay().unwrap(), Duration::ZERO);
        assert!(!cfg.source.reflect_delete);
        assert_eq!(cfg.system.applier_thread, Some(3));
    }

    #[test]
    fn password_takes_priority_without_modifying_its_contents() {
        let target: super::TargetConfig = toml::from_str(
            "target_password = ' password with spaces '\ntarget_ssh_key = '/unused/key'",
        )
        .unwrap();
        assert!(matches!(
            target.authentication().unwrap(),
            super::SshAuthentication::Password(" password with spaces ")
        ));
    }

    #[test]
    fn blank_or_missing_password_selects_private_key() {
        for password in ["", "target_password = ''", "target_password = '   '"] {
            let target: super::TargetConfig =
                toml::from_str(&format!("{password}\ntarget_ssh_key = './test-key'")).unwrap();
            match target.authentication().unwrap() {
                super::SshAuthentication::PrivateKey(path) => {
                    assert_eq!(path.as_ref(), std::path::Path::new("./test-key"))
                }
                super::SshAuthentication::Password(_) => {
                    panic!("expected private-key authentication")
                }
            }
        }
        let target: super::TargetConfig = toml::from_str("target_password = 'password'").unwrap();
        assert!(matches!(
            target.authentication().unwrap(),
            super::SshAuthentication::Password("password")
        ));
    }

    #[test]
    fn private_key_expands_current_home() {
        let home = std::env::home_dir();
        for (key, suffix) in [
            ("~", ""),
            ("~/", ""),
            ("~/.ssh/id_ed25519", ".ssh/id_ed25519"),
            ("~//.ssh/id_ed25519", ".ssh/id_ed25519"),
        ] {
            let target: super::TargetConfig =
                toml::from_str(&format!("target_ssh_key = '{key}'")).unwrap();
            match (target.authentication(), home.as_ref()) {
                (Ok(super::SshAuthentication::PrivateKey(path)), Some(home)) => {
                    assert_eq!(path.as_ref(), std::path::PathBuf::from(home).join(suffix));
                }
                (Err(err), None) => {
                    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
                }
                _ => panic!("expected native home expansion or a missing-home error"),
            }
        }
    }

    #[test]
    fn private_key_preserves_other_paths() {
        for key in [
            "/tmp/test-key",
            "./test-key",
            "~other/.ssh/id_ed25519",
            "./~/.ssh/id_ed25519",
            "$HOME/.ssh/id_ed25519",
        ] {
            let target: super::TargetConfig =
                toml::from_str(&format!("target_ssh_key = '{key}'")).unwrap();
            match target.authentication().unwrap() {
                super::SshAuthentication::PrivateKey(path) => {
                    assert_eq!(path.as_ref(), std::path::Path::new(key));
                }
                super::SshAuthentication::Password(_) => {
                    panic!("expected private-key authentication");
                }
            }
        }
    }

    #[test]
    fn missing_or_blank_authentication_is_rejected() {
        for password in ["", "target_password = ''", "target_password = '   '"] {
            for key in ["", "target_ssh_key = ''", "target_ssh_key = '   '"] {
                let target: super::TargetConfig =
                    toml::from_str(&format!("{password}\n{key}")).unwrap();
                assert!(
                    matches!(target.authentication(), Err(err) if err.kind() == std::io::ErrorKind::InvalidInput)
                );
            }
        }
    }

    struct HandoffFixture {
        root: std::path::PathBuf,
    }

    impl HandoffFixture {
        fn new() -> Self {
            use std::sync::atomic::{AtomicU64, Ordering};
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let root = std::env::temp_dir().join(format!(
                "filedrust-config-{}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
                NEXT.fetch_add(1, Ordering::Relaxed),
            ));
            std::fs::create_dir(&root).unwrap();
            Self { root: std::fs::canonicalize(root).unwrap() }
        }

        fn text(&self) -> String {
            format!(r#"
                [device]
                name = "pc-a"
                [agent]
                state_dir = "./state"
                [peers.pc-b]
                connect = false
                [profiles.dev]
                peer = "pc-b"
                allow_protected_paths = {}
                [[profiles.dev.paths]]
                id = "work"
                local_path = "./data"
                remote_path = "~/workspace/dev"
            "#, cfg!(target_os = "macos"))
        }

        fn load(&self, text: &str) -> std::io::Result<super::HandoffConfig> {
            let path = self.root.join("handoff.toml");
            std::fs::write(&path, text).unwrap();
            super::get_handoff_config(&path)
        }
    }

    impl Drop for HandoffFixture {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.root).unwrap();
        }
    }

    #[test]
    fn handoff_new_only_mixed_and_missing_roots() {
        let fixture = HandoffFixture::new();
        let config = fixture.load(&fixture.text()).unwrap();
        assert_eq!(config.agent.state_dir, fixture.root.join("state"));
        assert_eq!(config.agent.reconnect_delay().unwrap(), Duration::from_secs(30));
        assert_eq!(config.profiles["dev"].paths[0].local_path, fixture.root.join("data"));
        assert_eq!(config.profiles["dev"].paths[0].remote_path, "~/workspace/dev");
        assert_eq!(config.peers["pc-b"].port, 22);
        assert_eq!(config.profiles["dev"].delete_policy, super::DeletePolicy::TrackedOnly);
        assert!(!fixture.root.join("data").exists());
        assert!(!fixture.root.join("state").exists());
        let mixed = format!("{LEGACY_CONFIG}\n{}", fixture.text());
        assert!(fixture.load(&mixed).is_ok());
        assert!(super::get_config(&fixture.root.join("handoff.toml")).is_ok());
        fixture.load(&fixture.text()).unwrap();
        assert!(super::get_config(&fixture.root.join("handoff.toml")).is_err());
        for legacy in [
            "[target]\n[system]",
            "[source]\nreflect_delete=false\nreflect_temporary_file=false\n[system]",
            "[source]\nreflect_delete=false\nreflect_temporary_file=false\n[target]",
        ] {
            let mixed = format!("{legacy}\n{}", fixture.text());
            assert!(fixture.load(&mixed).is_ok());
            assert!(super::get_config(&fixture.root.join("handoff.toml")).is_err());
        }
    }

    #[test]
    fn mixed_sample_parses_without_key_or_work_root_creation() {
        let mut config: super::HandoffConfig =
            toml::from_str(include_str!("../config.toml.sample")).unwrap();
        let fixture = HandoffFixture::new();
        for profile in config.profiles.values_mut() {
            profile.allow_protected_paths = cfg!(target_os = "macos");
        }
        config.resolve_and_validate(&fixture.root).unwrap();
        assert!(!fixture.root.join("data").exists());
    }

    #[test]
    fn handoff_rejects_unknown_nested_fields_and_policies() {
        let fixture = HandoffFixture::new();
        let text = fixture.text();
        for bad in [
            text.replace("name = \"pc-a\"", "name = \"pc-a\"\ntypo = true"),
            text.replace("state_dir = \"./state\"", "state_dir = \"./state\"\ntypo = true"),
            text.replace("connect = false", "connect = false\ntarget_password = 'secret'"),
            text.replace("peer = \"pc-b\"", "peer = \"pc-b\"\ntypo = true"),
            text.replace("id = \"work\"", "id = \"work\"\ntypo = true"),
            text.replace("peer = \"pc-b\"", "peer = \"pc-b\"\nconflict_policy = 'overwrite'"),
            text.replace("peer = \"pc-b\"", "peer = \"pc-b\"\ndelete_policy = 'all'"),
        ] {
            assert!(fixture.load(&bad).is_err(), "accepted {bad}");
        }
        let none = text.replace("peer = \"pc-b\"", "peer = \"pc-b\"\ndelete_policy = 'none'");
        assert_eq!(fixture.load(&none).unwrap().profiles["dev"].delete_policy, super::DeletePolicy::None);
    }

    #[test]
    fn handoff_validates_identifiers_references_and_connector_fields() {
        let fixture = HandoffFixture::new();
        let text = fixture.text();
        for bad in [
            text.replace("name = \"pc-a\"", "name = 'bad.name'"),
            text.replace("name = \"pc-a\"", "name = ''"),
            text.replace("name = \"pc-a\"", &format!("name = '{}'", "a".repeat(65))),
            text.replace("name = \"pc-a\"", "name = 'pc-b'"),
            text.replace("[peers.pc-b]", "[peers.'bad.peer']"),
            text.replace("[profiles.dev]", "[profiles.'bad.profile']"),
            text.replace("id = \"work\"", "id = 'bad/map'"),
            text.replace("peer = \"pc-b\"", "peer = 'unknown'"),
            text.replace("connect = false", "connect = true"),
            text.replace("connect = false", "connect = false\nport = 0"),
            text.replace("connect = false", "connect = false\nport = 65536"),
            text.replace("connect = false", "connect = false\nhost = ''"),
            text.replace("connect = false", "connect = false\nssh_key = ''"),
            text.replace("state_dir = \"./state\"", "state_dir = ''"),
            text.replace("local_path = \"./data\"", "local_path = ''"),
            text.replace("remote_path = \"~/workspace/dev\"", "remote_path = ''"),
        ] {
            assert!(fixture.load(&bad).is_err(), "accepted {bad}");
        }
        for delay in ["0s", "999ms", "3601s", "bad", "999999999999999999999h"] {
            let bad = text.replace("state_dir = \"./state\"", &format!("state_dir = './state'\nreconnect_interval = '{delay}'"));
            assert!(fixture.load(&bad).is_err(), "accepted {delay}");
        }
        for delay in ["1s", "1h"] {
            let valid = text.replace("state_dir = \"./state\"", &format!("state_dir = './state'\nreconnect_interval = '{delay}'"));
            assert!(fixture.load(&valid).is_ok());
        }
        let connector = text.replace("connect = false", "connect = true\nhost = 'example.test'\nuser = 'alice'\nssh_key = './missing-key'\nknown_hosts = './missing-hosts'");
        let config = fixture.load(&connector).unwrap();
        assert_eq!(config.peers["pc-b"].ssh_key, Some(fixture.root.join("missing-key")));
        assert_eq!(config.peers["pc-b"].known_hosts, Some(fixture.root.join("missing-hosts")));
    }

    #[test]
    fn handoff_rejects_empty_and_overlapping_maps() {
        let fixture = HandoffFixture::new();
        let text = fixture.text();
        let second = r#"
            [[profiles.dev.paths]]
            id = "other"
            local_path = "./other"
            remote_path = "~/other"
        "#;
        assert!(fixture.load(&format!("{text}{second}")).is_ok());
        for bad_second in [
            second.replace("id = \"other\"", "id = 'work'"),
            second.replace("./other", "./data"),
            second.replace("./other", "./data/nested"),
            second.replace("~/other", "~/workspace/dev"),
            second.replace("~/other", "~/workspace/dev/nested"),
            second.replace("~/other", "~/workspace/dev/../dev/nested"),
        ] {
            assert!(fixture.load(&format!("{text}{bad_second}")).is_err());
        }
        for state in ["./data", "./data/internal", "."] {
            assert!(fixture.load(&text.replace("./state", state)).is_err());
        }
        let raw = "[device]\nname='pc-a'\n[agent]\nstate_dir='./state'\n[peers]\n[profiles]";
        assert!(fixture.load(raw).is_err());
        let no_profiles = text.split("[profiles.dev]").next().unwrap().to_owned() + "\n[profiles]";
        assert!(fixture.load(&no_profiles).is_err());
        let empty_paths = text.split("[[profiles.dev.paths]]").next().unwrap().to_owned() + "\npaths = []";
        assert!(fixture.load(&empty_paths).is_err());
        let mut cyclic = fixture.load(&format!("{text}{second}")).unwrap();
        let profile = cyclic.profiles.get_mut("dev").unwrap();
        profile.paths[0].remote_path = fixture.root.join("other").to_str().unwrap().to_owned();
        profile.paths[1].remote_path = fixture.root.join("data").to_str().unwrap().to_owned();
        assert!(cyclic.resolve_and_validate(&fixture.root).is_err());
    }

    #[test]
    fn handoff_protects_home_volume_and_system_paths() {
        let fixture = HandoffFixture::new();
        let mut config = fixture.load(&fixture.text()).unwrap();
        config.profiles.get_mut("dev").unwrap().allow_protected_paths = false;
        let home = std::fs::canonicalize(crate::platform::home_dir().unwrap()).unwrap();
        let volume = home.ancestors().last().unwrap().to_owned();
        for root in [home, volume] {
            let mut trial = config.clone();
            trial.profiles.get_mut("dev").unwrap().paths[0].local_path = root;
            assert!(trial.resolve_and_validate(&fixture.root).is_err());
        }
        #[cfg(target_os = "linux")]
        let system = std::path::PathBuf::from("/etc");
        #[cfg(target_os = "macos")]
        let system = std::path::PathBuf::from("/private/etc");
        #[cfg(windows)]
        let system = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            let system = std::fs::canonicalize(system).unwrap();
            assert!(super::protected_root(&system).unwrap());
            assert!(super::protected_root(&system.join("missing-child")).unwrap());
            config.profiles.get_mut("dev").unwrap().paths[0].local_path = system;
            assert!(config.resolve_and_validate(&fixture.root).is_err());
            config.profiles.get_mut("dev").unwrap().allow_protected_paths = true;
            config.resolve_and_validate(&fixture.root).unwrap();
        }
    }

    #[test]
    fn fingerprint_is_direction_neutral_and_omits_local_approvals_and_secrets() {
        use std::collections::BTreeMap;
        let fixture = HandoffFixture::new();
        let mut a = fixture.load(&fixture.text()).unwrap();
        let b_root = fixture.root.join("peer-data");
        let peer_roots = BTreeMap::from([("work".into(), b_root.clone())]);
        let fingerprint = a.profile_fingerprint("dev", &peer_roots).unwrap();
        let mut b = a.clone();
        b.device.name = "pc-b".into();
        b.profiles.get_mut("dev").unwrap().peer = "pc-a".into();
        b.profiles.get_mut("dev").unwrap().paths[0].local_path = b_root;
        let a_roots = BTreeMap::from([("work".into(), a.profiles["dev"].paths[0].local_path.clone())]);
        assert_eq!(b.profile_fingerprint("dev", &a_roots).unwrap(), fingerprint);
        a.agent.reconnect_interval = "1h".into();
        a.agent.state_dir = fixture.root.join("different-state");
        let peer = a.peers.get_mut("pc-b").unwrap();
        peer.host = Some("new.example".into());
        peer.user = Some("secret-user".into());
        peer.ssh_key = Some(fixture.root.join("secret-key"));
        peer.known_hosts = Some(fixture.root.join("secret-hosts"));
        peer.port = 2022;
        peer.connect = true;
        let profile = a.profiles.get_mut("dev").unwrap();
        profile.allow_source_shutdown = !profile.allow_source_shutdown;
        profile.allow_protected_paths = !profile.allow_protected_paths;
        profile.paths[0].remote_path = "~/another-spelling".into();
        assert_eq!(a.profile_fingerprint("dev", &peer_roots).unwrap(), fingerprint);
        a.profiles.get_mut("dev").unwrap().delete_policy = super::DeletePolicy::None;
        assert_ne!(a.profile_fingerprint("dev", &peer_roots).unwrap(), fingerprint);
        assert!(a.profile_fingerprint("missing", &peer_roots).is_err());
        assert!(a.profile_fingerprint("dev", &BTreeMap::new()).is_err());
        let extra = BTreeMap::from([("other".into(), fixture.root.join("other"))]);
        assert!(a.profile_fingerprint("dev", &extra).is_err());
    }

    #[test]
    fn fingerprint_sorts_mappings_and_excludes_but_tracks_policy_and_roots() {
        use std::collections::BTreeMap;
        let fixture = HandoffFixture::new();
        let mut config = fixture.load(&fixture.text()).unwrap();
        let profile = config.profiles.get_mut("dev").unwrap();
        profile.paths.push(super::PathMapping {
            id: "second".into(),
            local_path: fixture.root.join("second"),
            remote_path: "~/second".into(),
        });
        profile.exclude = vec!["**/cache/**".into(), "**/*.swp".into()];
        let roots = BTreeMap::from([
            ("work".into(), fixture.root.join("peer-work")),
            ("second".into(), fixture.root.join("peer-second")),
        ]);
        let fingerprint = config.profile_fingerprint("dev", &roots).unwrap();
        let profile = config.profiles.get_mut("dev").unwrap();
        profile.paths.reverse();
        profile.exclude.reverse();
        profile.exclude.push("**/*.swp".into());
        assert_eq!(config.profile_fingerprint("dev", &roots).unwrap(), fingerprint);
        config.profiles.get_mut("dev").unwrap().exclude.push("**/*.tmp".into());
        assert_ne!(config.profile_fingerprint("dev", &roots).unwrap(), fingerprint);
        config.profiles.get_mut("dev").unwrap().exclude.pop();
        let mut changed_roots = roots.clone();
        changed_roots.insert("work".into(), fixture.root.join("changed-root"));
        assert_ne!(config.profile_fingerprint("dev", &changed_roots).unwrap(), fingerprint);
    }

    #[test]
    fn loader_errors_display_the_requested_path() {
        let fixture = HandoffFixture::new();
        let path = fixture.root.join("missing.toml");
        for error in [
            super::get_config(&path).unwrap_err(),
            super::get_handoff_config(&path).unwrap_err(),
        ] {
            assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
            assert!(error.to_string().contains(&path.display().to_string()));
        }
    }

    #[cfg(unix)]
    #[test]
    fn handoff_rejects_links_files_and_linked_ancestors() {
        use std::os::unix::fs::symlink;
        let fixture = HandoffFixture::new();
        std::fs::create_dir(fixture.root.join("real")).unwrap();
        symlink(fixture.root.join("real"), fixture.root.join("link")).unwrap();
        std::fs::write(fixture.root.join("file"), b"not a directory").unwrap();
        for path in ["./link", "./link/missing", "./file", "./file/missing"] {
            assert!(fixture.load(&fixture.text().replace("./data", path)).is_err());
        }
        symlink(fixture.root.join("file"), fixture.root.join("key-link")).unwrap();
        let raw = fixture.text().replace("connect = false", "connect = false\nssh_key = './key-link'");
        assert!(fixture.load(&raw).is_err());
        let config = fixture.load(&fixture.text().replace("./data", "./real/../missing/deep")).unwrap();
        assert_eq!(config.profiles["dev"].paths[0].local_path, fixture.root.join("missing/deep"));
    }

    #[cfg(windows)]
    #[test]
    fn handoff_rejects_non_drive_absolute_paths() {
        let fixture = HandoffFixture::new();
        for path in [r"C:data", r"\data", r"\\server\share\data", r"\\?\UNC\server\share\data"] {
            let raw = fixture.text().replace("local_path = \"./data\"", &format!("local_path = '{path}'"));
            assert!(fixture.load(&raw).is_err(), "accepted {path}");
        }
    }
}
