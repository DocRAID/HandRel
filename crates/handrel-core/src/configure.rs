use serde::{Deserialize, Serialize};
use std::borrow::Cow;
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
    #[serde(default)]
    pub handoff: HandoffConfig,
    #[serde(default)]
    pub retention: crate::RetentionConfig,
    #[serde(skip)]
    pub(crate) config_file: PathBuf,
    #[serde(skip)]
    pub(crate) revision: String,
    #[serde(skip)]
    pub(crate) transfer_mode: bool,
    #[serde(skip)]
    pub(crate) sync_directory: Option<PathBuf>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct BackupConfig {
    pub source: Option<PathBuf>,
    #[serde(default)]
    pub targets: Vec<PathBuf>,
    #[serde(default = "crate::RetentionConfig::disabled")]
    pub retention: crate::RetentionConfig,
}

impl Default for BackupConfig {
    fn default() -> Self {
        Self { source: None, targets: Vec::new(), retention: crate::RetentionConfig::disabled() }
    }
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
#[derive(Debug, Default, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum RemoteHash {
    #[default]
    Auto,
    Required,
    Sftp,
}

#[derive(Deserialize, Clone)]
pub struct TargetConfig {
    //External to apply change points
    pub target_ip: Option<String>,          // target connection ip
    pub target_user: Option<String>,        // target connection user
    pub target_password: Option<String>,    //target connection password
    #[serde(default)]
    pub target_use_keyring: bool,
    pub target_ssh_key: Option<String>,     // SSH private key file path
    pub target_working_dir: Option<String>, // Working directory
    pub target_port: Option<u16>,
    pub target_known_hosts: Option<PathBuf>,
    #[serde(default)]
    pub remote_hash: RemoteHash,
}

impl std::fmt::Debug for TargetConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TargetConfig")
            .field("target_ip", &self.target_ip)
            .field("target_user", &self.target_user)
            .field("target_use_keyring", &self.target_use_keyring)
            .field("target_ssh_key", &self.target_ssh_key)
            .field("target_working_dir", &self.target_working_dir)
            .field("target_port", &self.target_port)
            .field("target_known_hosts", &self.target_known_hosts)
            .finish_non_exhaustive()
    }
}

pub enum SshAuthentication<'a> {
    Password(&'a str),
    Keyring,
    PrivateKey(Cow<'a, Path>),
}

impl TargetConfig {
    pub(crate) fn authentication(&self) -> io::Result<SshAuthentication<'_>> {
        if self.keyring_enabled()? {
            return Ok(SshAuthentication::Keyring);
        }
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
            "SSH 인증 정보가 없습니다: [target].target_password, target_use_keyring=true 또는 target_ssh_key를 지정하세요.",
        ))
    }

    pub(crate) fn keyring_enabled(&self) -> io::Result<bool> {
        if self.target_use_keyring && self.target_password.as_deref().is_some_and(|s| !s.is_empty()) {
            return Err(config_error("remove target_password when target_use_keyring=true"));
        }
        Ok(self.target_use_keyring)
    }
}
#[derive(Debug, Deserialize, Clone)]
pub struct SystemConfig {
    pub applier_thread: Option<usize>,
}

fn read_config(path: &Path) -> io::Result<String> {
    fs::read_to_string(path).map_err(|err| {
        io::Error::new(err.kind(), format!("Cannot read configuration {}: {err}", path.display()))
    })
}

fn parse_error(path: &Path, contents: &str, err: toml::de::Error) -> io::Error {
    // TOML diagnostics can echo an entire source line or an invalid password value.
    let reason = if err.message().starts_with("missing field `") {
        err.message()
    } else {
        "invalid TOML or configuration value"
    };
    let location = err.span().map_or_else(String::new, |span| {
        let line = contents.bytes().take(span.start).filter(|&b| b == b'\n').count() + 1;
        format!(" at line {line}")
    });
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("Cannot parse configuration {}{location}: {reason}", path.display()),
    )
}

pub fn get_config(path: &Path) -> io::Result<Config> {
    let contents = read_config(path)?;
    let mut config: Config = toml::from_str(&contents).map_err(|err| parse_error(path, &contents, err))?;
    config.bind_file(path, &contents)?;
    config.target.keyring_enabled().map_err(|err| {
        config_error(format!("Invalid configuration {}: {err}", path.display()))
    })?;
    Ok(config)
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
#[serde(default, deny_unknown_fields)]
pub struct HandoffConfig {
    pub state_dir: PathBuf,
    pub reconnect_interval: String,
    pub exclude: Vec<String>,
    pub conflict_policy: String,
    pub delete_policy: DeletePolicy,
    pub allow_source_shutdown: bool,
    pub allow_protected_paths: bool,
}

impl Default for HandoffConfig {
    fn default() -> Self {
        Self {
            state_dir: "./.handrel".into(),
            reconnect_interval: "30s".into(),
            exclude: Vec::new(),
            conflict_policy: "abort".into(),
            delete_policy: DeletePolicy::TrackedOnly,
            allow_source_shutdown: false,
            allow_protected_paths: false,
        }
    }
}

impl HandoffConfig {
    pub fn reconnect_delay(&self) -> io::Result<Duration> {
        let delay = parse_pending_delete_time(Some(&self.reconnect_interval)).map_err(config_error)?;
        if !(Duration::from_secs(1)..=Duration::from_secs(3600)).contains(&delay) {
            return Err(config_error("reconnect_interval must be between 1s and 1h"));
        }
        Ok(delay)
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeletePolicy {
    #[default]
    TrackedOnly,
    None,
}


fn config_error(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

pub fn get_transfer_config(path: &Path) -> io::Result<Config> {
    let contents = read_config(path)?;
    let value: toml::Value = toml::from_str(&contents).map_err(|err| parse_error(path, &contents, err))?;
    for obsolete in ["device", "agent", "peers", "profiles"] {
        if value.get(obsolete).is_some() {
            return Err(config_error(format!(
                "Invalid configuration {}: obsolete [{obsolete}] configuration; use [source], [target], and [handoff]",
                path.display()
            )));
        }
    }
    let mut config: Config = value.try_into().map_err(|err| parse_error(path, &contents, err))?;
    config.bind_file(path, &contents)?;
    config.transfer_mode = true;
    let absolute = std::path::absolute(path)?;
    let parent = absolute.parent().ok_or_else(|| config_error("configuration path has no parent"))?;
    config.resolve_transfer(parent).map_err(|err| {
        io::Error::new(err.kind(), format!("Invalid configuration {}: {err}", path.display()))
    })?;
    Ok(config)
}

impl Config {
    fn bind_file(&mut self, path: &Path, contents: &str) -> io::Result<()> {
        use sha2::{Digest, Sha256};
        self.config_file = fs::canonicalize(path)?;
        self.revision = format!("{:x}", Sha256::digest(contents.as_bytes()));
        self.retention.validate()?;
        if let Some(backup) = &self.backup { backup.retention.validate()?; }
        Ok(())
    }

    /// Opaque settings revision, used to bind a UI confirmation to the bytes that were shown.
    pub fn revision(&self) -> &str { &self.revision }

    pub(crate) fn work_root(&self) -> io::Result<PathBuf> {
        let root = self.source.working_dir.as_deref().map(str::trim)
            .filter(|s| !s.is_empty()).unwrap_or(".");
        lexical_absolute(&std::env::current_dir()?.join(crate::platform::expand_home(Path::new(root))?))
    }

    pub(crate) fn sync_roots(&self) -> io::Result<Vec<PathBuf>> {
        let root = self.work_root()?;
        if let Some(remote) = self.target.target_working_dir.as_deref() {
            if remote.replace('\\', "/").split('/').any(|s| s == ".." || s.eq_ignore_ascii_case(".handrel-retention")) {
                return Err(config_error("unsafe remote target root"));
            }
        }
        let mut roots = Vec::new();
        if let Some(paths) = &self.source.path_list {
            for name in paths {
                let path = lexical_absolute(&root.join(name))?;
                if name.is_empty() || !path.starts_with(&root) || crate::retention::reserved(&path) {
                    return Err(config_error("sync paths must remain inside working_dir and outside the trash"));
                }
                roots.push(path);
            }
        }
        if roots.is_empty() { roots.push(root); }
        roots.sort();
        if roots.windows(2).any(|pair| pair[1].starts_with(&pair[0])) || roots.iter().any(|p| crate::retention::reserved(p)) {
            return Err(config_error("sync roots must not overlap or include a reserved retention directory"));
        }
        Ok(roots)
    }

    pub(crate) fn identity(&self) -> io::Result<String> {
        let root = self.work_root()?;
        let names = self.sync_roots()?.iter().map(|p| {
            path_text(p.strip_prefix(&root).map_err(|_| config_error("invalid scope path"))?)
        }).collect::<io::Result<Vec<_>>>()?;
        let local = path_text(&root)?;
        #[cfg(windows)]
        let local = local.strip_prefix(r"\\?\").unwrap_or(&local);
        crate::handoff::digest(&("retention-v1", &self.config_file, local, names,
            &self.target.target_ip, self.target.target_port.unwrap_or(22),
            &self.target.target_user, &self.target.target_working_dir))
    }

    fn resolve_transfer(&mut self, base: &Path) -> io::Result<()> {
        self.handoff.reconnect_delay()?;
        if self.handoff.conflict_policy != "abort" {
            return Err(config_error("conflict_policy must be 'abort'"));
        }
        for pattern in &self.handoff.exclude {
            if pattern.is_empty() || pattern.chars().any(char::is_control) {
                return Err(config_error("exclude patterns must not be empty or contain controls"));
            }
            globset::Glob::new(pattern).map_err(|err| config_error(format!("invalid exclude pattern: {err}")))?;
        }
        for (name, value) in [
            ("target_ip", self.target.target_ip.as_deref()),
            ("target_user", self.target.target_user.as_deref()),
            ("target_working_dir", self.target.target_working_dir.as_deref()),
        ] {
            if value.is_none_or(|value| value.trim().is_empty() || value.chars().any(char::is_control)) {
                return Err(config_error(format!("{name} must not be empty or contain controls")));
            }
        }
        if self.target.target_port == Some(0) {
            return Err(config_error("target_port must be between 1 and 65535"));
        }
        let remote = self.target.target_working_dir.as_deref().unwrap();
        remote_components(remote)?;
        if remote.replace('\\', "/").split('/').any(|part| part == "..") {
            return Err(config_error("remote target root must not contain parent traversal"));
        }
        let cwd = std::env::current_dir()?;
        if let SshAuthentication::PrivateKey(key) = self.target.authentication()? {
            let key = resolve_local_path(&cwd, key.as_ref(), false)?;
            self.target.target_ssh_key = Some(path_text(&key)?);
        }
        let hosts = match self.target.target_known_hosts.clone() {
            Some(hosts) => hosts,
            None => crate::platform::home_dir()?.join(".ssh/known_hosts"),
        };
        self.target.target_known_hosts = Some(resolve_local_path(&cwd, &hosts, false)?);
        for path in [
            self.target.target_ssh_key.as_deref().map(Path::new),
            self.target.target_known_hosts.as_deref(),
        ].into_iter().flatten() {
            match fs::symlink_metadata(path) {
                Ok(metadata) => {
                    crate::platform::validate_file_type(&metadata)?;
                    if !metadata.is_file() {
                        return Err(config_error("SSH key and known_hosts paths must be regular files"));
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(err),
            }
        }
        let working = self.source.working_dir.as_deref().map(str::trim).filter(|value| !value.is_empty()).unwrap_or(".");
        let root = resolve_local_path(&cwd, Path::new(working), true)?;
        let paths = match self.source.path_list.as_ref() {
            Some(paths) if !paths.is_empty() => paths.iter()
                .map(|path| resolve_local_path(&root, Path::new(path), true))
                .collect::<io::Result<Vec<_>>>()?,
            _ => vec![root.clone()],
        };
        self.handoff.state_dir = resolve_local_path(base, &self.handoff.state_dir, true)?;
        if !self.handoff.allow_protected_paths && protected_root(&self.handoff.state_dir)? {
            return Err(config_error("protected state_dir requires allow_protected_paths=true"));
        }
        match fs::symlink_metadata(&self.handoff.state_dir) {
            Ok(_) => crate::platform::validate_private_path(&self.handoff.state_dir, true)?,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        for (index, path) in paths.iter().enumerate() {
            if crate::retention::reserved(path) {
                return Err(config_error("the retention directory cannot be a work root"));
            }
            if !path.starts_with(&root) {
                return Err(config_error("source paths must remain inside working_dir"));
            }
            if paths_overlap(path, &self.handoff.state_dir) {
                return Err(config_error("state_dir must be outside every work root"));
            }
            if !self.handoff.allow_protected_paths && protected_root(path)? {
                return Err(config_error("protected work root requires allow_protected_paths=true"));
            }
            if paths[index + 1..].iter().any(|other| paths_overlap(path, other)) {
                return Err(config_error("source mapping roots must not overlap"));
            }
        }
        self.source.working_dir = Some(path_text(&root)?);
        self.source.path_list = Some(paths.iter().map(|path| path_text(path)).collect::<io::Result<_>>()?);
        Ok(())
    }
}

fn path_text(path: &Path) -> io::Result<String> {
    path.to_str().map(str::to_owned).ok_or_else(|| config_error("transfer paths must be UTF-8"))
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
    fn repo_config_sample_parses() {
        let raw = include_str!("../../../config.toml.sample");
        let cfg: super::Config = toml::from_str(raw).expect("valid config.toml.sample");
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
    fn keyring_is_exclusive_and_does_not_require_a_local_key() {
        for settings in ["", "target_password = ''", "target_ssh_key = '/unused/key'"] {
            let target: super::TargetConfig =
                toml::from_str(&format!("target_use_keyring = true\n{settings}")).unwrap();
            assert!(matches!(target.authentication(), Ok(super::SshAuthentication::Keyring)));
        }
        let target: super::TargetConfig =
            toml::from_str("target_use_keyring = true\ntarget_password = 'secret'").unwrap();
        assert!(matches!(target.authentication(), Err(err) if err.kind() == std::io::ErrorKind::InvalidInput));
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
                super::SshAuthentication::Password(_) | super::SshAuthentication::Keyring => {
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
                super::SshAuthentication::Password(_) | super::SshAuthentication::Keyring => {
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
            Self::new_in(std::env::temp_dir())
        }

        fn new_in(parent: std::path::PathBuf) -> Self {
            use std::sync::atomic::{AtomicU64, Ordering};
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let root = parent.join(format!(
                "handrel-config-{}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
                NEXT.fetch_add(1, Ordering::Relaxed),
            ));
            std::fs::create_dir(&root).unwrap();
            Self { root: std::fs::canonicalize(root).unwrap() }
        }

        fn text(&self) -> String {
            format!(r#"
                [source]
                working_dir = '{}'
                reflect_temporary_file = false
                reflect_delete = false
                [target]
                target_ip = 'example.test'
                target_user = 'alice'
                target_ssh_key = '{}'
                target_known_hosts = '{}'
                target_working_dir = '~/workspace'
                [system]
                [handoff]
                state_dir = './state'
                allow_protected_paths = {}
            "#, self.root.join("data").display(), self.root.join("key").display(),
                self.root.join("hosts").display(), cfg!(target_os = "macos"))
        }

        fn load(&self, text: &str) -> std::io::Result<super::Config> {
            let path = self.root.join("handoff.toml");
            std::fs::write(&path, text).unwrap();
            super::get_transfer_config(&path)
        }
    }

    impl Drop for HandoffFixture {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.root).unwrap();
        }
    }

    #[test]
    fn direct_defaults_normalize_without_creating_paths() {
        // macOS can put temp_dir() under the protected /private/var.
        let fixture = if cfg!(target_os = "macos") {
            HandoffFixture::new_in(crate::platform::home_dir().unwrap())
        } else {
            HandoffFixture::new()
        };
        let config = fixture.load(&fixture.text()).unwrap();
        assert_eq!(config.handoff.state_dir, fixture.root.join("state"));
        assert_eq!(config.handoff.reconnect_delay().unwrap(), Duration::from_secs(30));
        assert_eq!(config.source.working_dir.as_deref(), fixture.root.join("data").to_str());
        assert_eq!(config.handoff.delete_policy, super::DeletePolicy::TrackedOnly);
        assert!(!config.handoff.allow_source_shutdown);
        for name in ["data", "state", "key", "hosts"] {
            assert!(!fixture.root.join(name).exists());
        }
        let raw = fixture.text();
        let config = fixture.load(raw.split("[handoff]").next().unwrap()).unwrap();
        assert_eq!(config.handoff.state_dir, fixture.root.join(".handrel"));
        assert!(!config.handoff.state_dir.exists());
        assert!(super::get_config(&fixture.root.join("handoff.toml")).is_ok());
    }

    #[test]
    fn shared_sample_parses() {
        let config: super::Config = toml::from_str(include_str!("../../../config.toml.sample")).unwrap();
        assert_eq!(config.handoff.conflict_policy, "abort");
    }

    #[test]
    fn direct_rejects_stale_architecture_and_invalid_settings() {
        let fixture = HandoffFixture::new();
        let text = fixture.text();
        for old in ["device", "agent", "peers", "profiles"] {
            let error = fixture.load(&format!("{text}\n[{old}]\n")).unwrap_err().to_string();
            assert!(error.contains(&format!("obsolete [{old}]")), "{error}");
            assert!(error.contains(fixture.root.join("handoff.toml").to_str().unwrap()), "{error}");
        }
        for setting in ["typo = true", "conflict_policy = 'overwrite'", "delete_policy = 'all'", "exclude = ['[']", "exclude = ['']", "reconnect_interval = '0s'", "reconnect_interval = '999ms'", "reconnect_interval = '3601s'", "reconnect_interval = 'bad'"] {
            assert!(fixture.load(&format!("{text}\n{setting}")).is_err(), "accepted {setting}");
        }
        for delay in ["1s", "1h"] {
            assert!(fixture.load(&format!("{text}\nreconnect_interval = '{delay}'")).is_ok());
        }
        assert_eq!(fixture.load(&format!("{text}\ndelete_policy = 'none'")).unwrap().handoff.delete_policy, super::DeletePolicy::None);
        for bad in [
            text.replace("example.test", ""),
            text.replace("alice", ""),
            text.replace("~/workspace", ""),
            text.replace("~/workspace", "../workspace"),
            text.replace("target_user = 'alice'", "target_user = 'alice'\ntarget_port = 0"),
            text.replace(&fixture.root.join("key").display().to_string(), ""),
            text.replace(&fixture.root.join("hosts").display().to_string(), ""),
        ] {
            assert!(fixture.load(&bad).is_err(), "accepted {bad}");
        }
    }

    #[test]
    fn direct_rejects_overlapping_escaping_and_protected_roots() {
        let fixture = HandoffFixture::new();
        let text = fixture.text();
        for state in ["./data", "./data/internal", "."] {
            assert!(fixture.load(&text.replace("./state", state)).is_err());
        }
        for paths in ["['a', 'a/nested']", "['../escape']", "['']"] {
            let bad = text.replace("reflect_delete = false", &format!("reflect_delete = false\npath_list = {paths}"));
            assert!(fixture.load(&bad).is_err(), "accepted {paths}");
        }
        let mut config = fixture.load(&text).unwrap();
        config.handoff.allow_protected_paths = false;
        let home = std::fs::canonicalize(crate::platform::home_dir().unwrap()).unwrap();
        assert!(super::protected_root(&home).unwrap());
        config.source.working_dir = Some(home.to_str().unwrap().into());
        config.source.path_list = None;
        assert!(config.resolve_transfer(&fixture.root).is_err());
    }

    #[test]
    fn loaders_reject_conflicting_passwords_without_disclosing_them() {
        let fixture = HandoffFixture::new();
        let path = fixture.root.join("handoff.toml");
        let text = fixture.text().replace("[target]", "[target]\ntarget_password = 'private-value'");
        let config = fixture.load(&text).unwrap();
        assert!(!format!("{config:?}").contains("private-value"));
        for invalid in [
            text.replace("[target]", "[target]\ntarget_use_keyring = true"),
            text.replace("'private-value'", "'private-value"),
        ] {
            std::fs::write(&path, invalid).unwrap();
            for result in [super::get_config(&path), super::get_transfer_config(&path)] {
                let error = result.unwrap_err();
                assert!(!format!("{error:?}").contains("private-value"));
                assert!(error.to_string().contains(path.to_str().unwrap()));
            }
        }
    }

    #[test]
    fn loader_errors_display_the_requested_path() {
        let fixture = HandoffFixture::new();
        let path = fixture.root.join("missing.toml");
        for error in [super::get_config(&path).unwrap_err(), super::get_transfer_config(&path).unwrap_err()] {
            assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
            assert!(error.to_string().contains(&path.display().to_string()));
        }
    }

    #[test]
    fn source_paths_keep_sync_cwd_semantics() {
        let fixture = HandoffFixture::new();
        let text = fixture.text().replace(&fixture.root.join("data").display().to_string(), ".");
        let config = fixture.load(&text).unwrap();
        let cwd = std::fs::canonicalize(std::env::current_dir().unwrap()).unwrap();
        assert_eq!(config.source.working_dir.as_deref(), cwd.to_str());
        assert_eq!(config.source.path_list.unwrap(), vec![cwd.to_str().unwrap()]);
    }

    #[cfg(unix)]
    #[test]
    fn direct_rejects_links_files_and_insecure_state() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let fixture = HandoffFixture::new();
        std::fs::create_dir(fixture.root.join("real")).unwrap();
        symlink(fixture.root.join("real"), fixture.root.join("link")).unwrap();
        std::fs::write(fixture.root.join("file"), b"not a directory").unwrap();
        for name in ["link", "link/missing", "file", "file/missing"] {
            let bad = fixture.text().replace(&fixture.root.join("data").display().to_string(), &fixture.root.join(name).display().to_string());
            assert!(fixture.load(&bad).is_err());
        }
        std::fs::create_dir(fixture.root.join("state")).unwrap();
        std::fs::set_permissions(fixture.root.join("state"), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(fixture.load(&fixture.text()).is_err());
        std::fs::set_permissions(fixture.root.join("state"), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(fixture.load(&fixture.text()).is_ok());
    }
}
