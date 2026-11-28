use serde::Deserialize;
use std::borrow::Cow;
use std::option::Option;
use std::path::{Path, PathBuf};
use std::time::Duration;
use std::{env, fs, io};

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
}

pub enum TargetAuthentication<'a> {
    Password(&'a str),
    PrivateKey(Cow<'a, Path>),
}

impl TargetConfig {
    pub fn authentication(&self) -> io::Result<TargetAuthentication<'_>> {
        if let Some(password) = self
            .target_password
            .as_deref()
            .filter(|value| !value.trim().is_empty())
        {
            return Ok(TargetAuthentication::Password(password));
        }
        if let Some(key) = self
            .target_ssh_key
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            let path = Path::new(key);
            let path = if let Ok(relative) = path.strip_prefix("~") {
                let home = env::var_os("HOME")
                    .filter(|home| !home.is_empty())
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "target_ssh_key의 ~ 경로를 확장할 수 없습니다: HOME이 설정되지 않았습니다.",
                        )
                    })?;
                Cow::Owned(PathBuf::from(home).join(relative))
            } else {
                Cow::Borrowed(path)
            };
            return Ok(TargetAuthentication::PrivateKey(path));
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

pub(crate) fn get_config() -> io::Result<Config> {
    let path = env::current_dir()
        .map_err(|err| io::Error::new(err.kind(), format!("Cannot locate config.toml: {err}")))?
        .join("config.toml");
    let config_contents = fs::read_to_string(&path).map_err(|err| {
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
            super::TargetAuthentication::Password(" password with spaces ")
        ));
    }

    #[test]
    fn blank_or_missing_password_selects_private_key() {
        for password in ["", "target_password = ''", "target_password = '   '"] {
            let target: super::TargetConfig =
                toml::from_str(&format!("{password}\ntarget_ssh_key = './test-key'")).unwrap();
            match target.authentication().unwrap() {
                super::TargetAuthentication::PrivateKey(path) => {
                    assert_eq!(path.as_ref(), std::path::Path::new("./test-key"))
                }
                super::TargetAuthentication::Password(_) => {
                    panic!("expected private-key authentication")
                }
            }
        }
        let target: super::TargetConfig = toml::from_str("target_password = 'password'").unwrap();
        assert!(matches!(
            target.authentication().unwrap(),
            super::TargetAuthentication::Password("password")
        ));
    }

    #[test]
    fn private_key_expands_current_home() {
        let home = std::env::var_os("HOME").filter(|home| !home.is_empty());
        for (key, suffix) in [
            ("~", ""),
            ("~/", ""),
            ("~/.ssh/id_ed25519", ".ssh/id_ed25519"),
            ("~//.ssh/id_ed25519", ".ssh/id_ed25519"),
        ] {
            let target: super::TargetConfig =
                toml::from_str(&format!("target_ssh_key = '{key}'")).unwrap();
            match (target.authentication(), home.as_ref()) {
                (Ok(super::TargetAuthentication::PrivateKey(path)), Some(home)) => {
                    assert_eq!(path.as_ref(), std::path::PathBuf::from(home).join(suffix));
                }
                (Err(err), None) => {
                    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
                }
                _ => panic!("expected home expansion or an error when HOME is missing"),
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
                super::TargetAuthentication::PrivateKey(path) => {
                    assert_eq!(path.as_ref(), std::path::Path::new(key));
                }
                super::TargetAuthentication::Password(_) => {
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
}
