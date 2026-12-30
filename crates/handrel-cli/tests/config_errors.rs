use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "handrel-config-{}-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        #[cfg(unix)]
        let path = fs::canonicalize(path).unwrap();
        Self(path)
    }

    fn config_path(&self) -> PathBuf {
        #[cfg(target_os = "macos")]
        let path = "Library/Application Support/HandRel/config.toml";
        #[cfg(windows)]
        let path = r"AppData\Local\HandRel\config.toml";
        #[cfg(not(any(target_os = "macos", windows)))]
        let path = ".config/handrel/config.toml";
        self.0.join(path)
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_handrel"));
        command
            .current_dir(&self.0)
            .env("HOME", &self.0)
            .env_remove("XDG_CONFIG_HOME")
            .env("LOCALAPPDATA", self.0.join("AppData").join("Local"));
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command().args(args).output().unwrap()
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn assert_success(output: Output) {
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_config_failure(dir: &TestDir, cause: &str) {
    for args in [&["sync"][..], &["sync", "--all"][..]] {
        let output = dir.run(args);
        assert!(!output.status.success(), "{args:?} unexpectedly succeeded");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(cause), "{stderr}");
        assert!(stderr.contains(dir.config_path().to_str().unwrap()), "{stderr}");
        assert!(stderr.contains(&format!("platform={}/{}", std::env::consts::OS, std::env::consts::ARCH)), "{stderr}");
        assert!(stderr.contains("kind="), "{stderr}");
    }
}

#[test]
fn sync_rejects_missing_configuration() {
    let dir = TestDir::new();
    fs::write(dir.0.join("config.toml"), "[source\n").unwrap();
    assert_config_failure(&dir, "Cannot read configuration");
}

#[test]
fn sync_rejects_malformed_configuration() {
    let dir = TestDir::new();
    let config = dir.config_path();
    fs::create_dir_all(config.parent().unwrap()).unwrap();
    fs::write(config, "[source\n").unwrap();
    assert_config_failure(&dir, "Cannot parse configuration");
}

#[test]
fn sync_rejects_unreadable_configuration() {
    let dir = TestDir::new();
    fs::create_dir_all(dir.config_path()).unwrap();
    assert_config_failure(&dir, "Cannot read configuration");
}

#[test]
fn sync_reports_custom_configuration_path_before_or_after_subcommand() {
    let dir = TestDir::new();
    fs::create_dir(dir.0.join("settings")).unwrap();
    let config = "settings/custom config.toml";
    fs::write(dir.0.join(config), "[source\n").unwrap();
    for args in [
        vec!["--config", config, "sync"],
        vec!["sync", "--config", config],
    ] {
        let output = dir.run(&args);
        assert!(!output.status.success(), "{args:?} unexpectedly succeeded");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("Cannot parse configuration"), "{stderr}");
        let expected = std::path::absolute(dir.0.join(config)).unwrap();
        assert!(stderr.contains(expected.to_str().unwrap()), "{stderr}");
    }
}

fn assert_reported_path(output: Output, expected: &Path) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(stderr.is_empty(), "{stderr}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(Path::new(stdout.trim_end_matches(['\r', '\n'])), expected);
}

#[test]
fn config_path_reports_default_and_override_without_creating_files() {
    let dir = TestDir::new();
    let custom = "settings/custom config.toml";
    for (args, expected) in [
        (vec!["config", "path"], dir.config_path()),
        (vec!["--config", custom, "config", "path"], dir.0.join(custom)),
        (vec!["config", "path", "--config", custom], dir.0.join(custom)),
    ] {
        assert_reported_path(dir.run(&args), &expected);
    }
    assert!(fs::read_dir(&dir.0).unwrap().next().is_none());
}

fn json_result(output: Output, command: &str, code: i32) -> serde_json::Value {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(code), "{stderr}");
    let result: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("{error}: {:?}; {stderr}", String::from_utf8_lossy(&output.stdout)));
    assert_eq!(result["command"], command, "{result}");
    assert_eq!(result["code"], code, "{result}");
    assert_eq!(result["success"], code == 0, "{result}");
    assert!(result.get("data").is_some(), "{result}");
    if code == 0 {
        assert_eq!(result.get("error"), Some(&serde_json::Value::Null), "{result}");
    } else {
        assert!(result["error"].as_str().is_some_and(|s| !s.is_empty()), "{result}");
    }
    result
}

#[test]
fn json_inspection_and_parse_failures_write_one_result_without_side_effects() {
    let dir = TestDir::new();
    let path = json_result(dir.run(&["config", "path", "--json"]), "config path", 0);
    assert_eq!(Path::new(path["data"]["path"].as_str().unwrap()), dir.config_path());
    let profiles = json_result(dir.run(&["--json", "config", "profiles"]), "config profiles", 0);
    assert_eq!(profiles["data"]["profiles"], serde_json::json!([]));
    let version = json_result(dir.run(&["--version", "--json"]), "handrel", 0);
    assert_eq!(version["data"]["version"], env!("CARGO_PKG_VERSION"));
    let help = json_result(dir.run(&["--json", "sync", "--help"]), "sync", 0);
    assert!(help["data"]["help"].as_str().unwrap().contains("--basis"));

    for (args, name) in [
        (vec!["--json", "unknown"], "handrel"),
        (vec!["restore", "--json"], "restore"),
        (vec!["sync", "--bogus", "--json"], "sync"),
        (vec!["sync", "--basis", "source", "--json"], "sync"),
        (vec!["--json", "sync", "--status", "--retry-failed"], "sync"),
        (vec!["--json", "trash", "delete", "id"], "trash delete"),
        (vec!["session", "abort", "--json"], "session abort"),
        (vec!["config", "path", "--profile", "../other", "--json"], "config path"),
    ] {
        let error = json_result(dir.run(&args), name, 2);
        assert!(error["data"].is_null(), "{error}");
        if matches!(name, "session abort" | "trash delete") {
            assert!(error["error"].as_str().unwrap().contains("--yes"), "{error}");
        }
    }
    assert!(fs::read_dir(&dir.0).unwrap().next().is_none());
}

#[test]
fn json_local_backup_and_restore_are_scriptable_with_spaces_and_no_config() {
    let dir = TestDir::new();
    write_source(&dir.0);
    let backup = json_result(dir.run(&[
        "backup", "--source", "source", "--targets", "my backup", "--json",
    ]), "backup", 0);
    assert_eq!(backup["data"]["targets"], serde_json::json!(["my backup"]));
    assert_eq!(backup["data"]["retention_enabled"], false);
    let restored = json_result(dir.run(&[
        "--json", "restore", "--backup-path", "my backup", "--restore-to", "my restore",
    ]), "restore", 0);
    assert_eq!(restored["data"]["restore_to"], "my restore");
    assert_eq!(fs::read(dir.0.join("my restore/nested/data.bin")).unwrap(), b"real backup data\0\xff");
}

#[cfg(not(any(target_os = "macos", windows)))]
#[test]
fn config_path_uses_only_absolute_xdg_config_home() {
    let dir = TestDir::new();
    let xdg = dir.0.join("xdg config");
    for (value, expected) in [
        (xdg.as_path(), xdg.join("handrel/config.toml")),
        (Path::new("relative"), dir.config_path()),
        (Path::new(""), dir.config_path()),
    ] {
        let output = dir.command()
            .env("XDG_CONFIG_HOME", value)
            .args(["config", "path"])
            .output()
            .unwrap();
        assert_reported_path(output, &expected);
    }
}

#[test]
fn named_profiles_select_independent_settings_and_reject_path_traversal() {
    let dir = TestDir::new();
    let profiles = dir.config_path().parent().unwrap().join("profiles");
    assert_reported_path(dir.run(&["--profile", "회사", "config", "path"]), &profiles.join("회사/config.toml"));
    assert!(!profiles.exists());
    write_source(&dir.0);
    for name in ["home", "회사"] {
        let folder = profiles.join(name);
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("config.toml"), format!(
            "[source]\nreflect_temporary_file=false\nreflect_delete=false\n[target]\n[system]\n[backup]\nsource='source'\ntargets=['backup-{name}']"
        )).unwrap();
    }
    let output = dir.run(&["config", "profiles"]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(String::from_utf8(output.stdout).unwrap().lines().collect::<Vec<_>>(), ["home", "회사"]);
    assert_success(dir.run(&["backup", "--profile", "회사"]));
    assert_restored(&dir, "backup-회사", "restore");
    assert!(!dir.0.join("backup-home").exists());
    for name in ["..", "../home", "a/b", "a\\b", "C:root", ""] {
        assert_eq!(dir.run(&["--profile", name, "config", "path"]).status.code(), Some(2));
    }
    assert_eq!(dir.run(&["--profile", "home", "--config", "custom", "config", "path"]).status.code(), Some(2));
}

#[test]
fn sync_rejects_incomplete_transfer_configuration() {
    let dir = TestDir::new();
    let config = dir.config_path();
    fs::create_dir_all(config.parent().unwrap()).unwrap();
    fs::write(
        config,
        "[handoff]\nstate_dir = \"./state\"\nreconnect_interval = \"30s\"\n",
    )
    .unwrap();
    assert_config_failure(&dir, "missing field `source`");
}

fn assert_restored(dir: &TestDir, backup: &str, restore: &str) {
    assert_success(dir.run(&[
        "restore", "--backup-path", backup, "--restore-to", restore,
    ]));
    assert_eq!(
        fs::read(dir.0.join(restore).join("nested/data.bin")).unwrap(),
        b"real backup data\0\xff"
    );
}

fn write_source(root: &Path) {
    fs::create_dir_all(root.join("source/nested")).unwrap();
    fs::write(root.join("source/nested/data.bin"), b"real backup data\0\xff").unwrap();
}

#[test]
fn explicit_local_backup_and_restore_work_without_configuration() {
    let dir = TestDir::new();
    write_source(&dir.0);
    assert_success(dir.run(&["backup", "--source", "source", "--targets", "backup"]));
    assert_restored(&dir, "backup", "restored");
}

#[test]
fn explicit_local_backup_and_restore_ignore_invalid_configuration() {
    for unreadable in [false, true] {
        let dir = TestDir::new();
        write_source(&dir.0);
        let config = dir.0.join("config.toml");
        if unreadable {
            fs::create_dir(config).unwrap();
        } else {
            fs::write(config, "[source\n").unwrap();
        }
        assert_success(dir.run(&[
            "--config", "config.toml", "backup", "--source", "source", "--targets", "backup",
        ]));
        assert_success(dir.run(&[
            "restore", "--backup-path", "backup", "--restore-to", "restored",
            "--config", "config.toml",
        ]));
        assert_eq!(
            fs::read(dir.0.join("restored/nested/data.bin")).unwrap(),
            b"real backup data\0\xff"
        );
    }
}

#[test]
fn configured_backup_resolves_defaults_and_explicit_overrides() {
    let dir = TestDir::new();
    write_source(&dir.0);
    let config = dir.config_path();
    fs::create_dir_all(config.parent().unwrap()).unwrap();
    fs::write(
        config,
        r#"[source]
reflect_temporary_file = false
reflect_delete = false
[target]
[system]
applier_thread = 1
[backup]
source = "source"
targets = ["backup"]
"#,
    )
    .unwrap();
    assert_success(dir.run(&["backup"]));
    assert_restored(&dir, "backup", "restored-defaults");
    assert_success(dir.run(&["backup", "--targets", "override-backup"]));
    assert_restored(&dir, "override-backup", "restored-override");
}

#[test]
fn configured_backup_accepts_custom_path_before_or_after_subcommand() {
    for args in [
        vec!["--config", "settings/custom config.toml", "backup"],
        vec!["backup", "--config", "settings/custom config.toml"],
    ] {
        let dir = TestDir::new();
        write_source(&dir.0);
        fs::create_dir(dir.0.join("settings")).unwrap();
        let default = dir.config_path();
        fs::create_dir_all(default.parent().unwrap()).unwrap();
        fs::write(default, "[source\n").unwrap();
        fs::write(
            dir.0.join("settings/custom config.toml"),
            r#"[source]
reflect_temporary_file = false
reflect_delete = false
[target]
[system]
applier_thread = 1
[backup]
source = "source"
targets = ["backup"]
"#,
        )
        .unwrap();
        assert_success(dir.run(&args));
        assert_restored(&dir, "backup", "restored");
    }
}
