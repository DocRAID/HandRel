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
            "fileDRust-config-{}-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_fileDRust"))
            .current_dir(&self.0)
            .args(args)
            .output()
            .unwrap()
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
        assert!(stderr.contains(dir.0.join("config.toml").to_str().unwrap()), "{stderr}");
        assert!(stderr.contains(&format!("platform={}/{}", std::env::consts::OS, std::env::consts::ARCH)), "{stderr}");
        assert!(stderr.contains("kind="), "{stderr}");
    }
}

#[test]
fn sync_rejects_missing_configuration() {
    let dir = TestDir::new();
    assert_config_failure(&dir, "Cannot read configuration");
}

#[test]
fn sync_rejects_malformed_configuration() {
    let dir = TestDir::new();
    fs::write(dir.0.join("config.toml"), "[source\n").unwrap();
    assert_config_failure(&dir, "Cannot parse configuration");
}

#[test]
fn sync_rejects_unreadable_configuration() {
    let dir = TestDir::new();
    fs::create_dir(dir.0.join("config.toml")).unwrap();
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
        assert!(stderr.contains(dir.0.join(config).to_str().unwrap()), "{stderr}");
    }
}

#[test]
fn sync_rejects_handoff_only_configuration() {
    let dir = TestDir::new();
    fs::write(
        dir.0.join("config.toml"),
        r#"[device]
name = "pc-a"
[agent]
state_dir = "./state"
[peers.pc-b]
connect = false
[profiles.dev]
peer = "pc-b"
[[profiles.dev.paths]]
id = "work"
local_path = "./source"
remote_path = "./target"
"#,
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
    fs::write(
        dir.0.join("config.toml"),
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
        fs::write(dir.0.join("config.toml"), "[source\n").unwrap();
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
