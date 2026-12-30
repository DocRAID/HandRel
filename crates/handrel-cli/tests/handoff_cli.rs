use std::fs;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::{Command, Output};
#[cfg(unix)]
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(unix)]
use std::time::{Duration, Instant};

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("handrel-cli-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        fs::create_dir(&root).unwrap();
        Self(fs::canonicalize(root).unwrap())
    }
    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_handrel")).args(args).current_dir(&self.0).output().unwrap()
    }
    fn offline_config(&self) -> SocketAddr {
        fs::create_dir(self.0.join("work")).unwrap();
        fs::write(self.0.join("work/file"), b"preserve me").unwrap();
        fs::write(self.0.join("key"), b"unused while offline").unwrap();
        fs::write(self.0.join("known_hosts"), b"").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let port = address.port();
        fs::write(self.0.join("config.toml"), format!(r#"
[source]
working_dir = "./work"
path_list = ["."]
reflect_temporary_file = false
reflect_delete = false
[target]
target_ip = "127.0.0.1"
target_port = {port}
target_user = "offline"
target_ssh_key = "./key"
target_known_hosts = "./known_hosts"
target_working_dir = "/offline-handrel-test"
[system]
applier_thread = 1
[handoff]
state_dir = "./state"
reconnect_interval = "1s"
allow_protected_paths = true
"#)).unwrap();
        address
    }
}
impl Drop for Fixture { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }

#[test]
fn direct_commands_have_no_positional_alias_or_removed_commands() {
    let fixture = Fixture::new();
    for command in ["handoff", "pull"] {
        let output = fixture.run(&[command, "--help"]);
        assert!(output.status.success());
        let help = String::from_utf8(output.stdout).unwrap();
        for flag in ["--wait", "--approve-initial", "--shutdown-source"] { assert!(help.contains(flag), "{help}"); }
        assert_eq!(fixture.run(&[command, "dev"]).status.code(), Some(2));
        assert_eq!(fixture.run(&[command, "--shutdown"]).status.code(), Some(2));
    }
    for command in ["agent", "push", "verify", "status", "sessions", "cancel"] {
        assert_eq!(fixture.run(&[command]).status.code(), Some(2), "{command}");
    }
    assert!(!fixture.0.join(".handrel").exists());
}

#[test]
fn transfer_commands_report_real_configuration_errors_without_mutation() {
    for command in ["handoff", "pull"] {
        let fixture = Fixture::new();
        for contents in [None, Some("[source\n"), Some("[handoff]\nreconnect_interval = \"1s\"\n")] {
            if let Some(contents) = contents { fs::write(fixture.0.join("config.toml"), contents).unwrap(); }
            let output = fixture.run(&["--config", "config.toml", "--json", command]);
            assert_eq!(output.status.code(), Some(2), "{}", String::from_utf8_lossy(&output.stderr));
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains("config.toml"), "{stderr}");
            assert!(stderr.contains("kind="), "{stderr}");
            let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(result["command"], command);
            assert_eq!(result["direction"], command);
            assert_eq!(result["state"], "FAILED");
            assert_eq!(result["code"], 2);
            assert_eq!(result["success"], false);
            assert!(result["error"].as_str().unwrap().contains("config.toml"), "{result}");
            assert!(result["data"].is_null());
            assert!(!fixture.0.join(".handrel").exists());
        }
        let output = fixture.run(&[command, "--config", "missing custom.toml"]);
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&output.stderr).contains("missing custom.toml"));
    }
}

#[test]
fn empty_session_queue_and_local_trash_can_be_inspected_offline_without_creating_state() {
    let fixture = Fixture::new();
    fixture.offline_config();
    let entries = || {
        [fixture.0.clone(), fixture.0.join("work")].into_iter()
            .flat_map(|dir| fs::read_dir(dir).unwrap())
            .map(|entry| entry.unwrap().path())
            .collect::<std::collections::BTreeSet<_>>()
    };
    let before = entries();
    for args in [
        &["session", "status"][..],
        &["session", "inspect"],
        &["sync", "--status"],
        &["trash", "--local", "list"],
        &["trash", "status", "--local"],
        &["trash", "clean", "--local", "--dry-run"],
    ] {
        let mut argv = vec!["--config", "config.toml", "--json"];
        argv.extend_from_slice(args);
        let output = fixture.run(&argv);
        assert!(output.status.success(), "{args:?}: {}", String::from_utf8_lossy(&output.stderr));
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["success"], true, "{result}");
        let data = &result["data"];
        match args[0] {
            "session" => assert_eq!(data["active"], false, "{result}"),
            "sync" => assert_eq!(data["pending"], 0, "{result}"),
            _ => {
                assert_eq!(data["side"], "local", "{result}");
                assert_eq!(data["bytes"], 0, "{result}");
                if args[1] == "clean" { assert_eq!(data["dry_run"], true, "{result}"); }
            }
        }
        assert_eq!(entries(), before, "{args:?} modified the filesystem");
    }
}

#[test]
fn redirected_or_json_full_sync_requires_a_basis_before_network_or_queue_access() {
    let fixture = Fixture::new();
    fixture.offline_config();
    for args in [
        vec!["--config", "config.toml", "sync", "--all"],
        vec!["--config", "config.toml", "--json", "sync", "--all"],
    ] {
        let output = fixture.run(&args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("--basis"));
        if args.contains(&"--json") {
            let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(result["command"], "sync");
            assert!(result["error"].as_str().unwrap().contains("--basis"));
        }
        assert!(!fixture.0.join(".handrel-sync-queue.json").exists());
        assert_eq!(fs::read(fixture.0.join("work/file")).unwrap(), b"preserve me");
    }
}

#[test]
fn offline_transfer_fails_instead_of_claiming_a_reservation() {
    let fixture = Fixture::new();
    let address = fixture.offline_config().to_string();
    for command in ["handoff", "pull"] {
        let output = fixture.run(&["--config", "config.toml", "--json", command]);
        assert_eq!(output.status.code(), Some(1), "{}", String::from_utf8_lossy(&output.stderr));
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["state"], "FAILED"); assert_eq!(result["direction"], command);
        assert_eq!(result["code"], 1);
        assert_eq!(result["success"], false);
        assert_eq!(result["data"]["direction"], command);
        assert_eq!(result["data"]["state"], result["state"]);
        assert!(result["error"].as_str().unwrap().contains(&address), "{result}");
        assert_eq!(fs::read(fixture.0.join("work/file")).unwrap(), b"preserve me");
    }
}

#[cfg(unix)]
#[test]
fn foreground_wait_stays_alive_until_ctrl_c_and_preserves_source() {
    let fixture = Fixture::new(); fixture.offline_config();
    let child = Command::new(env!("CARGO_BIN_EXE_handrel")).args(["--config", "config.toml", "--json", "handoff", "--wait"]).current_dir(&fixture.0)
        .stdin(Stdio::null()).stdout(fs::File::create(fixture.0.join("out")).unwrap()).stderr(fs::File::create(fixture.0.join("err")).unwrap()).spawn().unwrap();
    struct Child(std::process::Child);
    impl Drop for Child { fn drop(&mut self) { let _ = self.0.kill(); let _ = self.0.wait(); } }
    let mut child = Child(child);
    let deadline = Instant::now() + Duration::from_secs(4);
    while fs::metadata(fixture.0.join("err")).unwrap().len() == 0 {
        assert!(child.0.try_wait().unwrap().is_none(), "wait exited: {}", fs::read_to_string(fixture.0.join("err")).unwrap());
        assert!(Instant::now() < deadline, "wait did not report its connection attempt");
        std::thread::sleep(Duration::from_millis(10));
    }
    std::thread::sleep(Duration::from_millis(100));
    assert!(child.0.try_wait().unwrap().is_none(), "--wait must remain in the foreground");
    assert!(fs::read(fixture.0.join("out")).unwrap().is_empty(), "no final result before completion/cancellation");
    assert_eq!(unsafe { libc::kill(child.0.id() as i32, libc::SIGINT) }, 0);
    let status = loop {
        if let Some(status) = child.0.try_wait().unwrap() { break status; }
        assert!(Instant::now() < deadline, "Ctrl+C did not stop foreground wait");
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(status.code(), Some(130));
    let result: serde_json::Value = serde_json::from_slice(&fs::read(fixture.0.join("out")).unwrap()).unwrap();
    assert_eq!(result["state"], "CANCELLED");
    assert_eq!(result["code"], 130);
    assert_eq!(result["success"], false);
    assert_eq!(result["data"]["state"], "CANCELLED");
    assert_eq!(fs::read(fixture.0.join("work/file")).unwrap(), b"preserve me");
}
