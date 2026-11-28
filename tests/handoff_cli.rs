use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
static NEXT: AtomicU64 = AtomicU64::new(0);
const ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("filedrust-cli-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        fs::create_dir(&root).unwrap(); let root = fs::canonicalize(root).unwrap();
        fs::write(root.join("config.toml"), format!(r#"
[device]
name = "a"
[agent]
state_dir = "./state"
[peers.b]
connect = false
[profiles.dev]
peer = "b"
allow_protected_paths = {}
[[profiles.dev.paths]]
id = "work"
local_path = "./work"
remote_path = "./peer"
"#, cfg!(target_os = "macos"))).unwrap();
        Self(root)
    }
    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_fileDRust")).args(args).current_dir(&self.0).output().unwrap()
    }
    fn seed(&self) {
        for path in ["state", "state/sessions", "state/cancel", "state/peers", "state/locks"] { private_dir(&self.0.join(path)); }
        let session = serde_json::json!({"schema_version":1,"session_id":ID,"attempt":1,"requester":"a","connector":"a","source":"a","target":"b","peer":"b","profile":"dev",
            "profile_fingerprint":null,"created_at":1,"state":"CREATED","baseline_id":null,"source_manifest_id":null,"target_manifest_id":null,"plan_id":null,"next_retry_at":null,
            "last_error":null,"bytes":0,"changed":0,"deleted":0,"conflicts":0,"shutdown_requested":false,"receiver_receipt":null,"source_ack":null,"shutdown_outcome":null,"history":[]});
        let path = self.0.join(format!("state/sessions/{ID}.json"));
        fs::write(&path, serde_json::to_vec(&session).unwrap()).unwrap(); private_file(&path);
    }
}
impl Drop for Fixture { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }
#[cfg(unix)]
fn private_dir(path: &Path) {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}
#[cfg(unix)]
fn private_file(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}
#[cfg(windows)]
fn private_file(path: &Path) { private_acl(path); }
#[cfg(windows)]
fn private_dir(path: &Path) { fs::create_dir(path).unwrap(); private_acl(path); }
#[cfg(windows)]
fn private_acl(path: &Path) {
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::*;
    use windows_sys::Win32::Security::Authorization::*;
    let path: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    unsafe {
        let mut owner = null_mut(); let mut descriptor = null_mut();
        assert_eq!(GetNamedSecurityInfoW(path.as_ptr(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &mut owner, null_mut(), null_mut(), null_mut(), &mut descriptor), 0);
        let mut sid = null_mut(); assert_ne!(ConvertSidToStringSidW(owner, &mut sid), 0);
        let mut length = 0; while *sid.add(length) != 0 { length += 1; }
        let owner = String::from_utf16(std::slice::from_raw_parts(sid, length)).unwrap(); LocalFree(sid.cast()); LocalFree(descriptor);
        let sddl: Vec<u16> = format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{owner})").encode_utf16().chain(Some(0)).collect();
        let mut descriptor = null_mut(); assert_ne!(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut descriptor, null_mut()), 0);
        assert_ne!(SetFileSecurityW(path.as_ptr(), DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, descriptor), 0); LocalFree(descriptor);
    }
}
#[test]
fn missing_store_queries_are_empty_without_creating_state() {
    let fixture = Fixture::new();
    for command in ["status", "sessions"] {
        let output = fixture.run(&[command, "--json"]); assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        if command == "status" { assert_eq!(json["sessions"], serde_json::json!([])); } else { assert_eq!(json, serde_json::json!([])); }
    }
    assert!(!fixture.0.join("state").exists());
    let output = fixture.run(&["cancel", ID, "--json"]); assert_eq!(output.status.code(), Some(2));
    assert!(!fixture.0.join("state").exists());
}
#[test]
fn cancellation_marker_survives_independent_status_queries_and_preserves_session() {
    let fixture = Fixture::new(); fixture.seed();
    let path = fixture.0.join(format!("state/sessions/{ID}.json")); let original = fs::read(&path).unwrap();
    let output = fixture.run(&["cancel", ID, "--json"]); assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap(); assert_eq!(json["state"], "CANCEL_REQUESTED");
    assert!(fixture.0.join(format!("state/cancel/{ID}.json")).is_file()); assert_eq!(fs::read(&path).unwrap(), original);
    let output = fixture.run(&["--json", "sessions"]); assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap(); assert_eq!(json[0]["state"], "CANCEL_REQUESTED");
    assert_eq!(json[0]["source"], "a"); assert_eq!(json[0]["target"], "b");
}
#[test]
fn malformed_or_unknown_state_never_becomes_empty_history() {
    let fixture = Fixture::new(); fixture.seed(); let path = fixture.0.join(format!("state/sessions/{ID}.json"));
    let mut json: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap(); json["schema_version"] = 99.into(); fs::write(&path, serde_json::to_vec(&json).unwrap()).unwrap();
    for content in [fs::read(&path).unwrap(), b"broken".to_vec()] {
        fs::write(&path, content).unwrap();
        let output = fixture.run(&["status", "--json"]); assert!(!output.status.success()); assert!(output.stdout.is_empty());
        let report = String::from_utf8_lossy(&output.stderr);
        assert!(report.contains(&format!("platform={}/{}", std::env::consts::OS, std::env::consts::ARCH)), "{report}");
        assert!(report.contains("kind=InvalidData"), "{report}");
    }
    let output = fixture.run(&["cancel", "../outside", "--json"]); assert_eq!(output.status.code(), Some(2));
    assert_eq!(fs::read_dir(fixture.0.join("state/cancel")).unwrap().count(), 0);
}

#[test]
fn absent_agent_retains_cancellable_request_without_claiming_completion() {
    let fixture = Fixture::new();
    let output = fixture.run(&["push", "dev", "--json"]); assert_eq!(output.status.code(), Some(1));
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["state"], "CREATED"); assert!(result["error"].as_str().unwrap().contains("AgentUnavailable"));
    let id = result["session_id"].as_str().unwrap();
    assert!(fixture.0.join(format!("state/requests/{id}.json")).is_file());
    let output = fixture.run(&["sessions", "--json"]);
    let sessions: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap(); assert_eq!(sessions[0]["session_id"], id);
    let output = fixture.run(&["cancel", id, "--json"]); assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap(); assert_eq!(result["state"], "CANCEL_REQUESTED");
    assert!(!fixture.0.join(format!("state/sessions/{id}.json")).exists()); assert!(!fixture.0.join("work").exists());
}

#[test]
fn wait_accepts_durable_reservation_without_an_agent_or_claiming_completion() {
    let fixture = Fixture::new();
    let output = fixture.run(&["handoff", "dev", "--wait", "--json"]); assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap(); assert_eq!(result["state"], "WAITING_FOR_PEER");
    let id = result["session_id"].as_str().unwrap();
    let request: serde_json::Value = serde_json::from_slice(&fs::read(fixture.0.join(format!("state/requests/{id}.json"))).unwrap()).unwrap();
    assert_eq!(request["wait"], true); assert_eq!(request["source"], "a"); assert_eq!(request["target"], "b");
    let output = fixture.run(&["sessions", "--json"]); let sessions: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap(); assert_eq!(sessions[0]["state"], "WAITING_FOR_PEER");
    assert!(!fixture.0.join("work").exists());
}

#[cfg(target_os="linux")]
#[test]
fn autostart_cli_refuses_to_replace_or_remove_an_unowned_user_job() {
    use sha2::Digest;
    let fixture = Fixture::new(); let config = fs::canonicalize(fixture.0.join("config.toml")).unwrap();
    let digest = format!("{:x}", sha2::Sha256::digest(serde_json::to_vec(&config).unwrap()));
    let xdg = fixture.0.join("xdg"); let directory = xdg.join("systemd/user"); fs::create_dir_all(&directory).unwrap();
    let path = directory.join(format!("fileDRust-{}.service", &digest[..16])); fs::write(&path, b"foreign user job").unwrap();
    for action in ["install", "uninstall"] {
        let output = Command::new(env!("CARGO_BIN_EXE_fileDRust")).args(["agent", action]).env("XDG_CONFIG_HOME", &xdg).current_dir(&fixture.0).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(fs::read(&path).unwrap(), b"foreign user job"); assert!(!fixture.0.join("work").exists());
    }
}
