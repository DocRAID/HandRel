use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
#[path = "support/process.rs"] mod process;

fn cli(config: &Path, args: &[&str]) -> serde_json::Value {
    let root = process::sandbox("native-cli");
    let child = Command::new(env!("CARGO_BIN_EXE_fileDRust")).arg("--config").arg(config).arg("--json").args(args)
        .stdin(Stdio::null()).stdout(fs::File::create(root.join("out")).unwrap()).stderr(fs::File::create(root.join("err")).unwrap()).spawn().unwrap();
    let mut process = process::Process(child); let deadline = Instant::now() + Duration::from_secs(90);
    let status = loop { if let Some(status) = process.0.try_wait().unwrap() { break status; } assert!(Instant::now() < deadline, "native CLI deadline: {}", fs::read_to_string(root.join("err")).unwrap()); std::thread::sleep(Duration::from_millis(20)); };
    let output = fs::read(root.join("out")).unwrap(); let errors = fs::read_to_string(root.join("err")).unwrap(); fs::remove_dir_all(root).unwrap();
    assert!(status.success(), "native CLI {args:?}: {errors}; {}", String::from_utf8_lossy(&output)); serde_json::from_slice(&output).unwrap()
}
#[test]
#[ignore = "requires two preprovisioned native PCs, running Agents, an approved Baseline and dedicated marked lab roots"]
fn native_cross_host_push_pull_and_tracked_delete() {
    assert_eq!(std::env::var("FILEDRUST_TEST_SOURCE_OS").expect("explicit source OS required"), std::env::consts::OS);
    assert!(["linux", "windows", "macos"].contains(&std::env::var("FILEDRUST_TEST_TARGET_OS").expect("explicit native partner OS required").as_str()));
    let config = fs::canonicalize(std::env::var_os("FILEDRUST_TEST_LOCAL_CONFIG").expect("preprovisioned lab config required")).unwrap();
    let profile = std::env::var("FILEDRUST_TEST_PROFILE").ok().filter(|profile| !profile.is_empty()).unwrap_or_else(|| "dev".into());
    let document: toml::Value = fs::read_to_string(&config).unwrap().parse().unwrap(); let selected = &document["profiles"][&profile];
    assert_eq!(selected["allow_source_shutdown"].as_bool(), Some(false), "native acceptance never authorizes power-off");
    assert!(selected.get("exclude").is_none_or(|exclude| exclude.as_array().unwrap().is_empty()));
    let mappings = selected["paths"].as_array().unwrap(); assert_eq!(mappings.len(), 1, "lab uses one dedicated mapping");
    let root = PathBuf::from(mappings[0]["local_path"].as_str().unwrap()); assert!(root.is_absolute()); assert!(!fs::symlink_metadata(&root).unwrap().file_type().is_symlink());
    assert_eq!(fs::read(root.join(".filedrust-lab")).unwrap(), b"fileDRust native lab v1\n", "operator must mark both dedicated roots before approving their initial Baseline");
    for entry in fs::read_dir(&root).unwrap() { assert!(matches!(entry.unwrap().file_name().to_str(), Some(".filedrust-lab" | ".filedrust-handoff" | "payload.bin" | "empty")), "refusing a non-lab working tree"); }
    cli(&config, &["verify", &profile]);
    let bytes: Vec<u8> = (0..256 * 1024).map(|index| (index % 251) as u8).collect(); fs::write(root.join("payload.bin"), &bytes).unwrap(); fs::create_dir_all(root.join("empty")).unwrap();
    let result = cli(&config, &["push", &profile]); assert_eq!(result["state"], "COMPLETED"); assert_eq!(result["source"], document["device"]["name"].as_str().unwrap());
    cli(&config, &["verify", &profile]); let before = fs::metadata(root.join("payload.bin")).unwrap();
    let status = cli(&config, &["status"]);
    assert_eq!(status["peers"][selected["peer"].as_str().unwrap()]["os"], std::env::var("FILEDRUST_TEST_TARGET_OS").unwrap(), "the authenticated partner must actually report the matrix OS");
    let result = cli(&config, &["pull", &profile]); assert_eq!(result["source"], selected["peer"].as_str().unwrap()); assert_eq!(result["state"], "COMPLETED");
    assert_eq!(fs::read(root.join("payload.bin")).unwrap(), bytes); assert_eq!(fs::metadata(root.join("payload.bin")).unwrap().modified().unwrap(), before.modified().unwrap());
    fs::remove_file(root.join("payload.bin")).unwrap(); fs::remove_dir(root.join("empty")).unwrap(); cli(&config, &["push", &profile]); cli(&config, &["verify", &profile]);
}
