mod support;
use std::fs;
use std::time::{Duration, Instant};
use support::Lab;

#[test]
#[ignore = "requires ordinary-user OpenSSH with native SHA-256 and SFTP"]
fn remote_trash_survives_restarts_and_never_overwrites_a_recreated_file() {
    let mut lab = Lab::new();
    let config = lab.root.join("config.toml");
    let text = fs::read_to_string(&config).unwrap().replace("[target]", "[target]\nremote_hash = 'required'");
    fs::write(&config, &text).unwrap();
    let name = "기록 ' $value.txt";
    let local = lab.root.join("local").join(name);
    let remote = lab.root.join("remote").join(name);
    fs::write(&local, b"original").unwrap();
    lab.approve("handoff");
    fs::remove_file(&local).unwrap();
    let (code, result) = lab.cli(&["handoff"]);
    assert_eq!(code, 0, "{result}; {}", lab.logs());
    assert!(!remote.exists());
    let (code, list) = lab.cli(&["trash", "list"]);
    assert_eq!(code, 0, "{list}; {}", lab.logs());
    let item = &list["data"]["items"][0];
    assert_eq!(item["path"], name);
    assert_eq!(item["eligible"], false);
    let id = item["id"].as_str().unwrap();
    assert_ne!(lab.cli(&["trash", "delete", id, "--yes"]).0, 0);
    fs::write(&remote, b"independent").unwrap();
    assert_ne!(lab.cli(&["trash", "restore", id]).0, 0);
    assert_eq!(fs::read(&remote).unwrap(), b"independent");
    fs::remove_file(&remote).unwrap();
    assert_eq!(lab.cli(&["trash", "restore", id]).0, 0, "{}", lab.logs());
    assert_eq!(fs::read(&remote).unwrap(), b"original");
    assert_eq!(lab.cli(&["trash", "status"]).1["data"]["bytes"], 0);
}

#[test]
#[ignore = "requires ordinary-user OpenSSH with SFTP"]
fn pull_cleanup_respects_source_loss_tamper_and_reappearing_paths() {
    let mut lab = Lab::new();
    let config = lab.root.join("config.toml");
    let text = fs::read_to_string(&config).unwrap();
    fs::write(&config, text.replace("[target]", "[target]\nremote_hash = 'sftp'")).unwrap();
    let source = lab.root.join("remote");
    for name in ["restored", "altered", "expired"] {
        fs::write(source.join(name), name).unwrap();
    }
    lab.approve("pull");
    for name in ["restored", "altered", "expired"] { fs::remove_file(source.join(name)).unwrap(); }
    let (code, result) = lab.cli(&["pull"]);
    assert_eq!(code, 0, "{result}; {}", lab.logs());
    let (code, result) = lab.cli(&["trash", "--local", "list"]);
    assert_eq!(code, 0, "{result}; {}", lab.logs());
    let items = result["data"]["items"].as_array().unwrap();
    let id = |path: &str| items.iter().find(|i| i["path"] == path).unwrap()["id"].as_str().unwrap();
    let dir = fs::read_dir(lab.root.join("local/.handrel-retention")).unwrap().next().unwrap().unwrap().path();
    let blob = |name: &str| dir.join(format!("{}.data", id(name)));
    fs::write(&config, format!("{}\n[retention]\npolicy='time'\nretention_time='0s'\n", fs::read_to_string(&config).unwrap())).unwrap();
    let offline = lab.root.join("offline");
    fs::rename(&source, &offline).unwrap();
    assert_ne!(lab.cli(&["trash", "--local", "clean"]).0, 0);
    assert!(blob("expired").exists());
    fs::rename(&offline, &source).unwrap();
    fs::write(source.join("restored"), b"again").unwrap();
    fs::write(blob("altered"), b"modified in vault").unwrap();
    let (code, preview) = lab.cli(&["trash", "--local", "clean", "--dry-run"]);
    assert_eq!(code, 0, "{preview}; {}", lab.logs());
    assert_eq!(preview["data"]["affected"], serde_json::json!([id("expired")]));
    assert!(blob("expired").exists());
    let (code, cleaned) = lab.cli(&["trash", "--local", "clean"]);
    assert_eq!(code, 0, "{cleaned}; {}", lab.logs());
    assert!(!blob("expired").exists());
    assert_eq!(fs::read(blob("altered")).unwrap(), b"modified in vault");
    assert_eq!(fs::read(blob("restored")).unwrap(), b"restored");
}

#[test]
#[ignore = "requires local OpenSSH; tests the core without terminal I/O"]
fn core_cancellation_during_upload_preserves_destination_and_allows_resume() {
    use handrel_core::{run_transfer, Direction, Event, Job, TransferOptions, TransferState};
    use std::sync::{Arc, Mutex};
    let lab = Lab::new();
    let config = lab.root.join("config.toml");
    let data = vec![71u8; 192 * 1024];
    fs::write(lab.root.join("local/data"), &data).unwrap();
    fs::write(lab.root.join("remote/data"), b"old").unwrap();
    let run = |approval, job: &Job| run_transfer(&config, Direction::Handoff,
        TransferOptions { approve_initial: approval, ..Default::default() }, job).unwrap();
    let initial = run(None, &Job::default());
    assert_eq!(initial.state, TransferState::NeedsApproval);
    let token = Job::default();
    let interrupted = token.clone().with_observer(move |event| {
        if matches!(event, Event::Bytes { .. }) { token.cancel(); }
    });
    let report = run(initial.approval_digest.as_deref(), &interrupted);
    assert_eq!(report.state, TransferState::Cancelled);
    assert_eq!(fs::read(lab.root.join("remote/data")).unwrap(), b"old");
    let progress = Arc::new(Mutex::new(Vec::new()));
    let events = progress.clone();
    let resumed = Job::default().with_observer(move |event| {
        if let Event::Progress { path, completed, total } = event {
            events.lock().unwrap().push((path.to_owned(), completed, total));
        }
    });
    assert_eq!(run(None, &resumed).state, TransferState::Completed);
    assert_eq!(*progress.lock().unwrap(), vec![("data".into(), 1, 1)]);
    assert_eq!(fs::read(lab.root.join("remote/data")).unwrap(), data);
}

#[test]
#[ignore = "requires ordinary-user system sshd, ssh-keygen and public-key login; target runs only OpenSSH/SFTP"]
fn direct_handoff_pull_approval_conflicts_and_tracked_deletes() {
    let mut lab = Lab::new();
    let payload: Vec<u8> = (0..128_000).map(|i| (i % 251) as u8).collect();
    fs::create_dir(lab.root.join("local/empty")).unwrap();
    fs::write(lab.root.join("local/자료 ' résumé.txt"), &payload).unwrap();
    fs::write(lab.root.join("local/tracked"), b"tracked").unwrap();
    let (code, initial) = lab.cli(&["handoff"]);
    assert_eq!(code, 3, "{initial}; {}", lab.logs()); assert_eq!(initial["state"], "NEEDS_APPROVAL");
    assert!(!lab.root.join("remote/자료 ' résumé.txt").exists());
    let (code, rejected) = lab.cli(&["handoff", "--approve-initial", &"0".repeat(64)]);
    assert_ne!(code, 0, "{rejected}"); assert!(!lab.root.join("remote/tracked").exists());
    fs::write(lab.root.join("local/tracked"), b"snapshot changed after approval prompt").unwrap();
    let (code, stale) = lab.cli(&["handoff", "--approve-initial", initial["approval_digest"].as_str().unwrap()]);
    assert_eq!(code, 3, "{stale}; {}", lab.logs()); assert!(!lab.root.join("remote/tracked").exists());
    lab.approve("handoff");
    assert_eq!(fs::read(lab.root.join("remote/자료 ' résumé.txt")).unwrap(), payload);
    assert!(lab.root.join("remote/empty").is_dir());
    let before = fs::metadata(lab.root.join("remote/자료 ' résumé.txt")).unwrap().modified().unwrap();
    fs::write(lab.root.join("remote/untracked"), b"target-only user data").unwrap();
    fs::remove_file(lab.root.join("local/tracked")).unwrap();
    fs::write(lab.root.join("local/new"), b"new").unwrap();
    let (code, result) = lab.cli(&["handoff"]); assert_eq!(code, 0, "{result}; {}", lab.logs());
    assert_eq!(result["deleted"], 1);
    assert!(!lab.root.join("remote/tracked").exists());
    assert_eq!(fs::read(lab.root.join("remote/untracked")).unwrap(), b"target-only user data");
    assert_eq!(fs::metadata(lab.root.join("remote/자료 ' résumé.txt")).unwrap().modified().unwrap(), before);
    fs::write(lab.root.join("remote/new"), b"remote edit").unwrap();
    let (code, result) = lab.cli(&["pull"]); assert_eq!(code, 0, "{result}; {}", lab.logs());
    assert_eq!(result["direction"], "pull");
    assert_eq!(fs::read(lab.root.join("local/new")).unwrap(), b"remote edit");
    fs::write(lab.root.join("local/new"), b"local independent edit").unwrap();
    fs::write(lab.root.join("remote/new"), b"remote independent edit").unwrap();
    for direction in ["handoff", "pull"] {
        let (code, result) = lab.cli(&[direction]); assert_eq!(code, 3, "{result}; {}", lab.logs());
        assert_eq!(result["state"], "CONFLICT"); assert!(result["conflicts"].as_u64().unwrap() > 0);
        assert_eq!(fs::read(lab.root.join("local/new")).unwrap(), b"local independent edit");
        assert_eq!(fs::read(lab.root.join("remote/new")).unwrap(), b"remote independent edit");
    }
}

#[test]
#[ignore = "requires ordinary-user system sshd and ssh-keygen; verifies initial approval even for identical files"]
fn identical_initial_scopes_require_snapshot_approval() {
    let mut lab = Lab::new();
    for side in ["local", "remote"] {
        fs::write(lab.root.join(side).join("file"), b"same contents").unwrap();
    }
    lab.approve("handoff");
    assert_eq!(fs::read(lab.root.join("remote/file")).unwrap(), b"same contents");
}

#[test]
#[ignore = "requires ordinary-user system sshd and ssh-keygen; local shutdown remains disabled"]
fn initial_pull_and_denied_shutdown_preserve_verified_transfer() {
    let mut lab = Lab::new();
    fs::write(lab.root.join("remote/file"), b"remote source").unwrap();
    fs::create_dir(lab.root.join("remote/tracked")).unwrap();
    fs::write(lab.root.join("remote/tracked/old"), b"tracked").unwrap();
    lab.approve("pull");
    assert_eq!(fs::read(lab.root.join("local/file")).unwrap(), b"remote source");
    fs::remove_dir_all(lab.root.join("remote/tracked")).unwrap();
    fs::write(lab.root.join("remote/.handrel-shutdown.toml"), b"ordinary user data").unwrap();
    let (code, result) = lab.cli(&["pull"]);
    assert_eq!(code, 0, "{result}; {}", lab.logs());
    assert_eq!(result["deleted"], 2);
    assert!(!lab.root.join("local/tracked").exists());
    assert_eq!(fs::read(lab.root.join("local/.handrel-shutdown.toml")).unwrap(), b"ordinary user data");
    fs::write(lab.root.join("local/file"), b"local source").unwrap();
    let (code, result) = lab.cli(&["handoff", "--shutdown-source"]);
    assert_eq!(code, 6, "{result}; {}", lab.logs()); assert_eq!(result["shutdown"], "DENIED");
    assert_eq!(fs::read(lab.root.join("remote/file")).unwrap(), b"local source");
}

#[cfg(unix)]
#[test]
#[ignore = "requires native sshd and external SFTP server; SSH policy denies all actual shutdown commands"]
fn remote_shutdown_uses_ssh_permissions_without_a_file_and_is_not_replayed() {
    let mut lab = Lab::new();
    lab.restrict_shutdown_commands();
    fs::write(lab.root.join("remote/file"), b"remote source").unwrap();
    lab.approve("pull");
    assert!(!lab.root.join("shutdown.requests").exists());
    let (code, result) = lab.cli(&["pull", "--shutdown-source"]);
    assert_eq!(code, 6, "{result}; {}", lab.logs());
    assert_eq!(result["state"], "COMPLETED");
    assert!(result["error"].as_str().unwrap().contains("exited 77"));
    assert_eq!(fs::read(lab.root.join("local/file")).unwrap(), b"remote source");
    let requests = fs::read_to_string(lab.root.join("shutdown.requests")).unwrap();
    assert_eq!(requests.lines().count(), 1);
    let (code, replay) = lab.cli(&["pull", "--shutdown-source"]);
    assert_eq!(code, 6, "{replay}; {}", lab.logs());
    assert!(replay["error"].as_str().unwrap().contains("will not be replayed"));
    assert_eq!(fs::read_to_string(lab.root.join("shutdown.requests")).unwrap(), requests);
}

#[test]
#[ignore = "requires ordinary-user system sshd and ssh-keygen; restarts private SSH server on the same port"]
fn foreground_wait_recovers_when_plain_ssh_returns() {
    let mut lab = Lab::new();
    fs::write(lab.root.join("local/file"), b"before").unwrap(); lab.approve("handoff");
    lab.stop_server();
    let logs = lab.logs();
    assert!(logs.lines().next().is_some_and(|line| line.contains("exited")), "{logs}");
    fs::write(lab.root.join("local/file"), b"after reconnect").unwrap();
    let mut child = lab.spawn(&["handoff", "--wait"]);
    let deadline = Instant::now() + Duration::from_secs(4);
    while fs::metadata(lab.root.join("cli.err")).unwrap().len() == 0 {
        assert!(child.0.try_wait().unwrap().is_none(), "{}", lab.logs());
        assert!(Instant::now() < deadline, "connection attempt not reported: {}", lab.logs());
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(child.0.try_wait().unwrap().is_none(), "--wait exited instead of waiting");
    assert!(fs::read(lab.root.join("cli.out")).unwrap().is_empty());
    assert_eq!(fs::read(lab.root.join("remote/file")).unwrap(), b"before");
    lab.restart_server();
    let (code, result) = lab.finish(&mut child);
    assert_eq!(code, 0, "{result}; {}", lab.logs()); assert_eq!(result["state"], "COMPLETED");
    assert_eq!(fs::read(lab.root.join("remote/file")).unwrap(), b"after reconnect");
}

#[cfg(unix)]
#[test]
#[ignore = "requires ordinary-user system sshd and ssh-keygen; kills the initiating CLI during a real SFTP upload"]
fn interrupted_upload_recovers_and_preserves_independent_receiver_edit() {
    let mut lab = Lab::new();
    fs::write(lab.root.join("local/file"), b"baseline").unwrap(); lab.approve("handoff");
    for independent_edit in [false, true] {
        let previous = fs::read(lab.root.join("remote/file")).unwrap();
        let payload = vec![if independent_edit { 92 } else { 91 }; 2 * 1024 * 1024];
        fs::write(lab.root.join("local/file"), &payload).unwrap();
        let existing: std::collections::BTreeSet<_> = fs::read_dir(lab.root.join("remote")).unwrap()
            .map(|entry| entry.unwrap().file_name()).collect();
        let mut child = lab.spawn(&["handoff"]);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let staging = fs::read_dir(lab.root.join("remote")).unwrap().filter_map(Result::ok)
                .find(|entry| entry.file_name().to_string_lossy().starts_with(".handrel-transfer-") && !existing.contains(&entry.file_name()));
            if staging.is_some_and(|entry| entry.metadata().is_ok_and(|metadata| metadata.len() > 0)) {
                assert_eq!(unsafe { libc::kill(child.0.id() as i32, libc::SIGSTOP) }, 0);
                break;
            }
            assert!(child.0.try_wait().unwrap().is_none(), "upload completed before interruption: {}", lab.logs());
            assert!(Instant::now() < deadline, "no actual SFTP upload observed: {}", lab.logs());
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(fs::read(lab.root.join("remote/file")).unwrap(), previous);
        child.0.kill().unwrap(); child.0.wait().unwrap();
        if independent_edit { fs::write(lab.root.join("remote/file"), b"independent receiver edit").unwrap(); }
        let (code, result) = lab.cli(&["handoff"]);
        if independent_edit {
            assert_eq!(code, 3, "{result}; {}", lab.logs()); assert_eq!(result["state"], "CONFLICT");
            assert_eq!(fs::read(lab.root.join("remote/file")).unwrap(), b"independent receiver edit");
        } else {
            assert_eq!(code, 0, "{result}; {}", lab.logs()); assert_eq!(result["state"], "COMPLETED");
            assert_eq!(fs::read(lab.root.join("remote/file")).unwrap(), payload);
        }
        assert_eq!(fs::read(lab.root.join("local/file")).unwrap(), payload);
    }
}

#[cfg(unix)]
#[test]
#[ignore = "requires ordinary-user system sshd and ssh-keygen; exercises real remote symlink rejection"]
fn remote_symlink_cannot_escape_transfer_scope() {
    use std::os::unix::fs::symlink;
    let mut lab = Lab::new();
    fs::write(lab.root.join("outside"), b"private sentinel").unwrap();
    fs::write(lab.root.join("local/file"), b"incoming").unwrap();
    symlink(lab.root.join("outside"), lab.root.join("remote/file")).unwrap();
    for direction in ["handoff", "pull"] {
        let (code, result) = lab.cli(&[direction]);
        assert_ne!(code, 0, "{result}; {}", lab.logs());
        assert_eq!(fs::read(lab.root.join("outside")).unwrap(), b"private sentinel");
        assert_eq!(fs::read(lab.root.join("local/file")).unwrap(), b"incoming");
        assert!(fs::symlink_metadata(lab.root.join("remote/file")).unwrap().file_type().is_symlink());
    }
}

#[test]
#[ignore = "requires ordinary-user system sshd and ssh-keygen; verifies fatal trust/auth failures are not retried"]
fn wait_rejects_unknown_host_and_denied_key_without_modifying_files() {
    let mut lab = Lab::new();
    fs::write(lab.root.join("local/file"), b"private source").unwrap();
    let hosts = fs::read(lab.root.join("known_hosts")).unwrap();
    fs::write(lab.root.join("known_hosts"), b"").unwrap();
    let (code, result) = lab.cli(&["handoff", "--wait"]);
    assert_ne!(code, 0, "{result}; {}", lab.logs());
    assert_eq!(result["state"], "FAILED"); assert!(!lab.root.join("remote/file").exists());
    fs::write(lab.root.join("known_hosts"), hosts).unwrap();
    fs::write(lab.root.join("authorized_keys"), b"").unwrap();
    let (code, result) = lab.cli(&["handoff", "--wait"]);
    assert_ne!(code, 0, "{result}; {}", lab.logs());
    assert_eq!(result["state"], "FAILED"); assert!(!lab.root.join("remote/file").exists());
    assert_eq!(fs::read(lab.root.join("local/file")).unwrap(), b"private source");
}
