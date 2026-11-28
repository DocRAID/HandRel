mod support;
use std::fs;
use support::Lab;

#[test]
#[ignore = "requires system sshd, ssh-keygen and public-key login for the native user"]
fn verified_push_pull_with_either_connector() {
    for connector in ["a", "b"] {
        let lab = Lab::new(connector);
        fs::create_dir(lab.root.join("a")).unwrap(); fs::create_dir(lab.root.join("a/empty")).unwrap();
        let payload: Vec<u8> = (0..200_000).map(|i| (i % 251) as u8).collect();
        fs::write(lab.root.join("a/자료 ' résumé.txt"), &payload).unwrap(); fs::write(lab.root.join("a/tracked"), b"tracked").unwrap();
        let _a = lab.agent("a"); let _b = lab.agent("b");
        let (code, first) = lab.cli("a", &["push", "dev"]); assert_eq!(code, 3, "{first}; {}", lab.logs());
        assert_eq!(first["state"], "NEEDS_APPROVAL"); assert!(!lab.root.join("b").exists());
        let digest = first["error"].as_str().unwrap().split_whitespace().last().unwrap().to_owned(); assert_eq!(digest.len(), 64);
        let (code, first) = lab.cli("a", &["push", "dev", "--approve-initial", &digest]); assert_eq!(code, 0, "{first}; {}", lab.logs());
        assert_eq!(first["state"], "COMPLETED"); assert_eq!(fs::read(lab.root.join("b/자료 ' résumé.txt")).unwrap(), payload); assert!(lab.root.join("b/empty").is_dir());
        let unchanged = fs::metadata(lab.root.join("b/자료 ' résumé.txt")).unwrap();
        fs::remove_file(lab.root.join("a/tracked")).unwrap(); fs::write(lab.root.join("a/new"), b"new").unwrap();
        let (code, pulled) = lab.cli("b", &["pull", "dev"]); assert_eq!(code, 0, "{pulled}; {}", lab.logs());
        assert_eq!(pulled["source"], "a"); assert_eq!(pulled["target"], "b"); assert!(!lab.root.join("b/tracked").exists());
        assert_eq!(fs::read(lab.root.join("b/new")).unwrap(), b"new");
        let now = fs::metadata(lab.root.join("b/자료 ' résumé.txt")).unwrap(); assert_eq!(unchanged.modified().unwrap(), now.modified().unwrap());
        #[cfg(unix)] { use std::os::unix::fs::MetadataExt; assert_eq!(unchanged.ino(), now.ino()); }
        fs::write(lab.root.join("b/new"), b"reverse").unwrap();
        let (code, reverse) = lab.cli("b", &["push", "dev"]); assert_eq!(code, 0, "{reverse}; {}", lab.logs());
        assert_eq!(reverse["source"], "b"); assert_eq!(fs::read(lab.root.join("a/new")).unwrap(), b"reverse");
        assert_eq!(lab.cli("a", &["verify", "dev"]).0, 0, "{}", lab.logs());
        fs::write(lab.root.join("a/new"), b"own-a").unwrap(); fs::write(lab.root.join("b/new"), b"own-b").unwrap();
        let (code, conflict) = lab.cli("a", &["push", "dev"]); assert_eq!(code, 3, "{conflict}; {}", lab.logs());
        assert_eq!(fs::read(lab.root.join("a/new")).unwrap(), b"own-a"); assert_eq!(fs::read(lab.root.join("b/new")).unwrap(), b"own-b");
        let baselines = |device: &str| { let mut paths: Vec<_> = fs::read_dir(lab.root.join(format!("state-{device}/baselines"))).unwrap().map(|entry| entry.unwrap().path()).collect(); paths.sort(); paths.into_iter().map(|path| serde_json::from_slice::<serde_json::Value>(&fs::read(path).unwrap()).unwrap()["baseline"].clone()).collect::<Vec<_>>() };
        assert_eq!(baselines("a"), baselines("b"));
    }
}

#[test]
#[ignore = "requires system sshd, ssh-keygen and public-key login for the native user"]
fn offline_reservation_survives_source_restart_and_target_return() {
    for connector in ["a", "b"] {
        let lab = Lab::new(connector); fs::create_dir(lab.root.join("a")).unwrap();
        fs::write(lab.root.join("a/file"), b"before").unwrap(); fs::write(lab.root.join("a/tracked"), b"tracked").unwrap();
        let mut a = lab.agent("a"); let b = lab.agent("b");
        let (_, initial) = lab.cli("a", &["push", "dev"]);
        let digest = initial["error"].as_str().unwrap().split_whitespace().last().unwrap().to_owned();
        let (code, result) = lab.cli("a", &["push", "dev", "--approve-initial", &digest]); assert_eq!(code, 0, "{result}; {}", lab.logs());
        drop(b);
        fs::write(lab.root.join("a/file"), b"after").unwrap(); fs::remove_file(lab.root.join("a/tracked")).unwrap(); fs::create_dir(lab.root.join("a/empty")).unwrap();
        let (code, queued) = lab.cli("a", &["handoff", "dev", "--wait"]); assert_eq!(code, 0); assert_eq!(queued["state"], "WAITING_FOR_PEER");
        let id = queued["session_id"].as_str().unwrap(); lab.wait_session("a", id, "WAITING_FOR_PEER");
        assert!(a.0.try_wait().unwrap().is_none()); assert_eq!(fs::read(lab.root.join("b/file")).unwrap(), b"before");
        drop(a); let _a = lab.agent("a"); let _b = lab.agent("b");
        lab.wait_session("a", id, "COMPLETED"); lab.wait_session("b", id, "COMPLETED");
        assert_eq!(fs::read(lab.root.join("b/file")).unwrap(), b"after"); assert!(!lab.root.join("b/tracked").exists()); assert!(lab.root.join("b/empty").is_dir());
    }
}

#[test]
#[ignore = "requires system sshd; Source shutdown is explicitly disabled in this fixture"]
fn source_shutdown_denial_preserves_successful_transfer_with_either_connector() {
    for connector in ["a", "b"] {
        let lab = Lab::new(connector); fs::create_dir(lab.root.join("a")).unwrap(); fs::write(lab.root.join("a/file"), b"before").unwrap();
        let _a = lab.agent("a"); let _b = lab.agent("b");
        let (_, initial) = lab.cli("a", &["push", "dev"]); let digest = initial["error"].as_str().unwrap().split_whitespace().last().unwrap().to_owned();
        assert_eq!(lab.cli("a", &["push", "dev", "--approve-initial", &digest]).0, 0, "{}", lab.logs());
        for requester in ["a", "b"] {
            fs::write(lab.root.join("a/file"), requester.as_bytes()).unwrap();
            let args = if requester == "a" { ["handoff", "dev", "--shutdown-source"] } else { ["pull", "dev", "--shutdown-source"] };
            let (code, result) = lab.cli(requester, &args);
            assert_eq!(code, 6, "{result}; {}", lab.logs()); assert_eq!(result["source"], "a");
            assert!(result["shutdown"].as_str().unwrap().contains("denied"), "{result}");
            assert_eq!(fs::read(lab.root.join("b/file")).unwrap(), requester.as_bytes());
            let id = result["session_id"].as_str().unwrap();
            for device in ["a", "b"] {
                let saved = lab.wait_result(device, id, 6);
                assert!(saved["receiver_receipt"].is_object()); assert!(saved["source_ack"].is_object());
                assert_eq!(saved["result_code"], 6); assert!(saved["history"].as_array().unwrap().iter().any(|entry| entry["state"] == "COMPLETED"));
            }
        }
    }
}

fn seeded_fault(connector: &'static str, phase: &str) -> (Lab, [Option<support::Process>; 2]) {
    let lab = Lab::new(connector); fs::create_dir(lab.root.join("a")).unwrap();
    fs::write(lab.root.join("a/payload"), b"old").unwrap(); fs::write(lab.root.join("a/other"), b"old-other").unwrap();
    fs::create_dir(lab.root.join("a/empty")).unwrap();
    let mut agents = [Some(lab.agent("a")), Some(lab.agent("b"))];
    let (_, initial) = lab.cli("a", &["push", "dev"]);
    let digest = initial["error"].as_str().unwrap().split_whitespace().last().unwrap().to_owned();
    let (code, seeded) = lab.cli("a", &["push", "dev", "--approve-initial", &digest]); assert_eq!(code, 0, "{}", lab.logs());
    let id = seeded["session_id"].as_str().unwrap();
    for device in ["a", "b"] { lab.wait_session(device, id, "COMPLETED"); }
    let index = usize::from(connector == "b"); drop(agents[index].take()); lab.fault(phase); agents[index] = Some(lab.agent(connector));
    (lab, agents)
}
fn queue(lab: &Lab) -> String {
    let (code, value) = lab.cli("a", &["handoff", "dev", "--wait"]); assert_eq!(code, 0); value["session_id"].as_str().unwrap().into()
}
fn baseline(lab: &Lab, device: &str) -> serde_json::Value {
    let path = fs::read_dir(lab.root.join(format!("state-{device}/baselines"))).unwrap().next().unwrap().unwrap().path();
    serde_json::from_slice::<serde_json::Value>(&fs::read(path).unwrap()).unwrap()["baseline"].clone()
}

#[test]
#[ignore = "requires native OpenSSH and rustc; kills real Source and Target Agent processes"]
fn partial_files_resume_after_either_agent_is_killed_with_either_connector() {
    for connector in ["a", "b"] {
        for killed in ["a", "b"] {
            let (lab, mut agents) = seeded_fault(connector, "partial"); let data = vec![91; 256 * 1024];
            fs::write(lab.root.join("a/payload"), &data).unwrap(); let previous = baseline(&lab, "b"); let id = queue(&lab); lab.barrier();
            let staging = lab.root.join(format!("b/.filedrust-handoff/{id}/1/staging/0"));
            let length = fs::metadata(&staging).unwrap().len(); assert!(length > 0 && length < data.len() as u64);
            assert_eq!(fs::read(lab.root.join("b/payload")).unwrap(), b"old"); assert_eq!(baseline(&lab, "b"), previous);
            drop(agents[usize::from(killed == "b")].take()); lab.resume(); agents[usize::from(killed == "b")] = Some(lab.agent(killed));
            lab.wait_session("a", &id, "COMPLETED"); lab.wait_session("b", &id, "COMPLETED");
            assert_eq!(fs::read(lab.root.join("b/payload")).unwrap(), data); assert_eq!(baseline(&lab, "a"), baseline(&lab, "b"));
        }
    }
}

#[test]
#[ignore = "requires native OpenSSH and rustc; drops a durable receipt before Source acknowledgement"]
fn source_change_before_ack_restores_prior_attempt_and_rescans() {
    for connector in ["a", "b"] {
        let (lab, agents) = seeded_fault(connector, "receiver");
        fs::write(lab.root.join("a/payload"), vec![31; 128 * 1024]).unwrap(); let id = queue(&lab); lab.barrier();
        assert_eq!(fs::read(lab.root.join("b/payload")).unwrap(), vec![31; 128 * 1024]);
        fs::write(lab.root.join("a/payload"), vec![47; 128 * 1024]).unwrap(); lab.resume();
        let saved = lab.wait_session("a", &id, "COMPLETED"); lab.wait_session("b", &id, "COMPLETED");
        assert_eq!(saved["attempt"], 2); assert_eq!(fs::read(lab.root.join("b/payload")).unwrap(), vec![47; 128 * 1024]);
        assert_eq!(baseline(&lab, "a"), baseline(&lab, "b")); drop(agents);
    }
}

#[test]
#[ignore = "requires native OpenSSH and rustc; kills Source after its irreversible acknowledgement"]
fn source_change_after_ack_commits_original_snapshot_without_rollback() {
    for connector in ["a", "b"] {
        let (lab, mut agents) = seeded_fault(connector, "ack");
        let data = vec![53; 128 * 1024]; fs::write(lab.root.join("a/payload"), &data).unwrap(); let id = queue(&lab); lab.barrier();
        drop(agents[0].take()); fs::write(lab.root.join("a/payload"), b"late Source edit").unwrap(); lab.resume(); agents[0] = Some(lab.agent("a"));
        let source = lab.wait_result("a", &id, 4); lab.wait_result("b", &id, 4);
        assert_eq!(source["state"], "FAILED"); assert_eq!(source["attempt"], 1);
        assert_eq!(fs::read(lab.root.join("b/payload")).unwrap(), data); assert_eq!(fs::read(lab.root.join("a/payload")).unwrap(), b"late Source edit");
        assert_eq!(baseline(&lab, "a"), baseline(&lab, "b")); assert_eq!(baseline(&lab, "a")["session_id"], id);
        assert!(lab.root.join(format!("b/.filedrust-handoff/{id}/1/quarantine/0")).is_file());
    }
}

#[test]
#[ignore = "requires native OpenSSH and rustc; drops final confirmation and restarts Source"]
fn lost_confirmation_reuses_receipts_and_recovers_shared_baseline() {
    for connector in ["a", "b"] {
        let (lab, mut agents) = seeded_fault(connector, "confirm"); let data = vec![71; 128 * 1024];
        fs::write(lab.root.join("a/payload"), &data).unwrap(); let id = queue(&lab); lab.barrier();
        let receipt: serde_json::Value = serde_json::from_slice::<serde_json::Value>(&fs::read(lab.root.join(format!("state-b/sessions/{id}.json"))).unwrap()).unwrap()["receiver_receipt"].clone();
        drop(agents[0].take()); lab.resume(); agents[0] = Some(lab.agent("a"));
        let source = lab.wait_session("a", &id, "COMPLETED"); let target = lab.wait_session("b", &id, "COMPLETED");
        assert_eq!(source["receiver_receipt"], receipt); assert_eq!(target["receiver_receipt"], receipt);
        assert_eq!(baseline(&lab, "a"), baseline(&lab, "b")); assert_eq!(fs::read(lab.root.join("b/payload")).unwrap(), data);
    }
}

#[test]
#[ignore = "requires native OpenSSH and rustc; corrupts a complete stage, after one apply when Target is remote"]
fn corrupted_complete_stage_restores_applied_files_and_preserves_old_baseline() {
    for connector in ["a", "b"] {
        // Connector-local application has no RPC boundary; hold the next read after the first complete stage.
        let (lab, mut agents) = seeded_fault(connector, if connector == "a" { "apply" } else { "stage" }); let old = baseline(&lab, "a");
        fs::write(lab.root.join("a/other"), vec![11; 128 * 1024]).unwrap(); fs::write(lab.root.join("a/payload"), vec![17; 128 * 1024]).unwrap();
        let id = queue(&lab); lab.barrier();
        assert_eq!(fs::read(lab.root.join("b/other")).unwrap(), if connector == "a" { vec![11; 128 * 1024] } else { b"old-other".to_vec() });
        let directory = lab.root.join(format!("b/.filedrust-handoff/{id}/1/staging"));
        let (staged, mut bytes) = fs::read_dir(directory).unwrap().map(|entry| entry.unwrap().path()).find_map(|path| { let bytes = fs::read(&path).unwrap(); (bytes.len() == 128 * 1024).then_some((path, bytes)) }).expect("a complete unpublished file");
        bytes[0] ^= 1; fs::write(&staged, bytes).unwrap();
        drop(agents[1].take()); lab.resume(); agents[1] = Some(lab.agent("b"));
        lab.wait_result("a", &id, 4); lab.wait_result("b", &id, 4);
        assert_eq!(fs::read(lab.root.join("b/other")).unwrap(), b"old-other"); assert_eq!(fs::read(lab.root.join("b/payload")).unwrap(), b"old");
        assert_eq!(baseline(&lab, "a"), old); assert_eq!(baseline(&lab, "b"), old); assert!(staged.exists());
    }
}

#[test]
#[ignore = "requires native OpenSSH and rustc; writes through a directory handle retained across a real rename"]
fn concurrent_directory_writer_is_preserved_during_final_cleanup() {
    for connector in ["a", "b"] {
        let (lab, agents) = seeded_fault(connector, "receiver");
        let user_handle = {
            let mut options = fs::OpenOptions::new(); options.read(true);
            #[cfg(windows)] { use std::os::windows::fs::OpenOptionsExt; options.custom_flags(0x02000000).share_mode(1 | 2 | 4); }
            cap_std::fs::Dir::from_std_file(options.open(lab.root.join("b/empty")).unwrap())
        };
        fs::remove_dir(lab.root.join("a/empty")).unwrap(); let id = queue(&lab); lab.barrier();
        assert!(!lab.root.join("b/empty").exists()); user_handle.write("late.txt", b"independent user contents").unwrap(); lab.resume();
        let saved = lab.wait_result("b", &id, 3); assert_eq!(saved["state"], "CONFLICT"); lab.wait_result(connector, &id, 3);
        assert_eq!(fs::read(lab.root.join(format!("b/.filedrust-handoff/{id}/1/quarantine/0/late.txt"))).unwrap(), b"independent user contents");
        assert_eq!(baseline(&lab, "a"), baseline(&lab, "b")); drop(user_handle); drop(agents);
    }
}

#[test]
#[ignore = "requires native OpenSSH; sends actual malformed/replayed/scoped requests through the bound key"]
fn authenticated_hostile_messages_cannot_escape_scope_or_substitute_approval() {
    use std::io::{Read, Write};
    let lab = Lab::new("a");
    for device in ["a", "b"] { fs::create_dir(lab.root.join(device)).unwrap(); }
    fs::write(lab.root.join("b/visible"), b"visible").unwrap(); fs::write(lab.root.join("outside"), b"private sentinel").unwrap();
    let _b = lab.agent("b");
    for mode in ["escape", "approval", "replay"] {
        let (_, queued) = lab.cli("a", &["pull", "dev", "--wait"]); let id = queued["session_id"].as_str().unwrap();
        let request: serde_json::Value = serde_json::from_slice(&fs::read(lab.root.join(format!("state-a/requests/{id}.json"))).unwrap()).unwrap();
        let session = lab.ssh(); let mut channel = session.channel_session().unwrap(); channel.exec("fileDRust-agent-v1").unwrap();
        let envelope = |seq, body, bound| serde_json::json!({"version":1,"request_seq":seq,"session_id":if bound {Some(id)} else {None},"attempt":if bound {1} else {0},"body":body});
        let hello = serde_json::json!({"type":"hello","hello":{"device":"a","connect":true,"os":std::env::consts::OS,"unix_mode":cfg!(unix),"profiles":{"dev":{"peer":"b","roots":{"work":fs::canonicalize(lab.root.join("a")).unwrap()},"remote_paths":{"work":"./b"},"exclude":[],"conflict_policy":"abort","delete_policy":"tracked-only"}}}});
        assert_eq!(support::control(&mut channel, &envelope(1, hello, false))["body"]["type"], "hello");
        assert_eq!(support::control(&mut channel, &envelope(2, serde_json::json!({"type":"open_session","request":request}), true))["body"]["type"], "session_info");
        let scan = envelope(3, serde_json::json!({"type":"scan_begin","incoming":null}), true);
        let response = support::control(&mut channel, &scan);
        if mode == "replay" {
            let bytes = serde_json::to_vec(&scan).unwrap(); channel.write_all(&[1]).unwrap(); channel.write_all(&(bytes.len() as u32).to_be_bytes()).unwrap(); channel.write_all(&bytes).unwrap();
            let mut output = Vec::new(); channel.read_to_end(&mut output).unwrap(); assert!(output.is_empty());
        } else {
            let body = if mode == "escape" { serde_json::json!({"type":"read_chunk","mapping":"work","path":"../outside","offset":0,"length":1}) }
                else { let hash = response["body"]["header"]["manifest_id"].as_str().unwrap(); serde_json::json!({"type":"prepare","source_manifest_id":hash,"target_manifest_id":hash,"baseline_id":null,"approval":"0".repeat(64)}) };
            let response = support::control(&mut channel, &envelope(4, body, true)); assert_eq!(response["body"]["code"], 2);
        }
        if mode != "replay" {
            channel.send_eof().unwrap(); let mut remaining = Vec::new(); channel.read_to_end(&mut remaining).unwrap(); assert!(remaining.is_empty());
        }
        channel.wait_close().unwrap();
    }
    for (tag, size) in [(9, 0u32), (1, 1024 * 1024 + 1)] {
        let session = lab.ssh(); let mut channel = session.channel_session().unwrap(); channel.exec("fileDRust-agent-v1").unwrap();
        channel.write_all(&[tag]).unwrap(); channel.write_all(&size.to_be_bytes()).unwrap();
        let mut output = Vec::new(); channel.read_to_end(&mut output).unwrap(); assert!(output.is_empty());
    }
    let rogue = lab.root.join("rogue-key");
    let output = std::process::Command::new("ssh-keygen").args(["-q", "-t", "rsa", "-b", "3072", "-m", "PEM", "-N", "", "-f"]).arg(&rogue).output().unwrap();
    assert!(output.status.success()); assert!(lab.login(&rogue).is_err());
    let path = lab.root.join("authorized_keys"); let original = fs::read_to_string(&path).unwrap();
    fs::write(&path, original.replace("--peer a", "--peer unregistered")).unwrap();
    let session = lab.ssh(); let mut channel = session.channel_session().unwrap(); channel.exec("fileDRust-agent-v1").unwrap();
    let mut output = Vec::new(); channel.read_to_end(&mut output).unwrap(); assert!(output.is_empty());
    assert_eq!(fs::read(lab.root.join("outside")).unwrap(), b"private sentinel"); assert_eq!(fs::read(lab.root.join("b/visible")).unwrap(), b"visible");
    assert!(!lab.root.join("b/.filedrust-handoff").exists()); assert_eq!(fs::read_dir(lab.root.join("state-b/baselines")).unwrap().count(), 0);
}
