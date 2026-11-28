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
