use super::*;
use std::fs;

struct Sandbox(PathBuf);
impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn interrupted_publication_preserves_live_names_and_only_valid_payloads_can_be_restored() {
    let temp = std::env::temp_dir().join(format!(
        "handrel-trash-{}-{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
    ));
    fs::create_dir(&temp).unwrap();
    let temp = Sandbox(fs::canonicalize(temp).unwrap());
    let config_file = temp.0.join("profile.toml");
    let root = temp.0.join("work");
    fs::create_dir(&root).unwrap();
    let contents = format!(
        "[source]\nworking_dir = {}\nreflect_temporary_file = false\nreflect_delete = false\n[target]\n[system]\n",
        toml::Value::String(root.to_str().unwrap().into())
    );
    fs::write(&config_file, &contents).unwrap();
    let config = crate::get_config(&config_file).unwrap();
    let job = Job::default();
    let remote = RemoteSync::new(config.clone(), job.clone());
    let vault = Vault::open(&remote, true).unwrap();
    for invalid in ["../unsafe", "/absolute", "a/../b", "a//b", "C:bad", ".handrel-retention/a"] {
        assert!(vault.original(invalid).is_err(), "{invalid}");
    }
    let file = root.join("file");
    fs::write(&file, b"original").unwrap();
    let expected = PathState::File(crate::util::calculate_hash(&file, &job).unwrap());
    let record = Record {
        version: 1,
        scope: vault.scope.clone(),
        path: "file".into(),
        expected,
        bytes: 8,
        deleted_at: UNIX_EPOCH,
        sync: false,
        filters: vault.filters(false).unwrap(),
    };
    let id = digest(&record).unwrap();
    vault.receiver.mkdir(&root.join(ROOT), true).unwrap();
    vault.receiver.mkdir(&vault.dir, true).unwrap();
    vault.receiver.create(&vault.metadata(&id), &serde_json::to_vec(&record).unwrap()).unwrap();
    let list = || trash(&config, TrashSide::Local, TrashAction::List, &job).unwrap();
    assert!(list().items.is_empty());
    assert_eq!(fs::read(&file).unwrap(), b"original");
    let blob = vault.blob(&id);
    vault.receiver.move_new(&file, &blob).unwrap();
    assert_eq!(list().items[0].id, id);
    let other = temp.0.join("other.toml");
    fs::write(&other, contents).unwrap();
    assert!(trash(&crate::get_config(&other).unwrap(), TrashSide::Local, TrashAction::List, &job)
        .unwrap()
        .items
        .is_empty());
    let restore = || trash(&config, TrashSide::Local, TrashAction::Restore(id.clone()), &job);
    fs::write(&file, b"independent").unwrap();
    assert!(restore().is_err());
    assert_eq!(fs::read(&file).unwrap(), b"independent");
    fs::remove_file(&file).unwrap();
    fs::write(&blob, b"tampered").unwrap();
    assert_eq!(list().items[0].state, "conflict");
    assert!(restore().is_err());
    fs::write(&blob, b"original").unwrap();
    let lock = vault.lock().unwrap();
    assert!(restore().is_err());
    drop(lock);
    assert_eq!(restore().unwrap().affected, [id]);
    assert_eq!(fs::read(&file).unwrap(), b"original");
    assert!(list().items.is_empty());
}
