mod common;

use std::{collections::BTreeMap, fs, path::Path, process::Command, time::Instant};

use keelume_store::{Store, StoreRoot, error::StoreErrorCode};

#[test]
fn single_writer_identity_is_stable_and_root_bound() {
    if let Ok(root) = std::env::var("KEELUME_STORE_CHILD_ROOT") {
        let store = Store::open(StoreRoot::new(root.into())).unwrap();
        assert_eq!(
            store.acquire_writer().unwrap_err().code,
            StoreErrorCode::WriterBusy
        );
        return;
    }

    let temp = tempfile::tempdir().unwrap();
    let root = StoreRoot::new(temp.path().to_owned());
    let (store, lease) = Store::initialize(root.clone(), common::initial_project()).unwrap();
    let identity = store.identity();
    for name in [".DS_Store", "Thumbs.db", "desktop.ini"] {
        fs::write(
            temp.path().join(".keelume").join(name),
            b"preexisting metadata",
        )
        .unwrap();
    }
    let other = Store::open(root.clone()).unwrap();
    let before_busy = common::tree_manifest(temp.path());
    let started = Instant::now();
    assert_eq!(
        other.acquire_writer().unwrap_err().code,
        StoreErrorCode::WriterBusy
    );
    // The historical arbitrary latency limit was withdrawn. Retain actual
    // cost and the in-process/cross-process WriterBusy outcomes, not a new SLA.
    eprintln!(
        "writer contention elapsed_ns={}",
        started.elapsed().as_nanos()
    );

    assert_eq!(common::tree_manifest(temp.path()), before_busy);
    let child = Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg("single_writer_identity_is_stable_and_root_bound")
        .arg("--nocapture")
        .env("KEELUME_STORE_CHILD_ROOT", temp.path())
        .output()
        .unwrap();
    assert!(
        child.status.success(),
        "{}",
        String::from_utf8_lossy(&child.stderr)
    );

    assert_eq!(
        common::tree_manifest(temp.path()),
        before_busy,
        "both same-process and child contention preserve authority"
    );
    fs::remove_dir_all(temp.path().join(".keelume/.runtime")).unwrap();
    assert_eq!(
        other.acquire_writer().unwrap_err().code,
        StoreErrorCode::WriterBusy
    );
    drop(lease);
    let before_admission = common::tree_manifest(temp.path());
    let mut second_lease = other.acquire_writer().unwrap();
    assert_eq!(second_lease.identity(), identity);
    assert_eq!(
        common::tree_manifest(temp.path()),
        before_admission,
        "writer admission does not recreate runtime or alter authority"
    );
    assert!(!temp.path().join(".keelume/.runtime").exists());

    let published = other
        .publish_artifact(&mut second_lease, common::survey_draft(1))
        .unwrap();
    assert!(matches!(
        published,
        keelume_store::artifact::PublishOutcome::Published(_)
    ));
    assert_eq!(
        other
            .read_artifact(published.artifact_ref())
            .unwrap()
            .reference,
        *published.artifact_ref()
    );
    assert!(temp.path().join(".keelume/.runtime/publish").is_dir());
    assert_eq!(
        fs::read(temp.path().join(".keelume/.runtime/writer.lock")).unwrap(),
        b""
    );
    assert_eq!(
        fs::read(temp.path().join(".keelume/events.jsonl")).unwrap(),
        b""
    );
    drop(second_lease);

    let root_a = tempfile::tempdir().unwrap();
    let root_b = tempfile::tempdir().unwrap();
    let (store_a, mut lease_a) = Store::initialize(
        StoreRoot::new(root_a.path().to_owned()),
        common::initial_project(),
    )
    .unwrap();
    let (_store_b, mut lease_b) = Store::initialize(
        StoreRoot::new(root_b.path().to_owned()),
        common::initial_project(),
    )
    .unwrap();
    let before_a = manifest(root_a.path());
    let before_b = manifest(root_b.path());
    assert_eq!(
        store_a
            .append_event(&mut lease_b, common::event('8', "cross_root"))
            .unwrap_err()
            .store_error()
            .code,
        StoreErrorCode::WriterLeaseMismatch
    );
    assert_eq!(manifest(root_a.path()), before_a);
    assert_eq!(manifest(root_b.path()), before_b);

    let old_authority = root_a.path().join(".keelume.old");
    fs::rename(root_a.path().join(".keelume"), &old_authority).unwrap();
    fs::create_dir(root_a.path().join(".keelume")).unwrap();
    fs::write(root_a.path().join(".keelume/sentinel"), b"new inode\n").unwrap();
    let before_old = manifest(&old_authority);
    let before_new = manifest(&root_a.path().join(".keelume"));
    assert_eq!(
        store_a
            .append_event(&mut lease_a, common::event('9', "stale_root"))
            .unwrap_err()
            .store_error()
            .code,
        StoreErrorCode::WriterLeaseMismatch
    );
    assert_eq!(manifest(&old_authority), before_old);
    assert_eq!(manifest(&root_a.path().join(".keelume")), before_new);
}

fn manifest(root: &Path) -> BTreeMap<String, Option<Vec<u8>>> {
    let mut result = BTreeMap::new();
    let mut pending = vec![root.to_owned()];
    while let Some(path) = pending.pop() {
        let relative = path
            .strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if path.is_dir() {
            result.insert(relative, None);
            for entry in fs::read_dir(&path).unwrap() {
                pending.push(entry.unwrap().path());
            }
        } else {
            result.insert(relative, Some(fs::read(path).unwrap()));
        }
    }
    result
}

#[test]
fn canonical_guard_and_materials_only_bootstrap_contract() {
    use keelume_model::workspace::FileIdentity;
    use keelume_store::{
        ManagedRootStateV1 as State, lock::CanonicalRootGuard, observe_managed_root,
    };
    use std::os::unix::fs::{MetadataExt, symlink};

    let temp = tempfile::tempdir().unwrap();
    let physical = temp.path().canonicalize().unwrap();
    let metadata = fs::metadata(&physical).unwrap();
    let expected = FileIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
    };
    assert_eq!(
        observe_managed_root(&physical).unwrap().state,
        State::Absent
    );
    assert_eq!(
        keelume_store::read_preferences(&physical, expected).unwrap(),
        None
    );
    let guard = CanonicalRootGuard::acquire(&physical, expected).unwrap();
    assert_eq!(
        CanonicalRootGuard::acquire(&physical, expected)
            .unwrap_err()
            .code,
        StoreErrorCode::WriterBusy
    );
    assert_eq!(
        Store::initialize(StoreRoot::new(physical.clone()), common::initial_project())
            .unwrap_err()
            .code,
        StoreErrorCode::WriterBusy
    );
    assert!(!physical.join(".keelume").exists());
    drop(guard);

    fs::create_dir(physical.join(".keelume")).unwrap();
    assert_eq!(observe_managed_root(&physical).unwrap().state, State::Empty);
    let materials = physical.join(".keelume/materials");
    for name in ["work", "reports", "drafts", "evidence", "operations"] {
        fs::create_dir_all(materials.join(name)).unwrap();
    }
    fs::write(
        materials.join("preferences.toml"),
        b"# preserved preferences\n",
    )
    .unwrap();
    fs::write(materials.join("reports/report.md"), b"complete report\n").unwrap();
    // Admission observes the six direct names. A descendant is acquired only
    // by the consumer that actually names it.
    symlink(
        "missing-report-target",
        materials.join("reports/unrequested-link"),
    )
    .unwrap();
    let material_inode = fs::metadata(&materials).unwrap().ino();
    let report_inode = fs::metadata(materials.join("reports/report.md"))
        .unwrap()
        .ino();
    assert_eq!(
        observe_managed_root(&physical).unwrap().state,
        State::MaterialsOnly
    );
    {
        use std::os::unix::fs::PermissionsExt;
        let preferences = materials.join("preferences.toml");
        fs::set_permissions(&preferences, fs::Permissions::from_mode(0o000)).unwrap();
        let guard = CanonicalRootGuard::acquire(&physical, expected).unwrap();
        assert!(guard.preferences_present().unwrap());
        drop(guard);
        fs::set_permissions(&preferences, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            keelume_store::read_preferences(&physical, expected).unwrap(),
            Some(b"# preserved preferences\n".to_vec())
        );
        fs::write(&preferences, [0xff, b'=', b'\n']).unwrap();
        assert_eq!(
            keelume_store::read_preferences(&physical, expected).unwrap(),
            Some(vec![0xff, b'=', b'\n'])
        );
        fs::write(&preferences, b"# preserved preferences\n").unwrap();
        let parked = materials.join("preferences.saved");
        fs::rename(&preferences, &parked).unwrap();
        symlink("preferences.saved", &preferences).unwrap();
        assert!(keelume_store::read_preferences(&physical, expected).is_err());
        fs::remove_file(&preferences).unwrap();
        fs::rename(&parked, &preferences).unwrap();
    }
    fs::write(materials.join("foreign"), b"unexpected").unwrap();
    assert_eq!(
        observe_managed_root(&physical).unwrap().state,
        State::Fragment
    );
    fs::remove_file(materials.join("foreign")).unwrap();
    let (store, lease) =
        Store::initialize(StoreRoot::new(physical.clone()), common::initial_project()).unwrap();
    assert_eq!(
        observe_managed_root(&physical).unwrap().state,
        State::CompleteAuthority
    );
    assert_eq!(
        CanonicalRootGuard::acquire(&physical, expected)
            .unwrap_err()
            .code,
        StoreErrorCode::WriterBusy
    );
    assert_eq!(fs::metadata(&materials).unwrap().ino(), material_inode);
    assert_eq!(
        fs::metadata(materials.join("reports/report.md"))
            .unwrap()
            .ino(),
        report_inode
    );
    assert_eq!(
        fs::read(materials.join("reports/report.md")).unwrap(),
        b"complete report\n"
    );
    assert_eq!(
        fs::read(materials.join("preferences.toml")).unwrap(),
        b"# preserved preferences\n"
    );
    drop(lease);
    let ordinary = store.acquire_writer().unwrap();
    let independent = CanonicalRootGuard::acquire(&physical, expected).unwrap();
    independent.revalidate().unwrap();
    drop(independent);
    drop(ordinary);
    Store::open(StoreRoot::new(physical)).unwrap();

    let fragment = tempfile::tempdir().unwrap();
    fs::create_dir(fragment.path().join(".keelume")).unwrap();
    fs::write(fragment.path().join(".keelume/project.md"), b"partial").unwrap();
    assert_eq!(
        observe_managed_root(fragment.path()).unwrap().state,
        State::Fragment
    );
    assert_eq!(
        Store::initialize(
            StoreRoot::new(fragment.path().to_owned()),
            common::initial_project()
        )
        .unwrap_err()
        .code,
        StoreErrorCode::RecoveryRequired
    );
    let legacy = tempfile::tempdir().unwrap();
    fs::create_dir(legacy.path().join(".cpb")).unwrap();
    assert!(
        observe_managed_root(legacy.path())
            .unwrap()
            .legacy_root_present
    );
    assert_eq!(
        Store::initialize(
            StoreRoot::new(legacy.path().to_owned()),
            common::initial_project()
        )
        .unwrap_err()
        .code,
        StoreErrorCode::AlreadyInitializedDifferently
    );
    assert!(!legacy.path().join(".keelume").exists());
}
