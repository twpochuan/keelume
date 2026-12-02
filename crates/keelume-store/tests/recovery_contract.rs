mod common;

use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
};

use keelume_store::{
    Store, StoreRoot, error::StoreErrorCode, recovery::TailRepairOutcome,
    replay::RuntimeDiagnosticCategory,
};

#[test]
fn crash_replay_and_recovery_contract() {
    let temp = tempfile::tempdir().unwrap();
    let root = StoreRoot::new(temp.path().to_owned());
    let (store, mut lease) = Store::initialize(root.clone(), common::initial_project()).unwrap();
    let project_reference = store
        .publish_artifact(&mut lease, common::project_draft("CPB Next", "# Project\n"))
        .unwrap()
        .artifact_ref()
        .clone();
    // Project is already part of the initialization cache. A real additional
    // canonical input independently makes that cache stale without adding a
    // second orphan declaration.
    fs::write(
        temp.path().join(".keelume/artifacts/fixture.bin"),
        [0, 255, 10, 128],
    )
    .unwrap();
    fs::write(
        temp.path().join(".keelume/.runtime/publish/z-temp"),
        b"partial",
    )
    .unwrap();

    let before = manifest(temp.path());
    let first = store.inspect().unwrap();
    let second = store.inspect().unwrap();
    assert_eq!(first, second);
    assert_eq!(manifest(temp.path()), before);
    assert_eq!(first.authority.events.len(), 0);
    assert_eq!(first.authority.orphan_artifacts.len(), 1);
    assert_eq!(
        categories(&first),
        vec![
            RuntimeDiagnosticCategory::CacheStale,
            RuntimeDiagnosticCategory::PublishTemp,
            RuntimeDiagnosticCategory::OrphanArtifact,
        ]
    );

    let index = temp.path().join(".keelume/.runtime/index.json");
    fs::remove_file(&index).unwrap();
    let missing = store.inspect().unwrap();
    assert_eq!(
        categories(&missing)[0],
        RuntimeDiagnosticCategory::CacheMissing
    );
    assert_eq!(store.inspect().unwrap(), missing);
    store.rebuild_cache(&mut lease, &missing.authority).unwrap();
    assert!(
        !categories(&store.inspect().unwrap()).contains(&RuntimeDiagnosticCategory::CacheMissing)
    );

    fs::write(&index, b"{").unwrap();
    assert_eq!(
        categories(&store.inspect().unwrap())[0],
        RuntimeDiagnosticCategory::CacheCorrupt
    );
    let mut first_event = common::event_number(0, "first");
    first_event.artifacts.push(project_reference);
    let receipt = store.append_event(&mut lease, first_event).unwrap();
    assert_eq!(receipt.receipt().sequence, 1);
    let current = store.replay_authority().unwrap();
    store.rebuild_cache(&mut lease, &current).unwrap();
    store
        .append_event(&mut lease, common::event_number(1, "second"))
        .unwrap();

    let declaration_references = [
        store
            .publish_artifact(&mut lease, common::survey_draft(1))
            .unwrap()
            .artifact_ref()
            .clone(),
        store
            .publish_artifact(&mut lease, common::plan_draft(1))
            .unwrap()
            .artifact_ref()
            .clone(),
        store
            .publish_artifact(&mut lease, common::work_package_spec_draft(1))
            .unwrap()
            .artifact_ref()
            .clone(),
    ];
    for operation in 2..20 {
        let mut event = common::event_number(operation, &format!("operation_{operation}"));
        if let Some(reference) = declaration_references.get(operation as usize - 2) {
            event.artifacts.push(reference.clone());
        }
        store.append_event(&mut lease, event).unwrap();
    }
    assert_eq!(
        categories(&store.inspect().unwrap())[0],
        RuntimeDiagnosticCategory::CacheStale
    );

    let authority_before_runtime_removal = store.replay_authority().unwrap();
    assert_eq!(authority_before_runtime_removal.events.len(), 20);
    assert_eq!(authority_before_runtime_removal.operations.len(), 20);
    assert_eq!(
        authority_before_runtime_removal.referenced_artifacts.len(),
        4
    );
    assert!(authority_before_runtime_removal.orphan_artifacts.is_empty());
    fs::remove_dir_all(temp.path().join(".keelume/.runtime")).unwrap();
    let runtime_missing_manifest = manifest(temp.path());
    let missing_inspections = (0..3)
        .map(|_| {
            let inspection = store.inspect().unwrap();
            assert_eq!(manifest(temp.path()), runtime_missing_manifest);
            inspection
        })
        .collect::<Vec<_>>();
    assert!(
        missing_inspections
            .windows(2)
            .all(|pair| pair[0] == pair[1])
    );
    assert_eq!(
        missing_inspections[0].authority,
        authority_before_runtime_removal
    );
    assert_eq!(
        categories(&missing_inspections[0]),
        vec![RuntimeDiagnosticCategory::CacheMissing]
    );
    let contender = Store::open(root.clone()).unwrap();
    assert_eq!(
        contender.acquire_writer().unwrap_err().code,
        StoreErrorCode::WriterBusy
    );
    store
        .rebuild_cache(&mut lease, &authority_before_runtime_removal)
        .unwrap();
    let rebuilt = store.inspect().unwrap();
    assert_eq!(rebuilt.authority, authority_before_runtime_removal);
    assert!(!categories(&rebuilt).contains(&RuntimeDiagnosticCategory::CacheMissing));
    drop(lease);
    let contender_lease = contender.acquire_writer().unwrap();
    drop(contender_lease);
    lease = store.acquire_writer().unwrap();

    let events = temp.path().join(".keelume/events.jsonl");
    let prefix_len = fs::metadata(&events).unwrap().len();
    OpenOptions::new()
        .append(true)
        .open(&events)
        .unwrap()
        .write_all(b"{\"partial\"")
        .unwrap();
    assert_eq!(
        store.inspect().unwrap_err().code,
        StoreErrorCode::RecoveryRequired
    );
    let plan = store.plan_tail_repair().unwrap();
    assert_eq!(plan.truncate_to, prefix_len);
    assert_eq!(
        store.apply_tail_repair(&mut lease, &plan).unwrap(),
        TailRepairOutcome::Applied
    );
    assert_eq!(
        store.apply_tail_repair(&mut lease, &plan).unwrap(),
        TailRepairOutcome::AlreadyApplied
    );
    store
        .append_event(&mut lease, common::event_number(20, "after_repair"))
        .unwrap();
    let bytes_before_stale = fs::read(&events).unwrap();
    assert_eq!(
        store.apply_tail_repair(&mut lease, &plan).unwrap_err().code,
        StoreErrorCode::StaleRecoveryPlan
    );
    assert_eq!(fs::read(&events).unwrap(), bytes_before_stale);

    let complete = tempfile::tempdir().unwrap();
    let complete_root = StoreRoot::new(complete.path().to_owned());
    let (_complete_store, complete_lease) =
        Store::initialize(complete_root.clone(), common::initial_project()).unwrap();
    drop(complete_lease);
    fs::write(complete.path().join(".keelume/events.jsonl"), b"{bad}\n").unwrap();
    fs::write(complete.path().join(".keelume/.runtime/index.json"), b"{}").unwrap();
    assert_eq!(
        Store::open(complete_root).unwrap_err().code,
        StoreErrorCode::CorruptLedger
    );

    let middle = tempfile::tempdir().unwrap();
    let middle_root = StoreRoot::new(middle.path().to_owned());
    let (middle_store, mut middle_lease) =
        Store::initialize(middle_root.clone(), common::initial_project()).unwrap();
    middle_store
        .append_event(&mut middle_lease, common::event('3', "first"))
        .unwrap();
    middle_store
        .append_event(&mut middle_lease, common::event('4', "second"))
        .unwrap();
    drop(middle_lease);
    let middle_path = middle.path().join(".keelume/events.jsonl");
    let mut middle_bytes = fs::read(&middle_path).unwrap();
    middle_bytes[0] = b'[';
    fs::write(&middle_path, middle_bytes).unwrap();
    let middle_error = Store::open(middle_root).unwrap_err();
    assert_eq!(middle_error.code, StoreErrorCode::CorruptLedger);
    assert_eq!(middle_error.offset, Some(0));

    let ordered_a = diagnostic_fixture(false);
    let ordered_b = diagnostic_fixture(true);
    assert_eq!(ordered_a, ordered_b);
}

fn diagnostic_fixture(reverse: bool) -> Vec<keelume_store::replay::RuntimeDiagnostic> {
    let temp = tempfile::tempdir().unwrap();
    let (store, mut lease) = Store::initialize(
        StoreRoot::new(temp.path().to_owned()),
        common::initial_project(),
    )
    .unwrap();
    if reverse {
        store
            .publish_artifact(&mut lease, common::plan_draft(1))
            .unwrap();
        store
            .publish_artifact(&mut lease, common::survey_draft(1))
            .unwrap();
    } else {
        store
            .publish_artifact(&mut lease, common::survey_draft(1))
            .unwrap();
        store
            .publish_artifact(&mut lease, common::plan_draft(1))
            .unwrap();
    }
    fs::write(temp.path().join(".keelume/.runtime/publish/b"), b"b").unwrap();
    fs::write(temp.path().join(".keelume/.runtime/publish/a"), b"a").unwrap();
    store.inspect().unwrap().runtime_diagnostics
}

fn categories(inspection: &keelume_store::replay::Inspection) -> Vec<RuntimeDiagnosticCategory> {
    inspection
        .runtime_diagnostics
        .iter()
        .map(|diagnostic| diagnostic.category)
        .collect()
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
fn named_text_publication_private_metadata_and_recovery_contract() {
    use keelume_model::materials::{
        TextPublicationCleanupSafetyV1 as Safety, TextPublicationOwnerV1,
    };
    use keelume_store::{
        lock::{CanonicalRootGuard, ImplementationRootGuard},
        text_publication::{
            TextPublicationStateV1 as State, discard_observed_text_publication,
            inspect_text_publication, inspect_workspace_text, inspect_workspace_text_with_guard,
            observe_workspace_text,
        },
    };
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
    let root_identity = publication_identity(&root);
    let target = ".keelume/materials/work/current.md";
    let reservation = ".keelume/materials/operations/text-physical-fixture-a";
    let (footprint, request) = publication_fixture(
        TextPublicationOwnerV1::Materials,
        root_identity,
        'a',
        target,
        reservation,
        "first\n",
    );
    let guard = CanonicalRootGuard::acquire(&root, root_identity).unwrap();
    let prepared = prepare_physical_text(&guard, &root, &footprint, &request, b"first\n");
    let reservation_path = root.join(reservation);
    assert_eq!(
        fs::metadata(&reservation_path).unwrap().mode() & 0o7777,
        0o700
    );
    assert_eq!(fs::metadata(&reservation_path).unwrap().uid(), unsafe {
        libc::geteuid()
    });
    assert_private_acl_fixture(&reservation_path);
    assert_eq!(
        fs::read(reservation_path.join("result")).unwrap(),
        b"first\n"
    );
    assert_eq!(
        inspect_text_publication(&root, root_identity, &root, &footprint, &request)
            .unwrap()
            .state,
        State::InFlight
    );
    drop(prepared);
    drop(guard);
    let staged =
        inspect_text_publication(&root, root_identity, &root, &footprint, &request).unwrap();
    assert_eq!(staged.state, State::Stage);
    assert_eq!(staged.facts().cleanup_safety, Safety::FixedItemsObserved);
    assert!(staged.private_reservation);
    // Version 1 retained the result's exact mount-local device and inode.
    let owner: serde_json::Value =
        serde_json::from_slice(&fs::read(reservation_path.join("owner.json")).unwrap()).unwrap();
    assert_eq!(owner["schema_version"], 1);
    let stage_result = reservation_path.join("result");
    let kept = root.join("kept-original-result");
    fs::rename(&stage_result, &kept).unwrap();
    fs::copy(&kept, &stage_result).unwrap();
    let replacement = publication_identity(&stage_result);
    assert_ne!(replacement, publication_identity(&kept));
    let replaced =
        inspect_text_publication(&root, root_identity, &root, &footprint, &request).unwrap();
    assert_eq!(replaced.state, State::Unknown);
    assert_eq!(replaced.facts().cleanup_safety, Safety::Unresolved);
    let fresh = keelume_model::materials::TextPublicationDiscardEffectV1 {
        footprint: footprint.clone(),
        observed_binding: replaced.facts().observed_binding.clone(),
    };
    let guard = CanonicalRootGuard::acquire(&root, root_identity).unwrap();
    assert!(discard_physical_text(&guard, &root, &fresh, &request).is_err());
    drop(guard);
    assert_eq!(publication_identity(&stage_result), replacement);
    assert_eq!(fs::read(&stage_result).unwrap(), fs::read(&kept).unwrap());
    fs::rename(&kept, &stage_result).unwrap();
    fs::write(reservation_path.join("foreign"), b"foreign bytes").unwrap();
    assert_eq!(
        inspect_text_publication(&root, root_identity, &root, &footprint, &request)
            .unwrap()
            .facts()
            .cleanup_safety,
        Safety::Unresolved
    );
    assert_eq!(
        fs::read(reservation_path.join("foreign")).unwrap(),
        b"foreign bytes"
    );
    fs::remove_file(reservation_path.join("foreign")).unwrap();
    let staged =
        inspect_text_publication(&root, root_identity, &root, &footprint, &request).unwrap();

    complete_durable_owner_facts(&root, root_identity);
    // Pregenesis and initialized roots use the exact same material footprint.
    let owner_bytes = fs::read(reservation_path.join("owner.json")).unwrap();
    let stage_inode = fs::metadata(&reservation_path).unwrap().ino();
    let (_store, lease) =
        Store::initialize(StoreRoot::new(root.clone()), common::initial_project()).unwrap();
    assert_eq!(
        fs::read(reservation_path.join("owner.json")).unwrap(),
        owner_bytes
    );
    assert_eq!(fs::metadata(&reservation_path).unwrap().ino(), stage_inode);
    drop(lease);
    let same_stage =
        inspect_text_publication(&root, root_identity, &root, &footprint, &request).unwrap();
    assert_eq!(same_stage.state, State::Stage);
    assert_eq!(
        same_stage.facts().observed_binding,
        staged.facts().observed_binding
    );
    let guard = CanonicalRootGuard::acquire(&root, root_identity).unwrap();
    let discard = keelume_model::materials::TextPublicationDiscardEffectV1 {
        footprint: footprint.clone(),
        observed_binding: same_stage.facts().observed_binding.clone(),
    };
    discard_physical_text(&guard, &root, &discard, &request).unwrap();
    assert!(!reservation_path.exists());
    assert!(!root.join(target).exists());
    drop(guard);

    let (created, created_request) = publication_fixture(
        TextPublicationOwnerV1::Materials,
        root_identity,
        'b',
        target,
        ".keelume/materials/operations/text-physical-fixture-b",
        "first\n",
    );
    let guard = CanonicalRootGuard::acquire(&root, root_identity).unwrap();
    fs::write(root.join(".keelume/materials/unknown"), b"unknown shape").unwrap();
    assert!(
        keelume_store::text_publication::observe_text_publication(&guard, &root, &created).is_err()
    );
    assert!(!root.join(created.reservation.as_str()).exists());
    fs::remove_file(root.join(".keelume/materials/unknown")).unwrap();
    // Materials shape is independent of canonical replay and legacy handoff.
    fs::write(
        root.join(".keelume/foreign-authority-fragment"),
        b"preserve fragment",
    )
    .unwrap();
    fs::create_dir(root.join(".cpb")).unwrap();
    let outcome = prepare_physical_text(&guard, &root, &created, &created_request, b"first\n")
        .publish(&guard)
        .unwrap();
    assert_eq!(outcome.state, State::After);
    assert!(outcome.cleanup_complete);
    assert_eq!(fs::read(root.join(target)).unwrap(), b"first\n");
    assert!(!root.join(created.reservation.as_str()).exists());
    assert_eq!(
        fs::read(root.join(".keelume/foreign-authority-fragment")).unwrap(),
        b"preserve fragment"
    );
    assert!(root.join(".cpb").is_dir());
    drop(guard);

    fs::set_permissions(root.join(target), fs::Permissions::from_mode(0o640)).unwrap();
    set_publication_xattr(&root.join(target), b"opaque metadata\0bytes");
    #[cfg(target_os = "macos")]
    {
        let output = std::process::Command::new("/bin/chmod")
            .args(["+a", "everyone allow read"])
            .arg(root.join(target))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let output = std::process::Command::new("/bin/chmod")
            .args([
                "+a",
                "everyone allow read,search,file_inherit,directory_inherit",
            ])
            .arg(root.join(".keelume/materials/operations"))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let before_acl = publication_acl_bytes(&root.join(target));
    let before = fs::metadata(root.join(target)).unwrap();
    let (replace, replace_request) = publication_fixture(
        TextPublicationOwnerV1::Materials,
        root_identity,
        'c',
        target,
        ".keelume/materials/operations/text-physical-fixture-c",
        "second\n",
    );
    let guard = CanonicalRootGuard::acquire(&root, root_identity).unwrap();
    let prepared = prepare_physical_text(&guard, &root, &replace, &replace_request, b"second\n");
    assert_private_acl_fixture(&root.join(replace.reservation.as_str()));
    prepared.publish(&guard).unwrap();
    let after = fs::metadata(root.join(target)).unwrap();
    assert_eq!(
        (after.mode() & 0o7777, after.uid(), after.gid()),
        (before.mode() & 0o7777, before.uid(), before.gid())
    );
    assert_eq!(publication_acl_bytes(&root.join(target)), before_acl);
    assert_eq!(
        get_publication_xattr(&root.join(target)),
        b"opaque metadata\0bytes"
    );
    assert_eq!(fs::read(root.join(target)).unwrap(), b"second\n");
    drop(guard);

    let (third, third_request) = publication_fixture(
        TextPublicationOwnerV1::Materials,
        root_identity,
        'd',
        target,
        ".keelume/materials/operations/text-physical-fixture-d",
        "third-request\n",
    );
    let guard = CanonicalRootGuard::acquire(&root, root_identity).unwrap();
    let prepared = prepare_physical_text(&guard, &root, &third, &third_request, b"third-request\n");
    fs::write(root.join(target), b"outside value\n").unwrap();
    assert!(prepared.publish(&guard).is_err());
    drop(guard);
    // Recovery only owns R even when Git now tracks a third target value.
    let initialized = std::process::Command::new("git")
        .current_dir(&root)
        .args(["init", "-q"])
        .output()
        .unwrap();
    assert!(initialized.status.success(), "{:?}", initialized);
    let added = std::process::Command::new("git")
        .current_dir(&root)
        .args(["add", "-f", "--", target])
        .output()
        .unwrap();
    assert!(added.status.success(), "{:?}", added);
    let index_bytes = fs::read(root.join(".git/index")).unwrap();
    let inspection =
        inspect_text_publication(&root, root_identity, &root, &third, &third_request).unwrap();
    assert_eq!(inspection.state, State::Third);
    let stale = keelume_model::materials::TextPublicationDiscardEffectV1 {
        footprint: third.clone(),
        observed_binding: inspection.facts().observed_binding.clone(),
    };
    fs::write(
        root.join(third.reservation.as_str()).join("result"),
        b"changed stage",
    )
    .unwrap();
    let guard = CanonicalRootGuard::acquire(&root, root_identity).unwrap();
    assert!(discard_physical_text(&guard, &root, &stale, &third_request).is_err());
    assert!(
        root.join(third.reservation.as_str())
            .join("owner.json")
            .exists()
    );
    drop(guard);
    let inspection =
        inspect_text_publication(&root, root_identity, &root, &third, &third_request).unwrap();
    assert_eq!(inspection.state, State::Third);
    let preserved_target = root.join(".keelume/materials/work/preserved-current.md");
    let preserved_inode = fs::metadata(root.join(target)).unwrap().ino();
    fs::rename(root.join(target), &preserved_target).unwrap();
    std::os::unix::fs::symlink("preserved-current.md", root.join(target)).unwrap();
    let link_inode = fs::symlink_metadata(root.join(target)).unwrap().ino();
    let other =
        inspect_text_publication(&root, root_identity, &root, &third, &third_request).unwrap();
    assert_eq!(other.state, State::Unknown);
    assert_eq!(other.facts().cleanup_safety, Safety::FixedItemsObserved);
    assert_eq!(
        other.facts().observed_binding,
        inspection.facts().observed_binding
    );
    let fresh = keelume_model::materials::TextPublicationDiscardEffectV1 {
        footprint: third.clone(),
        observed_binding: other.facts().observed_binding.clone(),
    };
    let guard = CanonicalRootGuard::acquire(&root, root_identity).unwrap();
    discard_physical_text(&guard, &root, &fresh, &third_request).unwrap();
    assert!(!root.join(third.reservation.as_str()).exists());
    assert_eq!(fs::read(&preserved_target).unwrap(), b"outside value\n");
    assert_eq!(
        fs::metadata(&preserved_target).unwrap().ino(),
        preserved_inode
    );
    assert_eq!(
        fs::symlink_metadata(root.join(target)).unwrap().ino(),
        link_inode
    );
    assert_eq!(
        fs::read_link(root.join(target)).unwrap(),
        Path::new("preserved-current.md")
    );
    assert_eq!(fs::read(root.join(".git/index")).unwrap(), index_bytes);
    drop(guard);
    fs::remove_file(root.join(target)).unwrap();
    fs::rename(preserved_target, root.join(target)).unwrap();

    // A real prepared result supplies this isolated post-rename/pre-cleanup cut.
    let workspace_owner = TextPublicationOwnerV1::WorkspaceEdit {
        generation_id: keelume_model::GenerationId::new(format!("sha256:{}", "1".repeat(64)))
            .unwrap(),
    };
    fs::create_dir(root.join("src")).unwrap();
    let (workspace, workspace_request) = publication_fixture(
        workspace_owner,
        root_identity,
        'e',
        "src/lib.rs",
        "src/.keelume-text-physical-fixture-e",
        "fn example() {}\n",
    );
    let guard = ImplementationRootGuard::acquire(&root, root_identity).unwrap();
    let observed = observe_workspace_text(&guard, &workspace).unwrap();
    let result = b"fn example() {}\n";
    let effect = observed_text_effect(&workspace, result, &observed);
    let checked = keelume_store::text_publication::validate_text_publication(
        effect,
        &workspace_request,
        result,
        observed,
    )
    .unwrap();
    assert!(!root.join(workspace.reservation.as_str()).exists());
    assert!(!root.join(workspace.target.as_str()).exists());
    let prepared = keelume_store::text_publication::stage_text_publication(checked).unwrap();
    fs::rename(
        root.join(workspace.reservation.as_str()).join("result"),
        root.join(workspace.target.as_str()),
    )
    .unwrap();
    drop(prepared);
    drop(guard);
    let after_cut =
        inspect_workspace_text(&root, root_identity, &workspace, &workspace_request).unwrap();
    assert_eq!(after_cut.state, State::After);
    assert!(root.join(workspace.reservation.as_str()).is_dir());
    let guard = ImplementationRootGuard::acquire(&root, root_identity).unwrap();
    let observed =
        inspect_workspace_text_with_guard(&guard, &workspace, &workspace_request).unwrap();
    discard_observed_text_publication(
        &keelume_model::materials::TextPublicationDiscardEffectV1 {
            footprint: workspace.clone(),
            observed_binding: after_cut.facts().observed_binding.clone(),
        },
        observed,
    )
    .unwrap();
    assert!(!root.join(workspace.reservation.as_str()).exists());
    assert_eq!(
        fs::read(root.join("src/lib.rs")).unwrap(),
        b"fn example() {}\n"
    );
    drop(guard);

    let (birth, birth_request) = publication_fixture(
        TextPublicationOwnerV1::Materials,
        root_identity,
        'f',
        target,
        ".keelume/materials/operations/text-physical-fixture-f",
        "unused\n",
    );
    let birth_path = root.join(birth.reservation.as_str());
    fs::create_dir(&birth_path).unwrap();
    fs::set_permissions(&birth_path, fs::Permissions::from_mode(0o755)).unwrap();
    let empty =
        inspect_text_publication(&root, root_identity, &root, &birth, &birth_request).unwrap();
    assert!(!empty.private_reservation);
    assert_eq!(empty.facts().cleanup_safety, Safety::FixedItemsObserved);
    let guard = CanonicalRootGuard::acquire(&root, root_identity).unwrap();
    discard_physical_text(
        &guard,
        &root,
        &keelume_model::materials::TextPublicationDiscardEffectV1 {
            footprint: birth.clone(),
            observed_binding: empty.facts().observed_binding.clone(),
        },
        &birth_request,
    )
    .unwrap();
    drop(guard);
    fs::create_dir(&birth_path).unwrap();
    fs::set_permissions(&birth_path, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(birth_path.join("owner.json"), b"partial").unwrap();
    let unsafe_partial =
        inspect_text_publication(&root, root_identity, &root, &birth, &birth_request).unwrap();
    assert_eq!(unsafe_partial.facts().cleanup_safety, Safety::Unresolved);
    assert_eq!(fs::read(birth_path.join("owner.json")).unwrap(), b"partial");
    workspace_move_metadata_and_partial_parents();
}

fn publication_identity(path: &Path) -> keelume_model::workspace::FileIdentity {
    use std::os::unix::fs::MetadataExt;
    let metadata = fs::metadata(path).unwrap();
    keelume_model::workspace::FileIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
    }
}
fn publication_digest(bytes: &[u8]) -> keelume_model::Sha256Digest {
    use sha2::{Digest as _, Sha256};
    keelume_model::Sha256Digest::new(format!("sha256:{:x}", Sha256::digest(bytes))).unwrap()
}

// These are physical Store inputs. Engine admission and public request schemas
// are exercised by their own consumers of the same Model representation.
fn complete_durable_owner_facts(
    root: &Path,
    root_identity: keelume_model::workspace::FileIdentity,
) {
    use keelume_model::materials::{
        TextPublicationCleanupSafetyV1 as Safety, TextPublicationDiscardEffectV1,
        TextPublicationOwnerV1,
    };
    use keelume_store::lock::CanonicalRootGuard;
    use keelume_store::text_publication::{
        TextPublicationStateV1 as State, inspect_text_publication,
    };
    use serde_json::{Value, json};

    let target = ".keelume/materials/work/regular-before.md";
    fs::write(root.join(target), b"regular before").unwrap();
    let (mut footprint, request) = publication_fixture(
        TextPublicationOwnerV1::Materials,
        root_identity,
        '9',
        target,
        ".keelume/materials/operations/text-physical-durable",
        "durable result",
    );
    footprint.root_volume_uuid = Some("11111111-2222-3333-4444-555555555555".into());
    let guard = CanonicalRootGuard::acquire(root, root_identity).unwrap();
    drop(prepare_physical_text(
        &guard,
        root,
        &footprint,
        &request,
        b"durable result",
    ));
    drop(guard);
    let owner_path = root.join(footprint.reservation.as_str()).join("owner.json");
    let result_path = owner_path.with_file_name("result");
    let original = fs::read(&owner_path).unwrap();
    let owner: Value = serde_json::from_slice(&original).unwrap();
    assert_eq!(owner["schema_version"], 2);
    assert_eq!(owner["before"]["kind"], "regular");
    let inspect =
        || inspect_text_publication(root, root_identity, root, &footprint, &request).unwrap();
    let forbid = |bad: &Value| {
        let wire = keelume_model::canonicalize_json_value_v1(bad).unwrap();
        fs::write(&owner_path, &wire).unwrap();
        let observation = inspect();
        assert_eq!(observation.state, State::Unknown);
        assert_eq!(observation.facts().cleanup_safety, Safety::Unresolved);
        let fresh = TextPublicationDiscardEffectV1 {
            footprint: footprint.clone(),
            observed_binding: observation.facts().observed_binding.clone(),
        };
        let guard = CanonicalRootGuard::acquire(root, root_identity).unwrap();
        assert!(discard_physical_text(&guard, root, &fresh, &request).is_err());
        assert_eq!(fs::read(&owner_path).unwrap(), wire);
    };
    assert_eq!(inspect().state, State::Stage);
    for (parent, name, replacement) in [
        ("/before", "content", None),
        ("/before", "stamp", Some(json!("incomplete"))),
        ("/before/stamp", "mode", None),
        ("/before/stamp", "owner", Some(json!(4294967296_u64))),
        ("/before/stamp", "modified", Some(json!([1, false]))),
        ("/before/content", "sha256", Some(json!("wrong digest"))),
        ("/before/content", "byte_length", Some(json!(0))),
        ("/before/content", "extra", Some(json!(true))),
        ("/after", "nul_free", Some(json!("true"))),
        ("/after", "byte_length", None),
        ("", "metadata_sha256", Some(json!("wrong digest"))),
    ] {
        let mut bad = owner.clone();
        let fields = bad.pointer_mut(parent).unwrap().as_object_mut().unwrap();
        if let Some(new) = replacement {
            fields.insert(name.to_owned(), new);
        } else {
            fields.remove(name).unwrap();
        }
        forbid(&bad);
        assert_eq!(fs::read(&result_path).unwrap(), b"durable result");
        assert_eq!(fs::read(root.join(target)).unwrap(), b"regular before");
    }
    fs::write(&owner_path, &original).unwrap();
    assert_eq!(inspect().state, State::Stage);
    fs::write(root.join(target), b"third").unwrap();
    assert_eq!(inspect().state, State::Third);
    fs::rename(&result_path, root.join(target)).unwrap();
    assert_eq!(inspect().state, State::After);
    let mut bad = owner.clone();
    bad["before"].as_object_mut().unwrap().remove("content");
    forbid(&bad);
    assert_eq!(fs::read(root.join(target)).unwrap(), b"durable result");
    fs::write(&owner_path, original).unwrap();
    assert_eq!(inspect().state, State::After);
}

fn publication_fixture(
    owner: keelume_model::materials::TextPublicationOwnerV1,
    root_identity: keelume_model::workspace::FileIdentity,
    operation: char,
    target: &str,
    reservation: &str,
    text: &str,
) -> (
    keelume_model::materials::TextPublicationFootprintV1,
    Vec<u8>,
) {
    let operation_id =
        keelume_model::Sha256Digest::new(format!("sha256:{}", operation.to_string().repeat(64)))
            .unwrap();
    let original = keelume_model::canonicalize_json_value_v1(&serde_json::json!({
        "protocol": "keelume/1", "schema_version": 1, "operation_id": operation_id,
        "host": "codex", "path": target, "text": text,
    }))
    .unwrap();
    (
        keelume_model::materials::TextPublicationFootprintV1 {
            owner,
            root_identity,
            operation_id,
            request_digest: publication_digest(&original),
            target: keelume_model::RepoRelativePath::new(target).unwrap(),
            reservation: keelume_model::RepoRelativePath::new(reservation).unwrap(),
            root_volume_uuid: None,
            legacy_reservation: None,
        },
        original,
    )
}
fn prepare_physical_text<'a>(
    guard: &'a keelume_store::lock::CanonicalRootGuard,
    root: &Path,
    footprint: &keelume_model::materials::TextPublicationFootprintV1,
    request: &[u8],
    result: &[u8],
) -> keelume_store::text_publication::PreparedTextPublication<'a> {
    let observed =
        keelume_store::text_publication::observe_text_publication(guard, root, footprint).unwrap();
    prepare_observed_physical_text(footprint, request, result, observed)
}

fn prepare_observed_physical_text<'a>(
    footprint: &keelume_model::materials::TextPublicationFootprintV1,
    request: &[u8],
    result: &[u8],
    observed: keelume_store::text_publication::ObservedTextPublication<'a>,
) -> keelume_store::text_publication::PreparedTextPublication<'a> {
    try_observed_physical_text(footprint, request, result, observed).unwrap()
}

fn try_observed_physical_text<'a>(
    footprint: &keelume_model::materials::TextPublicationFootprintV1,
    request: &[u8],
    result: &[u8],
    observed: keelume_store::text_publication::ObservedTextPublication<'a>,
) -> Result<
    keelume_store::text_publication::PreparedTextPublication<'a>,
    keelume_store::text_publication::TextPublicationError,
> {
    let effect = observed_text_effect(footprint, result, &observed);
    keelume_store::text_publication::prepare_text_publication(effect, request, result, observed)
}

fn observed_text_effect(
    footprint: &keelume_model::materials::TextPublicationFootprintV1,
    result: &[u8],
    observed: &keelume_store::text_publication::ObservedTextPublication<'_>,
) -> keelume_model::materials::TextPublicationEffectV1 {
    use keelume_model::{materials::TextPublicationEffectV1, workspace::TextContentFactsV1};
    TextPublicationEffectV1 {
        footprint: footprint.clone(),
        expected_target: observed.facts().target.state.clone(),
        result: TextContentFactsV1 {
            sha256: publication_digest(result),
            byte_length: result.len() as u64,
            utf8: true,
            nul_free: true,
        },
        create_missing_directories: observed.facts().missing_directories.clone(),
    }
}

#[test]
fn denied_text_mkdir_preserves_prior_effect_and_competing_reservation_observations() {
    use keelume_model::materials::TextPublicationOwnerV1;
    use keelume_store::{
        lock::CanonicalRootGuard,
        text_publication::{
            TextPublicationStageV1 as Stage, TextPublicationStateV1 as State,
            observe_text_publication,
        },
    };
    use std::os::unix::fs::PermissionsExt;
    if unsafe { libc::geteuid() } == 0 {
        return; // Root bypasses these deliberately denied mode bits.
    }
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let id = publication_identity(&root);
    let work = root.join(".keelume/materials/work");
    let operations = root.join(".keelume/materials/operations");
    fs::create_dir_all(&work).unwrap();
    fs::create_dir_all(&operations).unwrap();
    let guard = CanonicalRootGuard::acquire(&root, id).unwrap();
    let reservation = ".keelume/materials/operations/text-fixture";
    let attempt = |target| {
        let (footprint, request) = publication_fixture(
            TextPublicationOwnerV1::Materials,
            id,
            'a',
            target,
            reservation,
            "value",
        );
        let observed = observe_text_publication(&guard, &root, &footprint).unwrap();
        let err = try_observed_physical_text(&footprint, &request, b"value", observed)
            .err()
            .unwrap();
        (err.stage, err.state)
    };
    let mode =
        |path: &Path, bits| fs::set_permissions(path, fs::Permissions::from_mode(bits)).unwrap();
    mode(&operations, 0o555);
    assert_eq!(
        attempt(".keelume/materials/work/a"),
        (Stage::CreateReservation, State::Before)
    );
    assert_eq!(
        attempt(".keelume/materials/work/new/a"),
        (Stage::CreateReservation, State::Unknown)
    );
    assert!(work.join("new").is_dir());
    mode(&work, 0o555);
    assert_eq!(
        attempt(".keelume/materials/work/first/a"),
        (Stage::CreateDirectories, State::Before)
    );
    assert!(!work.join("first").exists());
    mode(&operations, 0o755);
    fs::create_dir(root.join(reservation)).unwrap();
    assert_eq!(
        attempt(".keelume/materials/work/first/a"),
        (Stage::CreateDirectories, State::Unknown)
    );
    assert_eq!(
        attempt(".keelume/materials/work/a"),
        (Stage::CreateReservation, State::Unknown)
    );
    assert!(root.join(reservation).is_dir());
    mode(&work, 0o755);
}

fn set_publication_xattr(path: &Path, bytes: &[u8]) {
    use std::os::fd::AsRawFd;
    let file = fs::File::open(path).unwrap();
    let name = c"user.keelume-physical-fixture";
    #[cfg(target_os = "macos")]
    let result = unsafe {
        libc::fsetxattr(
            file.as_raw_fd(),
            name.as_ptr(),
            bytes.as_ptr().cast(),
            bytes.len(),
            0,
            0,
        )
    };
    #[cfg(target_os = "linux")]
    let result = unsafe {
        libc::fsetxattr(
            file.as_raw_fd(),
            name.as_ptr(),
            bytes.as_ptr().cast(),
            bytes.len(),
            0,
        )
    };
    assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
}
fn get_publication_xattr(path: &Path) -> Vec<u8> {
    use std::os::fd::AsRawFd;
    let file = fs::File::open(path).unwrap();
    let mut bytes = vec![0; 128];
    #[cfg(target_os = "macos")]
    let size = unsafe {
        libc::fgetxattr(
            file.as_raw_fd(),
            c"user.keelume-physical-fixture".as_ptr(),
            bytes.as_mut_ptr().cast(),
            bytes.len(),
            0,
            0,
        )
    };
    #[cfg(target_os = "linux")]
    let size = unsafe {
        libc::fgetxattr(
            file.as_raw_fd(),
            c"user.keelume-physical-fixture".as_ptr(),
            bytes.as_mut_ptr().cast(),
            bytes.len(),
        )
    };
    assert!(size >= 0, "{}", std::io::Error::last_os_error());
    bytes.truncate(size as usize);
    bytes
}
#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn acl_get_fd_np(fd: libc::c_int, kind: libc::c_int) -> *mut libc::c_void;
    fn acl_free(acl: *mut libc::c_void) -> libc::c_int;
    fn acl_size(acl: *mut libc::c_void) -> libc::ssize_t;
    fn acl_copy_ext(
        buffer: *mut libc::c_void,
        acl: *mut libc::c_void,
        size: libc::ssize_t,
    ) -> libc::ssize_t;
    fn acl_get_entry(
        acl: *mut libc::c_void,
        entry: libc::c_int,
        result: *mut *mut libc::c_void,
    ) -> libc::c_int;
}
#[cfg(target_os = "macos")]
fn publication_acl_bytes(path: &Path) -> Vec<u8> {
    use std::os::fd::AsRawFd;
    let file = fs::File::open(path).unwrap();
    let acl = unsafe { acl_get_fd_np(file.as_raw_fd(), 0x100) };
    assert!(!acl.is_null());
    let size = unsafe { acl_size(acl) };
    assert!(size > 0);
    let mut bytes = vec![0_u8; size as usize];
    let copied = unsafe { acl_copy_ext(bytes.as_mut_ptr().cast(), acl, size) };
    unsafe {
        acl_free(acl);
    }
    assert!(copied >= 0 && copied <= size);
    bytes.truncate(copied as usize);
    bytes
}
#[cfg(target_os = "macos")]
fn assert_private_acl_fixture(path: &Path) {
    use std::os::fd::AsRawFd;
    let file = fs::File::open(path).unwrap();
    let acl = unsafe { acl_get_fd_np(file.as_raw_fd(), 0x100) };
    if acl.is_null() {
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ENOENT)
        );
        return;
    }
    let mut entry = std::ptr::null_mut();
    let result = unsafe { acl_get_entry(acl, 0, &mut entry) };
    let error = std::io::Error::last_os_error();
    unsafe {
        acl_free(acl);
    }
    assert_eq!(result, -1);
    assert_eq!(error.raw_os_error(), Some(libc::EINVAL));
}
#[cfg(target_os = "linux")]
fn publication_acl_bytes(path: &Path) -> Vec<u8> {
    // This family executes opaque xattr/mode preservation on Linux. The Darwin
    // ACL positive above remains a platform-specific observation.
    let _ = path;
    Vec::new()
}
#[cfg(target_os = "linux")]
fn assert_private_acl_fixture(path: &Path) {
    use std::os::unix::fs::MetadataExt;
    assert_eq!(fs::metadata(path).unwrap().mode() & 0o7777, 0o700);
}

fn discard_physical_text(
    guard: &keelume_store::lock::CanonicalRootGuard,
    root: &Path,
    effect: &keelume_model::materials::TextPublicationDiscardEffectV1,
    request: &[u8],
) -> Result<
    keelume_store::text_publication::TextPublicationDiscardOutcomeV1,
    keelume_store::text_publication::TextPublicationError,
> {
    let observed = keelume_store::text_publication::inspect_text_publication_with_guard(
        guard,
        root,
        &effect.footprint,
        request,
    )
    .unwrap();
    keelume_store::text_publication::discard_observed_text_publication(effect, observed)
}

fn workspace_move_metadata_and_partial_parents() {
    use keelume_model::{
        materials::TextPublicationOwnerV1,
        workspace::{TextTargetStateV1, WorkspaceFileEffectV1},
    };
    use keelume_store::{
        fsops::prepare_workspace_file_effect,
        lock::ImplementationRootGuard,
        text_publication::{
            TextPublicationStageV1 as Stage, TextPublicationStateV1 as State,
            inspect_workspace_path, observe_workspace_text,
        },
    };
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let root_identity = publication_identity(&root);
    fs::create_dir(root.join("src")).unwrap();
    let source_path = root.join("src/source.txt");
    fs::write(&source_path, b"move bytes\n").unwrap();
    fs::set_permissions(&source_path, fs::Permissions::from_mode(0o640)).unwrap();
    set_publication_xattr(&source_path, b"move opaque metadata\0bytes");
    #[cfg(target_os = "macos")]
    {
        let output = std::process::Command::new("/bin/chmod")
            .args(["+a", "everyone allow read"])
            .arg(&source_path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let before = fs::metadata(&source_path).unwrap();
    let before_acl = publication_acl_bytes(&source_path);
    let owner = TextPublicationOwnerV1::WorkspaceEdit {
        generation_id: keelume_model::GenerationId::new(format!("sha256:{}", "1".repeat(64)))
            .unwrap(),
    };
    let footprint = |path: &str, reservation: &str, operation| {
        publication_fixture(
            owner.clone(),
            root_identity,
            operation,
            path,
            reservation,
            "",
        )
        .0
    };
    let source = footprint("src/source.txt", "src/.keelume-text-move-source", 'a');
    let destination = footprint(
        "nested/deep/moved.txt",
        "nested/deep/.keelume-text-move-destination",
        'b',
    );
    let guard = ImplementationRootGuard::acquire(&root, root_identity).unwrap();
    let observe = |footprint| observe_workspace_text(&guard, footprint).unwrap();
    let make_effect =
        |source: &keelume_store::text_publication::ObservedTextPublication<'_>,
         destination: &keelume_store::text_publication::ObservedTextPublication<'_>| {
            WorkspaceFileEffectV1::Move {
                expected_source: source.facts().target.clone(),
                expected_destination: destination.facts().target.clone(),
                create_missing_directories: destination.facts().missing_directories.clone(),
            }
        };
    let from = observe(&source);
    let to = observe(&destination);
    let mut forged = make_effect(&from, &to);
    if let WorkspaceFileEffectV1::Move {
        create_missing_directories,
        ..
    } = &mut forged
    {
        create_missing_directories.push(keelume_model::RepoRelativePath::new("unrelated").unwrap());
    }
    let error = match prepare_workspace_file_effect(forged, from, Some(to)) {
        Err(error) => error,
        Ok(_) => panic!("unrelated directory effect was accepted"),
    };
    assert_eq!(error.stage, Stage::ValidateEffect);
    assert_eq!(error.state, State::Before);
    assert!(!root.join("nested").exists());
    assert!(!root.join("unrelated").exists());
    assert_eq!(fs::read(&source_path).unwrap(), b"move bytes\n");

    let from = observe(&source);
    let to = observe(&destination);
    let checked = keelume_store::fsops::validate_workspace_file_effect(
        make_effect(&from, &to),
        from,
        Some(to),
    )
    .unwrap();
    assert!(checked.needs_directories());
    assert!(!root.join("nested").exists());
    assert_eq!(fs::read(&source_path).unwrap(), b"move bytes\n");
    let prepared = keelume_store::fsops::stage_workspace_file_effect(checked).unwrap();
    assert!(prepared.has_created_directories());
    assert!(root.join("nested/deep").is_dir());
    assert!(source_path.is_file());
    assert!(!root.join(destination.target.as_str()).exists());
    let outcome = prepared.publish().unwrap();
    assert_eq!(outcome.state, State::After);
    assert_eq!(outcome.source.state, TextTargetStateV1::Absent);
    let moved = root.join(destination.target.as_str());
    let after = fs::metadata(&moved).unwrap();
    assert_eq!(
        (
            after.dev(),
            after.ino(),
            after.mode(),
            after.uid(),
            after.gid()
        ),
        (
            before.dev(),
            before.ino(),
            before.mode(),
            before.uid(),
            before.gid()
        )
    );
    assert_eq!(fs::read(&moved).unwrap(), b"move bytes\n");
    assert_eq!(publication_acl_bytes(&moved), before_acl);
    assert_eq!(
        get_publication_xattr(&moved),
        b"move opaque metadata\0bytes"
    );
    assert!(!root.join(source.reservation.as_str()).exists());
    assert!(!root.join(destination.reservation.as_str()).exists());
    // Losing the reply does not erase the actual operand state or create a receipt.
    drop(outcome);
    assert_eq!(
        inspect_workspace_path(&guard, &source.target)
            .unwrap()
            .state,
        TextTargetStateV1::Absent
    );
    assert!(
        matches!(inspect_workspace_path(&guard, &destination.target).unwrap().state,
        TextTargetStateV1::Regular { stamp, content }
        if stamp.identity.inode == before.ino() && content.sha256 == publication_digest(b"move bytes\n"))
    );

    let source = footprint("src/partial.txt", "src/.keelume-text-partial-source", 'c');
    let destination = footprint(
        "pending/inner/target.txt",
        "pending/inner/.keelume-text-partial-destination",
        'd',
    );
    fs::write(root.join(source.target.as_str()), b"before interruption\n").unwrap();
    let from = observe(&source);
    let to = observe(&destination);
    let prepared = prepare_workspace_file_effect(make_effect(&from, &to), from, Some(to)).unwrap();
    assert!(prepared.has_created_directories());
    fs::write(root.join(source.target.as_str()), b"third value\n").unwrap();
    let error = prepared.publish().unwrap_err();
    assert_eq!(error.stage, Stage::Revalidate);
    assert_eq!(error.state, State::Unknown);
    assert!(root.join("pending/inner").is_dir());
    assert!(!root.join(destination.target.as_str()).exists());
    assert!(
        matches!(inspect_workspace_path(&guard, &source.target).unwrap().state,
        TextTargetStateV1::Regular { content, .. } if content.sha256 == publication_digest(b"third value\n"))
    );
    assert_eq!(
        inspect_workspace_path(&guard, &destination.target)
            .unwrap()
            .state,
        TextTargetStateV1::Absent
    );
    assert!(!root.join(source.reservation.as_str()).exists());
    assert!(!root.join(destination.reservation.as_str()).exists());
}
