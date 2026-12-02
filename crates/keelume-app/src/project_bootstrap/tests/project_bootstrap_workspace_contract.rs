use super::test_support as support;

use keelume_engine::ProjectBootstrapErrorCodeV1;
use keelume_git::{GitAuthorityErrorCode, ProjectLocator, WorkspaceAuthority, WorkspaceRequest};
use keelume_model::ProjectId;

#[test]
fn only_an_explicit_committed_worktree_root_can_bootstrap() {
    let valid = support::RepositoryFixture::new("P");
    valid
        .execute(
            support::project("P", "Project P"),
            "# Project P",
            support::actor("valid-root"),
            1,
        )
        .unwrap();
    assert!(valid.root.path().join(".keelume/project.md").is_file());

    // Reuse this genuine genesis to qualify a saved split-root prerequisite.
    // The complete Start/Submit/Evidence journey has its own public witness.
    use std::os::unix::fs::PermissionsExt;
    let canonical = valid.root.path();
    support::git(canonical, &["add", "--", ".keelume"]);
    support::git(canonical, &["commit", "-qm", "save genuine genesis"]);
    let base = support::head(canonical);
    let implementation = tempfile::tempdir().unwrap();
    support::git(
        canonical,
        &[
            "worktree",
            "add",
            "--detach",
            implementation.path().to_str().unwrap(),
            "HEAD",
        ],
    );
    let roots = crate::OpenRequest {
        canonical_root: canonical.to_owned(),
        implementation_root: implementation.path().to_owned(),
    };
    let (store, source) = keelume_store::Store::open_current_v2(
        keelume_store::StoreRoot::new(canonical.to_owned()),
        &crate::read_view::acquisition::current_profile(),
    )
    .unwrap();
    let generation = store.generation_id().clone();
    let observe = || {
        crate::attempt::acquire_saved_generation_baseline(roots.clone(), &generation, base.clone())
    };
    let saved = observe().unwrap();
    let project = keelume_model::RepoRelativePath::new(".keelume/project.md").unwrap();
    let canonical_project = canonical.join(project.as_str());
    let copy = implementation.path().join(project.as_str());
    let original = std::fs::read(&canonical_project).unwrap();
    let permissions = std::fs::metadata(&canonical_project).unwrap().permissions();
    std::fs::write(&copy, b"changed implementation copy\n").unwrap();
    std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(observe().unwrap(), saved);
    assert_eq!(std::fs::read(&canonical_project).unwrap(), original);
    assert_eq!(saved.paths[&project].live.as_ref().unwrap().mode, 0o100644);

    let authority = WorkspaceAuthority::bind(WorkspaceRequest {
        locator: ProjectLocator {
            project_id: ProjectId::new("P").unwrap(),
            canonical_root: canonical.to_owned(),
        },
        implementation_root: implementation.path().to_owned(),
        base_commit: base.clone(),
    })
    .unwrap();
    let view = crate::project_bootstrap::read::qualify(&store, source).unwrap();
    let policy = keelume_model::WorksetPolicyV1 {
        version: keelume_model::ModelSchemaVersion::V1,
        profile: keelume_model::WorksetProfileV1::None,
        effective_rules: vec![],
        canonical_projection: Some(keelume_model::CanonicalProjectionV1::VerifiedAuthorityV1),
    };
    let attempt = keelume_model::AttemptId::new("SPLIT-OBSERVATION").unwrap();
    let (workset, _) = crate::attempt::git_probe::observe_current_workset(
        &store,
        &view.source,
        view.initialized().unwrap(),
        &authority,
        &attempt,
        &base,
        &[&policy],
    )
    .unwrap();
    assert!(
        workset
            .workset_with_policy(&attempt, None, Some(&policy), authority.binding())
            .unwrap()
            .tracked_changes()
            .contains(&project)
    );
    let projection = workset
        .project_delivery_paths(
            &attempt,
            Some(&policy),
            authority.binding(),
            &base,
            std::slice::from_ref(&project),
        )
        .unwrap()
        .unwrap();
    assert_eq!(projection.delivery_paths(), vec![project.clone()]);
    assert_eq!(
        keelume_engine::attempt::workspace::classify_canonical_path(
            &saved.source,
            authority.binding(),
            &project,
            saved.paths.get(&project),
        ),
        keelume_engine::attempt::workspace::AttemptCanonicalDispositionV1::SourceMismatch
    );

    // The saved implementation index must still carry its own closure.
    support::git(
        implementation.path(),
        &["update-index", "--force-remove", "--", project.as_str()],
    );
    assert_eq!(
        observe().unwrap_err().detail(),
        "upstream_authority:null:generation_baseline_not_saved"
    );
    std::fs::write(&copy, &original).unwrap();
    std::fs::set_permissions(&copy, permissions.clone()).unwrap();
    support::git(implementation.path(), &["add", "--", project.as_str()]);
    std::fs::set_permissions(
        &canonical_project,
        std::fs::Permissions::from_mode(permissions.mode() | 0o111),
    )
    .unwrap();
    assert_eq!(
        observe().unwrap_err().detail(),
        "upstream_authority:null:generation_baseline_not_saved"
    );
    std::fs::set_permissions(&canonical_project, permissions).unwrap();
    assert_eq!(observe().unwrap(), saved);

    let child_repo = tempfile::tempdir().unwrap();
    support::init_repository(child_repo.path());
    let child = child_repo.path().join("child");
    std::fs::create_dir(&child).unwrap();
    let error = WorkspaceAuthority::bind(WorkspaceRequest {
        locator: ProjectLocator {
            project_id: ProjectId::new("CHILD").unwrap(),
            canonical_root: child.clone(),
        },
        implementation_root: child.clone(),
        base_commit: support::head(child_repo.path()),
    })
    .unwrap_err();
    assert_eq!(error.code, GitAuthorityErrorCode::NotWorktreeRoot);
    assert!(!child.join(".keelume").exists());
    assert!(!child_repo.path().join(".keelume").exists());

    let unborn = tempfile::tempdir().unwrap();
    support::git(unborn.path(), &["init", "-q"]);
    let fake_base = keelume_model::GitCommitId::new("0".repeat(40)).unwrap();
    let error = WorkspaceAuthority::bind(WorkspaceRequest {
        locator: ProjectLocator {
            project_id: ProjectId::new("UNBORN").unwrap(),
            canonical_root: unborn.path().to_owned(),
        },
        implementation_root: unborn.path().to_owned(),
        base_commit: fake_base,
    })
    .unwrap_err();
    assert_eq!(error.code, GitAuthorityErrorCode::UnbornHead);
    assert!(!unborn.path().join(".keelume").exists());
}

#[test]
fn bound_head_change_fails_before_store_mutation() {
    let fixture = support::RepositoryFixture::new("P");
    support::git(
        fixture.root.path(),
        &["commit", "--allow-empty", "-q", "-m", "head changed"],
    );
    let error = fixture
        .execute(
            support::project("P", "Project P"),
            "# Project P",
            support::actor("stale-head"),
            2,
        )
        .unwrap_err();
    assert_eq!(
        error.code(),
        ProjectBootstrapErrorCodeV1::GitAuthority.as_str()
    );
    assert!(error.detail().starts_with("head_changed:"));
    assert_eq!(error.cause().unwrap().code(), "head_changed");
    assert!(!fixture.root.path().join(".keelume").exists());
}

#[test]
fn bound_head_target_disappearance_fails_before_store_mutation() {
    let mut fixture = support::RepositoryFixture::new("P");
    let root = fixture.root.path();
    let base = support::head(root);
    support::git(root, &["update-ref", "refs/heads/main", base.as_str()]);
    support::git(root, &["update-ref", "refs/heads/missing", base.as_str()]);
    support::git(
        root,
        &["symbolic-ref", "refs/heads/HEAD", "refs/heads/main"],
    );
    support::git(root, &["symbolic-ref", "HEAD", "refs/heads/missing"]);
    fixture.authority = support::bind(root, "P");
    assert!(matches!(
        &fixture.authority.binding().head,
        keelume_model::GitHead::Branch { name, commit }
            if name.as_str() == "missing" && commit == &base
    ));
    support::git(root, &["update-ref", "-d", "refs/heads/missing"]);
    let before = support::authority_tree(root);
    let error = fixture
        .execute(
            support::project("P", "Project P"),
            "# Project P",
            support::actor("missing-head-target"),
            3,
        )
        .unwrap_err();
    assert_eq!(
        error.code(),
        ProjectBootstrapErrorCodeV1::GitAuthority.as_str()
    );
    let cause = error.cause().unwrap();
    assert_eq!(cause.code(), "unborn_head");
    assert_eq!(
        cause.object()["path"],
        serde_json::json!(root.canonicalize().unwrap())
    );
    assert!(error.committed_response().is_none());
    assert!(!root.join(".keelume").exists());
    assert_eq!(support::authority_tree(root), before);
}

#[test]
fn current_store_tail_and_rollover_use_the_same_git_classifier_without_owner_admission() {
    use keelume_engine::attempt::workspace::AttemptCanonicalContentV2;
    use keelume_engine::attempt::workspace::{
        AttemptCanonicalDispositionV1 as D, classify_canonical_path,
        validate_saved_generation_baseline,
    };
    use keelume_model::canonical::CanonicalPayload;
    use keelume_model::current::{
        BeforeRoots, CurrentEventPayload, OwnerDelta, profile::CurrentOwner,
    };
    use keelume_model::{CanonicalSegmentedContentV1 as C, RepoRelativePath, ValidatedText};
    use keelume_store::{Store, StoreRoot, ledger::EventDraft};
    use std::fs;

    let fixture = support::RepositoryFixture::new("P");
    fixture
        .execute(
            support::project("P", "Project P"),
            "# P",
            support::actor("current-git"),
            100,
        )
        .unwrap();
    support::git(
        fixture.root.path(),
        &[
            "add",
            "-f",
            ".keelume/project.md",
            ".keelume/segments-v1",
            ".keelume/current-v3",
            ".keelume/content-v1",
        ],
    );
    support::git(
        fixture.root.path(),
        &["commit", "-q", "-m", "save real current genesis"],
    );
    let authority = support::bind(fixture.root.path(), "P");
    let base = support::head(fixture.root.path());
    let (store, initial) = Store::open_current_v2(
        StoreRoot::new(fixture.root.path().to_owned()),
        &crate::read_view::acquisition::current_profile(),
    )
    .unwrap();
    let owners = initial.owner_states().to_vec();
    let roots = initial.roots().to_vec();
    // The later synthetic physical event leaves these real genesis owners
    // unchanged; it does not establish a second legal Bootstrap transition.
    let qualified = crate::project_bootstrap::read::qualify(&store, initial.clone()).unwrap();
    assert_eq!(
        owners.iter().map(|state| state.owner).collect::<Vec<_>>(),
        vec![
            CurrentOwner::Bootstrap,
            CurrentOwner::Planning,
            CurrentOwner::Review,
            CurrentOwner::WorkPackage,
            CurrentOwner::Attempt,
            CurrentOwner::Finding,
            CurrentOwner::Evidence,
            CurrentOwner::Release,
        ]
    );
    let old_pointer =
        fs::read(fixture.root.path().join(".keelume/current-v3/pointer.json")).unwrap();
    let mut lease = store
        .acquire_current_writer_v2(&crate::read_view::acquisition::current_profile())
        .unwrap();

    // Real Store physical append only. This is deliberately not a second legal
    // Bootstrap operation; its separate synthetic route cannot pass that owner.
    let payload = CurrentEventPayload {
        payload_version: 3,
        profile: crate::read_view::acquisition::current_profile(),
        operation_address: support::operation_address(store.generation_id(), 101),
        route: ValidatedText::new("fixture.current_tail").unwrap(),
        request_fingerprint: support::operation(101),
        before_roots: BeforeRoots::Initialized(roots.clone()),
        after_roots: roots,
        deltas: vec![OwnerDelta {
            owner: CurrentOwner::Bootstrap,
            delta_version: 3,
            payload: owners[0].payload.clone(),
        }],
        first_result: CanonicalPayload::new(
            keelume_model::canonicalize_json_value_v1(
                &serde_json::json!({"physical_only":true,"padding":"x".repeat(4*1024*1024)}),
            )
            .unwrap(),
        )
        .unwrap(),
    };
    let draft = EventDraft {
        protocol: keelume_model::NG_PROTOCOL.into(),
        generation_id: store.generation_id().clone(),
        operation_id: support::operation(101),
        actor: support::actor("physical-tail"),
        action: ValidatedText::new("fixture.current_tail").unwrap(),
        subjects: vec![],
        artifacts: vec![store.project_artifact().reference.clone()],
        payload: payload.to_payload().unwrap(),
    };
    let (event, is_new, locator) = store
        .append_current_v2(&mut lease, &initial, draft, None)
        .unwrap()
        .into_parts();
    assert!(is_new);
    locator.unwrap();
    assert_eq!(event.event().sequence, 2);
    let observe = |authority: &WorkspaceAuthority, base: &keelume_model::GitCommitId| {
        let source = store
            .acquire_current_v2(&crate::read_view::acquisition::current_profile())
            .unwrap();
        let universe = authority
            .scan_path_universe(keelume_git::RevalidationMode::PinnedHead)
            .unwrap();
        crate::attempt::git_probe::observe_current_canonical_content(
            &store,
            &source,
            qualified.initialized().unwrap(),
            authority,
            &universe,
            base,
            &[],
        )
    };
    let before_rollover = observe(&authority, &base).unwrap();
    validate_saved_generation_baseline(
        store.generation_id(),
        authority.binding(),
        &before_rollover,
    )
    .unwrap();
    let ledger = RepoRelativePath::new(format!(
        ".keelume/segments-v1/{:020}.jsonl",
        initial.active_segment_ordinal()
    ))
    .unwrap();
    assert_eq!(
        classify_canonical_path(
            &before_rollover.source,
            authority.binding(),
            &ledger,
            before_rollover.paths.get(&ledger)
        ),
        D::SegmentPrefix
    );
    {
        // Keep the real live body available while removing or corrupting its
        // indexed version. A checked live payload cannot supply index membership.
        let index_path = authority.implementation_git_dir().join("index");
        let index_before = fs::read(&index_path).unwrap();
        support::git(
            fixture.root.path(),
            &["add", "-f", ".keelume/segments-v1", ".keelume/content-v1"],
        );
        let complete = observe(&authority, &base).unwrap();
        let Some(AttemptCanonicalContentV2::Segmented(C::SegmentPrefix { prefix })) = complete
            .paths[&ledger]
            .index
            .as_ref()
            .unwrap()
            .content
            .as_ref()
        else {
            panic!("index must first contain the complete physical tail");
        };
        assert_eq!(prefix.through.sequence, event.event().sequence);
        let envelope =
            keelume_model::current::CurrentEventEnvelopeV1::from_payload(&event.event().payload)
                .unwrap();
        let chunk = Store::content_chunk_relative_path_v1(&envelope.body, 0).unwrap();
        let chunk_path = fixture.root.path().join(chunk.as_str());
        let original = fs::read(&chunk_path).unwrap();
        let mut corrupt = original.clone();
        corrupt[0] ^= 1;
        for corrupt_index in [true, false] {
            if corrupt_index {
                fs::write(&chunk_path, &corrupt).unwrap();
                support::git(fixture.root.path(), &["add", "-f", "--", chunk.as_str()]);
                fs::write(&chunk_path, &original).unwrap();
            } else {
                support::git(
                    fixture.root.path(),
                    &["update-index", "--force-remove", "--", chunk.as_str()],
                );
            }
            let incomplete = observe(&authority, &base).unwrap();
            let actual = &incomplete.paths[&ledger];
            let expected = &complete.paths[&ledger];
            assert!(
                actual.index.as_ref().unwrap().content.is_none(),
                "missing or same-length corrupt body must not claim index membership"
            );
            assert_eq!(actual.base, expected.base);
            assert_eq!(actual.head, expected.head);
            assert_eq!(actual.live, expected.live);
        }
        fs::write(index_path, index_before).unwrap();
    }
    let roots = crate::OpenRequest {
        canonical_root: fixture.root.path().to_owned(),
        implementation_root: fixture.root.path().to_owned(),
    };
    // The synthetic route is still in the current tail, so public owner
    // qualification must reject it before Git baseline observation.
    let error = crate::attempt::acquire_saved_generation_baseline(
        roots.clone(),
        store.generation_id(),
        base.clone(),
    )
    .unwrap_err();
    assert_eq!(error.code(), "recovery_required");
    assert_eq!(error.detail(), "current tail contains an undelivered route");
    let source = store
        .acquire_current_v2(&crate::read_view::acquisition::current_profile())
        .unwrap();
    assert!(source.rollover_due());
    assert!(
        store
            .rollover_current_v2(
                &lease,
                &source,
                &owners,
                std::slice::from_ref(&store.project_artifact().reference)
            )
            .unwrap()
    );
    let after_rollover = observe(&authority, &base).unwrap();
    validate_saved_generation_baseline(store.generation_id(), authority.binding(), &after_rollover)
        .unwrap();
    let pointer = RepoRelativePath::new(".keelume/current-v3/pointer.json").unwrap();
    assert_eq!(
        classify_canonical_path(
            &after_rollover.source,
            authority.binding(),
            &pointer,
            after_rollover.paths.get(&pointer)
        ),
        D::CurrentPointer
    );
    let AttemptCanonicalContentV2::Segmented(C::CurrentPointer {
        current, previous, ..
    }) = after_rollover.paths[&pointer]
        .live
        .as_ref()
        .unwrap()
        .content
        .as_ref()
        .unwrap()
    else {
        panic!("named current pointer required")
    };
    assert_eq!(current.cut.sequence, 2);
    assert_eq!(previous.as_ref().unwrap().cut.sequence, 1);
    let selected_base = current.path.clone();
    assert_eq!(
        classify_canonical_path(
            &after_rollover.source,
            authority.binding(),
            &selected_base,
            after_rollover.paths.get(&selected_base)
        ),
        D::CurrentBase
    );
    // An indexed pointer cannot claim membership from a base that only exists live.
    support::git(fixture.root.path(), &["add", "-f", pointer.as_str()]);
    let incomplete = observe(&authority, &base).unwrap();
    assert!(
        validate_saved_generation_baseline(store.generation_id(), authority.binding(), &incomplete)
            .is_err()
    );
    support::git(
        fixture.root.path(),
        &[
            "add",
            "-f",
            ".keelume/segments-v1",
            ".keelume/current-v3",
            ".keelume/content-v1",
        ],
    );
    let staged = observe(&authority, &base).unwrap();
    validate_saved_generation_baseline(store.generation_id(), authority.binding(), &staged)
        .unwrap();

    let orphan = RepoRelativePath::new(".keelume/current-v3/unreferenced.json").unwrap();
    fs::write(
        fixture.root.path().join(orphan.as_str()),
        b"not authoritative",
    )
    .unwrap();
    let observed = observe(&authority, &base).unwrap();
    assert_eq!(
        classify_canonical_path(
            &observed.source,
            authority.binding(),
            &orphan,
            observed.paths.get(&orphan)
        ),
        D::MissingFacts
    );
    support::git(
        fixture.root.path(),
        &["commit", "-q", "-m", "save physical append and rollover"],
    );
    let advanced = support::bind(fixture.root.path(), "P");
    let advanced_base = support::head(fixture.root.path());
    let pointer_bytes = fs::read(fixture.root.path().join(pointer.as_str())).unwrap();
    fs::write(fixture.root.path().join(pointer.as_str()), &old_pointer).unwrap();
    let regression = observe(&advanced, &advanced_base).unwrap();
    assert_eq!(
        classify_canonical_path(
            &regression.source,
            advanced.binding(),
            &pointer,
            regression.paths.get(&pointer)
        ),
        D::CurrentRegression
    );
    fs::write(fixture.root.path().join(pointer.as_str()), &pointer_bytes).unwrap();

    let base_path = fixture.root.path().join(selected_base.as_str());
    let moved = fixture.root.path().join("current-base-copy");
    fs::rename(&base_path, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &base_path).unwrap();
    // Store can recover the old base+tail, but an unrepaired pointer cannot
    // establish the saved baseline and the symlink never becomes a projection.
    assert!(observe(&advanced, &advanced_base).is_err());
    fs::remove_file(&base_path).unwrap();
    fs::rename(&moved, &base_path).unwrap();

    drop(lease);
    let index_path = advanced.implementation_git_dir().join("index");
    let index_before = fs::read(&index_path).unwrap();
    // The physical rollover now supplies a checked current base with no tail.
    // This common prerequisite does not prove historical owner admission.
    let baseline = crate::attempt::acquire_saved_generation_baseline(
        roots,
        store.generation_id(),
        advanced_base,
    );
    assert_eq!(
        fs::read(&index_path).unwrap(),
        index_before,
        "saved baseline observation must not refresh index bytes"
    );
    assert_eq!(baseline.unwrap().source.sequence(), 2);
}
