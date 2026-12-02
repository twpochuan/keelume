use crate::attempt::service::AttemptService;
use crate::test_support::planning as planning_support;

use keelume_engine::{AttemptErrorCodeV1, AttemptObjectKeyV1};
use keelume_model::{RepoRelativePath, ValidatedText};
use std::fs;

#[test]
fn new_generation_canonical_projection_uses_real_store_git_and_app_observations() {
    use keelume_engine::attempt::workspace::AttemptCanonicalDispositionV1 as D;
    use keelume_model::canonical::{CanonicalJson, CanonicalPayload};
    use keelume_model::declaration::DeclarationPayload;
    use keelume_store::{artifact::ArtifactDraft, ledger::EventDraft};

    // Fixture::new builds only a genuine Project genesis. The generic Store
    // member below is not a Planning publication or an eligible Attempt.
    // Keep the original owner aggregate unchanged and unfulfilled.
    let mut fixture = planning_support::Fixture::new();
    let rebind = |root: &std::path::Path| {
        keelume_git::WorkspaceAuthority::bind(keelume_git::WorkspaceRequest {
            locator: keelume_git::ProjectLocator {
                project_id: planning_support::project_id(),
                canonical_root: root.to_owned(),
            },
            implementation_root: root.to_owned(),
            base_commit: planning_support::head(root),
        })
        .unwrap()
    };
    assert_eq!(
        fixture
            .store
            .acquire_read()
            .unwrap()
            .snapshot()
            .last_sequence,
        1
    );
    planning_support::git(&fixture.root, &["add", "-f", ".keelume/events.jsonl"]);
    for path in fixture.artifact_paths() {
        planning_support::git(&fixture.root, &["add", "-f", &path]);
    }
    planning_support::git(
        &fixture.root,
        &["commit", "-q", "-m", "save common projection genesis"],
    );
    let base = planning_support::head(&fixture.root);
    fixture.authority = rebind(&fixture.root);
    let original_ledger = fixture.ledger_bytes();
    let generation = fixture.store.generation_id().clone();
    let artifact = fixture
        .store
        .publish_and_append(
            &mut fixture.lease,
            ArtifactDraft {
                protocol: keelume_model::NG_PROTOCOL.to_owned(),
                generation_id: generation.clone(),
                work_package_candidate_publication: None,
                plan_candidate_publication: None,
                project_init: None,
                payload: DeclarationPayload::Survey(planning_support::survey(
                    "CANONICAL-COMMON",
                    1,
                    "Generic Store membership witness, not owner authority",
                    vec![],
                )),
                semantic_json: CanonicalJson::new(
                    br#"{"fixture":"canonical-projection-member"}"#.to_vec(),
                )
                .unwrap(),
                markdown_body: "# Generic Store member\n".into(),
            },
            EventDraft {
                protocol: keelume_model::NG_PROTOCOL.to_owned(),
                generation_id: generation,
                operation_id: keelume_model::Sha256Digest::new(format!(
                    "sha256:{:064x}",
                    997801_u64
                ))
                .unwrap(),
                actor: keelume_model::DeclaredRef::new("test/canonical-projection").unwrap(),
                action: ValidatedText::new("test_canonical_projection_member").unwrap(),
                subjects: vec![],
                artifacts: vec![],
                payload: CanonicalPayload::new(
                    br#"{"fixture":"canonical-projection-member"}"#.to_vec(),
                )
                .unwrap(),
            },
        )
        .unwrap()
        .0
        .artifact_ref()
        .clone();
    let source = fixture.store.acquire_read().unwrap();
    assert_eq!(source.snapshot().last_sequence, 2);
    assert!(source.snapshot().events[1].artifacts.contains(&artifact));
    assert!(fixture.ledger_bytes().starts_with(&original_ledger));

    let policy = keelume_model::WorksetPolicyV1::from_json_v1(
        br#"{"version":1,"profile":"none","effective_rules":[],"canonical_projection":"verified-authority-v1"}"#,
    )
    .unwrap();
    let id = keelume_model::AttemptId::new("CANONICAL-COMMON").unwrap();
    let observe = |authority: &keelume_git::WorkspaceAuthority,
                   source: &keelume_store::read::OwnedReadAcquisition| {
        super::git_probe::observe_workset_from_source(
            &fixture.store,
            authority,
            &id,
            Some(&policy),
            Some((source, &base)),
        )
    };
    let ledger = RepoRelativePath::new(".keelume/events.jsonl").unwrap();
    let artifact_path = RepoRelativePath::new(&artifact.path).unwrap();
    let product = RepoRelativePath::new("tracked.txt").unwrap();
    let (observations, _) = observe(&fixture.authority, &source).unwrap();
    assert!(observations.tracked_changes.contains(&ledger));
    let facts = observations.canonical.as_ref().unwrap();
    assert_eq!(
        keelume_engine::attempt::workspace::classify_canonical_path(
            &facts.source,
            fixture.authority.binding(),
            &ledger,
            facts.paths.get(&ledger),
        ),
        D::LedgerPrefix
    );
    assert_eq!(
        keelume_engine::attempt::workspace::classify_canonical_path(
            &facts.source,
            fixture.authority.binding(),
            &artifact_path,
            facts.paths.get(&artifact_path),
        ),
        D::ImmutableArtifact
    );
    let projected = observations
        .workset_with_policy(&id, None, Some(&policy), fixture.authority.binding())
        .unwrap();
    assert!(projected.tracked_changes().is_empty());
    assert!(!projected.untracked_added().contains(&artifact_path));
    assert!(!projected.ignored_added().contains(&artifact_path));
    assert!(
        observations
            .workset(&id, None)
            .unwrap()
            .tracked_changes()
            .contains(&ledger)
    );

    fs::write(fixture.root.join(product.as_str()), "real product change\n").unwrap();
    let (dirty, _) = observe(&fixture.authority, &source).unwrap();
    assert!(
        dirty
            .workset_with_policy(&id, None, Some(&policy), fixture.authority.binding())
            .unwrap()
            .tracked_changes()
            .contains(&product)
    );
    planning_support::git(
        &fixture.root,
        &["add", "tracked.txt", ".keelume/events.jsonl"],
    );
    planning_support::git(&fixture.root, &["add", "-f", &artifact.path]);
    planning_support::git(
        &fixture.root,
        &[
            "commit",
            "-q",
            "-m",
            "save product and generic Store member",
        ],
    );
    let authority = rebind(&fixture.root);
    let (observations, _) = observe(&authority, &source).unwrap();
    let raw = super::git_probe::fixed_changed_paths(
        authority.implementation_root(),
        &base,
        &planning_support::head(&fixture.root),
    )
    .unwrap();
    assert!(raw.contains(&ledger));
    assert!(raw.contains(&artifact_path));
    let projection = observations
        .project_delivery_paths(&id, Some(&policy), authority.binding(), &base, &raw)
        .unwrap()
        .unwrap();
    assert_eq!(projection.delivery_paths(), vec![product]);

    // Unknown top-level entries invalidate the scaffold, not merely membership.
    let unknown = fixture.root.join(".keelume/orphan.txt");
    let before_unknown = fixture.ledger_bytes();
    fs::write(&unknown, "not canonical\n").unwrap();
    assert_eq!(
        fixture.store.acquire_read().unwrap_err().code,
        keelume_store::StoreErrorCode::ReadSourceChanged
    );
    assert_eq!(fs::read(&unknown).unwrap(), b"not canonical\n");
    assert_eq!(fixture.ledger_bytes(), before_unknown);
    // Preserve the separate nonmember projection witness inside the recognized
    // artifact container. Location alone still cannot hide this file as authority.
    let orphan = RepoRelativePath::new(".keelume/artifacts/orphan.txt").unwrap();
    fs::rename(&unknown, fixture.root.join(orphan.as_str())).unwrap();
    let fresh = fixture.store.acquire_read().unwrap();
    let (observations, _) = observe(&authority, &fresh).unwrap();
    assert!(
        observations
            .workset_with_policy(&id, None, Some(&policy), authority.binding())
            .unwrap()
            .untracked_added()
            .contains(&orphan)
    );

    // A real index rollback remains a product-visible change even though
    // the old bytes are themselves a valid prefix of this same generation.
    let old_blob = planning_support::git_text(
        &fixture.root,
        &[
            "rev-parse",
            &format!("{}:.keelume/events.jsonl", base.as_str()),
        ],
    );
    planning_support::git(
        &fixture.root,
        &[
            "update-index",
            "--cacheinfo",
            &format!("100644,{old_blob},.keelume/events.jsonl"),
        ],
    );
    let (regressed, _) = observe(&authority, &fresh).unwrap();
    assert!(
        regressed
            .workset_with_policy(&id, None, Some(&policy), authority.binding())
            .unwrap()
            .tracked_changes()
            .contains(&ledger)
    );

    // The previous observation succeeded with this exact index. Changing
    // only live immutable bytes must now invalidate the acquired source.
    fs::write(
        fixture.root.join(&artifact.path),
        "changed immutable bytes\n",
    )
    .unwrap();
    assert!(
        observe(&authority, &fresh).is_err(),
        "never combine acquired Store membership with changed live bytes"
    );
}

#[test]
fn material_drafts_survive_start_product_commit_and_submit() {
    crate::work_package_spec::live_candidate_contract::assert_material_drafts_controlled_save_submit();
}

#[test]
fn workset_read_paths_reject_empty_duplicate_and_over_limit_inputs() {
    assert!(crate::read_view::WorksetReadPaths::new(Vec::new()).is_err());
    assert!(
        crate::read_view::WorksetReadPaths::new(vec![RepoRelativePath::new("same").unwrap(); 2])
            .is_err()
    );
    assert!(
        crate::read_view::WorksetReadPaths::new(
            (0..65)
                .map(|i| RepoRelativePath::new(format!("p{i}")).unwrap())
                .collect()
        )
        .is_err()
    );
}

#[test]
fn empty_attempt_store_and_workspace_mismatch_have_distinct_results() {
    let fixture_a = planning_support::Fixture::new();
    let state = AttemptService::load(&fixture_a.store, &fixture_a.authority).unwrap();
    assert_eq!(state.records().count(), 0);

    let fixture_b = planning_support::Fixture::new();
    let mismatch = AttemptService::load(&fixture_a.store, &fixture_b.authority).unwrap_err();
    assert_eq!(
        mismatch.domain.code,
        AttemptErrorCodeV1::StoreWorkspaceMismatch
    );
    assert_eq!(
        mismatch.domain.object,
        Some(AttemptObjectKeyV1::Workspace(None))
    );
    assert_eq!(
        String::from_utf8(mismatch.domain.to_canonical_json_v1()).unwrap(),
        "{\"code\":\"store_workspace_mismatch\",\"detail\":\"store_workspace_mismatch:{\\\"kind\\\":\\\"workspace\\\",\\\"value\\\":null}\",\"object\":{\"kind\":\"workspace\",\"value\":null},\"schema_version\":1}"
    );
}
