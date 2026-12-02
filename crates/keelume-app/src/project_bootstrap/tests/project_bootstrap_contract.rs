use super::test_support as support;

use std::collections::BTreeSet;

use keelume_engine::Compiler;
use keelume_model::ObjectRef;
use keelume_model::declaration::DeclarationPayload;
use keelume_store::{Store, StoreRoot};

#[test]
fn sealed_project_bootstrap_emits_exact_genesis_and_fresh_root() {
    let fixture = support::RepositoryFixture::new("P");
    let project = support::project("P", "Project P");
    let actor = support::actor("bootstrap-contract");
    let receipt = fixture
        .execute(project.clone(), "# Project P", actor.clone(), 1)
        .unwrap();

    let value = serde_json::to_value(&receipt).unwrap();
    let keys = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    assert_eq!(
        keys,
        BTreeSet::from([
            "artifact",
            "commitment_root",
            "event",
            "generation_id",
            "owner",
            "project_id",
            "protocol",
            "schema_version",
        ])
    );
    assert_eq!(receipt.schema_version(), 1);
    assert_eq!(receipt.protocol(), keelume_model::NG_PROTOCOL);
    assert_eq!(receipt.owner(), "project_bootstrap");
    assert_eq!(receipt.project_id(), &project.id);
    assert_eq!(receipt.artifact().path, ".keelume/project.md");
    assert_eq!(receipt.event().operation_id, support::operation(1));
    assert_eq!(receipt.event().sequence, 1);

    let (store, source) = Store::open_current_v2(
        StoreRoot::new(fixture.root.path().to_owned()),
        &crate::read_view::acquisition::current_profile(),
    )
    .unwrap();
    let view = crate::project_bootstrap::read::qualify(&store, source).unwrap();
    assert_eq!(view.source.cut().last_sequence, 1);
    assert_eq!(
        view.source.profile(),
        &crate::read_view::acquisition::current_profile()
    );
    assert_eq!(view.source.artifact_entries(), 0);
    let resolved = store
        .lookup_current_operation_v2(
            &view.source,
            &support::operation_address(store.generation_id(), 1),
        )
        .unwrap()
        .unwrap();
    let event = resolved.event();
    assert_eq!(event.schema_version, 1);
    assert_eq!(event.protocol, keelume_model::NG_PROTOCOL);
    assert_eq!(&event.generation_id, receipt.generation_id());
    assert_eq!(event.sequence, 1);
    assert_eq!(event.previous_digest, None);
    assert_eq!(event.operation_id, support::operation(1));
    assert_eq!(event.actor, actor);
    assert_eq!(event.action.as_str(), "keelume.project.initialized.v1");
    assert_eq!(
        event.subjects,
        vec![ObjectRef::Project {
            project_id: project.id.clone(),
        }]
    );
    assert_eq!(event.artifacts, vec![receipt.artifact().clone()]);
    let prepared = support::request(project.clone(), "# Project P", actor.clone(), 1)
        .prepare()
        .unwrap();
    assert_eq!(
        resolved.payload().to_payload().unwrap(),
        crate::read_view::acquisition::current_genesis_payload(&prepared)
            .unwrap()
            .to_payload()
            .unwrap()
    );
    let work_package_format =
        keelume_engine::work_package_spec::live::WorkPackageCurrentV2::SUPPORTED_CURRENT_FORMAT;
    // Independent contract oracle: producer and marker must not drift together.
    assert_eq!(work_package_format, (8, "work_package_track_facts_v8"));
    let planning_version =
        keelume_engine::planning::draft::PlanningCurrentV2::SUPPORTED_CURRENT_VERSION;
    assert_eq!(planning_version, 6);
    assert_eq!(
        view.initialized()
            .unwrap()
            .planning
            .owner_state()
            .unwrap()
            .state_version,
        planning_version
    );

    let work_package_state = view
        .initialized()
        .unwrap()
        .work_package
        .owner_state()
        .unwrap();
    assert_eq!(
        (
            work_package_state.state_version,
            work_package_state.payload.as_value()["work_package_encoding"].as_str(),
        ),
        (work_package_format.0, Some(work_package_format.1))
    );
    let committed = resolved.payload();
    // Literal profile/version oracle: do not let the producer and acquisition
    // agree on an accidentally incomplete generation.
    use keelume_model::current::profile::CurrentOwner::*;
    assert_eq!(committed.profile.state_format, 3);
    assert_eq!(committed.payload_version, 3);
    assert_eq!(
        committed.operation_address,
        support::operation_address(store.generation_id(), 1)
    );
    assert_eq!(
        committed.profile.enabled_owners,
        [
            Bootstrap,
            Planning,
            Review,
            WorkPackage,
            Attempt,
            Finding,
            Evidence,
            Release
        ]
    );
    assert_eq!(
        committed
            .deltas
            .iter()
            .map(|row| (row.owner, row.delta_version))
            .collect::<Vec<_>>(),
        [
            (Bootstrap, 3),
            (Planning, 6),
            (Review, 3),
            (WorkPackage, 8),
            (Attempt, 4),
            (Finding, 4),
            (Evidence, 1),
            (Release, 2)
        ]
    );
    assert_eq!(view.initialized().unwrap().roots(), committed.after_roots);
    assert_eq!(
        committed
            .deltas
            .iter()
            .find(|delta| delta.owner == keelume_model::current::profile::CurrentOwner::Planning)
            .unwrap()
            .delta_version,
        planning_version
    );
    let work_package_delta = committed
        .deltas
        .iter()
        .find(|delta| delta.owner == keelume_model::current::profile::CurrentOwner::WorkPackage)
        .unwrap();
    assert_eq!(
        (
            work_package_delta.delta_version,
            work_package_delta.payload.as_value()["work_package_encoding"].as_str(),
        ),
        (work_package_format.0, Some(work_package_format.1))
    );
    assert_eq!(receipt.event().event_digest, event.event_digest);
    assert_eq!(receipt.event().draft_digest, event.draft_digest);

    let artifact = store.read_artifact(receipt.artifact()).unwrap();
    assert_eq!(
        artifact.payload,
        DeclarationPayload::Project(project.clone())
    );
    assert_eq!(artifact.markdown_body, "# Project P");
    assert_eq!(&artifact.reference.generation_id, receipt.generation_id());
    assert_eq!(
        artifact.project_init.as_ref().unwrap().actor_reference,
        actor
    );
    assert_eq!(
        artifact.semantic_json.as_bytes(),
        Compiler::semantic_projection(&DeclarationPayload::Project(project.clone()))
            .unwrap()
            .as_slice()
    );

    let state = &view.initialized().unwrap().bootstrap;
    assert_eq!(state.project(), &project);
    assert_eq!(state.root(), receipt.commitment_root());
    assert_eq!(
        crate::project_bootstrap::read::probe(&store, &view, &prepared)
            .unwrap()
            .as_ref(),
        Some(&receipt)
    );
    let reopened = crate::project_bootstrap::read::acquire(&store).unwrap();
    assert_eq!(
        reopened.initialized().unwrap().roots(),
        view.initialized().unwrap().roots()
    );
    assert_eq!(
        crate::project_bootstrap::read::probe(&store, &reopened, &prepared)
            .unwrap()
            .as_ref(),
        Some(&receipt)
    );
    assert_eq!(reopened.source.cut(), view.source.cut());

    drop(reopened);
    drop(view);
    drop(store);
    let roots = crate::OpenRequest {
        canonical_root: fixture.root.path().to_owned(),
        implementation_root: fixture.root.path().to_owned(),
    };
    let request = super::BootstrapRequest(support::request(project, "# Project P", actor, 1));
    let authority = fixture.root.path().join(".keelume");
    let before_public = support::authority_tree(&authority);

    let status = crate::project::status(roots.clone()).unwrap();
    assert_eq!(status.as_json()["state"], "initialized");
    assert_eq!(status.as_json()["operation_epoch"], 1);
    assert_eq!(status.as_json()["receipt"], value);
    assert_eq!(status.as_json()["read_prefix"]["last_sequence"], 1);
    assert_eq!(support::authority_tree(&authority), before_public);

    let queried = super::query_operation(roots.clone(), request.clone()).unwrap();
    assert_eq!(queried.as_json()["outcome"], "exact");
    assert_eq!(queried.as_json()["operation_epoch"], 1);
    assert_eq!(queried.as_json()["receipt"], value);
    assert_eq!(
        queried.as_json()["audit_event"]["event_digest"],
        value["event"]["event_digest"]
    );
    assert_eq!(
        queried.as_json()["read_prefix"],
        status.as_json()["read_prefix"]
    );
    assert_eq!(support::authority_tree(&authority), before_public);

    // Mutation Exact retains the original result and normal durability confirmation.
    // An unchanged authority tree does not claim zero writer/fsync activity.
    let exact = super::initialize(roots, request).unwrap();
    assert_eq!(exact.as_json(), &value);
    assert_eq!(support::authority_tree(&authority), before_public);
}

#[test]
fn incomplete_owner_generations_refuse_public_reads_and_exact_before_effects() {
    for owner_count in [4, 6, 7] {
        incomplete_owner_generation_refuses_public_reads_and_exact(owner_count);
    }
}

fn incomplete_owner_generation_refuses_public_reads_and_exact(owner_count: usize) {
    use keelume_engine::attempt::live::AttemptCurrentV2;
    use keelume_engine::evidence::live::EvidenceCurrentV1;
    use keelume_engine::finding::live::FindingCurrentV1;
    use keelume_engine::planning::draft::PlanningCurrentV2;
    use keelume_engine::review::ReviewCurrentV2;
    use keelume_engine::work_package_spec::live::WorkPackageCurrentV2;
    use keelume_model::current::profile::{CurrentOwner, CurrentProfile};
    use keelume_store::{artifact::ArtifactDraft, ledger::EventDraft};
    use std::fs;

    let fixture = support::RepositoryFixture::new("P");
    let project = support::project("P", "Project P");
    let request = support::request(
        project.clone(),
        "# Project P",
        support::actor("incomplete-owner-negative"),
        76,
    );
    let prepared = request.prepare().unwrap();
    let generation = prepared.generation_id().clone();
    // Literal pairing keeps these physical negative fixtures independent of
    // the public profile producer. Four, six and seven owners are all refused.
    let complete_profile = CurrentProfile {
        state_format: 3,
        enabled_owners: vec![
            CurrentOwner::Bootstrap,
            CurrentOwner::Planning,
            CurrentOwner::Review,
            CurrentOwner::WorkPackage,
            CurrentOwner::Attempt,
            CurrentOwner::Finding,
            CurrentOwner::Evidence,
            CurrentOwner::Release,
        ],
    };
    let old_profile = CurrentProfile {
        state_format: 3,
        enabled_owners: complete_profile.enabled_owners[..owner_count].to_vec(),
    };
    let mut siblings = vec![
        PlanningCurrentV2::empty(project.clone(), generation.clone())
            .unwrap()
            .owner_state()
            .unwrap(),
        ReviewCurrentV2::empty(project.id.clone(), generation.clone())
            .unwrap()
            .owner_state()
            .unwrap(),
        WorkPackageCurrentV2::empty(project.clone(), generation.clone())
            .unwrap()
            .owner_state()
            .unwrap(),
        AttemptCurrentV2::empty(&complete_profile, project.clone(), generation.clone())
            .unwrap()
            .owner_state()
            .unwrap(),
        FindingCurrentV1::empty(&complete_profile, project.clone(), generation.clone())
            .unwrap()
            .owner_state()
            .unwrap(),
        EvidenceCurrentV1::empty(&complete_profile, project, generation)
            .unwrap()
            .owner_state()
            .unwrap(),
    ];
    siblings.truncate(owner_count - 1);
    assert!(
        prepared
            .current_payload_with_owners(&old_profile, &siblings)
            .is_err()
    );
    // Build the unsupported physical shape explicitly. The live Bootstrap
    // composer must not become a producer for an incomplete owner profile.
    let mut payload = prepared.current_payload().unwrap();
    payload.profile = old_profile.clone();
    for sibling in &siblings {
        payload.after_roots.push(keelume_model::current::OwnerRoot {
            owner: sibling.owner,
            root: sibling.root.clone(),
        });
        payload.deltas.push(keelume_model::current::OwnerDelta {
            owner: sibling.owner,
            delta_version: sibling.state_version,
            payload: sibling.payload.clone(),
        });
    }
    let mut owners = vec![prepared.current_state().unwrap().owner_state().unwrap()];
    owners.extend(siblings);
    let (store, mut lease, source) = Store::initialize_current_v2(
        StoreRoot::new(fixture.root.path().to_owned()),
        ArtifactDraft {
            protocol: prepared.protocol().to_owned(),
            generation_id: prepared.generation_id().clone(),
            work_package_candidate_publication: None,
            plan_candidate_publication: None,
            project_init: Some(prepared.project_init()),
            payload: prepared.declaration(),
            semantic_json: prepared.semantic_json().clone(),
            markdown_body: prepared.markdown_body().to_owned(),
        },
        &old_profile,
    )
    .unwrap();
    let (event, is_new, locator) = store
        .append_current_v2(
            &mut lease,
            &source,
            EventDraft {
                protocol: prepared.protocol().to_owned(),
                generation_id: prepared.generation_id().clone(),
                operation_id: prepared.operation_id().clone(),
                actor: prepared.actor_reference().clone(),
                action: prepared.event_action(),
                subjects: prepared.event_subjects(),
                artifacts: vec![store.project_artifact().reference.clone()],
                payload: payload.to_payload().unwrap(),
            },
            None,
        )
        .unwrap()
        .into_parts();
    assert!(is_new);
    locator.unwrap();
    // The original Bootstrap request and each physical sibling are coherent.
    // Public acquisition rejects their unsupported complete profile, not a
    // checksum failure; the synthetic composition is never public admission.
    prepared
        .completed_receipt_with_payload(
            event.event(),
            event.payload(),
            store.project_artifact(),
            &payload,
        )
        .unwrap();
    drop(lease);

    let roots = crate::OpenRequest {
        canonical_root: fixture.root.path().to_owned(),
        implementation_root: fixture.root.path().to_owned(),
    };
    let public_request = super::BootstrapRequest(request);
    let authority = fixture.root.path().join(".keelume");
    let index_path = fixture.root.path().join(".git/index");
    for materialized in [false, true] {
        if materialized {
            let source = store.acquire_current_v2(&old_profile).unwrap();
            assert!(source.rollover_due());
            let lease = store.acquire_current_writer_v2(&old_profile).unwrap();
            assert!(
                store
                    .rollover_current_v2(
                        &lease,
                        &source,
                        &owners,
                        std::slice::from_ref(&store.project_artifact().reference),
                    )
                    .unwrap()
            );
            drop(lease);
        }
        let (cold_store, physical) =
            Store::open_current_v2(StoreRoot::new(fixture.root.path().to_owned()), &old_profile)
                .unwrap();
        assert_eq!(physical.profile(), &old_profile);
        assert_eq!(physical.cut().last_sequence, 1);
        assert_eq!(physical.roots(), payload.after_roots.as_slice());
        assert_eq!(physical.base_event().is_some(), materialized);
        assert_eq!(physical.tail().len(), if materialized { 0 } else { 1 });
        assert!(!physical.used_previous_base());
        if materialized {
            assert_eq!(physical.owner_states(), owners.as_slice());
        }
        let located = cold_store
            .lookup_current_operation_v2(
                &physical,
                &keelume_model::event::OperationAddress::Public(prepared.operation_key()),
            )
            .unwrap()
            .unwrap();
        assert_eq!(located.event(), event.event());
        assert_eq!(located.payload(), event.payload());

        let before = support::authority_tree(&authority);
        let head_before = support::head(fixture.root.path());
        let index_before = fs::read(&index_path).ok();
        let probe = keelume_store::fsops::StoreIoProbe::start(&authority.join(".runtime")).unwrap();
        let error = crate::read_view::acquisition::check_current_event_versions(
            located.event(),
            located.payload(),
        )
        .unwrap_err();
        assert_eq!(error.code(), "recovery_required");
        assert_eq!(error.detail(), "incompatible located current profile");
        for error in [
            crate::project::status(roots.clone()).unwrap_err(),
            crate::project::validate(roots.clone()).unwrap_err(),
            super::query_operation(roots.clone(), public_request.clone()).unwrap_err(),
            super::initialize(roots.clone(), public_request.clone()).unwrap_err(),
        ] {
            assert_eq!(
                error.code(),
                "recovery_required",
                "materialized={materialized}: {error:?}"
            );
            assert!(error.committed_response().is_none());
        }
        assert_eq!(probe.snapshot().write_chunks, 0);
        assert_eq!(probe.snapshot().sync_attempts, 0);
        assert_eq!(support::authority_tree(&authority), before);
        assert_eq!(fs::read(&index_path).ok(), index_before);
        assert_eq!(support::head(fixture.root.path()), head_before);
        drop(probe);
    }
}

// Test-only base mutations retain real content publication and complete digest
// qualification, so negative assertions reach owner policy instead of failing
// first because a v3 descriptor's ContentRef was treated as an inline owner.
fn read_test_base_owner_content(
    store: &Store,
    base: &serde_json::Value,
    owner: keelume_model::current::profile::CurrentOwner,
) -> (usize, serde_json::Value) {
    let index = base["body"]["profile"]["enabled_owners"]
        .as_array()
        .unwrap()
        .iter()
        .position(|value| *value == serde_json::json!(owner))
        .unwrap();
    let reference =
        keelume_model::canonical::ContentRefV1::from_value(base["body"]["owners"][index].clone())
            .unwrap();
    let mut reader = store.read_content_v1(&reference).unwrap();
    let mut bytes = Vec::new();
    while let Some(chunk) = reader.next_chunk().unwrap() {
        bytes.extend_from_slice(chunk.unverified_bytes());
    }
    reader.finish().unwrap();
    let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["owner"], serde_json::json!(owner));
    (index, value)
}

fn publish_test_base_owner_content(
    store: &Store,
    lease: &keelume_store::lock::WriterLease,
    owner: &serde_json::Value,
) -> serde_json::Value {
    use sha2::{Digest, Sha256};
    let bytes = keelume_model::canonicalize_json_value_v1(owner).unwrap();
    let digest =
        keelume_model::Sha256Digest::new(format!("sha256:{:x}", Sha256::digest(&bytes))).unwrap();
    let reference =
        keelume_model::canonical::ContentRefV1::new(digest, bytes.len() as u64).unwrap();
    store
        .publish_content_v1(lease, &reference, &mut bytes.as_slice())
        .unwrap();
    serde_json::json!(reference)
}

#[test]
fn incompatible_work_package_current_base_formats_refuse_before_exact_or_fallback() {
    use keelume_model::canonicalize_json_value_v1;
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use std::fs;

    let fixture = support::RepositoryFixture::new("P");
    let roots = crate::OpenRequest {
        canonical_root: fixture.root.path().to_owned(),
        implementation_root: fixture.root.path().to_owned(),
    };
    let request = super::BootstrapRequest(support::request(
        support::project("P", "Project P"),
        "# Project P",
        support::actor("work_package-format"),
        73,
    ));
    super::initialize(roots.clone(), request.clone()).unwrap();
    for relative in [".keelume/.DS_Store", ".keelume/artifacts/Thumbs.db"] {
        fs::write(fixture.root.path().join(relative), b"preexisting metadata").unwrap();
    }

    let profile = crate::read_view::acquisition::current_profile();
    let pointer_path = fixture.root.path().join(".keelume/current-v3/pointer.json");
    let original_pointer_bytes = fs::read(&pointer_path).unwrap();
    let original_pointer: Value = serde_json::from_slice(&original_pointer_bytes).unwrap();
    let original_base: Value = serde_json::from_slice(
        &fs::read(
            fixture.root.path().join(
                original_pointer["body"]["current"]["path"]
                    .as_str()
                    .unwrap(),
            ),
        )
        .unwrap(),
    )
    .unwrap();
    let digest = |bytes: &[u8]| format!("sha256:{:x}", Sha256::digest(bytes));
    let document = |body: &Value| {
        canonicalize_json_value_v1(&json!({
            "body": body,
            "digest": digest(&canonicalize_json_value_v1(body).unwrap()),
        }))
        .unwrap()
    };

    let (store, _) =
        Store::open_current_v2(StoreRoot::new(fixture.root.path().to_owned()), &profile).unwrap();
    let (planning_index, original_planning) = read_test_base_owner_content(
        &store,
        &original_base,
        keelume_model::current::profile::CurrentOwner::Planning,
    );
    let (work_package_index, original_work_package) = read_test_base_owner_content(
        &store,
        &original_base,
        keelume_model::current::profile::CurrentOwner::WorkPackage,
    );

    for (planning_version, version, encoding) in [
        (4, 2, Some("work_package_track_facts_v2")),
        (4, 3, Some("work_package_track_facts_v3")),
        (4, 4, Some("work_package_track_facts_v4")),
        (4, 7, Some("work_package_track_facts_v7")), // Former complete live profile is now retired.
        (6, 7, Some("work_package_track_facts_v7")), // Current Planning cannot admit retired WorkPackage facts.
        (4, 8, Some("work_package_track_facts_v8")),
        (4, 5, Some("work_package_track_facts_v5")),
        (4, 6, Some("work_package_track_facts_v6")),
        (4, 6, Some("work_package_track_facts_v7")),
        (4, 7, Some("work_package_track_facts_v6")),
        (4, 7, None),
        (4, 7, Some("unknown_work_package_encoding")),
        (4, 99, Some("work_package_track_facts_v7")),
        (2, 7, Some("work_package_track_facts_v7")),
        (3, 7, Some("work_package_track_facts_v7")),
        (5, 8, Some("work_package_track_facts_v8")), // The previous complete Planning/WorkPackage pairing.
        (99, 7, Some("work_package_track_facts_v7")),
    ] {
        let mut base = original_base.clone();
        let mut planning = original_planning.clone();
        planning["state_version"] = json!(planning_version);
        let mut work_package = original_work_package.clone();
        work_package["state_version"] = json!(version);
        match encoding {
            Some(encoding) => work_package["payload"]["work_package_encoding"] = json!(encoding),
            None => {
                work_package["payload"]
                    .as_object_mut()
                    .unwrap()
                    .remove("work_package_encoding");
            }
        }

        let lease = store.acquire_current_writer_v2(&profile).unwrap();
        base["body"]["owners"][planning_index] =
            publish_test_base_owner_content(&store, &lease, &planning);
        base["body"]["owners"][work_package_index] =
            publish_test_base_owner_content(&store, &lease, &work_package);
        drop(lease);

        // Corrupt only compatibility fields; retain the real anchor and roots.
        // Recompute physical checksums so App admission is actually reached.
        let bytes = document(&base["body"]);
        let hash = digest(&bytes);
        let sequence = original_pointer["body"]["current"]["anchor"]["sequence"]
            .as_u64()
            .unwrap();
        let relative = format!(".keelume/current-v3/base-{sequence}-{}.json", &hash[7..]);
        fs::write(fixture.root.path().join(&relative), bytes).unwrap();
        let mut pointer = original_pointer.clone();
        pointer["body"]["current"]["path"] = json!(relative);
        pointer["body"]["current"]["digest"] = json!(hash);
        fs::write(&pointer_path, document(&pointer["body"])).unwrap();

        let (store, physical) =
            Store::open_current_v2(StoreRoot::new(fixture.root.path().to_owned()), &profile)
                .unwrap();
        assert!(!physical.used_previous_base());
        let authority_path = fixture.root.path().join(".keelume");
        let before = support::authority_tree(&authority_path);
        let probe =
            keelume_store::fsops::StoreIoProbe::start(&authority_path.join(".runtime")).unwrap();
        let error = crate::project_bootstrap::read::qualify(&store, physical)
            .err()
            .unwrap();
        assert_eq!(error.code(), "recovery_required");
        assert_eq!(
            error.detail(),
            "incompatible current owner versions or WorkPackage encoding"
        );
        assert!(error.cause().is_none());
        assert_eq!(
            probe.snapshot().current_source_checks,
            0,
            "version refusal must precede the previous-base recovery guard"
        );

        for error in [
            crate::project::status(roots.clone()).unwrap_err(),
            super::query_operation(roots.clone(), request.clone()).unwrap_err(),
            super::initialize(roots.clone(), request.clone()).unwrap_err(),
        ] {
            assert_eq!(error.code(), "recovery_required");
            assert_eq!(
                error.detail(),
                "incompatible current owner versions or WorkPackage encoding"
            );
        }
        assert_eq!(probe.snapshot().write_chunks, 0);
        assert_eq!(probe.snapshot().sync_attempts, 0);
        assert_eq!(support::authority_tree(&authority_path), before);
        drop(probe);
        fs::write(&pointer_path, &original_pointer_bytes).unwrap();
    }
    let mut retired_pointer = original_pointer.clone();
    retired_pointer["body"]["profile"]["state_format"] = json!(2);
    fs::write(&pointer_path, document(&retired_pointer["body"])).unwrap();
    let authority_path = fixture.root.path().join(".keelume");
    let before = support::authority_tree(&authority_path);
    let probe =
        keelume_store::fsops::StoreIoProbe::start(&authority_path.join(".runtime")).unwrap();
    for error in [
        crate::project::status(roots.clone()).unwrap_err(),
        super::query_operation(roots.clone(), request.clone()).unwrap_err(),
        super::initialize(roots, request).unwrap_err(),
    ] {
        assert_eq!(error.code(), "recovery_required");
        assert!(error.committed_response().is_none());
    }
    assert_eq!(probe.snapshot().write_chunks, 0);
    assert_eq!(probe.snapshot().sync_attempts, 0);
    assert_eq!(support::authority_tree(&authority_path), before);
    drop(probe);
    fs::write(pointer_path, original_pointer_bytes).unwrap();
}

#[test]
fn incompatible_work_package_current_event_formats_refuse_located_tail_and_public_exact() {
    use keelume_model::canonical::CanonicalPayload;
    use keelume_model::current::{
        BeforeRoots, CurrentEventPayload, OwnerDelta, profile::CurrentOwner,
    };
    use keelume_model::{ValidatedText, canonicalize_json_value_v1};
    use serde_json::json;

    for (planning_version, version, encoding) in [
        (None, 2, Some("work_package_track_facts_v2")),
        (None, 3, Some("work_package_track_facts_v3")),
        (None, 4, Some("work_package_track_facts_v4")),
        (Some(4), 7, Some("work_package_track_facts_v7")),
        (Some(6), 7, Some("work_package_track_facts_v7")),
        (Some(4), 8, Some("work_package_track_facts_v8")),
        (None, 5, Some("work_package_track_facts_v5")),
        (None, 6, Some("work_package_track_facts_v6")),
        (None, 6, Some("work_package_track_facts_v7")),
        (None, 7, Some("work_package_track_facts_v6")),
        (None, 7, None),
        (None, 7, Some("unknown_work_package_encoding")),
        (None, 99, Some("work_package_track_facts_v7")),
        (Some(2), 7, Some("work_package_track_facts_v7")),
        (Some(3), 7, Some("work_package_track_facts_v7")),
        (Some(5), 8, Some("work_package_track_facts_v8")),
        (Some(99), 7, Some("work_package_track_facts_v7")),
    ] {
        let fixture = support::RepositoryFixture::new("P");
        let roots = crate::OpenRequest {
            canonical_root: fixture.root.path().to_owned(),
            implementation_root: fixture.root.path().to_owned(),
        };
        let request = super::BootstrapRequest(support::request(
            support::project("P", "Project P"),
            "# Project P",
            support::actor("work_package-format"),
            74,
        ));
        super::initialize(roots.clone(), request.clone()).unwrap();
        for relative in [".keelume/.DS_Store", ".keelume/artifacts/desktop.ini"] {
            std::fs::write(fixture.root.path().join(relative), b"preexisting metadata").unwrap();
        }
        let profile = crate::read_view::acquisition::current_profile();
        let (store, source) =
            Store::open_current_v2(StoreRoot::new(fixture.root.path().to_owned()), &profile)
                .unwrap();
        let mut work_package = source
            .owner_states()
            .iter()
            .find(|state| state.owner == CurrentOwner::WorkPackage)
            .unwrap()
            .payload
            .as_value()
            .clone();
        match encoding {
            Some(encoding) => work_package["work_package_encoding"] = json!(encoding),
            None => {
                work_package
                    .as_object_mut()
                    .unwrap()
                    .remove("work_package_encoding");
            }
        }
        let mut deltas = vec![OwnerDelta {
            owner: CurrentOwner::WorkPackage,
            delta_version: version,
            payload: CanonicalPayload::new(canonicalize_json_value_v1(&work_package).unwrap())
                .unwrap(),
        }];
        if let Some(planning_version) = planning_version {
            let planning = source
                .owner_states()
                .iter()
                .find(|state| state.owner == CurrentOwner::Planning)
                .unwrap();
            deltas.insert(
                0,
                OwnerDelta {
                    owner: CurrentOwner::Planning,
                    delta_version: planning_version,
                    payload: planning.payload.clone(),
                },
            );
        }
        let payload = CurrentEventPayload {
            payload_version: 3,
            profile: profile.clone(),
            operation_address: support::operation_address(store.generation_id(), 75),
            route: ValidatedText::new("fixture.incompatible_work_package_format").unwrap(),
            request_fingerprint: support::operation(75),
            before_roots: BeforeRoots::Initialized(source.roots().to_vec()),
            after_roots: source.roots().to_vec(),
            deltas,
            first_result: CanonicalPayload::new(b"{}".to_vec()).unwrap(),
        };
        let mut writer = store.acquire_current_writer_v2(&profile).unwrap();
        // Physical negative fixture only, never a lawful WorkPackage mutation.
        let (_, is_new, locator) = store
            .append_current_v2(
                &mut writer,
                &source,
                keelume_store::ledger::EventDraft {
                    protocol: keelume_model::NG_PROTOCOL.to_owned(),
                    generation_id: store.generation_id().clone(),
                    operation_id: support::operation(75),
                    actor: support::actor("physical-fixture-only"),
                    action: ValidatedText::new("fixture.incompatible_work_package_format").unwrap(),
                    subjects: vec![],
                    artifacts: vec![],
                    payload: payload.to_payload().unwrap(),
                },
                None,
            )
            .unwrap()
            .into_parts();
        assert!(is_new);
        locator.unwrap();
        drop(writer);

        let physical = store.acquire_current_v2(&profile).unwrap();
        assert!(!physical.tail().is_empty());
        let located = store
            .lookup_current_operation_v2(
                &physical,
                &support::operation_address(store.generation_id(), 75),
            )
            .unwrap()
            .unwrap();
        let authority_path = fixture.root.path().join(".keelume");
        let before = support::authority_tree(&authority_path);
        let probe =
            keelume_store::fsops::StoreIoProbe::start(&authority_path.join(".runtime")).unwrap();
        for error in [
            crate::read_view::acquisition::check_current_event_versions(
                located.event(),
                located.payload(),
            )
            .unwrap_err(),
            crate::project_bootstrap::read::qualify(&store, physical)
                .err()
                .unwrap(),
        ] {
            assert_eq!(error.code(), "recovery_required");
            assert_eq!(
                error.detail(),
                "incompatible current delta version or WorkPackage encoding"
            );
            assert!(error.cause().is_none());
        }
        assert_eq!(probe.snapshot().current_source_checks, 0);

        for error in [
            crate::project::status(roots.clone()).unwrap_err(),
            super::query_operation(roots.clone(), request.clone()).unwrap_err(),
            super::initialize(roots.clone(), request.clone()).unwrap_err(),
        ] {
            assert_eq!(error.code(), "recovery_required");
            assert_eq!(
                error.detail(),
                "incompatible current delta version or WorkPackage encoding"
            );
        }
        assert_eq!(probe.snapshot().write_chunks, 0);
        assert_eq!(probe.snapshot().sync_attempts, 0);
        assert_eq!(support::authority_tree(&authority_path), before);
    }
}

#[test]
fn canonical_artifact_roots_are_shallow_same_cut_facts_not_bootstrap_authority() {
    use keelume_store::StoreErrorCode;
    use std::fs;
    for name in ["surveys", "work_packages"] {
        let fixture = support::RepositoryFixture::new("P");
        let project = support::project("P", "Project P");
        let actor = support::actor("artifact-roots");
        fixture
            .execute(project.clone(), "# Project P", actor.clone(), 1)
            .unwrap();
        let (store, absent) = Store::open_current_v2(
            StoreRoot::new(fixture.root.path().to_owned()),
            &crate::read_view::acquisition::current_profile(),
        )
        .unwrap();
        let authority = fixture.root.path().join(".keelume");
        let directory = authority.join(name);
        fs::create_dir(&directory).unwrap();
        assert_eq!(
            store.check_current_v2(&absent).unwrap_err().code,
            StoreErrorCode::ReadSourceChanged
        );
        // Common Store admission accepts both recognized directories. WorkPackage is
        // enabled in this profile; Survey remains unsupported even when empty.
        let present = store
            .acquire_current_v2(&crate::read_view::acquisition::current_profile())
            .unwrap();
        assert_eq!(
            present.additional_artifact_roots().collect::<Vec<_>>(),
            vec![format!(".keelume/{name}")]
        );
        let before = support::authority_tree(&authority);
        let qualified = crate::project_bootstrap::read::qualify(&store, present);
        if name == "work_packages" {
            let view = qualified.unwrap();
            assert!(view.unsettled().is_empty());
            view.require_settled().unwrap();
        } else {
            assert_eq!(qualified.err().unwrap().code(), "recovery_required");
        }
        assert_eq!(support::authority_tree(&authority), before);
        let present = store
            .acquire_current_v2(&crate::read_view::acquisition::current_profile())
            .unwrap();
        fs::create_dir(directory.join("retained")).unwrap();
        fs::write(
            directory.join("retained/wip.md"),
            b"preserve unaccepted WIP",
        )
        .unwrap();
        assert_eq!(
            store.check_current_v2(&present).unwrap_err().code,
            StoreErrorCode::ReadSourceChanged
        );
        // A linked historical descendant is not traversed by ordinary physical
        // acquisition; the unsupported Survey root cannot become empty.
        let external = tempfile::tempdir().unwrap();
        fs::write(external.path().join("keep"), b"external bytes").unwrap();
        std::os::unix::fs::symlink(external.path(), directory.join("retained/link")).unwrap();
        let physical = store
            .acquire_current_v2(&crate::read_view::acquisition::current_profile())
            .unwrap();
        assert_eq!(physical.artifact_entries(), 0);
        let before = support::authority_tree(&authority);
        if name == "surveys" {
            assert_eq!(
                crate::project_bootstrap::read::qualify(&store, physical)
                    .err()
                    .unwrap()
                    .code(),
                "recovery_required"
            );
            let roots = crate::OpenRequest {
                canonical_root: fixture.root.path().to_owned(),
                implementation_root: fixture.root.path().to_owned(),
            };
            assert_eq!(
                crate::project::status(roots.clone()).unwrap_err().code(),
                "recovery_required"
            );
            assert_eq!(
                crate::project::validate(roots).unwrap_err().code(),
                "recovery_required"
            );
            assert_eq!(
                fixture
                    .execute(project, "# Project P", actor, 1)
                    .unwrap_err()
                    .code(),
                "recovery_required"
            );
        }
        assert_eq!(support::authority_tree(&authority), before);
        assert_eq!(
            fs::read(external.path().join("keep")).unwrap(),
            b"external bytes"
        );
        // Replacing the recognized root itself by a link is always refused.
        let parked = fixture.root.path().join("parked-artifacts");
        fs::rename(&directory, &parked).unwrap();
        std::os::unix::fs::symlink(external.path(), &directory).unwrap();
        let before = support::authority_tree(&authority);
        assert!(
            store
                .acquire_current_v2(&crate::read_view::acquisition::current_profile())
                .is_err()
        );
        assert_eq!(support::authority_tree(&authority), before);
        assert_eq!(
            fs::read(parked.join("retained/wip.md")).unwrap(),
            b"preserve unaccepted WIP"
        );
    }
    let fixture = support::RepositoryFixture::new("P");
    fixture
        .execute(
            support::project("P", "Project P"),
            "# Project P",
            support::actor("unknown-root"),
            1,
        )
        .unwrap();
    let authority = fixture.root.path().join(".keelume");
    fs::create_dir(authority.join("unknown-empty-root")).unwrap();
    let before = support::authority_tree(&authority);
    assert!(
        Store::open_current_v2(
            StoreRoot::new(fixture.root.path().to_owned()),
            &crate::read_view::acquisition::current_profile()
        )
        .is_err()
    );
    assert_eq!(support::authority_tree(&authority), before);
}

#[test]
fn current_plan_namespace_empty_unknown_id_is_not_an_orphan_and_retains_entry_guard() {
    let fixture = support::RepositoryFixture::new("P");
    fixture
        .execute(
            support::project("P", "Project P"),
            "# Project P",
            support::actor("empty-plan-namespace"),
            70,
        )
        .unwrap();
    let plans = fixture.root.path().join(".keelume/plans");
    std::fs::create_dir_all(plans.join("EMPTY")).unwrap();
    let (store, source) = Store::open_current_v2(
        StoreRoot::new(fixture.root.path().to_owned()),
        &crate::read_view::acquisition::current_profile(),
    )
    .unwrap();
    let view = crate::read_view::acquisition::qualify_current(&store, source).unwrap();
    assert!(view.unsettled().is_empty());
    view.require_settled().unwrap();
    assert!(
        view.initialized()
            .unwrap()
            .planning
            .dependencies()
            .is_empty()
    );
    view.check(&store).unwrap();
    std::fs::create_dir(plans.join("NEXT")).unwrap();
    assert_eq!(
        view.check(&store).unwrap_err().code(),
        "read_source_changed",
        "a later direct Plan namespace entry must invalidate the original observation"
    );
    let reopened = crate::read_view::acquisition::acquire_current(&store).unwrap();
    assert!(reopened.unsettled().is_empty());
    reopened.require_settled().unwrap();
}

#[test]
fn genesis_first_mutation_keeps_original_physical_guard_after_same_cut_refresh() {
    use crate::mutation::{
        CurrentPlanMutationRequestV2, execute_current_plan,
        replace_dependency_before_current_plan_writer_once,
    };
    use crate::test_support::planning as planning_support;
    use serde_json::json;
    use std::fs;

    // Consume the genuine common-provider genesis with one ordinary mutation;
    // this witnesses source transfer, not a Planning lifecycle or policy.
    let fixture = support::RepositoryFixture::new("PROJECT");
    fixture
        .execute(
            support::project("PROJECT", "Physical guard fixture"),
            "# Project\n",
            support::actor("initializer"),
            991_700,
        )
        .unwrap();
    let root = fixture.root.path();
    let roots = crate::OpenRequest {
        canonical_root: root.to_owned(),
        implementation_root: root.to_owned(),
    };
    support::git(root, &["add", ".keelume"]);
    support::git(
        root,
        &["commit", "-q", "-m", "Save physical guard fixture genesis"],
    );

    let original = crate::planning::service::CurrentPlanSourceV2::open(&roots).unwrap();
    let mut candidate = crate::test_support::review::plan_with_work_packages(1, None, Vec::new());
    candidate.revision = keelume_model::Revision::new(1).unwrap();
    candidate.state = keelume_model::DeclarationState::Draft;
    let input = json!({
        "protocol": keelume_model::NG_PROTOCOL, "schema_version": 2,
        "generation_id": original.store.generation_id(), "project_id": "PROJECT",
        "operation_epoch": original.view.initialized().unwrap().bootstrap.operation_epoch(),
        "operation_id": support::operation(991_701), "route": "plan_save_draft",
        "actor_reference": "plan-courier", "author_reference": "plan-author",
        "confirmation": {"actor_reference": "plan-courier", "statement": "Publish this complete fixture candidate"},
        "expected_planning_root": original.view.initialized().unwrap().planning.root(),
        "workspace_binding_digest": crate::planning::service::declared_binding_digest(&original.authority).unwrap(),
        "previous": null, "candidate": planning_support::with_responsibilities(candidate),
        "markdown_body": "# Plan\n", "additional_contributions": [],
    });
    let request = keelume_engine::planning::draft::PlanCandidateRequestV1::from_json(
        &serde_json::to_vec(&input).unwrap(),
    )
    .unwrap();
    let pointer = root.join(".keelume/current-v3/pointer.json");
    let pointer_bytes = fs::read(&pointer).unwrap();
    let ledger_before = support::authority_tree(&root.join(".keelume/segments-v1"));
    let (barrier, bundle) = crate::runtime::runtime_paths(root);
    // Genesis need not publish either runtime file: preserve absence too.
    let runtime_bytes = |path: &std::path::Path| match fs::read(path) {
        Ok(bytes) => Some(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => panic!("read runtime fixture {}: {error}", path.display()),
    };
    let runtime_before = (runtime_bytes(&barrier), runtime_bytes(&bundle));
    replace_dependency_before_current_plan_writer_once(pointer.clone(), pointer_bytes.clone());
    let probe = keelume_store::fsops::StoreIoProbe::start(&root.join(".keelume/.runtime")).unwrap();
    let result = execute_current_plan(
        roots.clone(),
        CurrentPlanMutationRequestV2::Candidate(request.clone()),
    );
    let work = probe.snapshot();
    drop(probe);
    let error = result.unwrap_err();
    assert_eq!(error.code(), "read_source_changed", "{error:?}");
    assert!(error.committed_response().is_none());
    assert_eq!(work.written_bytes, 0, "refusal precedes every Store write");
    assert_eq!(fs::read(&pointer).unwrap(), pointer_bytes);
    assert_eq!(
        support::authority_tree(&root.join(".keelume/segments-v1")),
        ledger_before
    );
    assert_eq!(
        (runtime_bytes(&barrier), runtime_bytes(&bundle)),
        runtime_before
    );
    let fresh = crate::planning::service::CurrentPlanSourceV2::open(&roots).unwrap();
    assert_eq!(fresh.view.source.cut(), original.view.source.cut());
    assert_eq!(fresh.view.source.roots(), original.view.source.roots());
    assert_eq!(
        original.ensure_current().unwrap_err().code(),
        "read_source_changed"
    );
    fresh.ensure_current().unwrap();
    // Same original owner request succeeds without the physical race; the
    // negative above must not pass merely because its request was inadmissible.
    let committed =
        execute_current_plan(roots, CurrentPlanMutationRequestV2::Candidate(request)).unwrap();
    assert_eq!(committed.as_json()["commit"], "committed");
}

#[test]
fn namespace_misc_only_scaffold_is_not_an_empty_bootstrap_authority() {
    let fixture = support::RepositoryFixture::new("P");
    let authority = fixture.root.path().join(".keelume");
    std::fs::create_dir(&authority).unwrap();
    for name in [".DS_Store", "Thumbs.db", "desktop.ini"] {
        std::fs::write(authority.join(name), b"preexisting metadata").unwrap();
    }
    let before = support::authority_tree(&authority);
    let roots = crate::OpenRequest {
        canonical_root: fixture.root.path().to_owned(),
        implementation_root: fixture.root.path().to_owned(),
    };
    let request = super::BootstrapRequest(support::request(
        support::project("P", "Project P"),
        "# Project P",
        support::actor("namespace-initializer"),
        987_001,
    ));
    let error = super::initialize(roots, request).unwrap_err();
    assert!(error.committed_response().is_none());
    assert_eq!(support::authority_tree(&authority), before);
    assert!(!authority.join("project.md").exists());
    assert!(!authority.join("events.jsonl").exists());
    assert!(!authority.join("segments-v1").exists());
}

#[test]
fn request_rejects_blank_and_nul_markdown_without_creating_authority() {
    let fixture = support::RepositoryFixture::new("P");
    let project = support::project("P", "Project P");
    let actor = support::actor("invalid-request");
    for body in ["", " \n\t", "# P\0"] {
        let error = support::try_request(project.clone(), body, actor.clone(), 2).unwrap_err();
        assert_eq!(
            error.code,
            keelume_engine::ProjectBootstrapErrorCodeV1::InvalidRequest
        );
    }
    assert!(!fixture.root.path().join(".keelume").exists());
}

#[test]
fn persisted_owner_semantic_rejection_and_previous_unsupported_tail_preserve_wip() {
    use keelume_engine::project_bootstrap::BootstrapCurrentV2;
    use keelume_model::canonical::CanonicalPayload;
    use keelume_model::current::{
        BeforeRoots, CurrentEventPayload, OwnerDelta, profile::CurrentOwner,
    };
    use keelume_model::{ValidatedText, canonicalize_json_value_v1};
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use std::fs;

    let fixture = support::RepositoryFixture::new("P");
    fixture
        .execute(
            support::project("P", "Project P"),
            "# Project P",
            support::actor("semantic-base"),
            71,
        )
        .unwrap();
    for relative in [".keelume/.DS_Store", ".keelume/artifacts/Thumbs.db"] {
        fs::write(fixture.root.path().join(relative), b"preexisting metadata").unwrap();
    }
    let profile = crate::read_view::acquisition::current_profile();
    let (store, source) =
        Store::open_current_v2(StoreRoot::new(fixture.root.path().to_owned()), &profile).unwrap();
    let view = crate::project_bootstrap::read::qualify(&store, source).unwrap();
    let owners = view.initialized().unwrap().owner_states().unwrap();
    assert_eq!(view.source.cut().last_sequence, 1);
    let pointer_path = fixture.root.path().join(".keelume/current-v3/pointer.json");
    let original_pointer = fs::read(&pointer_path).unwrap();
    let digest = |bytes: &[u8]| format!("sha256:{:x}", Sha256::digest(bytes));
    let document = |body: &Value| {
        canonicalize_json_value_v1(&json!({
            "body": body, "digest": digest(&canonicalize_json_value_v1(body).unwrap()),
        }))
        .unwrap()
    };
    let install_wrong_owner = || {
        let mut pointer: Value = serde_json::from_slice(&fs::read(&pointer_path).unwrap()).unwrap();
        let base_path = fixture
            .root
            .path()
            .join(pointer["body"]["current"]["path"].as_str().unwrap());
        let mut base: Value = serde_json::from_slice(&fs::read(&base_path).unwrap()).unwrap();
        // Preserve the committed root, exact anchor and valid physical checksums.
        // The independently typed owner must reject this changed semantic payload.
        let (owner_index, mut owner) =
            read_test_base_owner_content(&store, &base, CurrentOwner::Bootstrap);
        owner["payload"]["project"]["name"] = json!("Not the current Project");
        let lease = store.acquire_current_writer_v2(&profile).unwrap();
        base["body"]["owners"][owner_index] =
            publish_test_base_owner_content(&store, &lease, &owner);
        drop(lease);
        let bytes = document(&base["body"]);
        let hash = digest(&bytes);
        let sequence = pointer["body"]["current"]["anchor"]["sequence"]
            .as_u64()
            .unwrap();
        let relative = format!(".keelume/current-v3/base-{sequence}-{}.json", &hash[7..]);
        fs::write(fixture.root.path().join(&relative), &bytes).unwrap();
        pointer["body"]["current"]["path"] = json!(relative);
        pointer["body"]["current"]["digest"] = json!(hash);
        fs::write(&pointer_path, document(&pointer["body"])).unwrap();
    };
    let authority_path = fixture.root.path().join(".keelume");
    let wip_path = fixture.root.path().join("uncommitted-work.txt");
    fs::write(&wip_path, b"preserve original user WIP").unwrap();
    install_wrong_owner();
    // The physical base is self-consistent but its owner will reject it.
    // An unsupported artifact must be refused before that owner/fallback path.
    let unsupported = fixture.root.path().join(".keelume/artifacts/unknown");
    fs::write(&unsupported, b"unknown family").unwrap();
    let unsupported_source = store.acquire_current_v2(&profile).unwrap();
    assert!(!unsupported_source.used_previous_base());
    let before_unsupported = support::authority_tree(&authority_path);
    let unsupported_error = crate::project_bootstrap::read::qualify(&store, unsupported_source)
        .err()
        .unwrap();
    assert_eq!(
        unsupported_error.detail(),
        "current profile contains an unsupported artifact family"
    );
    assert!(unsupported_error.cause().is_none());
    assert_eq!(support::authority_tree(&authority_path), before_unsupported);
    fs::remove_file(unsupported).unwrap();
    let physical = store.acquire_current_v2(&profile).unwrap();
    assert!(!physical.used_previous_base());
    assert_eq!(physical.cut(), view.source.cut());
    assert_eq!(physical.roots(), view.source.roots());
    let owner_error =
        BootstrapCurrentV2::from_owner_state(store.project_artifact(), &physical.owner_states()[0])
            .unwrap_err();
    assert_eq!(
        owner_error.code,
        keelume_engine::ProjectBootstrapErrorCodeV1::ReplayMismatch
    );
    let before = support::authority_tree(&authority_path);
    let error = crate::project_bootstrap::read::qualify(&store, physical)
        .err()
        .unwrap();
    assert_eq!(error.code(), "replay_mismatch");
    assert!(error.cause().is_some()); // One legal genesis has no earlier nonempty base.
    assert_eq!(support::authority_tree(&authority_path), before);
    assert_eq!(fs::read(&wip_path).unwrap(), b"preserve original user WIP");

    // Restore the real genesis pointer; retain every test-created original.
    fs::write(&pointer_path, &original_pointer).unwrap();
    let mut writer = store.acquire_current_writer_v2(&profile).unwrap();
    let source = store.acquire_current_v2(&profile).unwrap();
    let payload = CurrentEventPayload {
        payload_version: 3,
        profile: profile.clone(),
        operation_address: support::operation_address(store.generation_id(), 72),
        route: ValidatedText::new("fixture.unsupported_owner").unwrap(),
        request_fingerprint: support::operation(72),
        before_roots: BeforeRoots::Initialized(source.roots().to_vec()),
        after_roots: source.roots().to_vec(),
        deltas: vec![OwnerDelta {
            owner: CurrentOwner::Bootstrap,
            delta_version: 3,
            payload: CanonicalPayload::new(b"{}".to_vec()).unwrap(),
        }],
        first_result: CanonicalPayload::new(
            canonicalize_json_value_v1(&json!({"physical_padding":"x".repeat(4 * 1024 * 1024)}))
                .unwrap(),
        )
        .unwrap(),
    };
    // This is a typed Store common-mechanism commit, deliberately NOT a legal
    // second Bootstrap or a delivered downstream owner mutation.
    let (_, is_new, locator) = store
        .append_current_v2(
            &mut writer,
            &source,
            keelume_store::ledger::EventDraft {
                protocol: keelume_model::NG_PROTOCOL.to_owned(),
                generation_id: store.generation_id().clone(),
                operation_id: support::operation(72),
                actor: support::actor("physical-fixture-only"),
                action: ValidatedText::new("fixture.unsupported_owner").unwrap(),
                subjects: vec![],
                artifacts: vec![],
                payload: payload.to_payload().unwrap(),
            },
            None,
        )
        .unwrap()
        .into_parts();
    assert!(is_new);
    locator.unwrap();
    let source = store.acquire_current_v2(&profile).unwrap();
    assert!(source.rollover_due());
    assert!(
        store
            .rollover_current_v2(
                &writer,
                &source,
                &owners,
                std::slice::from_ref(&store.project_artifact().reference),
            )
            .unwrap()
    );
    drop(writer);
    install_wrong_owner();
    let physical = store.acquire_current_v2(&profile).unwrap();
    assert_eq!(physical.base_event().unwrap().sequence, 2);
    assert!(physical.tail().is_empty());
    let bad_owner: crate::error::AppError =
        BootstrapCurrentV2::from_owner_state(store.project_artifact(), &physical.owner_states()[0])
            .unwrap_err()
            .into();
    let previous = store.acquire_previous_current_v2(&profile).unwrap();
    assert!(previous.used_previous_base());
    assert_eq!(previous.base_event().unwrap().sequence, 1);
    assert_eq!(previous.tail().len(), 1);
    assert_eq!(previous.cut(), physical.cut());
    let expected = crate::project_bootstrap::read::qualify(&store, previous)
        .err()
        .unwrap();
    assert_ne!(json!(expected), json!(bad_owner));
    let before = support::authority_tree(&authority_path);
    let actual = crate::project_bootstrap::read::qualify(&store, physical)
        .err()
        .unwrap();
    // Equality with the actual previous-cut qualification error proves that
    // fallback reached the common owner continuation, not merely the bad base.
    // This unsupported route is a negative witness, not a successful workflow.
    assert_eq!(json!(actual), json!(expected));
    assert!(crate::project_bootstrap::read::acquire(&store).is_err());
    assert!(crate::project_bootstrap::read::inspect_recovery(&store).is_err());
    assert_eq!(support::authority_tree(&authority_path), before);
    assert_eq!(fs::read(&wip_path).unwrap(), b"preserve original user WIP");
}

#[test]
fn default_preferences_failure_inspection_discard_and_exact_are_separate() {
    use crate::project_bootstrap::{BootstrapRequest, DefaultsDiscardRequestV1};
    use std::os::unix::fs::MetadataExt;
    let fixture = support::RepositoryFixture::new("PREFS");
    let roots = crate::OpenRequest {
        canonical_root: fixture.authority.canonical_root().to_owned(),
        implementation_root: fixture.authority.implementation_root().to_owned(),
    };
    let original = support::request(
        support::project("PREFS", "Preference recovery"),
        "# Preference recovery",
        support::actor("preference-recovery"),
        401,
    )
    .canonical_request()
    .unwrap();
    crate::project_preferences::INTERRUPT_AFTER_DEFAULT_PREPARE.with(|selected| selected.set(true));
    let failure = crate::project_bootstrap::initialize(
        roots.clone(),
        BootstrapRequest::from_json(original.as_bytes()).unwrap(),
    )
    .unwrap_err();
    assert!(failure.committed_response().is_none());
    assert_eq!(failure.code(), "bootstrap_preferences_injected");
    let preferences = roots
        .canonical_root
        .join(".keelume/materials/preferences.toml");
    assert!(!preferences.exists());
    let inspected = crate::project_bootstrap::inspect_defaults(
        roots.clone(),
        BootstrapRequest::from_json(original.as_bytes()).unwrap(),
    )
    .unwrap();
    let request = serde_json::json!({"protocol":"keelume/1","schema_version":1,
        "original_request":original.as_value(),"observed_binding":inspected.as_json()["observed_binding"]});
    let discarded = crate::project_bootstrap::discard_defaults(
        roots.clone(),
        DefaultsDiscardRequestV1::from_json_v1(&serde_json::to_vec(&request).unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(discarded.as_json()["result"]["cleanup_complete"], true);
    assert!(!preferences.exists());
    let created = crate::project_bootstrap::initialize(
        roots.clone(),
        BootstrapRequest::from_json(original.as_bytes()).unwrap(),
    )
    .unwrap();
    let bytes = std::fs::read(&preferences).unwrap();
    assert_eq!(
        bytes,
        keelume_engine::project_bootstrap::PreparedProjectBootstrapV1::default_preferences_text()
            .as_bytes()
    );
    let inode = std::fs::metadata(&preferences).unwrap().ino();
    let exact = crate::project_bootstrap::initialize(
        roots.clone(),
        BootstrapRequest::from_json(original.as_bytes()).unwrap(),
    )
    .unwrap();
    assert_eq!(created.as_json(), exact.as_json());
    assert_eq!(std::fs::metadata(&preferences).unwrap().ino(), inode);
    std::fs::remove_file(&preferences).unwrap();
    let exact = crate::project_bootstrap::initialize(
        roots,
        BootstrapRequest::from_json(original.as_bytes()).unwrap(),
    )
    .unwrap();
    assert_eq!(created.as_json(), exact.as_json());
    assert!(!preferences.exists());
}
