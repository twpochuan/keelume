// Raw Store drafts use independent declared references and their Store generation.
// They are control/negative inputs, not completed NG owner output; existing
// owner/current/Exact and cost assertions remain acceptance obligations.
use super::*;
use crate::OpenRequest;
use crate::test_support::planning::{Fixture, commit_file};
use keelume_model::{ValidatedText, canonical::CanonicalPayload};
use keelume_store::ledger::EventDraft;

fn namespace_current_fixture() -> (tempfile::TempDir, keelume_store::Store) {
    let root = tempfile::tempdir().unwrap();
    crate::test_support::planning::init_repo(root.path());
    let roots = OpenRequest {
        canonical_root: root.path().to_owned(),
        implementation_root: root.path().to_owned(),
    };
    let request = serde_json::json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"generation_id":null,"operation_epoch":null,
        "operation_id":crate::test_support::planning::digest_number(987_000),
        "project":{"schema_version":1,"id":"PROJECT","name":"Namespace fixture"},
        "actor_reference":"namespace-initializer","markdown_body":"# Project\n",
        "provenance":[],
    });
    crate::project_bootstrap::initialize(
        roots,
        crate::project_bootstrap::BootstrapRequest::from_json(
            &serde_json::to_vec(&request).unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    for relative in [".keelume/plans", ".keelume/work_packages"] {
        std::fs::create_dir(root.path().join(relative)).unwrap();
    }
    let (store, view) = acquisition::open_current_source(root.path()).unwrap();
    view.require_settled().unwrap();
    (root, store)
}

#[test]
fn current_retirement_reference_anchor_restores_owner_states_without_ordinary_deltas() {
    use keelume_model::canonical::ContentRefV1;
    use keelume_model::current::{
        BeforeRoots, CURRENT_RETIREMENT_ROUTE, CurrentEventPayload, OwnerDelta,
    };
    use keelume_model::event::{OperationAddress, OperationKey};
    use serde_json::json;

    // A real public genesis, followed by a low-level synthetic retirement.
    // This isolates App/Store read compatibility, not maintenance admission.
    let (_root, store) = namespace_current_fixture();
    let before = acquisition::acquire_current(&store).unwrap();
    let mut owners = before.initialized().unwrap().clone();
    let epoch = owners.bootstrap.operation_epoch();
    owners.bootstrap = owners
        .bootstrap
        .prepare_retention(owners.bootstrap.root(), 1)
        .unwrap();
    let (states, contents) = owners.owner_states_with_contents().unwrap();
    let (mut lease, source) = store
        .acquire_current_writer_with_source_v2(
            &acquisition::current_profile(),
            Some(&before.source),
        )
        .unwrap();
    let publications =
        crate::read_view::acquisition::publish_current_contents(&store, &lease, &contents).unwrap();
    store.check_content_publications_v1(&publications).unwrap();
    let empty_seeds = owners
        .attempt
        .prepare_retirement_record_seeds_v1(&acquisition::current_profile(), &[])
        .unwrap();
    let plan_bytes = keelume_model::canonicalize_json_value_v1(&json!({
        "fixture":"reference anchor compatibility",
        "attempt_reconstruction_seeds_v1":empty_seeds.descriptor()
    }))
    .unwrap();
    let plan = ContentRefV1::new(
        crate::test_support::planning::digest_bytes(&plan_bytes),
        plan_bytes.len() as u64,
    )
    .unwrap();
    store
        .publish_content_v1(&lease, &plan, &mut plan_bytes.as_slice())
        .unwrap();
    let base = store
        .prepare_current_retirement_base_v1(
            &lease,
            &source,
            &states,
            &owners.dependencies(store.project_artifact()).unwrap(),
            &plan,
        )
        .unwrap();
    let operation = crate::test_support::planning::digest_number(987_100);
    let payload = CurrentEventPayload {
        payload_version: 3,
        profile: acquisition::current_profile(),
        operation_address: OperationAddress::Public(OperationKey {
            generation_id: store.generation_id().clone(),
            operation_epoch: epoch,
            operation_id: operation.clone(),
        }),
        route: ValidatedText::new(CURRENT_RETIREMENT_ROUTE).unwrap(),
        request_fingerprint: operation.clone(),
        before_roots: BeforeRoots::Initialized(source.roots().to_vec()),
        after_roots: owners.roots(),
        deltas: states
            .iter()
            .map(|state| OwnerDelta {
                owner: state.owner,
                delta_version: 1,
                payload: CanonicalPayload::from_value(json!({
                    "kind":"retirement_state_reference",
                    "state_version":state.state_version,
                    "root":state.root,
                }))
                .unwrap(),
            })
            .collect(),
        first_result: CanonicalPayload::from_value(json!({"fixture":"read-only consumer"}))
            .unwrap(),
    };
    let result = store
        .append_current_retirement_v1(
            &mut lease,
            &source,
            EventDraft {
                protocol: keelume_model::NG_PROTOCOL.into(),
                generation_id: store.generation_id().clone(),
                operation_id: operation,
                actor: keelume_model::DeclaredRef::new("fixture-maintainer").unwrap(),
                action: ValidatedText::new("keelume.history.retired.v1").unwrap(),
                subjects: vec![keelume_model::ObjectRef::Project {
                    project_id: owners.bootstrap.project().id.clone(),
                }],
                artifacts: vec![store.project_artifact().reference.clone()],
                payload: payload.to_payload().unwrap(),
            },
            &base,
        )
        .unwrap();
    let event = result.event().clone();
    let (_, is_new, locator) = result.into_parts();
    assert!(is_new);
    if let Err(error) = locator {
        assert_eq!(error.code, keelume_store::StoreErrorCode::RecoveryRequired);
    }
    let unpublished = store
        .acquire_current_v2(&acquisition::current_profile())
        .unwrap();
    let installed = store
        .publish_current_retirement_v1(&lease, &unpublished)
        .unwrap();
    store
        .rebuild_current_locator_v2(&lease, &installed)
        .unwrap();
    drop(lease);

    let after = acquisition::acquire_current(&store).unwrap();
    assert_eq!(after.initialized().unwrap().roots(), owners.roots());
    assert_eq!(
        after
            .initialized()
            .unwrap()
            .bootstrap
            .operation_epoch()
            .get(),
        2
    );
    assert_eq!(after.source.base_event(), Some(&event));
    after.check(&store).unwrap();

    // Retained E is a maintenance transition, not an unknown ordinary owner
    // route. Each public owner history must pass it and reach actual EOF.
    for kind in ["plan", "work_package", "attempt", "finding"] {
        let output = crate::query::history_json(
            OpenRequest {
                canonical_root: _root.path().to_owned(),
                implementation_root: _root.path().to_owned(),
            },
            &serde_json::to_vec(&json!({
                "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
                "project_id":"PROJECT","generation_id":store.generation_id(),
                "kind":kind,"limit":1,"continuation":null
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(output.as_json()["items"], json!([]), "{kind}");
        assert!(output.as_json()["continuation"].is_null(), "{kind}");
    }

    // Version classification alone still rejects malformed references and
    // cannot let reference rows enter the ordinary delta path.
    for field in ["kind", "state_version", "root"] {
        let mut wrong = payload.clone();
        let mut marker = wrong.deltas[3].payload.as_value().clone();
        marker[field] = match field {
            "kind" => json!("ordinary_owner_state"),
            "state_version" => json!(999),
            _ => json!(crate::test_support::planning::digest_number(987_101)),
        };
        wrong.deltas[3].payload = CanonicalPayload::from_value(marker).unwrap();
        assert!(acquisition::check_current_event_versions(&event, &wrong).is_err());
    }
    let mut missing = payload.clone();
    missing.deltas.pop();
    assert!(missing.validate().is_ok());
    assert!(acquisition::check_current_event_versions(&event, &missing).is_err());
    let mut ordinary = payload;
    ordinary.route = ValidatedText::new("ordinary.fixture").unwrap();
    assert!(acquisition::check_current_event_versions(&event, &ordinary).is_err());
}

#[test]
fn namespace_misc_requires_exact_names_and_nofollow_regular_files() {
    use std::{
        fs,
        os::unix::{fs::symlink, net::UnixListener},
    };
    let (root, store) = namespace_current_fixture();
    let ledger = current_segment_snapshot(root.path());
    let namespaces = [
        ".keelume",
        ".keelume/plans",
        ".keelume/work_packages",
        ".keelume/artifacts",
    ];
    // Independent literal oracle, not the production name table.
    let names = [".DS_Store", "Thumbs.db", "desktop.ini"];
    for relative in namespaces {
        for name in names {
            fs::write(root.path().join(relative).join(name), b"metadata").unwrap();
        }
    }
    let view = acquisition::acquire_current(&store).unwrap();
    assert_eq!(view.source.artifact_entries(), 3, "raw count is preserved");
    view.require_settled().unwrap();
    view.check(&store).unwrap();
    for relative in namespaces {
        for name in names {
            fs::remove_file(root.path().join(relative).join(name)).unwrap();
        }
    }
    for relative in namespaces {
        for name in [".ds_store", "thumbs.db", "desktop.ini.bak", "._metadata"] {
            let path = root.path().join(relative).join(name);
            fs::write(&path, b"unknown").unwrap();
            assert!(
                acquisition::acquire_current(&store).is_err(),
                "{relative}/{name}"
            );
            assert_eq!(fs::read(&path).unwrap(), b"unknown");
            fs::remove_file(path).unwrap();
        }
    }
    let target = root.path().join("namespace-link-target");
    fs::write(&target, b"external bytes").unwrap();
    for relative in namespaces {
        for name in names {
            let path = root.path().join(relative).join(name);
            fs::create_dir(&path).unwrap();
            let observed = acquisition::acquire_current(&store);
            if matches!(relative, ".keelume/plans" | ".keelume/work_packages")
                && name != ".DS_Store"
            {
                observed.unwrap().require_settled().unwrap();
                // A legal same-named ID must still expose its next publication.
                // Malformed bytes are a frontier refusal, never an ignored ID.
                fs::create_dir(path.join("revisions")).unwrap();
                let publication = path.join("revisions/1.md");
                fs::write(&publication, b"unrecognized publication").unwrap();
                assert!(
                    acquisition::acquire_current(&store).is_err(),
                    "{relative}/{name}"
                );
                assert_eq!(fs::read(&publication).unwrap(), b"unrecognized publication");
                fs::remove_file(publication).unwrap();
                fs::remove_dir(path.join("revisions")).unwrap();
            } else {
                assert!(
                    observed.is_err(),
                    "{relative}/{name} is not an exempt directory"
                );
            }
            fs::remove_dir(&path).unwrap();
            symlink(&target, &path).unwrap();
            assert!(
                acquisition::acquire_current(&store).is_err(),
                "linked {relative}/{name}"
            );
            fs::remove_file(&path).unwrap();
            let socket = UnixListener::bind(&path).unwrap();
            assert!(
                acquisition::acquire_current(&store).is_err(),
                "special {relative}/{name}"
            );
            drop(socket);
            fs::remove_file(path).unwrap();
        }
    }
    assert_eq!(fs::read(target).unwrap(), b"external bytes");
    assert_eq!(current_segment_snapshot(root.path()), ledger);
    acquisition::acquire_current(&store)
        .unwrap()
        .require_settled()
        .unwrap();
}

#[test]
fn namespace_same_named_work_package_physical_orphans_remain_unsettled() {
    use keelume_model::{
        DeclarationState, ModelSchemaVersion, WorkPackageBehaviorContractV1,
        WorkPackageBehaviorDecisionsV1, WorkPackageBehaviorInteractionsV1, WorkPackageId,
        artifact::WorkPackageCandidatePublicationBindingV1, canonical::CanonicalJson,
        declaration::DeclarationPayload,
    };
    let (root, store) = namespace_current_fixture();
    let ledger = current_segment_snapshot(root.path());
    let mut writer = store
        .acquire_current_writer_v2(&acquisition::current_profile())
        .unwrap();
    let mut expected = Vec::new();
    for (index, name) in ["Thumbs.db", "desktop.ini"].into_iter().enumerate() {
        // Deliberately physical-only: no WorkPackage request admission, selection,
        // event membership or legal WorkPackage mutation is asserted by this fixture.
        let mut candidate =
            crate::test_support::work_package_spec::candidate(1, DeclarationState::Draft);
        candidate.work_package_id = WorkPackageId::new(name).unwrap();
        candidate.behavior_contract = Some(WorkPackageBehaviorContractV1 {
            assessment_support: None,
            version: ModelSchemaVersion::V1,
            scenarios: Vec::new(),
            sources: Vec::new(),
            decisions: WorkPackageBehaviorDecisionsV1::Applicable {
                decisions: Vec::new(),
            },
            interactions: WorkPackageBehaviorInteractionsV1::Applicable {
                interactions: Vec::new(),
                selection_rationale: ValidatedText::new("Physical orphan control").unwrap(),
            },
            external_bases: Vec::new(),
            existing_behavior_bases: Vec::new(),
            method_limits: Vec::new(),
            unfinished_capabilities: Vec::new(),
        });
        let semantic_json = CanonicalJson::new(
            keelume_model::canonicalize_json_value_v1(&serde_json::to_value(&candidate).unwrap())
                .unwrap(),
        )
        .unwrap();
        let operation = crate::test_support::planning::digest_number(987_010 + index as u64);
        let published = store
            .publish_artifact(
                &mut writer,
                keelume_store::artifact::ArtifactDraft {
                    protocol: keelume_model::NG_PROTOCOL.to_owned(),
                    generation_id: store.generation_id().clone(),
                    work_package_candidate_publication: Some(
                        WorkPackageCandidatePublicationBindingV1 {
                            operation_epoch: keelume_model::OperationEpoch::INITIAL,
                            operation_id: operation.clone(),
                            request_digest: operation,
                        },
                    ),
                    plan_candidate_publication: None,
                    project_init: None,
                    payload: DeclarationPayload::WorkPackageSpec(candidate),
                    semantic_json,
                    markdown_body: "# Physical orphan control\n".to_owned(),
                },
            )
            .unwrap();
        expected.push(published.artifact_ref().clone());
    }
    drop(writer);
    let view = acquisition::acquire_current(&store).unwrap();
    assert_eq!(view.unsettled(), expected.as_slice());
    assert!(view.require_settled().is_err());
    assert!(
        view.initialized()
            .unwrap()
            .work_package
            .dependencies()
            .is_empty()
    );
    assert_eq!(view.source.cut().last_sequence, 1);
    for reference in &expected {
        assert_eq!(
            store.read_artifact(reference).unwrap().reference,
            *reference
        );
    }
    assert_eq!(current_segment_snapshot(root.path()), ledger);
}

#[test]
fn namespace_artifact_guards_reject_addition_content_change_and_type_change() {
    use std::fs;
    let (root, store) = namespace_current_fixture();
    let empty = acquisition::acquire_current(&store).unwrap();
    assert_eq!(empty.source.artifact_entries(), 0);
    let path = root.path().join(".keelume/artifacts/.DS_Store");
    fs::write(&path, b"first metadata").unwrap();
    assert_eq!(
        empty.check(&store).unwrap_err().code(),
        "read_source_changed"
    );

    let observed = acquisition::acquire_current(&store).unwrap();
    assert_eq!(observed.source.artifact_entries(), 1);
    // No directory-entry change: the physical acquisition alone does not
    // retain this child. The qualified view must retain its entry observation.
    fs::write(&path, b"replacement metadata with another length").unwrap();
    store.check_current_v2(&observed.source).unwrap();
    assert_eq!(
        observed.check(&store).unwrap_err().code(),
        "read_source_changed"
    );

    let changed = acquisition::acquire_current(&store).unwrap();
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert_eq!(
        changed.check(&store).unwrap_err().code(),
        "read_source_changed"
    );
    let error = acquisition::acquire_current(&store).err().unwrap();
    assert_eq!(
        error.detail(),
        "current profile contains an unsupported artifact family"
    );
}

#[test]
fn work_package_preparation_context_is_rejected_as_a_mutation_before_acquisition() {
    use crate::application::{ApplicationCommand, ApplicationCommandKind};
    use crate::work_package_spec::api::{WorkPackageActionV1, prepare_preparation_context};

    let bytes = br#"{"schema_version":1,"plan_ref":{"plan_id":"PLAN","revision":1},"work_package_id":"WP-1"}"#;
    prepare_preparation_context(bytes).unwrap();
    acquisition::take_current_diagnostics();
    let probe = keelume_store::artifact::ArtifactDecodeProbe::start().unwrap();
    let error = ApplicationCommand::from_json_v1(
        ApplicationCommandKind::WorkPackage(WorkPackageActionV1::PreparationContext),
        bytes,
    )
    .err()
    .unwrap();
    assert_eq!(error.code(), "invalid_request");
    assert_eq!(probe.snapshot().attempts, 0);
    assert_eq!(acquisition::take_current_diagnostics().full_acquisitions, 0);
}

#[test]
fn empty_planning_checkpoint_keeps_root_and_empty_selection_timeline() {
    use keelume_engine::planning::draft::{PlanningCurrentRestore, PlanningSourceCut};

    let fixture = Fixture::new();
    let empty_source = fixture.store.acquire_read().unwrap();
    let empty = crate::planning::service::load_owned_replay(&empty_source).unwrap();
    let cut = |source: &keelume_store::read::OwnedReadAcquisition| PlanningSourceCut {
        sequence: source.prefix().last_sequence(),
        event_digest: source.prefix().last_digest().cloned(),
    };
    assert!(cut(&empty_source).sequence > 0); // bootstrap is not a Planning event
    let empty_cut = cut(&empty_source);
    let empty_payload = empty.current_checkpoint(empty_cut.clone()).unwrap();
    let restore = PlanningCurrentRestore::prepare(
        &empty.state().project_id,
        &empty_cut,
        &empty_payload,
        [],
        [],
    )
    .unwrap();
    assert!(restore.anchor().is_none());
    assert_eq!(
        restore.finish(None, None).unwrap().root(),
        &empty.state().root
    );
    let empty_timeline = PlanningCurrentRestore::prepare(
        &empty.state().project_id,
        &empty_cut,
        &empty_payload,
        [],
        [],
    )
    .unwrap()
    .finish_publication(None, None)
    .unwrap()
    .with_selection_events(&[])
    .unwrap();
    assert!(
        empty_timeline
            .selection_timeline()
            .unwrap()
            .occurrences()
            .is_empty()
    );
}

#[test]
fn empty_work_package_context_checks_project_before_plan_selection() {
    let (_temp, roots) = current_read_fixture();
    let cut = crate::planning::service::CurrentPlanSourceV2::open(&roots).unwrap();
    let generation = cut.store.generation_id().clone();
    let project = cut.authority.binding().project_id.clone();
    drop(cut);
    let read = |project: &str| {
        let request = serde_json::json!({
            "protocol": keelume_model::NG_PROTOCOL,
            "schema_version": 1,
            "generation_id": generation,
            "project_id": project,
            "work_package_id": "WP-1",
        });
        crate::work_package_spec::live::execute_json(
            roots.clone(),
            "preparation-context",
            &serde_json::to_vec(&request).unwrap(),
        )
        .unwrap_err()
    };
    assert_eq!(read(project.as_str()).code(), "unknown_selection");
    assert_eq!(read("NOT-THE-SOURCE-PROJECT").code(), "generation_mismatch");
}

fn current_read_fixture() -> (tempfile::TempDir, OpenRequest) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("repo");
    crate::test_support::planning::init_repo(&root);
    let roots = OpenRequest {
        canonical_root: root.clone(),
        implementation_root: root.clone(),
    };
    let request = serde_json::json!({
        "protocol":keelume_model::NG_PROTOCOL,
        "schema_version":2,"operation_epoch":null,
        "generation_id":null,
        "operation_id":crate::test_support::planning::digest_number(900_100),
        "actor_reference":"current-read-fixture",
        "project":{"schema_version":1,"id":"PROJECT","name":"Current read fixture"},
        "markdown_body":"# Current read fixture\n",
        "provenance":[],
    });
    crate::project_bootstrap::initialize(
        roots.clone(),
        crate::project_bootstrap::BootstrapRequest::from_json(
            &serde_json::to_vec(&request).unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    crate::test_support::planning::git(&root, &["add", ".keelume"]);
    crate::test_support::planning::git(
        &root,
        &["commit", "-q", "-m", "Save genuine current read genesis"],
    );
    (temp, roots)
}

fn append_current_read_guard_suffix(cut: &crate::planning::service::CurrentPlanSourceV2) {
    use keelume_model::current::{
        BeforeRoots, CurrentEventPayload, OwnerDelta, profile::CurrentOwner,
    };
    let operation = crate::test_support::planning::digest_number(900_104);
    // A valid physical current envelope, deliberately not a legal owner event.
    // It tests cut invalidation and semantic refusal, never owner success.
    let payload = CurrentEventPayload {
        payload_version: 3,
        profile: acquisition::current_profile(),
        operation_address: keelume_model::event::OperationAddress::Public(
            keelume_model::event::OperationKey {
                generation_id: cut.store.generation_id().clone(),
                operation_epoch: cut.view.initialized().unwrap().bootstrap.operation_epoch(),
                operation_id: operation.clone(),
            },
        ),
        route: ValidatedText::new("read.guard.unmigrated").unwrap(),
        request_fingerprint: operation.clone(),
        before_roots: BeforeRoots::Initialized(cut.view.source.roots().to_vec()),
        after_roots: cut.view.source.roots().to_vec(),
        deltas: vec![OwnerDelta {
            owner: CurrentOwner::Bootstrap,
            delta_version: 3,
            payload: CanonicalPayload::new(b"{}".to_vec()).unwrap(),
        }],
        first_result: CanonicalPayload::new(b"{}".to_vec()).unwrap(),
    }
    .to_payload()
    .unwrap();
    let mut lease = cut
        .store
        .acquire_current_writer_v2(cut.view.source.profile())
        .unwrap();
    let (event, is_new, locator) = cut
        .store
        .append_current_v2(
            &mut lease,
            &cut.view.source,
            EventDraft {
                protocol: keelume_model::NG_PROTOCOL.to_owned(),
                generation_id: cut.store.generation_id().clone(),
                operation_id: operation,
                actor: keelume_model::DeclaredRef::new("read-view-negative-fixture").unwrap(),
                action: ValidatedText::new("read.guard.unmigrated").unwrap(),
                subjects: vec![],
                artifacts: vec![],
                payload,
            },
            None,
        )
        .unwrap()
        .into_parts();
    assert!(is_new);
    locator.unwrap();
    assert_eq!(
        event.event().sequence,
        cut.view.source.cut().last_sequence + 1
    );
}

#[test]
fn current_same_version_refresh_uses_checked_head_without_lookup() {
    use crate::planning::service::CurrentPlanSourceV2;
    let (_temp, roots) = current_read_fixture();
    let root = &roots.canonical_root;
    let mut app = crate::application::Application::open(
        roots.clone(),
        BatchReadDemand {
            controlled_evidence: Some(ControlledEvidenceReadDemandV1 {
                current: true,
                verification_plan: None,
            }),
            ..Default::default()
        },
    )
    .unwrap();
    let held = app.read_view();
    let mut current = app.read_view();
    let version = held.batch().version().clone();
    let output = held
        .batch()
        .controlled_evidence()
        .unwrap()
        .current()
        .unwrap()
        .clone();
    // A forged previous address isolates complete-version equality from cut
    // equality; it is a negative input, not another acquired observation.
    let mut wrong_address = version.clone();
    let ReadSource::Current(previous) = &mut wrong_address.prefix else {
        panic!("current fixture version");
    };
    let mut operation = previous.operation_address.operation().clone();
    operation.operation_id = crate::test_support::planning::digest_number(900_105);
    previous.operation_address = keelume_model::event::OperationAddress::Public(operation);
    let locator = root.join(".keelume/.runtime/operations-v3/manifest.json");
    assert!(locator.is_file());
    for broken_locator in [false, true] {
        if broken_locator {
            std::fs::write(&locator, b"broken lookup-only locator").unwrap();
        }
        let history = keelume_store::history_index::HistoryReadProbe::start().unwrap();
        let io = keelume_store::fsops::StoreIoProbe::start(&root.join(".keelume")).unwrap();
        let refreshed = app.refresh(&current).unwrap();
        // This public freshness route has no caller-owned final guard.
        assert_eq!(version.refresh().unwrap(), version);
        let work = history.snapshot();
        assert_eq!(work.checked_bucket_reads, 0, "{work:?}");
        assert_eq!(work.decoded_locator_rows, 0, "{work:?}");
        assert_eq!(io.snapshot().write_chunks, 0);
        drop(io);
        drop(history);
        assert_eq!(refreshed.batch().version(), &version);
        assert_eq!(
            refreshed
                .batch()
                .controlled_evidence()
                .unwrap()
                .current()
                .unwrap(),
            &output
        );
        assert_eq!(
            held.batch()
                .controlled_evidence()
                .unwrap()
                .current()
                .unwrap(),
            &output
        );
        let error = wrong_address.refresh().unwrap_err();
        if broken_locator {
            assert_eq!(error.code(), "recovery_required");
            assert_eq!(
                std::fs::read(&locator).unwrap(),
                b"broken lookup-only locator"
            );
        } else {
            assert_eq!(error.code(), "read_source_changed");
            assert_eq!(error.detail(), "previous current anchor is absent");
        }
        current = refreshed;
    }

    // The lookup-only exception does not excuse a missing current head or
    // required body, even after acquisition has supplied an equal version.
    for relative in [".keelume/segments-v1/head.json", ".keelume/project.md"] {
        let fresh = CurrentPlanSourceV2::open(&roots).unwrap();
        assert_eq!(
            ReadVersion::from_current(&fresh.authority, &fresh.view.source).unwrap(),
            version
        );
        let path = root.join(relative);
        let original = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let probe = keelume_store::fsops::StoreIoProbe::start(&root.join(".keelume")).unwrap();
        assert!(
            version
                .check_current_successor(&fresh.store, &fresh.view, &fresh.authority)
                .is_err(),
            "{relative}"
        );
        assert!(app.refresh(&current).is_err(), "{relative}");
        assert!(std::ptr::eq(app.read_view().batch(), current.batch()));
        assert!(version.refresh().is_err(), "{relative}");
        assert_eq!(
            held.batch()
                .controlled_evidence()
                .unwrap()
                .current()
                .unwrap(),
            &output
        );
        assert_eq!(probe.snapshot().write_chunks, 0);
        drop(probe);
        std::fs::write(path, original).unwrap();
    }
}

#[test]
fn genesis_final_guards_reject_suffix_and_head_races_without_mutating_views() {
    use crate::planning::service::CurrentPlanSourceV2;
    for head_race in [false, true] {
        let (_temp, roots) = current_read_fixture();
        let root = &roots.canonical_root;
        let view = CurrentPlanSourceV2::open(&roots).unwrap();
        let refresh_version =
            ReadVersion::from_current(&view.authority, &view.view.source).unwrap();
        let original = serde_json::json!({
            "cut":view.view.source.cut(),
            "owners":view.view.initialized().unwrap().owner_states().unwrap(),
            "binding":view.authority.binding(),
        });
        view.ensure_current().unwrap();
        let prepared = CurrentPlanSourceV2::open(&roots).unwrap();
        let mut read_source = CurrentPlanSourceV2::acquire_for_read(&roots).unwrap();
        let stable_probe =
            keelume_store::fsops::StoreIoProbe::start(&root.join(".keelume")).unwrap();
        let projected = super::evidence::current_output(&read_source.view).unwrap();
        assert_eq!(
            read_source.finish_read(Ok(projected.clone())).unwrap(),
            projected
        );
        let missing_attempt = keelume_model::AttemptId::new("READ-MISSING").unwrap();
        let actor = keelume_model::DeclaredRef::new("read-guard-observer").unwrap();
        let stable_error = crate::attempt::current::active_context(
            &read_source.store,
            &mut read_source.view,
            &read_source.authority,
            &missing_attempt,
            &actor,
        )
        .err()
        .expect("absent Attempt is an actual projection refusal");
        assert_eq!(stable_error.code(), "unknown_attempt");
        let expected_error = serde_json::to_value(&stable_error).unwrap();
        assert_eq!(
            serde_json::to_value(
                read_source
                    .finish_read::<serde_json::Value>(Err(stable_error))
                    .unwrap_err()
            )
            .unwrap(),
            expected_error
        );
        let refused = crate::attempt::current::active_context(
            &read_source.store,
            &mut read_source.view,
            &read_source.authority,
            &missing_attempt,
            &actor,
        )
        .err()
        .expect("retain the actual refusal until final source validation");
        assert_eq!(stable_probe.snapshot().write_chunks, 0);
        drop(stable_probe);
        let cache = root.join(".keelume/.runtime/index.json");
        std::fs::write(&cache, b"unrelated legacy derived cache").unwrap();
        if head_race {
            commit_file(root, "genesis-read-race.txt", b"new HEAD\n");
        } else {
            append_current_read_guard_suffix(&view);
        }
        let durable = current_segment_snapshot(root);
        let project = std::fs::read(root.join(".keelume/project.md")).unwrap();
        let cached = std::fs::read(&cache).unwrap();
        let probe = keelume_store::fsops::StoreIoProbe::start(&root.join(".keelume")).unwrap();
        let error = view.ensure_current().unwrap_err();
        if head_race {
            assert_eq!(error.source_kind(), crate::error::AppErrorSource::Git);
            assert_eq!(error.code(), "head_changed");
        } else {
            assert_eq!(error.source_kind(), crate::error::AppErrorSource::Store);
            assert_eq!(error.code(), "read_source_changed");
        }
        // Both successful and refused read projections remain behind the same
        // final guard. A real source or HEAD change wins over either result.
        for result in [Ok(projected), Err(refused)] {
            assert_eq!(
                serde_json::to_value(read_source.finish_read(result).unwrap_err()).unwrap(),
                serde_json::to_value(&error).unwrap()
            );
        }
        // Equality of the acquired versions must not skip these fresh guards.
        let refresh_error = refresh_version
            .check_current_successor(&prepared.store, &prepared.view, &prepared.authority)
            .unwrap_err();
        assert_eq!(
            serde_json::to_value(refresh_error).unwrap(),
            serde_json::to_value(&error).unwrap()
        );
        // This is the actual final guard used by current Plan consumers,
        // including its Git binding, not only a copied Store prefix.
        assert_eq!(
            serde_json::to_value(prepared.ensure_current().unwrap_err()).unwrap(),
            serde_json::to_value(error).unwrap()
        );
        if head_race {
            let fresh = CurrentPlanSourceV2::open(&roots).unwrap();
            assert_eq!(fresh.view.source.cut(), view.view.source.cut());
            assert_ne!(
                fresh.authority.binding().head,
                view.authority.binding().head
            );
        } else {
            let error = CurrentPlanSourceV2::open(&roots).err().unwrap();
            assert_eq!(error.source_kind(), crate::error::AppErrorSource::Engine);
            assert_eq!(error.code(), "recovery_required");
            assert_eq!(error.detail(), "current tail contains an undelivered route");
        }
        assert_eq!(
            serde_json::json!({
                "cut":view.view.source.cut(),
                "owners":view.view.initialized().unwrap().owner_states().unwrap(),
                "binding":view.authority.binding(),
            }),
            original
        );
        assert_eq!(probe.snapshot().write_chunks, 0);
        assert_eq!(current_segment_snapshot(root), durable);
        assert_eq!(
            std::fs::read(root.join(".keelume/project.md")).unwrap(),
            project
        );
        assert_eq!(std::fs::read(cache).unwrap(), cached);
    }
}

#[test]
fn acquired_version_is_immutable_and_freshness_is_explicit() {
    use crate::planning::service::CurrentPlanSourceV2;
    let (_temp, roots) = current_read_fixture();
    let root = &roots.canonical_root;
    let version = CurrentPlanSourceV2::open(&roots).unwrap();
    let original = serde_json::json!({
        "cut":version.view.source.cut(),
        "owners":version.view.initialized().unwrap().owner_states().unwrap(),
        "binding":version.authority.binding(),
    });
    let old_ledger = current_segment_snapshot(root);
    version.ensure_current().unwrap();
    let cache = root.join(".keelume/.runtime/index.json");
    std::fs::write(&cache, b"unrelated legacy derived cache").unwrap();
    // A refreshable suffix must come from a delivered owner. An arbitrary
    // Store event is already covered by the unavailable-owner guard test.
    let bytes = {
        let cut = crate::project::validate(roots.clone()).unwrap();
        let cut = cut.as_json();
        let candidate = crate::test_support::planning::plan(
            "READ",
            1,
            keelume_model::DeclarationState::Draft,
            "Observe a complete public suffix",
            None,
            Some("READ-TASK"),
        );
        serde_json::to_vec(&serde_json::json!({
            "protocol": keelume_model::NG_PROTOCOL,
            "schema_version": 2,
            "generation_id": cut["generation_id"],
            "operation_epoch": cut["operation_epoch"],
            "project_id": cut["project_id"],
            "operation_id": crate::test_support::planning::digest_number(42),
            "route": "plan_save_draft",
            "actor_reference": "read-view-plan-courier",
            "author_reference": "read-view-plan-author",
            "confirmation": {
                "actor_reference": "read-view-plan-courier",
                "statement": "Save this Draft for the read-version witness"
            },
            "expected_planning_root": cut["planning_root"],
            "workspace_binding_digest": cut["workspace_binding_digest"],
            "previous": null,
            "candidate": candidate,
            "markdown_body": "# Read-version Draft\n",
            "additional_contributions": []
        }))
        .unwrap()
    };
    let request = crate::planning::api::PlanningRequestV1::from_json_v1(
        crate::planning::api::PlanningActionV1::SavePlan,
        &bytes,
    )
    .unwrap();
    let saved = crate::planning::api::execute(roots.clone(), request).unwrap();
    let artifact_path = root.join(
        saved.as_json()["receipt"]["artifact"]["path"]
            .as_str()
            .unwrap(),
    );
    // Mutation may publish derived state. Only the following read operations
    // are required to leave that state unchanged.
    let after_write = std::fs::read(&cache).unwrap();
    let probe = keelume_store::fsops::StoreIoProbe::start(&root.join(".keelume")).unwrap();
    assert_eq!(
        version.ensure_current().unwrap_err().code(),
        "read_source_changed"
    );
    let refreshed = CurrentPlanSourceV2::open(&roots).unwrap();
    assert_eq!(
        refreshed.view.source.cut().last_sequence,
        version.view.source.cut().last_sequence + 1
    );
    assert_ne!(refreshed.view.source.roots(), version.view.source.roots());
    let previous = ReadVersion::from_current(&version.authority, &version.view.source).unwrap();
    let history = keelume_store::history_index::HistoryReadProbe::start().unwrap();
    assert!(matches!(
        previous
            .check_current_successor(&refreshed.store, &refreshed.view, &refreshed.authority)
            .unwrap(),
        FreshnessObservation::NewSuffix { .. }
    ));
    assert!(history.snapshot().decoded_locator_rows > 0);
    drop(history);
    let locator = root.join(".keelume/.runtime/operations-v3/manifest.json");
    let locator_bytes = std::fs::read(&locator).unwrap();
    std::fs::write(&locator, b"broken lookup-only locator").unwrap();
    assert_eq!(
        previous
            .check_current_successor(&refreshed.store, &refreshed.view, &refreshed.authority)
            .unwrap_err()
            .code(),
        "recovery_required",
        "a new cut still resolves the previous anchor through the locator"
    );
    std::fs::write(locator, locator_bytes).unwrap();
    let current_ledger = current_segment_snapshot(root);
    // Restore a complete older canonical cut, rather than leaving the new
    // artifact as an orphan. A previously acquired current cut must reject
    // this backwards change; this does not implement the aggregate facade.
    let parked_artifact = root.join("read-version-parked-plan.md");
    std::fs::rename(&artifact_path, &parked_artifact).unwrap();
    restore_current_segments(root, &old_ledger);
    assert_eq!(
        refreshed.ensure_current().unwrap_err().code(),
        "read_source_changed"
    );
    assert_eq!(current_segment_snapshot(root), old_ledger);
    restore_current_segments(root, &current_ledger);
    std::fs::rename(parked_artifact, artifact_path).unwrap();
    let before_head = CurrentPlanSourceV2::open(&roots).unwrap();
    commit_file(root, "freshness.txt", b"new HEAD\n");
    let error = before_head.ensure_current().unwrap_err();
    assert_eq!(error.source_kind(), crate::error::AppErrorSource::Git);
    assert_eq!(error.code(), "head_changed");
    let after_head = CurrentPlanSourceV2::open(&roots).unwrap();
    assert_eq!(after_head.view.source.cut(), before_head.view.source.cut());
    assert_ne!(
        after_head.authority.binding().head,
        before_head.authority.binding().head
    );
    let previous =
        ReadVersion::from_current(&before_head.authority, &before_head.view.source).unwrap();
    let history = keelume_store::history_index::HistoryReadProbe::start().unwrap();
    assert!(matches!(
        previous
            .check_current_successor(&after_head.store, &after_head.view, &after_head.authority)
            .unwrap(),
        FreshnessObservation::GitChanged { .. }
    ));
    assert!(
        history.snapshot().decoded_locator_rows > 0,
        "full version equality includes Git"
    );
    drop(history);
    assert_eq!(
        serde_json::json!({
            "cut":version.view.source.cut(),
            "owners":version.view.initialized().unwrap().owner_states().unwrap(),
            "binding":version.authority.binding(),
        }),
        original
    );
    assert_eq!(std::fs::read(&cache).unwrap(), after_write);
    let mut bytes = std::fs::read(root.join(".keelume/project.md")).unwrap();
    let last = bytes.len() - 2;
    bytes[last] = 0;
    std::fs::write(root.join(".keelume/project.md"), bytes).unwrap();
    assert!(CurrentPlanSourceV2::open(&roots).is_err());
    assert_eq!(probe.snapshot().write_chunks, 0);
}

#[test]
fn genesis_read_guards_ignore_derived_cache_without_repair_and_precede_git() {
    use crate::planning::service::CurrentPlanSourceV2;
    let (_temp, roots) = current_read_fixture();
    let root = &roots.canonical_root;
    let original = CurrentPlanSourceV2::open(&roots).unwrap();
    let original_version = serde_json::json!({
        "cut":original.view.source.cut(),
        "owners":original.view.initialized().unwrap().owner_states().unwrap(),
        "binding":original.authority.binding(),
    });
    let derived = [
        root.join(".keelume/.runtime/index.json"),
        root.join(".keelume/.runtime/history-v1/artifact-00.jsonl"),
    ];
    let ledger = current_segment_snapshot(root);
    let project = std::fs::read(root.join(".keelume/project.md")).unwrap();
    // Retired aggregate indexes are not current-v2 dependencies. This is not
    // an exemption for the necessary current operation locator or bases.
    for corrupt in [false, true] {
        for path in &derived {
            if corrupt {
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, b"broken derived cache").unwrap();
            } else if path.exists() {
                std::fs::remove_file(path).unwrap();
            }
        }
        let probe = keelume_store::fsops::StoreIoProbe::start(&root.join(".keelume")).unwrap();
        let version = CurrentPlanSourceV2::open(&roots).unwrap();
        assert_eq!(
            serde_json::json!({
                "cut":version.view.source.cut(),
                "owners":version.view.initialized().unwrap().owner_states().unwrap(),
                "binding":version.authority.binding(),
            }),
            original_version
        );
        for output in [
            crate::project::status(roots.clone()).unwrap(),
            crate::project::validate(roots.clone()).unwrap(),
        ] {
            assert_eq!(
                output.as_json()["read_prefix"],
                serde_json::json!(original.view.source.cut())
            );
            assert_eq!(
                output.as_json()["owner_roots"],
                serde_json::json!(original.view.source.roots())
            );
        }
        version.ensure_current().unwrap();
        assert_eq!(version.authority.binding(), original.authority.binding());
        assert_eq!(probe.snapshot().write_chunks, 0);
        for path in &derived {
            if corrupt {
                assert_eq!(std::fs::read(path).unwrap(), b"broken derived cache");
            } else {
                assert!(!path.exists(), "read recreated {}", path.display());
            }
        }
        assert_eq!(current_segment_snapshot(root), ledger);
        assert_eq!(
            std::fs::read(root.join(".keelume/project.md")).unwrap(),
            project
        );
    }

    let invalid_roots = OpenRequest {
        implementation_root: root.join("absent"),
        ..roots.clone()
    };
    assert_eq!(
        CurrentPlanSourceV2::open(&invalid_roots)
            .err()
            .unwrap()
            .source_kind(),
        crate::error::AppErrorSource::Git
    );
    let path = root.join(".keelume/project.md");
    let mut corrupt = project;
    corrupt[0] = b'?';
    std::fs::write(&path, &corrupt).unwrap();
    let expected = CurrentPlanSourceV2::open(&invalid_roots).err().unwrap();
    assert_eq!(expected.source_kind(), crate::error::AppErrorSource::Store);
    // Fresh generation binding decodes Project before ledger acquisition;
    // there is no event offset yet. Non-Project referenced corruption retains
    // its ledger-offset mapping in verified_replay_failure_mapping_contract.
    assert_eq!(expected.code(), "artifact_corrupt");
    assert_eq!(expected.detail(), "missing opening delimiter");
    assert_eq!(expected.stage(), None);
    assert_eq!(expected.object()["offset"], serde_json::Value::Null);
    let cause = expected
        .original_source()
        .unwrap()
        .downcast_ref::<keelume_store::StoreError>()
        .unwrap();
    assert_eq!(cause.code, keelume_store::StoreErrorCode::ArtifactCorrupt);
    assert_eq!(cause.offset, None);
    for error in [
        crate::project::status(invalid_roots.clone()).unwrap_err(),
        crate::project::validate(invalid_roots.clone()).unwrap_err(),
    ] {
        assert_eq!(
            serde_json::to_value(error).unwrap(),
            serde_json::to_value(&expected).unwrap()
        );
    }
    assert_eq!(std::fs::read(path).unwrap(), corrupt);
    assert_eq!(current_segment_snapshot(root), ledger);
}

#[test]
fn common_read_version_keeps_project_checks_before_git_binding() {
    use crate::planning::service::CurrentPlanSourceV2;
    use keelume_model::{canonical::CanonicalJson, declaration::DeclarationPayload};
    let (_current_temp, valid_roots) = current_read_fixture();
    let bound = CurrentPlanSourceV2::open(&valid_roots).unwrap();
    let mut fixture = Fixture::new();
    // This producer describes only the Store catalog test payload. It cannot
    // stand in for an App owner checkpoint or authorize indexed App admission.
    let catalog_producer = crate::test_support::planning::digest_number(900_103);
    let catalog_payload =
        CanonicalPayload::new(br#"{"store_catalog_only":true}"#.to_vec()).unwrap();
    assert_eq!(
        bound.authority.binding().project_id,
        fixture.authority.binding().project_id
    );
    // The retained catalog checks below stay at Store/Compiler ownership.
    // They are not current App admission; current cache-independence is
    // exercised against one real authority in the preceding test.
    let source = fixture.store.acquire_read().unwrap();
    fixture
        .store
        .rebuild_cache(&mut fixture.lease, source.snapshot())
        .unwrap();
    fixture
        .store
        .rebuild_current_generation(
            &mut fixture.lease,
            &source,
            &catalog_producer,
            &catalog_payload,
        )
        .unwrap();
    let generation = fixture
        .store
        .acquire_current_generation(&catalog_producer)
        .unwrap();
    let declarations = fixture.store.generation_declarations(&generation).unwrap();
    assert_eq!(declarations.artifacts().len(), 1); // canonical Project membership
    assert!(fixture.store.generation_is_current(&generation).unwrap());
    let cache = fixture.root.join(".keelume/.runtime/index.json");
    let cached = std::fs::read(&cache).unwrap();
    let rebound = CurrentPlanSourceV2::open(&valid_roots).unwrap();
    assert_eq!(rebound.authority.binding(), bound.authority.binding());
    assert_eq!(std::fs::read(&cache).unwrap(), cached); // no read repair
    let catalog_path = fixture
        .root
        .join(".keelume/.runtime/history-v1/artifact-00.jsonl");
    let catalog = std::fs::read(&catalog_path).unwrap();
    std::fs::write(&catalog_path, b"broken").unwrap();
    assert!(fixture.store.generation_declarations(&generation).is_err());
    assert_eq!(std::fs::read(&catalog_path).unwrap(), b"broken");
    std::fs::write(&catalog_path, catalog).unwrap();
    let roots = OpenRequest {
        canonical_root: valid_roots.canonical_root.clone(),
        implementation_root: valid_roots.canonical_root.join("absent"),
    };
    assert_eq!(
        CurrentPlanSourceV2::open(&roots)
            .err()
            .unwrap()
            .source_kind(),
        crate::error::AppErrorSource::Git
    );
    // A repeated reference is valid Store input, not a migrated App event.
    // Keep its deduplication and inactive-declaration checks at their owners.
    let source = fixture.store.acquire_read().unwrap();
    let reference = source
        .snapshot()
        .referenced_artifacts
        .values()
        .next()
        .unwrap()
        .clone();
    fixture
        .store
        .append_event(
            &mut fixture.lease,
            EventDraft {
                protocol: keelume_model::NG_PROTOCOL.to_owned(),
                generation_id: fixture.store.generation_id().clone(),
                operation_id: crate::test_support::planning::digest_number(900_101),
                actor: keelume_model::DeclaredRef::new("read-view-test-observation").unwrap(),
                action: ValidatedText::new("read.repeat-project").unwrap(),
                subjects: vec![],
                artifacts: vec![reference],
                payload: CanonicalPayload::new(b"{}".to_vec()).unwrap(),
            },
        )
        .unwrap();
    let repeated = fixture.store.acquire_read().unwrap();
    assert_eq!(repeated.snapshot().referenced_artifacts.len(), 1);
    let input = crate::compile::load_acquisition(
        &repeated,
        keelume_engine::ActiveSelection {
            selected_plan: None,
            work_package_specs: Vec::new(),
        },
    )
    .unwrap();
    keelume_engine::Compiler::compile(input).unwrap();

    // Compiler still rejects an inactive foreign declaration independently
    // of the current App qualification check below.
    let mut survey = crate::test_support::planning::survey("FOREIGN", 1, "foreign", vec![]);
    survey.project_id = keelume_model::ProjectId::new("OTHER").unwrap();
    let payload = DeclarationPayload::Survey(survey);
    let semantic = keelume_engine::Compiler::semantic_projection(&payload).unwrap();
    let artifact = fixture
        .store
        .publish_artifact(
            &mut fixture.lease,
            keelume_store::artifact::ArtifactDraft {
                protocol: keelume_model::NG_PROTOCOL.to_owned(),
                generation_id: fixture.store.generation_id().clone(),
                work_package_candidate_publication: None,
                plan_candidate_publication: None,
                project_init: None,
                payload,
                semantic_json: CanonicalJson::new(semantic).unwrap(),
                markdown_body: "# Foreign survey\n".into(),
            },
        )
        .unwrap()
        .artifact_ref()
        .clone();
    fixture
        .store
        .append_event(
            &mut fixture.lease,
            EventDraft {
                protocol: keelume_model::NG_PROTOCOL.to_owned(),
                generation_id: fixture.store.generation_id().clone(),
                operation_id: crate::test_support::planning::digest_number(900_102),
                actor: keelume_model::DeclaredRef::new("read-view-test-observation").unwrap(),
                action: ValidatedText::new("read.foreign-survey").unwrap(),
                subjects: vec![],
                artifacts: vec![artifact],
                payload: CanonicalPayload::new(b"{}".to_vec()).unwrap(),
            },
        )
        .unwrap();
    let source = fixture.store.acquire_read().unwrap();
    fixture
        .store
        .rebuild_cache(&mut fixture.lease, source.snapshot())
        .unwrap();
    fixture
        .store
        .rebuild_current_generation(
            &mut fixture.lease,
            &source,
            &catalog_producer,
            &catalog_payload,
        )
        .unwrap();
    // The catalog includes this non-Planning event's inactive declaration;
    // qualifying Store membership must not be mistaken for Compiler approval.
    let generation = fixture
        .store
        .acquire_current_generation(&catalog_producer)
        .unwrap();
    let declarations = fixture.store.generation_declarations(&generation).unwrap();
    assert_eq!(declarations.artifacts().len(), 2);
    let input = crate::compile::load_acquisition(
        &source,
        keelume_engine::ActiveSelection {
            selected_plan: None,
            work_package_specs: Vec::new(),
        },
    )
    .unwrap();
    assert_eq!(
        keelume_engine::Compiler::compile(input).unwrap_err().code,
        keelume_engine::EngineErrorCode::ProjectMismatch
    );
    let durable = fixture.durable_manifest();
    let cached = std::fs::read(&cache).unwrap();
    // Now exercise a physically valid but semantically undelivered suffix on
    // the real current authority. Qualification must precede invalid Git.
    let current = CurrentPlanSourceV2::open(&valid_roots).unwrap();
    append_current_read_guard_suffix(&current);
    let ledger = current_segment_snapshot(&valid_roots.canonical_root);
    let probe =
        keelume_store::fsops::StoreIoProbe::start(&valid_roots.canonical_root.join(".keelume"))
            .unwrap();
    let expected = CurrentPlanSourceV2::open(&roots).err().unwrap();
    assert_eq!(expected.source_kind(), crate::error::AppErrorSource::Engine);
    assert_eq!(expected.code(), "recovery_required");
    assert_eq!(
        expected.detail(),
        "current tail contains an undelivered route"
    );
    let actual = crate::project::validate(roots.clone()).unwrap_err();
    assert_eq!(
        serde_json::to_value(&actual).unwrap(),
        serde_json::to_value(expected).unwrap()
    );
    assert_eq!(fixture.durable_manifest(), durable);
    assert_eq!(std::fs::read(&cache).unwrap(), cached);
    assert_eq!(
        current_segment_snapshot(&valid_roots.canonical_root),
        ledger
    );
    assert_eq!(probe.snapshot().write_chunks, 0);
    let project_path = valid_roots.canonical_root.join(".keelume/project.md");
    let mut bytes = std::fs::read(&project_path).unwrap();
    bytes[0] = b'?';
    std::fs::write(&project_path, &bytes).unwrap();
    let error = CurrentPlanSourceV2::open(&roots).err().unwrap();
    assert_eq!(error.source_kind(), crate::error::AppErrorSource::Store);
    assert_eq!(error.code(), "artifact_corrupt");
    assert_eq!(error.stage(), None);
    assert_eq!(error.object()["offset"], serde_json::Value::Null);
    for actual in [
        crate::project::validate(roots.clone()).unwrap_err(),
        crate::project::status(roots.clone()).unwrap_err(),
    ] {
        assert_eq!(
            serde_json::to_value(actual).unwrap(),
            serde_json::to_value(&error).unwrap()
        );
    }
    assert_eq!(std::fs::read(project_path).unwrap(), bytes);
    assert_eq!(
        current_segment_snapshot(&valid_roots.canonical_root),
        ledger
    );
    assert_eq!(probe.snapshot().write_chunks, 0);
}

#[test]
fn application_current_queries_survive_unavailable_source_without_reacquisition() {
    use crate::application::{Application, ApplicationView};
    use crate::query::{QueryRequestV1, ReadQueryV1};
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Application>();
    assert_send_sync::<ApplicationView>();

    let (_temp, roots) = current_read_fixture();
    let root = roots.canonical_root.clone();
    let mut app = Application::open(roots.clone(), CurrentReadDemand::Active).unwrap();
    let mut evidence_app = Application::open(
        roots,
        BatchReadDemand {
            controlled_evidence: Some(ControlledEvidenceReadDemandV1 {
                current: true,
                verification_plan: None,
            }),
            ..Default::default()
        },
    )
    .unwrap();
    let view = app.read_view();
    let evidence_view = evidence_app.read_view();
    let active = view.current().unwrap().active().unwrap().clone();
    let frontier = view.current().unwrap().frontier().clone();
    let planning_replays = crate::planning::service::replay_passes();
    let authority = root.join(".keelume");
    let parked = root.join(".keelume-unavailable");
    std::fs::rename(&authority, &parked).unwrap();
    for _ in 0..8 {
        let same = app.read_view();
        assert!(std::ptr::eq(
            same.current().unwrap(),
            view.current().unwrap()
        ));
        for (kind, expected) in [
            (ReadQueryV1::Active, &active),
            (ReadQueryV1::Frontier, &frontier),
        ] {
            assert_eq!(
                app.query(&same, QueryRequestV1::read(kind))
                    .unwrap()
                    .as_json(),
                expected
            );
        }
    }
    for kind in [
        ReadQueryV1::Active,
        ReadQueryV1::Ready,
        ReadQueryV1::History,
    ] {
        assert_eq!(
            evidence_app
                .query(&evidence_view, QueryRequestV1::read(kind))
                .unwrap_err()
                .code(),
            "query_not_materialized"
        );
    }
    assert_eq!(
        app.query(&evidence_view, QueryRequestV1::read(ReadQueryV1::Frontier))
            .unwrap_err()
            .code(),
        "read_view_application_mismatch"
    );
    assert_eq!(
        evidence_app.refresh(&view).unwrap_err().code(),
        "read_view_application_mismatch"
    );
    assert_eq!(crate::planning::service::replay_passes(), planning_replays);
    assert!(app.refresh(&view).is_err());
    assert!(std::ptr::eq(
        app.read_view().current().unwrap(),
        view.current().unwrap()
    ));
    std::fs::rename(parked, authority).unwrap();
}

// Physical observation of this small disposable fixture, including rotation controls.
fn current_segment_snapshot(root: &std::path::Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(root.join(".keelume/segments-v1"))
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            (
                path.file_name().unwrap().to_str().unwrap().to_owned(),
                std::fs::read(path).unwrap(),
            )
        })
        .collect()
}

fn restore_current_segments(
    root: &std::path::Path,
    saved: &std::collections::BTreeMap<String, Vec<u8>>,
) {
    let directory = root.join(".keelume/segments-v1");
    for entry in std::fs::read_dir(&directory).unwrap() {
        let path = entry.unwrap().path();
        if !saved.contains_key(path.file_name().unwrap().to_str().unwrap()) {
            std::fs::remove_file(path).unwrap();
        }
    }
    for (name, bytes) in saved {
        std::fs::write(directory.join(name), bytes).unwrap();
    }
}

#[test]
fn ng006_held_evidence_preparation_and_current_refresh_preserve_old_readings() {
    use crate::evidence::controlled_run_contract::ControlledFixture;
    use crate::read_view::EvidenceRunPreparationV1;
    use crate::read_view::{BatchReadDemand, ControlledEvidenceReadDemandV1};
    let f = ControlledFixture::with_contract(false, "// implemented\n", 3, 1, None);
    let raw = f.execution.path().join("held-first");
    let input = serde_json::json!({
        "protocol":"keelume/1","schema_version":1,"kind":"evidence_run_preparation",
        "actor_reference":"worker","attempt_id":f.attempt,"operation_id":f.fixture.operation(),
        "manifest_path":"fixtures/manifest.json","selected_verification_ids":["V-A","V-B"],
        "raw_output_directory":raw
    });
    // Public serde construction must not bypass the wire checks used by CLI.
    for (field, invalid) in [
        ("protocol", serde_json::json!("legacy")),
        ("schema_version", serde_json::json!(3)),
        ("kind", serde_json::json!("evidence_run")),
        ("raw_output_directory", serde_json::json!("relative")),
    ] {
        let mut malformed = input.clone();
        malformed[field] = invalid;
        let typed: EvidenceRunPreparationV1 = serde_json::from_value(malformed).unwrap();
        assert!(typed.selection().is_err());
    }
    let mut omitted = input.clone();
    omitted
        .as_object_mut()
        .unwrap()
        .remove("raw_output_directory");
    assert!(
        EvidenceRunPreparationV1::from_json_v1(&serde_json::to_vec(&omitted).unwrap()).is_err()
    );
    omitted["schema_version"] = serde_json::json!(2);
    for invalid in [
        serde_json::Value::Null,
        serde_json::json!(7),
        serde_json::json!("relative"),
        serde_json::json!("/tmp/../unsafe"),
        serde_json::json!("/tmp/invalid\0name"),
    ] {
        let mut malformed = omitted.clone();
        malformed["raw_output_directory"] = invalid;
        assert!(
            EvidenceRunPreparationV1::from_json_v1(&serde_json::to_vec(&malformed).unwrap())
                .is_err()
        );
    }
    let mut unknown = omitted.clone();
    unknown["raw_output_selection"] = serde_json::json!("project_default");
    assert!(
        EvidenceRunPreparationV1::from_json_v1(&serde_json::to_vec(&unknown).unwrap()).is_err()
    );
    let default_io = keelume_store::fsops::StoreIoProbe::start(
        &f.fixture.roots().canonical_root.join(".keelume"),
    )
    .unwrap();
    let default_plan =
        crate::evidence::run::prepare(f.fixture.roots(), &serde_json::to_vec(&omitted).unwrap())
            .unwrap()
            .as_json()
            .clone();
    let template = &default_plan["request_template"];
    let canonical = std::fs::canonicalize(f.fixture.roots().canonical_root).unwrap();
    let expected_raw = canonical
        .join(".keelume/materials/evidence/runs")
        .join(format!(
            "run-{}-{}-{}",
            &template["generation_id"].as_str().unwrap()[7..],
            template["operation_epoch"].as_u64().unwrap(),
            &omitted["operation_id"].as_str().unwrap()[7..]
        ));
    assert_eq!(default_plan["schema_version"], 2);
    assert_eq!(template["schema_version"], 1);
    assert_eq!(
        template["raw_output_directory"],
        serde_json::json!(expected_raw)
    );
    assert_eq!(
        default_plan["raw_output_location"]["selection"],
        "project_default"
    );
    let default_app = crate::application::Application::open(
        f.fixture.roots(),
        BatchReadDemand {
            controlled_evidence: Some(ControlledEvidenceReadDemandV1 {
                current: false,
                verification_plan: Some(
                    EvidenceRunPreparationV1::from_json_v1(&serde_json::to_vec(&omitted).unwrap())
                        .unwrap(),
                ),
            }),
            ..Default::default()
        },
    )
    .unwrap();
    let default_held = default_app.read_view();
    assert_eq!(
        default_held
            .batch()
            .controlled_evidence()
            .unwrap()
            .verification_plan()
            .unwrap()["request_template"],
        *template
    );
    let mut explicit = input.clone();
    explicit["schema_version"] = serde_json::json!(2);
    let explicit_plan =
        crate::evidence::run::prepare(f.fixture.roots(), &serde_json::to_vec(&explicit).unwrap())
            .unwrap()
            .as_json()
            .clone();
    assert_eq!(
        explicit_plan["raw_output_location"]["selection"],
        "explicit"
    );
    assert_eq!(
        explicit_plan["request_template"]["raw_output_directory"],
        input["raw_output_directory"]
    );
    assert!(!expected_raw.parent().unwrap().exists());
    assert_eq!(default_io.snapshot().write_chunks, 0);
    drop(default_io);
    let demand = BatchReadDemand {
        controlled_evidence: Some(ControlledEvidenceReadDemandV1 {
            current: true,
            verification_plan: Some(
                EvidenceRunPreparationV1::from_json_v1(&serde_json::to_vec(&input).unwrap())
                    .unwrap(),
            ),
        }),
        ..Default::default()
    };
    let mut app = crate::application::Application::open(f.fixture.roots(), demand).unwrap();
    let before = app.read_view();
    let reading = before.batch().controlled_evidence().unwrap();
    let original_current = reading.current().unwrap().clone();
    let original_plan = reading.verification_plan().unwrap().clone();
    assert_eq!(original_current["runs"], serde_json::json!([]));
    assert_eq!(original_plan["current_facts"]["satisfied"], false);
    assert_eq!(original_plan["schema_version"], 1);
    assert!(original_plan.get("raw_output_location").is_none());
    assert_eq!(
        original_plan["request_template"],
        explicit_plan["request_template"]
    );
    assert!(!raw.exists(), "a read created the execution directory");
    crate::read_view::acquisition::take_current_diagnostics();
    assert_eq!(reading.current().unwrap(), &original_current);
    assert_eq!(reading.verification_plan().unwrap(), &original_plan);
    let getter_work = crate::read_view::acquisition::take_current_diagnostics();
    assert_eq!(getter_work.full_acquisitions, 0);
    assert_eq!(getter_work.current_v2_acquisitions, 0);

    // Exercise each public producer's real projection refusal on this existing
    // Submitted fixture. The separate finalizer race witness checks error
    // priority; these are stable-source public integration cases.
    let mut missing_preparation = input.clone();
    missing_preparation["attempt_id"] = serde_json::json!("READ-MISSING");
    let generation =
        keelume_model::GenerationId::new(original_current["generation_id"].as_str().unwrap())
            .unwrap();
    let project = before.batch().version().project_id().clone();
    let actor = keelume_model::DeclaredRef::new("worker").unwrap();
    let missing = keelume_model::AttemptId::new("READ-MISSING").unwrap();
    let refused_demands = [
        (
            BatchReadDemand {
                controlled_evidence: Some(ControlledEvidenceReadDemandV1 {
                    current: true,
                    verification_plan: Some(
                        EvidenceRunPreparationV1::from_json_v1(
                            &serde_json::to_vec(&missing_preparation).unwrap(),
                        )
                        .unwrap(),
                    ),
                }),
                ..Default::default()
            },
            "evidence_execution",
            "Evidence preparation Attempt is absent",
        ),
        (
            BatchReadDemand {
                capsule: Some(CapsuleReadDemand::CurrentPostreview(
                    CurrentPostreviewReadSelectorV2 {
                        generation: generation.clone(),
                        project: project.clone(),
                        actor: actor.clone(),
                        attempt: missing.clone(),
                        expected_read_prefix: None,
                    },
                )),
                ..Default::default()
            },
            "unknown_attempt",
            "postreview Attempt is absent",
        ),
        (
            BatchReadDemand {
                capsule: Some(CapsuleReadDemand::CurrentExecution(
                    CurrentExecutionReadSelectorV1 {
                        generation,
                        project,
                        actor,
                        attempt: missing,
                        expected_context_digest: None,
                    },
                )),
                ..Default::default()
            },
            "unknown_attempt",
            "runtime Attempt is absent",
        ),
    ];
    let io = keelume_store::fsops::StoreIoProbe::start(
        &f.fixture.roots().canonical_root.join(".keelume"),
    )
    .unwrap();
    for (demand, code, detail) in refused_demands {
        let error = crate::application::Application::open(f.fixture.roots(), demand)
            .err()
            .expect("absent Attempt must refuse the public projection");
        assert_eq!(
            serde_json::to_value(error).unwrap(),
            serde_json::to_value(AppError::cli(code, detail)).unwrap()
        );
    }
    assert_eq!(io.snapshot().write_chunks, 0);
    drop(io);
    assert!(
        !raw.exists(),
        "refused preparation created an execution directory"
    );

    f.execute(&original_plan["request_template"]);
    assert_eq!(reading.current().unwrap(), &original_current);
    assert_eq!(reading.verification_plan().unwrap(), &original_plan);
    let successful = app.refresh(&before).unwrap();
    let successful_reading = successful.batch().controlled_evidence().unwrap();
    assert_eq!(
        successful_reading.current().unwrap()["runs"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        successful_reading.verification_plan().unwrap()["current_facts"]["satisfied"],
        true
    );
    let saved_success = successful_reading.verification_plan().unwrap().clone();
    let next = f.prepare("held-next-failure");
    f.execute(&next["request_template"]);
    assert_eq!(
        successful_reading.verification_plan().unwrap(),
        &saved_success
    );
    let failed = app.refresh(&successful).unwrap();
    assert_eq!(
        failed
            .batch()
            .controlled_evidence()
            .unwrap()
            .current()
            .unwrap()["runs"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        failed
            .batch()
            .controlled_evidence()
            .unwrap()
            .verification_plan()
            .unwrap()["current_facts"]["satisfied"],
        false
    );
    assert_eq!(reading.verification_plan().unwrap(), &original_plan);
}
