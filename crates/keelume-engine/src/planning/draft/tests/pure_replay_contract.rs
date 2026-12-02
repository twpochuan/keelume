//! Retained reducer/artifact witnesses and Store-free declared replay witnesses.
//! Neither set claims Store durability, fresh acquisition or public workflow success.
use super::support;
use crate::planning::draft::{
    FrozenCandidateAuthorization, PlanningCommand, PlanningErrorCode, SupersessionAuthorization,
    codec, reducer,
};
use keelume_model::{DeclarationState, PlanResponsibilitySupportV1, Revision};

mod declared_candidate {
    use super::support;
    use crate::planning::coverage::{CoverageCompiler, test_data};
    use crate::planning::draft::{
        CandidateRevisionAuthorization, CompletedPlanCandidateV1, PlanCandidateRequestV1,
        PlanningErrorCode, PlanningReplayV1, codec,
    };
    use keelume_model::artifact::{ArtifactRef, PublishedArtifact};
    use keelume_model::declaration::DeclarationPayload;
    use keelume_model::event::StoredEvent;
    use keelume_model::{
        DeclarationState, DeclaredRef, MilestoneId, PlanRef, PlanResponsibilitySupportV1,
        PlanRevision, Revision, Sha256Digest,
    };
    use serde_json::{Value, json};

    fn workspace() -> Sha256Digest {
        support::digest_number(800)
    }

    fn fixture() -> (PlanningReplayV1, StoredEvent) {
        // Bootstrap's real owner payload is completed; these shared test values
        // are still explicit observations, not Store-produced bytes/receipts.
        let (project, genesis) = crate::project_bootstrap::test_observation::genesis("PRJ");
        let replay =
            PlanningReplayV1::from_generation(project, genesis.generation_id.clone()).unwrap();
        (replay, genesis)
    }

    fn candidate() -> PlanRevision {
        test_data::with_responsibilities(test_data::corpus(DeclarationState::Draft))
    }

    fn input(
        replay: &PlanningReplayV1,
        plan: &PlanRevision,
        route: &str,
        previous: Option<&PlanRef>,
        operation: u64,
    ) -> Value {
        json!({
            "protocol":keelume_model::NG_PROTOCOL, "schema_version":2,
            "generation_id":replay.declared_project().unwrap().1,
            "project_id":plan.project_id, "operation_epoch":1,"operation_id":support::digest_number(operation),
            "route":route, "actor_reference":"courier-a", "author_reference":"author-a",
            "confirmation":{"actor_reference":"courier-a", "statement":"Admit candidate"},
            "expected_planning_root":replay.state().root, "workspace_binding_digest":workspace(),
            "previous":previous, "candidate":plan, "markdown_body":"# Complete Plan\n",
            "additional_contributions":[],
        })
    }

    fn decode(value: &Value) -> PlanCandidateRequestV1 {
        PlanCandidateRequestV1::from_json(&serde_json::to_vec(value).unwrap()).unwrap()
    }

    fn observed(
        replay: &PlanningReplayV1,
        request: &PlanCandidateRequestV1,
        prior: &StoredEvent,
        authorization: Option<&CandidateRevisionAuthorization>,
    ) -> (StoredEvent, PublishedArtifact) {
        let prepared = replay
            .prepare_candidate(request, &workspace(), authorization)
            .unwrap();
        let sequence = prior.sequence + 1;
        let artifact = PublishedArtifact {
            reference: ArtifactRef {
                protocol: keelume_model::NG_PROTOCOL.into(),
                generation_id: request.generation_id().clone(),
                path: format!(
                    ".keelume/plans/{}/revisions/{}.md",
                    request.candidate().id.as_str(),
                    request.candidate().revision.get()
                ),
                // These arbitrary raw/event digests are owner observations only.
                raw_digest: support::digest_number(1000 + sequence),
                content_digest: codec::declared_digest(&json!(request.candidate())).unwrap(),
                semantic_digest: crate::compile::sha256(prepared.semantic_json().as_bytes()),
            },
            work_package_candidate_publication: None,
            plan_candidate_publication: Some(prepared.publication_binding().unwrap()),
            project_init: None,
            payload: prepared.declaration(),
            semantic_json: prepared.semantic_json().clone(),
            markdown_body: prepared.markdown_body().into(),
        };
        let event = prepared.bind_artifact(&artifact).unwrap();
        let stored = StoredEvent {
            schema_version: 1,
            protocol: keelume_model::NG_PROTOCOL.into(),
            generation_id: request.generation_id().clone(),
            sequence,
            previous_digest: Some(prior.event_digest.clone()),
            operation_id: request.operation_id().clone(),
            draft_digest: support::digest_number(2000 + sequence),
            actor: request.actor_reference().clone(),
            action: event.event_action(),
            subjects: event.event_subjects(),
            artifacts: vec![artifact.reference.clone()],
            payload: event.event_payload().clone(),
            event_digest: support::digest_number(3000 + sequence),
        };
        event.completed_receipt(&stored).unwrap();
        (stored, artifact)
    }

    fn saved(
        plan: &PlanRevision,
    ) -> (
        PlanningReplayV1,
        PlanCandidateRequestV1,
        StoredEvent,
        PublishedArtifact,
        CompletedPlanCandidateV1,
    ) {
        let (mut replay, genesis) = fixture();
        let request = decode(&input(&replay, plan, "plan_save_draft", None, 10));
        let (event, artifact) = observed(&replay, &request, &genesis, None);
        let completed = replay
            .append_candidate_event(&event, &artifact, None)
            .unwrap();
        (replay, request, event, artifact, completed)
    }

    fn frozen() -> (
        PlanningReplayV1,
        PlanCandidateRequestV1,
        Vec<(StoredEvent, PublishedArtifact)>,
    ) {
        let plan = candidate();
        let (mut replay, save, event, artifact, _) = saved(&plan);
        let mut plan = plan;
        plan.state = DeclarationState::Frozen;
        plan.revision = Revision::new(2).unwrap();
        let request = decode(&input(
            &replay,
            &plan,
            "plan_freeze",
            Some(&save.candidate_ref()),
            11,
        ));
        let (freeze_event, freeze_artifact) = observed(&replay, &request, &event, None);
        replay
            .append_candidate_event(&freeze_event, &freeze_artifact, None)
            .unwrap();
        (
            replay,
            request,
            vec![(event, artifact), (freeze_event, freeze_artifact)],
        )
    }

    #[test]
    fn strict_candidate_input_requires_author_and_rejects_nested_duplicates_and_retired_fields() {
        let (replay, _) = fixture();
        let value = input(&replay, &candidate(), "plan_save_draft", None, 10);
        let request = decode(&value);
        assert_eq!(
            decode(&request.canonical_request().unwrap().value()),
            request
        );
        for field in [
            "author_reference",
            "operation_epoch",
            "previous",
            "confirmation",
            "additional_contributions",
        ] {
            let mut bad = value.clone();
            bad.as_object_mut().unwrap().remove(field);
            assert_eq!(
                PlanCandidateRequestV1::from_json(&serde_json::to_vec(&bad).unwrap())
                    .unwrap_err()
                    .code,
                PlanningErrorCode::InvalidRequest,
                "{field}"
            );
        }
        for change in 0..5 {
            let mut bad = value.clone();
            match change {
                0 => bad["participant_source"] = json!({"native_source":"retired"}),
                1 => bad["candidate"]["unexpected"] = json!(true),
                2 => bad["author_reference"] = json!({"session_id":"not-a-declared-reference"}),
                3 => bad["confirmation"]["actor_reference"] = json!("different-actor"),
                4 => bad["schema_version"] = json!(3),
                _ => unreachable!(),
            }
            assert_eq!(
                PlanCandidateRequestV1::from_json(&serde_json::to_vec(&bad).unwrap())
                    .unwrap_err()
                    .code,
                PlanningErrorCode::InvalidRequest
            );
        }
        let bytes =
            String::from_utf8(request.canonical_request().unwrap().as_bytes().to_vec()).unwrap();
        for (from, to) in [
            (
                r#""author_reference":"author-a""#,
                r#""author_reference":"author-a","author_reference":"other""#,
            ),
            (
                r#""goal":"Ship the CLI""#,
                r#""goal":"Ship the CLI","go\u0061l":"Changed""#,
            ),
            (
                r#""statement":"Admit candidate""#,
                r#""statement":"Admit candidate","statement":"Again""#,
            ),
        ] {
            let bad = bytes.replacen(from, to, 1);
            assert_ne!(
                bad, bytes,
                "negative input must actually insert the duplicate"
            );
            assert_eq!(
                PlanCandidateRequestV1::from_json(bad.as_bytes())
                    .unwrap_err()
                    .code,
                PlanningErrorCode::InvalidRequest
            );
        }
        let mut bad = value;
        bad["additional_contributions"] = json!([{
            "declared_reference":"contributor-c", "role":"contributor",
            "source_operation_epoch":request.operation_epoch(),
            "source_operation_id":support::digest_number(999),
            "target":{"kind":"candidate_content", "content_root":request.candidate_content_root().unwrap()},
        }]);
        assert_eq!(
            PlanCandidateRequestV1::from_json(&serde_json::to_vec(&bad).unwrap())
                .unwrap_err()
                .code,
            PlanningErrorCode::InvalidRequest
        );
        bad["additional_contributions"][0]["source_operation_id"] = json!(request.operation_id());
        bad["additional_contributions"][0]["target"]["content_root"] =
            json!(support::digest_number(998));
        assert_eq!(
            PlanCandidateRequestV1::from_json(&serde_json::to_vec(&bad).unwrap())
                .unwrap_err()
                .code,
            PlanningErrorCode::InvalidRequest
        );
    }

    #[test]
    fn save_and_freeze_accumulate_actual_authors_without_adding_couriers_and_preserve_historical_exact()
     {
        let (mut replay, genesis) = fixture();
        let mut plan = candidate();
        let mut value = input(&replay, &plan, "plan_save_draft", None, 10);
        let initial = decode(&value);
        let contribution = json!({
            "declared_reference":"contributor-c", "role":"contributor",
            "source_operation_epoch":initial.operation_epoch(),
            "source_operation_id":initial.operation_id(),
            "target":{"kind":"candidate_content", "content_root":initial.candidate_content_root().unwrap()},
        });
        // Existing common provider canonical-set behavior remains authoritative.
        value["additional_contributions"] = json!([contribution.clone(), contribution]);
        let save = decode(&value);
        let (event, artifact) = observed(&replay, &save, &genesis, None);
        let completed = replay
            .append_candidate_event(&event, &artifact, None)
            .unwrap();
        let first = replay.state().plans[&plan.id][0]
            .declared
            .as_ref()
            .unwrap()
            .participant_basis()
            .clone();
        assert_eq!(first.participants().len(), 2);
        plan.revision = Revision::new(2).unwrap();
        plan.goal = support::text("Ship a revised CLI");
        let mut value = input(
            &replay,
            &plan,
            "plan_save_draft",
            Some(&save.candidate_ref()),
            11,
        );
        value["author_reference"] = json!("author-b");
        let second = decode(&value);
        let (event2, artifact2) = observed(&replay, &second, &event, None);
        replay
            .append_candidate_event(&event2, &artifact2, None)
            .unwrap();
        let second_basis = replay.state().plans[&plan.id][1]
            .declared
            .as_ref()
            .unwrap()
            .participant_basis()
            .clone();
        assert_eq!(second_basis.previous_root(), Some(first.root()));
        assert_eq!(second_basis.participants().len(), 3);
        for row in first.participants() {
            assert!(second_basis.participants().contains(row));
        }
        plan.revision = Revision::new(3).unwrap();
        plan.state = DeclarationState::Frozen;
        let mut value = input(
            &replay,
            &plan,
            "plan_freeze",
            Some(&second.candidate_ref()),
            12,
        );
        value["author_reference"] = json!("author-b");
        let freeze = decode(&value);
        let (event3, artifact3) = observed(&replay, &freeze, &event2, None);
        replay
            .append_candidate_event(&event3, &artifact3, None)
            .unwrap();
        let origin = replay
            .declared_review_origin(&freeze.candidate_ref(), &workspace())
            .unwrap();
        assert_eq!(
            origin.author_reference(),
            &DeclaredRef::new("author-b").unwrap()
        );
        assert_eq!(
            origin.participant_basis().previous_root(),
            Some(second_basis.root())
        );
        assert_eq!(origin.participant_basis().participants().len(), 4);
        for row in second_basis.participants() {
            assert!(origin.participant_basis().participants().contains(row));
        }
        for producer in ["author-a", "author-b", "contributor-c"] {
            assert!(
                crate::identity::declared_reference_is_excluded(
                    origin.generation_id(),
                    &DeclaredRef::new(producer).unwrap(),
                    &[origin.participant_basis()],
                    &[],
                )
                .unwrap()
            );
        }
        assert!(
            !crate::identity::declared_reference_is_excluded(
                origin.generation_id(),
                &DeclaredRef::new("courier-a").unwrap(),
                &[origin.participant_basis()],
                &[],
            )
            .unwrap()
        );
        // Exact is the completed original, even after two later revisions.
        assert_eq!(
            completed.match_request(&save).unwrap(),
            Some(completed.receipt().clone())
        );
        for field in [
            "author_reference",
            "workspace_binding_digest",
            "expected_planning_root",
        ] {
            let mut bad = save.canonical_request().unwrap().value();
            bad[field] = if field == "author_reference" {
                json!("another-author")
            } else {
                json!(support::digest_number(999))
            };
            assert_eq!(
                completed.match_request(&decode(&bad)).unwrap_err().code,
                PlanningErrorCode::OperationConflict
            );
        }
        let mut bad = save.canonical_request().unwrap().value();
        bad["confirmation"]["statement"] = json!("Different confirmation");
        assert_eq!(
            completed.match_request(&decode(&bad)).unwrap_err().code,
            PlanningErrorCode::OperationConflict
        );
        let before = replay.clone();
        let mut next = plan.clone();
        next.state = DeclarationState::Draft;
        next.revision = Revision::new(4).unwrap();
        let reset = decode(&input(&replay, &next, "plan_save_draft", None, 13));
        assert_eq!(
            replay
                .prepare_candidate(&reset, &workspace(), None)
                .unwrap_err()
                .code,
            PlanningErrorCode::UnknownPreviousRevision
        );
        assert_eq!(replay, before);
    }

    #[test]
    fn complete_frozen_gate_separates_graph_membership_from_raw_responsibility_duplicates() {
        let mut graph_bad = candidate();
        let mut second = graph_bad.milestones[0].clone();
        second.id = MilestoneId::new("M2").unwrap();
        second.work_package_ids = vec![graph_bad.milestones[0].work_package_ids[0].clone()];
        graph_bad.milestones.push(second);
        graph_bad = test_data::with_responsibilities(graph_bad);
        CoverageCompiler::validate_responsibility_contract(&graph_bad).unwrap();
        let (replay, save, _, _, _) = saved(&graph_bad);
        graph_bad.revision = Revision::new(2).unwrap();
        graph_bad.state = DeclarationState::Frozen;
        let freeze = decode(&input(
            &replay,
            &graph_bad,
            "plan_freeze",
            Some(&save.candidate_ref()),
            11,
        ));
        let before = replay.clone();
        assert_eq!(
            replay
                .prepare_candidate(&freeze, &workspace(), None)
                .unwrap_err()
                .code,
            PlanningErrorCode::CoverageFailure
        );
        assert_eq!(replay, before);

        let mut good = candidate();
        let definition = &mut good.responsibility_contract.as_mut().unwrap().definitions[0];
        definition.required_support = PlanResponsibilitySupportV1::WorkPackages {
            work_package_ids: vec![definition.owner_work_package_id.clone()],
        };
        for duplicate_support in [false, true] {
            let mut bad = good.clone();
            let definition = &mut bad.responsibility_contract.as_mut().unwrap().definitions[0];
            if duplicate_support {
                let PlanResponsibilitySupportV1::WorkPackages { work_package_ids } =
                    &mut definition.required_support
                else {
                    unreachable!()
                };
                work_package_ids.push(work_package_ids[0].clone());
            } else {
                definition
                    .source_refs
                    .push(definition.source_refs[0].clone());
            }
            assert_eq!(
                crate::Compiler::semantic_projection(&DeclarationPayload::Plan(good.clone()))
                    .unwrap(),
                crate::Compiler::semantic_projection(&DeclarationPayload::Plan(bad.clone()))
                    .unwrap(),
                "equal normalized digest must not hide raw responsibility duplicates",
            );
            let (replay, save, _, _, _) = saved(&bad);
            bad.revision = Revision::new(2).unwrap();
            bad.state = DeclarationState::Frozen;
            let freeze = decode(&input(
                &replay,
                &bad,
                "plan_freeze",
                Some(&save.candidate_ref()),
                11,
            ));
            let before = replay.clone();
            assert_eq!(
                replay
                    .prepare_candidate(&freeze, &workspace(), None)
                    .unwrap_err()
                    .code,
                PlanningErrorCode::ResponsibilityContract
            );
            assert_eq!(replay, before);
        }
        let mut foreign = candidate();
        foreign.project_id = keelume_model::ProjectId::new("OTHER").unwrap();
        assert_eq!(
            super::reducer::require_complete_declared_candidate(&test_data::project(), &foreign)
                .unwrap_err()
                .code,
            PlanningErrorCode::ProjectMismatch
        );
    }

    #[test]
    fn freeze_cannot_fill_unsaved_content_but_normal_draft_save_can() {
        let mut incomplete = candidate();
        incomplete.responsibility_contract = None;
        let (mut replay, first, event, _, _) = saved(&incomplete);
        let mut complete = candidate();
        complete.revision = Revision::new(2).unwrap();
        complete.state = DeclarationState::Frozen;
        let freeze = decode(&input(
            &replay,
            &complete,
            "plan_freeze",
            Some(&first.candidate_ref()),
            11,
        ));
        assert_eq!(
            replay
                .prepare_candidate(&freeze, &workspace(), None)
                .unwrap_err()
                .code,
            PlanningErrorCode::SemanticTransitionChanged
        );
        complete.state = DeclarationState::Draft;
        let save = decode(&input(
            &replay,
            &complete,
            "plan_save_draft",
            Some(&first.candidate_ref()),
            12,
        ));
        let (event2, artifact2) = observed(&replay, &save, &event, None);
        replay
            .append_candidate_event(&event2, &artifact2, None)
            .unwrap();
        complete.state = DeclarationState::Frozen;
        complete.revision = Revision::new(3).unwrap();
        let freeze = decode(&input(
            &replay,
            &complete,
            "plan_freeze",
            Some(&save.candidate_ref()),
            13,
        ));
        let (event3, artifact3) = observed(&replay, &freeze, &event2, None);
        replay
            .append_candidate_event(&event3, &artifact3, None)
            .unwrap();
        assert!(
            replay
                .declared_review_origin(&freeze.candidate_ref(), &workspace())
                .unwrap()
                .is_current()
        );
    }

    #[test]
    fn publication_binding_rejects_missing_wrong_operation_and_wrong_request_digest() {
        let (replay, genesis) = fixture();
        let request = decode(&input(&replay, &candidate(), "plan_save_draft", None, 10));
        let prepared = replay
            .prepare_candidate(&request, &workspace(), None)
            .unwrap();
        let binding = prepared.publication_binding().unwrap();
        assert_eq!(binding.operation_epoch, request.operation_epoch());
        assert_eq!(&binding.operation_id, request.operation_id());
        assert_eq!(binding.request_digest, request.request_digest().unwrap());
        let (event, artifact) = observed(&replay, &request, &genesis, None);
        assert_eq!(artifact.plan_candidate_publication.as_ref(), Some(&binding));
        prepared.bind_artifact(&artifact).unwrap();
        for variant in 0..4 {
            let mut wrong = artifact.clone();
            match variant {
                0 => wrong.plan_candidate_publication = None,
                1 => {
                    wrong
                        .plan_candidate_publication
                        .as_mut()
                        .unwrap()
                        .operation_id = support::digest_number(980);
                }
                2 => {
                    wrong
                        .plan_candidate_publication
                        .as_mut()
                        .unwrap()
                        .request_digest = support::digest_number(981);
                }
                3 => {
                    wrong
                        .plan_candidate_publication
                        .as_mut()
                        .unwrap()
                        .operation_epoch = keelume_model::OperationEpoch::new(2).unwrap();
                }
                _ => unreachable!(),
            }
            assert_eq!(
                prepared.bind_artifact(&wrong).unwrap_err().code,
                PlanningErrorCode::InvalidEvent,
            );
            let mut attempted = replay.clone();
            assert_eq!(
                attempted
                    .append_candidate_event(&event, &wrong, None)
                    .unwrap_err()
                    .code,
                PlanningErrorCode::InvalidEvent,
            );
            assert_eq!(attempted, replay);
        }
    }

    #[test]
    fn replay_rejects_artifact_candidate_participant_lineage_and_result_root_tampering_without_mutation()
     {
        let (replay, genesis) = fixture();
        let request = decode(&input(&replay, &candidate(), "plan_save_draft", None, 10));
        let (event, artifact) = observed(&replay, &request, &genesis, None);
        let mut successful = replay.clone();
        successful
            .append_candidate_event(&event, &artifact, None)
            .unwrap();
        for variant in 0..4 {
            let mut tampered = event.clone();
            let mut payload = tampered.payload.value();
            match variant {
                0 => {
                    payload["request"]["candidate"]["goal"] =
                        json!("Different but well-formed candidate");
                    let changed = decode(&payload["request"]);
                    payload["request_digest"] = json!(changed.request_digest().unwrap());
                    payload["candidate_content_root"] =
                        json!(changed.candidate_content_root().unwrap());
                }
                1 => {
                    // Fully self-consistent provider basis, but invented history.
                    let invented = crate::identity::DeclaredParticipantBasisV1::extend(
                        request.generation_id().clone(),
                        None,
                        support::digest_number(950),
                        vec![],
                    )
                    .unwrap();
                    let wrong = crate::identity::DeclaredParticipantBasisV1::extend(
                        request.generation_id().clone(),
                        Some(&invented),
                        request.candidate_content_root().unwrap(),
                        request.declared_additions().unwrap(),
                    )
                    .unwrap();
                    assert!(
                        crate::identity::DeclaredParticipantBasisV1::from_json(
                            &serde_json::to_vec(&wrong).unwrap()
                        )
                        .is_ok()
                    );
                    payload["participant_basis"] = json!(wrong);
                }
                2 => payload["resulting_planning_root"] = json!(support::digest_number(951)),
                3 => tampered.artifacts[0].raw_digest = support::digest_number(952),
                _ => unreachable!(),
            }
            tampered.payload = codec::declared_payload(&payload).unwrap();
            let mut attempted = replay.clone();
            let error = attempted
                .append_candidate_event(&tampered, &artifact, None)
                .unwrap_err();
            assert_eq!(error.code, PlanningErrorCode::InvalidEvent);
            if variant == 0 {
                assert!(error.detail.contains("artifact does not contain"));
            } else {
                assert!(
                    error
                        .detail
                        .contains("complete admitted artifact/transition/basis/result root")
                );
            }
            assert_eq!(attempted, replay);
        }
        let mut wrong_artifact = artifact;
        wrong_artifact
            .markdown_body
            .push_str("Unsaved extra body\n");
        let mut attempted = replay.clone();
        assert_eq!(
            attempted
                .append_candidate_event(&event, &wrong_artifact, None)
                .unwrap_err()
                .code,
            PlanningErrorCode::InvalidEvent
        );
        assert_eq!(attempted, replay);
    }

    #[test]
    fn revision_consumes_sealed_replacement_binding_and_replay_never_deserializes_authorization() {
        let (replay, old, history) = frozen();
        let origin = replay
            .declared_review_origin(&old.candidate_ref(), &workspace())
            .unwrap();
        let mut replacement = old.candidate().clone();
        replacement.revision = Revision::new(3).unwrap();
        replacement.goal = support::text("Ship the corrected CLI");
        let mut wire = input(
            &replay,
            &replacement,
            "plan_revise",
            Some(&old.candidate_ref()),
            12,
        );
        wire["revision_basis"] = json!({
            "expected_review_state_root":support::digest_number(970),
            "finding_batch_root":support::digest_number(971),
            "participant_basis_root":origin.participant_basis().root(),
        });
        let request = decode(&wire);
        assert_eq!(
            replay
                .prepare_candidate(&request, &workspace(), None)
                .unwrap_err()
                .code,
            PlanningErrorCode::RevisionAuthorizationRequired
        );
        // Internal seam witness only: this test does NOT establish a saved
        // Review fold. Production Review must qualify real findings first.
        let authorization =
            CandidateRevisionAuthorization::from_declared_review(&origin, &request).unwrap();
        replay
            .prepare_candidate(&request, &workspace(), Some(&authorization))
            .unwrap();
        for variant in 0..4 {
            let mut changed = wire.clone();
            match variant {
                0 => changed["author_reference"] = json!("new-author"),
                1 => changed["confirmation"]["statement"] = json!("Different intent"),
                2 => {
                    changed["revision_basis"]["expected_review_state_root"] =
                        json!(support::digest_number(972))
                }
                3 => {
                    changed["additional_contributions"] = json!([{
                        "declared_reference":"new-contributor", "role":"contributor",
                        "source_operation_epoch":request.operation_epoch(),
                        "source_operation_id":request.operation_id(),
                        "target":{"kind":"candidate_content", "content_root":request.candidate_content_root().unwrap()},
                    }])
                }
                _ => unreachable!(),
            }
            assert_eq!(
                replay
                    .prepare_candidate(&decode(&changed), &workspace(), Some(&authorization))
                    .unwrap_err()
                    .code,
                PlanningErrorCode::RevisionAuthorizationRequired
            );
        }
        let (event, artifact) = observed(
            &replay,
            &request,
            &history.last().unwrap().0,
            Some(&authorization),
        );
        let mut attempted = replay.clone();
        assert_eq!(
            attempted
                .append_candidate_event(&event, &artifact, None)
                .unwrap_err()
                .code,
            PlanningErrorCode::RevisionAuthorizationRequired
        );
        assert_eq!(attempted, replay);
        attempted
            .append_candidate_event(&event, &artifact, Some(&authorization))
            .unwrap();
        assert_eq!(
            attempted
                .declared_review_origin(&old.candidate_ref(), &workspace())
                .unwrap_err()
                .code,
            PlanningErrorCode::NotLatestFrozen
        );
        let historical = attempted
            .declared_historical_origin(&old.candidate_ref(), &workspace())
            .unwrap();
        assert!(!historical.is_current());
        assert_eq!(
            CandidateRevisionAuthorization::from_declared_review(&historical, &request)
                .unwrap_err()
                .code,
            PlanningErrorCode::RevisionAuthorizationRequired
        );
        // Reopening/current reconstruction folds the original events again;
        // the future state is not used to authorize an earlier revision.
        let (mut reopened, _) = fixture();
        for (event, artifact) in &history {
            reopened
                .append_candidate_event(event, artifact, None)
                .unwrap();
        }
        let prefix_origin = reopened
            .declared_review_origin(&old.candidate_ref(), &workspace())
            .unwrap();
        let rebuilt =
            CandidateRevisionAuthorization::from_declared_review(&prefix_origin, &request).unwrap();
        reopened
            .append_candidate_event(&event, &artifact, Some(&rebuilt))
            .unwrap();
        assert_eq!(reopened, attempted);
    }
}

#[test]
fn pure_present_contract_is_validated_for_each_controlled_transition() {
    let mut plan = crate::planning::coverage::test_data::with_responsibilities(
        crate::planning::coverage::test_data::corpus(DeclarationState::Draft),
    );
    plan.id = keelume_model::PlanId::new("P").unwrap();
    plan.project_id = support::project_id();
    let definition = &mut plan.responsibility_contract.as_mut().unwrap().definitions[0];
    definition.required_support = PlanResponsibilitySupportV1::WorkPackages {
        work_package_ids: vec![definition.owner_work_package_id.clone()],
    };
    let mut state = reducer::initial_state(support::project_id()).unwrap();
    let save = PlanningCommand::SavePlanDraft {
        previous: None,
        candidate: plan.clone(),
        markdown_body: "# Draft\n".into(),
    };
    state = support::transition(&state, &save, 1);
    for (number, next_state) in [
        (2, DeclarationState::Frozen),
        (3, DeclarationState::Approved),
        (4, DeclarationState::Superseded),
    ] {
        plan.revision = Revision::new(number).unwrap();
        plan.state = next_state;
        let digest = super::semantic_digest(&plan);
        let command = match next_state {
            DeclarationState::Frozen => PlanningCommand::FreezePlan {
                previous: support::plan_ref("P", 1),
                candidate: plan.clone(),
                markdown_body: "# Frozen\n".into(),
            },
            DeclarationState::Approved => PlanningCommand::ApprovePlan {
                authorization: FrozenCandidateAuthorization::new(
                    support::plan_ref("P", 2),
                    digest.clone(),
                    support::digest_number(900),
                    support::digest_number(901),
                    support::digest_number(902),
                )
                .unwrap(),
                candidate: plan.clone(),
                markdown_body: "# Approved policy value\n".into(),
            },
            DeclarationState::Superseded => PlanningCommand::SupersedePlan {
                authorization: SupersessionAuthorization::new(
                    support::plan_ref("P", 3),
                    digest.clone(),
                    support::digest_number(903),
                )
                .unwrap(),
                candidate: plan.clone(),
                markdown_body: "# Superseded policy value\n".into(),
            },
            _ => unreachable!(),
        };
        reducer::validate_command(&state, &command).unwrap();
        for duplicate_support in [false, true] {
            let mut bad = command.clone();
            let candidate = match &mut bad {
                PlanningCommand::FreezePlan { candidate, .. }
                | PlanningCommand::ApprovePlan { candidate, .. }
                | PlanningCommand::SupersedePlan { candidate, .. } => candidate,
                _ => unreachable!(),
            };
            let definition = &mut candidate
                .responsibility_contract
                .as_mut()
                .unwrap()
                .definitions[0];
            if duplicate_support {
                let PlanResponsibilitySupportV1::WorkPackages { work_package_ids } =
                    &mut definition.required_support
                else {
                    unreachable!()
                };
                work_package_ids.push(work_package_ids[0].clone());
            } else {
                definition
                    .source_refs
                    .push(definition.source_refs[0].clone());
            }
            assert_eq!(
                super::semantic_digest(candidate),
                digest,
                "duplicate normalization must not bypass responsibility validation"
            );
            let before = state.clone();
            assert_eq!(
                reducer::validate_command(&state, &bad).unwrap_err().code,
                PlanningErrorCode::ResponsibilityContract
            );
            assert_eq!(state, before);
        }
        state = support::transition(&state, &command, number);
    }
    assert_eq!(state.selected_plan(), None);
}

#[test]
fn pure_planning_artifact_and_transition_failures_leave_input_unchanged() {
    let state = reducer::initial_state(support::project_id()).unwrap();
    let command = PlanningCommand::SavePlanDraft {
        previous: None,
        candidate: support::plan("P", 1, DeclarationState::Draft, "Goal", None, Some("T")),
        markdown_body: "# P\n".into(),
    };
    let transition = reducer::validate_command(&state, &command).unwrap();
    let artifact = support::artifact(&command, 1);
    codec::validate_artifact_semantic(
        &artifact.semantic_json,
        &artifact.reference,
        &artifact.payload,
    )
    .unwrap();
    let mut mismatched = artifact.clone();
    mismatched.semantic_json =
        keelume_model::canonical::CanonicalJson::new(b"{}".to_vec()).unwrap();
    assert_eq!(
        codec::validate_artifact_semantic(
            &mismatched.semantic_json,
            &mismatched.reference,
            &mismatched.payload
        )
        .unwrap_err()
        .code,
        PlanningErrorCode::InvalidEvent
    );
    mismatched = artifact.clone();
    mismatched.reference.semantic_digest = support::digest_digit('7');
    assert!(
        codec::validate_artifact_semantic(
            &mismatched.semantic_json,
            &mismatched.reference,
            &mismatched.payload
        )
        .is_err()
    );
    let before = state.clone();
    assert_eq!(
        reducer::apply_transition(&state, &transition, None)
            .unwrap_err()
            .code,
        PlanningErrorCode::InvalidEvent
    );
    assert_eq!(state, before);
    let draft = reducer::apply_transition(&state, &transition, Some(artifact.reference)).unwrap();
    assert_ne!(draft.root, state.root);
    assert_eq!(state, before);
    let mut freeze = PlanningCommand::FreezePlan {
        previous: support::plan_ref("P", 1),
        candidate: support::plan(
            "P",
            2,
            DeclarationState::Frozen,
            "Different",
            None,
            Some("T"),
        ),
        markdown_body: "# Frozen\n".into(),
    };
    assert_eq!(
        reducer::validate_command(&draft, &freeze).unwrap_err().code,
        PlanningErrorCode::SemanticTransitionChanged
    );
    let PlanningCommand::FreezePlan { candidate, .. } = &mut freeze else {
        unreachable!()
    };
    candidate.goal = support::text("Goal");
    let frozen = support::transition(&draft, &freeze, 2);
    let selection = PlanningCommand::SelectPlan {
        previous_selection: None,
        selected_plan: support::plan_ref("P", 2),
    };
    assert_eq!(
        reducer::validate_command(&frozen, &selection)
            .unwrap_err()
            .code,
        PlanningErrorCode::SelectionNotApproved
    );
    assert_eq!(frozen.root, reducer::state_root(&frozen).unwrap());
    let mut changed = frozen.clone();
    changed
        .plans
        .get_mut(&keelume_model::PlanId::new("P").unwrap())
        .unwrap()[0]
        .artifact
        .raw_digest = support::digest_digit('8');
    assert_ne!(frozen.root, reducer::state_root(&changed).unwrap());
}
