use keelume_model::{
    AcceptanceId, ActorId, ActorRef, AllowedAction, AllowedActionKind, AttemptId, AttemptState,
    FindingCategory, FindingId, FindingSeverity, FindingState, ObjectRef, PlanId, PlanRef,
    ProjectId, Revision, Sha256Digest, ValidatedText, WorkPackageId, WorkPackageSpecRef,
    canonicalize_json_value_v1,
};
use sha2::{Digest, Sha256};

use super::{
    FindingAcceptedAttemptV1, FindingAttemptAuthorizationV1, FindingAttemptBaselineV1,
    FindingCommandEnvelopeV1, FindingCommandV1, FindingCompiler, FindingContinuationV1,
    FindingCorrectionModeV1, FindingCorrectiveTargetV1, FindingDispositionDraftV1,
    FindingEligibilityV1, FindingErrorCodeV1, FindingErrorV1, FindingGateV1, FindingImpactV1,
    FindingMutationBasisV1, FindingMutationQuoteV1, FindingNextActionV1, FindingOriginRoleV1,
    FindingRecordDraftV1, FindingRecordV1, FindingResolutionProofV1, reducer, roots, wire,
};

fn id<T>(
    value: &str,
    constructor: impl FnOnce(String) -> Result<T, keelume_model::ModelError>,
) -> T {
    constructor(value.to_owned()).expect("fixture ID is valid")
}

fn literal_digest(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

#[test]
fn modern_finding_classification_rejects_alias_unknown_and_statement_drift() {
    use super::{FindingAttemptEventFactV1, FindingAttemptIdentityFactV1, FindingReviewOriginV3};
    use crate::identity::{ParticipantBasisV3, ReviewIdentityV3};
    use keelume_model::{
        ExecutorFactsV3, ExecutorSourceV3, ParticipantRoleV3, ParticipantV3, QualifiedExecutorV3,
        RepoRelativePath,
    };
    use serde_json::json;
    let digest = |value: &str| roots::digest(value.as_bytes());
    let primary = ActorRef {
        session_id: id("same-session", ActorId::new),
        agent_id: None,
    };
    let reviewer = ActorRef {
        session_id: primary.session_id.clone(),
        agent_id: Some(id("reviewer", ActorId::new)),
    };
    let executor = |actor: &ActorRef, key: &str| ExecutorFactsV3 {
        schema_version: 3,
        actor: actor.clone(),
        context_id: id(key, ActorId::new),
        parent_context_id: None,
        executor: QualifiedExecutorV3 {
            qualification_domain: digest("trusted-domain"),
            namespace: id("codex", ActorId::new),
            executor_id: id(key, ActorId::new),
        },
        source: ExecutorSourceV3 {
            relative_path: RepoRelativePath::new(format!("{key}.jsonl")).unwrap(),
            record_line: 2,
            metadata_digest: digest(key),
            record_digest: digest("synthetic-source"),
        },
    };
    let implementer = executor(&primary, "implementer");
    let participants = ParticipantBasisV3::extend(
        None,
        digest("content"),
        &primary,
        vec![ParticipantV3 {
            actor: primary.clone(),
            role: ParticipantRoleV3::Implementer,
            executor: Some(implementer.clone()),
        }],
    )
    .unwrap();
    let mut draft = FindingRecordDraftV1 {
        review_origin: None,
        acceptance_ids: vec![],
        category: FindingCategory::EdgeCase,
        finding_id: id("F-SOURCE", FindingId::new),
        origin_attempt_id: Some(id("A-SOURCE", AttemptId::new)),
        plan_ref: PlanRef {
            plan_id: id("PLAN", PlanId::new),
            revision: Revision::new(1).unwrap(),
        },
        work_package_spec_ref: WorkPackageSpecRef {
            work_package_id: id("TASK", WorkPackageId::new),
            revision: Revision::new(1).unwrap(),
        },
        summary: ValidatedText::new("complete Finding disposition").unwrap(),
    };
    let fixed = digest("fixed-candidate");
    let disposition = roots::digest(&roots::canonical_bytes(&json!({"algorithm":"keelume-finding-review-disposition-v3",
        "draft":draft,"origin_role":"reviewer","severity":"minor","impact":"none","correction_mode":"none"})).unwrap());
    let source = json!({"schema_version":3,"executor":executor(&reviewer, "reviewer"),"transmitter":primary,
        "owner_kind":"finding","candidate_root":fixed,"participant_basis_root":participants.root(),
        "disposition_digest":disposition,"review_coverage_root":null,"packet_index":null});
    draft.review_origin = Some(FindingReviewOriginV3 {
        schema_version: 3,
        identity: ReviewIdentityV3::from_json(source.clone()).unwrap(),
        command_intent_digest: digest("caller"),
    });
    let observed = FindingAttemptEventFactV1 {
        sequence: 1,
        expected_state_root: digest("before"),
        state_root: digest("after"),
        baseline: FindingAttemptBaselineV1 {
            attempt_id: draft.origin_attempt_id.clone().unwrap(),
            attempt_state: AttemptState::ReviewPending,
            attempt_record_root: digest("attempt"),
            fixed_diff_root: Some(fixed),
            historical_fixed_diff_count: 1,
            lifecycle_count: 0,
            review_count: 0,
        },
        identity: FindingAttemptIdentityFactV1 {
            attempt_id: draft.origin_attempt_id.clone().unwrap(),
            project_id: id("PROJECT", ProjectId::new),
            plan_ref: draft.plan_ref.clone(),
            work_package_spec_ref: draft.work_package_spec_ref.clone(),
            implementer: primary.clone(),
            participant_basis: Some(participants.clone()),
        },
        progress: super::FindingAttemptProgressFactV1::default(),
    };
    let classify = |draft: &FindingRecordDraftV1, observed: &FindingAttemptEventFactV1| {
        super::compiler::classification_origin_from_event(
            &primary,
            draft,
            FindingOriginRoleV1::Reviewer,
            Some(observed),
        )
    };
    assert_eq!(
        classify(&draft, &observed).unwrap(),
        Some(AttemptState::ReviewPending)
    );
    let record = super::compiler::classified_record_from_origin_state(
        &primary,
        &draft,
        FindingOriginRoleV1::Reviewer,
        Some(AttemptState::ReviewPending),
    )
    .unwrap();
    assert_eq!(record.opened_by(), &reviewer);
    for field in [
        "candidate_root",
        "disposition_digest",
        "participant_basis_root",
    ] {
        let mut wrong = draft.clone();
        let mut identity = source.clone();
        identity[field] = json!(digest("wrong"));
        wrong.review_origin.as_mut().unwrap().identity =
            ReviewIdentityV3::from_json(identity).unwrap();
        assert!(classify(&wrong, &observed).is_err(), "{field}");
    }
    for facts in [
        implementer.clone(),
        {
            let mut alias = executor(&reviewer, "reviewer");
            alias.executor = implementer.executor.clone();
            alias
        },
        {
            let mut unknown = executor(&reviewer, "reviewer");
            unknown.executor.qualification_domain = digest("other-domain");
            unknown
        },
    ] {
        let mut wrong = draft.clone();
        let mut identity = source.clone();
        identity["executor"] = json!(facts);
        wrong.review_origin.as_mut().unwrap().identity =
            ReviewIdentityV3::from_json(identity).unwrap();
        assert!(classify(&wrong, &observed).is_err());
    }
    let mut wrong = draft.clone();
    wrong.summary = ValidatedText::new("changed disposition").unwrap();
    assert!(classify(&wrong, &observed).is_err());
    let mut stale = observed.clone();
    stale.baseline.attempt_state = AttemptState::Accepted;
    assert!(classify(&draft, &stale).is_err());
    let mut unknown = observed.clone();
    unknown.identity.participant_basis = Some(
        ParticipantBasisV3::extend(
            Some(&participants),
            digest("content2"),
            &primary,
            vec![
                ParticipantV3 {
                    actor: primary.clone(),
                    role: ParticipantRoleV3::Implementer,
                    executor: Some(implementer),
                },
                ParticipantV3 {
                    actor: id_actor("unknown"),
                    role: ParticipantRoleV3::Contributor,
                    executor: None,
                },
            ],
        )
        .unwrap(),
    );
    let mut bound = draft.clone();
    let mut identity = source;
    identity["participant_basis_root"] =
        json!(unknown.identity.participant_basis.as_ref().unwrap().root());
    bound.review_origin.as_mut().unwrap().identity = ReviewIdentityV3::from_json(identity).unwrap();
    assert!(classify(&bound, &unknown).is_err());
    fn id_actor(name: &str) -> ActorRef {
        ActorRef {
            session_id: id(name, ActorId::new),
            agent_id: None,
        }
    }
}

#[test]
fn workset_policy_attempt_projection_keeps_strict_record_shape() {
    use keelume_model::{canonical::CanonicalPayload, event::StoredEvent};
    use serde_json::{Value, json};
    let digest = Sha256Digest::new(literal_digest(b"projection-only")).unwrap();
    let actor = ActorRef {
        session_id: ActorId::new("PROJECTION").unwrap(),
        agent_id: None,
    };
    let commit = "0000000000000000000000000000000000000001";
    // Shape-only input: deliberately not a sealed Attempt event. End-to-end
    // checked acquisition separately proves policy legality and root bindings.
    let mut record = json!({
        "attempt": {
            "schema_version": 1, "id": "A-1", "project_id": "P",
            "plan": {"plan_id":"PLAN", "revision":1},
            "work_package_spec": {"work_package_id":"TASK", "revision":1},
            "workspace": {
                "project_id":"P", "canonical_root":"/tmp/canonical",
                "implementation_root":"/tmp/worktree", "git_common_dir":"/tmp/common",
                "head":{"kind":"branch", "name":"main", "commit":commit},
                "base_commit":commit
            },
            "base_commit":commit, "capsule_digest":digest, "allowed_paths":["src"],
            "codex_task_source":null, "state":"in_progress", "checkpoint":null,
            "implementation_commit":null
        },
        "implementer":actor, "workspace_receipt":{}, "baseline_inventory":{},
        "fixed_diff":null, "fixed_diff_root":null
    });
    for name in [
        "plan_provenance_root",
        "work_package_spec_readiness_root",
        "start_quote_root",
        "capsule_authorization_root",
        "confirmation_root",
        "workspace_receipt_root",
        "baseline_inventory_root",
        "record_root",
    ] {
        record[name] = json!(digest);
    }
    for name in [
        "checkpoint_receipts",
        "checkpoint_roots",
        "historical_fixed_diff_roots",
        "review_receipts",
        "review_roots",
        "lifecycle_receipts",
        "lifecycle_roots",
    ] {
        record[name] = json!([]);
    }
    let event_for = |record: Value| {
        let payload = json!({
            "schema_version":1, "action":"keelume.attempt.start", "request_digest":digest,
            "expected_state_root":digest, "resulting_state_root":digest, "record":record,
            "start_quote":null, "capsule_authorization":null, "confirmation":null,
            "checkpoint":null, "fixed_diff":null, "review":null, "lifecycle":null
        });
        StoredEvent {
            protocol: keelume_model::NG_PROTOCOL.to_owned(),
            generation_id: keelume_model::GenerationId::new(format!("sha256:{}", "1".repeat(64)))
                .unwrap(),
            schema_version: 1,
            sequence: 1,
            previous_digest: None,
            operation_id: digest.clone(),
            draft_digest: digest.clone(),
            actor: keelume_model::DeclaredRef::new("projection/event").unwrap(),
            action: ValidatedText::new("keelume.attempt.start").unwrap(),
            subjects: vec![ObjectRef::Attempt {
                attempt_id: AttemptId::new("A-1").unwrap(),
            }],
            artifacts: vec![],
            event_digest: digest.clone(),
            payload: CanonicalPayload::new(canonicalize_json_value_v1(&payload).unwrap()).unwrap(),
        }
    };
    let decode = |record| wire::decode_attempt_replay_anchor(&event_for(record));
    let legacy = decode(record.clone()).unwrap();
    record["workset_policy"] = json!({"version":1, "profile":"none", "effective_rules":[]});
    let explicit = decode(record.clone()).unwrap();
    assert_eq!(legacy.baseline, explicit.baseline);
    for progress in [&legacy.progress_delta, &explicit.progress_delta] {
        assert!(progress.last_submit.is_none());
        assert!(progress.last_review.is_none());
        assert!(progress.last_changes_requested.is_none());
        assert!(progress.last_resume.is_none());
        assert!(progress.last_abort.is_none());
    }
    // Finding's projection only: rebind is not lifecycle progress; recovery
    // exit contributes the real Abort ordinal/sequence. The App witness uses
    // actual sealed events and separately checks that the Finding stays Open.
    let mut event = event_for(record.clone());
    event.sequence = 19;
    event.action = ValidatedText::new("keelume.attempt.recover").unwrap();
    let mut payload: Value = serde_json::from_slice(event.payload.as_bytes()).unwrap();
    payload["action"] = json!("keelume.attempt.recover");
    event.payload = CanonicalPayload::new(canonicalize_json_value_v1(&payload).unwrap()).unwrap();
    let rebound = wire::decode_attempt_replay_anchor(&event).unwrap();
    assert!(rebound.progress_delta.last_submit.is_none());
    assert!(rebound.progress_delta.last_review.is_none());
    assert!(rebound.progress_delta.last_changes_requested.is_none());
    assert!(rebound.progress_delta.last_resume.is_none());
    assert!(rebound.progress_delta.last_abort.is_none());
    payload["record"]["attempt"]["state"] = json!("aborted");
    payload["lifecycle"] = json!({"action":"abort", "root":digest});
    payload["record"]["lifecycle_receipts"] = json!([
        {"action":"resume", "root":digest}, payload["lifecycle"].clone()
    ]);
    event.payload = CanonicalPayload::new(canonicalize_json_value_v1(&payload).unwrap()).unwrap();
    let exited = wire::decode_attempt_replay_anchor(&event).unwrap();
    let abort = exited.progress_delta.last_abort.unwrap();
    assert_eq!((abort.sequence, abort.ordinal), (19, 2));
    assert!(exited.progress_delta.last_submit.is_none());
    assert!(exited.progress_delta.last_review.is_none());
    assert!(exited.progress_delta.last_changes_requested.is_none());
    assert!(exited.progress_delta.last_resume.is_none());
    let mut null = record.clone();
    null["workset_policy"] = Value::Null;
    assert!(decode(null).is_err());
    record["unknown_record_field"] = json!(true);
    assert!(decode(record).is_err());
}

// Seeded pure-policy inputs only, not evidence for checked construction,
// owner replay, Store hash chains, or corrective approval authority.
fn finding_policy_seed() -> (
    super::FindingPolicyFactsV1,
    super::FindingReplayV1,
    PlanRef,
    WorkPackageSpecRef,
) {
    use keelume_model::{
        AcceptanceCriterion, AcceptanceScenario, DeclarationState, RequirementClaim, RequirementId,
        RequirementKind,
    };
    use std::collections::{BTreeMap, BTreeSet};
    let saved = wire::decode_payload(
        include_str!("tests/finding_record_payload.json")
            .trim_end()
            .as_bytes(),
    )
    .unwrap();
    let project = saved.request.mutation_quote.basis.project_id.clone();
    let record = saved.record;
    let original_plan = record.plan_ref.clone();
    let original_work_package = record.work_package_spec_ref.clone();
    let plan = PlanRef {
        plan_id: original_plan.plan_id.clone(),
        revision: Revision::new(2).unwrap(),
    };
    let work_package = WorkPackageSpecRef {
        work_package_id: original_work_package.work_package_id.clone(),
        revision: Revision::new(2).unwrap(),
    };
    let requirements = ["R-1", "R-2"]
        .into_iter()
        .map(|name| RequirementClaim {
            id: id(name, RequirementId::new),
            title: ValidatedText::new(name).unwrap(),
            kind: RequirementKind::Behavior,
            owner_work_package_id: work_package.work_package_id.clone(),
        })
        .collect::<Vec<_>>();
    let acceptance = requirements
        .iter()
        .enumerate()
        .map(|(index, requirement)| AcceptanceCriterion {
            id: id(&format!("AC-{}", index + 1), AcceptanceId::new),
            requirement_ids: vec![requirement.id.clone()],
            scenario: AcceptanceScenario::Success,
            statement: ValidatedText::new(requirement.id.as_str()).unwrap(),
        })
        .collect::<Vec<_>>();
    let mut plans = BTreeMap::new();
    let mut work_package_specs = BTreeMap::new();
    for revision in 1..=2 {
        let plan_ref = PlanRef {
            plan_id: plan.plan_id.clone(),
            revision: Revision::new(revision).unwrap(),
        };
        let work_package_ref = WorkPackageSpecRef {
            work_package_id: work_package.work_package_id.clone(),
            revision: Revision::new(revision).unwrap(),
        };
        plans.insert(
            (plan.plan_id.as_str().to_owned(), revision),
            super::FindingPlanPolicyFactV1 {
                reference: plan_ref.clone(),
                previous: (revision == 2).then(|| original_plan.clone()),
                state: DeclarationState::Approved,
                semantic_digest: Sha256Digest::zero(),
                work_package_ids: BTreeSet::from([work_package.work_package_id.clone()]),
                requirements: requirements.clone(),
            },
        );
        work_package_specs.insert(
            (work_package.work_package_id.as_str().to_owned(), revision),
            super::FindingWorkPackagePolicyFactV1 {
                reference: work_package_ref,
                previous: (revision == 2).then(|| original_work_package.clone()),
                plan_ref,
                state: DeclarationState::Approved,
                semantic_digest: Sha256Digest::zero(),
                owned_requirements: requirements
                    .iter()
                    .map(|requirement| requirement.id.clone())
                    .collect(),
                acceptance: acceptance.clone(),
            },
        );
    }
    let events = (1u64..=3)
        .map(|sequence| {
            let event_digest = crate::compile::sha256(&sequence.to_be_bytes());
            keelume_model::event::StoredEvent {
                protocol: keelume_model::NG_PROTOCOL.to_owned(),
                generation_id: keelume_model::GenerationId::new(format!(
                    "sha256:{}",
                    "1".repeat(64)
                ))
                .unwrap(),
                schema_version: 1,
                sequence,
                previous_digest: None,
                operation_id: event_digest.clone(),
                draft_digest: Sha256Digest::zero(),
                actor: keelume_model::DeclaredRef::new("policy/event").unwrap(),
                action: ValidatedText::new("policy.fixture").unwrap(),
                subjects: vec![],
                artifacts: vec![],
                payload: keelume_model::canonical::CanonicalPayload::new(b"{}".to_vec()).unwrap(),
                event_digest,
            }
        })
        .collect::<Vec<_>>();
    let facts = super::FindingPolicyFactsV1 {
        project_id: project.clone(),
        project_semantic_digest: Sha256Digest::zero(),
        head_sequence: 3,
        head_event_digest: Some(events[2].event_digest.clone()),
        event_source_root: super::compiler::policy_event_source_root(&events),
        plans,
        work_package_specs,
        selections: vec![
            crate::planning::draft::PlanningSelectionFact {
                sequence: 1,
                previous_selection: None,
                selected_plan: original_plan.clone(),
                event_digest: events[0].event_digest.clone(),
            },
            crate::planning::draft::PlanningSelectionFact {
                sequence: 2,
                previous_selection: Some(original_plan),
                selected_plan: plan.clone(),
                event_digest: events[1].event_digest.clone(),
            },
        ],
        approvals: vec![],
        accepted: vec![],
        work_package_spec_state_roots: vec![
            (0, Sha256Digest::zero()),
            (2, crate::compile::sha256(b"work_package-head")),
        ],
        attempt_initial_root: Sha256Digest::zero(),
        attempt_head_root: Sha256Digest::zero(),
        attempt_events: vec![],
        active_root_demands: vec![],
    };
    let records = BTreeMap::from([(record.finding_id.clone(), record)]);
    let state_root = roots::state_root(&project, records.values()).unwrap();
    let replay = super::FindingReplayV1 {
        state: super::FindingStateV1 {
            project_id: project,
            records,
            state_root,
        },
        baselines: BTreeMap::new(),
        tips: BTreeMap::new(),
        events,
        attempt_head_root: Sha256Digest::zero(),
    };
    (facts, replay, plan, work_package)
}

fn refresh_policy_records(replay: &mut super::FindingReplayV1) {
    for record in replay.state.records.values_mut() {
        record.record_root = roots::record_root(record).unwrap();
    }
    replay.state.state_root =
        roots::state_root(&replay.state.project_id, replay.state.records.values()).unwrap();
}

#[test]
fn finding_policy_v2_basis_and_transition_contract() {
    use super::policy::FindingPolicyCursorV1;
    let (facts, mut replay, plan, current_work_package) = finding_policy_seed();
    let original = replay.state.records.values().next().unwrap().clone();
    let active = crate::compile::sha256(b"checked active fixture root");
    let mut cursor = FindingPolicyCursorV1::new(&facts).unwrap();
    cursor.advance_to_head().unwrap();
    let mut quote = FindingMutationQuoteV1 {
        schema_version: 2,
        actor: original.opened_by.clone(),
        affected_attempt_ids: vec![],
        basis: FindingMutationBasisV1 {
            active_root: active.clone(),
            attempt_state_root: Some(cursor.view().attempt_state_root().clone()),
            finding_record_root: Some(original.record_root.clone()),
            origin_attempt_baseline: None,
            plan_ref: plan.clone(),
            project_id: replay.state.project_id.clone(),
            work_package_spec_ref: original.work_package_spec_ref.clone(),
            work_package_spec_state_root: cursor.view().work_package_spec_state_root().clone(),
        },
        command: FindingCommandV1::Disposition {
            finding_id: original.finding_id.clone(),
            decision: FindingDispositionDraftV1::Invalidate {
                note: ValidatedText::new("withdrawn finding").unwrap(),
            },
        },
        command_root: Sha256Digest::zero(),
        expected_finding_state_root: replay.state.state_root.clone(),
        finding_id: original.finding_id.clone(),
        resolution_readiness: None,
        quote_root: Sha256Digest::zero(),
    };
    let reroot = |quote: &mut FindingMutationQuoteV1| {
        quote.command_root = roots::command_root(&quote.command).unwrap();
        quote.quote_root = roots::quote_root(quote).unwrap();
    };
    reroot(&mut quote);
    assert_eq!(
        cursor
            .view()
            .validate_v2_quote(&replay.state, None, &quote, &active)
            .unwrap(),
        original
    );
    assert!(super::FindingGate::authorize_finding_command(quote.actor.clone(), &quote).is_ok());
    let mut other_actor = quote.actor.clone();
    other_actor.agent_id = Some(id("OTHER-AGENT", ActorId::new));
    assert_eq!(other_actor.session_id, quote.actor.session_id);
    assert_eq!(
        super::FindingGate::authorize_finding_command(other_actor, &quote)
            .unwrap_err()
            .code,
        FindingErrorCodeV1::ActorMismatch
    );
    // Rehash each changed quote so rejection is not merely a hash mismatch.
    for mutation in 0..9 {
        let mut changed = quote.clone();
        match mutation {
            0 => changed.basis.active_root = Sha256Digest::zero(),
            1 => changed.basis.work_package_spec_state_root = Sha256Digest::zero(),
            2 => changed.basis.attempt_state_root = None,
            3 => changed.expected_finding_state_root = Sha256Digest::zero(),
            4 => changed.basis.finding_record_root = Some(Sha256Digest::zero()),
            5 => changed.basis.work_package_spec_ref = current_work_package.clone(),
            6 => changed.basis.plan_ref = original.plan_ref.clone(),
            7 => changed
                .affected_attempt_ids
                .push(id("UNRELATED-ATTEMPT", AttemptId::new)),
            8 => changed.schema_version = 1,
            _ => unreachable!(),
        }
        reroot(&mut changed);
        assert!(
            cursor
                .view()
                .validate_v2_quote(&replay.state, None, &changed, &active)
                .is_err(),
            "mutation {mutation}"
        );
    }
    for command in [
        FindingCommandV1::Reopen {
            finding_id: original.finding_id.clone(),
            note: ValidatedText::new("already open").unwrap(),
        },
        FindingCommandV1::Disposition {
            finding_id: original.finding_id.clone(),
            decision: FindingDispositionDraftV1::Defer {
                note: ValidatedText::new("defer blocker").unwrap(),
            },
        },
        FindingCommandV1::Disposition {
            finding_id: original.finding_id.clone(),
            decision: FindingDispositionDraftV1::Promote {
                note: ValidatedText::new("promote blocker").unwrap(),
                plan_ref: plan.clone(),
            },
        },
    ] {
        let mut changed = quote.clone();
        changed.command = command;
        reroot(&mut changed);
        assert_eq!(
            cursor
                .view()
                .validate_v2_quote(&replay.state, None, &changed, &active)
                .unwrap_err()
                .code,
            FindingErrorCodeV1::IllegalTransition
        );
    }
    let evaluation = FindingCompiler::evaluate_current(
        &facts,
        &replay,
        &plan,
        std::slice::from_ref(&current_work_package),
    )
    .unwrap();
    let blockers = replay.active_blockers(&evaluation, &plan).unwrap();
    assert_eq!(
        blockers
            .iter()
            .map(|record| record.finding_id().as_str())
            .collect::<Vec<_>>(),
        ["F-1"]
    );
    // The legal reopen branch is Deferred -> Open, never Resolved -> Open.
    let deferred = replay.state.records.get_mut(original.finding_id()).unwrap();
    deferred.category = FindingCategory::Optimization;
    deferred.severity = FindingSeverity::Minor;
    deferred.impact = FindingImpactV1::None;
    deferred.correction_mode = FindingCorrectionModeV1::None;
    deferred.acceptance_ids.clear();
    reducer::transition(deferred, FindingState::Deferred).unwrap();
    refresh_policy_records(&mut replay);
    quote.basis.finding_record_root = Some(
        replay.state.records[original.finding_id()]
            .record_root
            .clone(),
    );
    quote.expected_finding_state_root = replay.state.state_root.clone();
    quote.command = FindingCommandV1::Reopen {
        finding_id: original.finding_id.clone(),
        note: ValidatedText::new("reconsider deferred note").unwrap(),
    };
    reroot(&mut quote);
    assert_eq!(
        cursor
            .view()
            .validate_v2_quote(&replay.state, None, &quote, &active)
            .unwrap()
            .state,
        FindingState::Deferred
    );
}

#[test]
fn finding_policy_current_core_contract() {
    use super::FindingWorkPackageCompatibilityV1 as Compatibility;
    let (mut facts, mut replay, plan, work_package) = finding_policy_seed();
    let first_id = id("F-1", FindingId::new);
    let second_id = id("F-2", FindingId::new);
    let safety_id = id("F-3", FindingId::new);
    let initial = FindingCompiler::evaluate_current(
        &facts,
        &replay,
        &plan,
        std::slice::from_ref(&work_package),
    )
    .unwrap();
    assert_eq!(initial.work_package_blockers().len(), 1);
    assert_eq!(
        initial.work_package_blockers()[&first_id].compatibility(),
        Compatibility::Exact
    );
    assert_eq!(initial.finding_state_root(), replay.state.state_root());
    let original = replay.state.records[&first_id].clone();
    {
        use super::FindingCurrentBasisV1::Effective;
        use super::policy::FindingPolicyCursorV1;

        // Pure applicability observations: an effective caller can select the
        // origin or a successor spec across Plan IDs. These seeds contain no
        // Direct/Carried readiness proof or owner-produced approval history.
        let mut switched = facts.clone();
        let cross_plan = PlanRef {
            plan_id: id("CROSS-PLAN", PlanId::new),
            revision: Revision::new(1).unwrap(),
        };
        let cross_key = (cross_plan.plan_id.as_str().to_owned(), 1);
        let mut target = facts.plans[&(plan.plan_id.as_str().to_owned(), 2)].clone();
        target.reference = cross_plan.clone();
        target.previous = None;
        switched.plans.insert(cross_key.clone(), target);
        switched.selections[1].selected_plan = cross_plan.clone();
        switched
            .work_package_specs
            .get_mut(&(work_package.work_package_id.as_str().to_owned(), 2))
            .unwrap()
            .plan_ref = cross_plan.clone();
        let unrelated_work_package = id("UNRELATED-TASK", WorkPackageId::new);
        for current in [original.work_package_spec_ref(), &work_package] {
            let evaluated = FindingCompiler::evaluate_current(
                &switched,
                &replay,
                &cross_plan,
                std::slice::from_ref(current),
            )
            .unwrap();
            assert_eq!(evaluated.work_package_blockers().len(), 1);
            let blocker = &evaluated.work_package_blockers()[&first_id];
            assert_eq!(blocker.record_root(), original.record_root());
            assert_eq!(blocker.compatibility(), Compatibility::Exact);
            assert_eq!(
                blocker.current_work_package_spec_ref().as_ref(),
                Some(current)
            );
            assert!(!blocker.corrective_target_current());
            assert!(
                replay
                    .current(
                        Some(&evaluated),
                        Effective,
                        &cross_plan,
                        Some(&unrelated_work_package),
                    )
                    .unwrap()
                    .is_empty()
            );
        }

        // Applicability does not relax the independent same-Plan corrective
        // ancestry check, which rejects before requiring approval evidence.
        let mut cursor = FindingPolicyCursorV1::new(&switched).unwrap();
        cursor.advance_to_head().unwrap();
        assert_eq!(
            cursor
                .view()
                .obligations
                .validate_corrective_target(&original, &work_package)
                .unwrap_err()
                .code,
            FindingErrorCodeV1::CorrectiveLineageMismatch
        );
        drop(cursor);

        // Event-time impact uses the same selected WorkPackage membership. Only the
        // matching in-progress Attempt is affected, never an unrelated WorkPackage
        // or a terminated Attempt; facts at sequence 3 are not visible before 3.
        let mut with_attempts = switched.clone();
        for (name, work_package_id, state) in [
            (
                "CROSS-ACTIVE",
                work_package.work_package_id.clone(),
                AttemptState::InProgress,
            ),
            (
                "OTHER-ACTIVE",
                unrelated_work_package.clone(),
                AttemptState::InProgress,
            ),
            (
                "CROSS-ABORTED",
                work_package.work_package_id.clone(),
                AttemptState::Aborted,
            ),
        ] {
            let attempt_id = id(name, AttemptId::new);
            with_attempts
                .attempt_events
                .push(super::FindingAttemptEventFactV1 {
                    sequence: 3,
                    expected_state_root: Sha256Digest::zero(),
                    state_root: Sha256Digest::zero(),
                    baseline: FindingAttemptBaselineV1 {
                        attempt_id: attempt_id.clone(),
                        attempt_state: state,
                        attempt_record_root: Sha256Digest::zero(),
                        fixed_diff_root: None,
                        historical_fixed_diff_count: 0,
                        lifecycle_count: 0,
                        review_count: 0,
                    },
                    identity: super::FindingAttemptIdentityFactV1 {
                        participant_basis: None,
                        attempt_id,
                        project_id: with_attempts.project_id.clone(),
                        plan_ref: cross_plan.clone(),
                        work_package_spec_ref: WorkPackageSpecRef {
                            work_package_id,
                            revision: work_package.revision,
                        },
                        implementer: original.opened_by.clone(),
                    },
                    progress: super::FindingAttemptProgressFactV1::default(),
                });
        }
        let invalidation = FindingCommandV1::Disposition {
            finding_id: first_id.clone(),
            decision: FindingDispositionDraftV1::Invalidate {
                note: ValidatedText::new("impact-only pure observation").unwrap(),
            },
        };
        let mut cursor = FindingPolicyCursorV1::new(&with_attempts).unwrap();
        cursor.advance_before(3).unwrap();
        assert!(
            cursor
                .view()
                .affected_attempt_ids(&original, &invalidation)
                .unwrap()
                .is_empty()
        );
        cursor.advance_to_head().unwrap();
        assert_eq!(
            cursor
                .view()
                .affected_attempt_ids(&original, &invalidation)
                .unwrap(),
            [id("CROSS-ACTIVE", AttemptId::new)]
        );
        drop(cursor);

        let missing =
            FindingCompiler::evaluate_current(&switched, &replay, &cross_plan, &[]).unwrap();
        assert_eq!(missing.work_package_blockers().len(), 1);
        assert_eq!(
            missing.work_package_blockers()[&first_id].record_root(),
            original.record_root()
        );
        assert_eq!(
            missing.work_package_blockers()[&first_id].compatibility(),
            Compatibility::NoCurrentWorkPackageSpec
        );

        // Once the selected cross-Plan target has inherited this WorkPackage, its
        // own successor cannot erase the obligation by removing the WorkPackage.
        let mut inherited = switched.clone();
        let mut removed = inherited.plans[&cross_key].clone();
        removed.reference.revision = Revision::new(2).unwrap();
        removed.previous = Some(cross_plan.clone());
        removed.work_package_ids.clear();
        removed.requirements.clear();
        let removed_plan = removed.reference.clone();
        inherited
            .plans
            .insert((removed_plan.plan_id.as_str().to_owned(), 2), removed);
        inherited
            .selections
            .push(crate::planning::draft::PlanningSelectionFact {
                sequence: 3,
                previous_selection: Some(cross_plan.clone()),
                selected_plan: removed_plan.clone(),
                event_digest: replay.events[2].event_digest.clone(),
            });
        let retained =
            FindingCompiler::evaluate_current(&inherited, &replay, &removed_plan, &[]).unwrap();
        assert_eq!(retained.work_package_blockers().len(), 1);
        assert_eq!(
            retained.work_package_blockers()[&first_id].record_root(),
            original.record_root()
        );
        assert_eq!(
            retained.work_package_blockers()[&first_id].compatibility(),
            Compatibility::RemovedWorkPackage
        );
        assert!(retained.active_plan_blocker_roots().is_empty());

        // The same catalog ancestry without the intermediate selection is
        // not evidence that this unrelated Plan ever inherited the WorkPackage.
        inherited.selections.remove(1);
        inherited.selections[1].previous_selection = Some(original.plan_ref.clone());
        let excluded =
            FindingCompiler::evaluate_current(&inherited, &replay, &removed_plan, &[]).unwrap();
        assert!(excluded.work_package_blockers().is_empty());
        assert!(
            replay
                .active_blockers(&excluded, &removed_plan)
                .unwrap()
                .is_empty()
        );

        let mut never_selected = switched.clone();
        never_selected.selections.remove(0);
        never_selected.selections[0].previous_selection = None;
        let excluded = FindingCompiler::evaluate_current(
            &never_selected,
            &replay,
            &cross_plan,
            std::slice::from_ref(&work_package),
        )
        .unwrap();
        assert!(excluded.work_package_blockers().is_empty());
        assert!(
            replay
                .active_blockers(&excluded, &cross_plan)
                .unwrap()
                .is_empty()
        );

        // A different WorkPackage, or no WorkPackage, in an unrelated Plan must not import
        // the original obligation as a RemovedWorkPackage/global pending blocker.
        for members in [vec![unrelated_work_package], vec![]] {
            let mut unrelated = switched.clone();
            let target = unrelated.plans.get_mut(&cross_key).unwrap();
            target.work_package_ids = members.into_iter().collect();
            target.requirements.clear();
            let excluded =
                FindingCompiler::evaluate_current(&unrelated, &replay, &cross_plan, &[]).unwrap();
            assert!(excluded.work_package_blockers().is_empty());
            assert!(
                replay
                    .active_blockers(&excluded, &cross_plan)
                    .unwrap()
                    .is_empty()
            );
        }
    }
    let mut second = original.clone();
    second.finding_id = second_id.clone();
    second.acceptance_ids = vec![id("AC-2", AcceptanceId::new)];
    replay.state.records.insert(second_id.clone(), second);
    let mut safety = original;
    safety.finding_id = safety_id.clone();
    safety.category = FindingCategory::SafetyOrIntegrity;
    safety.acceptance_ids.clear();
    replay.state.records.insert(safety_id.clone(), safety);
    replay
        .state
        .records
        .get_mut(&first_id)
        .unwrap()
        .corrective_work_package_spec_ref = Some(work_package.clone());
    refresh_policy_records(&mut replay);
    let work_package_key = (work_package.work_package_id.as_str().to_owned(), 2);
    let plan_key = (plan.plan_id.as_str().to_owned(), 2);
    facts
        .work_package_specs
        .get_mut(&work_package_key)
        .unwrap()
        .acceptance[1]
        .statement = ValidatedText::new("changed second obligation").unwrap();
    let evaluated = FindingCompiler::evaluate_current(
        &facts,
        &replay,
        &plan,
        std::slice::from_ref(&work_package),
    )
    .unwrap();
    assert_eq!(evaluated.work_package_blockers().len(), 3);
    assert_eq!(
        evaluated.work_package_blockers()[&first_id].compatibility(),
        Compatibility::Exact
    );
    assert_eq!(
        evaluated.work_package_blockers()[&second_id].compatibility(),
        Compatibility::ObligationDrift
    );
    assert_eq!(
        evaluated.work_package_blockers()[&safety_id].compatibility(),
        Compatibility::ObligationDrift
    );
    // A stored link without direct approval is not corrective permission;
    // each other open blocker remains independently present.
    assert!(!evaluated.work_package_blockers()[&first_id].corrective_target_current());
    facts
        .work_package_specs
        .get_mut(&work_package_key)
        .unwrap()
        .acceptance[1]
        .statement = ValidatedText::new("R-2").unwrap();
    facts.plans.get_mut(&plan_key).unwrap().requirements[1].title =
        ValidatedText::new("unrelated requirement changed").unwrap();
    let evaluated = FindingCompiler::evaluate_current(
        &facts,
        &replay,
        &plan,
        std::slice::from_ref(&work_package),
    )
    .unwrap();
    assert_eq!(
        evaluated.work_package_blockers()[&first_id].compatibility(),
        Compatibility::Exact
    );
    assert_eq!(
        evaluated.work_package_blockers()[&second_id].compatibility(),
        Compatibility::ObligationDrift
    );
    assert_eq!(
        evaluated.work_package_blockers()[&safety_id].compatibility(),
        Compatibility::ObligationDrift
    );
    facts.plans.get_mut(&plan_key).unwrap().requirements[0].kind =
        keelume_model::RequirementKind::Constraint;
    let evaluated = FindingCompiler::evaluate_current(
        &facts,
        &replay,
        &plan,
        std::slice::from_ref(&work_package),
    )
    .unwrap();
    assert_eq!(
        evaluated.work_package_blockers()[&first_id].compatibility(),
        Compatibility::ObligationDrift
    );
    let no_spec = FindingCompiler::evaluate_current(&facts, &replay, &plan, &[]).unwrap();
    assert_eq!(no_spec.work_package_blockers().len(), 3);
    assert!(
        no_spec
            .work_package_blockers()
            .values()
            .all(|row| row.compatibility() == Compatibility::NoCurrentWorkPackageSpec)
    );
    facts
        .plans
        .get_mut(&plan_key)
        .unwrap()
        .work_package_ids
        .clear();
    facts.plans.get_mut(&plan_key).unwrap().requirements.clear();
    let removed = FindingCompiler::evaluate_current(&facts, &replay, &plan, &[]).unwrap();
    assert_eq!(removed.work_package_blockers().len(), 3);
    assert!(
        removed
            .work_package_blockers()
            .values()
            .all(|row| row.compatibility() == Compatibility::RemovedWorkPackage)
    );
    replay.events[0].event_digest = crate::compile::sha256(b"different prefix, unchanged head");
    assert_eq!(
        FindingCompiler::evaluate_current(&facts, &replay, &plan, &[])
            .unwrap_err()
            .code,
        FindingErrorCodeV1::UpstreamAuthority
    );
}

#[test]
fn finding_policy_current_basis_contract() {
    use super::FindingCurrentBasisV1::{Effective, Origin};
    let (facts, mut replay, plan, work_package) = finding_policy_seed();
    let original = replay.state.records.values().next().unwrap().clone();
    for (name, state) in [
        ("F-OPEN-NOTE", FindingState::Open),
        ("F-DEFERRED-NOTE", FindingState::Deferred),
    ] {
        let mut note = original.clone();
        note.finding_id = id(name, FindingId::new);
        note.category = FindingCategory::Optimization;
        note.severity = FindingSeverity::Minor;
        note.impact = FindingImpactV1::None;
        note.correction_mode = FindingCorrectionModeV1::None;
        note.acceptance_ids.clear();
        note.state = state;
        replay.state.records.insert(note.finding_id.clone(), note);
    }
    refresh_policy_records(&mut replay);
    let evaluation = FindingCompiler::evaluate_current(
        &facts,
        &replay,
        &plan,
        std::slice::from_ref(&work_package),
    )
    .unwrap();
    let expected = ["F-1", "F-DEFERRED-NOTE", "F-OPEN-NOTE"];
    let effective = replay
        .current(Some(&evaluation), Effective, &plan, None)
        .unwrap();
    assert_eq!(
        effective
            .iter()
            .map(|record| record.finding_id().as_str())
            .collect::<Vec<_>>(),
        expected
    );
    assert!(
        effective
            .iter()
            .all(|record| record.plan_ref() == original.plan_ref())
    );
    let origin = replay
        .current(None, Origin, original.plan_ref(), None)
        .unwrap();
    assert_eq!(
        origin
            .iter()
            .map(|record| record.finding_id().as_str())
            .collect::<Vec<_>>(),
        expected
    );
    assert_eq!(
        replay
            .current(Some(&evaluation), Origin, original.plan_ref(), None)
            .unwrap(),
        origin
    );
    assert!(
        replay
            .current(None, Origin, &plan, None)
            .unwrap()
            .is_empty()
    );
    assert!(replay.current(None, Effective, &plan, None).is_err());
    assert!(
        replay
            .current(Some(&evaluation), Effective, original.plan_ref(), None)
            .is_err()
    );
    let work_package_rows = replay
        .current(
            Some(&evaluation),
            Effective,
            &plan,
            Some(&work_package.work_package_id),
        )
        .unwrap();
    assert_eq!(
        work_package_rows
            .iter()
            .map(|record| record.finding_id().as_str())
            .collect::<Vec<_>>(),
        expected
    );
    let unrelated = id("UNRELATED-TASK", WorkPackageId::new);
    assert!(
        replay
            .current(Some(&evaluation), Effective, &plan, Some(&unrelated))
            .unwrap()
            .is_empty()
    );
    assert!(
        replay
            .current(None, Origin, original.plan_ref(), Some(&unrelated))
            .unwrap()
            .is_empty()
    );
    let blockers = replay.active_blockers(&evaluation, &plan).unwrap();
    assert_eq!(
        blockers
            .iter()
            .map(|record| record.finding_id().as_str())
            .collect::<Vec<_>>(),
        ["F-1"]
    );
    assert!(
        evaluation
            .require_selected_work_package(&plan, &work_package)
            .is_ok()
    );
    assert!(
        evaluation
            .require_selected_work_package(&plan, original.work_package_spec_ref())
            .is_err()
    );
    assert!(
        replay
            .active_blockers(&evaluation, original.plan_ref())
            .is_err()
    );
    // Different typed source, identical sequence and digest headers.
    replay.events[0].payload =
        keelume_model::canonical::CanonicalPayload::new(br#"{"different":"source"}"#.to_vec())
            .unwrap();
    assert!(
        FindingCompiler::evaluate_current(
            &facts,
            &replay,
            &plan,
            std::slice::from_ref(&work_package)
        )
        .is_err()
    );
    assert!(
        replay
            .current(Some(&evaluation), Effective, &plan, None)
            .is_err()
    );
    assert!(
        replay
            .current(Some(&evaluation), Origin, original.plan_ref(), None)
            .is_err()
    );
    assert!(replay.active_blockers(&evaluation, &plan).is_err());
}

#[test]
fn finding_policy_prefix_and_lineage_contract() {
    use super::policy::FindingPolicyCursorV1;
    let (mut facts, mut replay, plan, work_package) = finding_policy_seed();
    let original_plan = facts.selections[0].selected_plan.clone();
    let original_work_package = replay
        .state
        .records
        .values()
        .next()
        .unwrap()
        .work_package_spec_ref
        .clone();
    let mut cursor = FindingPolicyCursorV1::new(&facts).unwrap();
    cursor.advance_before(2).unwrap();
    assert_eq!(
        cursor.view().obligations.selected_plan(),
        Some(&original_plan)
    );
    assert_eq!(
        cursor.view().work_package_spec_state_root(),
        &Sha256Digest::zero()
    );
    cursor.advance_before(3).unwrap();
    assert_eq!(cursor.view().obligations.selected_plan(), Some(&plan));
    assert_eq!(
        cursor.view().work_package_spec_state_root(),
        &facts.work_package_spec_state_roots[1].1
    );
    assert!(cursor.advance_before(2).is_err());
    assert!(
        cursor
            .view()
            .obligations
            .work_package_successor(&work_package, &original_work_package)
            .is_ok()
    );
    drop(cursor);
    // Synthetic forest defense only: owner producers require the latest
    // predecessor, so these branches are not lawful owner-history witnesses.
    let work_package_key = (work_package.work_package_id.as_str().to_owned(), 2);
    let mut branch = facts.work_package_specs[&work_package_key].clone();
    branch.reference.revision = Revision::new(3).unwrap();
    branch.previous = Some(original_work_package.clone());
    let branch_ref = branch.reference.clone();
    let branch_key = (work_package.work_package_id.as_str().to_owned(), 3);
    facts.work_package_specs.insert(branch_key.clone(), branch);
    let cursor = FindingPolicyCursorV1::new(&facts).unwrap();
    assert!(
        cursor
            .view()
            .obligations
            .work_package_successor(&branch_ref, &original_work_package)
            .is_ok()
    );
    assert_eq!(
        cursor
            .view()
            .obligations
            .work_package_successor(&branch_ref, &work_package)
            .unwrap_err()
            .code,
        FindingErrorCodeV1::CorrectiveLineageMismatch
    );
    drop(cursor);
    let mut plan_branch = facts.plans[&(plan.plan_id.as_str().to_owned(), 2)].clone();
    plan_branch.reference.revision = Revision::new(3).unwrap();
    plan_branch.previous = Some(original_plan);
    let plan_branch_ref = plan_branch.reference.clone();
    facts
        .plans
        .insert((plan.plan_id.as_str().to_owned(), 3), plan_branch);
    facts
        .selections
        .push(crate::planning::draft::PlanningSelectionFact {
            sequence: 3,
            previous_selection: Some(plan.clone()),
            selected_plan: plan_branch_ref.clone(),
            event_digest: replay.events[2].event_digest.clone(),
        });
    let record = replay.state.records.values_mut().next().unwrap();
    record.plan_ref = plan;
    record.work_package_spec_ref = work_package.clone();
    refresh_policy_records(&mut replay);
    let synthetic_branch = FindingCompiler::evaluate_current(
        &facts,
        &replay,
        &plan_branch_ref,
        std::slice::from_ref(&work_package),
    )
    .unwrap();
    // Even this defensive seed retains the same selected-origin WorkPackage;
    // non-descendant Plan ancestry is not evidence that its obligation ended.
    let record = replay.state.records.values().next().unwrap();
    assert_eq!(synthetic_branch.work_package_blockers().len(), 1);
    assert_eq!(
        synthetic_branch.work_package_blockers()[record.finding_id()].record_root(),
        record.record_root()
    );
    assert_eq!(
        synthetic_branch.work_package_blockers()[record.finding_id()].compatibility(),
        super::FindingWorkPackageCompatibilityV1::Exact
    );
    // Pure read-retention witness, not a canonical history producer. The
    // retained endpoints intentionally omit the original forest's root.
    let source = super::FindingSourceCut {
        sequence: 3,
        event_digest: facts.head_event_digest.clone(),
    };
    let mut cursor = FindingPolicyCursorV1::new(&facts).unwrap();
    cursor.advance_to_head().unwrap();
    let full_view = &cursor.view().obligations;
    let basis = super::FindingReadObligationsV1::retain(
        full_view,
        &source,
        replay.state.records(),
        &plan_branch_ref,
        std::slice::from_ref(&work_package),
    );
    assert!(basis.covers(replay.state.records()));
    assert_eq!(basis.plans.len(), 2);
    assert!(
        !basis
            .plan_lineage
            .contains_key(&(plan_branch_ref.plan_id.as_str().to_owned(), 1))
    );
    assert_eq!(
        basis
            .view()
            .evaluate(
                replay.state.records(),
                &plan_branch_ref,
                std::slice::from_ref(&work_package)
            )
            .unwrap(),
        synthetic_branch.decisions
    );
    let retired = super::FindingReadObligationsV1::retain(
        &basis.view(),
        &source,
        std::iter::empty(),
        &plan_branch_ref,
        std::slice::from_ref(&work_package),
    );
    assert_eq!(retired.selected_history.len(), 2); // Selected WorkPackage still owns Plan2.
    let mut unknown = record.clone();
    unknown.work_package_spec_ref.revision = Revision::new(99).unwrap();
    unknown.plan_ref.revision = Revision::new(99).unwrap();
    assert!(
        !basis.covers([&unknown]),
        "unknown references cannot mean absent obligations"
    );
    // A full admission can prove a reference absent; policy must retain its
    // normal short-circuit (unselected origin), not an earlier lookup error.
    let negative = super::FindingReadObligationsV1::retain(
        full_view,
        &source,
        [&unknown],
        &plan_branch_ref,
        std::slice::from_ref(&work_package),
    );
    assert!(negative.covers([&unknown]));
    assert_eq!(
        negative
            .view()
            .evaluate(
                [&unknown],
                &plan_branch_ref,
                std::slice::from_ref(&work_package)
            )
            .unwrap(),
        full_view
            .evaluate(
                [&unknown],
                &plan_branch_ref,
                std::slice::from_ref(&work_package)
            )
            .unwrap()
    );
    let empty = super::FindingReadObligationsV1::retain(
        &negative.view(),
        &source,
        std::iter::empty(),
        &plan_branch_ref,
        std::slice::from_ref(&work_package),
    );
    assert!(
        !empty.covers([&unknown]),
        "retired historical requirements must not accumulate"
    );
    drop(cursor);
    // RemovedWorkPackage still uses the full forest's selected membership interval.
    facts
        .plans
        .get_mut(&(plan_branch_ref.plan_id.as_str().to_owned(), 3))
        .unwrap()
        .work_package_ids
        .clear();
    let mut cursor = FindingPolicyCursorV1::new(&facts).unwrap();
    cursor.advance_to_head().unwrap();
    let full_view = &cursor.view().obligations;
    let removed = super::FindingReadObligationsV1::retain(
        full_view,
        &source,
        replay.state.records(),
        &plan_branch_ref,
        &[],
    );
    let expected = full_view
        .evaluate(replay.state.records(), &plan_branch_ref, &[])
        .unwrap();
    assert_eq!(
        removed
            .view()
            .evaluate(replay.state.records(), &plan_branch_ref, &[])
            .unwrap(),
        expected
    );
    assert_eq!(
        expected.work_package_blockers[record.finding_id()].compatibility(),
        super::FindingWorkPackageCompatibilityV1::RemovedWorkPackage
    );
    drop(cursor);
    let second = facts.work_package_specs.remove(&work_package_key).unwrap();
    facts
        .work_package_specs
        .get_mut(&branch_key)
        .unwrap()
        .previous = Some(work_package.clone());
    assert!(FindingPolicyCursorV1::new(&facts).is_err());
    facts.work_package_specs.insert(work_package_key, second);
    facts
        .work_package_specs
        .get_mut(&(work_package.work_package_id.as_str().to_owned(), 1))
        .unwrap()
        .previous = Some(branch_ref);
    assert!(FindingPolicyCursorV1::new(&facts).is_err());
}

fn digest(value: &str) -> Sha256Digest {
    Sha256Digest::new(value).unwrap()
}

fn assert_command(command: &FindingCommandV1, literal: &str, expected: &str) {
    assert_eq!(literal_digest(literal.as_bytes()), expected);
    assert_eq!(roots::command_root(command).unwrap().as_str(), expected);
}

#[test]
fn finding_quote_version_contract() {
    let literal = include_str!("tests/finding_record_payload.json");
    assert_eq!(
        literal_digest(literal.as_bytes()),
        "sha256:b2a590803315058f7be4548554794b067ebe7d7218850ae5286003918eb595ea"
    );
    let saved = wire::decode_payload(literal.trim_end().as_bytes()).unwrap();
    assert_eq!(saved.request.mutation_quote.schema_version, 1);
    assert_eq!(
        roots::request_root(&saved.request).unwrap(),
        saved.request_digest
    );
    assert_eq!(
        wire::encode_payload(
            &saved.request,
            &saved.request_digest,
            saved.previous_record_root.as_ref(),
            &saved.record,
            &saved.resulting_state_root,
        )
        .unwrap()
        .as_bytes(),
        literal.trim_end().as_bytes()
    );

    let mut changed = saved.request.clone();
    changed.mutation_quote.schema_version = 2;
    // Relabelling a saved v1 quote must not preserve its authority hash.
    let relabelled = serde_json::to_vec(&changed).unwrap();
    assert!(wire::decode_envelope(&relabelled).is_err());

    // Independent preimage construction protects the version-bound domain;
    // it deliberately does not call the production quote-root helper.
    let mut preimage = serde_json::to_value(&changed.mutation_quote).unwrap();
    let fields = preimage.as_object_mut().unwrap();
    fields.remove("quote_root");
    fields.insert("algorithm".into(), "keelume-finding-quote-root-v2".into());
    let expected = literal_digest(&canonicalize_json_value_v1(&preimage).unwrap());
    assert_eq!(
        expected,
        "sha256:fbba5e5ae61c9b2a9e8c5f689289d8798529fb3de5ca1b24d049cf0c6a1ada9c"
    );
    changed.mutation_quote.quote_root = digest(&expected);
    assert_eq!(
        roots::quote_root(&changed.mutation_quote).unwrap().as_str(),
        expected
    );
    let encoded = wire::encode_envelope(&changed).unwrap();
    assert_eq!(wire::decode_envelope(&encoded).unwrap(), changed);
    assert_eq!(changed.schema_version, 1);
    let request_digest = roots::request_root(&changed).unwrap();
    assert_ne!(request_digest, saved.request_digest);
    let payload = wire::encode_payload(
        &changed,
        &request_digest,
        saved.previous_record_root.as_ref(),
        &saved.record,
        &saved.resulting_state_root,
    )
    .unwrap();
    assert_eq!(
        wire::decode_payload(payload.as_bytes()).unwrap().request,
        changed
    );

    for version in [0, 1, 3] {
        let mut invalid = changed.clone();
        invalid.mutation_quote.schema_version = version;
        assert!(wire::decode_envelope(&serde_json::to_vec(&invalid).unwrap()).is_err());
    }
    changed.schema_version = 2;
    assert!(wire::encode_envelope(&changed).is_err());
    assert!(wire::decode_envelope(&serde_json::to_vec(&changed).unwrap()).is_err());
}

#[test]
fn finding_vector_contract() {
    const RECORD: &str = "{\"acceptance_ids\":[\"AC-1\"],\"algorithm\":\"keelume-finding-record-root-v1\",\"category\":\"current_ac_blocker\",\"correction_mode\":\"new_work_package_revision\",\"corrective_plan_ref\":null,\"corrective_work_package_spec_ref\":null,\"disposition_note\":null,\"finding_id\":\"F-1\",\"impact\":\"work_package\",\"opened_by\":{\"agent_id\":null,\"session_id\":\"S-1\"},\"origin_attempt_id\":null,\"origin_role\":\"human\",\"plan_ref\":{\"plan_id\":\"P-1\",\"revision\":1},\"promotion_plan_ref\":null,\"resolution_attempt_id\":null,\"resolution_readiness_root\":null,\"severity\":\"blocking\",\"state\":\"open\",\"summary\":\"accepted behavior regressed\",\"work_package_spec_ref\":{\"revision\":1,\"work_package_id\":\"T-1\"}}";
    const EMPTY_STATE: &str =
        "{\"algorithm\":\"keelume-finding-state-root-v1\",\"project_id\":\"CPBN\",\"records\":[]}";
    const ERROR_WIRE: &str = "{\"code\":\"resolution_plan_not_current\",\"detail\":\"resolution_plan_not_current\",\"object\":{\"kind\":\"plan\",\"plan_ref\":{\"plan_id\":\"P-2\",\"revision\":2}},\"schema_version\":1}";
    const COMMAND_RECORD: &str = "{\"algorithm\":\"keelume-finding-command-root-v1\",\"command\":{\"action\":\"record\",\"draft\":{\"acceptance_ids\":[\"AC-1\"],\"category\":\"current_ac_blocker\",\"finding_id\":\"F-1\",\"origin_attempt_id\":null,\"plan_ref\":{\"plan_id\":\"P-1\",\"revision\":1},\"summary\":\"accepted behavior regressed\",\"work_package_spec_ref\":{\"revision\":1,\"work_package_id\":\"T-1\"}},\"origin_role\":\"human\"}}";
    const COMMAND_DEFER: &str = "{\"algorithm\":\"keelume-finding-command-root-v1\",\"command\":{\"action\":\"disposition\",\"decision\":{\"decision\":\"defer\",\"note\":\"outside current goal\"},\"finding_id\":\"F-2\"}}";
    const COMMAND_PROMOTE: &str = "{\"algorithm\":\"keelume-finding-command-root-v1\",\"command\":{\"action\":\"disposition\",\"decision\":{\"decision\":\"promote\",\"note\":\"approved scope candidate\",\"plan_ref\":{\"plan_id\":\"P-2\",\"revision\":2}},\"finding_id\":\"F-2\"}}";
    const COMMAND_INVALIDATE: &str = "{\"algorithm\":\"keelume-finding-command-root-v1\",\"command\":{\"action\":\"disposition\",\"decision\":{\"decision\":\"invalidate\",\"note\":\"not reproducible\"},\"finding_id\":\"F-1\"}}";
    const COMMAND_REOPEN: &str = "{\"algorithm\":\"keelume-finding-command-root-v1\",\"command\":{\"action\":\"reopen\",\"finding_id\":\"F-2\",\"note\":\"human reconsideration\"}}";
    const COMMAND_LINK_TASK: &str = "{\"algorithm\":\"keelume-finding-command-root-v1\",\"command\":{\"action\":\"link_corrective\",\"finding_id\":\"F-1\",\"target\":{\"approved_work_package_spec_ref\":{\"revision\":4,\"work_package_id\":\"T-1\"},\"kind\":\"work_package_spec\"}}}";
    const COMMAND_LINK_PLAN: &str = "{\"algorithm\":\"keelume-finding-command-root-v1\",\"command\":{\"action\":\"link_corrective\",\"finding_id\":\"F-3\",\"target\":{\"approved_plan_ref\":{\"plan_id\":\"P-2\",\"revision\":2},\"kind\":\"plan\"}}}";
    const COMMAND_RESOLVE_ATTEMPT: &str = "{\"algorithm\":\"keelume-finding-command-root-v1\",\"command\":{\"action\":\"resolve\",\"finding_id\":\"F-1\",\"proof\":{\"attempt_id\":\"A-2\",\"kind\":\"accepted_attempt\"}}}";
    const COMMAND_RESOLVE_PLAN: &str = "{\"algorithm\":\"keelume-finding-command-root-v1\",\"command\":{\"action\":\"resolve\",\"finding_id\":\"F-3\",\"proof\":{\"kind\":\"approved_plan\",\"plan_ref\":{\"plan_id\":\"P-2\",\"revision\":2}}}}";
    const QUOTE_RECORD: &str = "{\"actor\":{\"agent_id\":null,\"session_id\":\"S-1\"},\"affected_attempt_ids\":[],\"algorithm\":\"keelume-finding-quote-root-v1\",\"basis\":{\"active_root\":\"sha256:2222222222222222222222222222222222222222222222222222222222222222\",\"attempt_state_root\":null,\"finding_record_root\":null,\"origin_attempt_baseline\":null,\"plan_ref\":{\"plan_id\":\"P-1\",\"revision\":1},\"project_id\":\"CPBN\",\"work_package_spec_ref\":{\"revision\":1,\"work_package_id\":\"T-1\"},\"work_package_spec_state_root\":\"sha256:3333333333333333333333333333333333333333333333333333333333333333\"},\"command\":{\"action\":\"record\",\"draft\":{\"acceptance_ids\":[\"AC-1\"],\"category\":\"current_ac_blocker\",\"finding_id\":\"F-1\",\"origin_attempt_id\":null,\"plan_ref\":{\"plan_id\":\"P-1\",\"revision\":1},\"summary\":\"accepted behavior regressed\",\"work_package_spec_ref\":{\"revision\":1,\"work_package_id\":\"T-1\"}},\"origin_role\":\"human\"},\"command_root\":\"sha256:6a97affa32388fe89b0981e08066c5d8fa5bf3a6ff47f8e8f2db6c97f8903785\",\"expected_finding_state_root\":\"sha256:48f10caf3489f6099528b1a5bbadcfb73603cc5ae1a9b992a0d88920be680ab6\",\"finding_id\":\"F-1\",\"resolution_readiness\":null}";
    const BASELINE: &str = "{\"attempt_id\":\"A-1\",\"attempt_record_root\":\"sha256:5555555555555555555555555555555555555555555555555555555555555555\",\"attempt_state\":\"review_pending\",\"fixed_diff_root\":\"sha256:6666666666666666666666666666666666666666666666666666666666666666\",\"historical_fixed_diff_count\":1,\"lifecycle_count\":0,\"review_count\":0}";
    const GATE_CORRECTIVE: &str = "{\"active_blocker_roots\":[\"sha256:1111111111111111111111111111111111111111111111111111111111111111\"],\"algorithm\":\"keelume-finding-gate-root-v1\",\"attempt_id\":\"A-2\",\"checkpoint_allowed\":true,\"continuation\":\"fix_current_ac\",\"finding_state_root\":\"sha256:2222222222222222222222222222222222222222222222222222222222222222\",\"nonblocking_finding_roots\":[],\"plan_ref\":{\"plan_id\":\"P-1\",\"revision\":1},\"required_next_action\":\"fix_current_ac\",\"resume_allowed\":true,\"scope_expansion_allowed\":false,\"submit_allowed\":true,\"work_package_spec_ref\":{\"revision\":4,\"work_package_id\":\"T-1\"},\"write_lease_allowed\":true}";
    const PENDING_START_AUTH: &str = "{\"algorithm\":\"keelume-finding-attempt-gate-authorization-root-v1\",\"base_action\":{\"kind\":\"start_attempt\",\"subject\":{\"attempt_id\":\"A-2\",\"kind\":\"attempt\"}},\"finding_gate_root\":\"sha256:24b4307fe86a4ea5fc432bf4815e5d8f30cf36d573c73404c1d52ee7c7731414\"}";

    let mut record = FindingRecordV1 {
        review_origin: None,
        schema_version: 1,
        acceptance_ids: vec![id("AC-1", AcceptanceId::new)],
        category: FindingCategory::CurrentAcBlocker,
        correction_mode: FindingCorrectionModeV1::NewWorkPackageRevision,
        corrective_plan_ref: None,
        corrective_work_package_spec_ref: None,
        disposition_note: None,
        finding_id: id("F-1", FindingId::new),
        impact: FindingImpactV1::WorkPackage,
        opened_by: ActorRef {
            session_id: id("S-1", ActorId::new),
            agent_id: None,
        },
        origin_attempt_id: None,
        origin_role: FindingOriginRoleV1::Human,
        plan_ref: PlanRef {
            plan_id: id("P-1", PlanId::new),
            revision: Revision::new(1).unwrap(),
        },
        promotion_plan_ref: None,
        resolution_attempt_id: None,
        resolution_readiness_root: None,
        severity: FindingSeverity::Blocking,
        state: FindingState::Open,
        summary: ValidatedText::new("accepted behavior regressed").unwrap(),
        work_package_spec_ref: WorkPackageSpecRef {
            work_package_id: id("T-1", WorkPackageId::new),
            revision: Revision::new(1).unwrap(),
        },
        record_root: Sha256Digest::zero(),
    };
    record.record_root = roots::record_root(&record).unwrap();
    assert_eq!(
        literal_digest(RECORD.as_bytes()),
        "sha256:606726d1e99ac843445252a32ff7d6c1a30a65b0189b294e52bb9c93dfdaf0f1"
    );
    assert_eq!(
        record.record_root().as_str(),
        literal_digest(RECORD.as_bytes())
    );

    let states = [
        FindingState::Open,
        FindingState::Deferred,
        FindingState::Resolved,
        FindingState::Invalidated,
        FindingState::Promoted,
    ];
    for from in states {
        for to in states {
            let expected_allowed = matches!(
                (from, to),
                (FindingState::Open, FindingState::Deferred)
                    | (FindingState::Open, FindingState::Resolved)
                    | (FindingState::Open, FindingState::Invalidated)
                    | (FindingState::Open, FindingState::Promoted)
                    | (FindingState::Deferred, FindingState::Open)
            );
            let mut candidate = record.clone();
            candidate.state = from;
            candidate.record_root = roots::record_root(&candidate).unwrap();
            let result = reducer::transition(&mut candidate, to);
            assert_eq!(
                result.is_ok(),
                expected_allowed,
                "unexpected transition result for {from:?}->{to:?}"
            );
            if expected_allowed {
                assert_eq!(candidate.state(), &to);
            } else {
                assert_eq!(
                    result.unwrap_err().code,
                    FindingErrorCodeV1::IllegalTransition
                );
                assert_eq!(candidate.state(), &from);
            }
        }
    }

    let project_id = id("CPBN", ProjectId::new);
    // The current-summary seam preserves the exact legacy canonical preimage,
    // including lexical ID order (F-10 precedes F-2), with no record bodies.
    let summary_ids = ["F-1", "F-10", "F-2"].map(|value| id(value, FindingId::new));
    for count in 0..=summary_ids.len() {
        let rows = &summary_ids[..count];
        let legacy = serde_json::json!({
            "algorithm": "keelume-finding-state-root-v1",
            "project_id": project_id,
            "records": rows.iter().map(|id| serde_json::json!({
                "finding_id": id, "record_root": record.record_root()
            })).collect::<Vec<_>>()
        });
        assert_eq!(
            roots::state_root_from_summaries(
                &project_id,
                rows.iter().map(|id| (id, record.record_root()))
            )
            .unwrap()
            .as_str(),
            literal_digest(&canonicalize_json_value_v1(&legacy).unwrap())
        );
    }
    for rows in [
        [&summary_ids[1], &summary_ids[0]],
        [&summary_ids[0], &summary_ids[0]],
    ] {
        assert!(
            roots::state_root_from_summaries(
                &project_id,
                rows.into_iter().map(|id| (id, record.record_root()))
            )
            .is_err()
        );
    }
    assert_eq!(
        literal_digest(EMPTY_STATE.as_bytes()),
        "sha256:48f10caf3489f6099528b1a5bbadcfb73603cc5ae1a9b992a0d88920be680ab6"
    );
    assert_eq!(
        roots::state_root(&project_id, std::iter::empty())
            .unwrap()
            .as_str(),
        literal_digest(EMPTY_STATE.as_bytes())
    );

    // Known-empty is an explicit completed owner projection, never absent
    // coverage. No Full state or historical record body is synthesized.
    let empty_cut = super::FindingSourceCut {
        sequence: 0,
        event_digest: None,
    };
    let mut empty_checkpoint = serde_json::json!({
        "schema_version": 1, "producer": "keelume-finding-current-v1", "project_id": project_id,
        "source": empty_cut, "active": [], "last_mutation": null,
        "state_root": roots::state_root(&project_id, std::iter::empty()).unwrap(),
    });
    let payload = |value: &serde_json::Value| {
        keelume_model::canonical::CanonicalPayload::new(canonicalize_json_value_v1(value).unwrap())
            .unwrap()
    };
    let mut empty = super::FindingCurrentRestore::prepare(
        &project_id,
        &empty_cut,
        &payload(&empty_checkpoint),
        std::iter::empty(),
    )
    .unwrap()
    .restore(&[])
    .unwrap();
    assert_eq!(empty.active_records().count(), 0);
    assert_eq!(
        empty.state_root().as_str(),
        literal_digest(EMPTY_STATE.as_bytes())
    );
    // Pure source-seal/continuity witness. This empty policy result is not
    // evidence of a selected Plan or a canonical event producer.
    let evaluation = super::FindingHeadEvaluationV1 {
        project_id: project_id.clone(),
        current_plan_ref: record.plan_ref().clone(),
        source: crate::planning::draft::PlanningSourceCut {
            sequence: 0,
            event_digest: None,
        },
        finding_state_root: empty.state_root().clone(),
        decisions: super::FindingDecisionsV1 {
            active_plan_blocker_roots: vec![],
            work_package_blockers: Default::default(),
            effective_finding_ids: Default::default(),
            selected_work_package_specs: Default::default(),
        },
    };
    use super::FindingCurrentBasisV1::{Effective, Origin};
    assert!(
        empty
            .current(Some(&evaluation), Effective, record.plan_ref(), None)
            .unwrap()
            .is_empty()
    );
    for invalid in [
        super::FindingHeadEvaluationV1 {
            project_id: id("OTHER", ProjectId::new),
            ..evaluation.clone()
        },
        super::FindingHeadEvaluationV1 {
            finding_state_root: Sha256Digest::zero(),
            ..evaluation.clone()
        },
        super::FindingHeadEvaluationV1 {
            source: crate::planning::draft::PlanningSourceCut {
                sequence: 1,
                event_digest: None,
            },
            ..evaluation.clone()
        },
        super::FindingHeadEvaluationV1 {
            source: crate::planning::draft::PlanningSourceCut {
                sequence: 0,
                event_digest: Some(Sha256Digest::zero()),
            },
            ..evaluation.clone()
        },
    ] {
        for basis in [Effective, Origin] {
            assert!(
                empty
                    .current(Some(&invalid), basis, record.plan_ref(), None)
                    .is_err()
            );
        }
    }
    let (_, source, _, _) = finding_policy_seed();
    let mut next = source.events[0].clone();
    for action in ["finding.record.v1", "finding.future.v1"] {
        next.action = ValidatedText::new(action).unwrap();
        assert!(!empty.advance_unrelated(&next).unwrap());
        assert_eq!(empty.source(), &empty_cut);
    }
    next.action = ValidatedText::new("policy.fixture").unwrap();
    next.sequence = 2;
    assert!(empty.advance_unrelated(&next).is_err());
    assert_eq!(empty.source(), &empty_cut);
    next.sequence = 1;
    next.previous_digest = Some(Sha256Digest::zero());
    assert!(empty.advance_unrelated(&next).is_err());
    assert_eq!(empty.source(), &empty_cut);
    next.previous_digest = None;
    assert!(empty.advance_unrelated(&next).unwrap());
    assert_eq!(empty.state_root(), evaluation.finding_state_root());
    assert!(
        empty
            .current(Some(&evaluation), Effective, record.plan_ref(), None)
            .is_err()
    );
    let advanced = super::FindingHeadEvaluationV1 {
        source: crate::planning::draft::PlanningSourceCut {
            sequence: 1,
            event_digest: Some(next.event_digest),
        },
        ..evaluation
    };
    assert!(
        empty
            .current(Some(&advanced), Effective, record.plan_ref(), None)
            .unwrap()
            .is_empty()
    );
    let empty_carry = super::FindingCurrentRestore::prepare(
        &project_id,
        &empty_cut,
        &payload(&empty_checkpoint),
        std::iter::empty(),
    )
    .unwrap()
    .finish_checkpoint(None)
    .unwrap();
    assert_eq!(
        empty_carry.current_checkpoint().unwrap(),
        payload(&empty_checkpoint)
    );
    empty_checkpoint["producer"] = serde_json::json!("unknown-owner");
    assert!(
        super::FindingCurrentRestore::prepare(
            &project_id,
            &empty_cut,
            &payload(&empty_checkpoint),
            std::iter::empty()
        )
        .is_err()
    );

    let plan_1 = record.plan_ref().clone();
    let plan_2 = PlanRef {
        plan_id: id("P-2", PlanId::new),
        revision: Revision::new(2).unwrap(),
    };
    let work_package_1 = record.work_package_spec_ref().clone();
    let command_record = FindingCommandV1::Record {
        draft: FindingRecordDraftV1 {
            review_origin: None,
            acceptance_ids: vec![id("AC-1", AcceptanceId::new)],
            category: FindingCategory::CurrentAcBlocker,
            finding_id: id("F-1", FindingId::new),
            origin_attempt_id: None,
            plan_ref: plan_1.clone(),
            summary: ValidatedText::new("accepted behavior regressed").unwrap(),
            work_package_spec_ref: work_package_1.clone(),
        },
        origin_role: FindingOriginRoleV1::Human,
    };
    let commands = [
        (
            command_record.clone(),
            COMMAND_RECORD,
            "sha256:6a97affa32388fe89b0981e08066c5d8fa5bf3a6ff47f8e8f2db6c97f8903785",
        ),
        (
            FindingCommandV1::Disposition {
                finding_id: id("F-2", FindingId::new),
                decision: FindingDispositionDraftV1::Defer {
                    note: ValidatedText::new("outside current goal").unwrap(),
                },
            },
            COMMAND_DEFER,
            "sha256:1e25f65115f503f375a1b390d38e941e21792af02f06a97a00ea059aba8d1052",
        ),
        (
            FindingCommandV1::Disposition {
                finding_id: id("F-2", FindingId::new),
                decision: FindingDispositionDraftV1::Promote {
                    note: ValidatedText::new("approved scope candidate").unwrap(),
                    plan_ref: plan_2.clone(),
                },
            },
            COMMAND_PROMOTE,
            "sha256:fb9c3552447d04ef435f9592550f5568cb6556724d0bad2c7b6f9f15a2c16988",
        ),
        (
            FindingCommandV1::Disposition {
                finding_id: id("F-1", FindingId::new),
                decision: FindingDispositionDraftV1::Invalidate {
                    note: ValidatedText::new("not reproducible").unwrap(),
                },
            },
            COMMAND_INVALIDATE,
            "sha256:e60209280747e96a6985b8afbe0f5aa7156a37f652442822fb7714d83822662a",
        ),
        (
            FindingCommandV1::Reopen {
                finding_id: id("F-2", FindingId::new),
                note: ValidatedText::new("human reconsideration").unwrap(),
            },
            COMMAND_REOPEN,
            "sha256:3c36342391a99f6af28304b37d3683b7c4b3ddea08185e5dd36e7d3f0a92863d",
        ),
        (
            FindingCommandV1::LinkCorrective {
                finding_id: id("F-1", FindingId::new),
                target: FindingCorrectiveTargetV1::WorkPackageSpec {
                    approved_work_package_spec_ref: WorkPackageSpecRef {
                        work_package_id: id("T-1", WorkPackageId::new),
                        revision: Revision::new(4).unwrap(),
                    },
                },
            },
            COMMAND_LINK_TASK,
            "sha256:fe10eda1c009f2fcc6715f5728b107d1f6dda1232c7e66ccdf19b67faf06aee2",
        ),
        (
            FindingCommandV1::LinkCorrective {
                finding_id: id("F-3", FindingId::new),
                target: FindingCorrectiveTargetV1::Plan {
                    approved_plan_ref: plan_2.clone(),
                },
            },
            COMMAND_LINK_PLAN,
            "sha256:29eaa64aefb18a8833ccaa700471e0f5de576d7a3096ae2618717ef092ed6b01",
        ),
        (
            FindingCommandV1::Resolve {
                finding_id: id("F-1", FindingId::new),
                proof: FindingResolutionProofV1::AcceptedAttempt {
                    attempt_id: id("A-2", AttemptId::new),
                },
            },
            COMMAND_RESOLVE_ATTEMPT,
            "sha256:01ec518527e025b0f90609d1abc7b8baa720e55c0a1bfa94b0db7ab098b27a05",
        ),
        (
            FindingCommandV1::Resolve {
                finding_id: id("F-3", FindingId::new),
                proof: FindingResolutionProofV1::ApprovedPlan {
                    plan_ref: plan_2.clone(),
                },
            },
            COMMAND_RESOLVE_PLAN,
            "sha256:5cfcc290f44c13e847096e25ad1f3aba032031bfb9bdaea5e4c69f4e675cb436",
        ),
    ];
    for (command, literal, expected) in &commands {
        assert_command(command, literal, expected);
    }

    let command_root =
        digest("sha256:6a97affa32388fe89b0981e08066c5d8fa5bf3a6ff47f8e8f2db6c97f8903785");
    let mut quote = FindingMutationQuoteV1 {
        schema_version: 1,
        actor: record.opened_by().clone(),
        affected_attempt_ids: Vec::new(),
        basis: FindingMutationBasisV1 {
            active_root: digest(
                "sha256:2222222222222222222222222222222222222222222222222222222222222222",
            ),
            attempt_state_root: None,
            finding_record_root: None,
            origin_attempt_baseline: None,
            plan_ref: plan_1.clone(),
            project_id: project_id.clone(),
            work_package_spec_ref: work_package_1.clone(),
            work_package_spec_state_root: digest(
                "sha256:3333333333333333333333333333333333333333333333333333333333333333",
            ),
        },
        command: command_record,
        command_root,
        expected_finding_state_root: digest(
            "sha256:48f10caf3489f6099528b1a5bbadcfb73603cc5ae1a9b992a0d88920be680ab6",
        ),
        finding_id: id("F-1", FindingId::new),
        resolution_readiness: None,
        quote_root: Sha256Digest::zero(),
    };
    let baseline = FindingAttemptBaselineV1 {
        attempt_id: id("A-1", AttemptId::new),
        attempt_state: AttemptState::ReviewPending,
        attempt_record_root: digest(
            "sha256:5555555555555555555555555555555555555555555555555555555555555555",
        ),
        fixed_diff_root: Some(digest(
            "sha256:6666666666666666666666666666666666666666666666666666666666666666",
        )),
        historical_fixed_diff_count: 1,
        lifecycle_count: 0,
        review_count: 0,
    };
    assert_eq!(
        roots::canonical_bytes(&baseline).unwrap(),
        BASELINE.as_bytes()
    );
    quote.quote_root = roots::quote_root(&quote).unwrap();
    assert_eq!(
        literal_digest(QUOTE_RECORD.as_bytes()),
        "sha256:aff5eae9340c4c22ea37c7994b433dde994745da790621afc47f38c8f0dbc337"
    );
    assert_eq!(
        quote.quote_root().as_str(),
        literal_digest(QUOTE_RECORD.as_bytes())
    );
    let envelope = FindingCommandEnvelopeV1 {
        schema_version: 1,
        operation_id: digest(
            "sha256:4444444444444444444444444444444444444444444444444444444444444444",
        ),
        mutation_quote: quote,
        confirmation: None,
    };
    assert_eq!(
        roots::request_root(&envelope).unwrap().as_str(),
        "sha256:8d79db8fb527e8a27f86fba9335ec4ee9d817ddbcd8eac35f87ff35eb12e54e2"
    );
    let encoded = FindingCompiler::encode_command_envelope_v1(&envelope).unwrap();
    assert_eq!(
        FindingCompiler::decode_command_envelope_v1(&encoded)
            .unwrap()
            .operation_id,
        envelope.operation_id
    );
    for invalid in [
        "OP-1".to_owned(),
        format!("sha256:{}", "A".repeat(64)),
        format!("sha256:{}", "a".repeat(63)),
        format!("sha256:{}", "a".repeat(65)),
    ] {
        let mut value = serde_json::to_value(&envelope).unwrap();
        value["operation_id"] = serde_json::Value::String(invalid);
        let bytes = canonicalize_json_value_v1(&value).unwrap();
        assert_eq!(
            FindingCompiler::decode_command_envelope_v1(&bytes)
                .unwrap_err()
                .code,
            FindingErrorCodeV1::CanonicalizationFailure
        );
    }

    let state_root = roots::state_root(&project_id, std::iter::once(&record)).unwrap();
    assert_eq!(
        state_root.as_str(),
        "sha256:e8d24cd12241b3114ca40c4bca251ac2e6570bf376fe11ce52f1269cea11d1ac"
    );
    let mut gate = FindingGateV1 {
        schema_version: 1,
        plan_ref: plan_1.clone(),
        work_package_spec_ref: work_package_1.clone(),
        attempt_id: None,
        finding_state_root: state_root.clone(),
        active_blocker_roots: vec![record.record_root().clone()],
        nonblocking_finding_roots: Vec::new(),
        continuation: FindingContinuationV1::StopAndCorrect,
        write_lease_allowed: false,
        checkpoint_allowed: false,
        submit_allowed: false,
        resume_allowed: false,
        scope_expansion_allowed: false,
        required_next_action: Some(FindingNextActionV1::StopAndCorrect),
        gate_root: Sha256Digest::zero(),
    };
    gate.gate_root = roots::gate_root(&gate).unwrap();
    assert_eq!(
        gate.gate_root().as_str(),
        "sha256:1ab2615f6ccf275c28b781e0719ccb1b735637e25c3a5ac146cbb478d98823aa"
    );
    let mut corrective_gate = FindingGateV1 {
        schema_version: 1,
        plan_ref: plan_1.clone(),
        work_package_spec_ref: WorkPackageSpecRef {
            work_package_id: id("T-1", WorkPackageId::new),
            revision: Revision::new(4).unwrap(),
        },
        attempt_id: Some(id("A-2", AttemptId::new)),
        finding_state_root: digest(
            "sha256:2222222222222222222222222222222222222222222222222222222222222222",
        ),
        active_blocker_roots: vec![digest(
            "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        )],
        nonblocking_finding_roots: Vec::new(),
        continuation: FindingContinuationV1::FixCurrentAc,
        write_lease_allowed: true,
        checkpoint_allowed: true,
        submit_allowed: true,
        resume_allowed: true,
        scope_expansion_allowed: false,
        required_next_action: Some(FindingNextActionV1::FixCurrentAc),
        gate_root: Sha256Digest::zero(),
    };
    corrective_gate.gate_root = roots::gate_root(&corrective_gate).unwrap();
    assert_eq!(
        literal_digest(GATE_CORRECTIVE.as_bytes()),
        "sha256:24b4307fe86a4ea5fc432bf4815e5d8f30cf36d573c73404c1d52ee7c7731414"
    );
    assert_eq!(
        corrective_gate.gate_root().as_str(),
        literal_digest(GATE_CORRECTIVE.as_bytes())
    );
    let mut pending_start = FindingAttemptAuthorizationV1 {
        base_action: AllowedAction {
            kind: AllowedActionKind::StartAttempt,
            subject: ObjectRef::Attempt {
                attempt_id: id("A-2", AttemptId::new),
            },
        },
        finding_gate_root: corrective_gate.gate_root().clone(),
        authorization_root: Sha256Digest::zero(),
    };
    pending_start.authorization_root = roots::attempt_authorization_root(&pending_start).unwrap();
    assert_eq!(
        literal_digest(PENDING_START_AUTH.as_bytes()),
        "sha256:354cf947f139dd9066ba4a29cfd02fa7c429d29c0e9b32850394a494a80fdc87"
    );
    assert_eq!(
        pending_start.authorization_root().as_str(),
        literal_digest(PENDING_START_AUTH.as_bytes())
    );
    let accepted = FindingAcceptedAttemptV1 {
        attempt_id: id("A-0", AttemptId::new),
        plan_ref: plan_1.clone(),
        readiness_root: digest(
            "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        ),
        work_package_spec_ref: work_package_1.clone(),
    };
    let mut eligibility = FindingEligibilityV1 {
        schema_version: 1,
        plan_ref: plan_1.clone(),
        work_package_id: work_package_1.work_package_id.clone(),
        current_work_package_spec_ref: work_package_1.clone(),
        historical_accepted_attempts: vec![accepted.clone()],
        current_accepted_attempt: Some(accepted),
        active_work_package_blocker_roots: vec![record.record_root().clone()],
        active_plan_blocker_roots: Vec::new(),
        finding_clear: false,
        current_revision_accepted: true,
        release_eligible_under_findings: false,
        eligibility_root: Sha256Digest::zero(),
    };
    eligibility.eligibility_root = roots::eligibility_root(&eligibility).unwrap();
    assert_eq!(
        eligibility.eligibility_root().as_str(),
        "sha256:244f1795d02abcb9ed74569cdbee75058792ec0fe77e31f08fabbe87c9bf42e1"
    );
    let request_digest = roots::request_root(&envelope).unwrap();
    let payload =
        wire::encode_payload(&envelope, &request_digest, None, &record, &state_root).unwrap();
    // Current Finding quote and replay seeds consume these exact bytes.
    // Keep payload production at the Finding owner boundary.
    assert_eq!(
        payload.as_bytes(),
        include_str!("tests/finding_record_payload.json")
            .trim_end()
            .as_bytes()
    );

    let error = FindingErrorV1::local(
        FindingErrorCodeV1::ResolutionPlanNotCurrent,
        Some(super::FindingObjectKeyV1::Plan {
            plan_ref: Some(PlanRef {
                plan_id: id("P-2", PlanId::new),
                revision: Revision::new(2).unwrap(),
            }),
        }),
    );
    assert_eq!(error.to_canonical_json_v1().unwrap(), ERROR_WIRE.as_bytes());
    let parsed: serde_json::Value = serde_json::from_str(ERROR_WIRE).unwrap();
    assert_eq!(
        canonicalize_json_value_v1(&parsed).unwrap(),
        ERROR_WIRE.as_bytes()
    );
}
