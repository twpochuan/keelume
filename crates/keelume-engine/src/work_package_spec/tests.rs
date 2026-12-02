//! Engine-private pure policy checks; no acquired Approved context or owner result.
use super::pure_test_support::{artifact_values, digest_number, planning_actor, record_values};
use super::{
    WorkPackageSpecCommandV1, WorkPackageSpecErrorCodeV1, WorkPackageSpecErrorV1,
    WorkPackageSpecQuoteV1, WorkPackageSpecRiskDeclarationV1, WorkPackageSpecStatsV1, compiler,
    mutation, quote, roots, state,
};
use crate::review::pure_test_support as review_support;
use keelume_model::{
    AcceptanceCriterion, AcceptanceId, AcceptanceScenario, DeclarationState, ModelSchemaVersion,
    PlanRef, RepoRelativePath, Revision, VerificationDefinition, VerificationId, VerificationTier,
    WorkPackageSpecRef, WorkPackageSpecRevision,
};
#[path = "tests/pure_boundary_contract.rs"]
mod pure_boundary_contract;

#[test]
fn workset_policy_normalization_is_single_owner_and_never_resolves_defaults() {
    use keelume_model::WorksetPolicyV1;
    use serde_json::json;
    let command = |policy| {
        let mut spec = candidate(1, DeclarationState::Draft);
        spec.workset_policy = Some(policy);
        WorkPackageSpecCommandV1::SaveDraft {
            plan_ref: PlanRef {
                plan_id: keelume_model::PlanId::new("P").unwrap(),
                revision: Revision::new(1).unwrap(),
            },
            previous: None,
            candidate: spec,
            risk: risk(),
            milestone_bindings: vec![],
            markdown_body: "Policy".into(),
        }
    };
    let parse =
        |value| WorksetPolicyV1::from_json_v1(&serde_json::to_vec(&value).unwrap()).unwrap();
    let builtin = json!({"kind":"basename","scope":{"kind":"implementation_nonprotected"},"name":".DS_Store"});
    let rule = json!({"kind":"suffix","directory":"pkg/cache","suffix":".pyc"});
    let normalized = WorkPackageSpecQuoteV1::normalize(command(parse(json!({"version":1,"profile":"minimal-os-v1","effective_rules":[rule.clone(),builtin.clone(),rule.clone()]})))).unwrap();
    assert_eq!(
        normalized,
        WorkPackageSpecQuoteV1::normalize(normalized.clone()).unwrap()
    );
    assert_eq!(
        normalized,
        WorkPackageSpecQuoteV1::normalize(command(parse(
            json!({"version":1,"profile":"minimal-os-v1","effective_rules":[builtin.clone(),rule]})
        )))
        .unwrap()
    );
    for policy in [
        json!({"version":1,"profile":"minimal-os-v1","effective_rules":[]}),
        json!({"version":1,"profile":"none","effective_rules":[builtin]}),
        json!({"version":1,"profile":"minimal-os-v1","effective_rules":[{"kind":"basename","scope":{"kind":"implementation_nonprotected"},"name":"anything"}]}),
        json!({"version":1,"profile":"none","effective_rules":[{"kind":"directory","path":".keelume/cache"}]}),
        json!({"version":1,"profile":"none","effective_rules":[{"kind":"directory","path":".keelume/materials"}]}),
        json!({"version":1,"profile":"none","effective_rules":[{"kind":"directory","path":".keelume/materials/evidence"}]}),
        json!({"version":1,"profile":"none","effective_rules":[{"kind":"directory","path":".keelume/materials/operations/text-1"}]}),
        json!({"version":1,"profile":"none","effective_rules":[{"kind":"exact_file","path":".keelume/materials/drafts/note.md"}]}),
        json!({"version":1,"profile":"none","effective_rules":[{"kind":"exact_file","path":"pkg/*.pyc"}]}),
        json!({"version":1,"profile":"none","effective_rules":[{"kind":"basename","scope":{"kind":"directory","path":"pkg"},"name":"a/b"}]}),
    ] {
        assert_eq!(
            WorkPackageSpecQuoteV1::normalize(command(parse(policy)))
                .unwrap_err()
                .code,
            WorkPackageSpecErrorCodeV1::InvalidWorksetPolicy
        );
    }
    for directory in [
        ".keelume/materials/drafts",
        ".keelume/materials/drafts/session-notes",
        ".keelume/materials/evidence/controlled",
    ] {
        WorkPackageSpecQuoteV1::normalize(command(parse(json!({
            "version":1,"profile":"none","effective_rules":[{"kind":"directory","path":directory}]
        }))))
        .unwrap();
    }
    let legacy = candidate(1, DeclarationState::Draft);
    let WorkPackageSpecCommandV1::SaveDraft {
        candidate: explicit_none,
        ..
    } = WorkPackageSpecQuoteV1::normalize(command(parse(
        json!({"version":1,"profile":"none","effective_rules":[]}),
    )))
    .unwrap()
    else {
        unreachable!()
    };
    assert_ne!(
        roots::semantic_digest(&legacy).unwrap(),
        roots::semantic_digest(&explicit_none).unwrap()
    );
    assert_ne!(
        roots::scope_contract_root(&legacy).unwrap(),
        roots::scope_contract_root(&explicit_none).unwrap()
    );
    let commit = keelume_model::GitCommitId::new("1".repeat(40)).unwrap();
    let binding = keelume_model::WorkspaceBinding {
        project_id: keelume_model::ProjectId::new("P").unwrap(),
        canonical_root: keelume_model::OpaqueLocator::new("/work/internal/governance").unwrap(),
        implementation_root: keelume_model::OpaqueLocator::new("/work").unwrap(),
        git_common_dir: keelume_model::OpaqueLocator::new("/git").unwrap(),
        head: keelume_model::GitHead::Detached {
            commit: commit.clone(),
        },
        base_commit: commit,
    };
    for (rule, allowed) in [
        (
            json!({"kind":"exact_file","path":"internal/governance/state"}),
            false,
        ),
        (json!({"kind":"directory","path":"internal"}), false),
        (
            json!({"kind":"suffix","directory":"internal/governance","suffix":".pyc"}),
            false,
        ),
        (
            json!({"kind":"basename","scope":{"kind":"directory","path":"internal/governance/sub"},"name":".DS_Store"}),
            false,
        ),
        (
            json!({"kind":"directory","path":"internal/governance-other"}),
            true,
        ),
        (json!({"kind":"exact_file","path":"internal/file"}), true),
    ] {
        let declaration = WorkPackageSpecQuoteV1::normalize(command(parse(
            json!({"version":1,"profile":"none","effective_rules":[rule]}),
        )))
        .unwrap();
        assert_eq!(
            state::validate_workset_binding(&declaration, &binding).is_ok(),
            allowed
        );
    }
}

#[test]
fn pure_policy_only_scope_transitions_require_new_confirmation() {
    use super::{WorkPackageSpecConfirmationStatusV1, WorkPackageSpecHumanConfirmationV1};
    use keelume_model::WorksetPolicyV1;
    let parse =
        |value| WorksetPolicyV1::from_json_v1(&serde_json::to_vec(&value).unwrap()).unwrap();
    let minimal = parse(
        serde_json::json!({"version":1,"profile":"minimal-os-v1","effective_rules":[
            {"kind":"basename","scope":{"kind":"implementation_nonprotected"},"name":".DS_Store"}
        ]}),
    );
    let explicit_none =
        parse(serde_json::json!({"version":1,"profile":"none","effective_rules":[]}));
    for (previous_policy, next_policy) in [
        (None, Some(minimal.clone())),
        (Some(minimal.clone()), Some(explicit_none)),
        (Some(minimal), None),
    ] {
        // Plain baseline values, not an acquired Approved context or review proof.
        let mut previous = candidate(3, DeclarationState::Approved);
        previous.workset_policy = previous_policy.clone();
        let artifact = artifact_values(&previous);
        let mut record = record_values(&previous, risk());
        record.human_confirmation_root = Some(digest_number(8310));
        record.record_root = roots::record_root(&record).unwrap();
        let mut next = previous.clone();
        next.revision = Revision::new(4).unwrap();
        next.state = DeclarationState::Draft;
        next.workset_policy = next_policy.clone();
        let command = WorkPackageSpecCommandV1::SaveDraft {
            plan_ref: record.plan_ref.clone(),
            previous: Some(record.work_package_spec_ref.clone()),
            candidate: next.clone(),
            risk: risk(),
            milestone_bindings: vec![],
            markdown_body: "# Pure policy-only successor".into(),
        };
        let quote = quote::scope_for_candidate(
            next.clone(),
            Some(&record),
            Some(&artifact),
            WorkPackageSpecStatsV1::default(),
        )
        .unwrap()
        .finish(
            planning_actor(),
            digest_number(8311),
            &command,
            Some(&record),
            Some(&artifact),
        )
        .unwrap();
        let delta = &quote.scope_delta;
        assert_eq!(next.allowed_paths, previous.allowed_paths);
        assert!(!delta.goal_changed && !delta.integration_outcome_changed);
        assert!(
            delta.added_in_scope.is_empty()
                && delta.removed_out_of_scope.is_empty()
                && delta.added_allowed_paths.is_empty()
        );
        let policy = delta.workset_policy_delta.as_ref().unwrap();
        assert_eq!(policy.previous, previous_policy);
        assert_eq!(policy.candidate, next_policy);
        assert!(policy.changed && delta.expands_scope);
        assert_ne!(
            roots::scope_contract_root(&previous).unwrap(),
            delta.candidate_scope_contract_root
        );
        assert_eq!(
            roots::scope_contract_root(&next).unwrap(),
            delta.candidate_scope_contract_root
        );
        assert_eq!(
            roots::scope_delta_root(delta).unwrap(),
            delta.scope_delta_root
        );
        assert_eq!(
            quote.confirmation_status,
            WorkPackageSpecConfirmationStatusV1::Required
        );
        assert_eq!(
            WorkPackageSpecQuoteV1::validate_confirmation(&quote, None, &planning_actor())
                .unwrap_err()
                .code,
            WorkPackageSpecErrorCodeV1::MissingHumanConfirmation
        );
        let confirmation = WorkPackageSpecHumanConfirmationV1 {
            actor: planning_actor(),
            mutation_quote_root: quote.mutation_quote_root.clone(),
            statement: review_support::text("Synthetic quote confirmation"),
        };
        WorkPackageSpecQuoteV1::validate_confirmation(
            &quote,
            Some(&confirmation),
            &planning_actor(),
        )
        .unwrap();
        let unchanged = quote::scope_for_candidate(
            previous.clone(),
            Some(&record),
            Some(&artifact),
            WorkPackageSpecStatsV1::default(),
        )
        .unwrap()
        .finish(
            planning_actor(),
            digest_number(8311),
            &command,
            Some(&record),
            Some(&artifact),
        )
        .unwrap();
        assert_eq!(
            unchanged.confirmation_status,
            WorkPackageSpecConfirmationStatusV1::Carried {
                confirmation_root: digest_number(8310)
            }
        );
        assert_ne!(
            unchanged.scope_delta.scope_delta_root,
            delta.scope_delta_root
        );
    }
}

// A synthetic authorization is a value passed directly to its pure comparator;
// it is not returned by ReviewGate and cannot establish approval or source.
#[test]
fn pure_workspace_authorization_transfer_is_rejected() {
    let workspace_a = digest_number(350);
    let workspace_b = digest_number(351);
    let authorization = super::WorkPackageSpecApprovalAuthorizationV1 {
        frozen_ref: reference(2),
        frozen_origin_root: digest_number(352),
        candidate_root: digest_number(353),
        review_coverage_root: digest_number(354),
        evaluation_root: digest_number(355),
        satisfaction_roots: Vec::new(),
        current_workspace_binding_digest: workspace_a.clone(),
        authorization_root: digest_number(356),
    };
    mutation::validate_approval_workspace(&authorization, &workspace_a).unwrap();
    let error = mutation::validate_approval_workspace(&authorization, &workspace_b).unwrap_err();
    assert_error_branch(
        &error,
        "workspace_authorization_mismatch",
        Some(serde_json::json!({"kind":"workspace","id":workspace_b})),
    );
}

#[test]
fn pure_error_branches_map_exact_objects_and_reject_partial_records() {
    let draft = candidate(1, DeclarationState::Draft);
    let record = record_values(&draft, risk());
    let mut empty = state::empty_state(review_support::project().id).unwrap();
    let before = empty.clone();
    let mut invalid_phase = record.clone();
    invalid_phase.state = DeclarationState::Frozen;
    let phase_error = state::apply_record(&mut empty, invalid_phase).unwrap_err();
    assert_error_branch(
        &phase_error,
        "invalid_record_phase",
        Some(serde_json::json!({"kind":"work_package_spec","id":reference(1)})),
    );
    assert_eq!(
        empty, before,
        "invalid record cannot advance indexes or statistics"
    );
    let observed = artifact_values(&draft);
    assert_eq!(
        quote::artifact_candidate(&record, &observed).unwrap(),
        draft
    );
    for field in 0..7 {
        let mut changed = observed.clone();
        match field {
            0 => {
                changed.payload = keelume_model::declaration::DeclarationPayload::Project(
                    review_support::project(),
                )
            }
            1 => changed.reference.path.push_str(".foreign"),
            2 => changed.reference.raw_digest = digest_number(991),
            3 => changed.reference.content_digest = digest_number(992),
            4 => changed.reference.semantic_digest = digest_number(993),
            5 => changed.reference.protocol = "unsupported".into(),
            _ => {
                changed.reference.generation_id =
                    keelume_model::GenerationId::new(digest_number(994).as_str()).unwrap()
            }
        }
        let error = quote::artifact_candidate(&record, &changed).unwrap_err();
        assert_error_branch(
            &error,
            "artifact_mismatch",
            Some(serde_json::json!({"kind":"artifact","id":record.artifact_ref})),
        );
    }
    for field in 0..3 {
        let mut changed = observed.clone();
        let keelume_model::declaration::DeclarationPayload::WorkPackageSpec(spec) =
            &mut changed.payload
        else {
            unreachable!()
        };
        match field {
            0 => spec.goal = review_support::text("Changed goal"),
            1 => spec.state = DeclarationState::Frozen,
            _ => spec.revision = Revision::new(2).unwrap(),
        }
        assert!(quote::artifact_candidate(&record, &changed).is_err());
    }
    let uncovered = compiler::verification_error(
        WorkPackageSpecErrorCodeV1::VerificationUncovered,
        &VerificationId::new("V-UNCOVERED").unwrap(),
        &reference(2),
    );
    assert_error_branch(
        &uncovered,
        "verification_uncovered",
        Some(serde_json::json!({"kind":"verification","id":"V-UNCOVERED"})),
    );
    let correction_root = review_support::digest('a');
    assert_error_branch(
        &state::correction_authorization_error(&correction_root),
        "correction_authorization_mismatch",
        Some(serde_json::json!({"kind":"authorization","id":correction_root})),
    );
    let mut overflow = WorkPackageSpecStatsV1 {
        replayed_events: u64::MAX,
        revision_records: 1,
        ..WorkPackageSpecStatsV1::default()
    };
    assert_eq!(
        String::from_utf8(overflow.finish().unwrap_err().to_canonical_json_v1()).unwrap(),
        r#"{"code":"upstream_contract_violation","detail":"upstream_contract_violation:null:stats_overflow","object":null,"schema_version":1}"#
    );
}

fn assert_error_branch(
    error: &WorkPackageSpecErrorV1,
    code: &str,
    object: Option<serde_json::Value>,
) {
    let detail_value = object.clone().unwrap_or(serde_json::Value::Null);
    let detail_bytes = keelume_model::canonicalize_json_value_v1(&detail_value).unwrap();
    let expected = keelume_model::canonicalize_json_value_v1(&serde_json::json!({
        "schema_version": 1,
        "code": code,
        "object": object,
        "detail": format!("{code}:{}", String::from_utf8(detail_bytes).unwrap()),
    }))
    .unwrap();
    assert_eq!(error.to_canonical_json_v1(), expected);
}

pub(super) fn candidate(revision: u64, state: DeclarationState) -> WorkPackageSpecRevision {
    WorkPackageSpecRevision {
        workset_policy: None,
        schema_version: ModelSchemaVersion::V1,
        work_package_id: work_package_id(),
        revision: Revision::new(revision).unwrap(),
        state,
        goal: review_support::text("Deliver requirement zero"),
        in_scope: vec![review_support::text("Implement requirement zero")],
        out_of_scope: vec![review_support::text(
            "Do not implement another work_package",
        )],
        allowed_paths: vec![RepoRelativePath::new("src/work_package.rs").unwrap()],
        owned_requirements: vec![review_support::requirement_id(0)],
        integration_outcome: None,
        acceptance: vec![AcceptanceCriterion {
            id: AcceptanceId::new("AC-1").unwrap(),
            requirement_ids: vec![review_support::requirement_id(0)],
            scenario: AcceptanceScenario::Success,
            statement: review_support::text("Requirement is observable"),
        }],
        verifications: vec![VerificationDefinition {
            id: VerificationId::new("V-1").unwrap(),
            acceptance_ids: vec![AcceptanceId::new("AC-1").unwrap()],
            tier: VerificationTier::Targeted,
            procedure: review_support::text("Run targeted verification"),
        }],
        behavior_contract: None,
        semantic_inventory: None,
        stop_conditions: vec![review_support::text("Stop when the contract conflicts")],
    }
}
pub(super) fn risk() -> WorkPackageSpecRiskDeclarationV1 {
    WorkPackageSpecRiskDeclarationV1 {
        flags: Vec::new(),
        rationale: review_support::text("No deterministic elevated risk"),
    }
}
fn work_package_id() -> keelume_model::WorkPackageId {
    review_support::work_package_id(0)
}
fn reference(revision: u64) -> WorkPackageSpecRef {
    WorkPackageSpecRef {
        work_package_id: work_package_id(),
        revision: Revision::new(revision).unwrap(),
    }
}

// These are explicit plain policy values. They are not a Frozen origin,
// acquired Plan context, admitted reviewer or owner-completed result.
fn pure_review_values() -> (
    super::WorkPackageSpecReviewCoverageV1,
    super::WorkPackageSpecReviewResultV1,
) {
    use super::{
        WorkPackageSpecCandidateV1, WorkPackageSpecComponentKeyV1, WorkPackageSpecComponentV1,
        WorkPackageSpecReviewCoverageV1, WorkPackageSpecReviewObligationKeyV1,
        WorkPackageSpecReviewObligationV1, WorkPackageSpecReviewPacketV1,
        WorkPackageSpecReviewResultDraftV1, WorkPackageSpecReviewSlotV1,
        WorkPackageSpecRiskClassV1, correction,
    };
    let slot = WorkPackageSpecReviewSlotV1::DecompositionPrimary;
    let mut candidate = WorkPackageSpecCandidateV1 {
        participant_basis: None,
        schema_version: 1,
        project_id: review_support::project().id,
        work_package_id: work_package_id(),
        work_package_spec_ref: reference(2),
        plan_ref: PlanRef {
            plan_id: keelume_model::PlanId::new("P").unwrap(),
            revision: Revision::new(3).unwrap(),
        },
        plan_semantic_digest: digest_number(7001),
        plan_provenance_root: digest_number(7002),
        frozen_origin_root: digest_number(7003),
        preparer: planning_actor(),
        work_package_spec_semantic_digest: digest_number(7004),
        risk_class: WorkPackageSpecRiskClassV1::Standard,
        risk_flags: vec![],
        candidate_root: keelume_model::Sha256Digest::zero(),
    };
    candidate.candidate_root = roots::candidate_root(&candidate, &[]).unwrap();
    let mut components = Vec::new();
    let mut obligations = Vec::new();
    for (component_key, key) in [
        (
            WorkPackageSpecComponentKeyV1::Outcome,
            WorkPackageSpecReviewObligationKeyV1::ReviewOutcome,
        ),
        (
            WorkPackageSpecComponentKeyV1::Scope,
            WorkPackageSpecReviewObligationKeyV1::ReviewScope,
        ),
    ] {
        let component_root =
            roots::component_root(&component_key, serde_json::json!("plain policy value")).unwrap();
        let required_slots = vec![slot];
        obligations.push(WorkPackageSpecReviewObligationV1 {
            obligation_root: roots::obligation_root(&key, &component_root, &required_slots)
                .unwrap(),
            key,
            component_root: component_root.clone(),
            required_slots,
        });
        components.push(WorkPackageSpecComponentV1 {
            key: component_key,
            component_root,
        });
    }
    let packet = WorkPackageSpecReviewPacketV1 {
        packet_root: roots::packet_root(&candidate.candidate_root, slot, &obligations).unwrap(),
        slot,
        obligations: obligations.clone(),
    };
    let mut matrix = WorkPackageSpecReviewCoverageV1 {
        schema_version: 1,
        algorithm: "keelume-work_package-spec-review-v1",
        candidate,
        components,
        obligations,
        packets: vec![packet],
        milestone_bindings: vec![],
        carried: vec![],
        delta: None,
        review_coverage_root: keelume_model::Sha256Digest::zero(),
        stats: WorkPackageSpecStatsV1::default(),
    };
    matrix.review_coverage_root = compiler::coverage_root(&matrix).unwrap();
    let result = correction::build_result(
        &matrix,
        &matrix.packets[0],
        &review_support::reviewer(110),
        &WorkPackageSpecReviewResultDraftV1 {
            review_identity: None,
            passed_obligations: matrix.packets[0]
                .obligations
                .iter()
                .map(|item| item.key.clone())
                .collect(),
            findings: vec![],
        },
    )
    .unwrap();
    (matrix, result)
}

#[test]
fn pure_review_correction_preserves_disposition_and_transition_guards() {
    use super::{WorkPackageReviewFindingV1, WorkPackageSpecRiskFlagV1, correction};
    let (matrix, original) = pure_review_values();
    let packet = &matrix.packets[0];
    correction::validate_disposition(packet, &original).unwrap();
    correction::validate_transition(None, &original).unwrap();
    let next = |previous: &super::WorkPackageSpecReviewResultV1,
                mut value: super::WorkPackageSpecReviewResultV1,
                reason: &str| {
        value.sequence = previous.sequence + 1;
        value.previous_result_root = Some(previous.result_root.clone());
        value.correction_reason = Some(review_support::text(reason));
        value.result_root = roots::result_root(&value).unwrap();
        value
    };
    let mut failed = original.clone();
    let row = failed.passed_obligations.remove(0);
    let mut finding = WorkPackageReviewFindingV1 {
        candidate_root: failed.candidate_root.clone(),
        review_coverage_root: failed.review_coverage_root.clone(),
        packet_root: failed.packet_root.clone(),
        slot: failed.slot,
        reviewer: failed.reviewer.clone(),
        obligation_key: row.obligation_key,
        obligation_root: row.obligation_root,
        severity: keelume_model::FindingSeverity::Major,
        summary: review_support::text("A real missed obligation"),
        required_risk_flags: vec![],
        finding_root: keelume_model::Sha256Digest::zero(),
    };
    finding.finding_root = roots::finding_root(&finding).unwrap();
    failed.findings.push(finding);
    let rejected = next(&original, failed, "Withdraw false PASS");
    correction::validate_disposition(packet, &rejected).unwrap();
    correction::validate_transition(Some(&original), &rejected).unwrap();
    assert_eq!(rejected.sequence, 2);
    assert_eq!(
        rejected.previous_result_root,
        Some(original.result_root.clone())
    );

    let mut ordered = rejected.clone();
    ordered.findings[0].required_risk_flags = vec![
        WorkPackageSpecRiskFlagV1::Authority,
        WorkPackageSpecRiskFlagV1::Runtime,
    ];
    ordered.findings[0].finding_root = roots::finding_root(&ordered.findings[0]).unwrap();
    ordered.result_root = roots::result_root(&ordered).unwrap();
    correction::validate_disposition(packet, &ordered).unwrap();
    for duplicate in [false, true] {
        let mut invalid = ordered.clone();
        if duplicate {
            invalid.findings[0]
                .required_risk_flags
                .push(WorkPackageSpecRiskFlagV1::Runtime);
        } else {
            invalid.findings[0].required_risk_flags.reverse();
        }
        invalid.findings[0].finding_root = roots::finding_root(&invalid.findings[0]).unwrap();
        invalid.result_root = roots::result_root(&invalid).unwrap();
        assert_eq!(
            correction::validate_disposition(packet, &invalid)
                .unwrap_err()
                .code,
            WorkPackageSpecErrorCodeV1::ReviewDispositionMismatch
        );
    }
    let mut revised = rejected.clone();
    revised.findings[0].summary = review_support::text("Corrected finding with exact source");
    revised.findings[0].finding_root = roots::finding_root(&revised.findings[0]).unwrap();
    let revised = next(&rejected, revised, "Correct source interpretation");
    correction::validate_disposition(packet, &revised).unwrap();
    correction::validate_transition(Some(&rejected), &revised).unwrap();
    assert_ne!(
        revised.findings[0].finding_root,
        rejected.findings[0].finding_root
    );
    let passed = next(&revised, original.clone(), "Withdraw resolved misread");
    correction::validate_disposition(packet, &passed).unwrap();
    correction::validate_transition(Some(&revised), &passed).unwrap();
    assert_eq!(passed.sequence, 4);
    assert!(passed.correction_reason.is_some());
    let mut same_judgment = passed.clone();
    same_judgment.passed_obligations.reverse();
    let same_judgment = next(&passed, same_judgment, "Only wording changed");
    assert_eq!(
        correction::validate_transition(Some(&passed), &same_judgment)
            .unwrap_err()
            .code,
        WorkPackageSpecErrorCodeV1::ReviewDispositionMismatch
    );
    for field in 0..7 {
        let mut invalid = rejected.clone();
        match field {
            0 => {
                invalid.reviewer.agent_id =
                    Some(keelume_model::ActorId::new("same-session-other-agent").unwrap())
            }
            1 => invalid.previous_result_root = Some(digest_number(7198)),
            2 => invalid.candidate_root = digest_number(7198),
            3 => invalid.packet_root = digest_number(7198),
            4 => invalid.sequence += 1,
            5 => invalid.review_coverage_root = digest_number(7198),
            _ => invalid.slot = super::WorkPackageSpecReviewSlotV1::VerificationPrimary,
        }
        invalid.result_root = roots::result_root(&invalid).unwrap();
        assert_eq!(
            correction::validate_transition(Some(&original), &invalid)
                .unwrap_err()
                .code,
            if field == 0 {
                WorkPackageSpecErrorCodeV1::ReviewerIdentityReuse
            } else {
                WorkPackageSpecErrorCodeV1::ReviewChainBroken
            }
        );
    }
    for duplicate in [false, true] {
        let mut invalid = passed.clone();
        if duplicate {
            invalid
                .passed_obligations
                .push(invalid.passed_obligations[0].clone());
        } else {
            invalid.passed_obligations.pop();
        }
        invalid.result_root = roots::result_root(&invalid).unwrap();
        assert_eq!(
            correction::validate_disposition(packet, &invalid)
                .unwrap_err()
                .code,
            WorkPackageSpecErrorCodeV1::ReviewDispositionMismatch
        );
    }
    assert_eq!(
        correction::validate_transition(Some(&passed), &original)
            .unwrap_err()
            .code,
        WorkPackageSpecErrorCodeV1::ReviewChainTerminal
    );
}

#[test]
fn pure_review_gate_preserves_exact_error_objects_and_bidirectional_readiness() {
    use super::gate;
    let (matrix, mut original) = pure_review_values();
    // Plain event locator is only an input to this pure comparator. It is not
    // a completed owner event, receipt, origin or approved context.
    original.event_digest = Some(digest_number(7200));
    let packet = &matrix.packets[0];
    let key = (
        matrix.candidate.candidate_root.clone(),
        packet.packet_root.clone(),
    );
    let mut reviewed = state::empty_state(review_support::project().id).unwrap();
    reviewed
        .review_chains_by_candidate
        .insert(key.clone(), original.clone());
    let before = reviewed.clone();
    assert!(
        gate::evaluate_matrix(&reviewed, &matrix)
            .unwrap()
            .ready_for_approval()
    );
    let mut failed = original.clone();
    let row = failed.passed_obligations.remove(0);
    let mut finding = super::WorkPackageReviewFindingV1 {
        candidate_root: failed.candidate_root.clone(),
        review_coverage_root: failed.review_coverage_root.clone(),
        packet_root: failed.packet_root.clone(),
        slot: failed.slot,
        reviewer: failed.reviewer.clone(),
        obligation_key: row.obligation_key,
        obligation_root: row.obligation_root,
        severity: keelume_model::FindingSeverity::Major,
        summary: review_support::text("Withdraw a false pass"),
        required_risk_flags: vec![],
        finding_root: keelume_model::Sha256Digest::zero(),
    };
    finding.finding_root = roots::finding_root(&finding).unwrap();
    failed.findings.push(finding);
    failed.sequence = 2;
    failed.previous_result_root = Some(original.result_root.clone());
    failed.correction_reason = Some(review_support::text("Withdraw false PASS"));
    failed.event_digest = Some(digest_number(7201));
    failed.result_root = roots::result_root(&failed).unwrap();
    super::correction::validate_transition(Some(&original), &failed).unwrap();
    let mut withdrawn = reviewed.clone();
    withdrawn
        .review_chains_by_candidate
        .insert(key.clone(), failed.clone());
    let evaluation = gate::evaluate_matrix(&withdrawn, &matrix).unwrap();
    assert!(!evaluation.ready_for_approval());
    assert_eq!(evaluation.open_findings().len(), 1);
    assert!(
        !evaluation
            .satisfactions()
            .iter()
            .any(|satisfaction| satisfaction.source_result_root() == &original.result_root)
    );
    let mut passed = original.clone();
    passed.sequence = 3;
    passed.previous_result_root = Some(failed.result_root.clone());
    passed.correction_reason = Some(review_support::text("Withdraw resolved misread"));
    passed.event_digest = Some(digest_number(7202));
    passed.result_root = roots::result_root(&passed).unwrap();
    super::correction::validate_transition(Some(&failed), &passed).unwrap();
    let mut restored = withdrawn;
    restored
        .review_chains_by_candidate
        .insert(key.clone(), passed);
    assert!(
        gate::evaluate_matrix(&restored, &matrix)
            .unwrap()
            .ready_for_approval()
    );
    let mut wrong_coverage = matrix.clone();
    wrong_coverage.review_coverage_root = review_support::digest('e');
    assert_error_branch(
        &gate::evaluate_matrix(&reviewed, &wrong_coverage).unwrap_err(),
        "review_coverage_mismatch",
        Some(serde_json::json!({"kind":"component","id":review_support::digest('e')})),
    );
    let mut stale = reviewed.clone();
    stale
        .review_chains_by_candidate
        .get_mut(&key)
        .unwrap()
        .review_coverage_root = review_support::digest('d');
    assert_error_branch(
        &gate::evaluate_matrix(&stale, &matrix).unwrap_err(),
        "stale_review_result",
        Some(serde_json::json!({"kind":"packet","id":packet.packet_root})),
    );
    let mut broken = reviewed.clone();
    broken
        .review_chains_by_candidate
        .get_mut(&key)
        .unwrap()
        .event_digest = None;
    assert_error_branch(
        &gate::evaluate_matrix(&broken, &matrix).unwrap_err(),
        "review_chain_broken",
        Some(serde_json::json!({"kind":"result","id":original.result_root})),
    );
    let mut invalid = reviewed.clone();
    let result = invalid.review_chains_by_candidate.get_mut(&key).unwrap();
    result.passed_obligations[0].obligation_root = review_support::digest('c');
    result.result_root = roots::result_root(result).unwrap();
    assert_error_branch(
        &gate::evaluate_matrix(&invalid, &matrix).unwrap_err(),
        "review_disposition_mismatch",
        Some(serde_json::json!({"kind":"packet","id":packet.packet_root})),
    );
    assert_eq!(reviewed, before, "pure Gate cannot mutate input state");
}
