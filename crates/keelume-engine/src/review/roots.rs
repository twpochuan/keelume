#![allow(dead_code)]

use keelume_engine::{
    HumanPublicationApprovalV1, ReviewCandidateRefV1, ReviewDeltaV1, ReviewErrorCodeV1,
    ReviewErrorV1, ReviewEvaluationV1, ReviewObligationRowV1, ReviewPacketResultV1, ReviewPacketV1,
    ReviewSatisfactionV1, StructuredReviewFindingV1,
};
use keelume_model::{ActorRef, PlanRef, Sha256Digest, canonicalize_json_value_v1};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn root(value: Value) -> Result<Sha256Digest, ReviewErrorV1> {
    canonicalize_json_value_v1(&value)
        .map(|bytes| {
            let digest = Sha256::digest(bytes);
            Sha256Digest::new(format!(
                "sha256:{}",
                digest
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            ))
            .expect("SHA-256 output is a valid digest")
        })
        .map_err(|_| ReviewErrorV1 {
            code: ReviewErrorCodeV1::CanonicalizationFailure,
            object: None,
            detail: "canonicalization_failure:null".to_owned(),
        })
}

pub(super) fn declared_root(domain: &str, value: Value) -> Result<Sha256Digest, ReviewErrorV1> {
    root(json!({"algorithm":domain, "value":value}))
}

pub(crate) fn candidate_root(
    plan_semantic_digest: &Sha256Digest,
    plan_claim_root: &Sha256Digest,
    coverage_root: &Sha256Digest,
) -> Result<Sha256Digest, ReviewErrorV1> {
    root(json!({
        "algorithm": "keelume-review-candidate-root-v1",
        "coverage_root": coverage_root,
        "plan_claim_root": plan_claim_root,
        "plan_semantic_digest": plan_semantic_digest,
    }))
}

pub(crate) fn origin_root(
    plan_ref: &PlanRef,
    candidate_semantic_digest: &Sha256Digest,
    event_digest: &Sha256Digest,
    author: &ActorRef,
    planning_state_root: &Sha256Digest,
    event_workspace_binding_digest: &Sha256Digest,
    workspace_binding_digest: &Sha256Digest,
) -> Result<Sha256Digest, ReviewErrorV1> {
    root(json!({
        "algorithm": "keelume-review-origin-root-v1",
        "author": author,
        "candidate_semantic_digest": candidate_semantic_digest,
        "event_digest": event_digest,
        "event_workspace_binding_digest": event_workspace_binding_digest,
        "plan_ref": plan_ref,
        "planning_state_root": planning_state_root,
        "workspace_binding_digest": workspace_binding_digest,
    }))
}

pub(super) fn bind_participants(
    domain: &str,
    legacy: Sha256Digest,
    basis: Option<&crate::identity::ParticipantBasisV3>,
) -> Result<Sha256Digest, ReviewErrorV1> {
    match basis {
        None => Ok(legacy),
        Some(basis) => root(
            json!({"algorithm":domain,"legacy_root":legacy,"participant_basis_root":basis.root()}),
        ),
    }
}

pub(crate) fn obligation_row_root(
    row: &ReviewObligationRowV1,
) -> Result<Sha256Digest, ReviewErrorV1> {
    root(json!({
        "algorithm": "keelume-review-obligation-row-root-v1",
        "key": row.key(),
        "obligation_root": row.obligation_root(),
        "read_claims": row.read_claims(),
        "required_slots": row.required_slots(),
        "risk": row.risk(),
    }))
}

pub(crate) fn packet_root(packet: &ReviewPacketV1) -> Result<Sha256Digest, ReviewErrorV1> {
    let obligations = packet
        .obligations()
        .iter()
        .map(|item| {
            json!({
                "key": item.key(),
                "obligation_root": item.obligation_root(),
                "row_root": item.row_root(),
            })
        })
        .collect::<Vec<_>>();
    root(json!({
        "algorithm": "keelume-review-packet-root-v1",
        "candidate_root": packet.candidate_root(),
        "obligations": obligations,
        "origin_root": packet.origin_root(),
        "slot": packet.slot(),
    }))
}

pub(crate) fn review_coverage_root(
    candidate: &ReviewCandidateRefV1,
    origin_root: &Sha256Digest,
    coverage_root: &Sha256Digest,
    rows: &[ReviewObligationRowV1],
    carried: &[ReviewSatisfactionV1],
    packets: &[ReviewPacketV1],
    delta_root: Option<&Sha256Digest>,
) -> Result<Sha256Digest, ReviewErrorV1> {
    let carried_satisfaction_roots = carried
        .iter()
        .map(ReviewSatisfactionV1::satisfaction_root)
        .collect::<Vec<_>>();
    let packet_roots = packets
        .iter()
        .map(ReviewPacketV1::packet_root)
        .collect::<Vec<_>>();
    let row_roots = rows
        .iter()
        .map(ReviewObligationRowV1::root)
        .collect::<Vec<_>>();
    root(json!({
        "algorithm": if candidate.participant_basis().is_some() { "keelume-review-coverage-root-v3" } else { "keelume-review-coverage-root-v1" },
        "candidate_root": candidate.candidate_root(),
        "carried_satisfaction_roots": carried_satisfaction_roots,
        "coverage_root": coverage_root,
        "delta_root": delta_root,
        "origin_root": origin_root,
        "packet_roots": packet_roots,
        "row_roots": row_roots,
        "workspace_binding_digest": candidate.workspace_binding_digest(),
    }))
}

pub(crate) fn finding_root(
    finding: &StructuredReviewFindingV1,
) -> Result<Sha256Digest, ReviewErrorV1> {
    root(json!({
        "algorithm": "keelume-review-finding-root-v1",
        "obligation_key": finding.obligation_key,
        "obligation_root": finding.obligation_root,
        "severity": finding.severity,
        "summary": finding.summary,
    }))
}

pub(crate) fn result_root(result: &ReviewPacketResultV1) -> Result<Sha256Digest, ReviewErrorV1> {
    let finding_roots = result
        .findings()
        .iter()
        .map(|item| &item.finding_root)
        .collect::<Vec<_>>();
    let legacy = root(json!({
        "algorithm": "keelume-review-result-root-v1",
        "candidate_root": result.candidate_root(),
        "finding_roots": finding_roots,
        "packet_root": result.packet_root(),
        "passed": result.passed_obligations(),
        "previous_result_root": result.previous_result_root(),
        "review_coverage_root": result.review_coverage_root(),
        "reviewer": result.reviewer(),
        "sequence": result.sequence(),
        "slot": result.slot(),
    }))?;
    match result.identity() {
        None => Ok(legacy),
        Some(identity) => root(
            json!({"algorithm":"keelume-review-result-root-v3","legacy_root":legacy,"identity":identity}),
        ),
    }
}

pub(crate) fn satisfaction_root(
    satisfaction: &ReviewSatisfactionV1,
) -> Result<Sha256Digest, ReviewErrorV1> {
    let legacy = root(json!({
        "algorithm": "keelume-review-satisfaction-root-v1",
        "mode": satisfaction.mode(),
        "obligation_key": satisfaction.obligation_key(),
        "obligation_root": satisfaction.obligation_root(),
        "reviewer": satisfaction.reviewer(),
        "slot": satisfaction.slot(),
        "source_candidate_root": satisfaction.source_candidate_root(),
        "source_result_root": satisfaction.source_result_root(),
    }))?;
    match &satisfaction.identity {
        None => Ok(legacy),
        Some(identity) => root(
            json!({"algorithm":"keelume-review-satisfaction-root-v3","legacy_root":legacy,"identity":identity}),
        ),
    }
}

/// Full normalized disposition, before the native report and result root exist.
/// Independent from report bytes: those bind this digest, never themselves.
pub(super) fn disposition_root(
    result: &ReviewPacketResultV1,
) -> Result<Sha256Digest, ReviewErrorV1> {
    root(json!({"algorithm":"keelume-plan-review-disposition-v3",
        "reviewer":result.reviewer(),"sequence":result.sequence(),"previous_result_root":result.previous_result_root(),
        "packet_root":result.packet_root(),"passed":result.passed_obligations(),"findings":result.findings()}))
}

pub(crate) fn finding_batch_root(
    candidate_root: &Sha256Digest,
    review_coverage_root: &Sha256Digest,
    findings: &[StructuredReviewFindingV1],
) -> Result<Sha256Digest, ReviewErrorV1> {
    let finding_roots = findings
        .iter()
        .map(|item| &item.finding_root)
        .collect::<Vec<_>>();
    root(json!({
        "algorithm": "keelume-review-finding-batch-root-v1",
        "candidate_root": candidate_root,
        "finding_roots": finding_roots,
        "review_coverage_root": review_coverage_root,
    }))
}

pub(crate) fn evaluation_root(
    evaluation: &ReviewEvaluationV1,
) -> Result<Sha256Digest, ReviewErrorV1> {
    let open_finding_roots = evaluation
        .open_findings()
        .iter()
        .map(|item| &item.finding_root)
        .collect::<Vec<_>>();
    let satisfaction_roots = evaluation
        .satisfactions()
        .iter()
        .map(ReviewSatisfactionV1::satisfaction_root)
        .collect::<Vec<_>>();
    let mut value = json!({
        "algorithm": "keelume-review-evaluation-root-v1",
        "candidate_root": evaluation.candidate_root(),
        "finding_batch_root": evaluation.finding_batch_root(),
        "missing": evaluation.missing(),
        "open_finding_roots": open_finding_roots,
        "ready_for_publication": evaluation.ready_for_publication(),
        "review_coverage_root": evaluation.review_coverage_root(),
        "satisfaction_roots": satisfaction_roots,
    });
    if !evaluation.sources.is_empty() {
        value["algorithm"] = json!("keelume-review-evaluation-root-v3");
        value["sources"] = json!(&evaluation.sources);
    }
    root(value)
}

pub(crate) fn delta_root(delta: &ReviewDeltaV1) -> Result<Sha256Digest, ReviewErrorV1> {
    let carried_satisfaction_roots = delta
        .carried()
        .iter()
        .map(ReviewSatisfactionV1::satisfaction_root)
        .collect::<Vec<_>>();
    root(json!({
        "affected": delta.coverage_comparison().affected,
        "algorithm": "keelume-review-delta-root-v1",
        "carried_satisfaction_roots": carried_satisfaction_roots,
        "direct_changed": delta.coverage_comparison().direct_changed,
        "fresh": delta.fresh(),
        "new_active_root": delta.coverage_comparison().plan_impact.new_active_root,
        "new_candidate_root": delta.new_candidate_root(),
        "new_coverage_root": delta.coverage_comparison().new_coverage_root,
        "old_active_root": delta.coverage_comparison().plan_impact.old_active_root,
        "old_candidate_root": delta.old_candidate_root(),
        "old_coverage_root": delta.coverage_comparison().old_coverage_root,
        "removed": delta.removed(),
    }))
}

pub(crate) fn correction_decision_root(
    evaluation_root: &Sha256Digest,
    finding_batch_root: &Sha256Digest,
    previous_candidate_root: &Sha256Digest,
    replacement_semantic_digest: &Sha256Digest,
    workspace_binding_digest: &Sha256Digest,
) -> Result<Sha256Digest, ReviewErrorV1> {
    root(json!({
        "algorithm": "keelume-review-correction-decision-root-v1",
        "evaluation_root": evaluation_root,
        "finding_batch_root": finding_batch_root,
        "previous_candidate_root": previous_candidate_root,
        "replacement_semantic_digest": replacement_semantic_digest,
        "workspace_binding_digest": workspace_binding_digest,
    }))
}

pub(crate) fn publication_decision_root(
    approval: &HumanPublicationApprovalV1,
    evaluation: &ReviewEvaluationV1,
    workspace_binding_digest: &Sha256Digest,
) -> Result<Sha256Digest, ReviewErrorV1> {
    let satisfaction_roots = evaluation
        .satisfactions()
        .iter()
        .map(ReviewSatisfactionV1::satisfaction_root)
        .collect::<Vec<_>>();
    root(json!({
        "algorithm": "keelume-review-publication-decision-root-v1",
        "approval_actor": approval.actor,
        "approval_statement": approval.statement,
        "candidate_root": approval.candidate_root,
        "evaluation_root": evaluation.evaluation_root(),
        "review_coverage_root": approval.review_coverage_root,
        "satisfaction_roots": satisfaction_roots,
        "workspace_binding_digest": workspace_binding_digest,
    }))
}
