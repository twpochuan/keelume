use std::collections::BTreeMap;

use keelume_model::{ActorRef, Sha256Digest, WorkPackageSpecRef, canonicalize_json_value_v1};

use super::{
    ObligationAssignmentRowV1, WorkPackageSpecApprovalAuthorizationV1,
    WorkPackageSpecCandidateRevisionAuthorizationV1, WorkPackageSpecErrorCodeV1,
    WorkPackageSpecErrorV1, WorkPackageSpecObjectKeyV1, WorkPackageSpecReplacementIntentV1,
    WorkPackageSpecReviewCoverageV1, WorkPackageSpecReviewEvaluationV1,
    WorkPackageSpecReviewSatisfactionV1, WorkPackageSpecSatisfactionModeV1, WorkPackageSpecStateV1,
    compiler, roots,
};

#[derive(Clone, Copy, Debug, Default)]
pub struct WorkPackageSpecGate;

impl WorkPackageSpecGate {
    pub fn evaluate_checked(
        replay: &super::WorkPackageSpecReplayV1,
        context: &super::WorkPackageSpecPlanContextV1,
        reference: &WorkPackageSpecRef,
        previous_artifact: Option<&keelume_model::artifact::PublishedArtifact>,
        artifact: &keelume_model::artifact::PublishedArtifact,
    ) -> Result<WorkPackageSpecReviewEvaluationV1, WorkPackageSpecErrorV1> {
        replay.validate_context(context)?;
        let matrix = compiler::matrix_from_observations(
            &replay.state,
            &replay.record_events,
            context,
            reference,
            previous_artifact,
            artifact,
        )?;
        evaluate_matrix(&replay.state, &matrix)
    }
}

pub(crate) fn correction_authorization_for_matrix(
    state: &WorkPackageSpecStateV1,
    matrix: &WorkPackageSpecReviewCoverageV1,
    binding: &Sha256Digest,
    replacement: &WorkPackageSpecReplacementIntentV1,
) -> Result<
    (
        WorkPackageSpecCandidateRevisionAuthorizationV1,
        Vec<super::WorkPackageSpecRiskFlagV1>,
    ),
    WorkPackageSpecErrorV1,
> {
    correction_authorization_for_results(
        &state.review_chains_by_candidate,
        matrix,
        binding,
        replacement,
    )
}

pub(super) fn correction_authorization_for_results(
    results: &BTreeMap<(Sha256Digest, Sha256Digest), super::WorkPackageSpecReviewResultV1>,
    matrix: &WorkPackageSpecReviewCoverageV1,
    binding: &Sha256Digest,
    replacement: &WorkPackageSpecReplacementIntentV1,
) -> Result<
    (
        WorkPackageSpecCandidateRevisionAuthorizationV1,
        Vec<super::WorkPackageSpecRiskFlagV1>,
    ),
    WorkPackageSpecErrorV1,
> {
    let evaluation = evaluate_review_results(results, matrix)?;
    if evaluation.open_findings.is_empty() {
        return Err(WorkPackageSpecErrorV1::local(
            WorkPackageSpecErrorCodeV1::OpenReviewFinding,
            None,
        ));
    }
    build_correction_authorization(matrix, &evaluation, binding, replacement)
}

#[cfg(test)]
pub(crate) fn approval_authorization_for_matrix(
    state: &WorkPackageSpecStateV1,
    matrix: &WorkPackageSpecReviewCoverageV1,
    binding: &Sha256Digest,
) -> Result<WorkPackageSpecApprovalAuthorizationV1, WorkPackageSpecErrorV1> {
    approval_authorization_for_results(&state.review_chains_by_candidate, matrix, binding)
        .map(|(authorization, _)| authorization)
}

pub(super) fn approval_authorization_for_results(
    results: &BTreeMap<(Sha256Digest, Sha256Digest), super::WorkPackageSpecReviewResultV1>,
    matrix: &WorkPackageSpecReviewCoverageV1,
    binding: &Sha256Digest,
) -> Result<
    (
        WorkPackageSpecApprovalAuthorizationV1,
        Vec<crate::identity::ReviewIdentityV3>,
    ),
    WorkPackageSpecErrorV1,
> {
    let evaluation = evaluate_review_results(results, matrix)?;
    let authorization = build_approval_authorization(matrix, &evaluation, binding)?;
    let mut reviewers = Vec::new();
    for source in evaluation
        .satisfactions
        .iter()
        .filter_map(|s| s.review_source.as_ref())
    {
        if !reviewers.contains(source) {
            reviewers.push(source.clone());
        }
    }
    Ok((authorization, reviewers))
}

fn build_correction_authorization(
    matrix: &WorkPackageSpecReviewCoverageV1,
    evaluation: &WorkPackageSpecReviewEvaluationV1,
    binding: &Sha256Digest,
    replacement: &WorkPackageSpecReplacementIntentV1,
) -> Result<
    (
        WorkPackageSpecCandidateRevisionAuthorizationV1,
        Vec<super::WorkPackageSpecRiskFlagV1>,
    ),
    WorkPackageSpecErrorV1,
> {
    let mut finding_roots = evaluation
        .open_findings
        .iter()
        .map(|item| item.finding_root.clone())
        .collect::<Vec<_>>();
    finding_roots.sort_by_cached_key(canonical_key);
    let mut required_flags = evaluation
        .open_findings
        .iter()
        .flat_map(|item| item.required_risk_flags.iter().copied())
        .collect::<Vec<_>>();
    required_flags.sort_by_cached_key(canonical_key);
    required_flags.dedup();
    let finding_batch_root = roots::finding_batch_root(
        &matrix.candidate.candidate_root,
        &evaluation.evaluation_root,
        &finding_roots,
        &required_flags,
    )?;
    let mut authorization = WorkPackageSpecCandidateRevisionAuthorizationV1 {
        previous_frozen_ref: replacement.previous_frozen_ref.clone(),
        previous_candidate_root: matrix.candidate.candidate_root.clone(),
        evaluation_root: evaluation.evaluation_root.clone(),
        finding_batch_root,
        replacement_semantic_digest: replacement.replacement_semantic_digest.clone(),
        replacement_risk_root: replacement.replacement_risk_root.clone(),
        replacement_binding_roots: replacement.replacement_binding_roots.clone(),
        current_workspace_binding_digest: binding.clone(),
        authorization_root: Sha256Digest::zero(),
    };
    authorization.authorization_root = roots::correction_authorization_root(&authorization)?;
    Ok((authorization, required_flags))
}

fn build_approval_authorization(
    matrix: &WorkPackageSpecReviewCoverageV1,
    evaluation: &WorkPackageSpecReviewEvaluationV1,
    binding: &Sha256Digest,
) -> Result<WorkPackageSpecApprovalAuthorizationV1, WorkPackageSpecErrorV1> {
    if !evaluation.ready_for_approval {
        if let Some(finding) = evaluation.open_findings.first() {
            return Err(WorkPackageSpecErrorV1::local(
                WorkPackageSpecErrorCodeV1::OpenReviewFinding,
                Some(WorkPackageSpecObjectKeyV1::Finding(Some(json_value(
                    &finding.finding_root,
                )))),
            ));
        }
        let packet = matrix
            .packets
            .first()
            .map(|item| json_value(&item.packet_root));
        return Err(WorkPackageSpecErrorV1::local(
            WorkPackageSpecErrorCodeV1::MissingRequiredReview,
            Some(WorkPackageSpecObjectKeyV1::Packet(packet)),
        ));
    }
    let mut satisfaction_roots = evaluation
        .satisfactions
        .iter()
        .map(|item| item.satisfaction_root.clone())
        .collect::<Vec<_>>();
    satisfaction_roots.sort_by_cached_key(canonical_key);
    let mut authorization = WorkPackageSpecApprovalAuthorizationV1 {
        frozen_ref: matrix.candidate.work_package_spec_ref.clone(),
        frozen_origin_root: matrix.candidate.frozen_origin_root.clone(),
        candidate_root: matrix.candidate.candidate_root.clone(),
        review_coverage_root: matrix.review_coverage_root.clone(),
        evaluation_root: evaluation.evaluation_root.clone(),
        satisfaction_roots,
        current_workspace_binding_digest: binding.clone(),
        authorization_root: Sha256Digest::zero(),
    };
    authorization.authorization_root = roots::approval_authorization_root(&authorization)?;
    Ok(authorization)
}

pub(crate) fn evaluate_matrix(
    state: &WorkPackageSpecStateV1,
    matrix: &WorkPackageSpecReviewCoverageV1,
) -> Result<WorkPackageSpecReviewEvaluationV1, WorkPackageSpecErrorV1> {
    evaluate_review_results(&state.review_chains_by_candidate, matrix)
}

/// The caller must supply every relevant current tip, including Carried
/// sources. This pure rule does not establish completeness or freshness of
/// an adapter-selected collection; checked acquisition remains separate.
pub(super) fn evaluate_review_results(
    results: &BTreeMap<(Sha256Digest, Sha256Digest), super::WorkPackageSpecReviewResultV1>,
    matrix: &WorkPackageSpecReviewCoverageV1,
) -> Result<WorkPackageSpecReviewEvaluationV1, WorkPackageSpecErrorV1> {
    if compiler::coverage_root(matrix)? != matrix.review_coverage_root {
        return Err(WorkPackageSpecErrorV1::local(
            WorkPackageSpecErrorCodeV1::ReviewCoverageMismatch,
            Some(WorkPackageSpecObjectKeyV1::Component(Some(json_value(
                &matrix.review_coverage_root,
            )))),
        ));
    }
    let mut stats = matrix.stats.clone();
    let mut satisfactions = matrix.carried.clone();
    let mut open_findings = Vec::new();
    let mut missing = Vec::new();
    let mut reviewer_slots = Vec::new();

    for carried in &matrix.carried {
        let author = super::correction::ReviewAuthor::satisfaction(carried);
        stats.satisfaction_visits = checked_inc(stats.satisfaction_visits)?;
        if carried.mode != WorkPackageSpecSatisfactionModeV1::Carried
            || roots::satisfaction_root(carried)? != carried.satisfaction_root
            || !author.independent_of(&matrix.candidate)
            || !source_result_exists(results, carried)
            || reviewer_slots
                .iter()
                .any(|(other, slot)| *slot != carried.slot && !author.distinct_from(*other))
        {
            return Err(result_identity_error(&carried.reviewer));
        }
        reviewer_slots.push((author, carried.slot));
    }

    for packet in &matrix.packets {
        let key = (
            matrix.candidate.candidate_root.clone(),
            packet.packet_root.clone(),
        );
        let Some(result) = results.get(&key) else {
            for obligation in &packet.obligations {
                missing.push(ObligationAssignmentRowV1 {
                    obligation_key: obligation.key.clone(),
                    obligation_root: obligation.obligation_root.clone(),
                    slot: packet.slot,
                });
            }
            continue;
        };
        stats.result_visits = checked_inc(stats.result_visits)?;
        if result.candidate_root != matrix.candidate.candidate_root
            || result.review_coverage_root != matrix.review_coverage_root
            || result.packet_root != packet.packet_root
            || result.slot != packet.slot
            || super::correction::validate_shape(result).is_err()
            || roots::result_root(result)? != result.result_root
        {
            return Err(WorkPackageSpecErrorV1::local(
                WorkPackageSpecErrorCodeV1::StaleReviewResult,
                Some(WorkPackageSpecObjectKeyV1::Packet(Some(json_value(
                    &packet.packet_root,
                )))),
            ));
        }
        let author = super::correction::ReviewAuthor::result(result);
        if !author.independent_of(&matrix.candidate) {
            return Err(WorkPackageSpecErrorV1::local(
                WorkPackageSpecErrorCodeV1::ReviewerIsPreparer,
                Some(WorkPackageSpecObjectKeyV1::Result(Some(json_value(
                    &result.reviewer,
                )))),
            ));
        }
        if reviewer_slots
            .iter()
            .any(|(other, slot)| *slot != result.slot && !author.distinct_from(*other))
        {
            return Err(result_identity_error(&result.reviewer));
        }
        reviewer_slots.push((author, result.slot));
        super::correction::validate_disposition(packet, result)?;
        super::correction::validate_identity(matrix, results, result)?;
        open_findings.extend(result.findings.iter().cloned());
        for pass in &result.passed_obligations {
            stats.satisfaction_visits = checked_inc(stats.satisfaction_visits)?;
            let mut satisfaction = WorkPackageSpecReviewSatisfactionV1 {
                review_source: result.review_source.clone(),
                review_identity: result.review_identity.clone(),
                obligation_key: pass.obligation_key.clone(),
                obligation_root: pass.obligation_root.clone(),
                slot: packet.slot,
                reviewer: result.reviewer.clone(),
                source_candidate_root: result.candidate_root.clone(),
                source_result_root: result.result_root.clone(),
                source_result_event_digest: result.event_digest.clone().ok_or_else(|| {
                    WorkPackageSpecErrorV1::local(
                        WorkPackageSpecErrorCodeV1::ReviewChainBroken,
                        Some(WorkPackageSpecObjectKeyV1::Result(Some(json_value(
                            &result.result_root,
                        )))),
                    )
                })?,
                mode: WorkPackageSpecSatisfactionModeV1::Fresh,
                satisfaction_root: Sha256Digest::zero(),
            };
            satisfaction.satisfaction_root = roots::satisfaction_root(&satisfaction)?;
            satisfactions.push(satisfaction);
        }
    }
    sort_canonical(&mut satisfactions);
    open_findings.sort_by_cached_key(|item| canonical_key(&item.finding_root));
    sort_canonical(&mut missing);
    let ready_for_approval = missing.is_empty() && open_findings.is_empty();
    let mut evaluation = WorkPackageSpecReviewEvaluationV1 {
        candidate_root: matrix.candidate.candidate_root.clone(),
        review_coverage_root: matrix.review_coverage_root.clone(),
        satisfactions,
        open_findings,
        missing,
        ready_for_approval,
        evaluation_root: Sha256Digest::zero(),
        stats,
    };
    evaluation.evaluation_root = roots::evaluation_root(&evaluation)?;
    evaluation.stats.finish()?;
    Ok(evaluation)
}

fn source_result_exists(
    results: &BTreeMap<(Sha256Digest, Sha256Digest), super::WorkPackageSpecReviewResultV1>,
    satisfaction: &WorkPackageSpecReviewSatisfactionV1,
) -> bool {
    results.values().any(|result| {
        result.candidate_root == satisfaction.source_candidate_root
            && result.result_root == satisfaction.source_result_root
            && result.review_identity == satisfaction.review_identity
            && result.review_source == satisfaction.review_source
            && result.event_digest.as_ref() == Some(&satisfaction.source_result_event_digest)
    })
}

fn result_identity_error(actor: &ActorRef) -> WorkPackageSpecErrorV1 {
    WorkPackageSpecErrorV1::local(
        WorkPackageSpecErrorCodeV1::ReviewerIdentityReuse,
        Some(WorkPackageSpecObjectKeyV1::Result(Some(json_value(actor)))),
    )
}
fn json_value<T: serde::Serialize>(value: &T) -> serde_json::Value {
    serde_json::to_value(value).expect("validated value serializes")
}
fn canonical_key<T: serde::Serialize>(value: &T) -> Vec<u8> {
    canonicalize_json_value_v1(&json_value(value)).expect("validated value canonicalizes")
}
fn sort_canonical<T: serde::Serialize>(values: &mut [T]) {
    values.sort_by_cached_key(canonical_key);
}
fn checked_inc(value: u64) -> Result<u64, WorkPackageSpecErrorV1> {
    value
        .checked_add(1)
        .ok_or_else(|| WorkPackageSpecErrorV1::upstream("stats_overflow"))
}
