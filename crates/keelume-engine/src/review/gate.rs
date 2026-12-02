use std::collections::{BTreeMap, BTreeSet};

use keelume_model::{ModelValue, PlanRef, Sha256Digest, WorkspaceBinding};

use crate::{CandidateRevisionAuthorization, FrozenCandidateAuthorization};

use super::{
    HumanPublicationApprovalV1, ReviewCoverageV1, ReviewErrorCodeV1, ReviewErrorV1,
    ReviewEvaluationOutcomeV1, ReviewEvaluationV1, ReviewMissingV1, ReviewObjectKeyV1,
    ReviewResultChainV1, ReviewSatisfactionModeV1, ReviewSatisfactionV1, ReviewSlotKeyV1,
    ReviewStatsV1, StructuredReviewFindingV1,
    compiler::sort_satisfactions,
    error::{canonical_min, local_error, upstream_error},
    result::{sort_findings, validate_chain},
    roots,
};

#[derive(Clone, Copy, Debug, Default)]
pub struct ReviewGate;

impl ReviewGate {
    pub fn evaluate(
        matrix: &ReviewCoverageV1,
        chains: &[ReviewResultChainV1],
    ) -> Result<ReviewEvaluationOutcomeV1, ReviewErrorV1> {
        validate_matrix(matrix)?;
        let packet_roots = matrix
            .packets
            .iter()
            .map(|packet| packet.packet_root.clone())
            .collect::<BTreeSet<_>>();
        let mut ordered_chains = chains.iter().collect::<Vec<_>>();
        ordered_chains.sort_by(|left, right| left.packet_root.cmp(&right.packet_root));
        let mut chain_roots = BTreeSet::new();
        let mut chain_errors = Vec::new();
        for chain in &ordered_chains {
            if !packet_roots.contains(&chain.packet_root)
                || !chain_roots.insert(chain.packet_root.clone())
            {
                chain_errors.push(local_error(
                    ReviewErrorCodeV1::ResultPacketMismatch,
                    Some(ReviewObjectKeyV1::Packet {
                        packet_root: chain.packet_root.clone(),
                    }),
                ));
            }
            if packet_roots.contains(&chain.packet_root)
                && let Err(error) = validate_chain(matrix, chain)
            {
                chain_errors.push(error);
            }
        }
        if !chain_errors.is_empty() {
            return Err(select_precedence_error(chain_errors));
        }

        let mut stats = ReviewStatsV1::default();
        let mut satisfactions = Vec::new();
        let mut open_findings = Vec::new();
        let mut identities = Vec::new();
        let mut sources = BTreeMap::new();
        let mut reviewed_assignments = BTreeSet::new();

        for chain in ordered_chains {
            stats.increment_result_chain();
            for result in &chain.results {
                for _ in &result.passed_obligations {
                    stats.increment_evaluation_ref();
                }
                for _ in &result.findings {
                    stats.increment_evaluation_ref();
                }
            }
            let latest = chain.results.last().expect("validated nonempty chain");
            if let Some(identity) = &latest.identity {
                sources.insert(latest.result_root.clone(), identity.clone());
            }
            identities.push(IdentityAssignment {
                reviewer: &latest.reviewer,
                identity: latest.identity.as_ref(),
                slot: latest.slot,
            });
            for passed in &latest.passed_obligations {
                reviewed_assignments.insert((
                    passed.obligation_key.clone(),
                    passed.obligation_root.clone(),
                    latest.slot,
                ));
                let mut satisfaction = ReviewSatisfactionV1 {
                    identity: latest.identity.clone(),
                    obligation_key: passed.obligation_key.clone(),
                    obligation_root: passed.obligation_root.clone(),
                    slot: latest.slot,
                    reviewer: latest.reviewer.clone(),
                    source_candidate_root: latest.candidate_root.clone(),
                    source_result_root: latest.result_root.clone(),
                    mode: ReviewSatisfactionModeV1::Fresh,
                    satisfaction_root: Sha256Digest::zero(),
                };
                satisfaction.satisfaction_root = roots::satisfaction_root(&satisfaction)?;
                satisfactions.push(satisfaction);
            }
            for finding in &latest.findings {
                reviewed_assignments.insert((
                    finding.obligation_key.clone(),
                    finding.obligation_root.clone(),
                    latest.slot,
                ));
            }
            open_findings.extend(latest.findings.iter().cloned());
        }
        for satisfaction in &matrix.carried {
            stats.increment_evaluation_ref();
            require_current_satisfaction(matrix, satisfaction)?;
            if let Some(identity) = &satisfaction.identity {
                sources.insert(satisfaction.source_result_root.clone(), identity.clone());
            }
            identities.push(IdentityAssignment {
                reviewer: &satisfaction.reviewer,
                identity: satisfaction.identity.as_ref(),
                slot: satisfaction.slot,
            });
            reviewed_assignments.insert((
                satisfaction.obligation_key.clone(),
                satisfaction.obligation_root.clone(),
                satisfaction.slot,
            ));
            satisfactions.push(satisfaction.clone());
        }
        require_identity_freshness(matrix, &identities)?;

        sort_satisfactions(&mut satisfactions);
        sort_findings(&mut open_findings);
        let mut satisfaction_index = BTreeMap::new();
        for satisfaction in &satisfactions {
            let key = (
                satisfaction.obligation_key.clone(),
                satisfaction.obligation_root.clone(),
                satisfaction.slot,
            );
            if satisfaction_index.insert(key, satisfaction).is_some() {
                return Err(local_error(
                    ReviewErrorCodeV1::ResultCoverageMismatch,
                    Some(ReviewObjectKeyV1::Packet {
                        packet_root: satisfaction.source_result_root.clone(),
                    }),
                ));
            }
        }
        let mut missing = Vec::new();
        for row in &matrix.obligations {
            for slot in &row.required_slots {
                stats.increment_evaluation_ref();
                if !reviewed_assignments.contains(&(
                    row.key.clone(),
                    row.obligation_root.clone(),
                    *slot,
                )) {
                    missing.push(ReviewMissingV1 {
                        obligation_key: row.key.clone(),
                        obligation_root: row.obligation_root.clone(),
                        slot: *slot,
                    });
                }
            }
        }
        sort_missing(&mut missing);
        let ready_for_publication = missing.is_empty() && open_findings.is_empty();
        let finding_batch_root = roots::finding_batch_root(
            &matrix.candidate.candidate_root,
            &matrix.review_coverage_root,
            &open_findings,
        )?;
        let mut evaluation = ReviewEvaluationV1 {
            sources: sources
                .into_iter()
                .map(
                    |(result_root, identity)| crate::identity::PlanReviewSourceV3 {
                        result_root,
                        identity,
                    },
                )
                .collect(),
            candidate_root: matrix.candidate.candidate_root.clone(),
            review_coverage_root: matrix.review_coverage_root.clone(),
            satisfactions,
            open_findings,
            missing,
            ready_for_publication,
            finding_batch_root,
            evaluation_root: Sha256Digest::zero(),
        };
        evaluation.evaluation_root = roots::evaluation_root(&evaluation)?;
        Ok(ReviewEvaluationOutcomeV1 { evaluation, stats })
    }

    /// Complete owner authorization for explicit binding facts. The caller must
    /// perform the existing pinned workspace revalidation before using the result.
    pub fn authorize_revision_for_binding(
        matrix: &ReviewCoverageV1,
        evaluation: &ReviewEvaluationV1,
        replacement_semantic_digest: Sha256Digest,
        binding: &WorkspaceBinding,
    ) -> Result<CandidateRevisionAuthorization, ReviewErrorV1> {
        validate_evaluation(matrix, evaluation)?;
        if !evaluation.missing.is_empty() {
            return Err(missing_error(&evaluation.missing));
        }
        if evaluation.open_findings.is_empty() {
            return Err(local_error(
                ReviewErrorCodeV1::InvalidPreviousEvaluation,
                Some(ReviewObjectKeyV1::Evaluation {
                    evaluation_root: evaluation.evaluation_root.clone(),
                }),
            ));
        }
        if replacement_semantic_digest == matrix.candidate.plan_semantic_digest {
            return Err(local_error(
                ReviewErrorCodeV1::SemanticUnchangedCorrection,
                Some(ReviewObjectKeyV1::Candidate),
            ));
        }
        let binding_digest = require_workspace(matrix, binding)?;
        let correction_root = roots::correction_decision_root(
            &evaluation.evaluation_root,
            &evaluation.finding_batch_root,
            &matrix.candidate.candidate_root,
            &replacement_semantic_digest,
            &binding_digest,
        )?;
        CandidateRevisionAuthorization::new(
            PlanRef {
                plan_id: matrix.candidate.plan_id.clone(),
                revision: matrix.candidate.revision,
            },
            matrix.candidate.plan_semantic_digest.clone(),
            correction_root,
            evaluation.finding_batch_root.clone(),
            replacement_semantic_digest,
            binding_digest,
        )
        .and_then(|authorization| {
            authorization.with_review_provenance(modern_provenance(matrix, evaluation))
        })
        .map_err(|_| upstream_error())
    }

    /// Complete owner authorization for explicit binding facts, not a certificate
    /// of current filesystem identity or HEAD freshness.
    pub fn authorize_publication_for_binding(
        matrix: &ReviewCoverageV1,
        evaluation: &ReviewEvaluationV1,
        approval: &HumanPublicationApprovalV1,
        binding: &WorkspaceBinding,
    ) -> Result<FrozenCandidateAuthorization, ReviewErrorV1> {
        validate_evaluation(matrix, evaluation)?;
        if !evaluation.missing.is_empty() {
            return Err(missing_error(&evaluation.missing));
        }
        if !evaluation.open_findings.is_empty() {
            return Err(open_finding_error(&evaluation.open_findings));
        }
        if !evaluation.ready_for_publication
            || approval.candidate_root != matrix.candidate.candidate_root
            || approval.review_coverage_root != matrix.review_coverage_root
        {
            return Err(local_error(
                ReviewErrorCodeV1::HumanApprovalMismatch,
                Some(ReviewObjectKeyV1::Candidate),
            ));
        }
        let binding_digest = require_workspace(matrix, binding)?;
        let publication_root =
            roots::publication_decision_root(approval, evaluation, &binding_digest)?;
        FrozenCandidateAuthorization::new(
            PlanRef {
                plan_id: matrix.candidate.plan_id.clone(),
                revision: matrix.candidate.revision,
            },
            matrix.candidate.plan_semantic_digest.clone(),
            matrix.review_coverage_root.clone(),
            publication_root,
            binding_digest,
        )
        .and_then(|authorization| {
            authorization.with_review_provenance(modern_provenance(matrix, evaluation))
        })
        .map_err(|_| upstream_error())
    }
}

fn modern_provenance(
    matrix: &ReviewCoverageV1,
    evaluation: &ReviewEvaluationV1,
) -> Option<crate::identity::PlanReviewProvenance> {
    matrix.candidate.participant_basis.as_ref().map(|basis| {
        crate::identity::PlanReviewProvenance::ModernV3(crate::identity::PlanReviewProvenanceV3 {
            frozen_ref: PlanRef {
                plan_id: matrix.candidate.plan_id.clone(),
                revision: matrix.candidate.revision,
            },
            candidate_semantic_digest: matrix.candidate.plan_semantic_digest.clone(),
            workspace_binding_digest: matrix.candidate.workspace_binding_digest.clone(),
            candidate_root: matrix.candidate.candidate_root.clone(),
            review_coverage_root: matrix.review_coverage_root.clone(),
            participant_basis_root: basis.root().clone(),
            sources: evaluation.sources.clone(),
        })
    })
}

pub(crate) fn validate_matrix(matrix: &ReviewCoverageV1) -> Result<(), ReviewErrorV1> {
    let modern = matrix.candidate.participant_basis.is_some();
    if matrix.schema_version != if modern { 3 } else { 1 }
        || matrix.algorithm
            != if modern {
                "keelume-review-coverage-v3"
            } else {
                "keelume-review-coverage-v1"
            }
        || matrix.coverage.candidate.project_id != matrix.candidate.project_id
        || matrix.coverage.candidate.plan_id != matrix.candidate.plan_id
        || matrix.coverage.candidate.revision != matrix.candidate.revision
        || matrix.coverage.candidate.original_state != keelume_model::DeclarationState::Frozen
        || matrix.coverage.plan_semantic_digest != matrix.candidate.plan_semantic_digest
        || matrix.coverage.plan_claim_root != matrix.candidate.plan_claim_root
        || matrix.coverage.coverage_root != matrix.candidate.coverage_root
        || roots::bind_participants(
            "keelume-review-candidate-root-v3",
            roots::candidate_root(
                &matrix.candidate.plan_semantic_digest,
                &matrix.candidate.plan_claim_root,
                &matrix.candidate.coverage_root,
            )?,
            matrix.candidate.participant_basis.as_ref(),
        )? != matrix.candidate.candidate_root
    {
        return Err(local_error(
            ReviewErrorCodeV1::CandidateOriginMismatch,
            Some(ReviewObjectKeyV1::Origin),
        ));
    }

    let coverage_obligations = matrix
        .coverage
        .obligations
        .iter()
        .map(|obligation| (obligation.key.clone(), obligation))
        .collect::<BTreeMap<_, _>>();
    let mut duplicates = Vec::new();
    let mut risk_mismatches = Vec::new();
    let mut keys = BTreeSet::new();
    for row in &matrix.obligations {
        if !keys.insert(row.key.clone()) {
            duplicates.push(ReviewObjectKeyV1::Obligation {
                key: row.key.clone(),
            });
        }
        if roots::obligation_row_root(row)? != row.root
            || coverage_obligations.get(&row.key).is_none_or(|obligation| {
                obligation.root != row.obligation_root || obligation.read_claims != row.read_claims
            })
        {
            risk_mismatches.push(ReviewObjectKeyV1::Obligation {
                key: row.key.clone(),
            });
        }
    }
    if !duplicates.is_empty() {
        return Err(local_error(
            ReviewErrorCodeV1::DuplicateObligation,
            canonical_min(duplicates),
        ));
    }
    if matrix.obligations.len() != matrix.coverage.obligations.len() {
        for obligation in &matrix.coverage.obligations {
            if !keys.contains(&obligation.key) {
                risk_mismatches.push(ReviewObjectKeyV1::Obligation {
                    key: obligation.key.clone(),
                });
            }
        }
    }
    if !risk_mismatches.is_empty() {
        return Err(local_error(
            ReviewErrorCodeV1::RiskSourceMismatch,
            canonical_min(risk_mismatches),
        ));
    }
    let mut packet_mismatches = Vec::new();
    let mut packet_slots = BTreeSet::new();
    for packet in &matrix.packets {
        if packet.candidate_root != matrix.candidate.candidate_root
            || packet.origin_root != matrix.candidate.origin_root
            || roots::packet_root(packet)? != packet.packet_root
            || !packet_slots.insert(packet.slot)
        {
            packet_mismatches.push(ReviewObjectKeyV1::Packet {
                packet_root: packet.packet_root.clone(),
            });
        }
    }
    if matrix.packets.len() > 4 || !packet_mismatches.is_empty() {
        return if packet_mismatches.is_empty() {
            Err(upstream_error())
        } else {
            Err(local_error(
                ReviewErrorCodeV1::ResultPacketMismatch,
                canonical_min(packet_mismatches),
            ))
        };
    }
    let row_index = matrix
        .obligations
        .iter()
        .map(|row| (row.key.clone(), row))
        .collect::<BTreeMap<_, _>>();
    let mut actual_assignments = BTreeSet::new();
    for packet in &matrix.packets {
        for obligation in &packet.obligations {
            let valid = row_index.get(&obligation.key).is_some_and(|row| {
                row.obligation_root == obligation.obligation_root
                    && row.read_claims == obligation.read_claims
                    && row.root == obligation.row_root
                    && row.required_slots.contains(&packet.slot)
            }) && actual_assignments.insert((
                obligation.key.clone(),
                obligation.obligation_root.clone(),
                packet.slot,
            ));
            if !valid {
                packet_mismatches.push(ReviewObjectKeyV1::Packet {
                    packet_root: packet.packet_root.clone(),
                });
            }
        }
    }
    let expected_assignments = match &matrix.delta {
        Some(delta) => delta
            .fresh
            .iter()
            .map(|item| {
                (
                    item.obligation_key.clone(),
                    item.obligation_root.clone(),
                    item.slot,
                )
            })
            .collect::<BTreeSet<_>>(),
        None => matrix
            .obligations
            .iter()
            .flat_map(|row| {
                row.required_slots
                    .iter()
                    .map(|slot| (row.key.clone(), row.obligation_root.clone(), *slot))
            })
            .collect::<BTreeSet<_>>(),
    };
    if actual_assignments != expected_assignments || !packet_mismatches.is_empty() {
        return if packet_mismatches.is_empty() {
            Err(upstream_error())
        } else {
            Err(local_error(
                ReviewErrorCodeV1::ResultPacketMismatch,
                canonical_min(packet_mismatches),
            ))
        };
    }
    let delta_root = matrix.delta.as_ref().map(|delta| &delta.delta_root);
    if let Some(delta) = &matrix.delta
        && (roots::delta_root(delta)? != delta.delta_root
            || delta.new_candidate_root != matrix.candidate.candidate_root
            || delta.carried != matrix.carried
            || delta.stats != matrix.stats)
    {
        return Err(upstream_error());
    }
    if matrix.delta.is_none() && !matrix.carried.is_empty() {
        return Err(upstream_error());
    }
    for satisfaction in &matrix.carried {
        require_current_satisfaction(matrix, satisfaction)?;
    }
    if roots::review_coverage_root(
        &matrix.candidate,
        &matrix.candidate.origin_root,
        &matrix.coverage.coverage_root,
        &matrix.obligations,
        &matrix.carried,
        &matrix.packets,
        delta_root,
    )? != matrix.review_coverage_root
    {
        return Err(upstream_error());
    }
    Ok(())
}

pub(crate) fn validate_evaluation(
    matrix: &ReviewCoverageV1,
    evaluation: &ReviewEvaluationV1,
) -> Result<(), ReviewErrorV1> {
    validate_matrix(matrix)?;
    if evaluation
        .sources
        .windows(2)
        .any(|pair| pair[0].result_root >= pair[1].result_root)
        || (matrix.candidate.participant_basis.is_none() && !evaluation.sources.is_empty())
        || evaluation.satisfactions.iter().any(|satisfaction| {
            satisfaction.identity.as_ref().is_some_and(|identity| {
                evaluation
                    .sources
                    .binary_search_by(|source| {
                        source.result_root.cmp(&satisfaction.source_result_root)
                    })
                    .ok()
                    .is_none_or(|index| &evaluation.sources[index].identity != identity)
            })
        })
    {
        return Err(invalid_evaluation_error(evaluation));
    }
    if evaluation.candidate_root != matrix.candidate.candidate_root
        || evaluation.review_coverage_root != matrix.review_coverage_root
    {
        return Err(local_error(
            ReviewErrorCodeV1::InvalidPreviousEvaluation,
            Some(ReviewObjectKeyV1::Evaluation {
                evaluation_root: evaluation.evaluation_root.clone(),
            }),
        ));
    }
    if roots::finding_batch_root(
        &evaluation.candidate_root,
        &evaluation.review_coverage_root,
        &evaluation.open_findings,
    )? != evaluation.finding_batch_root
        || evaluation.ready_for_publication
            != (evaluation.missing.is_empty() && evaluation.open_findings.is_empty())
        || roots::evaluation_root(evaluation)? != evaluation.evaluation_root
    {
        return Err(invalid_evaluation_error(evaluation));
    }
    let rows = matrix
        .obligations
        .iter()
        .map(|row| (row.key.clone(), row))
        .collect::<BTreeMap<_, _>>();
    let mut assignments = BTreeSet::new();
    let mut identities = Vec::new();
    let mut author_slots = Vec::new();
    for satisfaction in &evaluation.satisfactions {
        if roots::satisfaction_root(satisfaction)? != satisfaction.satisfaction_root {
            return Err(invalid_evaluation_error(evaluation));
        }
        match satisfaction.mode {
            ReviewSatisfactionModeV1::Fresh => {
                if satisfaction.source_candidate_root != matrix.candidate.candidate_root {
                    return Err(invalid_evaluation_error(evaluation));
                }
            }
            ReviewSatisfactionModeV1::Carried => {
                if !matrix.carried.contains(satisfaction) {
                    return Err(invalid_evaluation_error(evaluation));
                }
            }
        }
        if matrix
            .candidate
            .reviewer_relation(&satisfaction.reviewer, satisfaction.identity.as_ref())
            == crate::identity::ExecutorRelationV3::Same
        {
            author_slots.push(ReviewObjectKeyV1::Slot {
                slot: satisfaction.slot,
            });
        }
        let row = rows.get(&satisfaction.obligation_key).ok_or_else(|| {
            local_error(
                ReviewErrorCodeV1::InvalidPreviousEvaluation,
                Some(ReviewObjectKeyV1::Evaluation {
                    evaluation_root: evaluation.evaluation_root.clone(),
                }),
            )
        })?;
        if row.obligation_root != satisfaction.obligation_root
            || !row.required_slots.contains(&satisfaction.slot)
            || !assignments.insert((
                satisfaction.obligation_key.clone(),
                satisfaction.obligation_root.clone(),
                satisfaction.slot,
            ))
        {
            return Err(local_error(
                ReviewErrorCodeV1::InvalidPreviousEvaluation,
                Some(ReviewObjectKeyV1::Evaluation {
                    evaluation_root: evaluation.evaluation_root.clone(),
                }),
            ));
        }
        identities.push(IdentityAssignment {
            reviewer: &satisfaction.reviewer,
            identity: satisfaction.identity.as_ref(),
            slot: satisfaction.slot,
        });
    }
    let mut expected_missing = Vec::new();
    for row in &matrix.obligations {
        for slot in &row.required_slots {
            if !assignments.contains(&(row.key.clone(), row.obligation_root.clone(), *slot)) {
                expected_missing.push(ReviewMissingV1 {
                    obligation_key: row.key.clone(),
                    obligation_root: row.obligation_root.clone(),
                    slot: *slot,
                });
            }
        }
    }
    sort_missing(&mut expected_missing);
    let mut actual_missing = evaluation.missing.clone();
    sort_missing(&mut actual_missing);
    if evaluation.open_findings.is_empty() {
        if actual_missing != expected_missing {
            return Err(invalid_evaluation_error(evaluation));
        }
    } else {
        if actual_missing.windows(2).any(|pair| pair[0] == pair[1])
            || actual_missing
                .iter()
                .any(|item| !expected_missing.contains(item))
        {
            return Err(invalid_evaluation_error(evaluation));
        }
    }
    let mut invalid_findings = Vec::new();
    for finding in &evaluation.open_findings {
        if rows
            .get(&finding.obligation_key)
            .is_none_or(|row| row.obligation_root != finding.obligation_root)
            || roots::finding_root(finding)? != finding.finding_root
        {
            invalid_findings.push(ReviewObjectKeyV1::Obligation {
                key: finding.obligation_key.clone(),
            });
        }
    }
    if !invalid_findings.is_empty() {
        return Err(local_error(
            ReviewErrorCodeV1::FindingTargetMismatch,
            canonical_min(invalid_findings),
        ));
    }
    if !author_slots.is_empty() {
        return Err(local_error(
            ReviewErrorCodeV1::ReviewerIsCandidateAuthor,
            canonical_min(author_slots),
        ));
    }
    require_identity_freshness(matrix, &identities)?;
    Ok(())
}

fn require_current_satisfaction(
    matrix: &ReviewCoverageV1,
    satisfaction: &ReviewSatisfactionV1,
) -> Result<(), ReviewErrorV1> {
    if satisfaction.mode != ReviewSatisfactionModeV1::Carried
        || matrix
            .delta
            .as_ref()
            .is_none_or(|delta| !delta.carried.contains(satisfaction))
        || roots::satisfaction_root(satisfaction)? != satisfaction.satisfaction_root
    {
        return Err(upstream_error());
    }
    require_independent(
        &matrix.candidate,
        &satisfaction.reviewer,
        satisfaction.identity.as_ref(),
        satisfaction.slot,
    )?;
    Ok(())
}

fn invalid_evaluation_error(evaluation: &ReviewEvaluationV1) -> ReviewErrorV1 {
    local_error(
        ReviewErrorCodeV1::InvalidPreviousEvaluation,
        Some(ReviewObjectKeyV1::Evaluation {
            evaluation_root: evaluation.evaluation_root.clone(),
        }),
    )
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct IdentityAssignment<'a> {
    pub reviewer: &'a keelume_model::ActorRef,
    pub identity: Option<&'a crate::identity::ReviewIdentityV3>,
    pub slot: ReviewSlotKeyV1,
}

pub(super) fn require_independent(
    candidate: &super::ReviewCandidateRefV1,
    reviewer: &keelume_model::ActorRef,
    identity: Option<&crate::identity::ReviewIdentityV3>,
    slot: ReviewSlotKeyV1,
) -> Result<(), ReviewErrorV1> {
    use crate::identity::ExecutorRelationV3::*;
    let code = match candidate.reviewer_relation(reviewer, identity) {
        Different => return Ok(()),
        Same => ReviewErrorCodeV1::ReviewerIsCandidateAuthor,
        Unknown => ReviewErrorCodeV1::ReviewerIdentityUnproven,
    };
    Err(local_error(code, Some(ReviewObjectKeyV1::Slot { slot })))
}

pub(super) fn conflicting_identity_assignments<'a>(
    identities: &[IdentityAssignment<'a>],
) -> Vec<IdentityAssignment<'a>> {
    // One packet contributes many obligations. Compare only distinct identity
    // assignments, not the Cartesian product of every satisfaction row.
    let mut unique = Vec::new();
    for item in identities {
        if !unique.contains(item) {
            unique.push(*item);
        }
    }
    let mut conflicts = vec![false; unique.len()];
    for (index, left) in unique.iter().enumerate() {
        for (other, right) in unique.iter().enumerate().skip(index + 1) {
            if left.slot == right.slot {
                continue;
            }
            let different = match (left.identity, right.identity) {
                (None, None) => left.reviewer.session_id != right.reviewer.session_id,
                (Some(a), Some(b)) => {
                    crate::identity::executor_relation_v3(a.executor(), b.executor())
                        == crate::identity::ExecutorRelationV3::Different
                }
                _ => false,
            };
            if !different {
                conflicts[index] = true;
                conflicts[other] = true;
            }
        }
    }
    unique
        .into_iter()
        .zip(conflicts)
        .filter_map(|(assignment, conflict)| conflict.then_some(assignment))
        .collect()
}

fn require_identity_freshness(
    matrix: &ReviewCoverageV1,
    identities: &[IdentityAssignment<'_>],
) -> Result<(), ReviewErrorV1> {
    for item in identities {
        require_independent(&matrix.candidate, item.reviewer, item.identity, item.slot)?;
    }
    let conflicts = conflicting_identity_assignments(identities);
    if !conflicts.is_empty() {
        return Err(local_error(
            ReviewErrorCodeV1::ReviewerIdentityReuse,
            canonical_min(
                conflicts
                    .into_iter()
                    .map(|assignment| ReviewObjectKeyV1::Slot {
                        slot: assignment.slot,
                    }),
            ),
        ));
    }
    Ok(())
}

fn require_workspace(
    matrix: &ReviewCoverageV1,
    binding: &WorkspaceBinding,
) -> Result<Sha256Digest, ReviewErrorV1> {
    let binding_bytes = binding
        .to_canonical_json_v1()
        .map_err(|_| upstream_error())?;
    let binding_digest = crate::compile::sha256(&binding_bytes);
    if binding_digest != matrix.candidate.workspace_binding_digest {
        return Err(local_error(
            ReviewErrorCodeV1::WorkspaceAuthority,
            Some(ReviewObjectKeyV1::Workspace),
        ));
    }
    Ok(binding_digest)
}

fn missing_error(missing: &[ReviewMissingV1]) -> ReviewErrorV1 {
    let object = canonical_min(missing.iter().map(|item| ReviewObjectKeyV1::Obligation {
        key: item.obligation_key.clone(),
    }));
    local_error(ReviewErrorCodeV1::MissingRequiredReview, object)
}

fn open_finding_error(findings: &[StructuredReviewFindingV1]) -> ReviewErrorV1 {
    let object = canonical_min(findings.iter().map(|item| ReviewObjectKeyV1::Finding {
        finding_root: item.finding_root.clone(),
    }));
    local_error(ReviewErrorCodeV1::OpenFinding, object)
}

fn sort_missing(values: &mut [ReviewMissingV1]) {
    values.sort_by_cached_key(|item| {
        (
            item.obligation_key.to_canonical_json_v1(),
            item.slot,
            item.obligation_root.clone(),
        )
    });
}

fn select_precedence_error(errors: Vec<ReviewErrorV1>) -> ReviewErrorV1 {
    errors
        .into_iter()
        .min_by_key(|error| {
            (
                error_precedence(error.code),
                error
                    .object
                    .as_ref()
                    .map_or_else(Vec::new, ReviewObjectKeyV1::to_canonical_json_v1),
            )
        })
        .expect("caller provides at least one error")
}

fn error_precedence(code: ReviewErrorCodeV1) -> u8 {
    match code {
        ReviewErrorCodeV1::UnsupportedCandidateState => 0,
        ReviewErrorCodeV1::CandidateOriginMismatch => 1,
        ReviewErrorCodeV1::CoverageFailure => 2,
        ReviewErrorCodeV1::DuplicateObligation => 3,
        ReviewErrorCodeV1::RiskSourceMismatch => 4,
        ReviewErrorCodeV1::InvalidPreviousEvaluation => 5,
        ReviewErrorCodeV1::ResultCandidateMismatch => 6,
        ReviewErrorCodeV1::ResultMatrixMismatch => 7,
        ReviewErrorCodeV1::ResultPacketMismatch => 8,
        ReviewErrorCodeV1::ResultChainBroken => 9,
        ReviewErrorCodeV1::ResultCoverageMismatch => 10,
        ReviewErrorCodeV1::FindingTargetMismatch => 11,
        ReviewErrorCodeV1::ReviewerIsCandidateAuthor => 12,
        ReviewErrorCodeV1::ReviewerIdentityReuse | ReviewErrorCodeV1::ReviewerIdentityUnproven => {
            13
        }
        ReviewErrorCodeV1::StaleResult => 14,
        ReviewErrorCodeV1::MissingRequiredReview => 15,
        ReviewErrorCodeV1::OpenFinding => 16,
        ReviewErrorCodeV1::HumanApprovalMismatch => 17,
        ReviewErrorCodeV1::SemanticUnchangedCorrection => 18,
        ReviewErrorCodeV1::WorkspaceAuthority => 19,
        ReviewErrorCodeV1::CanonicalizationFailure => 20,
        ReviewErrorCodeV1::UpstreamContractViolation => 21,
        ReviewErrorCodeV1::InvalidRequest => 22,
        ReviewErrorCodeV1::GenerationMismatch => 23,
        ReviewErrorCodeV1::OperationConflict => 24,
        ReviewErrorCodeV1::StaleReviewRoot => 25,
        ReviewErrorCodeV1::ReviewerIsParticipant => 26,
    }
}

#[allow(dead_code)]
fn _zero() -> Sha256Digest {
    Sha256Digest::zero()
}

#[cfg(test)]
mod tests {
    use super::{ReviewGate, validate_matrix};
    use crate::{
        ReviewErrorCodeV1, ReviewSatisfactionModeV1,
        review::{pure_test_support as support, roots},
    };

    #[test]
    fn pure_matrix_validation_and_carry_lineage_are_closed() {
        let project = support::project();
        let previous_candidate = support::integration_plan();
        let previous = support::matrix_values(&project, &previous_candidate);
        let previous_evaluation = support::ready_evaluation(&previous);
        let mut candidate = previous_candidate.clone();
        candidate.sources = vec![keelume_model::SourceRef {
            kind: keelume_model::SourceKind::CodexThread,
            locator: keelume_model::OpaqueLocator::new("thread:matrix-authority").unwrap(),
            observed_digest: Some(support::digest('6')),
        }];
        let matrix = support::carried_matrix_values(
            &project,
            &previous_candidate,
            &candidate,
            &previous,
            &previous_evaluation,
        );

        validate_matrix(&matrix).unwrap();
        assert!(
            ReviewGate::evaluate(&matrix, &[])
                .unwrap()
                .evaluation
                .ready_for_publication()
        );
        assert!(!matrix.carried.is_empty());
        for satisfaction in &matrix.carried {
            assert_eq!(satisfaction.mode, ReviewSatisfactionModeV1::Carried);
            assert!(previous_evaluation.satisfactions.iter().any(|previous| {
                previous.obligation_key == satisfaction.obligation_key
                    && previous.obligation_root == satisfaction.obligation_root
                    && previous.slot == satisfaction.slot
                    && previous.reviewer == satisfaction.reviewer
                    && previous.source_candidate_root == satisfaction.source_candidate_root
                    && previous.source_result_root == satisfaction.source_result_root
            }));
        }

        let mut wrong_mode = matrix.clone();
        wrong_mode.carried[0].mode = ReviewSatisfactionModeV1::Fresh;
        wrong_mode.delta.as_mut().unwrap().carried[0].mode = ReviewSatisfactionModeV1::Fresh;
        assert!(validate_matrix(&wrong_mode).is_err());

        let mut wrong_candidate = matrix.clone();
        wrong_candidate.carried[0].source_candidate_root = support::digest('a');
        wrong_candidate.delta.as_mut().unwrap().carried[0].source_candidate_root =
            support::digest('a');
        assert!(validate_matrix(&wrong_candidate).is_err());

        let mut wrong_result = matrix;
        wrong_result.carried[0].source_result_root = support::digest('b');
        wrong_result.delta.as_mut().unwrap().carried[0].source_result_root = support::digest('b');
        assert!(validate_matrix(&wrong_result).is_err());
    }

    #[test]
    fn pure_matrix_errors_and_empty_runtime_paths_remain_diagnostic() {
        let project = support::project();
        let candidate = support::integration_plan();
        let matrix = support::matrix_values(&project, &candidate);

        let mut duplicate = matrix.clone();
        duplicate.obligations.push(duplicate.obligations[0].clone());
        assert_eq!(
            ReviewGate::evaluate(&duplicate, &[]).unwrap_err().code,
            ReviewErrorCodeV1::DuplicateObligation
        );

        let mut risk_mismatch = matrix.clone();
        risk_mismatch.obligations[0].obligation_root = support::digest('9');
        assert_eq!(
            ReviewGate::evaluate(&risk_mismatch, &[]).unwrap_err().code,
            ReviewErrorCodeV1::RiskSourceMismatch
        );

        let mut wrong_matrix_result = support::complete_chains(&matrix).remove(0);
        wrong_matrix_result.results[0].review_coverage_root = support::digest('8');
        assert_eq!(
            ReviewGate::evaluate(&matrix, &[wrong_matrix_result])
                .unwrap_err()
                .code,
            ReviewErrorCodeV1::ResultMatrixMismatch
        );

        let mut upstream = matrix.clone();
        upstream.review_coverage_root = support::digest('7');
        assert_eq!(
            ReviewGate::evaluate(&upstream, &[]).unwrap_err().code,
            ReviewErrorCodeV1::UpstreamContractViolation
        );

        let mut empty = matrix;
        empty.coverage.obligations.clear();
        empty.obligations.clear();
        empty.packets.clear();
        empty.review_coverage_root = roots::review_coverage_root(
            &empty.candidate,
            &empty.candidate.origin_root,
            &empty.coverage.coverage_root,
            &empty.obligations,
            &empty.carried,
            &empty.packets,
            None,
        )
        .unwrap();
        let outcome = ReviewGate::evaluate(&empty, &[]).unwrap();
        assert_eq!(outcome.stats, crate::ReviewStatsV1::default());
        assert!(outcome.evaluation.ready_for_publication());
    }
}
