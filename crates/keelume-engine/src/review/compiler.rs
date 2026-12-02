use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

use keelume_model::{
    DeclarationState, PlanRef, PlanRevision, Project, RequirementId, RequirementKind, Sha256Digest,
    WorkPackageId,
};

use crate::{
    CoverageCompiler, CoverageInputV1, CoverageObligationKeyV1, CoverageObligationV1,
    CoverageProofV1,
};

use super::{
    ReviewCandidateOriginV1, ReviewCandidateRefV1, ReviewCoverageV1, ReviewDeltaV1,
    ReviewErrorCodeV1, ReviewErrorV1, ReviewLensV1, ReviewMissingV1, ReviewObjectKeyV1,
    ReviewObligationRowV1, ReviewPacketObligationV1, ReviewPacketResultDraftV1, ReviewPacketV1,
    ReviewResultChainV1, ReviewRiskClassV1, ReviewSatisfactionModeV1, ReviewSatisfactionV1,
    ReviewSlotKeyV1, ReviewSlotRoleV1, ReviewStatsV1, StructuredReviewFindingDraftV1,
    error::{canonical_min, coverage_error, local_error, upstream_error},
    gate::validate_evaluation,
    roots,
};

const REVIEW_ALGORITHM: &str = "keelume-review-coverage-v1";

/// The same obligation/risk/slot policy as the retained compiler, with declared
/// exclusion and real durable predecessor satisfactions instead of ActorRef.
pub(super) fn compile_recorded(
    origin: &crate::planning::draft::DeclaredPlanningReviewOriginV1,
    previous: Option<&super::RecordedPlanReviewCoverageV1>,
    prior_satisfactions: &[super::PlanReviewCarryV1],
    predecessor_findings: &[super::PlanReviewOpenFindingV1],
) -> Result<super::RecordedPlanReviewCoverageV1, ReviewErrorV1> {
    let origin_root = roots::declared_root(
        "keelume.plan.review-origin.v1",
        serde_json::json!({
            "generation_id":origin.generation_id(), "candidate_ref":origin.record().reference,
            "artifact":origin.record().artifact, "candidate_root":origin.candidate_root(),
            "participant_basis_root":origin.participant_basis().root(), "author_reference":origin.author_reference(),
            "source_event":origin.source_event(), "event_workspace_binding_digest":origin.event_binding(),
        }),
    )?;
    let compiled = compile_recorded_facts(
        RecordedOriginFacts {
            project: origin.project(),
            candidate: origin.candidate(),
            generation_id: origin.generation_id(),
            candidate_root: origin.candidate_root(),
            participant_basis: origin.participant_basis(),
            origin_root: &origin_root,
        },
        previous.map(|prior| PreviousRecordedCandidateFacts {
            project: prior.origin.project(),
            candidate: prior.origin.candidate(),
            obligations: &prior.obligations,
        }),
        prior_satisfactions,
        predecessor_findings,
    )?;
    Ok(super::RecordedPlanReviewCoverageV1 {
        origin: origin.clone(),
        origin_root: compiled.origin_root,
        coverage: compiled.coverage,
        obligations: compiled.obligations,
        carried: compiled.carried,
        packets: compiled.packets,
        predecessor_findings: compiled.predecessor_findings,
        continuations: compiled.continuations,
        comparison: compiled.comparison,
        review_coverage_root: compiled.review_coverage_root,
    })
}

pub(super) struct RecordedOriginFacts<'a> {
    pub project: &'a Project,
    pub candidate: &'a PlanRevision,
    pub generation_id: &'a keelume_model::GenerationId,
    pub candidate_root: &'a Sha256Digest,
    pub participant_basis: &'a crate::identity::DeclaredParticipantBasisV1,
    pub origin_root: &'a Sha256Digest,
}

impl RecordedOriginFacts<'_> {
    fn project(&self) -> &Project {
        self.project
    }
    fn candidate(&self) -> &PlanRevision {
        self.candidate
    }
    fn generation_id(&self) -> &keelume_model::GenerationId {
        self.generation_id
    }
    fn candidate_root(&self) -> &Sha256Digest {
        self.candidate_root
    }
    fn participant_basis(&self) -> &crate::identity::DeclaredParticipantBasisV1 {
        self.participant_basis
    }
}

#[derive(Clone, Copy)]
pub(super) struct PreviousRecordedCandidateFacts<'a> {
    pub project: &'a Project,
    pub candidate: &'a PlanRevision,
    pub obligations: &'a [ReviewObligationRowV1],
}

#[derive(Clone, Debug, serde::Serialize)]
pub(super) struct CompiledRecordedCoverageFacts {
    pub origin_root: Sha256Digest,
    pub coverage: CoverageProofV1,
    pub obligations: Vec<ReviewObligationRowV1>,
    pub carried: Vec<super::PlanReviewCarryV1>,
    pub packets: Vec<ReviewPacketV1>,
    pub predecessor_findings: Vec<super::PlanReviewOpenFindingV1>,
    pub continuations: Vec<super::PlanReviewContinuationV1>,
    pub comparison: Option<crate::CoverageComparisonV1>,
    pub review_coverage_root: Sha256Digest,
}

/// One obligation/carry/continuation policy for the retained historical wire
/// and current origins. Input acquisition and receipt availability are separate.
pub(super) fn compile_recorded_facts(
    origin: RecordedOriginFacts<'_>,
    previous: Option<PreviousRecordedCandidateFacts<'_>>,
    prior_satisfactions: &[super::PlanReviewCarryV1],
    predecessor_findings: &[super::PlanReviewOpenFindingV1],
) -> Result<CompiledRecordedCoverageFacts, ReviewErrorV1> {
    let coverage = CoverageCompiler::compile(CoverageInputV1 {
        project: origin.project().clone(),
        candidate: origin.candidate().clone(),
    })
    .map_err(|error| coverage_error(&error))?;
    let (obligations, mut stats) = obligation_rows(origin.candidate(), &coverage)?;
    let comparison = previous
        .map(|prior| {
            CoverageCompiler::compare(
                CoverageInputV1 {
                    project: prior.project.clone(),
                    candidate: prior.candidate.clone(),
                },
                CoverageInputV1 {
                    project: origin.project().clone(),
                    candidate: origin.candidate().clone(),
                },
            )
            .map_err(|error| coverage_error(&error))
        })
        .transpose()?;
    let affected = comparison
        .as_ref()
        .map(|delta| delta.affected.iter().cloned().collect::<BTreeSet<_>>())
        .unwrap_or_default();
    let origin_root = origin.origin_root.clone();
    let mut fresh = Vec::new();
    let mut carried = Vec::new();
    for row in &obligations {
        for slot in &row.required_slots {
            let prior = prior_satisfactions.iter().find(|item| {
                item.obligation_key == row.key
                    && item.obligation_root == row.obligation_root
                    && item.slot == *slot
            });
            let old_row_matches = previous.is_some_and(|matrix| {
                matrix.obligations.iter().any(|old| {
                    old.key == row.key
                        && old.risk == row.risk
                        && old.required_slots == row.required_slots
                })
            });
            let still_independent = match prior {
                Some(prior) => !crate::identity::declared_reference_is_excluded(
                    origin.generation_id(),
                    &prior.reviewer_reference,
                    &[origin.participant_basis()],
                    &[],
                )
                .map_err(super::result::declared_error)?,
                None => false,
            };
            if old_row_matches
                && !affected.contains(&row.key)
                && still_independent
                && !predecessor_findings
                    .iter()
                    .any(|open| open.finding.obligation_key == row.key)
            {
                let mut carry = prior
                    .expect("independence requires a prior satisfaction")
                    .clone();
                carry.reason = "unchanged obligation and slot; source PASS has no open finding; declared reviewer remains excluded from production".into();
                carried.push(carry);
            } else {
                fresh.push(ReviewMissingV1 {
                    obligation_key: row.key.clone(),
                    obligation_root: row.obligation_root.clone(),
                    slot: *slot,
                });
            }
        }
    }
    sort_missing(&mut fresh);
    let mut packets = packetize(
        origin.candidate_root(),
        &origin_root,
        &obligations,
        &fresh,
        &mut stats,
    )?;
    let mut incoming = predecessor_findings.to_vec();
    incoming.sort_by(|a, b| a.finding.finding_root.cmp(&b.finding.finding_root));
    let mut continuations = Vec::new();
    for finding in &mut incoming {
        // An old problem is judged by its original slot, even when its former
        // obligation/normal slot disappeared. This is a disposition assignment,
        // not reintroducing the obsolete obligation into normal PASS coverage.
        finding.disposition_slot = finding.finding.source_slot;
        let normal = obligations.iter().any(|row| {
            row.key == finding.finding.obligation_key
                && row.required_slots.contains(&finding.disposition_slot)
        });
        continuations.push(super::PlanReviewContinuationV1 {
            binding:finding.binding(),
            reason:if normal { "original slot retains unresolved predecessor finding" }
                else { "original source slot is retained as a disposition-only successor for the removed obligation/slot" }.into(),
        });
        if !packets
            .iter()
            .any(|packet| packet.slot == finding.disposition_slot)
        {
            packets.push(ReviewPacketV1 {
                packet_root: Sha256Digest::zero(),
                candidate_root: origin.candidate_root().clone(),
                origin_root: origin_root.clone(),
                slot: finding.disposition_slot,
                obligations: Vec::new(),
            });
        }
    }
    packets.sort_by_key(|packet| packet.slot);
    for packet in &mut packets {
        let assignments = continuations
            .iter()
            .filter(|item| item.binding.disposition_slot == packet.slot)
            .collect::<Vec<_>>();
        packet.packet_root = roots::declared_root(
            "keelume.plan.review-packet.v1",
            serde_json::json!({
                "generation_id":origin.generation_id(), "candidate_root":packet.candidate_root,
                "origin_root":origin_root, "slot":packet.slot, "obligations":packet.obligations,
                "continuations":assignments,
            }),
        )?;
    }
    let review_coverage_root = roots::declared_root(
        "keelume.plan.review-coverage.v1",
        serde_json::json!({
            "origin_root":origin_root, "coverage_root":coverage.coverage_root,
            "participant_basis_root":origin.participant_basis().root(), "obligations":obligations,
            "carried":carried, "packets":packets, "predecessor_findings":incoming,
            "continuations":continuations, "comparison":comparison,
        }),
    )?;
    Ok(CompiledRecordedCoverageFacts {
        origin_root,
        coverage,
        obligations,
        carried,
        packets,
        predecessor_findings: incoming,
        continuations,
        comparison,
        review_coverage_root,
    })
}

#[cfg(test)]
#[path = "tests/pure_binding_contract.rs"]
mod pure_binding_contract;

#[derive(Clone, Copy, Debug, Default)]
pub struct ReviewCompiler;

impl ReviewCompiler {
    pub fn validate_initial_candidate(candidate: &PlanRevision) -> Result<(), ReviewErrorV1> {
        if candidate.state != DeclarationState::Frozen {
            return Err(local_error(
                ReviewErrorCodeV1::UnsupportedCandidateState,
                Some(ReviewObjectKeyV1::Candidate),
            ));
        }
        Ok(())
    }

    /// Preserve this rejection before origin acquisition. Complete delta
    /// compilation repeats it, so this helper is not an authorization.
    pub fn validate_previous_basis(
        previous_candidate: &PlanRevision,
        previous: &ReviewCoverageV1,
        previous_evaluation: &super::ReviewEvaluationV1,
    ) -> Result<(), ReviewErrorV1> {
        validate_evaluation(previous, previous_evaluation)?;
        if previous_candidate.id != previous.candidate.plan_id
            || previous_candidate.revision != previous.candidate.revision
        {
            return Err(local_error(
                ReviewErrorCodeV1::InvalidPreviousEvaluation,
                Some(ReviewObjectKeyV1::Evaluation {
                    evaluation_root: previous_evaluation.evaluation_root.clone(),
                }),
            ));
        }
        Ok(())
    }

    pub fn prepare_initial_from_origin(
        project: &Project,
        candidate: &PlanRevision,
        origin: &crate::planning::draft::PlanningReviewOriginV1,
    ) -> Result<ReviewCoverageV1, ReviewErrorV1> {
        let prepared = checked_core(project, candidate, origin)?;
        initial_from_prepared(prepared, candidate)
    }

    pub fn prepare_delta_from_origin(
        project: &Project,
        previous_candidate: &PlanRevision,
        previous: &ReviewCoverageV1,
        previous_evaluation: &super::ReviewEvaluationV1,
        candidate: &PlanRevision,
        origin: &crate::planning::draft::PlanningReviewOriginV1,
    ) -> Result<ReviewCoverageV1, ReviewErrorV1> {
        Self::validate_previous_basis(previous_candidate, previous, previous_evaluation)?;
        let prepared = checked_core(project, candidate, origin)?;
        let comparison = CoverageCompiler::compare(
            CoverageInputV1 {
                project: project.clone(),
                candidate: previous_candidate.clone(),
            },
            CoverageInputV1 {
                project: project.clone(),
                candidate: candidate.clone(),
            },
        )
        .map_err(|error| coverage_error(&error))?;
        if comparison.old_coverage_root != previous.coverage.coverage_root
            || comparison.new_coverage_root != prepared.coverage.coverage_root
        {
            return Err(upstream_error());
        }
        delta_from_prepared(
            prepared,
            candidate,
            previous,
            previous_evaluation,
            comparison,
        )
    }

    pub fn frozen_plan_from_candidates(
        plans: &[PlanRevision],
        reference: &PlanRef,
    ) -> Result<PlanRevision, ReviewErrorV1> {
        plans
            .iter()
            .find(|plan| {
                plan.id == reference.plan_id
                    && plan.revision == reference.revision
                    && plan.state == DeclarationState::Frozen
            })
            .cloned()
            .ok_or_else(|| {
                local_error(
                    ReviewErrorCodeV1::CandidateOriginMismatch,
                    Some(ReviewObjectKeyV1::Origin),
                )
            })
    }
}

fn checked_core(
    project: &Project,
    candidate: &PlanRevision,
    origin: &crate::planning::draft::PlanningReviewOriginV1,
) -> Result<PreparedReview, ReviewErrorV1> {
    ReviewCompiler::validate_initial_candidate(candidate)?;
    if origin.candidate() != candidate || candidate.project_id != project.id {
        return Err(local_error(
            ReviewErrorCodeV1::CandidateOriginMismatch,
            Some(ReviewObjectKeyV1::Origin),
        ));
    }
    prepare_core_from_origin(
        project,
        candidate,
        (
            origin.author().clone(),
            origin.event_digest().clone(),
            origin.planning_root().clone(),
            origin.event_binding().clone(),
            origin.current_binding().clone(),
        ),
        origin.participant_basis().cloned(),
    )
}

fn initial_from_prepared(
    mut prepared: PreparedReview,
    candidate: &PlanRevision,
) -> Result<ReviewCoverageV1, ReviewErrorV1> {
    let (obligations, mut stats) = obligation_rows(candidate, &prepared.coverage)?;
    let fresh = obligations
        .iter()
        .flat_map(|row| {
            row.required_slots.iter().map(|slot| ReviewMissingV1 {
                obligation_key: row.key.clone(),
                obligation_root: row.obligation_root.clone(),
                slot: *slot,
            })
        })
        .collect::<Vec<_>>();
    let packets = packetize(
        &prepared.candidate.candidate_root,
        &prepared.origin.root,
        &obligations,
        &fresh,
        &mut stats,
    )?;
    prepared.candidate.origin_root = prepared.origin.root.clone();
    let review_coverage_root = roots::review_coverage_root(
        &prepared.candidate,
        &prepared.origin.root,
        &prepared.coverage.coverage_root,
        &obligations,
        &[],
        &packets,
        None,
    )?;
    Ok(ReviewCoverageV1 {
        schema_version: if prepared.candidate.participant_basis.is_some() {
            3
        } else {
            1
        },
        algorithm: if prepared.candidate.participant_basis.is_some() {
            "keelume-review-coverage-v3"
        } else {
            REVIEW_ALGORITHM
        },
        candidate: prepared.candidate,
        coverage: prepared.coverage,
        obligations,
        carried: Vec::new(),
        packets,
        delta: None,
        review_coverage_root,
        stats,
    })
}

struct PreparedReview {
    candidate: ReviewCandidateRefV1,
    origin: ReviewCandidateOriginV1,
    coverage: CoverageProofV1,
}

fn prepare_core_from_origin(
    project: &Project,
    candidate: &PlanRevision,
    origin: (
        keelume_model::ActorRef,
        Sha256Digest,
        crate::PlanningStateRoot,
        Sha256Digest,
        Sha256Digest,
    ),
    participants: Option<crate::identity::ParticipantBasisV3>,
) -> Result<PreparedReview, ReviewErrorV1> {
    let (author, event_digest, planning_state_root, event_binding, current_binding) = origin;
    let coverage = CoverageCompiler::compile(CoverageInputV1 {
        project: project.clone(),
        candidate: candidate.clone(),
    })
    .map_err(|error| coverage_error(&error))?;
    let plan_ref = PlanRef {
        plan_id: candidate.id.clone(),
        revision: candidate.revision,
    };
    let candidate_root = roots::candidate_root(
        &coverage.plan_semantic_digest,
        &coverage.plan_claim_root,
        &coverage.coverage_root,
    )?;
    let candidate_root = roots::bind_participants(
        "keelume-review-candidate-root-v3",
        candidate_root,
        participants.as_ref(),
    )?;
    let planning_state_root = planning_state_root.as_digest().clone();
    let origin_root = roots::origin_root(
        &plan_ref,
        &coverage.plan_semantic_digest,
        &event_digest,
        &author,
        &planning_state_root,
        &event_binding,
        &current_binding,
    )?;
    let origin_root = roots::bind_participants(
        "keelume-review-origin-root-v3",
        origin_root,
        participants.as_ref(),
    )?;
    let origin = ReviewCandidateOriginV1 {
        participant_basis: participants.clone(),
        plan_ref,
        candidate_semantic_digest: coverage.plan_semantic_digest.clone(),
        event_digest,
        author: author.clone(),
        planning_state_root: planning_state_root.clone(),
        event_workspace_binding_digest: event_binding,
        workspace_binding_digest: current_binding.clone(),
        root: origin_root.clone(),
    };
    let candidate = ReviewCandidateRefV1 {
        participant_basis: participants,
        project_id: project.id.clone(),
        plan_id: candidate.id.clone(),
        revision: candidate.revision,
        candidate_root,
        plan_semantic_digest: coverage.plan_semantic_digest.clone(),
        plan_claim_root: coverage.plan_claim_root.clone(),
        coverage_root: coverage.coverage_root.clone(),
        origin_root,
        planning_state_root,
        workspace_binding_digest: current_binding,
        author,
    };
    Ok(PreparedReview {
        candidate,
        origin,
        coverage,
    })
}

fn delta_from_prepared(
    prepared: PreparedReview,
    candidate: &PlanRevision,
    previous: &ReviewCoverageV1,
    previous_evaluation: &super::ReviewEvaluationV1,
    comparison: crate::CoverageComparisonV1,
) -> Result<ReviewCoverageV1, ReviewErrorV1> {
    let (obligations, mut stats) = obligation_rows(candidate, &prepared.coverage)?;
    let affected = comparison.affected.iter().cloned().collect::<BTreeSet<_>>();
    let open_keys = previous_evaluation
        .open_findings
        .iter()
        .map(|finding| finding.obligation_key.clone())
        .collect::<BTreeSet<_>>();
    let old_rows = previous
        .obligations
        .iter()
        .map(|row| (row.key.clone(), row))
        .collect::<BTreeMap<_, _>>();
    let mut prior = BTreeMap::new();
    for satisfaction in &previous_evaluation.satisfactions {
        stats.increment(ReviewCounter::PriorSatisfactionIndexed);
        prior.insert(
            (
                satisfaction.obligation_key.clone(),
                satisfaction.obligation_root.clone(),
                satisfaction.slot,
            ),
            satisfaction,
        );
    }
    struct CarryCandidate<'a> {
        row: &'a ReviewObligationRowV1,
        slot: ReviewSlotKeyV1,
        prior: &'a ReviewSatisfactionV1,
    }
    let mut tentative = Vec::new();
    let mut fresh = Vec::new();
    for row in &obligations {
        for slot in &row.required_slots {
            stats.increment(ReviewCounter::CarryLookup);
            let prior_satisfaction =
                prior.get(&(row.key.clone(), row.obligation_root.clone(), *slot));
            let can_carry = prior_satisfaction.is_some()
                && !affected.contains(&row.key)
                && !open_keys.contains(&row.key)
                && old_rows.get(&row.key).is_some_and(|old| {
                    old.risk == row.risk && old.required_slots == row.required_slots
                })
                && prior_satisfaction.is_some_and(|prior| {
                    prepared
                        .candidate
                        .reviewer_relation(&prior.reviewer, prior.identity.as_ref())
                        == crate::identity::ExecutorRelationV3::Different
                });
            if can_carry {
                tentative.push(CarryCandidate {
                    row,
                    slot: *slot,
                    prior: prior_satisfaction.expect("checked above"),
                });
            } else {
                fresh.push(ReviewMissingV1 {
                    obligation_key: row.key.clone(),
                    obligation_root: row.obligation_root.clone(),
                    slot: *slot,
                });
            }
        }
    }
    let identities = tentative
        .iter()
        .map(|item| super::gate::IdentityAssignment {
            reviewer: &item.prior.reviewer,
            identity: item.prior.identity.as_ref(),
            slot: item.slot,
        })
        .collect::<Vec<_>>();
    let conflicts = super::gate::conflicting_identity_assignments(&identities);
    let mut carried = Vec::new();
    for candidate in tentative {
        if conflicts.contains(&super::gate::IdentityAssignment {
            reviewer: &candidate.prior.reviewer,
            identity: candidate.prior.identity.as_ref(),
            slot: candidate.slot,
        }) {
            fresh.push(ReviewMissingV1 {
                obligation_key: candidate.row.key.clone(),
                obligation_root: candidate.row.obligation_root.clone(),
                slot: candidate.slot,
            });
        } else {
            let mut satisfaction = ReviewSatisfactionV1 {
                identity: candidate.prior.identity.clone(),
                obligation_key: candidate.row.key.clone(),
                obligation_root: candidate.row.obligation_root.clone(),
                slot: candidate.slot,
                reviewer: candidate.prior.reviewer.clone(),
                source_candidate_root: candidate.prior.source_candidate_root.clone(),
                source_result_root: candidate.prior.source_result_root.clone(),
                mode: ReviewSatisfactionModeV1::Carried,
                satisfaction_root: Sha256Digest::zero(),
            };
            satisfaction.satisfaction_root = roots::satisfaction_root(&satisfaction)?;
            stats.increment(ReviewCounter::SatisfactionCarried);
            carried.push(satisfaction);
        }
    }
    sort_missing(&mut fresh);
    sort_satisfactions(&mut carried);
    let packets = packetize(
        &prepared.candidate.candidate_root,
        &prepared.origin.root,
        &obligations,
        &fresh,
        &mut stats,
    )?;
    let new_keys = obligations
        .iter()
        .map(|row| row.key.clone())
        .collect::<BTreeSet<_>>();
    let mut removed = previous
        .obligations
        .iter()
        .filter(|row| !new_keys.contains(&row.key))
        .map(|row| row.key.clone())
        .collect::<Vec<_>>();
    sort_obligation_keys(&mut removed);
    let mut delta = ReviewDeltaV1 {
        old_candidate_root: previous.candidate.candidate_root.clone(),
        new_candidate_root: prepared.candidate.candidate_root.clone(),
        coverage_comparison: comparison,
        carried: carried.clone(),
        fresh,
        removed,
        delta_root: Sha256Digest::zero(),
        stats: stats.clone(),
    };
    delta.delta_root = roots::delta_root(&delta)?;
    let review_coverage_root = roots::review_coverage_root(
        &prepared.candidate,
        &prepared.origin.root,
        &prepared.coverage.coverage_root,
        &obligations,
        &carried,
        &packets,
        Some(&delta.delta_root),
    )?;
    Ok(ReviewCoverageV1 {
        schema_version: if prepared.candidate.participant_basis.is_some() {
            3
        } else {
            1
        },
        algorithm: if prepared.candidate.participant_basis.is_some() {
            "keelume-review-coverage-v3"
        } else {
            REVIEW_ALGORITHM
        },
        candidate: prepared.candidate,
        coverage: prepared.coverage,
        obligations,
        carried,
        packets,
        delta: Some(delta),
        review_coverage_root,
        stats,
    })
}

impl ReviewCompiler {
    /// Complete pure interpretation of indexed dispositions, with the original
    /// packet/obligation bounds, result-chain and evaluation checks.
    pub fn evaluate_dispositions(
        matrix: &ReviewCoverageV1,
        dispositions: &[super::ReviewPacketDispositionRequestV1],
    ) -> Result<super::ReviewEvaluationV1, ReviewErrorV1> {
        Self::evaluate_dispositions_with_identities(matrix, dispositions, None)
    }

    /// A legacy negative evaluation may authorize correction, never promote a
    /// legacy PASS to modern proof. Normal revision authorization still follows.
    pub fn evaluate_legacy_revision_dispositions(
        matrix: &ReviewCoverageV1,
        dispositions: &[super::ReviewPacketDispositionRequestV1],
    ) -> Result<super::ReviewEvaluationV1, ReviewErrorV1> {
        if matrix.candidate.participant_basis.is_some() {
            return Err(local_error(
                ReviewErrorCodeV1::ReviewerIdentityUnproven,
                Some(ReviewObjectKeyV1::Candidate),
            ));
        }
        let evaluation = Self::evaluate_dispositions(matrix, dispositions)?;
        if evaluation.open_findings().is_empty() {
            return Err(local_error(
                ReviewErrorCodeV1::InvalidPreviousEvaluation,
                Some(ReviewObjectKeyV1::Candidate),
            ));
        }
        Ok(evaluation)
    }

    /// The same normalization and gate for native-admitted or durable sources.
    /// Identities are observations from App, never public trusted-facts input.
    pub fn evaluate_dispositions_with_identities(
        matrix: &ReviewCoverageV1,
        dispositions: &[super::ReviewPacketDispositionRequestV1],
        identities: Option<&[crate::identity::ReviewIdentityV3]>,
    ) -> Result<super::ReviewEvaluationV1, ReviewErrorV1> {
        Self::validate_disposition_count(matrix, dispositions.len())?;
        if identities.is_some_and(|rows| rows.len() != dispositions.len()) {
            return Err(local_error(
                ReviewErrorCodeV1::ResultCoverageMismatch,
                Some(ReviewObjectKeyV1::Candidate),
            ));
        }
        let mut chains = Vec::with_capacity(dispositions.len());
        for (index, disposition) in dispositions.iter().enumerate() {
            chains.push(Self::disposition_result(
                matrix,
                disposition,
                identities.map(|rows| rows[index].clone()),
            )?);
        }
        super::ReviewGate::evaluate(matrix, &chains).map(|outcome| outcome.evaluation)
    }

    /// Ordered wire decoding shares these bounds with typed normalization.
    /// These shape checks alone never establish review authority.
    pub fn validate_disposition_count(
        matrix: &ReviewCoverageV1,
        count: usize,
    ) -> Result<(), ReviewErrorV1> {
        if count != matrix.packets.len() {
            return Err(local_error(
                ReviewErrorCodeV1::ResultCoverageMismatch,
                Some(ReviewObjectKeyV1::Candidate),
            ));
        }
        Ok(())
    }

    pub fn validate_disposition_shape(
        matrix: &ReviewCoverageV1,
        previous_packet_indexes: &[u64],
        packet_index: u64,
        finding_indexes: &[u64],
    ) -> Result<(), ReviewErrorV1> {
        if previous_packet_indexes.contains(&packet_index) {
            let packet = usize::try_from(packet_index)
                .ok()
                .and_then(|i| matrix.packets.get(i));
            return Err(local_error(
                ReviewErrorCodeV1::ResultPacketMismatch,
                packet.map(|p| ReviewObjectKeyV1::Packet {
                    packet_root: p.packet_root.clone(),
                }),
            ));
        }
        disposition_packet(matrix, packet_index, finding_indexes).map(|_| ())
    }

    /// One indexed disposition, using the same normalization and identity gate
    /// as the complete evaluator. Useful for legacy per-row decoding order.
    pub fn disposition_result(
        matrix: &ReviewCoverageV1,
        disposition: &super::ReviewPacketDispositionRequestV1,
        identity: Option<crate::identity::ReviewIdentityV3>,
    ) -> Result<ReviewResultChainV1, ReviewErrorV1> {
        let (packet, draft) = disposition_draft(matrix, disposition)?;
        ReviewResultChainV1::start_with_identity(matrix, packet, draft, identity)
    }

    /// Exact source statement from owner-normalized complete disposition.
    /// It deliberately excludes the source/report/result digest.
    pub fn disposition_statement(
        matrix: &ReviewCoverageV1,
        disposition: &super::ReviewPacketDispositionRequestV1,
        transmitter: &keelume_model::ActorRef,
    ) -> Result<serde_json::Value, ReviewErrorV1> {
        let (packet, draft) = disposition_draft(matrix, disposition)?;
        let digest = ReviewResultChainV1::disposition_digest(matrix, packet, None, draft)?;
        let participants = matrix.candidate.participant_basis.as_ref().ok_or_else(|| {
            local_error(
                ReviewErrorCodeV1::ReviewerIdentityUnproven,
                Some(ReviewObjectKeyV1::Candidate),
            )
        })?;
        Ok(serde_json::json!({"schema_version":3, "owner_kind":"plan",
            "reviewer":disposition.reviewer,"transmitter":transmitter,
            "candidate_root":matrix.candidate.candidate_root,
            "participant_basis_root":participants.root(),"disposition_digest":digest,
            "review_coverage_root":matrix.review_coverage_root,"packet_index":disposition.packet_index}))
    }
}

fn disposition_draft<'a>(
    matrix: &'a ReviewCoverageV1,
    disposition: &super::ReviewPacketDispositionRequestV1,
) -> Result<(&'a ReviewPacketV1, ReviewPacketResultDraftV1), ReviewErrorV1> {
    let (packet, finding_indexes) = disposition_packet(
        matrix,
        disposition.packet_index,
        &disposition
            .findings
            .iter()
            .map(|f| f.obligation_index)
            .collect::<Vec<_>>(),
    )?;
    let passed_obligations = packet
        .obligations
        .iter()
        .enumerate()
        .filter(|(index, _)| !finding_indexes.contains(index))
        .map(|(_, obligation)| obligation.key.clone())
        .collect();
    let findings = disposition
        .findings
        .iter()
        .map(|finding| {
            let index = usize::try_from(finding.obligation_index).expect("validated above");
            StructuredReviewFindingDraftV1 {
                obligation_key: packet.obligations[index].key.clone(),
                severity: finding.severity,
                summary: finding.summary.clone(),
            }
        })
        .collect();
    Ok((
        packet,
        ReviewPacketResultDraftV1 {
            reviewer: disposition.reviewer.clone(),
            sequence: 1,
            previous_result_root: None,
            passed_obligations,
            findings,
        },
    ))
}

fn disposition_packet<'a>(
    matrix: &'a ReviewCoverageV1,
    packet_index: u64,
    finding_indexes: &[u64],
) -> Result<(&'a ReviewPacketV1, BTreeSet<usize>), ReviewErrorV1> {
    let packet_index = usize::try_from(packet_index).map_err(|_| {
        local_error(
            ReviewErrorCodeV1::ResultPacketMismatch,
            Some(ReviewObjectKeyV1::Candidate),
        )
    })?;
    let packet = matrix.packets.get(packet_index).ok_or_else(|| {
        local_error(
            ReviewErrorCodeV1::ResultPacketMismatch,
            Some(ReviewObjectKeyV1::Candidate),
        )
    })?;
    let indexes = finding_indexes
        .iter()
        .map(|index| usize::try_from(*index))
        .collect::<Result<BTreeSet<_>, _>>()
        .map_err(|_| {
            local_error(
                ReviewErrorCodeV1::FindingTargetMismatch,
                Some(ReviewObjectKeyV1::Candidate),
            )
        })?;
    if indexes.len() != finding_indexes.len()
        || indexes
            .iter()
            .any(|index| *index >= packet.obligations.len())
    {
        return Err(local_error(
            ReviewErrorCodeV1::FindingTargetMismatch,
            Some(ReviewObjectKeyV1::Candidate),
        ));
    }
    Ok((packet, indexes))
}

/// Reconstruct only the direct predecessor's obligation facts. No Review
/// result history or source admission is needed to compare current content.
pub(super) fn recorded_obligation_rows(
    project: &Project,
    candidate: &PlanRevision,
) -> Result<Vec<ReviewObligationRowV1>, ReviewErrorV1> {
    let coverage = CoverageCompiler::compile(CoverageInputV1 {
        project: project.clone(),
        candidate: candidate.clone(),
    })
    .map_err(|error| coverage_error(&error))?;
    obligation_rows(candidate, &coverage).map(|(rows, _)| rows)
}

fn obligation_rows(
    candidate: &PlanRevision,
    coverage: &CoverageProofV1,
) -> Result<(Vec<ReviewObligationRowV1>, ReviewStatsV1), ReviewErrorV1> {
    let requirement_kinds = candidate
        .requirements
        .iter()
        .map(|requirement| (requirement.id.clone(), requirement.kind))
        .collect::<BTreeMap<_, _>>();
    let mut owned = BTreeMap::<WorkPackageId, Vec<RequirementId>>::new();
    for requirement in &candidate.requirements {
        owned
            .entry(requirement.owner_work_package_id.clone())
            .or_default()
            .push(requirement.id.clone());
    }
    for requirements in owned.values_mut() {
        requirements.sort();
    }
    let milestones = coverage
        .milestones
        .iter()
        .map(|row| (row.milestone_id.clone(), &row.covered_requirement_ids))
        .collect::<BTreeMap<_, _>>();
    let definitions = coverage
        .definitions
        .iter()
        .map(|row| (row.id.clone(), &row.covered_requirement_ids))
        .collect::<BTreeMap<_, _>>();
    let mut incident_endpoints =
        BTreeMap::<WorkPackageId, Vec<(WorkPackageId, WorkPackageId)>>::new();
    for edge in &candidate.execution_dependencies {
        let endpoints = (
            edge.upstream_work_package_id.clone(),
            edge.downstream_work_package_id.clone(),
        );
        incident_endpoints
            .entry(edge.upstream_work_package_id.clone())
            .or_default()
            .push(endpoints.clone());
        if edge.downstream_work_package_id != edge.upstream_work_package_id {
            incident_endpoints
                .entry(edge.downstream_work_package_id.clone())
                .or_default()
                .push(endpoints);
        }
    }

    let mut stats = ReviewStatsV1::default();
    let mut rows = Vec::new();
    let mut seen = BTreeSet::new();
    let mut duplicates = Vec::new();
    for obligation in &coverage.obligations {
        stats.increment(ReviewCounter::ObligationVisited);
        if !seen.insert(obligation.key.clone()) {
            duplicates.push(ReviewObjectKeyV1::Obligation {
                key: obligation.key.clone(),
            });
            continue;
        }
        let risk = obligation_risk(
            obligation,
            &requirement_kinds,
            &owned,
            &milestones,
            &definitions,
            &incident_endpoints,
            &mut stats,
        )?;
        let mut required_slots = vec![base_slot(&obligation.key, risk)];
        if risk == ReviewRiskClassV1::High {
            required_slots.push(ReviewSlotKeyV1 {
                lens: ReviewLensV1::Adversarial,
                role: ReviewSlotRoleV1::Secondary,
            });
        }
        required_slots.sort();
        let mut read_claims = obligation.read_claims.clone();
        read_claims.sort_by_cached_key(|claim| claim.key.to_canonical_json_v1());
        let mut row = ReviewObligationRowV1 {
            key: obligation.key.clone(),
            obligation_root: obligation.root.clone(),
            read_claims,
            risk,
            required_slots,
            root: Sha256Digest::zero(),
        };
        row.root = roots::obligation_row_root(&row)?;
        rows.push(row);
    }
    if !duplicates.is_empty() {
        return Err(local_error(
            ReviewErrorCodeV1::DuplicateObligation,
            canonical_min(duplicates),
        ));
    }
    rows.sort_by_cached_key(|row| row.key.to_canonical_json_v1());
    Ok((rows, stats))
}

#[allow(clippy::too_many_arguments)]
fn obligation_risk(
    obligation: &CoverageObligationV1,
    requirement_kinds: &BTreeMap<RequirementId, RequirementKind>,
    owned: &BTreeMap<WorkPackageId, Vec<RequirementId>>,
    milestones: &BTreeMap<keelume_model::MilestoneId, &Vec<RequirementId>>,
    definitions: &BTreeMap<Sha256Digest, &Vec<RequirementId>>,
    incident_endpoints: &BTreeMap<WorkPackageId, Vec<(WorkPackageId, WorkPackageId)>>,
    stats: &mut ReviewStatsV1,
) -> Result<ReviewRiskClassV1, ReviewErrorV1> {
    let mut high = false;
    let mut inspect = |requirement_id: &RequirementId| -> Result<(), ReviewErrorV1> {
        stats.increment(ReviewCounter::RiskSourceInspected);
        match requirement_kinds.get(requirement_id) {
            Some(kind) => {
                high |= *kind == RequirementKind::Governance;
                Ok(())
            }
            None => Err(local_error(
                ReviewErrorCodeV1::RiskSourceMismatch,
                Some(ReviewObjectKeyV1::Obligation {
                    key: obligation.key.clone(),
                }),
            )),
        }
    };
    match &obligation.key {
        // Responsibility assignment governs downstream current eligibility.
        CoverageObligationKeyV1::ResponsibilityRequired { .. } => {
            return Ok(ReviewRiskClassV1::High);
        }
        CoverageObligationKeyV1::ReviewGoalContract => {}
        CoverageObligationKeyV1::ReviewRequirement { requirement_id } => {
            inspect(requirement_id)?;
        }
        CoverageObligationKeyV1::ReviewWorkPackageBasis { work_package_id }
        | CoverageObligationKeyV1::ReviewFrontierWorkPackage { work_package_id }
        | CoverageObligationKeyV1::WorkPackageSpecRequired { work_package_id } => {
            for requirement_id in owned.get(work_package_id).into_iter().flatten() {
                inspect(requirement_id)?;
            }
        }
        CoverageObligationKeyV1::ReviewMilestone { milestone_id } => {
            let requirements = milestones.get(milestone_id).ok_or_else(|| {
                local_error(
                    ReviewErrorCodeV1::RiskSourceMismatch,
                    Some(ReviewObjectKeyV1::Obligation {
                        key: obligation.key.clone(),
                    }),
                )
            })?;
            for requirement_id in requirements.iter() {
                inspect(requirement_id)?;
            }
        }
        CoverageObligationKeyV1::MilestoneVerificationRequired { definition_id } => {
            let requirements = definitions.get(definition_id).ok_or_else(|| {
                local_error(
                    ReviewErrorCodeV1::RiskSourceMismatch,
                    Some(ReviewObjectKeyV1::Obligation {
                        key: obligation.key.clone(),
                    }),
                )
            })?;
            for requirement_id in requirements.iter() {
                inspect(requirement_id)?;
            }
        }
        CoverageObligationKeyV1::ReviewDependency {
            upstream_work_package_id,
            downstream_work_package_id,
        } => {
            for work_package_id in [upstream_work_package_id, downstream_work_package_id] {
                for requirement_id in owned.get(work_package_id).into_iter().flatten() {
                    inspect(requirement_id)?;
                }
            }
        }
        CoverageObligationKeyV1::IntegrationOutcomeRequired { work_package_id } => {
            for (upstream_work_package_id, downstream_work_package_id) in incident_endpoints
                .get(work_package_id)
                .into_iter()
                .flatten()
            {
                for endpoint in [upstream_work_package_id, downstream_work_package_id] {
                    for requirement_id in owned.get(endpoint).into_iter().flatten() {
                        inspect(requirement_id)?;
                    }
                }
            }
        }
    }
    Ok(if high {
        ReviewRiskClassV1::High
    } else {
        ReviewRiskClassV1::Standard
    })
}

fn base_slot(key: &CoverageObligationKeyV1, risk: ReviewRiskClassV1) -> ReviewSlotKeyV1 {
    let lens = match key {
        CoverageObligationKeyV1::ReviewGoalContract
        | CoverageObligationKeyV1::ReviewRequirement { .. } => ReviewLensV1::Coverage,
        CoverageObligationKeyV1::MilestoneVerificationRequired { .. }
        | CoverageObligationKeyV1::ResponsibilityRequired { .. }
            if risk == ReviewRiskClassV1::High =>
        {
            ReviewLensV1::Verification
        }
        CoverageObligationKeyV1::ReviewWorkPackageBasis { .. }
        | CoverageObligationKeyV1::ReviewMilestone { .. }
        | CoverageObligationKeyV1::ReviewDependency { .. }
        | CoverageObligationKeyV1::ReviewFrontierWorkPackage { .. }
        | CoverageObligationKeyV1::IntegrationOutcomeRequired { .. }
        | CoverageObligationKeyV1::WorkPackageSpecRequired { .. }
        | CoverageObligationKeyV1::MilestoneVerificationRequired { .. }
        | CoverageObligationKeyV1::ResponsibilityRequired { .. } => ReviewLensV1::Decomposition,
    };
    ReviewSlotKeyV1 {
        lens,
        role: ReviewSlotRoleV1::Primary,
    }
}

fn packetize(
    candidate_root: &Sha256Digest,
    origin_root: &Sha256Digest,
    rows: &[ReviewObligationRowV1],
    fresh: &[ReviewMissingV1],
    stats: &mut ReviewStatsV1,
) -> Result<Vec<ReviewPacketV1>, ReviewErrorV1> {
    let row_index = rows
        .iter()
        .map(|row| (row.key.clone(), row))
        .collect::<BTreeMap<_, _>>();
    let mut groups = BTreeMap::<ReviewSlotKeyV1, Vec<ReviewPacketObligationV1>>::new();
    for assignment in fresh {
        stats.increment(ReviewCounter::SlotAssignmentEmitted);
        let row = row_index
            .get(&assignment.obligation_key)
            .ok_or_else(upstream_error)?;
        if row.obligation_root != assignment.obligation_root
            || !row.required_slots.contains(&assignment.slot)
        {
            return Err(upstream_error());
        }
        let group = match groups.entry(assignment.slot) {
            Entry::Vacant(entry) => {
                stats.increment(ReviewCounter::PacketGroupTouched);
                entry.insert(Vec::new())
            }
            Entry::Occupied(entry) => entry.into_mut(),
        };
        stats.increment(ReviewCounter::PacketObligationEmitted);
        group.push(ReviewPacketObligationV1 {
            key: row.key.clone(),
            obligation_root: row.obligation_root.clone(),
            read_claims: row.read_claims.clone(),
            row_root: row.root.clone(),
        });
    }
    let mut packets = Vec::new();
    for (slot, mut obligations) in groups {
        obligations.sort_by_cached_key(|item| item.key.to_canonical_json_v1());
        let mut packet = ReviewPacketV1 {
            packet_root: Sha256Digest::zero(),
            candidate_root: candidate_root.clone(),
            origin_root: origin_root.clone(),
            slot,
            obligations,
        };
        packet.packet_root = roots::packet_root(&packet)?;
        packets.push(packet);
    }
    Ok(packets)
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

pub(crate) fn sort_satisfactions(values: &mut [ReviewSatisfactionV1]) {
    values.sort_by_cached_key(|item| {
        (
            item.obligation_key.to_canonical_json_v1(),
            item.slot,
            item.satisfaction_root.clone(),
        )
    });
}

fn sort_obligation_keys(values: &mut [CoverageObligationKeyV1]) {
    values.sort_by_cached_key(CoverageObligationKeyV1::to_canonical_json_v1);
}

#[derive(Clone, Copy)]
enum ReviewCounter {
    ObligationVisited,
    RiskSourceInspected,
    SlotAssignmentEmitted,
    PacketGroupTouched,
    PacketObligationEmitted,
    PriorSatisfactionIndexed,
    CarryLookup,
    SatisfactionCarried,
    ResultChainVisited,
    EvaluationObligationInspected,
}

impl ReviewStatsV1 {
    fn increment(&mut self, counter: ReviewCounter) {
        match counter {
            ReviewCounter::ObligationVisited => self.obligations_visited += 1,
            ReviewCounter::RiskSourceInspected => self.risk_source_refs_inspected += 1,
            ReviewCounter::SlotAssignmentEmitted => self.slot_assignments_emitted += 1,
            ReviewCounter::PacketGroupTouched => self.packet_groups_touched += 1,
            ReviewCounter::PacketObligationEmitted => self.packet_obligation_refs_emitted += 1,
            ReviewCounter::PriorSatisfactionIndexed => self.prior_satisfactions_indexed += 1,
            ReviewCounter::CarryLookup => self.carry_lookups += 1,
            ReviewCounter::SatisfactionCarried => self.satisfactions_carried += 1,
            ReviewCounter::ResultChainVisited => self.result_chains_visited += 1,
            ReviewCounter::EvaluationObligationInspected => {
                self.evaluation_obligation_refs_inspected += 1
            }
        }
        self.review_work_units += 1;
    }

    pub(crate) fn increment_result_chain(&mut self) {
        self.increment(ReviewCounter::ResultChainVisited);
    }

    pub(crate) fn increment_evaluation_ref(&mut self) {
        self.increment(ReviewCounter::EvaluationObligationInspected);
    }
}
