//! Plain Review policy inputs only. These values are not Planning origins,
//! compiler admission, source qualification, approval, or write capabilities.

use crate::{ReviewCoverageV1, ReviewGate, ReviewPacketResultDraftV1, ReviewResultChainV1};
use keelume_model::{
    ActorId, ActorRef, DeclarationState, ExecutionDependency, Milestone, MilestoneId,
    ModelSchemaVersion, PlanId, PlanRevision, Project, ProjectId, RequirementClaim, RequirementId,
    RequirementKind, Revision, Sha256Digest, SourceRef, ValidatedText, WorkPackageId,
};

pub(crate) fn project() -> Project {
    Project {
        schema_version: ModelSchemaVersion::V1,
        id: ProjectId::new("PROJECT").unwrap(),
        name: text("Planning fixture"),
    }
}

pub(crate) fn plan_with_work_packages(
    work_package_count: usize,
    governance_every: Option<usize>,
    sources: Vec<SourceRef>,
) -> PlanRevision {
    assert!(work_package_count > 0);
    let requirements = (0..work_package_count)
        .map(|index| RequirementClaim {
            id: requirement_id(index),
            title: text(format!("Requirement {index}")),
            kind: if governance_every.is_some_and(|step| index % step == 0) {
                RequirementKind::Governance
            } else {
                RequirementKind::Behavior
            },
            owner_work_package_id: work_package_id(index),
        })
        .collect::<Vec<_>>();
    let work_packages = (0..work_package_count)
        .map(work_package_id)
        .collect::<Vec<_>>();
    PlanRevision {
        schema_version: ModelSchemaVersion::V1,
        id: PlanId::new("P").unwrap(),
        project_id: ProjectId::new("PROJECT").unwrap(),
        revision: Revision::new(2).unwrap(),
        state: DeclarationState::Frozen,
        goal: text("Deliver the reviewed plan"),
        observable_success: vec![text("All review obligations are explicit")],
        non_goals: vec![text("Do not execute a reviewer")],
        constraints: vec![text("Use deterministic roots")],
        assumptions: vec![text("Reviewers return structured values")],
        unacceptable_failures: vec![text("Never publish with an open finding")],
        requirements,
        milestones: vec![Milestone {
            id: MilestoneId::new("M1").unwrap(),
            title: text("Review milestone"),
            outcome: text("The review matrix is closed"),
            exit_conditions: vec![text("Every required slot is satisfied")],
            work_package_ids: work_packages.clone(),
        }],
        execution_dependencies: work_packages
            .windows(2)
            .map(|pair| ExecutionDependency {
                upstream_work_package_id: pair[0].clone(),
                downstream_work_package_id: pair[1].clone(),
                intent: text("Deliver in dependency order"),
            })
            .collect(),
        responsibility_contract: None,
        selected_frontier: work_packages.into_iter().take(1).collect(),
        sources,
    }
}

pub(super) fn integration_plan() -> PlanRevision {
    let mut plan = plan_with_work_packages(2, Some(2), Vec::new());
    let integration = WorkPackageId::new("TI").unwrap();
    plan.milestones[0]
        .work_package_ids
        .insert(1, integration.clone());
    plan.execution_dependencies = vec![
        ExecutionDependency {
            upstream_work_package_id: work_package_id(0),
            downstream_work_package_id: integration.clone(),
            intent: text("Enter integration"),
        },
        ExecutionDependency {
            upstream_work_package_id: integration,
            downstream_work_package_id: work_package_id(1),
            intent: text("Leave integration"),
        },
    ];
    plan
}

pub(super) fn complete_chains(matrix: &ReviewCoverageV1) -> Vec<ReviewResultChainV1> {
    matrix
        .packets()
        .iter()
        .enumerate()
        .map(|(index, packet)| {
            ReviewResultChainV1::start(
                matrix,
                packet,
                ReviewPacketResultDraftV1 {
                    reviewer: reviewer(index),
                    sequence: 1,
                    previous_result_root: None,
                    passed_obligations: packet
                        .obligations()
                        .iter()
                        .map(|item| item.key().clone())
                        .collect(),
                    findings: Vec::new(),
                },
            )
            .unwrap()
        })
        .collect()
}

pub(crate) fn ready_evaluation(matrix: &ReviewCoverageV1) -> crate::ReviewEvaluationV1 {
    ReviewGate::evaluate(matrix, &complete_chains(matrix))
        .unwrap()
        .evaluation
}

pub(crate) fn reviewer(index: usize) -> ActorRef {
    ActorRef {
        session_id: ActorId::new(format!("reviewer-{index}")).unwrap(),
        agent_id: Some(ActorId::new(format!("agent-{index}")).unwrap()),
    }
}

pub(crate) fn text(value: impl Into<String>) -> ValidatedText {
    ValidatedText::new(value).unwrap()
}

pub(crate) fn digest(digit: char) -> Sha256Digest {
    Sha256Digest::new(format!("sha256:{}", digit.to_string().repeat(64))).unwrap()
}

pub(crate) fn work_package_id(index: usize) -> WorkPackageId {
    WorkPackageId::new(format!("T{index:04}")).unwrap()
}

pub(crate) fn requirement_id(index: usize) -> RequirementId {
    RequirementId::new(format!("R{index:04}")).unwrap()
}

/// Test-owned matrix values exercise root/gate algorithms independently of the
/// retired event-backed origin adapter. No PlanningReviewOrigin is constructed.
pub(super) fn matrix_values(project: &Project, plan: &PlanRevision) -> ReviewCoverageV1 {
    use crate::review::{
        ReviewCandidateRefV1, ReviewLensV1, ReviewObligationRowV1, ReviewPacketObligationV1,
        ReviewPacketV1, ReviewRiskClassV1, ReviewSlotKeyV1, ReviewSlotRoleV1, ReviewStatsV1, roots,
    };
    let coverage = crate::CoverageCompiler::compile(crate::CoverageInputV1 {
        project: project.clone(),
        candidate: plan.clone(),
    })
    .unwrap();
    let candidate = ReviewCandidateRefV1 {
        participant_basis: None,
        project_id: project.id.clone(),
        plan_id: plan.id.clone(),
        revision: plan.revision,
        candidate_root: roots::candidate_root(
            &coverage.plan_semantic_digest,
            &coverage.plan_claim_root,
            &coverage.coverage_root,
        )
        .unwrap(),
        plan_semantic_digest: coverage.plan_semantic_digest.clone(),
        plan_claim_root: coverage.plan_claim_root.clone(),
        coverage_root: coverage.coverage_root.clone(),
        origin_root: digest('1'),
        planning_state_root: digest('2'),
        workspace_binding_digest: digest('3'),
        author: ActorRef {
            session_id: ActorId::new("matrix-input-author").unwrap(),
            agent_id: None,
        },
    };
    let slot = ReviewSlotKeyV1 {
        lens: ReviewLensV1::Coverage,
        role: ReviewSlotRoleV1::Primary,
    };
    let obligations = coverage
        .obligations
        .iter()
        .map(|obligation| {
            let mut row = ReviewObligationRowV1 {
                key: obligation.key.clone(),
                obligation_root: obligation.root.clone(),
                read_claims: obligation.read_claims.clone(),
                risk: ReviewRiskClassV1::Standard,
                required_slots: vec![slot],
                root: digest('0'),
            };
            row.root = roots::obligation_row_root(&row).unwrap();
            row
        })
        .collect::<Vec<_>>();
    assert!(!obligations.is_empty());
    let mut packet = ReviewPacketV1 {
        packet_root: digest('0'),
        candidate_root: candidate.candidate_root.clone(),
        origin_root: candidate.origin_root.clone(),
        slot,
        obligations: obligations
            .iter()
            .map(|row| ReviewPacketObligationV1 {
                key: row.key.clone(),
                obligation_root: row.obligation_root.clone(),
                read_claims: row.read_claims.clone(),
                row_root: row.root.clone(),
            })
            .collect(),
    };
    packet.packet_root = roots::packet_root(&packet).unwrap();
    let packets = vec![packet];
    let review_coverage_root = roots::review_coverage_root(
        &candidate,
        &candidate.origin_root,
        &coverage.coverage_root,
        &obligations,
        &[],
        &packets,
        None,
    )
    .unwrap();
    ReviewCoverageV1 {
        schema_version: 1,
        algorithm: "keelume-review-coverage-v1",
        candidate,
        coverage,
        obligations,
        carried: vec![],
        packets,
        delta: None,
        review_coverage_root,
        stats: ReviewStatsV1::default(),
    }
}

pub(super) fn carried_matrix_values(
    project: &Project,
    old: &PlanRevision,
    candidate: &PlanRevision,
    previous: &ReviewCoverageV1,
    evaluation: &crate::ReviewEvaluationV1,
) -> ReviewCoverageV1 {
    use crate::review::{ReviewDeltaV1, ReviewSatisfactionModeV1, ReviewStatsV1, roots};
    let mut next = matrix_values(project, candidate);
    assert_eq!(
        previous.obligations, next.obligations,
        "this policy fixture carries only unchanged obligations"
    );
    let carried = evaluation
        .satisfactions
        .iter()
        .cloned()
        .map(|mut value| {
            value.mode = ReviewSatisfactionModeV1::Carried;
            value.satisfaction_root = roots::satisfaction_root(&value).unwrap();
            value
        })
        .collect::<Vec<_>>();
    assert!(!carried.is_empty());
    let mut delta = ReviewDeltaV1 {
        old_candidate_root: previous.candidate.candidate_root.clone(),
        new_candidate_root: next.candidate.candidate_root.clone(),
        coverage_comparison: crate::CoverageCompiler::compare(
            crate::CoverageInputV1 {
                project: project.clone(),
                candidate: old.clone(),
            },
            crate::CoverageInputV1 {
                project: project.clone(),
                candidate: candidate.clone(),
            },
        )
        .unwrap(),
        carried: carried.clone(),
        fresh: vec![],
        removed: vec![],
        delta_root: digest('0'),
        stats: ReviewStatsV1::default(),
    };
    delta.delta_root = roots::delta_root(&delta).unwrap();
    next.carried = carried;
    next.packets.clear();
    next.delta = Some(delta);
    next.review_coverage_root = roots::review_coverage_root(
        &next.candidate,
        &next.candidate.origin_root,
        &next.coverage.coverage_root,
        &next.obligations,
        &next.carried,
        &next.packets,
        next.delta.as_ref().map(|d| &d.delta_root),
    )
    .unwrap();
    next
}
