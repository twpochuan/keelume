use crate::test_support::planning;
use keelume_model::{
    DeclarationState, ExecutionDependency, Milestone, MilestoneId, ModelSchemaVersion, PlanId,
    PlanRevision, RequirementClaim, RequirementId, RequirementKind, Revision, Sha256Digest,
    SourceRef, ValidatedText, WorkPackageId,
};

pub fn plan_with_work_packages(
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
        project_id: planning::project_id(),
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

pub fn text(value: impl Into<String>) -> ValidatedText {
    ValidatedText::new(value).unwrap()
}

pub fn digest(digit: char) -> Sha256Digest {
    planning::digest_digit(digit)
}

pub fn work_package_id(index: usize) -> WorkPackageId {
    WorkPackageId::new(format!("T{index:04}")).unwrap()
}

pub fn requirement_id(index: usize) -> RequirementId {
    RequirementId::new(format!("R{index:04}")).unwrap()
}
