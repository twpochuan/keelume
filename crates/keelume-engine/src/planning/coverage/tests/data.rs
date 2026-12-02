#![allow(dead_code)]

use keelume_model::{
    DeclarationState, ExecutionDependency, Milestone, MilestoneId, ModelSchemaVersion, PlanId,
    PlanRevision, Project, ProjectId, RequirementClaim, RequirementId, RequirementKind, Revision,
    ValidatedText, WorkPackageId,
};

pub fn project() -> Project {
    Project {
        schema_version: ModelSchemaVersion::V1,
        id: ProjectId::new("PRJ").unwrap(),
        name: text("Coverage project"),
    }
}

pub fn corpus(state: DeclarationState) -> PlanRevision {
    PlanRevision {
        schema_version: ModelSchemaVersion::V1,
        id: PlanId::new("P1").unwrap(),
        project_id: ProjectId::new("PRJ").unwrap(),
        revision: Revision::new(1).unwrap(),
        state,
        goal: text("Ship the CLI"),
        observable_success: vec![text("Users can install it")],
        non_goals: vec![text("No daemon")],
        constraints: vec![text("Deterministic")],
        assumptions: vec![text("System Git exists")],
        unacceptable_failures: vec![text("False completion")],
        requirements: vec![
            requirement("R-A", "A", "Prepare input"),
            requirement("R-D", "D", "Deliver output"),
        ],
        milestones: vec![Milestone {
            id: milestone("M1"),
            title: text("CLI"),
            outcome: text("CLI released"),
            exit_conditions: vec![text("CLI is installable")],
            work_package_ids: vec![work_package("A"), work_package("I"), work_package("D")],
        }],
        execution_dependencies: vec![edge("A", "I", "prepare"), edge("I", "D", "deliver")],
        responsibility_contract: None,
        selected_frontier: vec![work_package("I")],
        sources: Vec::new(),
    }
}

pub fn requirement(id: &str, owner: &str, title: &str) -> RequirementClaim {
    RequirementClaim {
        id: RequirementId::new(id).unwrap(),
        title: text(title),
        kind: RequirementKind::Behavior,
        owner_work_package_id: work_package(owner),
    }
}

/// Explicit author fixture: goal is local; the remaining sources are global.
/// It supplies declarations, never a prevalidated Coverage proof.
pub fn with_responsibilities(mut plan: PlanRevision) -> PlanRevision {
    use keelume_model::{
        PlanResponsibilityContractV1, PlanResponsibilityDefinitionV1,
        PlanResponsibilitySourceV1 as Source, PlanResponsibilitySupportV1 as Support,
        PlanResponsibilityTextSectionV1 as Section, Sha256Digest, canonicalize_json_value_v1,
    };
    use sha2::{Digest, Sha256};
    let text_digest = |value: &ValidatedText| {
        Sha256Digest::new(format!(
            "sha256:{:x}",
            Sha256::digest(canonicalize_json_value_v1(&serde_json::json!(value)).unwrap())
        ))
        .unwrap()
    };
    let mut sources = Vec::new();
    for (section, texts) in [
        (Section::ObservableSuccess, &plan.observable_success),
        (Section::NonGoals, &plan.non_goals),
        (Section::Constraints, &plan.constraints),
        (Section::Assumptions, &plan.assumptions),
        (Section::UnacceptableFailures, &plan.unacceptable_failures),
    ] {
        for value in texts {
            sources.push(Source::Text {
                section,
                text_digest: text_digest(value),
            });
        }
    }
    sources.extend(plan.requirements.iter().map(|r| Source::Requirement {
        requirement_id: r.id.clone(),
    }));
    for milestone in &plan.milestones {
        sources.push(Source::MilestoneOutcome {
            milestone_id: milestone.id.clone(),
        });
        sources.extend(
            milestone
                .exit_conditions
                .iter()
                .map(|value| Source::MilestoneExit {
                    milestone_id: milestone.id.clone(),
                    text_digest: text_digest(value),
                }),
        );
    }
    sources.extend(
        plan.execution_dependencies
            .iter()
            .map(|edge| Source::Dependency {
                upstream_work_package_id: edge.upstream_work_package_id.clone(),
                downstream_work_package_id: edge.downstream_work_package_id.clone(),
            }),
    );
    let owner = plan.milestones[0].work_package_ids[0].clone();
    plan.responsibility_contract = Some(PlanResponsibilityContractV1 {
        version: 1,
        guarantee_uses: None,
        source_document_roles: None,
        definitions: vec![
            PlanResponsibilityDefinitionV1 {
                id: text("goal"),
                source_refs: vec![Source::Goal],
                owner_work_package_id: owner.clone(),
                required_support: Support::WorkPackages {
                    work_package_ids: vec![],
                },
            },
            PlanResponsibilityDefinitionV1 {
                id: text("remaining"),
                source_refs: sources,
                owner_work_package_id: owner,
                required_support: Support::AllWorkPackages,
            },
        ],
    });
    plan
}

pub fn edge(upstream: &str, downstream: &str, intent: &str) -> ExecutionDependency {
    ExecutionDependency {
        upstream_work_package_id: work_package(upstream),
        downstream_work_package_id: work_package(downstream),
        intent: text(intent),
    }
}

pub fn work_package(value: &str) -> WorkPackageId {
    WorkPackageId::new(value).unwrap()
}

pub fn milestone(value: &str) -> MilestoneId {
    MilestoneId::new(value).unwrap()
}

pub fn requirement_id(value: &str) -> RequirementId {
    RequirementId::new(value).unwrap()
}

pub fn text(value: impl Into<String>) -> ValidatedText {
    ValidatedText::new(value).unwrap()
}
