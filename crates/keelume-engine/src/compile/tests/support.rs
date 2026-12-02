#![allow(dead_code)]

use keelume_engine::{ActiveSelection, CompilationInput};
use keelume_model::{
    AcceptanceCriterion, AcceptanceId, AcceptanceScenario, DeclarationState, ExecutionDependency,
    Milestone, MilestoneId, ModelSchemaVersion, PlanId, PlanRef, PlanRevision, Project, ProjectId,
    RepoRelativePath, RequirementClaim, RequirementId, RequirementKind, Revision,
    SurveyDraftRevision, SurveyId, ValidatedText, VerificationDefinition, VerificationId,
    VerificationTier, WorkPackageId, WorkPackageSpecRef, WorkPackageSpecRevision,
};
use sha2::{Digest, Sha256};

pub fn base_input() -> CompilationInput {
    let plan = plan_with_edge(
        Some("feeds"),
        Revision::new(1).unwrap(),
        DeclarationState::Approved,
    );
    let mut plan_history = plan.clone();
    plan_history.revision = Revision::new(2).unwrap();
    plan_history.state = DeclarationState::Superseded;
    plan_history.goal = text("PLAN_HISTORY_SENTINEL");

    let u1 = spec("U", "R-U", 1, "Deliver U", DeclarationState::Approved);
    let mut u2 = u1.clone();
    u2.revision = Revision::new(2).unwrap();
    let d1 = spec("D", "R-D", 1, "Deliver D", DeclarationState::Approved);
    let mut d2 = d1.clone();
    d2.revision = Revision::new(2).unwrap();
    d2.state = DeclarationState::Superseded;
    d2.goal = text("TASK_HISTORY_SENTINEL");
    let x1 = spec("X", "R-X", 1, "Deliver X", DeclarationState::Approved);

    CompilationInput {
        project: Some(project()),
        surveys: vec![SurveyDraftRevision {
            schema_version: ModelSchemaVersion::V1,
            id: SurveyId::new("S").unwrap(),
            project_id: ProjectId::new("P").unwrap(),
            revision: Revision::new(1).unwrap(),
            state: DeclarationState::Superseded,
            body: text("SURVEY_HISTORY_SENTINEL"),
            sources: Vec::new(),
        }],
        plans: vec![plan_history, plan],
        work_package_specs: vec![d2, x1, u2, d1, u1],
        selection: ActiveSelection {
            selected_plan: Some(PlanRef {
                plan_id: PlanId::new("PLAN").unwrap(),
                revision: Revision::new(1).unwrap(),
            }),
            work_package_specs: vec![
                work_package_ref("X", 1),
                work_package_ref("D", 1),
                work_package_ref("U", 1),
            ],
        },
    }
}

pub fn project() -> Project {
    Project {
        schema_version: ModelSchemaVersion::V1,
        id: ProjectId::new("P").unwrap(),
        name: text("Demo"),
    }
}

pub fn plan_with_edge(
    intent: Option<&str>,
    revision: Revision,
    state: DeclarationState,
) -> PlanRevision {
    PlanRevision {
        schema_version: ModelSchemaVersion::V1,
        id: PlanId::new("PLAN").unwrap(),
        project_id: ProjectId::new("P").unwrap(),
        revision,
        state,
        goal: text("Deliver demo"),
        observable_success: vec![text("Observable")],
        non_goals: vec![text("No daemon")],
        constraints: vec![text("Deterministic")],
        assumptions: vec![text("Typed input")],
        unacceptable_failures: vec![text("False completion")],
        requirements: vec![
            requirement("R-U", "U", "Upstream"),
            requirement("R-D", "D", "Downstream"),
            requirement("R-X", "X", "Unrelated"),
        ],
        milestones: vec![Milestone {
            id: MilestoneId::new("M1").unwrap(),
            title: text("Core"),
            outcome: text("Compiled"),
            exit_conditions: vec![text("All claims compile")],
            work_package_ids: vec![work_package("X"), work_package("D"), work_package("U")],
        }],
        execution_dependencies: intent
            .map(|intent| ExecutionDependency {
                upstream_work_package_id: work_package("U"),
                downstream_work_package_id: work_package("D"),
                intent: text(intent),
            })
            .into_iter()
            .collect(),
        responsibility_contract: None,
        selected_frontier: vec![work_package("D")],
        sources: Vec::new(),
    }
}

pub fn spec(
    work_package_name: &str,
    requirement_name: &str,
    revision: u64,
    goal: &str,
    state: DeclarationState,
) -> WorkPackageSpecRevision {
    WorkPackageSpecRevision {
        workset_policy: None,
        schema_version: ModelSchemaVersion::V1,
        work_package_id: work_package(work_package_name),
        revision: Revision::new(revision).unwrap(),
        state,
        goal: text(goal),
        in_scope: vec![text(format!("{work_package_name} scope"))],
        out_of_scope: vec![text(format!("{work_package_name} excluded"))],
        allowed_paths: vec![RepoRelativePath::new(format!("src/{work_package_name}.rs")).unwrap()],
        owned_requirements: vec![RequirementId::new(requirement_name).unwrap()],
        integration_outcome: None,
        acceptance: vec![AcceptanceCriterion {
            id: AcceptanceId::new(format!("A-{work_package_name}")).unwrap(),
            requirement_ids: vec![RequirementId::new(requirement_name).unwrap()],
            scenario: AcceptanceScenario::Success,
            statement: text(format!("{work_package_name} succeeds")),
        }],
        verifications: vec![VerificationDefinition {
            id: VerificationId::new(format!("V-{work_package_name}")).unwrap(),
            acceptance_ids: vec![AcceptanceId::new(format!("A-{work_package_name}")).unwrap()],
            tier: VerificationTier::Targeted,
            procedure: text(format!("verify {work_package_name}")),
        }],
        behavior_contract: None,
        semantic_inventory: None,
        stop_conditions: vec![text(format!("stop {work_package_name}"))],
    }
}

pub fn work_package_ref(name: &str, revision: u64) -> WorkPackageSpecRef {
    WorkPackageSpecRef {
        work_package_id: work_package(name),
        revision: Revision::new(revision).unwrap(),
    }
}

pub fn work_package(name: &str) -> WorkPackageId {
    WorkPackageId::new(name).unwrap()
}

pub fn text(value: impl Into<String>) -> ValidatedText {
    ValidatedText::new(value).unwrap()
}

pub fn digest(bytes: &[u8]) -> String {
    let value = Sha256::digest(bytes);
    format!("sha256:{value:x}")
}

fn requirement(id: &str, owner: &str, title: &str) -> RequirementClaim {
    RequirementClaim {
        id: RequirementId::new(id).unwrap(),
        title: text(title),
        kind: RequirementKind::Governance,
        owner_work_package_id: work_package(owner),
    }
}

pub fn large_input(count: usize, fan_out: bool) -> keelume_engine::CompilationInput {
    let work_packages = (0..count)
        .map(|index| keelume_model::WorkPackageId::new(format!("T{index:04}")).unwrap())
        .collect::<Vec<_>>();
    let requirements = work_packages
        .iter()
        .enumerate()
        .map(|(index, work_package)| RequirementClaim {
            id: RequirementId::new(format!("R{index:04}")).unwrap(),
            title: text(format!("Requirement {index}")),
            kind: RequirementKind::Governance,
            owner_work_package_id: work_package.clone(),
        })
        .collect();
    let dependencies = (1..count)
        .map(|index| ExecutionDependency {
            upstream_work_package_id: if fan_out {
                work_packages[0].clone()
            } else {
                work_packages[index - 1].clone()
            },
            downstream_work_package_id: work_packages[index].clone(),
            intent: text("feeds"),
        })
        .collect();
    let plan = PlanRevision {
        schema_version: ModelSchemaVersion::V1,
        id: PlanId::new("LARGE").unwrap(),
        project_id: keelume_model::ProjectId::new("P").unwrap(),
        revision: Revision::new(1).unwrap(),
        state: DeclarationState::Approved,
        goal: text("Large graph"),
        observable_success: Vec::new(),
        non_goals: Vec::new(),
        constraints: Vec::new(),
        assumptions: Vec::new(),
        unacceptable_failures: Vec::new(),
        requirements,
        milestones: vec![Milestone {
            id: MilestoneId::new("M").unwrap(),
            title: text("Large"),
            outcome: text("Compiled"),
            exit_conditions: Vec::new(),
            work_package_ids: work_packages,
        }],
        execution_dependencies: dependencies,
        responsibility_contract: None,
        selected_frontier: Vec::new(),
        sources: Vec::new(),
    };
    keelume_engine::CompilationInput {
        project: Some(project()),
        surveys: Vec::new(),
        plans: vec![plan],
        work_package_specs: Vec::new(),
        selection: keelume_engine::ActiveSelection {
            selected_plan: Some(PlanRef {
                plan_id: PlanId::new("LARGE").unwrap(),
                revision: Revision::new(1).unwrap(),
            }),
            work_package_specs: Vec::new(),
        },
    }
}
