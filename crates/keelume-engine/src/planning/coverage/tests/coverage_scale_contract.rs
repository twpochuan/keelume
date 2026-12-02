mod support;

use keelume_engine::{CoverageCompiler, CoverageInputV1, WorkPackageBasisV1};
use keelume_model::{
    DeclarationState, ExecutionDependency, Milestone, MilestoneId, ModelSchemaVersion, PlanId,
    PlanRevision, Project, ProjectId, RequirementClaim, RequirementId, RequirementKind, Revision,
};

use support::{
    data::{text, work_package},
    input,
};

#[test]
fn coverage_scale_contract() {
    let small = input(DeclarationState::Draft);
    let proof = CoverageCompiler::compile(small.clone()).unwrap();
    assert_compile_equations(&small, &proof);
    let same = CoverageCompiler::compare(small.clone(), small.clone()).unwrap();
    assert!(same.direct_changed.is_empty());
    assert!(same.affected.is_empty());
    assert_compare_equations(&small, &small, &same);

    let large = fanout_input(1_000);
    let proof = CoverageCompiler::compile(large.clone()).unwrap();
    assert_compile_equations(&large, &proof);
    assert_eq!(proof.stats.work_packages_visited, 1_000);
    assert_eq!(proof.stats.dependency_edge_inspections, 999);
    assert_eq!(proof.stats.incident_edge_ref_inspections, 999);
    let comparison = CoverageCompiler::compare(large.clone(), large.clone()).unwrap();
    assert_compare_equations(&large, &large, &comparison);
}

fn assert_compile_equations(input: &CoverageInputV1, proof: &keelume_engine::CoverageProofV1) {
    let stats = &proof.stats;
    let v = proof.work_packages.len();
    let r = input.candidate.requirements.len();
    let m = input.candidate.milestones.len();
    let b = input
        .candidate
        .milestones
        .iter()
        .map(|item| item.work_package_ids.len())
        .sum::<usize>();
    let x = input
        .candidate
        .milestones
        .iter()
        .map(|item| item.exit_conditions.len())
        .sum::<usize>();
    let e = input.candidate.execution_dependencies.len();
    let incident = proof
        .work_packages
        .iter()
        .map(|row| match &row.basis {
            WorkPackageBasisV1::IntegrationShaped {
                incident_dependencies,
            } => incident_dependencies.len(),
            WorkPackageBasisV1::RequirementOwned { .. } => 0,
        })
        .sum::<usize>();
    let integration = proof
        .work_packages
        .iter()
        .filter(|row| matches!(row.basis, WorkPackageBasisV1::IntegrationShaped { .. }))
        .count();
    let f = input.candidate.selected_frontier.len();
    let sources = proof.goal_contract.source_claims.len()
        + proof
            .requirements
            .iter()
            .map(|row| row.source_claims.len())
            .sum::<usize>()
        + proof
            .work_packages
            .iter()
            .map(|row| row.source_claims.len())
            .sum::<usize>()
        + proof
            .milestones
            .iter()
            .map(|row| row.source_claims.len())
            .sum::<usize>()
        + proof
            .execution_dependencies
            .iter()
            .map(|row| row.source_claims.len())
            .sum::<usize>()
        + proof
            .frontier
            .iter()
            .map(|row| row.source_claims.len())
            .sum::<usize>()
        + proof
            .definitions
            .iter()
            .map(|row| row.source_claims.len())
            .sum::<usize>()
        + proof
            .obligations
            .iter()
            .map(|row| row.read_claims.len())
            .sum::<usize>();
    assert_eq!(stats.work_packages_visited, v);
    assert_eq!(stats.requirement_inspections, r);
    assert_eq!(stats.milestone_inspections, m);
    assert_eq!(stats.milestone_work_package_binding_inspections, b);
    assert_eq!(stats.exit_condition_inspections, x);
    assert_eq!(stats.dependency_edge_inspections, e);
    assert_eq!(stats.work_package_basis_index_lookups, 2 * v);
    assert_eq!(stats.owned_requirement_ref_inspections, r);
    assert_eq!(stats.incident_edge_ref_inspections, incident);
    assert!(incident <= 2 * e);
    assert_eq!(stats.source_claim_lookups, sources);
    assert_eq!(stats.work_package_rows_emitted, v);
    assert_eq!(stats.milestone_rows_emitted, m);
    assert_eq!(stats.dependency_rows_emitted, e);
    assert_eq!(stats.definitions_emitted, x);
    assert_eq!(
        stats.obligations_emitted,
        1 + r + v + m + e + f + integration + f + x
    );
    assert_eq!(
        stats.coverage_work_units,
        stats.work_packages_visited
            + stats.requirement_inspections
            + stats.milestone_inspections
            + stats.milestone_work_package_binding_inspections
            + stats.exit_condition_inspections
            + stats.dependency_edge_inspections
            + stats.work_package_basis_index_lookups
            + stats.owned_requirement_ref_inspections
            + stats.incident_edge_ref_inspections
            + stats.source_claim_lookups
            + stats.work_package_rows_emitted
            + stats.milestone_rows_emitted
            + stats.dependency_rows_emitted
            + stats.definitions_emitted
            + stats.obligations_emitted
    );
}

fn assert_compare_equations(
    old: &CoverageInputV1,
    new: &CoverageInputV1,
    comparison: &keelume_engine::CoverageComparisonV1,
) {
    let old_proof = CoverageCompiler::compile(old.clone()).unwrap();
    let new_proof = CoverageCompiler::compile(new.clone()).unwrap();
    let mut union = old_proof
        .obligations
        .iter()
        .map(|item| item.key.clone())
        .collect::<std::collections::BTreeSet<_>>();
    union.extend(new_proof.obligations.iter().map(|item| item.key.clone()));
    let old_sources = old_proof
        .obligations
        .iter()
        .map(|item| item.read_claims.len())
        .sum::<usize>();
    let new_sources = new_proof
        .obligations
        .iter()
        .map(|item| item.read_claims.len())
        .sum::<usize>();
    let stats = &comparison.stats;
    assert_eq!(stats.old_obligations_indexed, old_proof.obligations.len());
    assert_eq!(stats.new_obligations_indexed, new_proof.obligations.len());
    assert_eq!(
        stats.impact_claims_indexed,
        comparison.plan_impact.affected.len()
    );
    assert_eq!(stats.obligation_keys_compared, union.len());
    assert_eq!(stats.obligation_map_lookups, 2 * union.len());
    assert_eq!(stats.old_read_claims_inspected, old_sources);
    assert_eq!(stats.new_read_claims_inspected, new_sources);
    assert_eq!(
        stats.source_key_membership_checks,
        old_sources + new_sources
    );
    assert_eq!(stats.obligations_selected, comparison.affected.len());
    assert_eq!(
        stats.comparison_work_units,
        stats.old_obligations_indexed
            + stats.new_obligations_indexed
            + stats.impact_claims_indexed
            + stats.obligation_keys_compared
            + stats.obligation_map_lookups
            + stats.old_read_claims_inspected
            + stats.new_read_claims_inspected
            + stats.source_key_membership_checks
            + stats.obligations_selected
    );
}

fn fanout_input(count: usize) -> CoverageInputV1 {
    let project = Project {
        schema_version: ModelSchemaVersion::V1,
        id: ProjectId::new("PRJ").unwrap(),
        name: text("Scale"),
    };
    let integration = work_package("I");
    let mut requirements = Vec::new();
    let mut work_packages = Vec::new();
    let mut dependencies = Vec::new();
    for index in 0..count - 1 {
        let work_package_id = work_package(&format!("T{index:04}"));
        requirements.push(RequirementClaim {
            id: RequirementId::new(format!("R{index:04}")).unwrap(),
            title: text(format!("Requirement {index}")),
            kind: RequirementKind::Behavior,
            owner_work_package_id: work_package_id.clone(),
        });
        dependencies.push(ExecutionDependency {
            upstream_work_package_id: work_package_id.clone(),
            downstream_work_package_id: integration.clone(),
            intent: text(format!("Feed {index}")),
        });
        work_packages.push(work_package_id);
    }
    work_packages.push(integration.clone());
    CoverageInputV1 {
        project,
        candidate: PlanRevision {
            schema_version: ModelSchemaVersion::V1,
            id: PlanId::new("SCALE").unwrap(),
            project_id: ProjectId::new("PRJ").unwrap(),
            revision: Revision::new(1).unwrap(),
            state: DeclarationState::Draft,
            goal: text("Scale coverage"),
            observable_success: vec![text("Compiled")],
            non_goals: vec![text("No daemon")],
            constraints: Vec::new(),
            assumptions: Vec::new(),
            unacceptable_failures: Vec::new(),
            requirements,
            milestones: vec![Milestone {
                id: MilestoneId::new("M").unwrap(),
                title: text("All"),
                outcome: text("All done"),
                exit_conditions: vec![text("Everything completes")],
                work_package_ids: work_packages,
            }],
            execution_dependencies: dependencies,
            responsibility_contract: None,
            selected_frontier: vec![integration],
            sources: Vec::new(),
        },
    }
}
