use crate::test_support::review;
use keelume_engine::WorkPackageSpecRiskDeclarationV1;
use keelume_model::{
    AcceptanceCriterion, AcceptanceId, AcceptanceScenario, DeclarationState, ModelSchemaVersion,
    RepoRelativePath, Revision, VerificationDefinition, VerificationId, VerificationTier,
    WorkPackageSpecRevision,
};

pub fn candidate(revision: u64, state: DeclarationState) -> WorkPackageSpecRevision {
    candidate_for(0, revision, state)
}

pub fn candidate_for(
    work_package_index: usize,
    revision: u64,
    state: DeclarationState,
) -> WorkPackageSpecRevision {
    let ordinal = work_package_index + 1;
    WorkPackageSpecRevision {
        workset_policy: None,
        schema_version: ModelSchemaVersion::V1,
        work_package_id: review::work_package_id(work_package_index),
        revision: Revision::new(revision).unwrap(),
        state,
        goal: review::text(format!("Deliver requirement {work_package_index}")),
        in_scope: vec![review::text(format!(
            "Implement requirement {work_package_index}"
        ))],
        out_of_scope: vec![review::text("Do not implement another work_package")],
        allowed_paths: vec![
            RepoRelativePath::new(format!("src/work_package-{work_package_index}.rs")).unwrap(),
        ],
        owned_requirements: vec![review::requirement_id(work_package_index)],
        integration_outcome: None,
        acceptance: vec![AcceptanceCriterion {
            id: AcceptanceId::new(format!("AC-{ordinal}")).unwrap(),
            requirement_ids: vec![review::requirement_id(work_package_index)],
            scenario: AcceptanceScenario::Success,
            statement: review::text("Requirement is observable"),
        }],
        verifications: vec![VerificationDefinition {
            id: VerificationId::new(format!("V-{ordinal}")).unwrap(),
            acceptance_ids: vec![AcceptanceId::new(format!("AC-{ordinal}")).unwrap()],
            tier: VerificationTier::Targeted,
            procedure: review::text("Run targeted verification"),
        }],
        behavior_contract: None,
        semantic_inventory: None,
        stop_conditions: vec![review::text("Stop when the contract conflicts")],
    }
}

pub fn risk() -> WorkPackageSpecRiskDeclarationV1 {
    WorkPackageSpecRiskDeclarationV1 {
        flags: Vec::new(),
        rationale: review::text("No deterministic elevated risk"),
    }
}
