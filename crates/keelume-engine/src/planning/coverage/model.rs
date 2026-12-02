use std::fmt;

use keelume_model::{
    DeclarationState, MilestoneId, PlanId, PlanRevision, Project, ProjectId, RequirementId,
    Revision, Sha256Digest, ValidatedText, WorkPackageId, canonicalize_json_value_v1,
};
use serde::Serialize;

use crate::{ChangeImpact, ClaimKey};

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CoverageInputV1 {
    pub project: Project,
    pub candidate: PlanRevision,
}

/// Complete, owner-derived commitment correspondence input. The key is stable
/// across revisions; equality requires the full content, not just its digest.
/// This is a read projection, not a new declaration or authority store.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanCommitmentSourceV1 {
    pub id: Sha256Digest,
    pub key: serde_json::Value,
    pub content: serde_json::Value,
    pub root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanSourceAssignmentV1 {
    pub owner_work_package_id: WorkPackageId,
    pub required_support: keelume_model::PlanResponsibilitySupportV1,
    pub scope: Vec<WorkPackageId>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanSourceAssignmentEntryV1 {
    pub assignment_root: Sha256Digest,
    pub assignment: PlanSourceAssignmentV1,
}

/// Complete Engine source endpoint. Declared wire positions serialize an
/// EndpointRef; their enclosing response must supply the complete source bundle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlanCommitmentEndpointV3 {
    pub(crate) sources: std::sync::Arc<[PlanCommitmentSourceV1]>,
    pub(crate) assignments: std::sync::Arc<[PlanSourceAssignmentEntryV1]>,
    pub(crate) endpoint_root: Sha256Digest,
}

impl Serialize for PlanCommitmentEndpointV3 {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut row = serializer.serialize_map(Some(1))?;
        row.serialize_entry("endpoint_ref", &self.endpoint_root)?;
        row.end()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanCommitmentBundleEndpointV3<'a> {
    pub endpoint_root: &'a Sha256Digest,
    pub sources: &'a [PlanCommitmentSourceV1],
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanCommitmentSourceBundleV2<'a> {
    pub encoding: &'static str,
    pub assignments: Vec<&'a PlanSourceAssignmentEntryV1>,
    pub endpoints: Vec<PlanCommitmentBundleEndpointV3<'a>>,
}

/// Exact comparisons belong to this ordered endpoint pair, never to a global
/// digest cache or a consumer's review/provider/cut qualification.
pub(crate) struct PlanSourceAssignmentPairEq<'a> {
    pub(crate) left: &'a PlanCommitmentEndpointV3,
    pub(crate) right: &'a PlanCommitmentEndpointV3,
    pub(crate) pairs: std::collections::BTreeMap<(usize, usize), bool>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CoverageCandidateRefV1 {
    pub project_id: ProjectId,
    pub plan_id: PlanId,
    pub revision: Revision,
    pub original_state: DeclarationState,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CoverageProofV1 {
    pub schema_version: u64,
    pub algorithm: &'static str,
    pub candidate: CoverageCandidateRefV1,
    pub plan_semantic_digest: Sha256Digest,
    pub plan_claim_root: Sha256Digest,
    pub coverage_root: Sha256Digest,
    pub goal_contract: GoalContractRowV1,
    pub requirements: Vec<RequirementCoverageRowV1>,
    pub work_packages: Vec<WorkPackageCoverageRowV1>,
    pub milestones: Vec<MilestoneCoverageRowV1>,
    pub execution_dependencies: Vec<DependencyCoverageRowV1>,
    pub frontier: Vec<FrontierRowV1>,
    pub topological_work_packages: Vec<WorkPackageId>,
    pub definitions: Vec<MilestoneVerificationDefinitionV1>,
    /// Absent means legacy-unclassified, never a proven empty modern set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub responsibility_definitions: Option<Vec<ResponsibilityDefinitionV1>>,
    pub obligations: Vec<CoverageObligationV1>,
    pub stats: CoverageStatsV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ClaimRefV1 {
    pub key: ClaimKey,
    pub root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CoverageNodeKeyV1 {
    GoalContract,
    Requirement {
        requirement_id: RequirementId,
    },
    WorkPackageBasis {
        work_package_id: WorkPackageId,
    },
    Milestone {
        milestone_id: MilestoneId,
    },
    Dependency {
        upstream_work_package_id: WorkPackageId,
        downstream_work_package_id: WorkPackageId,
    },
    FrontierWorkPackage {
        work_package_id: WorkPackageId,
    },
    MilestoneVerificationDefinition {
        definition_id: Sha256Digest,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct GoalContractRowV1 {
    pub root: Sha256Digest,
    pub source_claims: Vec<ClaimRefV1>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RequirementCoverageRowV1 {
    pub requirement_id: RequirementId,
    pub owner_work_package_id: WorkPackageId,
    pub root: Sha256Digest,
    pub source_claims: Vec<ClaimRefV1>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageCoverageRowV1 {
    pub work_package_id: WorkPackageId,
    pub milestone_id: MilestoneId,
    pub basis: WorkPackageBasisV1,
    pub root: Sha256Digest,
    pub source_claims: Vec<ClaimRefV1>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct MilestoneCoverageRowV1 {
    pub milestone_id: MilestoneId,
    pub work_package_ids: Vec<WorkPackageId>,
    pub covered_requirement_ids: Vec<RequirementId>,
    pub integration_work_package_ids: Vec<WorkPackageId>,
    pub definition_ids: Vec<Sha256Digest>,
    pub root: Sha256Digest,
    pub source_claims: Vec<ClaimRefV1>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DependencyCoverageRowV1 {
    pub upstream_work_package_id: WorkPackageId,
    pub downstream_work_package_id: WorkPackageId,
    pub root: Sha256Digest,
    pub source_claims: Vec<ClaimRefV1>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FrontierRowV1 {
    pub work_package_id: WorkPackageId,
    pub class: FrontierClassV1,
    pub root: Sha256Digest,
    pub source_claims: Vec<ClaimRefV1>,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FrontierClassV1 {
    Current,
    FutureBounded,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkPackageBasisV1 {
    RequirementOwned {
        requirement_ids: Vec<RequirementId>,
    },
    IntegrationShaped {
        incident_dependencies: Vec<ClaimKey>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct MilestoneVerificationDefinitionV1 {
    pub id: Sha256Digest,
    pub milestone_id: MilestoneId,
    pub statement: ValidatedText,
    pub candidate_work_package_ids: Vec<WorkPackageId>,
    pub covered_requirement_ids: Vec<RequirementId>,
    pub integration_work_package_ids: Vec<WorkPackageId>,
    pub milestone_coverage_root: Sha256Digest,
    pub discharge_required: bool,
    pub root: Sha256Digest,
    pub source_claims: Vec<ClaimRefV1>,
}

/// Derived from the complete Plan, not a caller-selected binding list.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ResponsibilityDefinitionV1 {
    pub id: Sha256Digest,
    pub root: Sha256Digest,
    pub owner_work_package_id: WorkPackageId,
    pub required_support: keelume_model::PlanResponsibilitySupportV1,
    pub source_refs: Vec<keelume_model::PlanResponsibilitySourceV1>,
    pub scope: Vec<WorkPackageId>,
    // Request-local correspondence facts, never a new durable identifier or
    // serialized proof. The root below remains bound to the Plan namespace.
    #[serde(skip)]
    pub(crate) declared_id: ValidatedText,
    #[serde(skip)]
    pub(crate) exact_content: std::sync::Arc<serde_json::Value>,
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CoverageObligationKeyV1 {
    ResponsibilityRequired {
        definition_id: Sha256Digest,
    },
    ReviewGoalContract,
    ReviewRequirement {
        requirement_id: RequirementId,
    },
    ReviewWorkPackageBasis {
        work_package_id: WorkPackageId,
    },
    ReviewMilestone {
        milestone_id: MilestoneId,
    },
    ReviewDependency {
        upstream_work_package_id: WorkPackageId,
        downstream_work_package_id: WorkPackageId,
    },
    ReviewFrontierWorkPackage {
        work_package_id: WorkPackageId,
    },
    IntegrationOutcomeRequired {
        work_package_id: WorkPackageId,
    },
    WorkPackageSpecRequired {
        work_package_id: WorkPackageId,
    },
    MilestoneVerificationRequired {
        definition_id: Sha256Digest,
    },
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageLensV1 {
    Coverage,
    Decomposition,
    Verification,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CoverageObligationV1 {
    pub key: CoverageObligationKeyV1,
    pub lens: CoverageLensV1,
    pub subject_root: Sha256Digest,
    pub read_claims: Vec<ClaimRefV1>,
    pub root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CoverageObjectKeyV1 {
    Project,
    Plan {
        plan_id: PlanId,
    },
    Requirement {
        requirement_id: RequirementId,
    },
    Milestone {
        milestone_id: MilestoneId,
    },
    WorkPackage {
        work_package_id: WorkPackageId,
    },
    Dependency {
        upstream_work_package_id: WorkPackageId,
        downstream_work_package_id: WorkPackageId,
    },
    FrontierWorkPackage {
        work_package_id: WorkPackageId,
    },
    Definition {
        definition_id: Sha256Digest,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CoverageComparisonV1 {
    pub old_coverage_root: Sha256Digest,
    pub new_coverage_root: Sha256Digest,
    pub plan_impact: ChangeImpact,
    pub direct_changed: Vec<CoverageObligationKeyV1>,
    pub affected: Vec<CoverageObligationKeyV1>,
    pub stats: CoverageComparisonStatsV1,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct CoverageStatsV1 {
    pub work_packages_visited: usize,
    pub requirement_inspections: usize,
    pub milestone_inspections: usize,
    pub milestone_work_package_binding_inspections: usize,
    pub exit_condition_inspections: usize,
    pub dependency_edge_inspections: usize,
    pub work_package_basis_index_lookups: usize,
    pub owned_requirement_ref_inspections: usize,
    pub incident_edge_ref_inspections: usize,
    pub source_claim_lookups: usize,
    pub work_package_rows_emitted: usize,
    pub milestone_rows_emitted: usize,
    pub dependency_rows_emitted: usize,
    pub definitions_emitted: usize,
    pub obligations_emitted: usize,
    pub coverage_work_units: usize,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct CoverageComparisonStatsV1 {
    pub old_obligations_indexed: usize,
    pub new_obligations_indexed: usize,
    pub impact_claims_indexed: usize,
    pub obligation_keys_compared: usize,
    pub obligation_map_lookups: usize,
    pub old_read_claims_inspected: usize,
    pub new_read_claims_inspected: usize,
    pub source_key_membership_checks: usize,
    pub obligations_selected: usize,
    pub comparison_work_units: usize,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageErrorCodeV1 {
    InvalidResponsibilityContract,
    ProjectMismatch,
    UnsupportedCandidateState,
    EmptyObservableSuccess,
    EmptyNonGoals,
    EmptyRequirements,
    DuplicateRequirementId,
    EmptyMilestones,
    DuplicateMilestoneId,
    EmptyMilestoneWorkPackages,
    EmptyMilestoneExitConditions,
    DuplicateMilestoneExitCondition,
    WorkPackageWithoutMilestone,
    DuplicateWorkPackageBinding,
    UnknownDependencyWorkPackage,
    DependencySelfLoop,
    DuplicateDependencyEdge,
    DependencyCycle,
    DuplicateFrontierWorkPackage,
    UnknownFrontierWorkPackage,
    UnaccountableWorkPackage,
    CanonicalizationFailure,
    UpstreamContractViolation,
}

impl CoverageErrorCodeV1 {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidResponsibilityContract => "invalid_responsibility_contract",
            Self::ProjectMismatch => "project_mismatch",
            Self::UnsupportedCandidateState => "unsupported_candidate_state",
            Self::EmptyObservableSuccess => "empty_observable_success",
            Self::EmptyNonGoals => "empty_non_goals",
            Self::EmptyRequirements => "empty_requirements",
            Self::DuplicateRequirementId => "duplicate_requirement_id",
            Self::EmptyMilestones => "empty_milestones",
            Self::DuplicateMilestoneId => "duplicate_milestone_id",
            Self::EmptyMilestoneWorkPackages => "empty_milestone_work_packages",
            Self::EmptyMilestoneExitConditions => "empty_milestone_exit_conditions",
            Self::DuplicateMilestoneExitCondition => "duplicate_milestone_exit_condition",
            Self::WorkPackageWithoutMilestone => "work_package_without_milestone",
            Self::DuplicateWorkPackageBinding => "duplicate_work_package_binding",
            Self::UnknownDependencyWorkPackage => "unknown_dependency_work_package",
            Self::DependencySelfLoop => "dependency_self_loop",
            Self::DuplicateDependencyEdge => "duplicate_dependency_edge",
            Self::DependencyCycle => "dependency_cycle",
            Self::DuplicateFrontierWorkPackage => "duplicate_frontier_work_package",
            Self::UnknownFrontierWorkPackage => "unknown_frontier_work_package",
            Self::UnaccountableWorkPackage => "unaccountable_work_package",
            Self::CanonicalizationFailure => "canonicalization_failure",
            Self::UpstreamContractViolation => "upstream_contract_violation",
        }
    }
}

impl fmt::Display for CoverageErrorCodeV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CoverageErrorV1 {
    pub code: CoverageErrorCodeV1,
    pub object: Option<CoverageObjectKeyV1>,
    pub detail: String,
}

impl fmt::Display for CoverageErrorV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for CoverageErrorV1 {}

macro_rules! canonical_method {
    ($($kind:ty),+ $(,)?) => {
        $(impl $kind {
            pub fn to_canonical_json_v1(&self) -> Vec<u8> {
                let value = serde_json::to_value(self)
                    .expect("closed Coverage V1 values serialize to JSON");
                canonicalize_json_value_v1(&value)
                    .expect("closed Coverage V1 values have canonical JSON")
            }
        })+
    };
}

canonical_method!(
    CoverageNodeKeyV1,
    WorkPackageBasisV1,
    FrontierClassV1,
    CoverageObligationKeyV1,
    CoverageLensV1,
    CoverageObjectKeyV1,
    CoverageErrorCodeV1,
    CoverageErrorV1,
);
