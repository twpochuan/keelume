mod compiler;
mod model;

#[cfg(test)]
#[path = "tests/data.rs"]
pub(crate) mod test_data;

pub(crate) use compiler::{CheckedCoverageV1, CheckedPlanComputationV1};
pub use compiler::{
    CoverageCompiler, CoverageInputWork, CoverageWorkCounts, CoverageWorkProbe,
    CoverageWorkSnapshot,
};
pub use model::{
    ClaimRefV1, CoverageCandidateRefV1, CoverageComparisonStatsV1, CoverageComparisonV1,
    CoverageErrorCodeV1, CoverageErrorV1, CoverageInputV1, CoverageLensV1, CoverageNodeKeyV1,
    CoverageObjectKeyV1, CoverageObligationKeyV1, CoverageObligationV1, CoverageProofV1,
    CoverageStatsV1, DependencyCoverageRowV1, FrontierClassV1, FrontierRowV1, GoalContractRowV1,
    MilestoneCoverageRowV1, MilestoneVerificationDefinitionV1, PlanCommitmentEndpointV3,
    PlanCommitmentSourceBundleV2, PlanCommitmentSourceV1, PlanSourceAssignmentEntryV1,
    PlanSourceAssignmentV1, RequirementCoverageRowV1, WorkPackageBasisV1, WorkPackageCoverageRowV1,
};

pub(crate) use model::PlanSourceAssignmentPairEq;
