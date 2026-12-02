use std::fmt;

use keelume_model::{
    ActorRef, AttemptId, EvidenceId, PlanRef, ProjectId, RequirementId, Sha256Digest,
    VerificationId, WorkPackageId, canonicalize_json_value_v1,
};
use serde::Serialize;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseErrorCodeV1 {
    CanonicalizationFailure,
    InvalidEvent,
    StoreUnavailable,
    WorkspaceMismatch,
    WorkspaceChanged,
    UpstreamAuthority,
    NoCurrentSelection,
    SnapshotChanged,
    ReleaseIncomplete,
    StaleState,
    StaleBasis,
    ReviewerNotFresh,
    ReviewerSourceRequired,
    ReviewConfirmationMismatch,
    HumanApprovalMismatch,
    OperationConflict,
    StatsOverflow,
}

impl ReleaseErrorCodeV1 {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CanonicalizationFailure => "canonicalization_failure",
            Self::InvalidEvent => "invalid_event",
            Self::StoreUnavailable => "store_unavailable",
            Self::WorkspaceMismatch => "workspace_mismatch",
            Self::WorkspaceChanged => "workspace_changed",
            Self::UpstreamAuthority => "upstream_authority",
            Self::NoCurrentSelection => "no_current_selection",
            Self::SnapshotChanged => "snapshot_changed",
            Self::ReleaseIncomplete => "release_incomplete",
            Self::StaleState => "stale_state",
            Self::StaleBasis => "stale_basis",
            Self::ReviewerNotFresh => "reviewer_not_fresh",
            Self::ReviewerSourceRequired => "reviewer_source_required",
            Self::ReviewConfirmationMismatch => "review_confirmation_mismatch",
            Self::HumanApprovalMismatch => "human_approval_mismatch",
            Self::OperationConflict => "operation_conflict",
            Self::StatsOverflow => "stats_overflow",
        }
    }
}

impl fmt::Display for ReleaseErrorCodeV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReleaseErrorObjectV1 {
    Project { project_id: ProjectId },
    Plan { plan_ref: PlanRef },
    WorkPackage { work_package_id: WorkPackageId },
    Requirement { requirement_id: RequirementId },
    Verification { verification_id: VerificationId },
    Attempt { attempt_id: AttemptId },
    Evidence { evidence_id: EvidenceId },
    Snapshot { snapshot_root: Sha256Digest },
    Actor { actor: ActorRef },
    Operation { operation_id: Sha256Digest },
    Workspace { name: String },
    Store { name: String },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReleaseErrorV1 {
    pub schema_version: u64,
    pub code: ReleaseErrorCodeV1,
    pub object: Option<ReleaseErrorObjectV1>,
    pub detail: String,
}

impl ReleaseErrorV1 {
    pub(crate) fn new(code: ReleaseErrorCodeV1, object: Option<ReleaseErrorObjectV1>) -> Self {
        Self {
            schema_version: 1,
            code,
            object,
            detail: code.as_str().to_owned(),
        }
    }

    pub fn store(code: ReleaseErrorCodeV1) -> Self {
        Self::new(
            code,
            Some(ReleaseErrorObjectV1::Store {
                name: "release_store".to_owned(),
            }),
        )
    }

    pub fn workspace(code: ReleaseErrorCodeV1) -> Self {
        Self::new(
            code,
            Some(ReleaseErrorObjectV1::Workspace {
                name: "implementation_workspace".to_owned(),
            }),
        )
    }

    pub(crate) fn canonicalization() -> Self {
        Self::new(ReleaseErrorCodeV1::CanonicalizationFailure, None)
    }

    pub(crate) fn stats_overflow() -> Self {
        Self::new(ReleaseErrorCodeV1::StatsOverflow, None)
    }

    /// Translate an upstream owner failure without exposing private policy state.
    pub fn from_plan_transition(
        error: crate::PlanTransitionErrorV1,
        project_id: &ProjectId,
    ) -> Self {
        super::policy::map_plan_transition_error(error, project_id)
    }

    pub fn from_attempt(error: crate::AttemptErrorV1) -> Self {
        super::policy::map_attempt_error(error)
    }

    pub fn from_evidence(error: crate::EvidenceErrorV1) -> Self {
        super::policy::map_evidence_error(error)
    }

    pub fn upstream_store() -> Self {
        super::policy::upstream_store()
    }

    pub fn operation_conflict(operation_id: &Sha256Digest) -> Self {
        super::policy::operation_conflict(operation_id)
    }

    pub fn to_canonical_json_v1(&self) -> Result<Vec<u8>, Self> {
        let value = serde_json::to_value(self).map_err(|_| Self::canonicalization())?;
        canonicalize_json_value_v1(&value).map_err(|_| Self::canonicalization())
    }
}

impl fmt::Display for ReleaseErrorV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.detail)
    }
}

impl std::error::Error for ReleaseErrorV1 {}
