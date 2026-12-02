use std::fmt;

use keelume_model::{
    ActorRef, AttemptId, FindingId, PlanRef, Sha256Digest, WorkPackageSpecRef,
    canonicalize_json_value_v1,
};
use serde::Serialize;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingErrorCodeV1 {
    StaleStateRoot,
    UnknownFinding,
    DuplicateFinding,
    OperationConflict,
    PlanNotCurrent,
    WorkPackageSpecNotCurrent,
    AttemptMismatch,
    ActorMismatch,
    ReviewerSourceRequired,
    CategoryBasisMismatch,
    IllegalTransition,
    HumanConfirmationRequired,
    HumanConfirmationMismatch,
    CorrectiveWorkPackageMismatch,
    CorrectivePlanMismatch,
    CorrectiveRevisionNotNewer,
    CorrectiveLineageMismatch,
    ResolutionNotAccepted,
    ResolutionNotCurrent,
    ResolutionMismatch,
    ResolutionPlanNotCurrent,
    ResolutionPlanMismatch,
    CommandNotAllowed,
    CanonicalizationFailure,
    UpstreamAuthority,
}

impl FindingErrorCodeV1 {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StaleStateRoot => "stale_state_root",
            Self::UnknownFinding => "unknown_finding",
            Self::DuplicateFinding => "duplicate_finding",
            Self::OperationConflict => "operation_conflict",
            Self::PlanNotCurrent => "plan_not_current",
            Self::WorkPackageSpecNotCurrent => "work_package_spec_not_current",
            Self::AttemptMismatch => "attempt_mismatch",
            Self::ActorMismatch => "actor_mismatch",
            Self::ReviewerSourceRequired => "reviewer_source_required",
            Self::CategoryBasisMismatch => "category_basis_mismatch",
            Self::IllegalTransition => "illegal_transition",
            Self::HumanConfirmationRequired => "human_confirmation_required",
            Self::HumanConfirmationMismatch => "human_confirmation_mismatch",
            Self::CorrectiveWorkPackageMismatch => "corrective_work_package_mismatch",
            Self::CorrectivePlanMismatch => "corrective_plan_mismatch",
            Self::CorrectiveRevisionNotNewer => "corrective_revision_not_newer",
            Self::CorrectiveLineageMismatch => "corrective_lineage_mismatch",
            Self::ResolutionNotAccepted => "resolution_not_accepted",
            Self::ResolutionNotCurrent => "resolution_not_current",
            Self::ResolutionMismatch => "resolution_mismatch",
            Self::ResolutionPlanNotCurrent => "resolution_plan_not_current",
            Self::ResolutionPlanMismatch => "resolution_plan_mismatch",
            Self::CommandNotAllowed => "command_not_allowed",
            Self::CanonicalizationFailure => "canonicalization_failure",
            Self::UpstreamAuthority => "upstream_authority",
        }
    }
}

impl fmt::Display for FindingErrorCodeV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FindingObjectKeyV1 {
    Finding {
        finding_id: Option<FindingId>,
    },
    Plan {
        plan_ref: Option<PlanRef>,
    },
    WorkPackageSpec {
        work_package_spec_ref: Option<WorkPackageSpecRef>,
    },
    Attempt {
        attempt_id: Option<AttemptId>,
    },
    Actor {
        actor: Option<ActorRef>,
    },
    State {
        state_root: Option<Sha256Digest>,
    },
    Operation {
        operation_id: Option<Sha256Digest>,
    },
    Action {
        action: Option<String>,
    },
}

impl FindingObjectKeyV1 {
    pub fn to_canonical_json_v1(&self) -> Vec<u8> {
        canonicalize_json_value_v1(&serde_json::to_value(self).expect("object key serializes"))
            .expect("closed object key is canonical JSON")
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FindingErrorV1 {
    pub schema_version: u64,
    pub code: FindingErrorCodeV1,
    pub object: Option<FindingObjectKeyV1>,
    pub detail: String,
}

impl FindingErrorV1 {
    pub fn local(code: FindingErrorCodeV1, object: Option<FindingObjectKeyV1>) -> Self {
        Self {
            schema_version: 1,
            code,
            object,
            detail: code.as_str().to_owned(),
        }
    }

    pub fn upstream() -> Self {
        Self::local(FindingErrorCodeV1::UpstreamAuthority, None)
    }

    pub fn canonicalization() -> Self {
        Self::local(FindingErrorCodeV1::CanonicalizationFailure, None)
    }

    pub fn to_canonical_json_v1(&self) -> Result<Vec<u8>, Self> {
        let value = serde_json::to_value(self).map_err(|_| Self::canonicalization())?;
        canonicalize_json_value_v1(&value).map_err(|_| Self::canonicalization())
    }
}

impl fmt::Display for FindingErrorV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.detail)
    }
}

impl std::error::Error for FindingErrorV1 {}
