use std::fmt;

use keelume_model::{
    ActorRef, AttemptId, FindingId, PlanRef, Sha256Digest, WorkPackageId, WorkPackageSpecRef,
};
use serde::Serialize;
use thiserror::Error;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanTransitionErrorCodeV1 {
    CanonicalizationFailure,
    UpstreamAuthority,
    InvalidSelectionEvent,
    SelectionChainMismatch,
    NoCurrentSelection,
    SelectionProjectMismatch,
    SelectionTargetNotApproved,
    TargetCandidateInvalid,
    WorkPackageSpecTimelineMismatch,
    AttemptTimelineMismatch,
    FindingStateMismatch,
    EffectiveProofMismatch,
    EffectiveWorkPackageNotReady,
    EffectiveProjectionStale,
    ActorMismatch,
    CommandNotAllowed,
    StatsOverflow,
}

impl PlanTransitionErrorCodeV1 {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CanonicalizationFailure => "canonicalization_failure",
            Self::UpstreamAuthority => "upstream_authority",
            Self::InvalidSelectionEvent => "invalid_selection_event",
            Self::SelectionChainMismatch => "selection_chain_mismatch",
            Self::NoCurrentSelection => "no_current_selection",
            Self::SelectionProjectMismatch => "selection_project_mismatch",
            Self::SelectionTargetNotApproved => "selection_target_not_approved",
            Self::TargetCandidateInvalid => "target_candidate_invalid",
            Self::WorkPackageSpecTimelineMismatch => "work_package_spec_timeline_mismatch",
            Self::AttemptTimelineMismatch => "attempt_timeline_mismatch",
            Self::FindingStateMismatch => "finding_state_mismatch",
            Self::EffectiveProofMismatch => "effective_proof_mismatch",
            Self::EffectiveWorkPackageNotReady => "effective_work_package_not_ready",
            Self::EffectiveProjectionStale => "effective_projection_stale",
            Self::ActorMismatch => "actor_mismatch",
            Self::CommandNotAllowed => "command_not_allowed",
            Self::StatsOverflow => "stats_overflow",
        }
    }
}

impl fmt::Display for PlanTransitionErrorCodeV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PlanTransitionObjectKeyV1 {
    Selection {
        sequence: Option<u64>,
    },
    Plan {
        plan_ref: Option<PlanRef>,
    },
    WorkPackage {
        work_package_id: Option<WorkPackageId>,
    },
    WorkPackageSpec {
        work_package_spec_ref: Option<WorkPackageSpecRef>,
    },
    Attempt {
        attempt_id: Option<AttemptId>,
    },
    Finding {
        finding_id: Option<FindingId>,
    },
    Projection {
        projection_root: Option<Sha256Digest>,
    },
    Actor {
        actor: Option<ActorRef>,
    },
    Action {
        action: Option<String>,
    },
}

#[derive(Clone, Debug, Eq, Error, PartialEq, Serialize)]
#[error("{code}: {detail}")]
pub struct PlanTransitionErrorV1 {
    schema_version: u64,
    code: PlanTransitionErrorCodeV1,
    object: Option<PlanTransitionObjectKeyV1>,
    detail: String,
    #[source]
    #[serde(skip_serializing_if = "Option::is_none")]
    attempt_cause: Option<Box<crate::AttemptErrorV1>>,
}

impl PlanTransitionErrorV1 {
    pub fn new(code: PlanTransitionErrorCodeV1, object: Option<PlanTransitionObjectKeyV1>) -> Self {
        Self {
            schema_version: 1,
            code,
            object,
            detail: code.as_str().to_owned(),
            attempt_cause: None,
        }
    }

    pub(super) fn with_attempt_cause(mut self, cause: crate::AttemptErrorV1) -> Self {
        self.attempt_cause = Some(Box::new(cause));
        self
    }

    pub fn attempt_cause(&self) -> Option<&crate::AttemptErrorV1> {
        self.attempt_cause.as_deref()
    }

    pub fn schema_version(&self) -> u64 {
        self.schema_version
    }

    pub fn code(&self) -> PlanTransitionErrorCodeV1 {
        self.code
    }

    pub fn object(&self) -> Option<&PlanTransitionObjectKeyV1> {
        self.object.as_ref()
    }

    pub fn detail(&self) -> &str {
        &self.detail
    }

    pub fn to_canonical_json_v1(&self) -> Result<Vec<u8>, Self> {
        let value = serde_json::to_value(self)
            .map_err(|_| Self::new(PlanTransitionErrorCodeV1::CanonicalizationFailure, None))?;
        keelume_model::canonicalize_json_value_v1(&value)
            .map_err(|_| Self::new(PlanTransitionErrorCodeV1::CanonicalizationFailure, None))
    }
}
