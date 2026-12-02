use std::fmt;

use keelume_model::canonicalize_json_value_v1;
use serde::Serialize;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceErrorCodeV1 {
    StoreUnavailable,
    WorkspaceMismatch,
    WorkPackageSpecNotApproved,
    WorkPackageSpecArtifactMismatch,
    AttemptNotFixed,
    AttemptWorkPackageSpecMismatch,
    DefinitionNotFound,
    DefinitionMismatch,
    ClassMismatch,
    InputPathDuplicate,
    InputPathInvalid,
    InputNotTracked,
    GitlinkUnsupported,
    GitObjectMismatch,
    WorkspaceChanged,
    EnvironmentProbeFailed,
    HermeticPolicyMismatch,
    OperationConflict,
    StaleState,
    ObservationMismatch,
    InvalidEvent,
    StatsOverflow,
    UpstreamError,
}

impl EvidenceErrorCodeV1 {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StoreUnavailable => "store_unavailable",
            Self::WorkspaceMismatch => "workspace_mismatch",
            Self::WorkPackageSpecNotApproved => "work_package_spec_not_approved",
            Self::WorkPackageSpecArtifactMismatch => "work_package_spec_artifact_mismatch",
            Self::AttemptNotFixed => "attempt_not_fixed",
            Self::AttemptWorkPackageSpecMismatch => "attempt_work_package_spec_mismatch",
            Self::DefinitionNotFound => "definition_not_found",
            Self::DefinitionMismatch => "definition_mismatch",
            Self::ClassMismatch => "class_mismatch",
            Self::InputPathDuplicate => "input_path_duplicate",
            Self::InputPathInvalid => "input_path_invalid",
            Self::InputNotTracked => "input_not_tracked",
            Self::GitlinkUnsupported => "gitlink_unsupported",
            Self::GitObjectMismatch => "git_object_mismatch",
            Self::WorkspaceChanged => "workspace_changed",
            Self::EnvironmentProbeFailed => "environment_probe_failed",
            Self::HermeticPolicyMismatch => "hermetic_policy_mismatch",
            Self::OperationConflict => "operation_conflict",
            Self::StaleState => "stale_state",
            Self::ObservationMismatch => "observation_mismatch",
            Self::InvalidEvent => "invalid_event",
            Self::StatsOverflow => "stats_overflow",
            Self::UpstreamError => "upstream_error",
        }
    }

    pub const fn detail(self) -> &'static str {
        match self {
            Self::StoreUnavailable => "store authority is unavailable",
            Self::WorkspaceMismatch => "workspace authority does not match fixed attempt",
            Self::WorkPackageSpecNotApproved => "work_package spec is not approved",
            Self::WorkPackageSpecArtifactMismatch => {
                "work_package spec artifact provenance does not match"
            }
            Self::AttemptNotFixed => "attempt does not have a reviewable fixed diff",
            Self::AttemptWorkPackageSpecMismatch => {
                "attempt work_package spec does not match evidence definition"
            }
            Self::DefinitionNotFound => "verification definition does not exist",
            Self::DefinitionMismatch => "verification definition provenance does not match",
            Self::ClassMismatch => "evidence class is incompatible with verification tier",
            Self::InputPathDuplicate => "implementation read path is duplicated",
            Self::InputPathInvalid => "implementation read path is invalid",
            Self::InputNotTracked => "input path is not a tracked blob at implementation commit",
            Self::GitlinkUnsupported => "gitlink cannot be an evidence input blob",
            Self::GitObjectMismatch => "git object changed while resolving evidence input",
            Self::WorkspaceChanged => "workspace changed while resolving evidence input",
            Self::EnvironmentProbeFailed => "environment or toolchain probe failed",
            Self::HermeticPolicyMismatch => "observation does not satisfy hermetic policy",
            Self::OperationConflict => {
                "operation id is already bound to a different evidence request"
            }
            Self::StaleState => "expected evidence state root is stale",
            Self::ObservationMismatch => "observation does not match evidence quote",
            Self::InvalidEvent => "stored evidence event is invalid",
            Self::StatsOverflow => "evidence statistics overflowed",
            Self::UpstreamError => "upstream authority rejected evidence input",
        }
    }
}

impl fmt::Display for EvidenceErrorCodeV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceErrorObjectV1 {
    Project(String),
    WorkPackageSpec(String),
    Verification(String),
    Attempt(String),
    Workspace(String),
    Input(String),
    Environment(String),
    Evidence(String),
    Operation(String),
    Store(String),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EvidenceErrorV1 {
    pub code: EvidenceErrorCodeV1,
    pub detail: String,
    pub object: Option<EvidenceErrorObjectV1>,
}

impl EvidenceErrorV1 {
    pub fn new(code: EvidenceErrorCodeV1, object: Option<EvidenceErrorObjectV1>) -> Self {
        Self {
            code,
            detail: code.detail().to_owned(),
            object,
        }
    }

    pub fn store(code: EvidenceErrorCodeV1) -> Self {
        Self::new(
            code,
            Some(EvidenceErrorObjectV1::Store("evidence_store".to_owned())),
        )
    }

    pub(crate) fn stats_overflow() -> Self {
        Self::new(EvidenceErrorCodeV1::StatsOverflow, None)
    }

    pub fn to_canonical_json_v1(&self) -> Result<Vec<u8>, Self> {
        let value = serde_json::to_value(self).map_err(|_| Self::stats_overflow())?;
        canonicalize_json_value_v1(&value).map_err(|_| Self::stats_overflow())
    }
}

impl fmt::Display for EvidenceErrorV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.detail)
    }
}

impl std::error::Error for EvidenceErrorV1 {}
