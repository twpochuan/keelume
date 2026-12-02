use std::fmt;

use keelume_model::{
    ActorRef, AttemptId, ProjectId, RepoRelativePath, Sha256Digest, WorkPackageId,
    WorkPackageSpecRef, canonicalize_json_value_v1,
};
use serde::Serialize;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptErrorCodeV1 {
    StoreWorkspaceMismatch,
    ProjectMismatch,
    NoSelectedPlan,
    SelectedPlanMismatch,
    WorkPackageSpecNotCurrent,
    WorkPackageNotInPlan,
    DependencyNotAccepted,
    StartQuoteMismatch,
    CapsuleAuthorizationMismatch,
    HumanConfirmationRequired,
    ConfirmationMismatch,
    WorkspaceIdentityMismatch,
    RecoveryActorMismatch,
    RecoveryBindingUnchanged,
    StaleBase,
    BranchModeChanged,
    DirtyStart,
    ContinuationRequired,
    ContinuationMismatch,
    PathCollision,
    WorksetChanged,
    PathOutsideScope,
    ProtectedPath,
    IgnoredPath,
    EmptyFixedDiff,
    FixedCommitChanged,
    ReviewerNotIndependent,
    ParticipantSourceRequired,
    ParticipantSuccessorRequired,
    FixedDiffMismatch,
    IllegalTransition,
    StaleStateRoot,
    OperationConflict,
    CorruptAttemptEvent,
    CanonicalizationFailure,
    UpstreamAuthority,
}

impl AttemptErrorCodeV1 {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StoreWorkspaceMismatch => "store_workspace_mismatch",
            Self::ProjectMismatch => "project_mismatch",
            Self::NoSelectedPlan => "no_selected_plan",
            Self::SelectedPlanMismatch => "selected_plan_mismatch",
            Self::WorkPackageSpecNotCurrent => "work_package_spec_not_current",
            Self::WorkPackageNotInPlan => "work_package_not_in_plan",
            Self::DependencyNotAccepted => "dependency_not_accepted",
            Self::StartQuoteMismatch => "start_quote_mismatch",
            Self::CapsuleAuthorizationMismatch => "capsule_authorization_mismatch",
            Self::HumanConfirmationRequired => "human_confirmation_required",
            Self::ConfirmationMismatch => "confirmation_mismatch",
            Self::WorkspaceIdentityMismatch => "workspace_identity_mismatch",
            Self::RecoveryActorMismatch => "recovery_actor_mismatch",
            Self::RecoveryBindingUnchanged => "recovery_binding_unchanged",
            Self::StaleBase => "stale_base",
            Self::BranchModeChanged => "branch_mode_changed",
            Self::DirtyStart => "dirty_start",
            Self::ContinuationRequired => "continuation_required",
            Self::ContinuationMismatch => "continuation_mismatch",
            Self::PathCollision => "path_collision",
            Self::WorksetChanged => "workset_changed",
            Self::PathOutsideScope => "path_outside_scope",
            Self::ProtectedPath => "protected_path",
            Self::IgnoredPath => "ignored_path",
            Self::EmptyFixedDiff => "empty_fixed_diff",
            Self::FixedCommitChanged => "fixed_commit_changed",
            Self::ReviewerNotIndependent => "reviewer_not_independent",
            Self::ParticipantSourceRequired => "participant_source_required",
            Self::ParticipantSuccessorRequired => "participant_successor_required",
            Self::FixedDiffMismatch => "fixed_diff_mismatch",
            Self::IllegalTransition => "illegal_transition",
            Self::StaleStateRoot => "stale_state_root",
            Self::OperationConflict => "operation_conflict",
            Self::CorruptAttemptEvent => "corrupt_attempt_event",
            Self::CanonicalizationFailure => "canonicalization_failure",
            Self::UpstreamAuthority => "upstream_authority",
        }
    }

    pub fn to_canonical_json_v1(self) -> Vec<u8> {
        canonicalize_json_value_v1(&serde_json::to_value(self).expect("error code serializes"))
            .expect("closed error code is canonical JSON")
    }
}

impl fmt::Display for AttemptErrorCodeV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum AttemptObjectKeyV1 {
    State(Option<Sha256Digest>),
    Operation(Option<Sha256Digest>),
    Project(Option<ProjectId>),
    Attempt(Option<AttemptId>),
    Actor(Option<ActorRef>),
    Plan(Option<keelume_model::PlanRef>),
    WorkPackage(Option<WorkPackageId>),
    WorkPackageSpec(Option<WorkPackageSpecRef>),
    Dependency(Option<WorkPackageId>),
    Workspace(Option<AttemptId>),
    StartQuote(Option<Sha256Digest>),
    CapsuleAuthorization(Option<Sha256Digest>),
    Confirmation(Option<Sha256Digest>),
    Workset(Option<Sha256Digest>),
    Path(Option<RepoRelativePath>),
    FixedDiff(Option<Sha256Digest>),
    Review(Option<Sha256Digest>),
}

impl AttemptObjectKeyV1 {
    pub fn to_canonical_json_v1(&self) -> Vec<u8> {
        canonicalize_json_value_v1(&serde_json::to_value(self).expect("object key serializes"))
            .expect("closed object key is canonical JSON")
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptErrorV1 {
    pub schema_version: u64,
    pub code: AttemptErrorCodeV1,
    pub object: Option<AttemptObjectKeyV1>,
    pub detail: String,
}

impl AttemptErrorV1 {
    pub fn local(code: AttemptErrorCodeV1, object: Option<AttemptObjectKeyV1>) -> Self {
        let object_bytes = object
            .as_ref()
            .map(AttemptObjectKeyV1::to_canonical_json_v1)
            .unwrap_or_else(|| b"null".to_vec());
        Self {
            schema_version: 1,
            code,
            detail: format!(
                "{}:{}",
                code.as_str(),
                String::from_utf8(object_bytes).expect("canonical JSON is UTF-8")
            ),
            object,
        }
    }

    pub fn upstream(detail: impl AsRef<str>) -> Self {
        Self {
            schema_version: 1,
            code: AttemptErrorCodeV1::UpstreamAuthority,
            object: None,
            detail: format!("upstream_authority:null:{}", detail.as_ref()),
        }
    }

    pub(crate) fn canonicalization(detail: impl AsRef<str>) -> Self {
        Self {
            schema_version: 1,
            code: AttemptErrorCodeV1::CanonicalizationFailure,
            object: None,
            detail: format!("canonicalization_failure:null:{}", detail.as_ref()),
        }
    }

    pub fn to_canonical_json_v1(&self) -> Vec<u8> {
        canonicalize_json_value_v1(&serde_json::to_value(self).expect("error serializes"))
            .expect("closed error is canonical JSON")
    }
}

impl fmt::Display for AttemptErrorV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.detail)
    }
}

impl std::error::Error for AttemptErrorV1 {}
