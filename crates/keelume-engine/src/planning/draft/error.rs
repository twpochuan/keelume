use std::fmt;

use thiserror::Error;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum PlanningErrorCode {
    InvalidRequest,
    GenerationMismatch,
    CoverageFailure,
    RevisionAuthorizationRequired,
    Store,
    GitAuthority,
    RootMismatch,
    ProjectMismatch,
    StalePlanningRoot,
    OperationConflict,
    RequestDigestMismatch,
    ResultingRootMismatch,
    ConfirmationMismatch,
    UnknownPlanningAction,
    InvalidEvent,
    UnknownPreviousRevision,
    RevisionGap,
    NotLatestDraft,
    NotLatestFrozen,
    IllegalTransition,
    SemanticTransitionChanged,
    CandidateCorrectionUnchanged,
    PublicationRequired,
    ParticipantSourceRequired,
    ParticipantSuccessorRequired,
    ResponsibilityContract,
    AuthorizationWorkspaceMismatch,
    UnknownSelection,
    SelectionNotApproved,
    SelectionConflict,
    SelectedSupersession,
}

impl PlanningErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::GenerationMismatch => "generation_mismatch",
            Self::CoverageFailure => "coverage_failure",
            Self::RevisionAuthorizationRequired => "revision_authorization_required",
            Self::Store => "store",
            Self::GitAuthority => "git_authority",
            Self::RootMismatch => "root_mismatch",
            Self::ProjectMismatch => "project_mismatch",
            Self::StalePlanningRoot => "stale_planning_root",
            Self::OperationConflict => "operation_conflict",
            Self::RequestDigestMismatch => "request_digest_mismatch",
            Self::ResultingRootMismatch => "resulting_root_mismatch",
            Self::ConfirmationMismatch => "confirmation_mismatch",
            Self::UnknownPlanningAction => "unknown_planning_action",
            Self::InvalidEvent => "invalid_event",
            Self::UnknownPreviousRevision => "unknown_previous_revision",
            Self::RevisionGap => "revision_gap",
            Self::NotLatestDraft => "not_latest_draft",
            Self::NotLatestFrozen => "not_latest_frozen",
            Self::IllegalTransition => "illegal_transition",
            Self::SemanticTransitionChanged => "semantic_transition_changed",
            Self::CandidateCorrectionUnchanged => "candidate_correction_unchanged",
            Self::PublicationRequired => "publication_required",
            Self::ParticipantSourceRequired => "participant_source_required",
            Self::ParticipantSuccessorRequired => "participant_successor_required",
            Self::ResponsibilityContract => "responsibility_contract",
            Self::AuthorizationWorkspaceMismatch => "authorization_workspace_mismatch",
            Self::UnknownSelection => "unknown_selection",
            Self::SelectionNotApproved => "selection_not_approved",
            Self::SelectionConflict => "selection_conflict",
            Self::SelectedSupersession => "selected_supersession",
        }
    }
}

impl fmt::Display for PlanningErrorCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Debug, Error)]
#[error("{code}: {detail}")]
pub struct PlanningError {
    pub code: PlanningErrorCode,
    pub detail: String,
}

impl PlanningError {
    pub(crate) fn new(code: PlanningErrorCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}
