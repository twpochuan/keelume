use std::fmt;

use thiserror::Error;

/// Stable machine-readable failures from the sealed Project bootstrap boundary.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ProjectBootstrapErrorCodeV1 {
    InvalidRequest,
    GitAuthority,
    Store,
    ProjectMismatch,
    AuthorityNotEmpty,
    OperationConflict,
    OperationEpochFuture,
    EpochClosed,
    OperationRetired,
    RetirementAuthorityMismatch,
    RetirementSubjectStale,
    RetirementCleanupPending,
    ProjectConflict,
    UnrelatedOrphan,
    ReplayMismatch,
    GenerationMismatch,
    OwnerNotMigrated,
}

impl ProjectBootstrapErrorCodeV1 {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::GitAuthority => "git_authority",
            Self::Store => "store",
            Self::ProjectMismatch => "project_mismatch",
            Self::AuthorityNotEmpty => "authority_not_empty",
            Self::OperationConflict => "operation_conflict",
            Self::OperationEpochFuture => "operation_epoch_future",
            Self::EpochClosed => "epoch_closed",
            Self::OperationRetired => "operation_retired",
            Self::RetirementAuthorityMismatch => "retirement_authority_mismatch",
            Self::RetirementSubjectStale => "retirement_subject_stale",
            Self::RetirementCleanupPending => "retirement_cleanup_pending",
            Self::ProjectConflict => "project_conflict",
            Self::UnrelatedOrphan => "unrelated_orphan",
            Self::ReplayMismatch => "replay_mismatch",
            Self::GenerationMismatch => "generation_mismatch",
            Self::OwnerNotMigrated => "not_yet_migrated",
        }
    }
}

impl fmt::Display for ProjectBootstrapErrorCodeV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Stable code plus diagnostic detail. Bootstrap input errors never panic.
#[derive(Debug, Error)]
#[error("{code}: {detail}")]
pub struct ProjectBootstrapErrorV1 {
    pub code: ProjectBootstrapErrorCodeV1,
    pub detail: String,
}

impl ProjectBootstrapErrorV1 {
    pub(crate) fn new(code: ProjectBootstrapErrorCodeV1, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}
