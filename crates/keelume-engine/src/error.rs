//! Stable errors shared by compilation and read-only query consumers.

use std::fmt;
use thiserror::Error;

/// Stable machine-readable failures from the read-only engine.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum EngineErrorCode {
    Store,
    MissingProject,
    ProjectMismatch,
    DuplicateDeclaration,
    SemanticProjectionMismatch,
    UnknownOrNonApprovedSelection,
    DuplicateId,
    UnknownWorkPackage,
    DuplicateBinding,
    DependencyCycle,
    UnknownRequirement,
    InvalidWorkPackageSpec,
    DuplicateClaim,
    MissingClaim,
    CyclicClaim,
    UnknownClaim,
    TraceUnreachable,
}

impl EngineErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Store => "store",
            Self::MissingProject => "missing_project",
            Self::ProjectMismatch => "project_mismatch",
            Self::DuplicateDeclaration => "duplicate_declaration",
            Self::SemanticProjectionMismatch => "semantic_projection_mismatch",
            Self::UnknownOrNonApprovedSelection => "unknown_or_non_approved_selection",
            Self::DuplicateId => "duplicate_id",
            Self::UnknownWorkPackage => "unknown_work_package",
            Self::DuplicateBinding => "duplicate_binding",
            Self::DependencyCycle => "dependency_cycle",
            Self::UnknownRequirement => "unknown_requirement",
            Self::InvalidWorkPackageSpec => "invalid_work_package_spec",
            Self::DuplicateClaim => "duplicate_claim",
            Self::MissingClaim => "missing_claim",
            Self::CyclicClaim => "cyclic_claim",
            Self::UnknownClaim => "unknown_claim",
            Self::TraceUnreachable => "trace_unreachable",
        }
    }
}

impl fmt::Display for EngineErrorCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Stable code plus diagnostic detail. Invalid user input never panics.
#[derive(Debug, Error)]
#[error("{code}: {detail}")]
pub struct EngineError {
    pub code: EngineErrorCode,
    pub detail: String,
}

impl EngineError {
    pub(crate) fn new(code: EngineErrorCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

pub(crate) fn model_error(error: keelume_model::ModelError) -> EngineError {
    EngineError::new(EngineErrorCode::InvalidWorkPackageSpec, error.to_string())
}
