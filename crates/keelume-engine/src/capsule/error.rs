use std::fmt;

use keelume_model::{
    ActorRef, AttemptId, AttemptState, PlanRef, ProjectId, RepoRelativePath, Sha256Digest,
    WorkPackageSpecRef,
};
use serde::Serialize;

use super::CapsuleSectionKeyV1;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CapsuleErrorCodeV1 {
    NoSelectedPlan,
    PinnedDeclarationMissing,
    WorkPackageSpecNotCurrent,
    AttemptNotFound,
    AttemptMismatch,
    ActorRoleMismatch,
    WorkspaceIdentityMismatch,
    CapsuleTooLarge,
    InvalidSectionReference,
    CommandNotAllowed,
    LeaseNotIssuable,
    InvalidLeaseTtl,
    CorruptLease,
    LeaseActorMismatch,
    LeaseNotYetValid,
    LeaseExpired,
    LeaseContextMismatch,
    ContextReceiptMissing,
    ContextReceiptCorrupt,
    ContextRevoked,
    ContextTransitionInvalid,
    ProtectedPath,
    PathOutsideScope,
    InvalidPath,
    ClockError,
    CanonicalizationFailure,
    UpstreamAuthority,
}

impl CapsuleErrorCodeV1 {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoSelectedPlan => "no_selected_plan",
            Self::PinnedDeclarationMissing => "pinned_declaration_missing",
            Self::WorkPackageSpecNotCurrent => "work_package_spec_not_current",
            Self::AttemptNotFound => "attempt_not_found",
            Self::AttemptMismatch => "attempt_mismatch",
            Self::ActorRoleMismatch => "actor_role_mismatch",
            Self::WorkspaceIdentityMismatch => "workspace_identity_mismatch",
            Self::CapsuleTooLarge => "capsule_too_large",
            Self::InvalidSectionReference => "invalid_section_reference",
            Self::CommandNotAllowed => "command_not_allowed",
            Self::LeaseNotIssuable => "lease_not_issuable",
            Self::InvalidLeaseTtl => "invalid_lease_ttl",
            Self::CorruptLease => "corrupt_lease",
            Self::LeaseActorMismatch => "lease_actor_mismatch",
            Self::LeaseNotYetValid => "lease_not_yet_valid",
            Self::LeaseExpired => "lease_expired",
            Self::LeaseContextMismatch => "lease_context_mismatch",
            Self::ContextReceiptMissing => "context_receipt_missing",
            Self::ContextReceiptCorrupt => "context_receipt_corrupt",
            Self::ContextRevoked => "context_revoked",
            Self::ContextTransitionInvalid => "context_transition_invalid",
            Self::ProtectedPath => "protected_path",
            Self::PathOutsideScope => "path_outside_scope",
            Self::InvalidPath => "invalid_path",
            Self::ClockError => "clock_error",
            Self::CanonicalizationFailure => "canonicalization_failure",
            Self::UpstreamAuthority => "upstream_authority",
        }
    }

    pub const fn detail(self) -> &'static str {
        match self {
            Self::NoSelectedPlan => "no selected plan",
            Self::PinnedDeclarationMissing => "pinned declaration missing",
            Self::WorkPackageSpecNotCurrent => "work_package spec not current",
            Self::AttemptNotFound => "attempt not found",
            Self::AttemptMismatch => "attempt mismatch",
            Self::ActorRoleMismatch => "actor role mismatch",
            Self::WorkspaceIdentityMismatch => "workspace identity mismatch",
            Self::CapsuleTooLarge => "capsule too large",
            Self::InvalidSectionReference => "invalid section reference",
            Self::CommandNotAllowed => "command not allowed",
            Self::LeaseNotIssuable => "lease not issuable",
            Self::InvalidLeaseTtl => "invalid lease ttl",
            Self::CorruptLease => "corrupt lease",
            Self::LeaseActorMismatch => "lease actor mismatch",
            Self::LeaseNotYetValid => "lease not yet valid",
            Self::LeaseExpired => "lease expired",
            Self::LeaseContextMismatch => "lease context mismatch",
            Self::ContextReceiptMissing => "context receipt missing",
            Self::ContextReceiptCorrupt => "context receipt corrupt",
            Self::ContextRevoked => "context revoked",
            Self::ContextTransitionInvalid => "context transition invalid",
            Self::ProtectedPath => "protected path",
            Self::PathOutsideScope => "path outside scope",
            Self::InvalidPath => "invalid path",
            Self::ClockError => "clock error",
            Self::CanonicalizationFailure => "canonicalization failure",
            Self::UpstreamAuthority => "upstream authority",
        }
    }
}

impl fmt::Display for CapsuleErrorCodeV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExecutionObjectKeyV1 {
    Project {
        project_id: Option<ProjectId>,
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
        state: Option<AttemptState>,
    },
    Capsule {
        capsule_digest: Option<Sha256Digest>,
    },
    Lease {
        lease_root: Option<Sha256Digest>,
    },
    Context {
        receipt_root: Option<Sha256Digest>,
    },
    Section {
        section: Option<CapsuleSectionKeyV1>,
    },
    Path {
        path: Option<RepoRelativePath>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CapsuleErrorV1 {
    schema_version: u64,
    code: CapsuleErrorCodeV1,
    object: Option<ExecutionObjectKeyV1>,
    detail: &'static str,
}

impl CapsuleErrorV1 {
    pub fn local(code: CapsuleErrorCodeV1, object: Option<ExecutionObjectKeyV1>) -> Self {
        Self {
            schema_version: 1,
            code,
            object,
            detail: code.detail(),
        }
    }

    pub fn code(&self) -> CapsuleErrorCodeV1 {
        self.code
    }

    pub fn object(&self) -> Option<&ExecutionObjectKeyV1> {
        self.object.as_ref()
    }

    pub fn detail(&self) -> &'static str {
        self.detail
    }

    pub fn to_canonical_json_v1(&self) -> Result<Vec<u8>, Self> {
        let value = serde_json::to_value(self)
            .map_err(|_| Self::local(CapsuleErrorCodeV1::CanonicalizationFailure, None))?;
        keelume_model::canonicalize_json_value_v1(&value)
            .map_err(|_| Self::local(CapsuleErrorCodeV1::CanonicalizationFailure, None))
    }
}

impl fmt::Display for CapsuleErrorV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for CapsuleErrorV1 {}
