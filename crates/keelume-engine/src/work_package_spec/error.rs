use std::fmt;

use keelume_model::canonicalize_json_value_v1;
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkPackageSpecErrorCodeV1 {
    InvalidRequest,
    BehaviorContractIncomplete,
    BehaviorReferenceMismatch,
    BehaviorNonApplicabilityInvalid,
    BehaviorBasisMismatch,
    UnsupportedPlanState,
    PlanProvenanceMismatch,
    WorkspaceAuthority,
    StaleStateRoot,
    OperationConflict,
    InvalidEvent,
    ArtifactMismatch,
    InvalidTransition,
    RevisionMismatch,
    RevisionLineageMismatch,
    InvalidRecordPhase,
    WorkPackageSpecOriginMismatch,
    WorkPackageNotCurrent,
    UnsupportedWorkPackageSpecState,
    BasisMismatch,
    EmptyCollection,
    DuplicateValue,
    ScopeOverlap,
    InvalidWorksetPolicy,
    AcceptanceRequirementMismatch,
    AcceptanceUncovered,
    VerificationReferenceMismatch,
    VerificationUncovered,
    RiskUnderdeclared,
    SemanticInventoryRequired,
    SemanticInventoryUnexpected,
    SemanticInventoryReferenceMismatch,
    SemanticInventoryUncovered,
    MissingHumanConfirmation,
    HumanConfirmationMismatch,
    UnexpectedHumanConfirmation,
    MutationQuoteMismatch,
    MilestoneBindingMismatch,
    SemanticUnchanged,
    ReviewMatrixMismatch,
    ReviewPacketMismatch,
    ReviewChainBroken,
    ReviewChainTerminal,
    ReviewDispositionMismatch,
    ParticipantSourceRequired,
    ParticipantSuccessorRequired,
    ReviewCoverageMismatch,
    ReviewerIsPreparer,
    ReviewerIdentityReuse,
    StaleReviewResult,
    MissingRequiredReview,
    OpenReviewFinding,
    CorrectionAuthorizationMismatch,
    ApprovalMismatch,
    WorkspaceAuthorizationMismatch,
    ReadinessMismatch,
    FrontierWorkPackageSpecMismatch,
    FrontierDefinitionUncovered,
    CanonicalizationFailure,
    UpstreamContractViolation,
}

impl WorkPackageSpecErrorCodeV1 {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::BehaviorContractIncomplete => "behavior_contract_incomplete",
            Self::BehaviorReferenceMismatch => "behavior_reference_mismatch",
            Self::BehaviorNonApplicabilityInvalid => "behavior_non_applicability_invalid",
            Self::BehaviorBasisMismatch => "behavior_basis_mismatch",
            Self::UnsupportedPlanState => "unsupported_plan_state",
            Self::PlanProvenanceMismatch => "plan_provenance_mismatch",
            Self::WorkspaceAuthority => "workspace_authority",
            Self::StaleStateRoot => "stale_state_root",
            Self::OperationConflict => "operation_conflict",
            Self::InvalidEvent => "invalid_event",
            Self::ArtifactMismatch => "artifact_mismatch",
            Self::InvalidTransition => "invalid_transition",
            Self::RevisionMismatch => "revision_mismatch",
            Self::RevisionLineageMismatch => "revision_lineage_mismatch",
            Self::InvalidRecordPhase => "invalid_record_phase",
            Self::WorkPackageSpecOriginMismatch => "work_package_spec_origin_mismatch",
            Self::WorkPackageNotCurrent => "work_package_not_current",
            Self::UnsupportedWorkPackageSpecState => "unsupported_work_package_spec_state",
            Self::BasisMismatch => "basis_mismatch",
            Self::EmptyCollection => "empty_collection",
            Self::DuplicateValue => "duplicate_value",
            Self::ScopeOverlap => "scope_overlap",
            Self::InvalidWorksetPolicy => "invalid_workset_policy",
            Self::AcceptanceRequirementMismatch => "acceptance_requirement_mismatch",
            Self::AcceptanceUncovered => "acceptance_uncovered",
            Self::VerificationReferenceMismatch => "verification_reference_mismatch",
            Self::VerificationUncovered => "verification_uncovered",
            Self::RiskUnderdeclared => "risk_underdeclared",
            Self::SemanticInventoryRequired => "semantic_inventory_required",
            Self::SemanticInventoryUnexpected => "semantic_inventory_unexpected",
            Self::SemanticInventoryReferenceMismatch => "semantic_inventory_reference_mismatch",
            Self::SemanticInventoryUncovered => "semantic_inventory_uncovered",
            Self::MissingHumanConfirmation => "missing_human_confirmation",
            Self::HumanConfirmationMismatch => "human_confirmation_mismatch",
            Self::UnexpectedHumanConfirmation => "unexpected_human_confirmation",
            Self::MutationQuoteMismatch => "mutation_quote_mismatch",
            Self::MilestoneBindingMismatch => "milestone_binding_mismatch",
            Self::SemanticUnchanged => "semantic_unchanged",
            Self::ReviewMatrixMismatch => "review_matrix_mismatch",
            Self::ReviewPacketMismatch => "review_packet_mismatch",
            Self::ReviewChainBroken => "review_chain_broken",
            Self::ReviewChainTerminal => "review_chain_terminal",
            Self::ReviewDispositionMismatch => "review_disposition_mismatch",
            Self::ParticipantSourceRequired => "participant_source_required",
            Self::ParticipantSuccessorRequired => "participant_successor_required",
            Self::ReviewCoverageMismatch => "review_coverage_mismatch",
            Self::ReviewerIsPreparer => "reviewer_is_preparer",
            Self::ReviewerIdentityReuse => "reviewer_identity_reuse",
            Self::StaleReviewResult => "stale_review_result",
            Self::MissingRequiredReview => "missing_required_review",
            Self::OpenReviewFinding => "open_review_finding",
            Self::CorrectionAuthorizationMismatch => "correction_authorization_mismatch",
            Self::ApprovalMismatch => "approval_mismatch",
            Self::WorkspaceAuthorizationMismatch => "workspace_authorization_mismatch",
            Self::ReadinessMismatch => "readiness_mismatch",
            Self::FrontierWorkPackageSpecMismatch => "frontier_work_package_spec_mismatch",
            Self::FrontierDefinitionUncovered => "frontier_definition_uncovered",
            Self::CanonicalizationFailure => "canonicalization_failure",
            Self::UpstreamContractViolation => "upstream_contract_violation",
        }
    }

    pub fn to_canonical_json_v1(self) -> Vec<u8> {
        canonicalize_json_value_v1(&json!(self)).expect("closed error code is canonical JSON")
    }
}

impl fmt::Display for WorkPackageSpecErrorCodeV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum WorkPackageSpecObjectKeyV1 {
    Project(Option<Value>),
    Plan(Option<Value>),
    WorkPackageSpec(Option<Value>),
    Artifact(Option<Value>),
    Event(Option<Value>),
    State(Option<Value>),
    Workspace(Option<Value>),
    ScopeDelta(Option<Value>),
    MutationQuote(Option<Value>),
    HumanConfirmation(Option<Value>),
    Acceptance(Option<Value>),
    Verification(Option<Value>),
    Component(Option<Value>),
    Obligation(Option<Value>),
    Packet(Option<Value>),
    Result(Option<Value>),
    Finding(Option<Value>),
    Authorization(Option<Value>),
    Definition(Option<Value>),
    Risk(Option<Value>),
    Frontier(Option<Value>),
    SemanticInventory(Option<Value>),
    SemanticDecision(Option<Value>),
    SemanticPartition(Option<Value>),
    SemanticInteraction(Option<Value>),
}

impl WorkPackageSpecObjectKeyV1 {
    pub fn to_canonical_json_v1(&self) -> Vec<u8> {
        canonicalize_json_value_v1(&serde_json::to_value(self).expect("object key serializes"))
            .expect("closed object key is canonical JSON")
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageSpecErrorV1 {
    pub schema_version: u64,
    pub code: WorkPackageSpecErrorCodeV1,
    pub object: Option<WorkPackageSpecObjectKeyV1>,
    pub detail: String,
}

impl WorkPackageSpecErrorV1 {
    pub(super) fn live(code: WorkPackageSpecErrorCodeV1, detail: impl Into<String>) -> Self {
        Self {
            schema_version: 1,
            code,
            object: None,
            detail: detail.into(),
        }
    }

    pub fn local(
        code: WorkPackageSpecErrorCodeV1,
        object: Option<WorkPackageSpecObjectKeyV1>,
    ) -> Self {
        let object_bytes = object
            .as_ref()
            .map(WorkPackageSpecObjectKeyV1::to_canonical_json_v1)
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

    pub fn upstream(code: impl AsRef<str>) -> Self {
        Self {
            schema_version: 1,
            code: WorkPackageSpecErrorCodeV1::UpstreamContractViolation,
            object: None,
            detail: format!("upstream_contract_violation:null:{}", code.as_ref()),
        }
    }

    pub fn to_canonical_json_v1(&self) -> Vec<u8> {
        canonicalize_json_value_v1(&serde_json::to_value(self).expect("error serializes"))
            .expect("closed error is canonical JSON")
    }
}

impl fmt::Display for WorkPackageSpecErrorV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.detail)
    }
}

impl std::error::Error for WorkPackageSpecErrorV1 {}
