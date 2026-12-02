//! New-generation WorkPackage owner values. Authority-bearing values are construction-closed.
use super::live_policy::WorkPackageCandidateCoverageV1;
use super::{MilestoneVerificationBindingDraftV1, WorkPackageSpecRiskDeclarationV1};
use keelume_model::artifact::ArtifactRef;
use keelume_model::canonical::{CanonicalJson, CanonicalPayload};
use keelume_model::event::EventReceipt;
use keelume_model::{
    DeclaredRef, GenerationId, OperationEpoch, PlanRef, Project, ProjectId, Sha256Digest,
    ValidatedText, WorkPackageId, WorkPackageSpecRef, WorkPackageSpecRevision, WorkspaceBinding,
};
use serde::Serialize;
use std::sync::Arc;

pub(super) const ACTION: &str = "keelume.work_package.candidate.published.v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum WorkPackageCandidateRouteV1 {
    #[serde(rename = "work_package_save_draft")]
    SaveDraft,
    #[serde(rename = "work_package_freeze")]
    Freeze,
    #[serde(rename = "work_package_revise_frozen")]
    ReviseFrozen,
    #[serde(rename = "work_package_approve")]
    Approve,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageConfirmationV1 {
    pub(super) actor_reference: DeclaredRef,
    pub(super) statement: ValidatedText,
}

/// Strict wire construction only; no caller-assembled or Deserialize request.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageCandidateRequestV1 {
    pub(super) protocol: String,
    pub(super) schema_version: u64,
    pub(super) generation_id: GenerationId,
    pub(super) project_id: ProjectId,
    pub(super) operation_epoch: OperationEpoch,
    pub(super) operation_id: Sha256Digest,
    pub(super) route: WorkPackageCandidateRouteV1,
    pub(super) actor_reference: DeclaredRef,
    pub(super) author_reference: DeclaredRef,
    pub(super) confirmation: WorkPackageConfirmationV1,
    pub(super) expected_planning_root: Sha256Digest,
    pub(super) expected_work_package_root: Sha256Digest,
    pub(super) workspace_binding_digest: Sha256Digest,
    pub(super) plan_ref: PlanRef,
    pub(super) selection_event_digest: Sha256Digest,
    pub(super) previous: Option<WorkPackageSpecRef>,
    pub(super) candidate: WorkPackageSpecRevision,
    pub(super) risk: WorkPackageSpecRiskDeclarationV1,
    pub(super) milestone_bindings: Vec<MilestoneVerificationBindingDraftV1>,
    pub(super) markdown_body: String,
    pub(super) additional_contributions: Vec<keelume_model::DeclaredContributionV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) evolution: Option<WorkPackageEvolutionRequestV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) approval: Option<WorkPackageApprovalV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) baseline_change: Option<WorkPackageBaselineChangeV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) assessment_invocation: Option<Box<keelume_model::AssessmentInvocationV1>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) assessment_method: Option<Box<keelume_model::AssessmentMethod>>,
}
impl WorkPackageCandidateRequestV1 {
    pub fn assessment_work(&self) -> serde_json::Value {
        serde_json::json!({"kind":"work_package","project_id":self.project_id,
            "generation_id":self.generation_id,"work_package_id":self.candidate.work_package_id})
    }
    pub fn assessment_method(&self) -> Option<&keelume_model::AssessmentMethod> {
        self.assessment_method.as_deref()
    }
    pub fn assessment_invocation(&self) -> Option<&keelume_model::AssessmentInvocationV1> {
        self.assessment_invocation.as_deref()
    }
    pub fn generation_id(&self) -> &GenerationId {
        &self.generation_id
    }
    pub fn project_id(&self) -> &ProjectId {
        &self.project_id
    }
    pub fn operation_epoch(&self) -> OperationEpoch {
        self.operation_epoch
    }
    pub fn operation_key(&self) -> keelume_model::event::OperationKey {
        keelume_model::event::OperationKey {
            generation_id: self.generation_id.clone(),
            operation_epoch: self.operation_epoch,
            operation_id: self.operation_id.clone(),
        }
    }
    pub fn operation_id(&self) -> &Sha256Digest {
        &self.operation_id
    }
    pub fn route(&self) -> WorkPackageCandidateRouteV1 {
        self.route
    }
    pub fn requires_decision_time(&self) -> bool {
        self.route == WorkPackageCandidateRouteV1::Approve || self.baseline_change.is_some()
    }
    pub fn actor_reference(&self) -> &DeclaredRef {
        &self.actor_reference
    }
    pub fn author_reference(&self) -> &DeclaredRef {
        &self.author_reference
    }
    pub fn expected_planning_root(&self) -> &Sha256Digest {
        &self.expected_planning_root
    }
    pub fn expected_work_package_root(&self) -> &Sha256Digest {
        &self.expected_work_package_root
    }
    pub fn workspace_binding_digest(&self) -> &Sha256Digest {
        &self.workspace_binding_digest
    }
    pub fn plan_ref(&self) -> &PlanRef {
        &self.plan_ref
    }
    pub fn selection_event_digest(&self) -> &Sha256Digest {
        &self.selection_event_digest
    }
    pub fn previous(&self) -> Option<&WorkPackageSpecRef> {
        self.previous.as_ref()
    }
    pub fn candidate(&self) -> &WorkPackageSpecRevision {
        &self.candidate
    }
    pub fn markdown_body(&self) -> &str {
        &self.markdown_body
    }
    pub fn candidate_ref(&self) -> WorkPackageSpecRef {
        WorkPackageSpecRef {
            work_package_id: self.candidate.work_package_id.clone(),
            revision: self.candidate.revision,
        }
    }
}

/// Borrowed content consumed by WorkPackage policy. This contains no request identity,
/// claimed state root, operation, selection receipt or admission authority.
#[derive(Clone, Copy)]
pub(super) struct WorkPackageCandidateContentV2<'a> {
    pub(super) candidate: &'a WorkPackageSpecRevision,
    pub(super) risk: &'a WorkPackageSpecRiskDeclarationV1,
    pub(super) milestone_bindings: &'a [MilestoneVerificationBindingDraftV1],
    pub(super) markdown_body: &'a str,
    pub(super) evolution: Option<&'a WorkPackageEvolutionRequestV1>,
}
impl<'a> WorkPackageCandidateContentV2<'a> {
    pub(super) fn from_request(request: &'a WorkPackageCandidateRequestV1) -> Self {
        Self {
            candidate: &request.candidate,
            risk: &request.risk,
            milestone_bindings: &request.milestone_bindings,
            markdown_body: &request.markdown_body,
            evolution: request.evolution.as_ref(),
        }
    }
    pub(super) fn reference(self) -> WorkPackageSpecRef {
        WorkPackageSpecRef {
            work_package_id: self.candidate.work_package_id.clone(),
            revision: self.candidate.revision,
        }
    }
}

/// App-observed original cut and workspace. Replay uses these original facts,
/// not the current filesystem; current freshness still belongs to Store/Git.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageAdmissionObservationV1 {
    pub(super) prefix_sequence: u64,
    pub(super) prefix_event_digest: Sha256Digest,
    pub(super) workspace_binding: WorkspaceBinding,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) observed_at_unix_ms: Option<u64>,
}
impl WorkPackageAdmissionObservationV1 {
    pub fn new(
        prefix_sequence: u64,
        prefix_event_digest: Sha256Digest,
        workspace_binding: WorkspaceBinding,
    ) -> Self {
        Self {
            prefix_sequence,
            prefix_event_digest,
            workspace_binding,
            observed_at_unix_ms: None,
        }
    }
    pub fn prefix_sequence(&self) -> u64 {
        self.prefix_sequence
    }
    pub fn prefix_event_digest(&self) -> &Sha256Digest {
        &self.prefix_event_digest
    }
    pub fn workspace_binding(&self) -> &WorkspaceBinding {
        &self.workspace_binding
    }
    pub fn at_time(mut self, observed_at_unix_ms: u64) -> Self {
        self.observed_at_unix_ms = Some(observed_at_unix_ms);
        self
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum WorkPackageReviewRouteV1 {
    #[serde(rename = "work_package_review_record")]
    Record,
    #[serde(rename = "work_package_review_correct")]
    Correct,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageReviewOriginalSourceV1 {
    pub(super) kind: String,
    pub(super) label: ValidatedText,
    pub(super) declared_location: Option<ValidatedText>,
    pub(super) declared_version: Option<ValidatedText>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageReviewOriginalV1 {
    pub(super) source: WorkPackageReviewOriginalSourceV1,
    pub(super) encoding: String,
    pub(super) byte_length: u64,
    pub(super) content_digest: Sha256Digest,
    pub(super) content_hex: String,
    #[serde(skip)]
    pub(super) raw_bytes: Vec<u8>,
}
impl WorkPackageReviewOriginalV1 {
    pub fn bytes(&self) -> &[u8] {
        &self.raw_bytes
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageReviewPassedObligationV1 {
    pub(super) obligation_key: serde_json::Value,
    pub(super) obligation_root: Sha256Digest,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageReviewFindingDraftV1 {
    pub(super) obligation_key: serde_json::Value,
    pub(super) obligation_root: Sha256Digest,
    pub(super) severity: keelume_model::FindingSeverity,
    pub(super) summary: ValidatedText,
    pub(super) required_risk_flags: Vec<super::WorkPackageSpecRiskFlagV1>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageFindingBindingV1 {
    pub(super) finding_root: Sha256Digest,
    pub(super) obligation_key: serde_json::Value,
    pub(super) source_slot: super::WorkPackageSpecReviewSlotV1,
    pub(super) disposition_slot: super::WorkPackageSpecReviewSlotV1,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageReviewSupportingUseV1 {
    pub(super) original_index: u64,
    pub(super) candidate_ref: WorkPackageSpecRef,
    pub(super) candidate_root: Sha256Digest,
    #[serde(flatten)]
    pub(super) binding: WorkPackageFindingBindingV1,
    pub(super) applicability_reason: ValidatedText,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum WorkPackageFindingDispositionV1 {
    Open {
        #[serde(flatten)]
        binding: WorkPackageFindingBindingV1,
    },
    Resolved {
        #[serde(flatten)]
        binding: WorkPackageFindingBindingV1,
        resolution_reason: ValidatedText,
        supporting_uses: Vec<WorkPackageReviewSupportingUseV1>,
    },
    NotApplicable {
        #[serde(flatten)]
        binding: WorkPackageFindingBindingV1,
        applicability_reason: ValidatedText,
    },
}
impl WorkPackageFindingDispositionV1 {
    pub fn binding(&self) -> &WorkPackageFindingBindingV1 {
        match self {
            Self::Open { binding }
            | Self::Resolved { binding, .. }
            | Self::NotApplicable { binding, .. } => binding,
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageReviewRequestV1 {
    pub(super) protocol: String,
    pub(super) schema_version: u64,
    pub(super) generation_id: GenerationId,
    pub(super) project_id: ProjectId,
    pub(super) operation_epoch: OperationEpoch,
    pub(super) operation_id: Sha256Digest,
    pub(super) route: WorkPackageReviewRouteV1,
    pub(super) workspace_binding_digest: Sha256Digest,
    pub(super) candidate_ref: WorkPackageSpecRef,
    pub(super) candidate_root: Sha256Digest,
    pub(super) participant_basis_root: Sha256Digest,
    pub(super) coverage_root: Sha256Digest,
    pub(super) packet_root: Sha256Digest,
    pub(super) slot: super::WorkPackageSpecReviewSlotV1,
    pub(super) reviewer_reference: DeclaredRef,
    pub(super) courier_reference: DeclaredRef,
    pub(super) expected_planning_root: Sha256Digest,
    pub(super) expected_work_package_root: Sha256Digest,
    pub(super) predecessor_batch_root: Sha256Digest,
    pub(super) verdict: keelume_model::ReviewVerdict,
    pub(super) summary: ValidatedText,
    pub(super) passed_obligations: Vec<WorkPackageReviewPassedObligationV1>,
    pub(super) findings: Vec<WorkPackageReviewFindingDraftV1>,
    pub(super) predecessor_dispositions: Vec<WorkPackageFindingDispositionV1>,
    pub(super) supporting_originals: Vec<WorkPackageReviewOriginalV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) review_strategy: Option<WorkPackageReviewStrategyV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) previous_result_root: Option<Sha256Digest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) correction_reason: Option<ValidatedText>,
}
impl WorkPackageReviewRequestV1 {
    pub fn generation_id(&self) -> &GenerationId {
        &self.generation_id
    }
    pub fn project_id(&self) -> &ProjectId {
        &self.project_id
    }
    pub fn operation_epoch(&self) -> OperationEpoch {
        self.operation_epoch
    }
    pub fn operation_key(&self) -> keelume_model::event::OperationKey {
        keelume_model::event::OperationKey {
            generation_id: self.generation_id.clone(),
            operation_epoch: self.operation_epoch,
            operation_id: self.operation_id.clone(),
        }
    }
    pub fn operation_id(&self) -> &Sha256Digest {
        &self.operation_id
    }
    pub fn route(&self) -> WorkPackageReviewRouteV1 {
        self.route
    }
    pub fn candidate_ref(&self) -> &WorkPackageSpecRef {
        &self.candidate_ref
    }
    pub fn courier_reference(&self) -> &DeclaredRef {
        &self.courier_reference
    }
    pub fn supporting_originals(&self) -> &[WorkPackageReviewOriginalV1] {
        &self.supporting_originals
    }
    pub fn expected_planning_root(&self) -> &Sha256Digest {
        &self.expected_planning_root
    }
    pub fn expected_work_package_root(&self) -> &Sha256Digest {
        &self.expected_work_package_root
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageReviewObligationV1 {
    pub(super) key: serde_json::Value,
    pub(super) basis: serde_json::Value,
    pub(super) obligation_root: Sha256Digest,
}
#[derive(Clone, Debug)]
pub struct WorkPackageReviewPacketV1 {
    pub(super) candidate_ref: WorkPackageSpecRef,
    pub(super) candidate_root: Sha256Digest,
    pub(super) participant_basis_root: Sha256Digest,
    pub(super) coverage_root: Sha256Digest,
    pub(super) slot: super::WorkPackageSpecReviewSlotV1,
    pub(super) obligations: Vec<WorkPackageReviewObligationV1>,
    pub(super) evolution: Option<WorkPackageReviewEvolutionPacketV1>,
    pub(super) packet_root: Sha256Digest,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RecordedWorkPackageFindingV1 {
    pub(super) source_candidate_ref: WorkPackageSpecRef,
    pub(super) source_candidate_root: Sha256Digest,
    pub(super) source_operation_epoch: OperationEpoch,
    pub(super) source_operation_id: Sha256Digest,
    pub(super) source_packet_root: Sha256Digest,
    pub(super) reviewer_reference: DeclaredRef,
    pub(super) source_slot: super::WorkPackageSpecReviewSlotV1,
    pub(super) obligation_key: serde_json::Value,
    pub(super) obligation_root: Sha256Digest,
    pub(super) severity: keelume_model::FindingSeverity,
    pub(super) summary: ValidatedText,
    pub(super) required_risk_flags: Vec<super::WorkPackageSpecRiskFlagV1>,
    pub(super) finding_root: Sha256Digest,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageReviewOpenFindingV1 {
    pub(super) finding: RecordedWorkPackageFindingV1,
    pub(super) disposition_slot: super::WorkPackageSpecReviewSlotV1,
}
impl WorkPackageReviewOpenFindingV1 {
    pub(super) fn binding(&self) -> WorkPackageFindingBindingV1 {
        WorkPackageFindingBindingV1 {
            finding_root: self.finding.finding_root.clone(),
            obligation_key: self.finding.obligation_key.clone(),
            source_slot: self.finding.source_slot,
            disposition_slot: self.disposition_slot,
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageReviewResultV1 {
    pub(super) open_findings: Vec<WorkPackageReviewOpenFindingV1>,
    pub(super) result_root: Sha256Digest,
}

/// The original was acquired and checked during this review's admission. Its
/// descriptor remains readable; retaining a conclusion does not retain bytes or
/// authorize their later absence to be interpreted as a new successful check.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageReviewSupportConclusionV2 {
    pub(super) source: WorkPackageReviewOriginalSourceV1,
    pub(super) encoding: String,
    pub(super) byte_length: u64,
    pub(super) content_digest: Sha256Digest,
}

impl WorkPackageReviewSupportConclusionV2 {
    pub fn byte_length(&self) -> u64 {
        self.byte_length
    }
    pub fn content_digest(&self) -> &Sha256Digest {
        &self.content_digest
    }
}

/// Facts needed after complete review admission, not another request format.
/// A sequence/operation coordinate can locate the first committed result
/// without putting that event's digest or receipt inside its own state root.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageReviewConclusionV2 {
    pub(super) operation_epoch: OperationEpoch,
    pub(super) operation_id: Sha256Digest,
    pub(super) sequence: u64,
    pub(super) route: WorkPackageReviewRouteV1,
    pub(super) request_fingerprint: Sha256Digest,
    pub(super) candidate_ref: WorkPackageSpecRef,
    pub(super) candidate_root: Sha256Digest,
    pub(super) participant_basis_root: Sha256Digest,
    pub(super) coverage_root: Sha256Digest,
    pub(super) packet_root: Sha256Digest,
    pub(super) slot: super::WorkPackageSpecReviewSlotV1,
    pub(super) reviewer_reference: DeclaredRef,
    pub(super) courier_reference: DeclaredRef,
    pub(super) predecessor_batch_root: Sha256Digest,
    pub(super) verdict: keelume_model::ReviewVerdict,
    pub(super) summary: ValidatedText,
    pub(super) passed_obligations: Vec<WorkPackageReviewPassedObligationV1>,
    pub(super) predecessor_dispositions: Vec<WorkPackageFindingDispositionV1>,
    pub(super) supporting_originals: Vec<WorkPackageReviewSupportConclusionV2>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) review_strategy: Option<WorkPackageReviewStrategyV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) previous_result_root: Option<Sha256Digest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) correction_reason: Option<ValidatedText>,
}

impl WorkPackageReviewConclusionV2 {
    pub(super) fn from_admitted(
        request: &WorkPackageReviewRequestV1,
        observation: &WorkPackageAdmissionObservationV1,
    ) -> Result<Self, super::WorkPackageSpecErrorV1> {
        let sequence = observation.prefix_sequence.checked_add(1).ok_or_else(|| {
            super::WorkPackageSpecErrorV1::live(
                super::WorkPackageSpecErrorCodeV1::InvalidEvent,
                "WorkPackage review sequence overflow",
            )
        })?;
        Ok(Self {
            operation_epoch: request.operation_epoch,
            operation_id: request.operation_id.clone(),
            sequence,
            route: request.route,
            request_fingerprint: request.request_digest()?,
            candidate_ref: request.candidate_ref.clone(),
            candidate_root: request.candidate_root.clone(),
            participant_basis_root: request.participant_basis_root.clone(),
            coverage_root: request.coverage_root.clone(),
            packet_root: request.packet_root.clone(),
            slot: request.slot,
            reviewer_reference: request.reviewer_reference.clone(),
            courier_reference: request.courier_reference.clone(),
            predecessor_batch_root: request.predecessor_batch_root.clone(),
            verdict: request.verdict,
            summary: request.summary.clone(),
            passed_obligations: request.passed_obligations.clone(),
            predecessor_dispositions: request.predecessor_dispositions.clone(),
            supporting_originals: request
                .supporting_originals
                .iter()
                .map(|original| WorkPackageReviewSupportConclusionV2 {
                    source: original.source.clone(),
                    encoding: original.encoding.clone(),
                    byte_length: original.byte_length,
                    content_digest: original.content_digest.clone(),
                })
                .collect(),
            review_strategy: request.review_strategy.clone(),
            previous_result_root: request.previous_result_root.clone(),
            correction_reason: request.correction_reason.clone(),
        })
    }

    pub fn operation_epoch(&self) -> OperationEpoch {
        self.operation_epoch
    }
    pub(super) fn operation_key(
        &self,
        generation: &GenerationId,
    ) -> keelume_model::event::OperationKey {
        keelume_model::event::OperationKey {
            generation_id: generation.clone(),
            operation_epoch: self.operation_epoch,
            operation_id: self.operation_id.clone(),
        }
    }
    pub fn operation_id(&self) -> &Sha256Digest {
        &self.operation_id
    }
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    pub fn request_fingerprint(&self) -> &Sha256Digest {
        &self.request_fingerprint
    }
    pub fn supporting_originals(&self) -> &[WorkPackageReviewSupportConclusionV2] {
        &self.supporting_originals
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageReviewRecordV1 {
    pub(super) conclusion: WorkPackageReviewConclusionV2,
    pub(super) result: WorkPackageReviewResultV1,
}
impl WorkPackageReviewRecordV1 {
    pub fn conclusion(&self) -> &WorkPackageReviewConclusionV2 {
        &self.conclusion
    }
    pub fn result(&self) -> &WorkPackageReviewResultV1 {
        &self.result
    }
}

#[derive(Clone, Debug)]
pub struct WorkPackageReviewPacketFactsV1 {
    pub(super) packet: WorkPackageReviewPacketV1,
    pub(super) predecessor_findings: Vec<WorkPackageReviewOpenFindingV1>,
    pub(super) predecessor_batch_root: Sha256Digest,
    pub(super) current_result: Option<WorkPackageReviewRecordV1>,
    pub(super) evolution: Option<serde_json::Value>,
}

/// A selected obligation identity, not a PASS or an expanded review basis.
#[derive(Debug)]
pub(super) struct WorkPackageReviewAssignedV2 {
    pub(super) key: serde_json::Value,
    pub(super) obligation_root: Sha256Digest,
}

/// One-shot request-independent facts from one exact WorkPackage owner state.
/// App consumes it at the same cut; writer admission acquires its own facts.
/// No serialization, full packet or caller-authored fields are exposed.
#[derive(Debug)]
pub struct WorkPackageReviewAdmissionFactsV2 {
    pub(super) generation_id: GenerationId,
    pub(super) project_id: ProjectId,
    pub(super) work_package_root: Sha256Digest,
    pub(super) candidate_ref: WorkPackageSpecRef,
    pub(super) candidate_root: Sha256Digest,
    pub(super) participant_basis_root: Sha256Digest,
    pub(super) coverage_root: Sha256Digest,
    pub(super) slot: super::WorkPackageSpecReviewSlotV1,
    pub(super) packet_root: Sha256Digest,
    pub(super) assigned: Vec<WorkPackageReviewAssignedV2>,
    pub(super) predecessor_findings: Vec<WorkPackageReviewOpenFindingV1>,
    pub(super) predecessor_batch_root: Sha256Digest,
    pub(super) current_result: Option<WorkPackageReviewRecordV1>,
}
impl WorkPackageReviewAdmissionFactsV2 {
    pub fn packet_root(&self) -> &Sha256Digest {
        &self.packet_root
    }
    pub fn candidate_root(&self) -> &Sha256Digest {
        &self.candidate_root
    }
    pub fn participant_basis_root(&self) -> &Sha256Digest {
        &self.participant_basis_root
    }
    pub fn coverage_root(&self) -> &Sha256Digest {
        &self.coverage_root
    }
    pub fn predecessor_batch_root(&self) -> &Sha256Digest {
        &self.predecessor_batch_root
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageReviewReadinessV1 {
    pub(super) work_package_spec_ref: WorkPackageSpecRef,
    pub(super) work_package_root: Sha256Digest,
    pub(super) planning_root: Sha256Digest,
    pub(super) state: keelume_model::DeclarationState,
    pub(super) current_revision: bool,
    pub(super) current_selection: bool,
    pub(super) missing_required_review_slots: Vec<super::WorkPackageSpecReviewSlotV1>,
    pub(super) unsatisfied_slots: Vec<super::WorkPackageSpecReviewSlotV1>,
    pub(super) open_findings: Vec<WorkPackageReviewOpenFindingV1>,
    pub(super) finding_batch_root: Sha256Digest,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) evolution: Option<serde_json::Value>,
    pub(super) ready: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkPackageDecisionTransportV1 {
    Direct,
    Relayed,
}

/// Complete declared human original, not authenticated host identity.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageHumanDecisionV1 {
    pub(super) decision_id: Sha256Digest,
    pub(super) actor_reference: DeclaredRef,
    pub(super) subject_root: Sha256Digest,
    pub(super) statement: ValidatedText,
    pub(super) source_reference: ValidatedText,
    pub(super) original_text: String,
    pub(super) permitted_couriers: Option<Vec<DeclaredRef>>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageDecisionGrantV1 {
    pub(super) grant_id: Sha256Digest,
    pub(super) issuer_reference: DeclaredRef,
    pub(super) delegate_reference: DeclaredRef,
    pub(super) project_id: ProjectId,
    pub(super) plan_ref: PlanRef,
    pub(super) work_package_id: WorkPackageId,
    pub(super) allowed_operations: Vec<WorkPackageDecisionPurposeV1>,
    pub(super) maximum_revision: Option<keelume_model::Revision>,
    pub(super) not_before_unix_ms: Option<u64>,
    pub(super) expires_at_unix_ms: Option<u64>,
    pub(super) permitted_couriers: Option<Vec<DeclaredRef>>,
    pub(super) statement: ValidatedText,
    pub(super) source_reference: ValidatedText,
    pub(super) original_text: String,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkPackageDecisionGrantSourceV1 {
    Inline {
        grant: WorkPackageDecisionGrantV1,
    },
    Recorded {
        operation_epoch: OperationEpoch,
        operation_id: Sha256Digest,
        grant_root: Sha256Digest,
    },
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "authority", rename_all = "snake_case")]
pub enum DeclaredWorkPackageDecisionV1 {
    Human {
        transport: WorkPackageDecisionTransportV1,
        original: WorkPackageHumanDecisionV1,
    },
    Delegated {
        transport: WorkPackageDecisionTransportV1,
        decision_id: Sha256Digest,
        decision_maker_reference: DeclaredRef,
        subject_root: Sha256Digest,
        statement: ValidatedText,
        source_reference: ValidatedText,
        original_text: String,
        grant: WorkPackageDecisionGrantSourceV1,
    },
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageGrantRevocationV1 {
    pub(super) grant_root: Sha256Digest,
    pub(super) effective_at_unix_ms: u64,
    pub(super) original: WorkPackageHumanDecisionV1,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageApprovalV1 {
    pub(super) reviewed_frozen_ref: WorkPackageSpecRef,
    pub(super) reviewed_candidate_root: Sha256Digest,
    pub(super) reviewed_participant_basis_root: Sha256Digest,
    pub(super) reviewed_coverage_root: Sha256Digest,
    pub(super) finding_batch_root: Sha256Digest,
    pub(super) decision: DeclaredWorkPackageDecisionV1,
    pub(super) observed_revocations: Vec<WorkPackageGrantRevocationV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) evolution_basis: Option<WorkPackageApprovalEvolutionV1>,
}
/// Derived from this exact WorkPackage prefix, never decoded as approval authority.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageApprovalDecisionV1 {
    pub(super) reviewed_frozen_ref: WorkPackageSpecRef,
    pub(super) decision_subject_root: Sha256Digest,
    pub(super) review_result_roots: Vec<Sha256Digest>,
    pub(super) finding_batch_root: Sha256Digest,
    pub(super) resolved_grant: Option<WorkPackageDecisionGrantV1>,
}
impl WorkPackageReviewReadinessV1 {
    pub fn ready(&self) -> bool {
        self.ready
    }
    pub fn current_revision(&self) -> bool {
        self.current_revision
    }
    pub fn current_selection(&self) -> bool {
        self.current_selection
    }
}

/// Candidate-time correspondence. Approval cannot introduce an unreviewed
/// equivalence, and an author assertion never authorizes frontier maintenance.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageEvolutionRequestV1 {
    pub(super) baseline_approved: Option<WorkPackageSpecRef>,
    pub(super) equivalences: Vec<WorkPackageCommitmentEquivalenceV1>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageCommitmentEquivalenceV1 {
    pub(super) before_sources: Vec<Sha256Digest>,
    pub(super) after_sources: Vec<Sha256Digest>,
    pub(super) reason: ValidatedText,
}
#[derive(Clone, Debug)]
pub struct WorkPackageCommitmentSourceV1 {
    pub(super) id: Sha256Digest,
    pub(super) key: serde_json::Value,
    pub(super) content: super::live_basis::WorkPackageBehaviorBasisV1,
    pub(super) relevant: bool,
    pub(super) review_keys: Vec<serde_json::Value>,
}
#[derive(Clone, Debug)]
pub struct WorkPackageCommitmentDeltaV1 {
    pub(super) before_sources: Vec<WorkPackageCommitmentSourceV1>,
    pub(super) after_sources: Vec<WorkPackageCommitmentSourceV1>,
    pub(super) changed_before: Vec<Sha256Digest>,
    pub(super) changed_after: Vec<Sha256Digest>,
    pub(super) root: Sha256Digest,
}
/// Complete old/new interaction inputs and their actual dependent assignments.
/// Equal guarantee values permit a reviewer to judge "local"; they do not
/// themselves establish that judgment.
#[derive(Clone, Debug)]
pub struct WorkPackageInteractionImpactV1 {
    pub(super) interaction_id: keelume_model::SemanticInteractionId,
    pub(super) before: Option<super::live_policy::WorkPackageInteractionBasisV1>,
    pub(super) after: Option<super::live_policy::WorkPackageInteractionBasisV1>,
    pub(super) guarantee_equal: bool,
    pub(super) dependent_keys: Vec<serde_json::Value>,
    pub(super) impact_root: Sha256Digest,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkPackageInteractionJudgmentV1 {
    Local,
    Common,
    Unknown,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageInteractionDispositionV1 {
    pub(super) impact_root: Sha256Digest,
    pub(super) judgment: WorkPackageInteractionJudgmentV1,
    pub(super) reason: ValidatedText,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkPackageReviewModeV1 {
    Full,
    Delta,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageReviewStrategyV1 {
    pub(super) mode: WorkPackageReviewModeV1,
    pub(super) interaction_dispositions: Vec<WorkPackageInteractionDispositionV1>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub enum WorkPackageSatisfactionSourceV2 {
    Historical {
        source_event: EventReceipt,
    },
    Current {
        source_coordinate: WorkPackageCurrentCoordinateV2,
    },
}
/// A coordinate locates an original event; it is not a fabricated receipt.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageCurrentCoordinateV2 {
    pub(super) operation_epoch: OperationEpoch,
    pub(super) operation_id: Sha256Digest,
    pub(super) sequence: u64,
}
impl WorkPackageCurrentCoordinateV2 {
    /// Structurally checked event locator only, not a receipt or qualification.
    /// The consuming owner must resolve the original through its retained facts
    /// or a checked original event; a coordinate alone establishes no authority.
    pub fn from_parts(
        operation_epoch: OperationEpoch,
        operation_id: Sha256Digest,
        sequence: u64,
    ) -> Result<Self, super::WorkPackageSpecErrorV1> {
        super::live_codec::coordinate(&serde_json::json!({
            "operation_epoch": operation_epoch,
            "operation_id": operation_id,
            "sequence": sequence
        }))
    }

    /// Strict locator decoding, with the same rules as retained coordinates.
    /// Decoding does not establish that the event exists or grants authority.
    pub fn from_json(input: &[u8]) -> Result<Self, super::WorkPackageSpecErrorV1> {
        let value = keelume_model::canonical::parse_json_strict(input).map_err(|error| {
            super::WorkPackageSpecErrorV1::live(
                super::WorkPackageSpecErrorCodeV1::InvalidRequest,
                error.to_string(),
            )
        })?;
        super::live_codec::coordinate(&value)
    }

    pub fn operation_epoch(&self) -> OperationEpoch {
        self.operation_epoch
    }
    pub fn operation_key(&self, generation: &GenerationId) -> keelume_model::event::OperationKey {
        keelume_model::event::OperationKey {
            generation_id: generation.clone(),
            operation_epoch: self.operation_epoch,
            operation_id: self.operation_id.clone(),
        }
    }
    pub(super) fn matches_public_operation(
        &self,
        generation: &GenerationId,
        payload: &keelume_model::current::CurrentEventPayload,
    ) -> bool {
        matches!(&payload.operation_address, keelume_model::event::OperationAddress::Public(key)
            if key == &self.operation_key(generation))
    }
    pub fn operation_id(&self) -> &Sha256Digest {
        &self.operation_id
    }
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageLiveSatisfactionV1 {
    pub(super) obligation_key: serde_json::Value,
    pub(super) obligation_root: Sha256Digest,
    pub(super) slot: super::WorkPackageSpecReviewSlotV1,
    pub(super) reviewer_reference: DeclaredRef,
    pub(super) source_candidate_ref: WorkPackageSpecRef,
    pub(super) source_candidate_root: Sha256Digest,
    pub(super) source_packet_root: Sha256Digest,
    pub(super) source_result_root: Sha256Digest,
    #[serde(flatten)]
    pub(super) source: WorkPackageSatisfactionSourceV2,
    pub(super) mode: super::WorkPackageSpecSatisfactionModeV1,
    pub(super) required_interaction_judgments: Vec<Sha256Digest>,
}
#[derive(Clone, Debug)]
pub struct WorkPackageEvolutionV1 {
    pub(super) previous_frozen: WorkPackageSpecRef,
    pub(super) lineage: serde_json::Value,
    pub(super) lineage_root: Sha256Digest,
    pub(super) commitment_delta: WorkPackageCommitmentDeltaV1,
    pub(super) interactions: Vec<WorkPackageInteractionImpactV1>,
    pub(super) carried: Vec<WorkPackageLiveSatisfactionV1>,
}
#[derive(Clone, Debug)]
pub struct WorkPackageReviewEvolutionPacketV1 {
    pub(super) lineage: serde_json::Value,
    pub(super) commitment_delta: WorkPackageCommitmentDeltaV1,
    pub(super) correspondence: WorkPackageEvolutionRequestV1,
    pub(super) lineage_root: Sha256Digest,
    pub(super) commitment_delta_root: Sha256Digest,
    pub(super) required_fresh: Vec<serde_json::Value>,
    pub(super) potential_carried: Vec<WorkPackageLiveSatisfactionV1>,
    pub(super) interactions: Vec<WorkPackageInteractionImpactV1>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkPackageCommitmentRelationV1 {
    Equivalent,
    Change,
    Remove,
    Add,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageCommitmentDispositionV1 {
    pub(super) before_sources: Vec<Sha256Digest>,
    pub(super) after_sources: Vec<Sha256Digest>,
    pub(super) relation: WorkPackageCommitmentRelationV1,
    pub(super) reason: ValidatedText,
    pub(super) human_decision: Option<WorkPackageHumanDecisionV1>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageApprovalEvolutionV1 {
    pub(super) lineage_root: Sha256Digest,
    pub(super) commitment_delta_root: Sha256Digest,
    pub(super) satisfaction_root: Sha256Digest,
    pub(super) commitment_dispositions: Vec<WorkPackageCommitmentDispositionV1>,
}

/// Finite decision purposes, deliberately distinct from a mutation route.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum WorkPackageDecisionPurposeV1 {
    #[serde(rename = "work_package_approve")]
    Approve,
    #[serde(rename = "work_package_frozen_plan_rebase")]
    FrozenPlanRebase,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageBaselineChangeBindingsV1 {
    pub(super) source_frozen_ref: WorkPackageSpecRef,
    pub(super) source_candidate_root: Sha256Digest,
    pub(super) source_plan_ref: PlanRef,
    pub(super) source_context_root: Sha256Digest,
    pub(super) target_plan_ref: PlanRef,
    pub(super) target_context_root: Sha256Digest,
    pub(super) source_selection_event_digest: Sha256Digest,
    pub(super) target_selection_event_digest: Sha256Digest,
    pub(super) selection_lineage_root: Sha256Digest,
    pub(super) target_candidate_root: Sha256Digest,
    pub(super) source_participant_basis_root: Sha256Digest,
    pub(super) target_participant_basis_root: Sha256Digest,
    pub(super) finding_batch_root: Sha256Digest,
    pub(super) responsibility_comparison_root: Sha256Digest,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageBaselineChangeV1 {
    pub(super) bindings: WorkPackageBaselineChangeBindingsV1,
    pub(super) decision: DeclaredWorkPackageDecisionV1,
    pub(super) observed_revocations: Vec<WorkPackageGrantRevocationV1>,
}
/// Checked at the original transaction cut; separate from approval authority.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageBaselineChangeDecisionV1 {
    pub(super) bindings: WorkPackageBaselineChangeBindingsV1,
    pub(super) decision_subject_root: Sha256Digest,
    pub(super) resolved_grant: Option<WorkPackageDecisionGrantV1>,
}
/// Same-cut read result, never a durable qualification store or write permit.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct WorkPackageCurrentApplicabilityV1 {
    pub(super) facts: serde_json::Value,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkPackageQualificationKindV1 {
    DirectApproved,
    CarriedUnchanged,
}

/// Same-cut WorkPackage qualification, constructed only by the WorkPackage owner.
/// It is not dependency readiness, Attempt admission or a write permit.
/// The exact source proof is separate from the target selection occurrence.
#[derive(Clone, Debug)]
pub struct WorkPackageQualifiedApprovalV1 {
    pub(super) project_id: ProjectId,
    pub(super) generation_id: GenerationId,
    pub(super) planning_root: Sha256Digest,
    pub(super) work_package_root: Sha256Digest,
    pub(super) selected_plan: PlanRef,
    pub(super) selection_coordinate: WorkPackageCurrentCoordinateV2,
    pub(super) selection_occurrence_root: Sha256Digest,
    pub(super) in_selected_frontier: bool,
    pub(super) kind: WorkPackageQualificationKindV1,
    pub(super) proof: WorkPackageDirectApprovalV2,
    pub(super) selected_plan_facts: Arc<super::live_plan_facts::WorkPackagePlanFactsV2>,
    pub(super) qualification_root: Sha256Digest,
    pub(super) provenance: CanonicalPayload,
}

impl WorkPackageQualifiedApprovalV1 {
    pub fn project_id(&self) -> &ProjectId {
        &self.project_id
    }
    pub fn generation_id(&self) -> &GenerationId {
        &self.generation_id
    }
    pub fn planning_root(&self) -> &Sha256Digest {
        &self.planning_root
    }
    pub fn work_package_root(&self) -> &Sha256Digest {
        &self.work_package_root
    }
    pub fn approved_ref(&self) -> &WorkPackageSpecRef {
        &self.proof.approved_ref
    }
    pub fn artifact_reference(&self) -> &ArtifactRef {
        &self.proof.artifact
    }
    pub fn approval_coordinate(&self) -> &WorkPackageCurrentCoordinateV2 {
        &self.proof.coordinate
    }
    pub fn origin_plan_ref(&self) -> &PlanRef {
        &self.proof.plan_ref
    }
    pub fn selected_plan_ref(&self) -> &PlanRef {
        &self.selected_plan
    }
    pub fn selection_coordinate(&self) -> &WorkPackageCurrentCoordinateV2 {
        &self.selection_coordinate
    }
    pub fn selection_occurrence_root(&self) -> &Sha256Digest {
        &self.selection_occurrence_root
    }
    pub fn in_selected_frontier(&self) -> bool {
        self.in_selected_frontier
    }
    pub fn kind(&self) -> WorkPackageQualificationKindV1 {
        self.kind
    }
    pub fn qualification_root(&self) -> &Sha256Digest {
        &self.qualification_root
    }

    /// Original qualification facts for a checked Start/binding.
    /// Reading these bytes later does not restore current qualification.
    pub fn start_provenance(&self) -> &CanonicalPayload {
        &self.provenance
    }
}

/// Acquisition-local original dependency plan, not a current qualification.
#[derive(Debug)]
pub struct WorkPackageApprovalOriginalReadSetV1<'a> {
    pub(super) event: &'a keelume_model::event::StoredEvent,
    pub(super) payload: keelume_model::current::CurrentEventPayload,
    pub(super) metadata: WorkPackageCurrentMetadataV2,
    pub(super) provenance: CanonicalPayload,
    pub(super) work_package_root: Sha256Digest,
    pub(super) source_cut: u64,
    pub(super) lineage: Vec<WorkPackageApprovalLineageOriginalV1>,
}

#[derive(Clone, Copy, Debug)]
pub(super) enum WorkPackageApprovalLineageRoleV1 {
    BaselineApproved,
    PreviousFrozen,
}

#[derive(Debug)]
pub(super) struct WorkPackageApprovalLineageOriginalV1 {
    pub(super) role: WorkPackageApprovalLineageRoleV1,
    pub(super) reference: WorkPackageSpecRef,
    pub(super) candidate_root: Sha256Digest,
    pub(super) coordinate: WorkPackageCurrentCoordinateV2,
}

impl WorkPackageApprovalOriginalReadSetV1<'_> {
    pub fn artifact_reference(&self) -> &ArtifactRef {
        &self.metadata.artifact
    }

    pub fn lineage_coordinates(&self) -> impl Iterator<Item = &WorkPackageCurrentCoordinateV2> {
        self.lineage.iter().map(|source| &source.coordinate)
    }
}

/// Exact, deduplicated Plan inputs for one original WorkPackage record.
#[derive(Debug)]
pub struct WorkPackageApprovalOriginalPlanInputsV1<'a> {
    pub(super) read_set: WorkPackageApprovalOriginalReadSetV1<'a>,
    pub(super) plan_dependencies: Vec<(PlanRef, Sha256Digest)>,
}

impl WorkPackageApprovalOriginalPlanInputsV1<'_> {
    pub fn plan_references(&self) -> impl Iterator<Item = &PlanRef> {
        self.plan_dependencies
            .iter()
            .map(|(reference, _)| reference)
    }
}

/// Same-cut selection backed by WorkPackage-owned committed original facts.
/// Only the owner constructs it. Resolution consumes that owner's complete
/// WorkPackage and Plan facts, without requiring retired presentation artifacts.
#[derive(Debug)]
pub struct WorkPackageApprovalOriginalFactsReadV1 {
    pub(super) original: Arc<super::live_replay::WorkPackageOriginalCandidateFactsV1>,
    pub(super) provenance: CanonicalPayload,
    pub(super) work_package_root: Sha256Digest,
    pub(super) source_cut: u64,
    pub(super) plan_dependencies: Vec<(PlanRef, Sha256Digest)>,
}

/// Complete retained approval semantics. This view is construction-closed and
/// makes no claim that the historical raw artifact was read in this acquisition.
#[derive(Debug)]
pub struct WorkPackageApprovalOriginalRecordV1 {
    pub(super) original: Arc<super::live_replay::WorkPackageOriginalCandidateFactsV1>,
    pub(super) candidate: WorkPackageSpecRevision,
    pub(super) markdown_body: String,
}

/// A checked original approval, not current readiness or an Attempt permit.
#[derive(Debug)]
pub struct WorkPackageResolvedApprovalOriginalV1 {
    pub(super) record: WorkPackageApprovalOriginalRecordV1,
    pub(super) approval_receipt: EventReceipt,
    pub(super) provenance: CanonicalPayload,
    pub(super) source_cut: u64,
    pub(super) verification_bindings: super::context::WorkPackageOriginalVerificationBindingsV1,
}

impl WorkPackageResolvedApprovalOriginalV1 {
    pub fn record(&self) -> &WorkPackageApprovalOriginalRecordV1 {
        &self.record
    }

    pub fn approval_receipt(&self) -> &EventReceipt {
        &self.approval_receipt
    }

    pub fn provenance(&self) -> &CanonicalPayload {
        &self.provenance
    }
}

/// Borrowed verification authority from one qualified exact approval. This
/// contains no copied obligation list and grants no Attempt or Evidence rights.
#[derive(Debug)]
pub struct WorkPackageEvidenceObligationsV1<'a> {
    qualified: &'a WorkPackageQualifiedApprovalV1,
    original: &'a WorkPackageResolvedApprovalOriginalV1,
    binding_root: Sha256Digest,
}

impl WorkPackageQualifiedApprovalV1 {
    pub fn evidence_obligations<'a>(
        &'a self,
        original: &'a WorkPackageResolvedApprovalOriginalV1,
    ) -> Result<WorkPackageEvidenceObligationsV1<'a>, super::WorkPackageSpecErrorV1> {
        if !self.in_selected_frontier() {
            return Err(super::WorkPackageSpecErrorV1::live(
                super::WorkPackageSpecErrorCodeV1::ApprovalMismatch,
                "Evidence execution requires a WorkPackage in the selected frontier",
            ));
        }
        self.evidence_read_obligations(original)
    }

    /// Read-only obligations remain available after acceptance or frontier
    /// movement. This still checks the exact currently qualified original.
    pub fn evidence_read_obligations<'a>(
        &'a self,
        original: &'a WorkPackageResolvedApprovalOriginalV1,
    ) -> Result<WorkPackageEvidenceObligationsV1<'a>, super::WorkPackageSpecErrorV1> {
        let record = original.record();
        if record.candidate().state != keelume_model::DeclarationState::Approved
            || record.reference() != self.approved_ref()
            || record.artifact_reference() != self.artifact_reference()
            || record.coordinate() != self.approval_coordinate()
            || record.plan_ref() != self.origin_plan_ref()
            || original.provenance() != self.start_provenance()
            || original.approval_receipt().generation_id != *self.generation_id()
        {
            return Err(super::WorkPackageSpecErrorV1::live(
                super::WorkPackageSpecErrorCodeV1::ApprovalMismatch,
                "Evidence obligations require the exact qualified Approved original",
            ));
        }
        let binding_root = super::live_policy::digest(&serde_json::json!({
            "domain":"keelume.work_package.evidence-obligations.v1",
            "generation_id":self.generation_id(),"project_id":self.project_id(),
            "approved_ref":self.approved_ref(),"artifact":self.artifact_reference(),
            "approval_coordinate":self.approval_coordinate(),
            "qualification_root":self.qualification_root(),
            "selection_occurrence_root":self.selection_occurrence_root(),
            "candidate_content_root":record.candidate_content_root(),
            "coverage_root":record.coverage().root()
        }))?;
        Ok(WorkPackageEvidenceObligationsV1 {
            qualified: self,
            original,
            binding_root,
        })
    }
}

impl WorkPackageEvidenceObligationsV1<'_> {
    pub fn qualified(&self) -> &WorkPackageQualifiedApprovalV1 {
        self.qualified
    }
    pub fn original(&self) -> &WorkPackageResolvedApprovalOriginalV1 {
        self.original
    }
    pub fn binding_root(&self) -> &Sha256Digest {
        &self.binding_root
    }
    pub fn coverage_root(&self) -> &Sha256Digest {
        self.original.record().coverage().root()
    }
    pub fn definitions(&self) -> &[keelume_model::VerificationDefinition] {
        &self.original.record().candidate().verifications
    }
    pub fn acceptance(&self) -> &[keelume_model::AcceptanceCriterion] {
        &self.original.record().candidate().acceptance
    }
    pub fn behavior_contract(&self) -> Option<&keelume_model::WorkPackageBehaviorContractV1> {
        self.original
            .record()
            .candidate()
            .behavior_contract
            .as_ref()
    }
}

/// Acquisition-local relationship between complete, checked Approved originals.
/// This value is deliberately borrowed and has no wire format or persistent root.
#[derive(Debug)]
pub struct WorkPackageApprovedAncestryV1<'a> {
    pub(super) project_id: &'a ProjectId,
    pub(super) generation_id: &'a GenerationId,
    pub(super) work_package_root: &'a Sha256Digest,
    pub(super) before: &'a WorkPackageResolvedApprovalOriginalV1,
    pub(super) target: &'a WorkPackageResolvedApprovalOriginalV1,
}

fn same_resolved_approval_original(
    left: &WorkPackageResolvedApprovalOriginalV1,
    right: &WorkPackageResolvedApprovalOriginalV1,
) -> bool {
    left.record().metadata() == right.record().metadata()
        && left.record().candidate() == right.record().candidate()
        && left.record().markdown_body() == right.record().markdown_body()
        && left.record().candidate_content_root() == right.record().candidate_content_root()
        && left.approval_receipt() == right.approval_receipt()
        && left.provenance() == right.provenance()
        && left.verification_bindings == right.verification_bindings
}

impl WorkPackageApprovedAncestryV1<'_> {
    pub fn matches_originals(
        &self,
        before: &WorkPackageResolvedApprovalOriginalV1,
        target: &WorkPackageResolvedApprovalOriginalV1,
    ) -> bool {
        same_resolved_approval_original(self.before, before)
            && same_resolved_approval_original(self.target, target)
    }

    pub fn matches_qualified_target(
        &self,
        qualified: &WorkPackageQualifiedApprovalV1,
        target: &WorkPackageResolvedApprovalOriginalV1,
    ) -> bool {
        same_resolved_approval_original(self.target, target)
            && self.project_id == qualified.project_id()
            && self.generation_id == qualified.generation_id()
            && self.work_package_root == qualified.work_package_root()
            && target.record().reference() == qualified.approved_ref()
            && target.record().coordinate() == qualified.approval_coordinate()
            && target.record().artifact_reference() == qualified.artifact_reference()
            && target.record().plan_ref() == qualified.origin_plan_ref()
            && target.provenance() == qualified.start_provenance()
    }
}

/// Only WorkPackage constructs a complete successor; a basis by itself grants nothing.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkPackageApprovedSuccessorBasisV1 {
    CurrentApproval,
    MechanicalScopeOnly,
    DirectReviewedMethod {
        baseline_approved: WorkPackageSpecRef,
        reviewed_frozen_ref: WorkPackageSpecRef,
        lineage_root: Sha256Digest,
        commitment_delta_root: Sha256Digest,
        satisfaction_root: Sha256Digest,
        correspondence: WorkPackageEvolutionRequestV1,
        commitment_dispositions: Vec<WorkPackageCommitmentDispositionV1>,
    },
}

#[derive(Clone, Debug, Serialize)]
pub struct WorkPackageApprovedSuccessorV1 {
    pub(super) schema_version: u32,
    pub(super) basis: WorkPackageApprovedSuccessorBasisV1,
    pub(super) project_id: ProjectId,
    pub(super) generation_id: GenerationId,
    pub(super) work_package_root: Sha256Digest,
    pub(super) qualification_root: Sha256Digest,
    pub(super) selected_plan: PlanRef,
    pub(super) plan_facts_root: Sha256Digest,
    pub(super) before_ref: WorkPackageSpecRef,
    pub(super) before_coordinate: WorkPackageCurrentCoordinateV2,
    pub(super) before_candidate_root: Sha256Digest,
    pub(super) target_ref: WorkPackageSpecRef,
    pub(super) target_coordinate: WorkPackageCurrentCoordinateV2,
    pub(super) target_candidate_root: Sha256Digest,
    pub(super) approved_lineage: Vec<WorkPackageCurrentCoordinateV2>,
}

impl WorkPackageApprovedSuccessorV1 {
    pub fn basis(&self) -> &WorkPackageApprovedSuccessorBasisV1 {
        &self.basis
    }
    pub fn before_ref(&self) -> &WorkPackageSpecRef {
        &self.before_ref
    }
    pub fn target_ref(&self) -> &WorkPackageSpecRef {
        &self.target_ref
    }
    pub fn qualification_root(&self) -> &Sha256Digest {
        &self.qualification_root
    }
    pub fn work_package_root(&self) -> &Sha256Digest {
        &self.work_package_root
    }
    pub fn matches_originals(
        &self,
        before: &WorkPackageResolvedApprovalOriginalV1,
        target: &WorkPackageResolvedApprovalOriginalV1,
        qualified: &WorkPackageQualifiedApprovalV1,
    ) -> bool {
        self.schema_version == self.basis_version()
            && self.project_id == *qualified.project_id()
            && self.generation_id == *qualified.generation_id()
            && self.work_package_root == *qualified.work_package_root()
            && self.qualification_root == *qualified.qualification_root()
            && self.selected_plan == *qualified.selected_plan_ref()
            && self.before_ref == *before.record().reference()
            && self.before_coordinate == *before.record().coordinate()
            && &self.before_candidate_root == before.record().candidate_content_root()
            && self.target_ref == *target.record().reference()
            && self.target_coordinate == *target.record().coordinate()
            && &self.target_candidate_root == target.record().candidate_content_root()
            && target.record().reference() == qualified.approved_ref()
            && target.record().artifact_reference() == qualified.artifact_reference()
            && target.provenance() == qualified.start_provenance()
    }
    pub(super) fn basis_version(&self) -> u32 {
        if matches!(
            self.basis,
            WorkPackageApprovedSuccessorBasisV1::CurrentApproval
        ) {
            2
        } else {
            1
        }
    }
    pub fn root(&self) -> Result<Sha256Digest, super::WorkPackageSpecErrorV1> {
        super::live_policy::digest(&serde_json::json!({
            "domain":if self.basis_version()==2 {"keelume.work_package.current-approved-save.v2"} else {"keelume.work_package.approved-successor.v1"}, "conclusion":self
        }))
    }
}

/// Selectors and a checked C conclusion; complete originals stay with WorkPackage.
/// Restoring this value does not restore current qualification.
#[derive(Clone, Debug)]
pub struct WorkPackageApprovedSuccessorOriginalsV1 {
    pub(super) payload: CanonicalPayload,
    pub(super) source_cut: u64,
    pub(super) planning_root: Sha256Digest,
    pub(super) successor: WorkPackageApprovedSuccessorV1,
    pub(super) successor_root: Sha256Digest,
}

impl WorkPackageApprovedSuccessorOriginalsV1 {
    pub fn to_payload(&self) -> &CanonicalPayload {
        &self.payload
    }
    pub fn source_cut(&self) -> u64 {
        self.source_cut
    }
    pub fn planning_root(&self) -> &Sha256Digest {
        &self.planning_root
    }
    pub fn work_package_root(&self) -> &Sha256Digest {
        self.successor.work_package_root()
    }
    pub fn before_ref(&self) -> &WorkPackageSpecRef {
        self.successor.before_ref()
    }
    pub fn target_ref(&self) -> &WorkPackageSpecRef {
        self.successor.target_ref()
    }
    pub fn successor_root(&self) -> &Sha256Digest {
        &self.successor_root
    }
    pub fn matches_originals(
        &self,
        before: &WorkPackageResolvedApprovalOriginalV1,
        target: &WorkPackageResolvedApprovalOriginalV1,
        qualified: &WorkPackageQualifiedApprovalV1,
        successor: &WorkPackageApprovedSuccessorV1,
    ) -> bool {
        self.successor.matches_originals(before, target, qualified)
            && successor.root().ok().as_ref() == Some(&self.successor_root)
            && self.planning_root == *qualified.planning_root()
            && self.payload.as_value()["before"]["provenance"] == *before.provenance().as_value()
            && self.payload.as_value()["target"]["provenance"] == *target.provenance().as_value()
            && self.payload.as_value()["before"]["receipt"]
                == serde_json::json!(before.approval_receipt())
            && self.payload.as_value()["target"]["receipt"]
                == serde_json::json!(target.approval_receipt())
    }
}

/// Dependency locators only, never a decoded successor judgment.
#[derive(Debug)]
pub struct WorkPackageApprovedSuccessorOriginalsReadV1 {
    pub(super) payload: CanonicalPayload,
    pub(super) source_cut: u64,
    pub(super) before_provenance: CanonicalPayload,
    pub(super) target_provenance: CanonicalPayload,
    pub(super) before_coordinate: WorkPackageCurrentCoordinateV2,
    pub(super) target_coordinate: WorkPackageCurrentCoordinateV2,
}

impl WorkPackageApprovedSuccessorOriginalsReadV1 {
    pub fn source_cut(&self) -> u64 {
        self.source_cut
    }
    pub fn before_provenance(&self) -> &CanonicalPayload {
        &self.before_provenance
    }
    pub fn target_provenance(&self) -> &CanonicalPayload {
        &self.target_provenance
    }
    pub fn before_coordinate(&self) -> &WorkPackageCurrentCoordinateV2 {
        &self.before_coordinate
    }
    pub fn target_coordinate(&self) -> &WorkPackageCurrentCoordinateV2 {
        &self.target_coordinate
    }
}

/// WorkPackage-owned scope-only conclusion. It proves the complete endpoint comparison
/// and genuine Approved ancestry, not Attempt admission or ordinary write rights.
/// There is deliberately no decoder or caller-authored constructor.
#[derive(Clone, Debug, Serialize)]
pub struct WorkPackageScopeOnlySuccessorV1 {
    pub(super) project_id: ProjectId,
    pub(super) generation_id: GenerationId,
    pub(super) work_package_root: Sha256Digest,
    pub(super) qualification_root: Sha256Digest,
    pub(super) selected_plan: PlanRef,
    pub(super) plan_facts_root: Sha256Digest,
    pub(super) before_ref: WorkPackageSpecRef,
    pub(super) before_coordinate: WorkPackageCurrentCoordinateV2,
    pub(super) before_candidate_root: Sha256Digest,
    pub(super) target_ref: WorkPackageSpecRef,
    pub(super) target_coordinate: WorkPackageCurrentCoordinateV2,
    pub(super) target_candidate_root: Sha256Digest,
    pub(super) approved_lineage: Vec<WorkPackageCurrentCoordinateV2>,
}

impl WorkPackageScopeOnlySuccessorV1 {
    /// Bind a completed comparison to the exact originals consumed by Attempt.
    pub fn matches_originals(
        &self,
        before: &WorkPackageResolvedApprovalOriginalV1,
        target: &WorkPackageResolvedApprovalOriginalV1,
        qualified: &WorkPackageQualifiedApprovalV1,
    ) -> bool {
        self.project_id == *qualified.project_id()
            && self.generation_id == *qualified.generation_id()
            && self.work_package_root == *qualified.work_package_root()
            && self.qualification_root == *qualified.qualification_root()
            && self.selected_plan == *qualified.selected_plan_ref()
            && self.before_ref == *before.record().reference()
            && self.before_coordinate == *before.record().coordinate()
            && &self.before_candidate_root == before.record().candidate_content_root()
            && self.target_ref == *target.record().reference()
            && self.target_coordinate == *target.record().coordinate()
            && &self.target_candidate_root == target.record().candidate_content_root()
            && target.provenance() == qualified.start_provenance()
    }
    pub fn before_ref(&self) -> &WorkPackageSpecRef {
        &self.before_ref
    }
    pub fn target_ref(&self) -> &WorkPackageSpecRef {
        &self.target_ref
    }
    pub fn qualification_root(&self) -> &Sha256Digest {
        &self.qualification_root
    }
    pub fn work_package_root(&self) -> &Sha256Digest {
        &self.work_package_root
    }
    pub fn root(&self) -> Result<Sha256Digest, super::WorkPackageSpecErrorV1> {
        super::live_policy::digest(&serde_json::json!({
            "domain":"keelume.work_package.scope-only-successor.v1", "conclusion":self
        }))
    }
}

/// WorkPackage-checked historical Save authority. Its required originals remain in
/// the joined canonical closure, rather than being copied into Attempt state.
/// This value never restores current qualification or grants write authority.
#[derive(Clone, Debug)]
pub struct WorkPackageScopeOnlySuccessorOriginalsV1 {
    pub(super) payload: CanonicalPayload,
    pub(super) source_cut: u64,
    pub(super) planning_root: Sha256Digest,
    pub(super) successor: WorkPackageScopeOnlySuccessorV1,
    pub(super) successor_root: Sha256Digest,
}

impl WorkPackageScopeOnlySuccessorOriginalsV1 {
    pub fn to_payload(&self) -> &CanonicalPayload {
        &self.payload
    }
    pub fn source_cut(&self) -> u64 {
        self.source_cut
    }
    pub fn planning_root(&self) -> &Sha256Digest {
        &self.planning_root
    }
    pub fn work_package_root(&self) -> &Sha256Digest {
        &self.successor.work_package_root
    }
    pub fn before_ref(&self) -> &WorkPackageSpecRef {
        self.successor.before_ref()
    }
    pub fn target_ref(&self) -> &WorkPackageSpecRef {
        self.successor.target_ref()
    }
    pub fn successor_root(&self) -> &Sha256Digest {
        &self.successor_root
    }
    pub fn matches_originals(
        &self,
        before: &WorkPackageResolvedApprovalOriginalV1,
        target: &WorkPackageResolvedApprovalOriginalV1,
        qualified: &WorkPackageQualifiedApprovalV1,
        successor: &WorkPackageScopeOnlySuccessorV1,
    ) -> bool {
        self.successor.matches_originals(before, target, qualified)
            && successor.root().ok().as_ref() == Some(&self.successor_root)
            && self.planning_root == *qualified.planning_root()
            && self.payload.as_value()["before"]["provenance"] == *before.provenance().as_value()
            && self.payload.as_value()["target"]["provenance"] == *target.provenance().as_value()
            && self.payload.as_value()["before"]["receipt"]
                == serde_json::json!(before.approval_receipt())
            && self.payload.as_value()["target"]["receipt"]
                == serde_json::json!(target.approval_receipt())
    }
}

/// Parsed dependency locators only, not the checked historical proof.
#[derive(Debug)]
pub struct WorkPackageScopeOnlySuccessorOriginalsReadV1 {
    pub(super) payload: CanonicalPayload,
    pub(super) source_cut: u64,
    pub(super) before_provenance: CanonicalPayload,
    pub(super) target_provenance: CanonicalPayload,
    pub(super) before_coordinate: WorkPackageCurrentCoordinateV2,
    pub(super) target_coordinate: WorkPackageCurrentCoordinateV2,
}

impl WorkPackageScopeOnlySuccessorOriginalsReadV1 {
    pub fn source_cut(&self) -> u64 {
        self.source_cut
    }
    pub fn before_provenance(&self) -> &CanonicalPayload {
        &self.before_provenance
    }
    pub fn target_provenance(&self) -> &CanonicalPayload {
        &self.target_provenance
    }
    pub fn before_coordinate(&self) -> &WorkPackageCurrentCoordinateV2 {
        &self.before_coordinate
    }
    pub fn target_coordinate(&self) -> &WorkPackageCurrentCoordinateV2 {
        &self.target_coordinate
    }
}

/// Acquisition-local walk over named BaselineApproved originals. Every step
/// must precede the previous one; no history scan or latest-approved fallback.
#[derive(Debug)]
pub struct WorkPackageScopeOnlySuccessorReadV1 {
    pub(super) acquisition_root: Sha256Digest,
    pub(super) conclusion: WorkPackageScopeOnlySuccessorV1,
    pub(super) next: Option<WorkPackageApprovalLineageOriginalV1>,
    pub(super) source_cut: u64,
}

impl WorkPackageScopeOnlySuccessorReadV1 {
    pub fn next_coordinate(&self) -> Option<&WorkPackageCurrentCoordinateV2> {
        self.next.as_ref().map(|next| &next.coordinate)
    }
    pub fn finish(self) -> Result<WorkPackageScopeOnlySuccessorV1, super::WorkPackageSpecErrorV1> {
        if self.next.is_some()
            || self.conclusion.approved_lineage.last() != Some(&self.conclusion.before_coordinate)
        {
            return Err(super::WorkPackageSpecErrorV1::live(
                super::WorkPackageSpecErrorCodeV1::WorkPackageNotCurrent,
                "scope-only successor has not reached its original approval",
            ));
        }
        Ok(self.conclusion)
    }
}

/// Necessary WorkPackage metadata, not a retained candidate request. Candidate and
/// Markdown are owned by the one exact immutable artifact dependency.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct WorkPackageCurrentMetadataV2 {
    pub(super) artifact: ArtifactRef,
    pub(super) coordinate: WorkPackageCurrentCoordinateV2,
    pub(super) candidate_ref: WorkPackageSpecRef,
    pub(super) state: keelume_model::DeclarationState,
    pub(super) route: WorkPackageCandidateRouteV1,
    pub(super) previous: Option<WorkPackageSpecRef>,
    pub(super) request_fingerprint: Sha256Digest,
    pub(super) actor_reference: DeclaredRef,
    pub(super) author_reference: DeclaredRef,
    pub(super) workspace_binding_digest: Sha256Digest,
    pub(super) plan_ref: PlanRef,
    pub(super) selection_coordinate: WorkPackageCurrentCoordinateV2,
    pub(super) selection_occurrence_root: Sha256Digest,
    pub(super) selection_event_digest: Sha256Digest,
    pub(super) risk: WorkPackageSpecRiskDeclarationV1,
    pub(super) milestone_bindings: Vec<MilestoneVerificationBindingDraftV1>,
    pub(super) correspondence: Option<WorkPackageEvolutionRequestV1>,
    pub(super) approval: Option<WorkPackageApprovalDecisionV1>,
    pub(super) approval_declaration: Option<WorkPackageApprovalV1>,
    pub(super) baseline_change: Option<WorkPackageBaselineChangeDecisionV1>,
}

/// Original dependency closure stays with each unresolved Finding even when
/// its source candidate body is no longer a necessary current dependency.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct WorkPackageProjectedFindingV2 {
    pub(super) open: WorkPackageReviewOpenFindingV1,
    pub(super) original_interaction_dependents: Vec<serde_json::Value>,
}

#[derive(Clone, Debug)]
pub struct CurrentWorkPackageRecordV2 {
    pub(super) artifact: Arc<keelume_model::artifact::PublishedArtifact>,
    pub(super) metadata: WorkPackageCurrentMetadataV2,
    pub(super) participant_basis: crate::identity::DeclaredParticipantBasisV1,
    pub(super) coverage: WorkPackageCandidateCoverageV1,
    pub(super) sources: Vec<WorkPackageCommitmentSourceV1>,
    pub(super) plan_basis: super::live_applicability::WorkPackagePlanBasisV2,
    pub(super) evolution: Option<WorkPackageEvolutionV1>,
    pub(super) inherited_findings: Vec<WorkPackageProjectedFindingV2>,
    pub(super) reviews: Vec<WorkPackageReviewRecordV1>,
    pub(super) reviewer_occupancy: Vec<(super::WorkPackageSpecReviewSlotV1, DeclaredRef)>,
}
impl CurrentWorkPackageRecordV2 {
    pub fn candidate(&self) -> &WorkPackageSpecRevision {
        match &self.artifact.payload {
            keelume_model::declaration::DeclarationPayload::WorkPackageSpec(candidate) => candidate,
            _ => unreachable!("checked necessary current WorkPackage artifact"),
        }
    }
    pub fn reference(&self) -> &WorkPackageSpecRef {
        &self.metadata.candidate_ref
    }
    pub fn artifact(&self) -> &keelume_model::artifact::PublishedArtifact {
        &self.artifact
    }
    pub fn coordinate(&self) -> &WorkPackageCurrentCoordinateV2 {
        &self.metadata.coordinate
    }
    pub fn participant_basis(&self) -> &crate::identity::DeclaredParticipantBasisV1 {
        &self.participant_basis
    }
    pub fn candidate_content_root(&self) -> &Sha256Digest {
        self.participant_basis.content_root()
    }
    pub fn coverage(&self) -> &WorkPackageCandidateCoverageV1 {
        &self.coverage
    }
    pub fn plan_ref(&self) -> &PlanRef {
        &self.metadata.plan_ref
    }
    pub fn author_reference(&self) -> &DeclaredRef {
        &self.metadata.author_reference
    }
    pub fn selection_event_digest(&self) -> &Sha256Digest {
        &self.metadata.selection_event_digest
    }
    pub fn risk(&self) -> &WorkPackageSpecRiskDeclarationV1 {
        &self.metadata.risk
    }
    pub fn milestone_bindings(&self) -> &[MilestoneVerificationBindingDraftV1] {
        &self.metadata.milestone_bindings
    }
    pub fn correspondence(&self) -> Option<&WorkPackageEvolutionRequestV1> {
        self.metadata.correspondence.as_ref()
    }
    pub fn reviewed_frozen_ref(&self) -> Option<&WorkPackageSpecRef> {
        self.metadata
            .approval
            .as_ref()
            .map(|approval| &approval.reviewed_frozen_ref)
    }
    pub(super) fn content(&self) -> WorkPackageCandidateContentV2<'_> {
        WorkPackageCandidateContentV2 {
            candidate: self.candidate(),
            risk: &self.metadata.risk,
            milestone_bindings: &self.metadata.milestone_bindings,
            markdown_body: &self.artifact.markdown_body,
            evolution: self.metadata.correspondence.as_ref(),
        }
    }
    pub(super) fn current_review(
        &self,
        slot: super::WorkPackageSpecReviewSlotV1,
    ) -> Option<&WorkPackageReviewRecordV1> {
        self.reviews
            .iter()
            .find(|review| review.conclusion.slot == slot)
    }

    pub fn current_review_result_root(
        &self,
        slot: super::WorkPackageSpecReviewSlotV1,
    ) -> Option<&Sha256Digest> {
        self.current_review(slot)
            .map(|review| &review.result().result_root)
    }
}

/// Latest direct approval for one exact WorkPackage/Plan pair. It preserves proof
/// identity and the needed responsibility values, not the Approved body.
#[derive(Clone, Debug)]
pub(super) struct WorkPackageDirectApprovalV2 {
    pub(super) approved_ref: WorkPackageSpecRef,
    pub(super) artifact: ArtifactRef,
    pub(super) coordinate: WorkPackageCurrentCoordinateV2,
    pub(super) candidate_root: Sha256Digest,
    pub(super) participant_basis_root: Sha256Digest,
    pub(super) plan_ref: PlanRef,
    pub(super) selection_coordinate: WorkPackageCurrentCoordinateV2,
    pub(super) selection_occurrence_root: Sha256Digest,
    pub(super) selection_event_digest: Sha256Digest,
    pub(super) request_fingerprint: Sha256Digest,
    pub(super) approval: WorkPackageApprovalDecisionV1,
    pub(super) plan_basis: super::live_applicability::WorkPackagePlanBasisV2,
}

/// Only the most recent Approved WorkPackage is a cumulative evolution baseline.
/// Acquiring its original body is operation-specific once it leaves the head.
#[derive(Clone, Debug)]
pub struct CurrentWorkPackageApprovedV2 {
    pub(super) metadata: WorkPackageCurrentMetadataV2,
    pub(super) artifact: Option<Arc<keelume_model::artifact::PublishedArtifact>>,
    pub(super) participant_basis: crate::identity::DeclaredParticipantBasisV1,
    pub(super) sources: Vec<WorkPackageCommitmentSourceV1>,
    pub(super) plan_basis: super::live_applicability::WorkPackagePlanBasisV2,
}
impl CurrentWorkPackageApprovedV2 {
    pub fn reference(&self) -> &WorkPackageSpecRef {
        &self.metadata.candidate_ref
    }
    pub fn artifact_reference(&self) -> &ArtifactRef {
        &self.metadata.artifact
    }
    pub fn candidate(&self) -> Result<&WorkPackageSpecRevision, super::WorkPackageSpecErrorV1> {
        match &self.artifact()?.payload {
            keelume_model::declaration::DeclarationPayload::WorkPackageSpec(candidate) => {
                Ok(candidate)
            }
            _ => unreachable!("checked Approved WorkPackage source"),
        }
    }
    pub fn artifact(
        &self,
    ) -> Result<&keelume_model::artifact::PublishedArtifact, super::WorkPackageSpecErrorV1> {
        self.artifact.as_deref().ok_or_else(|| {
            super::WorkPackageSpecErrorV1::live(
                super::WorkPackageSpecErrorCodeV1::ArtifactMismatch,
                "the latest Approved WorkPackage body was not acquired for this exact operation",
            )
        })
    }
    pub(super) fn content(
        &self,
    ) -> Result<WorkPackageCandidateContentV2<'_>, super::WorkPackageSpecErrorV1> {
        Ok(WorkPackageCandidateContentV2 {
            candidate: self.candidate()?,
            risk: &self.metadata.risk,
            milestone_bindings: &self.metadata.milestone_bindings,
            markdown_body: &self.artifact()?.markdown_body,
            evolution: self.metadata.correspondence.as_ref(),
        })
    }
}

#[derive(Clone, Debug)]
pub(super) struct WorkPackageSelectionDecisionV2 {
    pub(super) work_package_id: WorkPackageId,
    pub(super) qualified: bool,
    pub(super) status: String,
    pub(super) proof: Option<WorkPackageDirectApprovalV2>,
    pub(super) comparison: Option<super::live_plan_comparison::WorkPackagePlanComparisonV3>,
}

/// The fixed selection cut never receives approvals that occur afterwards.
/// The public current view derives its later direct-approval overlay separately.
#[derive(Clone, Debug)]
pub(super) struct WorkPackageCurrentSelectionV2 {
    pub(super) coordinate: WorkPackageCurrentCoordinateV2,
    pub(super) occurrence_root: Sha256Digest,
    pub(super) selected_plan: PlanRef,
    pub(super) previous_selected_plan: Option<PlanRef>,
    pub(super) previous_occurrence_root: Option<Sha256Digest>,
    pub(super) target_work_package_ids: Vec<WorkPackageId>,
    pub(super) selected_frontier: Vec<WorkPackageId>,
    pub(super) decisions: Vec<WorkPackageSelectionDecisionV2>,
}

/// One owner state for WorkPackage candidate, review, evolution and applicability.
/// There is no retained operation history and no shadow legacy replay.
#[derive(Clone, Debug)]
pub struct WorkPackageCurrentV2 {
    pub(super) project: Project,
    pub(super) generation_id: GenerationId,
    pub(super) plan_facts: super::live_plan_facts::WorkPackagePlanFactsTableV4,
    pub(super) work_packages: std::collections::BTreeMap<
        WorkPackageId,
        Arc<super::live_replay::WorkPackageCurrentTrackV2>,
    >,
    pub(super) selection: Option<WorkPackageCurrentSelectionV2>,
    pub(super) decision_authority: super::live_decision::WorkPackageDecisionAuthorityV2,
    pub(super) root: Sha256Digest,
}

/// One strictly decoded view of a sealed current payload, not a qualified WorkPackage owner.
///
/// The source and its payload are borrowed and immutable. Consumers may discover its necessary
/// artifacts, then consume this value only after acquiring those artifacts.
/// Restoration still validates the typed state, exact payload and owner root.
#[derive(Debug)]
pub struct DecodedWorkPackageCurrentBaseV2<'a> {
    pub(super) source: &'a keelume_model::current::OwnerState,
    pub(super) value: &'a serde_json::Value,
}

impl WorkPackageCurrentV2 {
    /// The selected declaration frontier, not readiness or execution authority.
    pub fn selected_frontier(&self) -> &[WorkPackageId] {
        self.selection
            .as_ref()
            .map_or(&[], |selection| &selection.selected_frontier)
    }

    pub fn root(&self) -> &Sha256Digest {
        &self.root
    }
    pub fn project(&self) -> &Project {
        &self.project
    }
    pub fn generation_id(&self) -> &GenerationId {
        &self.generation_id
    }
    pub fn latest(&self, work_package: &WorkPackageId) -> Option<&CurrentWorkPackageRecordV2> {
        self.work_packages
            .get(work_package)
            .map(|track| track.head())
    }
    pub fn current_records(&self) -> impl Iterator<Item = &CurrentWorkPackageRecordV2> {
        self.work_packages.values().map(|track| track.head())
    }
    pub fn record(&self, reference: &WorkPackageSpecRef) -> Option<&CurrentWorkPackageRecordV2> {
        self.work_packages
            .get(&reference.work_package_id)
            .and_then(|track| {
                if track.head().reference() == reference {
                    Some(track.head())
                } else {
                    track
                        .reviewed()
                        .filter(|record| record.reference() == reference)
                }
            })
    }
    pub fn latest_approved(
        &self,
        work_package: &WorkPackageId,
    ) -> Option<&CurrentWorkPackageApprovedV2> {
        self.work_packages
            .get(work_package)
            .and_then(|track| track.latest_approval())
    }
}

#[derive(Clone, Debug)]
pub struct StagedWorkPackageSelectionV2 {
    pub(super) next: WorkPackageCurrentV2,
    pub(super) delta: keelume_model::current::OwnerDelta,
}

/// App supplies the observed method state after resolving the applicable settings.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum WorkPackageAssessmentMethodV1 {
    Selected,
    DisabledOrUnspecified,
    Unavailable,
    Other,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum WorkPackageAssessmentObservationV1 {
    PolicyIndeterminate,
    Current,
    MethodUnavailable,
    NodeIndeterminate,
    Recorded,
    Prior,
    NotRequired,
}

pub struct WorkPackageAssessmentDecisionV1 {
    pub required: Option<bool>,
    pub observation: WorkPackageAssessmentObservationV1,
}

impl WorkPackageAssessmentDecisionV1 {
    pub fn missing_required_support(&self, available: bool) -> bool {
        self.required == Some(true) && !available
    }
}

/// Projection of the checked proposal used to verify support without retaining the staged WP.
#[derive(Clone, Debug)]
pub struct WorkPackageAssessmentSubjectV1 {
    pub(super) digest: Sha256Digest,
    pub(super) candidate_root: Sha256Digest,
    pub(super) node: serde_json::Value,
    pub(super) support: Option<Box<keelume_model::WorkPackageAssessmentSupportV1>>,
    pub(super) prior: Option<Box<keelume_model::WorkPackageAssessmentSupportV1>>,
    pub(super) authors_valid: bool,
    pub(super) unchanged_formal_support: bool,
}
impl WorkPackageAssessmentSubjectV1 {
    pub fn digest(&self) -> &Sha256Digest {
        &self.digest
    }
    pub fn candidate_content_root(&self) -> &Sha256Digest {
        &self.candidate_root
    }
    pub fn structural_node(&self) -> &serde_json::Value {
        &self.node
    }
    pub fn support(&self) -> Option<&keelume_model::WorkPackageAssessmentSupportV1> {
        self.support.as_deref()
    }
    pub fn prior(&self) -> Option<&keelume_model::WorkPackageAssessmentSupportV1> {
        self.prior.as_deref()
    }
    pub fn has_support(&self) -> bool {
        self.support.is_some()
    }
    pub fn has_prior_support(&self) -> bool {
        self.prior.is_some()
    }
    pub fn unchanged_formal_support(&self) -> bool {
        self.unchanged_formal_support
    }
    pub fn authors_valid(&self) -> bool {
        self.authors_valid
    }
}

/// Complete current Missing admission, transient until the single event is
/// durable. Neither this request nor its observed cut is current-state history.
#[derive(Clone, Debug)]
pub struct PreparedWorkPackageCurrentV2 {
    pub(super) previous: WorkPackageCurrentV2,
    pub(super) request: WorkPackageCandidateRequestV1,
    pub(super) observation: WorkPackageAdmissionObservationV1,
    pub(super) participant_basis: crate::identity::DeclaredParticipantBasisV1,
    pub(super) coverage: WorkPackageCandidateCoverageV1,
    pub(super) sources: Vec<WorkPackageCommitmentSourceV1>,
    pub(super) plan_basis: super::live_applicability::WorkPackagePlanBasisV2,
    pub(super) evolution: Option<WorkPackageEvolutionV1>,
    pub(super) semantic_json: CanonicalJson,
    pub(super) approval: Option<WorkPackageApprovalDecisionV1>,
    pub(super) baseline_change: Option<WorkPackageBaselineChangeDecisionV1>,
    pub(super) inherited_findings: Vec<WorkPackageProjectedFindingV2>,
}

/// One unfinalized rebase presentation. Its exact endpoint facts stay typed
/// until all outer consumers have collected the same bundle tables.
#[derive(Clone, Debug)]
pub struct WorkPackageBaselineChangePreparationV2 {
    pub(super) previous: WorkPackageCurrentV2,
    pub(super) planning_root: Sha256Digest,
    pub(super) request: serde_json::Value,
    pub(super) bindings: WorkPackageBaselineChangeBindingsV1,
    pub(super) facts: super::live_rebase::WorkPackageBaselineChangeFactsV2,
}

#[derive(Clone, Debug)]
pub struct StagedWorkPackageCurrentV2 {
    pub(super) previous: WorkPackageCurrentV2,
    pub(super) next: WorkPackageCurrentV2,
    pub(super) planning_root: Sha256Digest,
    pub(super) record: Arc<CurrentWorkPackageRecordV2>,
    pub(super) observation: WorkPackageAdmissionObservationV1,
    pub(super) delta: keelume_model::current::OwnerDelta,
    pub(super) first_result: CanonicalPayload,
}

#[derive(Clone, Debug)]
pub struct PreparedWorkPackageReviewCurrentV2 {
    pub(super) previous: WorkPackageCurrentV2,
    pub(super) next: WorkPackageCurrentV2,
    pub(super) request: WorkPackageReviewRequestV1,
    pub(super) observation: WorkPackageAdmissionObservationV1,
    pub(super) record: WorkPackageReviewRecordV1,
    pub(super) delta: keelume_model::current::OwnerDelta,
    pub(super) first_result: CanonicalPayload,
}
impl StagedWorkPackageSelectionV2 {
    pub fn next(&self) -> &WorkPackageCurrentV2 {
        &self.next
    }
    pub fn delta(&self) -> &keelume_model::current::OwnerDelta {
        &self.delta
    }
}
impl WorkPackageCurrentApplicabilityV1 {
    pub fn as_json(&self) -> &serde_json::Value {
        &self.facts
    }
}
