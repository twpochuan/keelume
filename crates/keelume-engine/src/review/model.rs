use std::fmt;

use keelume_model::{
    ActorRef, FindingSeverity, PlanId, PlanRef, ProjectId, Revision, Sha256Digest, ValidatedText,
    canonicalize_json_value_v1,
};
use serde::Serialize;

use crate::{ClaimRefV1, CoverageComparisonV1, CoverageObligationKeyV1, CoverageProofV1};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum PlanReviewRouteV1 {
    #[serde(rename = "plan_review_record")]
    Record,
    #[serde(rename = "plan_review_correct")]
    Correct,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanReviewPassedObligationV1 {
    pub(super) obligation_key: CoverageObligationKeyV1,
    pub(super) obligation_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanReviewFindingDraftV1 {
    pub(super) obligation_key: CoverageObligationKeyV1,
    pub(super) obligation_root: Sha256Digest,
    pub(super) severity: FindingSeverity,
    pub(super) summary: ValidatedText,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanFindingBindingV1 {
    pub(super) finding_root: Sha256Digest,
    pub(super) obligation_key: CoverageObligationKeyV1,
    pub(super) source_slot: ReviewSlotKeyV1,
    pub(super) disposition_slot: ReviewSlotKeyV1,
}

impl PlanFindingBindingV1 {
    pub fn finding_root(&self) -> &Sha256Digest {
        &self.finding_root
    }
    pub fn obligation_key(&self) -> &CoverageObligationKeyV1 {
        &self.obligation_key
    }
    pub fn source_slot(&self) -> ReviewSlotKeyV1 {
        self.source_slot
    }
    pub fn disposition_slot(&self) -> ReviewSlotKeyV1 {
        self.disposition_slot
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanReviewSupportingUseV1 {
    pub(super) original_index: u64,
    pub(super) candidate_ref: PlanRef,
    pub(super) candidate_root: Sha256Digest,
    #[serde(flatten)]
    pub(super) binding: PlanFindingBindingV1,
    pub(super) applicability_reason: ValidatedText,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum PlanFindingDispositionV1 {
    Open {
        #[serde(flatten)]
        binding: PlanFindingBindingV1,
    },
    Resolved {
        #[serde(flatten)]
        binding: PlanFindingBindingV1,
        resolution_reason: ValidatedText,
        supporting_uses: Vec<PlanReviewSupportingUseV1>,
    },
    NotApplicable {
        #[serde(flatten)]
        binding: PlanFindingBindingV1,
        applicability_reason: ValidatedText,
    },
}

impl PlanFindingDispositionV1 {
    pub fn binding(&self) -> &PlanFindingBindingV1 {
        match self {
            Self::Open { binding }
            | Self::Resolved { binding, .. }
            | Self::NotApplicable { binding, .. } => binding,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanReviewOriginalSourceV1 {
    pub(super) kind: String,
    pub(super) label: ValidatedText,
    pub(super) declared_location: Option<ValidatedText>,
    pub(super) declared_version: Option<ValidatedText>,
}

/// Full submitted original, not an external locator or a formal Evidence fact.
/// App decodes hex; Engine independently checks these raw bytes against the
/// strict saved wire. Raw bytes never pass through ValidatedText or UTF-8.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanReviewOriginalV1 {
    pub(super) source: PlanReviewOriginalSourceV1,
    pub(super) encoding: String,
    pub(super) byte_length: u64,
    pub(super) content_digest: Sha256Digest,
    pub(super) content_hex: String,
    #[serde(skip)]
    pub(super) raw_bytes: Vec<u8>,
}

impl PlanReviewOriginalV1 {
    pub fn bytes(&self) -> &[u8] {
        &self.raw_bytes
    }
    pub fn byte_length(&self) -> u64 {
        self.byte_length
    }
    pub fn content_digest(&self) -> &Sha256Digest {
        &self.content_digest
    }
    pub fn content_hex(&self) -> &str {
        &self.content_hex
    }
}

/// Complete new-generation Review input. Only courier is excluded from its
/// semantic projection; no current roots are silently substituted on Exact.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanReviewRequestV1 {
    pub(super) protocol: String,
    pub(super) schema_version: u64,
    pub(super) generation_id: keelume_model::GenerationId,
    pub(super) project_id: ProjectId,
    pub(super) operation_id: Sha256Digest,
    pub(super) route: PlanReviewRouteV1,
    pub(super) workspace_binding_digest: Sha256Digest,
    pub(super) candidate_ref: PlanRef,
    pub(super) candidate_root: Sha256Digest,
    pub(super) participant_basis_root: Sha256Digest,
    pub(super) review_coverage_root: Sha256Digest,
    pub(super) packet_root: Sha256Digest,
    pub(super) slot: ReviewSlotKeyV1,
    pub(super) reviewer_reference: keelume_model::DeclaredRef,
    pub(super) expected_planning_root: Sha256Digest,
    pub(super) expected_review_state_root: Sha256Digest,
    pub(super) predecessor_batch_root: Sha256Digest,
    pub(super) verdict: keelume_model::ReviewVerdict,
    pub(super) summary: ValidatedText,
    pub(super) passed_obligations: Vec<PlanReviewPassedObligationV1>,
    pub(super) findings: Vec<PlanReviewFindingDraftV1>,
    pub(super) predecessor_dispositions: Vec<PlanFindingDispositionV1>,
    pub(super) supporting_originals: Vec<PlanReviewOriginalV1>,
    pub(super) courier_reference: keelume_model::DeclaredRef,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) previous_result_root: Option<Sha256Digest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) correction_reason: Option<ValidatedText>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RecordedPlanFindingV1 {
    pub(super) source_candidate_ref: PlanRef,
    pub(super) source_candidate_root: Sha256Digest,
    /// Absent only for the retired pre-epoch pure contract. Current facts require it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) source_operation_epoch: Option<keelume_model::OperationEpoch>,
    pub(super) source_operation_id: Sha256Digest,
    pub(super) source_packet_root: Sha256Digest,
    pub(super) reviewer_reference: keelume_model::DeclaredRef,
    pub(super) source_slot: ReviewSlotKeyV1,
    pub(super) obligation_key: CoverageObligationKeyV1,
    pub(super) obligation_root: Sha256Digest,
    pub(super) severity: FindingSeverity,
    pub(super) summary: ValidatedText,
    pub(super) finding_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanReviewOpenFindingV1 {
    pub(super) finding: RecordedPlanFindingV1,
    pub(super) disposition_slot: ReviewSlotKeyV1,
}

impl PlanReviewOpenFindingV1 {
    pub fn binding(&self) -> PlanFindingBindingV1 {
        PlanFindingBindingV1 {
            finding_root: self.finding.finding_root.clone(),
            obligation_key: self.finding.obligation_key.clone(),
            source_slot: self.finding.source_slot,
            disposition_slot: self.disposition_slot,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanReviewCarryV1 {
    pub(super) obligation_key: CoverageObligationKeyV1,
    pub(super) obligation_root: Sha256Digest,
    pub(super) slot: ReviewSlotKeyV1,
    pub(super) reviewer_reference: keelume_model::DeclaredRef,
    pub(super) source_candidate_ref: PlanRef,
    pub(super) source_candidate_root: Sha256Digest,
    pub(super) source_result_root: Sha256Digest,
    /// Absent only for the retired pre-epoch pure contract. Current facts require it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) source_operation_epoch: Option<keelume_model::OperationEpoch>,
    pub(super) source_event: keelume_model::event::EventReceipt,
    pub(super) reason: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanReviewContinuationV1 {
    pub(super) binding: PlanFindingBindingV1,
    pub(super) reason: String,
}

/// Fixed candidate matrix, derived by this owner from sealed Planning origins
/// and completed predecessor chains. It is not a caller result bag.
#[derive(Clone, Debug, Serialize)]
pub struct RecordedPlanReviewCoverageV1 {
    pub(super) origin: crate::planning::draft::DeclaredPlanningReviewOriginV1,
    pub(super) origin_root: Sha256Digest,
    pub(super) coverage: CoverageProofV1,
    pub(super) obligations: Vec<ReviewObligationRowV1>,
    pub(super) carried: Vec<PlanReviewCarryV1>,
    pub(super) packets: Vec<ReviewPacketV1>,
    pub(super) predecessor_findings: Vec<PlanReviewOpenFindingV1>,
    pub(super) continuations: Vec<PlanReviewContinuationV1>,
    pub(super) comparison: Option<CoverageComparisonV1>,
    pub(super) review_coverage_root: Sha256Digest,
}

impl RecordedPlanReviewCoverageV1 {
    pub fn origin(&self) -> &crate::planning::draft::DeclaredPlanningReviewOriginV1 {
        &self.origin
    }
    pub fn obligations(&self) -> &[ReviewObligationRowV1] {
        &self.obligations
    }
    pub fn packets(&self) -> &[ReviewPacketV1] {
        &self.packets
    }
    pub fn carried(&self) -> &[PlanReviewCarryV1] {
        &self.carried
    }
    pub fn predecessor_findings(&self) -> &[PlanReviewOpenFindingV1] {
        &self.predecessor_findings
    }
    pub fn continuations(&self) -> &[PlanReviewContinuationV1] {
        &self.continuations
    }
    pub fn review_coverage_root(&self) -> &Sha256Digest {
        &self.review_coverage_root
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct RecordedPlanReviewResultV1 {
    pub(super) candidate: crate::planning::draft::DeclaredPlanningReviewOriginV1,
    pub(super) packet: ReviewPacketV1,
    pub(super) request_semantics: keelume_model::canonical::CanonicalPayload,
    pub(super) open_findings: Vec<PlanReviewOpenFindingV1>,
    pub(super) result_root: Sha256Digest,
}

impl RecordedPlanReviewResultV1 {
    pub fn result_root(&self) -> &Sha256Digest {
        &self.result_root
    }
    pub fn open_findings(&self) -> &[PlanReviewOpenFindingV1] {
        &self.open_findings
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct StoredPlanReviewResultV1 {
    pub(super) request: PlanReviewRequestV1,
    pub(super) result: RecordedPlanReviewResultV1,
    pub(super) receipt: PlanReviewReceiptV1,
}

impl StoredPlanReviewResultV1 {
    pub fn request(&self) -> &PlanReviewRequestV1 {
        &self.request
    }
    pub fn result(&self) -> &RecordedPlanReviewResultV1 {
        &self.result
    }
    pub fn receipt(&self) -> &PlanReviewReceiptV1 {
        &self.receipt
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanReviewReceiptV1 {
    pub(super) protocol: String,
    pub(super) schema_version: u64,
    pub(super) generation_id: keelume_model::GenerationId,
    pub(super) project_id: ProjectId,
    pub(super) operation_id: Sha256Digest,
    pub(super) route: PlanReviewRouteV1,
    pub(super) candidate_ref: PlanRef,
    pub(super) candidate_root: Sha256Digest,
    pub(super) participant_basis_root: Sha256Digest,
    pub(super) packet_root: Sha256Digest,
    pub(super) slot: ReviewSlotKeyV1,
    pub(super) result_root: Sha256Digest,
    pub(super) resulting_review_state_root: Sha256Digest,
    pub(super) event: keelume_model::event::EventReceipt,
}

impl PlanReviewReceiptV1 {
    pub fn event(&self) -> &keelume_model::event::EventReceipt {
        &self.event
    }
    pub fn result_root(&self) -> &Sha256Digest {
        &self.result_root
    }
    pub fn resulting_review_state_root(&self) -> &Sha256Digest {
        &self.resulting_review_state_root
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct PlanReviewPacketFactsV1 {
    pub(super) candidate: crate::planning::draft::DeclaredPlanningReviewOriginV1,
    pub(super) review_coverage_root: Sha256Digest,
    pub(super) packet: ReviewPacketV1,
    pub(super) predecessor_findings: Vec<PlanReviewOpenFindingV1>,
    pub(super) predecessor_batch_root: Sha256Digest,
    pub(super) continuations: Vec<PlanReviewContinuationV1>,
    pub(super) current_result: Option<StoredPlanReviewResultV1>,
}

impl PlanReviewPacketFactsV1 {
    pub fn packet(&self) -> &ReviewPacketV1 {
        &self.packet
    }
    pub fn predecessor_findings(&self) -> &[PlanReviewOpenFindingV1] {
        &self.predecessor_findings
    }
    pub fn predecessor_batch_root(&self) -> &Sha256Digest {
        &self.predecessor_batch_root
    }
    pub fn current_result(&self) -> Option<&StoredPlanReviewResultV1> {
        self.current_result.as_ref()
    }
}

/// Durable-chain readiness, not Approved and not a human approval.
#[derive(Clone, Debug, Serialize)]
pub struct RecordedPlanReviewReadinessV1 {
    pub(super) candidate: crate::planning::draft::DeclaredPlanningReviewOriginV1,
    pub(super) review_coverage_root: Sha256Digest,
    pub(super) review_state_root: Sha256Digest,
    pub(super) missing_packets: Vec<Sha256Digest>,
    pub(super) unsatisfied_slots: Vec<ReviewSlotKeyV1>,
    pub(super) open_findings: Vec<PlanReviewOpenFindingV1>,
    pub(super) finding_batch_root: Sha256Digest,
    pub(super) ready: bool,
}

impl RecordedPlanReviewReadinessV1 {
    pub fn is_ready(&self) -> bool {
        self.ready
    }
    pub fn missing_packets(&self) -> &[Sha256Digest] {
        &self.missing_packets
    }
    pub fn open_findings(&self) -> &[PlanReviewOpenFindingV1] {
        &self.open_findings
    }
    pub fn finding_batch_root(&self) -> &Sha256Digest {
        &self.finding_batch_root
    }
    pub fn review_state_root(&self) -> &Sha256Digest {
        &self.review_state_root
    }
}

impl PlanReviewRequestV1 {
    pub fn generation_id(&self) -> &keelume_model::GenerationId {
        &self.generation_id
    }
    pub fn project_id(&self) -> &ProjectId {
        &self.project_id
    }
    pub fn operation_id(&self) -> &Sha256Digest {
        &self.operation_id
    }
    pub fn route(&self) -> PlanReviewRouteV1 {
        self.route
    }
    pub fn candidate_ref(&self) -> &PlanRef {
        &self.candidate_ref
    }
    pub fn candidate_root(&self) -> &Sha256Digest {
        &self.candidate_root
    }
    pub fn participant_basis_root(&self) -> &Sha256Digest {
        &self.participant_basis_root
    }
    pub fn review_coverage_root(&self) -> &Sha256Digest {
        &self.review_coverage_root
    }
    pub fn packet_root(&self) -> &Sha256Digest {
        &self.packet_root
    }
    pub fn slot(&self) -> ReviewSlotKeyV1 {
        self.slot
    }
    pub fn reviewer_reference(&self) -> &keelume_model::DeclaredRef {
        &self.reviewer_reference
    }
    pub fn courier_reference(&self) -> &keelume_model::DeclaredRef {
        &self.courier_reference
    }
    pub fn workspace_binding_digest(&self) -> &Sha256Digest {
        &self.workspace_binding_digest
    }
    pub fn expected_planning_root(&self) -> &Sha256Digest {
        &self.expected_planning_root
    }
    pub fn expected_review_state_root(&self) -> &Sha256Digest {
        &self.expected_review_state_root
    }
    pub fn predecessor_batch_root(&self) -> &Sha256Digest {
        &self.predecessor_batch_root
    }
    pub fn supporting_originals(&self) -> &[PlanReviewOriginalV1] {
        &self.supporting_originals
    }
}

/// Owner-specific request data for disposition evaluation, not a review result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReviewIndexedFindingRequestV1 {
    pub obligation_index: u64,
    pub severity: FindingSeverity,
    pub summary: ValidatedText,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReviewPacketDispositionRequestV1 {
    pub packet_index: u64,
    pub reviewer: ActorRef,
    pub findings: Vec<ReviewIndexedFindingRequestV1>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReviewCandidateOriginV1 {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) participant_basis: Option<crate::identity::ParticipantBasisV3>,
    pub(super) plan_ref: PlanRef,
    pub(super) candidate_semantic_digest: Sha256Digest,
    pub(super) event_digest: Sha256Digest,
    pub(super) author: ActorRef,
    pub(super) planning_state_root: Sha256Digest,
    pub(super) event_workspace_binding_digest: Sha256Digest,
    pub(super) workspace_binding_digest: Sha256Digest,
    pub(super) root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReviewCandidateRefV1 {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) participant_basis: Option<crate::identity::ParticipantBasisV3>,
    pub(super) project_id: ProjectId,
    pub(super) plan_id: PlanId,
    pub(super) revision: Revision,
    pub(super) candidate_root: Sha256Digest,
    pub(super) plan_semantic_digest: Sha256Digest,
    pub(super) plan_claim_root: Sha256Digest,
    pub(super) coverage_root: Sha256Digest,
    pub(super) origin_root: Sha256Digest,
    pub(super) planning_state_root: Sha256Digest,
    pub(super) workspace_binding_digest: Sha256Digest,
    pub(super) author: ActorRef,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewRiskClassV1 {
    Standard,
    High,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewLensV1 {
    Coverage,
    Decomposition,
    Verification,
    Adversarial,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewSlotRoleV1 {
    Primary,
    Secondary,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub struct ReviewSlotKeyV1 {
    pub lens: ReviewLensV1,
    pub role: ReviewSlotRoleV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReviewObligationRowV1 {
    pub(super) key: CoverageObligationKeyV1,
    pub(super) obligation_root: Sha256Digest,
    pub(super) read_claims: Vec<ClaimRefV1>,
    pub(super) risk: ReviewRiskClassV1,
    pub(super) required_slots: Vec<ReviewSlotKeyV1>,
    pub(super) root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReviewPacketObligationV1 {
    pub(super) key: CoverageObligationKeyV1,
    pub(super) obligation_root: Sha256Digest,
    pub(super) read_claims: Vec<ClaimRefV1>,
    pub(super) row_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReviewPacketV1 {
    pub(super) packet_root: Sha256Digest,
    pub(super) candidate_root: Sha256Digest,
    pub(super) origin_root: Sha256Digest,
    pub(super) slot: ReviewSlotKeyV1,
    pub(super) obligations: Vec<ReviewPacketObligationV1>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
/// A compiler-produced review matrix. Its policy-bearing graph is immutable to
/// external callers; only [`crate::ReviewCompiler`] can create a value accepted
/// by [`crate::ReviewGate`].
///
/// ```compile_fail
/// use keelume_engine::ReviewCoverageV1;
/// fn fake<T>() -> T { panic!("compile-only") }
/// let _forged = ReviewCoverageV1 {
///     schema_version: fake(),
///     algorithm: fake(),
///     candidate: fake(),
///     coverage: fake(),
///     obligations: fake(),
///     carried: fake(),
///     packets: fake(),
///     delta: fake(),
///     review_coverage_root: fake(),
///     stats: fake(),
/// };
/// ```
///
/// ```compile_fail
/// use keelume_engine::ReviewCoverageV1;
/// fn fake<T>() -> T { panic!("compile-only") }
/// let mut matrix: ReviewCoverageV1 = fake();
/// matrix.carried = fake();
/// ```
///
/// ```compile_fail
/// use keelume_engine::ReviewCoverageV1;
/// let _: ReviewCoverageV1 = serde_json::from_str("{}").unwrap();
/// ```
pub struct ReviewCoverageV1 {
    pub(super) schema_version: u64,
    pub(super) algorithm: &'static str,
    pub(super) candidate: ReviewCandidateRefV1,
    pub(super) coverage: CoverageProofV1,
    pub(super) obligations: Vec<ReviewObligationRowV1>,
    pub(super) carried: Vec<ReviewSatisfactionV1>,
    pub(super) packets: Vec<ReviewPacketV1>,
    pub(super) delta: Option<ReviewDeltaV1>,
    pub(super) review_coverage_root: Sha256Digest,
    pub(super) stats: ReviewStatsV1,
}

impl ReviewCandidateOriginV1 {
    pub fn plan_ref(&self) -> &PlanRef {
        &self.plan_ref
    }

    pub fn candidate_semantic_digest(&self) -> &Sha256Digest {
        &self.candidate_semantic_digest
    }

    pub fn event_digest(&self) -> &Sha256Digest {
        &self.event_digest
    }

    pub fn author(&self) -> &ActorRef {
        &self.author
    }

    pub fn planning_state_root(&self) -> &Sha256Digest {
        &self.planning_state_root
    }

    pub fn event_workspace_binding_digest(&self) -> &Sha256Digest {
        &self.event_workspace_binding_digest
    }

    pub fn workspace_binding_digest(&self) -> &Sha256Digest {
        &self.workspace_binding_digest
    }

    pub fn root(&self) -> &Sha256Digest {
        &self.root
    }
}

impl ReviewCandidateRefV1 {
    pub(super) fn reviewer_relation(
        &self,
        reviewer: &ActorRef,
        identity: Option<&crate::identity::ReviewIdentityV3>,
    ) -> crate::identity::ExecutorRelationV3 {
        use crate::identity::ExecutorRelationV3::*;
        match (&self.participant_basis, identity) {
            (None, None) => {
                if reviewer.session_id == self.author.session_id {
                    Same
                } else {
                    Different
                }
            }
            (Some(basis), Some(identity)) if identity.reviewer() == reviewer => {
                basis.independence_of(identity.executor())
            }
            _ => Unknown,
        }
    }
    pub fn participant_basis(&self) -> Option<&crate::identity::ParticipantBasisV3> {
        self.participant_basis.as_ref()
    }
    pub fn project_id(&self) -> &ProjectId {
        &self.project_id
    }

    pub fn plan_id(&self) -> &PlanId {
        &self.plan_id
    }

    pub fn revision(&self) -> Revision {
        self.revision
    }

    pub fn candidate_root(&self) -> &Sha256Digest {
        &self.candidate_root
    }

    pub fn plan_semantic_digest(&self) -> &Sha256Digest {
        &self.plan_semantic_digest
    }

    pub fn plan_claim_root(&self) -> &Sha256Digest {
        &self.plan_claim_root
    }

    pub fn coverage_root(&self) -> &Sha256Digest {
        &self.coverage_root
    }

    pub fn origin_root(&self) -> &Sha256Digest {
        &self.origin_root
    }

    pub fn planning_state_root(&self) -> &Sha256Digest {
        &self.planning_state_root
    }

    pub fn workspace_binding_digest(&self) -> &Sha256Digest {
        &self.workspace_binding_digest
    }

    pub fn author(&self) -> &ActorRef {
        &self.author
    }
}

impl ReviewObligationRowV1 {
    pub fn key(&self) -> &CoverageObligationKeyV1 {
        &self.key
    }

    pub fn obligation_root(&self) -> &Sha256Digest {
        &self.obligation_root
    }

    pub fn read_claims(&self) -> &[ClaimRefV1] {
        &self.read_claims
    }

    pub fn risk(&self) -> ReviewRiskClassV1 {
        self.risk
    }

    pub fn required_slots(&self) -> &[ReviewSlotKeyV1] {
        &self.required_slots
    }

    pub fn root(&self) -> &Sha256Digest {
        &self.root
    }
}

impl ReviewPacketObligationV1 {
    pub fn key(&self) -> &CoverageObligationKeyV1 {
        &self.key
    }

    pub fn obligation_root(&self) -> &Sha256Digest {
        &self.obligation_root
    }

    pub fn read_claims(&self) -> &[ClaimRefV1] {
        &self.read_claims
    }

    pub fn row_root(&self) -> &Sha256Digest {
        &self.row_root
    }
}

impl ReviewPacketV1 {
    pub fn packet_root(&self) -> &Sha256Digest {
        &self.packet_root
    }

    pub fn candidate_root(&self) -> &Sha256Digest {
        &self.candidate_root
    }

    pub fn origin_root(&self) -> &Sha256Digest {
        &self.origin_root
    }

    pub fn slot(&self) -> ReviewSlotKeyV1 {
        self.slot
    }

    pub fn obligations(&self) -> &[ReviewPacketObligationV1] {
        &self.obligations
    }
}

impl ReviewCoverageV1 {
    pub fn schema_version(&self) -> u64 {
        self.schema_version
    }

    pub fn algorithm(&self) -> &str {
        self.algorithm
    }

    pub fn candidate(&self) -> &ReviewCandidateRefV1 {
        &self.candidate
    }

    pub fn coverage(&self) -> &CoverageProofV1 {
        &self.coverage
    }

    pub fn obligations(&self) -> &[ReviewObligationRowV1] {
        &self.obligations
    }

    pub fn carried(&self) -> &[ReviewSatisfactionV1] {
        &self.carried
    }

    pub fn packets(&self) -> &[ReviewPacketV1] {
        &self.packets
    }

    pub fn delta(&self) -> Option<&ReviewDeltaV1> {
        self.delta.as_ref()
    }

    pub fn review_coverage_root(&self) -> &Sha256Digest {
        &self.review_coverage_root
    }

    pub fn stats(&self) -> &ReviewStatsV1 {
        &self.stats
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct StructuredReviewFindingDraftV1 {
    pub obligation_key: CoverageObligationKeyV1,
    pub severity: FindingSeverity,
    pub summary: ValidatedText,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct StructuredReviewFindingV1 {
    pub obligation_key: CoverageObligationKeyV1,
    pub obligation_root: Sha256Digest,
    pub severity: FindingSeverity,
    pub summary: ValidatedText,
    pub finding_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReviewPacketResultDraftV1 {
    pub reviewer: ActorRef,
    pub sequence: u64,
    pub previous_result_root: Option<Sha256Digest>,
    pub passed_obligations: Vec<CoverageObligationKeyV1>,
    pub findings: Vec<StructuredReviewFindingDraftV1>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReviewPassedObligationV1 {
    pub obligation_key: CoverageObligationKeyV1,
    pub obligation_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
/// A validated packet result produced by [`ReviewResultChainV1::start`] or
/// [`ReviewResultChainV1::append`]. Its fields are intentionally read-only to
/// callers outside the review module.
///
/// ```compile_fail
/// use keelume_engine::ReviewPacketResultV1;
/// fn fake<T>() -> T { panic!("compile-only") }
/// let _forged = ReviewPacketResultV1 {
///     schema_version: fake(),
///     candidate_root: fake(),
///     review_coverage_root: fake(),
///     packet_root: fake(),
///     slot: fake(),
///     reviewer: fake(),
///     sequence: fake(),
///     previous_result_root: fake(),
///     passed_obligations: fake(),
///     findings: fake(),
///     result_root: fake(),
/// };
/// ```
pub struct ReviewPacketResultV1 {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) identity: Option<crate::identity::ReviewIdentityV3>,
    pub(super) schema_version: u64,
    pub(super) candidate_root: Sha256Digest,
    pub(super) review_coverage_root: Sha256Digest,
    pub(super) packet_root: Sha256Digest,
    pub(super) slot: ReviewSlotKeyV1,
    pub(super) reviewer: ActorRef,
    pub(super) sequence: u64,
    pub(super) previous_result_root: Option<Sha256Digest>,
    pub(super) passed_obligations: Vec<ReviewPassedObligationV1>,
    pub(super) findings: Vec<StructuredReviewFindingV1>,
    pub(super) result_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
/// An immutable validated result chain. External callers can extend it only
/// through [`ReviewResultChainV1::append`].
///
/// ```compile_fail
/// use keelume_engine::ReviewResultChainV1;
/// fn fake<T>() -> T { panic!("compile-only") }
/// let _forged = ReviewResultChainV1 {
///     packet_root: fake(),
///     results: fake(),
///     latest_result_root: fake(),
/// };
/// ```
///
/// External callers also cannot mutate a validated chain into either sealed
/// invariant failure shape.
///
/// ```compile_fail
/// use keelume_engine::ReviewResultChainV1;
/// fn fake<T>() -> T { panic!("compile-only") }
/// let mut chain: ReviewResultChainV1 = fake();
/// chain.latest_result_root = fake();
/// ```
///
/// Nor is there a public deserialization path that can bypass the module
/// constructors.
///
/// ```compile_fail
/// use keelume_engine::ReviewResultChainV1;
/// let _: ReviewResultChainV1 = serde_json::from_str("{}").unwrap();
/// ```
pub struct ReviewResultChainV1 {
    pub(super) packet_root: Sha256Digest,
    pub(super) results: Vec<ReviewPacketResultV1>,
    pub(super) latest_result_root: Sha256Digest,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewSatisfactionModeV1 {
    Fresh,
    Carried,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
/// A satisfaction emitted only by review evaluation or delta carry-forward.
///
/// ```compile_fail
/// use keelume_engine::ReviewSatisfactionV1;
/// fn fake<T>() -> T { panic!("compile-only") }
/// let _forged = ReviewSatisfactionV1 {
///     obligation_key: fake(),
///     obligation_root: fake(),
///     slot: fake(),
///     reviewer: fake(),
///     source_candidate_root: fake(),
///     source_result_root: fake(),
///     mode: fake(),
///     satisfaction_root: fake(),
/// };
/// ```
pub struct ReviewSatisfactionV1 {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) identity: Option<crate::identity::ReviewIdentityV3>,
    pub(super) obligation_key: CoverageObligationKeyV1,
    pub(super) obligation_root: Sha256Digest,
    pub(super) slot: ReviewSlotKeyV1,
    pub(super) reviewer: ActorRef,
    pub(super) source_candidate_root: Sha256Digest,
    pub(super) source_result_root: Sha256Digest,
    pub(super) mode: ReviewSatisfactionModeV1,
    pub(super) satisfaction_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReviewMissingV1 {
    pub obligation_key: CoverageObligationKeyV1,
    pub obligation_root: Sha256Digest,
    pub slot: ReviewSlotKeyV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
/// A gate-produced review evaluation. Keeping its authority-bearing fields
/// private prevents adapters from replacing missing reviews with forged
/// satisfactions before calling a publication gate.
///
/// ```compile_fail
/// use keelume_engine::ReviewEvaluationV1;
/// fn fake<T>() -> T { panic!("compile-only") }
/// let _forged = ReviewEvaluationV1 {
///     candidate_root: fake(),
///     review_coverage_root: fake(),
///     satisfactions: fake(),
///     open_findings: fake(),
///     missing: fake(),
///     ready_for_publication: fake(),
///     finding_batch_root: fake(),
///     evaluation_root: fake(),
/// };
/// ```
pub struct ReviewEvaluationV1 {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) sources: Vec<crate::identity::PlanReviewSourceV3>,
    pub(super) candidate_root: Sha256Digest,
    pub(super) review_coverage_root: Sha256Digest,
    pub(super) satisfactions: Vec<ReviewSatisfactionV1>,
    pub(super) open_findings: Vec<StructuredReviewFindingV1>,
    pub(super) missing: Vec<ReviewMissingV1>,
    pub(super) ready_for_publication: bool,
    pub(super) finding_batch_root: Sha256Digest,
    pub(super) evaluation_root: Sha256Digest,
}

impl ReviewPacketResultV1 {
    pub fn identity(&self) -> Option<&crate::identity::ReviewIdentityV3> {
        self.identity.as_ref()
    }
    pub fn schema_version(&self) -> u64 {
        self.schema_version
    }

    pub fn candidate_root(&self) -> &Sha256Digest {
        &self.candidate_root
    }

    pub fn review_coverage_root(&self) -> &Sha256Digest {
        &self.review_coverage_root
    }

    pub fn packet_root(&self) -> &Sha256Digest {
        &self.packet_root
    }

    pub fn slot(&self) -> ReviewSlotKeyV1 {
        self.slot
    }

    pub fn reviewer(&self) -> &ActorRef {
        &self.reviewer
    }

    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    pub fn previous_result_root(&self) -> Option<&Sha256Digest> {
        self.previous_result_root.as_ref()
    }

    pub fn passed_obligations(&self) -> &[ReviewPassedObligationV1] {
        &self.passed_obligations
    }

    pub fn findings(&self) -> &[StructuredReviewFindingV1] {
        &self.findings
    }

    pub fn result_root(&self) -> &Sha256Digest {
        &self.result_root
    }
}

impl ReviewResultChainV1 {
    pub fn packet_root(&self) -> &Sha256Digest {
        &self.packet_root
    }

    pub fn results(&self) -> &[ReviewPacketResultV1] {
        &self.results
    }

    pub fn latest_result_root(&self) -> &Sha256Digest {
        &self.latest_result_root
    }

    pub fn latest_result(&self) -> &ReviewPacketResultV1 {
        self.results
            .last()
            .expect("ReviewResultChainV1 constructors preserve a nonempty chain")
    }
}

impl ReviewSatisfactionV1 {
    pub fn obligation_key(&self) -> &CoverageObligationKeyV1 {
        &self.obligation_key
    }

    pub fn obligation_root(&self) -> &Sha256Digest {
        &self.obligation_root
    }

    pub fn slot(&self) -> ReviewSlotKeyV1 {
        self.slot
    }

    pub fn reviewer(&self) -> &ActorRef {
        &self.reviewer
    }

    pub fn source_candidate_root(&self) -> &Sha256Digest {
        &self.source_candidate_root
    }

    pub fn source_result_root(&self) -> &Sha256Digest {
        &self.source_result_root
    }

    pub fn mode(&self) -> ReviewSatisfactionModeV1 {
        self.mode
    }

    pub fn satisfaction_root(&self) -> &Sha256Digest {
        &self.satisfaction_root
    }
}

impl ReviewEvaluationV1 {
    pub fn candidate_root(&self) -> &Sha256Digest {
        &self.candidate_root
    }

    pub fn review_coverage_root(&self) -> &Sha256Digest {
        &self.review_coverage_root
    }

    pub fn satisfactions(&self) -> &[ReviewSatisfactionV1] {
        &self.satisfactions
    }

    pub fn open_findings(&self) -> &[StructuredReviewFindingV1] {
        &self.open_findings
    }

    pub fn missing(&self) -> &[ReviewMissingV1] {
        &self.missing
    }

    pub fn ready_for_publication(&self) -> bool {
        self.ready_for_publication
    }

    pub fn finding_batch_root(&self) -> &Sha256Digest {
        &self.finding_batch_root
    }

    pub fn evaluation_root(&self) -> &Sha256Digest {
        &self.evaluation_root
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReviewEvaluationOutcomeV1 {
    pub evaluation: ReviewEvaluationV1,
    pub stats: ReviewStatsV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReviewDeltaV1 {
    pub(super) old_candidate_root: Sha256Digest,
    pub(super) new_candidate_root: Sha256Digest,
    pub(super) coverage_comparison: CoverageComparisonV1,
    pub(super) carried: Vec<ReviewSatisfactionV1>,
    pub(super) fresh: Vec<ReviewMissingV1>,
    pub(super) removed: Vec<CoverageObligationKeyV1>,
    pub(super) delta_root: Sha256Digest,
    pub(super) stats: ReviewStatsV1,
}

impl ReviewDeltaV1 {
    pub fn old_candidate_root(&self) -> &Sha256Digest {
        &self.old_candidate_root
    }

    pub fn new_candidate_root(&self) -> &Sha256Digest {
        &self.new_candidate_root
    }

    pub fn coverage_comparison(&self) -> &CoverageComparisonV1 {
        &self.coverage_comparison
    }

    pub fn carried(&self) -> &[ReviewSatisfactionV1] {
        &self.carried
    }

    pub fn fresh(&self) -> &[ReviewMissingV1] {
        &self.fresh
    }

    pub fn removed(&self) -> &[CoverageObligationKeyV1] {
        &self.removed
    }

    pub fn delta_root(&self) -> &Sha256Digest {
        &self.delta_root
    }

    pub fn stats(&self) -> &ReviewStatsV1 {
        &self.stats
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HumanPublicationApprovalV1 {
    pub actor: ActorRef,
    pub candidate_root: Sha256Digest,
    pub review_coverage_root: Sha256Digest,
    pub statement: ValidatedText,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct ReviewStatsV1 {
    pub obligations_visited: usize,
    pub risk_source_refs_inspected: usize,
    pub slot_assignments_emitted: usize,
    pub packet_groups_touched: usize,
    pub packet_obligation_refs_emitted: usize,
    pub prior_satisfactions_indexed: usize,
    pub carry_lookups: usize,
    pub satisfactions_carried: usize,
    pub result_chains_visited: usize,
    pub evaluation_obligation_refs_inspected: usize,
    pub review_work_units: usize,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewErrorCodeV1 {
    InvalidRequest,
    GenerationMismatch,
    OperationConflict,
    StaleReviewRoot,
    ReviewerIsParticipant,
    UnsupportedCandidateState,
    CandidateOriginMismatch,
    CoverageFailure,
    DuplicateObligation,
    RiskSourceMismatch,
    InvalidPreviousEvaluation,
    ResultCandidateMismatch,
    ResultMatrixMismatch,
    ResultPacketMismatch,
    ResultChainBroken,
    ResultCoverageMismatch,
    FindingTargetMismatch,
    ReviewerIsCandidateAuthor,
    ReviewerIdentityReuse,
    ReviewerIdentityUnproven,
    StaleResult,
    MissingRequiredReview,
    OpenFinding,
    HumanApprovalMismatch,
    SemanticUnchangedCorrection,
    WorkspaceAuthority,
    CanonicalizationFailure,
    UpstreamContractViolation,
}

impl ReviewErrorCodeV1 {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::GenerationMismatch => "generation_mismatch",
            Self::OperationConflict => "operation_conflict",
            Self::StaleReviewRoot => "stale_review_root",
            Self::ReviewerIsParticipant => "reviewer_is_participant",
            Self::UnsupportedCandidateState => "unsupported_candidate_state",
            Self::CandidateOriginMismatch => "candidate_origin_mismatch",
            Self::CoverageFailure => "coverage_failure",
            Self::DuplicateObligation => "duplicate_obligation",
            Self::RiskSourceMismatch => "risk_source_mismatch",
            Self::InvalidPreviousEvaluation => "invalid_previous_evaluation",
            Self::ResultCandidateMismatch => "result_candidate_mismatch",
            Self::ResultMatrixMismatch => "result_matrix_mismatch",
            Self::ResultPacketMismatch => "result_packet_mismatch",
            Self::ResultChainBroken => "result_chain_broken",
            Self::ResultCoverageMismatch => "result_coverage_mismatch",
            Self::FindingTargetMismatch => "finding_target_mismatch",
            Self::ReviewerIsCandidateAuthor => "reviewer_is_candidate_author",
            Self::ReviewerIdentityReuse => "reviewer_identity_reuse",
            Self::ReviewerIdentityUnproven => "reviewer_identity_unproven",
            Self::StaleResult => "stale_result",
            Self::MissingRequiredReview => "missing_required_review",
            Self::OpenFinding => "open_finding",
            Self::HumanApprovalMismatch => "human_approval_mismatch",
            Self::SemanticUnchangedCorrection => "semantic_unchanged_correction",
            Self::WorkspaceAuthority => "workspace_authority",
            Self::CanonicalizationFailure => "canonicalization_failure",
            Self::UpstreamContractViolation => "upstream_contract_violation",
        }
    }
}

impl fmt::Display for ReviewErrorCodeV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReviewObjectKeyV1 {
    Candidate,
    Origin,
    Obligation { key: CoverageObligationKeyV1 },
    Packet { packet_root: Sha256Digest },
    Result { result_root: Sha256Digest },
    Slot { slot: ReviewSlotKeyV1 },
    Finding { finding_root: Sha256Digest },
    Evaluation { evaluation_root: Sha256Digest },
    Workspace,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReviewErrorV1 {
    pub code: ReviewErrorCodeV1,
    pub object: Option<ReviewObjectKeyV1>,
    pub detail: String,
}

impl fmt::Display for ReviewErrorV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for ReviewErrorV1 {}

macro_rules! canonical_method {
    ($($kind:ty),+ $(,)?) => {
        $(impl $kind {
            pub fn to_canonical_json_v1(&self) -> Vec<u8> {
                let value = serde_json::to_value(self)
                    .expect("closed Review V1 values serialize to JSON");
                canonicalize_json_value_v1(&value)
                    .expect("closed Review V1 values have canonical JSON")
            }
        })+
    };
}

canonical_method!(
    ReviewRiskClassV1,
    ReviewLensV1,
    ReviewSlotRoleV1,
    ReviewSlotKeyV1,
    ReviewSatisfactionModeV1,
    ReviewErrorCodeV1,
    ReviewObjectKeyV1,
    ReviewErrorV1,
);
