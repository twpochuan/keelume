use std::collections::BTreeMap;

use keelume_model::artifact::ArtifactRef;
use keelume_model::event::EventReceipt;
use keelume_model::{
    ActorRef, DeclarationState, PlanId, PlanRef, PlanRevision, ProjectId, Revision, Sha256Digest,
    SurveyDraftRevision, SurveyId, ValidatedText,
};
use serde::Serialize;

use super::{PlanningError, PlanningErrorCode};

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub struct SurveyRevisionRef {
    pub survey_id: SurveyId,
    pub revision: Revision,
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct PlanningStateRoot(pub Sha256Digest);

impl PlanningStateRoot {
    pub fn as_digest(&self) -> &Sha256Digest {
        &self.0
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SurveyRevisionRecord {
    pub reference: SurveyRevisionRef,
    pub state: DeclarationState,
    pub artifact: ArtifactRef,
    pub semantic_digest: Sha256Digest,
    pub previous: Option<SurveyRevisionRef>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanRevisionRecord {
    pub reference: PlanRef,
    pub state: DeclarationState,
    pub artifact: ArtifactRef,
    pub semantic_digest: Sha256Digest,
    pub previous: Option<PlanRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub participant_basis: Option<crate::identity::ParticipantBasisV3>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declared: Option<DeclaredPlanRevisionV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declared_approval: Option<DeclaredPlanApprovalV1>,
}

impl PlanRevisionRecord {
    pub(super) fn declared_content(
        &self,
    ) -> Result<
        (
            &PlanRevision,
            &str,
            &crate::identity::DeclaredParticipantBasisV1,
        ),
        PlanningError,
    > {
        match (&self.declared, &self.declared_approval) {
            (Some(row), None) => Ok((
                &row.request.candidate,
                &row.request.markdown_body,
                &row.participant_basis,
            )),
            (None, Some(row)) => Ok((
                &row.request.candidate,
                &row.request.markdown_body,
                &row.participant_basis,
            )),
            _ => Err(PlanningError::new(
                PlanningErrorCode::GenerationMismatch,
                "revision does not have exactly one declared owner representation",
            )),
        }
    }
}

/// The complete approval original is retained separately from candidate
/// authorship. Approval does not invent a new preparer or lose participation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DeclaredPlanApprovalV1 {
    pub(super) request: PlanApprovalRequestV1,
    pub(super) candidate_root: Sha256Digest,
    pub(super) participant_basis: crate::identity::DeclaredParticipantBasisV1,
    pub(super) review_binding: PlanApprovalReviewBindingV1,
    pub(super) resolved_grant: Option<PlanDecisionGrantV1>,
    pub(super) observation: PlanAdmissionObservationV1,
}

impl DeclaredPlanApprovalV1 {
    pub fn request(&self) -> &PlanApprovalRequestV1 {
        &self.request
    }
    pub fn candidate_root(&self) -> &Sha256Digest {
        &self.candidate_root
    }
    pub fn participant_basis(&self) -> &crate::identity::DeclaredParticipantBasisV1 {
        &self.participant_basis
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanApprovalLineageV1 {
    pub previous_approved: Option<PlanRef>,
    pub records: Vec<PlanRevisionRecord>,
    pub events: Vec<EventReceipt>,
    pub root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanCommitmentDeltaV1 {
    pub before_sources: crate::planning::coverage::PlanCommitmentEndpointV3,
    pub after_sources: crate::planning::coverage::PlanCommitmentEndpointV3,
    pub unchanged_sources: Vec<Sha256Digest>,
    pub changed_before: Vec<Sha256Digest>,
    pub changed_after: Vec<Sha256Digest>,
    pub root: Sha256Digest,
}

impl PlanCommitmentDeltaV1 {
    pub fn source_bundle(
        &self,
    ) -> Result<crate::planning::coverage::PlanCommitmentSourceBundleV2<'_>, PlanningError> {
        crate::planning::coverage::PlanCommitmentSourceBundleV2::from_endpoints(&[
            &self.before_sources,
            &self.after_sources,
        ])
        .map_err(|error| PlanningError::new(PlanningErrorCode::InvalidRequest, error.to_string()))
    }
}

#[derive(Clone, Debug)]
pub struct PlanApprovalPreparationV1 {
    pub frozen: super::DeclaredPlanningReviewOriginV1,
    pub lineage: PlanApprovalLineageV1,
    pub delta: PlanCommitmentDeltaV1,
}

impl Serialize for PlanApprovalPreparationV1 {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{Error, SerializeMap};
        let bundle = self.delta.source_bundle().map_err(S::Error::custom)?;
        let mut row = serializer.serialize_map(Some(4))?;
        row.serialize_entry("frozen", &self.frozen)?;
        row.serialize_entry("lineage", &self.lineage)?;
        row.serialize_entry("delta", &self.delta)?;
        row.serialize_entry("source_bundle", &bundle)?;
        row.end()
    }
}

/// Planning-checked exact request/candidate/lineage. No public constructor or
/// Deserialize; serialized roots cannot produce this value.
#[derive(Clone, Debug)]
pub struct CheckedPlanApprovalV1 {
    pub(super) request: PlanApprovalRequestV1,
    pub(super) preparation: PlanApprovalPreparationV1,
}

impl CheckedPlanApprovalV1 {
    pub fn origin(&self) -> &super::DeclaredPlanningReviewOriginV1 {
        &self.preparation.frozen
    }
    pub fn basis(&self) -> &PlanApprovalBasisV1 {
        &self.request.approval_basis
    }
    pub fn request_digest(&self) -> Result<Sha256Digest, PlanningError> {
        PlanDecisionRequestV1::Approval(self.request.clone()).request_digest()
    }
}

impl PlanApprovalBasisV1 {
    pub fn review_coverage_root(&self) -> &Sha256Digest {
        &self.review_coverage_root
    }
    pub fn expected_review_state_root(&self) -> &Sha256Digest {
        &self.expected_review_state_root
    }
    pub fn finding_batch_root(&self) -> &Sha256Digest {
        &self.finding_batch_root
    }
    pub fn participant_basis_root(&self) -> &Sha256Digest {
        &self.participant_basis_root
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct PlanApprovalReviewBindingV1 {
    pub request_digest: Sha256Digest,
    pub frozen_ref: PlanRef,
    pub frozen_candidate_root: Sha256Digest,
    pub frozen_event_digest: Sha256Digest,
    pub participant_basis_root: Sha256Digest,
    pub planning_root: PlanningStateRoot,
    pub review_coverage_root: Sha256Digest,
    pub review_state_root: Sha256Digest,
    pub finding_batch_root: Sha256Digest,
}

#[derive(Clone, Debug)]
pub struct PlanApprovalReviewQualificationV1 {
    pub(super) binding: PlanApprovalReviewBindingV1,
}

/// Derived correspondence is kept outside DeclaredPlanningReviewOriginV1, so
/// previously delivered Review matrix/result roots retain their exact inputs.
#[derive(Clone, Debug)]
pub struct CheckedApprovedPlanLineageV1 {
    pub(super) current_frozen: PlanRef,
    pub(super) current_candidate_root: Sha256Digest,
    pub(super) current_event_digest: Sha256Digest,
    pub(super) planning_root: PlanningStateRoot,
    pub(super) workspace_binding_digest: Sha256Digest,
    pub(super) previous_frozen: PlanRef,
}

impl CheckedApprovedPlanLineageV1 {
    pub fn previous_frozen(&self) -> &PlanRef {
        &self.previous_frozen
    }
    pub fn matches_origin(&self, origin: &super::DeclaredPlanningReviewOriginV1) -> bool {
        self.current_frozen == origin.record().reference
            && &self.current_candidate_root == origin.candidate_root()
            && self.current_event_digest == origin.source_event().event_digest
            && &self.planning_root == origin.planning_root()
            && &self.workspace_binding_digest == origin.current_binding()
            && origin.is_current()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlanningState {
    pub project_id: ProjectId,
    pub surveys: BTreeMap<SurveyId, Vec<SurveyRevisionRecord>>,
    pub plans: BTreeMap<PlanId, Vec<PlanRevisionRecord>>,
    pub selected_plan: Option<PlanRef>,
    pub root: PlanningStateRoot,
}

impl PlanningState {
    pub fn selected_plan(&self) -> Option<&PlanRef> {
        self.selected_plan.as_ref()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HumanConfirmation {
    pub actor: ActorRef,
    pub statement: ValidatedText,
}

/// Closed new-generation routes. Retired native envelopes are not variants.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum PlanCandidateRouteV1 {
    #[serde(rename = "plan_save_draft")]
    SaveDraft,
    #[serde(rename = "plan_freeze")]
    Freeze,
    #[serde(rename = "plan_revise")]
    ReviseFrozen,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DeclaredPlanConfirmationV1 {
    pub(super) actor_reference: keelume_model::DeclaredRef,
    pub(super) statement: ValidatedText,
}

/// Assertions about the actual predecessor Review prefix, not authorization.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanRevisionReviewBasisV1 {
    pub(super) expected_review_state_root: Sha256Digest,
    pub(super) finding_batch_root: Sha256Digest,
    pub(super) participant_basis_root: Sha256Digest,
}

impl PlanRevisionReviewBasisV1 {
    pub fn expected_review_state_root(&self) -> &Sha256Digest {
        &self.expected_review_state_root
    }
    pub fn finding_batch_root(&self) -> &Sha256Digest {
        &self.finding_batch_root
    }
    pub fn participant_basis_root(&self) -> &Sha256Digest {
        &self.participant_basis_root
    }
}

/// Strict, complete owner input. Decode original bytes with `from_json`.
/// No public constructor/Deserialize can bypass nested duplicate-key checks.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanCandidateRequestV1 {
    pub(super) protocol: String,
    pub(super) schema_version: u64,
    pub(super) generation_id: keelume_model::GenerationId,
    pub(super) project_id: ProjectId,
    pub(super) operation_id: Sha256Digest,
    pub(super) operation_epoch: keelume_model::OperationEpoch,
    pub(super) route: PlanCandidateRouteV1,
    pub(super) actor_reference: keelume_model::DeclaredRef,
    pub(super) author_reference: keelume_model::DeclaredRef,
    pub(super) confirmation: DeclaredPlanConfirmationV1,
    pub(super) expected_planning_root: PlanningStateRoot,
    pub(super) workspace_binding_digest: Sha256Digest,
    pub(super) previous: Option<PlanRef>,
    pub(super) candidate: PlanRevision,
    pub(super) markdown_body: String,
    pub(super) additional_contributions: Vec<keelume_model::DeclaredContributionV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) revision_basis: Option<PlanRevisionReviewBasisV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) commitment_correspondence: Option<Vec<PlanCommitmentCorrespondenceV1>>,
}

/// A proposed equivalence is candidate content, never approval authority.
/// Complete sources are derived from the canonical baseline and this Plan.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanCommitmentCorrespondenceV1 {
    pub(super) baseline_approved: PlanRef,
    pub(super) baseline_candidate_root: Sha256Digest,
    pub(super) equivalences: Vec<PlanCommitmentEquivalenceV1>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanCommitmentEquivalenceV1 {
    pub(super) before_sources: Vec<Sha256Digest>,
    pub(super) after_sources: Vec<Sha256Digest>,
    pub(super) reason: ValidatedText,
}

/// Derived for inspection from actual immutable canonical Plan declarations;
/// never accepted as caller-supplied proof or persisted as a second authority.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ResolvedPlanCommitmentCorrespondenceV1 {
    pub declaration: PlanCommitmentCorrespondenceV1,
    pub baseline: PlanRevisionRecord,
    pub before_sources: crate::planning::coverage::PlanCommitmentEndpointV3,
    pub after_sources: crate::planning::coverage::PlanCommitmentEndpointV3,
}

#[derive(Clone, Debug, Serialize)]
pub struct PlanCommitmentBaselineV1 {
    pub approved: PlanRevisionRecord,
    pub candidate_root: Sha256Digest,
    pub before_sources: crate::planning::coverage::PlanCommitmentEndpointV3,
}

/// Read-only inputs for a human/reviewer-authored correspondence. Neither
/// equality nor an Equivalent disposition is inferred from these sources.
#[derive(Clone, Debug)]
pub struct PlanCommitmentSourcePreparationV1 {
    pub candidate: PlanRevisionRecord,
    pub candidate_root: Sha256Digest,
    pub after_sources: crate::planning::coverage::PlanCommitmentEndpointV3,
    pub prior_approved: Option<PlanRef>,
    pub selected_plan: Option<PlanRef>,
    pub baselines: Vec<PlanCommitmentBaselineV1>,
}

impl Serialize for PlanCommitmentSourcePreparationV1 {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{Error, SerializeMap};
        let mut endpoints = vec![&self.after_sources];
        endpoints.extend(self.baselines.iter().map(|row| &row.before_sources));
        let bundle =
            crate::planning::coverage::PlanCommitmentSourceBundleV2::from_endpoints(&endpoints)
                .map_err(S::Error::custom)?;
        let mut row = serializer.serialize_map(Some(7))?;
        row.serialize_entry("candidate", &self.candidate)?;
        row.serialize_entry("candidate_root", &self.candidate_root)?;
        row.serialize_entry("after_sources", &self.after_sources)?;
        row.serialize_entry("prior_approved", &self.prior_approved)?;
        row.serialize_entry("selected_plan", &self.selected_plan)?;
        row.serialize_entry("baselines", &self.baselines)?;
        row.serialize_entry("source_bundle", &bundle)?;
        row.end()
    }
}

#[derive(Clone, Debug)]
pub struct CheckedPlanCommitmentCorrespondenceV1 {
    pub(super) current_frozen: PlanRef,
    pub(super) current_candidate_root: Sha256Digest,
    pub(super) current_event_digest: Sha256Digest,
    pub(super) planning_root: PlanningStateRoot,
    pub(super) workspace_binding_digest: Sha256Digest,
    pub(super) previous_frozen: Option<PlanRef>,
    pub(super) resolved: Vec<ResolvedPlanCommitmentCorrespondenceV1>,
    pub(super) previous_resolved: Vec<ResolvedPlanCommitmentCorrespondenceV1>,
    pub(super) changed_review_obligations: Vec<crate::CoverageObligationKeyV1>,
}

impl CheckedPlanCommitmentCorrespondenceV1 {
    pub fn resolved(&self) -> &[ResolvedPlanCommitmentCorrespondenceV1] {
        &self.resolved
    }
    pub fn previous_resolved(&self) -> &[ResolvedPlanCommitmentCorrespondenceV1] {
        &self.previous_resolved
    }
    pub fn changed_review_obligations(&self) -> &[crate::CoverageObligationKeyV1] {
        &self.changed_review_obligations
    }
    pub fn previous_frozen(&self) -> Option<&PlanRef> {
        self.previous_frozen.as_ref()
    }
    pub fn matches_origin(&self, origin: &super::DeclaredPlanningReviewOriginV1) -> bool {
        self.current_frozen == origin.record().reference
            && &self.current_candidate_root == origin.candidate_root()
            && self.current_event_digest == origin.source_event().event_digest
            && &self.planning_root == origin.planning_root()
            && &self.workspace_binding_digest == origin.current_binding()
            && origin.is_current()
    }
}

impl PlanCandidateRequestV1 {
    pub fn operation_key(&self) -> keelume_model::event::OperationKey {
        keelume_model::event::OperationKey {
            generation_id: self.generation_id().clone(),
            operation_epoch: self.operation_epoch(),
            operation_id: self.operation_id().clone(),
        }
    }
    pub fn operation_epoch(&self) -> keelume_model::OperationEpoch {
        self.operation_epoch
    }
    pub fn generation_id(&self) -> &keelume_model::GenerationId {
        &self.generation_id
    }
    pub fn project_id(&self) -> &ProjectId {
        &self.project_id
    }
    pub fn operation_id(&self) -> &Sha256Digest {
        &self.operation_id
    }
    pub fn route(&self) -> PlanCandidateRouteV1 {
        self.route
    }
    pub fn actor_reference(&self) -> &keelume_model::DeclaredRef {
        &self.actor_reference
    }
    pub fn author_reference(&self) -> &keelume_model::DeclaredRef {
        &self.author_reference
    }
    pub fn expected_planning_root(&self) -> &PlanningStateRoot {
        &self.expected_planning_root
    }
    pub fn workspace_binding_digest(&self) -> &Sha256Digest {
        &self.workspace_binding_digest
    }
    pub fn previous(&self) -> Option<&PlanRef> {
        self.previous.as_ref()
    }
    pub fn candidate(&self) -> &PlanRevision {
        &self.candidate
    }
    pub fn markdown_body(&self) -> &str {
        &self.markdown_body
    }
    pub fn revision_basis(&self) -> Option<&PlanRevisionReviewBasisV1> {
        self.revision_basis.as_ref()
    }
    pub fn commitment_correspondence(&self) -> Option<&[PlanCommitmentCorrespondenceV1]> {
        self.commitment_correspondence.as_deref()
    }
    pub fn candidate_ref(&self) -> PlanRef {
        PlanRef {
            plan_id: self.candidate.id.clone(),
            revision: self.candidate.revision,
        }
    }
}

/// Stored in the existing Plan revision row and covered by its Planning root.
/// The request contains the full candidate/body/author, not a semantic summary.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DeclaredPlanRevisionV1 {
    pub(super) request: PlanCandidateRequestV1,
    pub(super) candidate_root: Sha256Digest,
    pub(super) participant_basis: crate::identity::DeclaredParticipantBasisV1,
}

impl DeclaredPlanRevisionV1 {
    pub fn request(&self) -> &PlanCandidateRequestV1 {
        &self.request
    }
    pub fn candidate_root(&self) -> &Sha256Digest {
        &self.candidate_root
    }
    pub fn participant_basis(&self) -> &crate::identity::DeclaredParticipantBasisV1 {
        &self.participant_basis
    }
}

/// Closed operations for the new Plan decision owner, not general permissions.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanDecisionRouteV1 {
    PlanApprove,
    PlanSelect,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanDecisionTransportV1 {
    Direct,
    Relayed,
}

/// Cooperative declaration with the complete original text retained. Neither
/// its source reference nor its digest authenticates a human or proves that
/// structured restrictions faithfully interpret that text.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DeclaredHumanPlanDecisionV1 {
    pub(super) decision_id: Sha256Digest,
    pub(super) actor_reference: keelume_model::DeclaredRef,
    pub(super) subject_root: Sha256Digest,
    pub(super) statement: ValidatedText,
    pub(super) source_reference: ValidatedText,
    pub(super) original_text: String,
    /// Explicit null declares the complete original has no courier restriction;
    /// Some([]) forbids relay. A missing/unknown source is never decoded as None.
    pub(super) permitted_couriers: Option<Vec<keelume_model::DeclaredRef>>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanDecisionGrantV1 {
    pub(super) grant_id: Sha256Digest,
    pub(super) issuer_reference: keelume_model::DeclaredRef,
    pub(super) delegate_reference: keelume_model::DeclaredRef,
    pub(super) project_id: ProjectId,
    pub(super) plan_id: PlanId,
    pub(super) allowed_operations: Vec<PlanDecisionRouteV1>,
    /// Required nullable keys represent actual limits in the complete original.
    /// Null declares absence of that restriction, not absence of the original.
    pub(super) maximum_revision: Option<Revision>,
    pub(super) not_before_unix_ms: Option<u64>,
    pub(super) expires_at_unix_ms: Option<u64>,
    pub(super) permitted_couriers: Option<Vec<keelume_model::DeclaredRef>>,
    pub(super) statement: ValidatedText,
    pub(super) source_reference: ValidatedText,
    pub(super) original_text: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PlanDecisionGrantSourceV1 {
    Inline {
        grant: PlanDecisionGrantV1,
    },
    Recorded {
        operation_epoch: keelume_model::OperationEpoch,
        operation_id: Sha256Digest,
        grant_root: Sha256Digest,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "authority", rename_all = "snake_case")]
pub enum DeclaredPlanDecisionV1 {
    Human {
        transport: PlanDecisionTransportV1,
        original: DeclaredHumanPlanDecisionV1,
    },
    Delegated {
        transport: PlanDecisionTransportV1,
        decision_id: Sha256Digest,
        decision_maker_reference: keelume_model::DeclaredRef,
        subject_root: Sha256Digest,
        statement: ValidatedText,
        source_reference: ValidatedText,
        original_text: String,
        grant: PlanDecisionGrantSourceV1,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanGrantRevocationV1 {
    pub(super) grant_root: Sha256Digest,
    pub(super) effective_at_unix_ms: u64,
    pub(super) original: DeclaredHumanPlanDecisionV1,
}

/// Necessary declared authority facts, not completed decision/request history.
/// Originals are keyed once by their complete root. Recorded references retain
/// their actual occurrence, while the event receipt stays outside owner state.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub(super) struct PlanDecisionAuthorityV2 {
    pub(super) grants: BTreeMap<Sha256Digest, PlanDecisionGrantV1>,
    pub(super) occurrences: BTreeMap<
        keelume_model::OperationEpoch,
        BTreeMap<Sha256Digest, PlanDecisionGrantOccurrenceV2>,
    >,
    pub(super) revocations: Vec<PlanGrantRevocationV1>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct PlanDecisionGrantOccurrenceV2 {
    pub(super) sequence: u64,
    pub(super) grant_root: Sha256Digest,
}

impl PlanDecisionAuthorityV2 {
    /// Used only after the single decision policy accepted the complete input.
    /// Staging returns a new value so an error cannot partially install facts.
    pub(super) fn with_admitted(
        &self,
        request: &PlanDecisionRequestV1,
        sequence: u64,
        resolved_grant: Option<&PlanDecisionGrantV1>,
    ) -> Result<Self, PlanningError> {
        self.with_committed_facts(
            request.operation_epoch(),
            request.operation_id(),
            sequence,
            resolved_grant,
            &request.envelope().observed_revocations,
        )
    }

    pub(super) fn with_committed_facts(
        &self,
        operation_epoch: keelume_model::OperationEpoch,
        operation_id: &Sha256Digest,
        sequence: u64,
        resolved_grant: Option<&PlanDecisionGrantV1>,
        revocations: &[PlanGrantRevocationV1],
    ) -> Result<Self, PlanningError> {
        if sequence < 2 {
            return Err(PlanningError::new(
                PlanningErrorCode::InvalidEvent,
                "Plan decision authority needs a non-genesis event coordinate",
            ));
        }
        let mut next = self.clone();
        if let Some(grant) = resolved_grant {
            let grant_root = grant.root()?;
            if self
                .grants
                .values()
                .any(|saved| saved.grant_id == grant.grant_id && saved != grant)
                || self
                    .occurrences
                    .get(&operation_epoch)
                    .is_some_and(|rows| rows.contains_key(operation_id))
            {
                return Err(PlanningError::new(
                    PlanningErrorCode::OperationConflict,
                    "Plan decision authority occurrence or grant original already differs",
                ));
            }
            next.grants
                .entry(grant_root.clone())
                .or_insert_with(|| grant.clone());
            next.occurrences.entry(operation_epoch).or_default().insert(
                operation_id.clone(),
                PlanDecisionGrantOccurrenceV2 {
                    sequence,
                    grant_root,
                },
            );
        }
        for revocation in revocations {
            if !next.revocations.contains(revocation) {
                next.revocations.push(revocation.clone());
            }
        }
        Ok(next)
    }

    /// The historical diagnostic path supplies actual completed facts to the
    /// same policy used by current admission; it does not reconstruct authority
    /// from a present-day grant check or an adapter-assembled approval.
    pub(super) fn from_completed(
        history: &[super::CompletedPlanDecisionV1],
    ) -> Result<Self, PlanningError> {
        let mut facts = Self::default();
        for completed in history {
            facts = facts.with_admitted(
                &completed.request,
                completed.receipt.event().sequence,
                completed.resolved_grant.as_ref(),
            )?;
        }
        Ok(facts)
    }
}

/// Shell observations, not a capability or part of request identity. The event
/// retains them and replay verifies their exact original predecessor cut.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanAdmissionObservationV1 {
    pub(super) observed_at_unix_ms: u64,
    pub(super) prefix_sequence: u64,
    pub(super) prefix_event_digest: Sha256Digest,
}

impl PlanAdmissionObservationV1 {
    pub fn prefix_sequence(&self) -> u64 {
        self.prefix_sequence
    }
    pub fn prefix_event_digest(&self) -> &Sha256Digest {
        &self.prefix_event_digest
    }
    pub fn observed_at_unix_ms(&self) -> u64 {
        self.observed_at_unix_ms
    }

    pub fn new(
        observed_at_unix_ms: u64,
        prefix_sequence: u64,
        prefix_event_digest: Sha256Digest,
    ) -> Self {
        Self {
            observed_at_unix_ms,
            prefix_sequence,
            prefix_event_digest,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct PlanDecisionEnvelopeV1 {
    pub protocol: String,
    pub schema_version: u64,
    pub generation_id: keelume_model::GenerationId,
    pub project_id: ProjectId,
    pub operation_id: Sha256Digest,
    pub operation_epoch: keelume_model::OperationEpoch,
    pub route: PlanDecisionRouteV1,
    pub actor_reference: keelume_model::DeclaredRef,
    pub confirmation: DeclaredPlanConfirmationV1,
    pub expected_planning_root: PlanningStateRoot,
    pub workspace_binding_digest: Sha256Digest,
    pub observed_revocations: Vec<PlanGrantRevocationV1>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanApprovalBasisV1 {
    pub(super) frozen_candidate_root: Sha256Digest,
    pub(super) participant_basis_root: Sha256Digest,
    pub(super) review_coverage_root: Sha256Digest,
    pub(super) expected_review_state_root: Sha256Digest,
    pub(super) finding_batch_root: Sha256Digest,
    pub(super) previous_approved: Option<PlanRef>,
    pub(super) lineage_root: Sha256Digest,
    pub(super) commitment_delta_root: Sha256Digest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanCommitmentRelationV1 {
    Equivalent,
    Change,
    Remove,
    Add,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanCommitmentDispositionV1 {
    pub(super) before_sources: Vec<Sha256Digest>,
    pub(super) after_sources: Vec<Sha256Digest>,
    pub(super) relation: PlanCommitmentRelationV1,
    pub(super) reason: ValidatedText,
    pub(super) human_decision: Option<DeclaredHumanPlanDecisionV1>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanApprovalRequestV1 {
    #[serde(flatten)]
    pub(super) envelope: PlanDecisionEnvelopeV1,
    pub(super) frozen_ref: PlanRef,
    pub(super) candidate: PlanRevision,
    pub(super) markdown_body: String,
    pub(super) approval_basis: PlanApprovalBasisV1,
    pub(super) commitment_dispositions: Vec<PlanCommitmentDispositionV1>,
    pub(super) decision: DeclaredPlanDecisionV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanSelectionRequestV1 {
    #[serde(flatten)]
    pub(super) envelope: PlanDecisionEnvelopeV1,
    pub(super) previous_selection: Option<PlanRef>,
    pub(super) selected_plan: PlanRef,
    pub(super) approved_candidate_root: Sha256Digest,
    pub(super) selection_lineage_root: Sha256Digest,
    pub(super) commitment_delta_root: Sha256Digest,
    pub(super) approved_disposition_source: Option<PlanApprovalDispositionSourceV1>,
    pub(super) commitment_dispositions: Vec<PlanCommitmentDispositionV1>,
    pub(super) decision: DeclaredPlanDecisionV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanApprovalDispositionSourceV1 {
    pub(super) operation_epoch: keelume_model::OperationEpoch,
    pub(super) operation_id: Sha256Digest,
    pub(super) request_digest: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlanSelectionPreparationV1 {
    pub previous_selection: Option<PlanRef>,
    pub selected_plan: PlanRef,
    pub approved_candidate_root: Sha256Digest,
    pub selection_lineage_root: Sha256Digest,
    pub delta: PlanCommitmentDeltaV1,
    pub reusable_approval_dispositions: Option<PlanApprovalDispositionSourceV1>,
}

impl Serialize for PlanSelectionPreparationV1 {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{Error, SerializeMap};
        let bundle = self.delta.source_bundle().map_err(S::Error::custom)?;
        let mut row = serializer.serialize_map(Some(7))?;
        row.serialize_entry("previous_selection", &self.previous_selection)?;
        row.serialize_entry("selected_plan", &self.selected_plan)?;
        row.serialize_entry("approved_candidate_root", &self.approved_candidate_root)?;
        row.serialize_entry("selection_lineage_root", &self.selection_lineage_root)?;
        row.serialize_entry("delta", &self.delta)?;
        row.serialize_entry(
            "reusable_approval_dispositions",
            &self.reusable_approval_dispositions,
        )?;
        row.serialize_entry("source_bundle", &bundle)?;
        row.end()
    }
}

/// Exactly two owner operations, never a general request registry.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub enum PlanDecisionRequestV1 {
    Approval(PlanApprovalRequestV1),
    Selection(PlanSelectionRequestV1),
}

impl PlanDecisionRequestV1 {
    pub fn operation_key(&self) -> keelume_model::event::OperationKey {
        keelume_model::event::OperationKey {
            generation_id: self.generation_id().clone(),
            operation_epoch: self.operation_epoch(),
            operation_id: self.operation_id().clone(),
        }
    }
    pub fn operation_epoch(&self) -> keelume_model::OperationEpoch {
        self.envelope().operation_epoch
    }
    pub(super) fn envelope(&self) -> &PlanDecisionEnvelopeV1 {
        match self {
            Self::Approval(value) => &value.envelope,
            Self::Selection(value) => &value.envelope,
        }
    }
    pub fn generation_id(&self) -> &keelume_model::GenerationId {
        &self.envelope().generation_id
    }
    pub fn project_id(&self) -> &ProjectId {
        &self.envelope().project_id
    }
    pub fn operation_id(&self) -> &Sha256Digest {
        &self.envelope().operation_id
    }
    pub fn route(&self) -> PlanDecisionRouteV1 {
        self.envelope().route
    }
    pub fn actor_reference(&self) -> &keelume_model::DeclaredRef {
        &self.envelope().actor_reference
    }
    pub fn expected_planning_root(&self) -> &PlanningStateRoot {
        &self.envelope().expected_planning_root
    }
    pub fn workspace_binding_digest(&self) -> &Sha256Digest {
        &self.envelope().workspace_binding_digest
    }
    pub fn decision(&self) -> &DeclaredPlanDecisionV1 {
        match self {
            Self::Approval(value) => &value.decision,
            Self::Selection(value) => &value.decision,
        }
    }
    pub fn target(&self) -> PlanRef {
        match self {
            Self::Approval(value) => PlanRef {
                plan_id: value.candidate.id.clone(),
                revision: value.candidate.revision,
            },
            Self::Selection(value) => value.selected_plan.clone(),
        }
    }
}

/// Serializable binding for comparison, never deserialized as authorization.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct DeclaredRevisionAuthorizationBindingV1 {
    pub generation_id: keelume_model::GenerationId,
    pub project_id: ProjectId,
    pub previous_frozen: PlanRef,
    pub predecessor_event_digest: Sha256Digest,
    pub expected_planning_root: PlanningStateRoot,
    pub predecessor_candidate_root: Sha256Digest,
    pub predecessor_participant_basis_root: Sha256Digest,
    pub review_state_root: Sha256Digest,
    pub finding_batch_root: Sha256Digest,
    pub replacement_request_digest: Sha256Digest,
    pub replacement_candidate_root: Sha256Digest,
    pub replacement_participant_basis_root: Sha256Digest,
    pub workspace_binding_digest: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CandidateRevisionAuthorization {
    pub(super) declared_binding: Option<DeclaredRevisionAuthorizationBindingV1>,
    review_provenance: Option<crate::identity::PlanReviewProvenance>,
    previous_frozen: PlanRef,
    previous_semantic_digest: Sha256Digest,
    changes_requested_review_root: Sha256Digest,
    finding_batch_root: Sha256Digest,
    replacement_semantic_digest: Sha256Digest,
    workspace_binding_digest: Sha256Digest,
}

impl CandidateRevisionAuthorization {
    pub(crate) fn review_provenance(&self) -> Option<&crate::identity::PlanReviewProvenance> {
        self.review_provenance.as_ref()
    }
    pub(crate) fn with_review_provenance(
        mut self,
        proof: Option<crate::identity::PlanReviewProvenance>,
    ) -> Result<Self, PlanningError> {
        if let Some(proof) = &proof {
            proof
                .validate()
                .map_err(|code| PlanningError::new(PlanningErrorCode::InvalidEvent, code))?;
            if proof.frozen_ref() != &self.previous_frozen
                || proof.candidate_semantic_digest() != &self.previous_semantic_digest
                || proof.workspace_binding_digest() != &self.workspace_binding_digest
            {
                return Err(PlanningError::new(
                    PlanningErrorCode::InvalidEvent,
                    "review provenance binding",
                ));
            }
        }
        self.review_provenance = proof;
        Ok(self)
    }
    pub(crate) fn new(
        previous_frozen: PlanRef,
        previous_semantic_digest: Sha256Digest,
        changes_requested_review_root: Sha256Digest,
        finding_batch_root: Sha256Digest,
        replacement_semantic_digest: Sha256Digest,
        workspace_binding_digest: Sha256Digest,
    ) -> Result<Self, PlanningError> {
        validate_authorization_digests([
            &previous_semantic_digest,
            &changes_requested_review_root,
            &finding_batch_root,
            &replacement_semantic_digest,
            &workspace_binding_digest,
        ])?;
        Ok(Self {
            declared_binding: None,
            review_provenance: None,
            previous_frozen,
            previous_semantic_digest,
            changes_requested_review_root,
            finding_batch_root,
            replacement_semantic_digest,
            workspace_binding_digest,
        })
    }

    pub(crate) fn previous_frozen(&self) -> &PlanRef {
        &self.previous_frozen
    }

    pub(crate) fn previous_semantic_digest(&self) -> &Sha256Digest {
        &self.previous_semantic_digest
    }

    pub(crate) fn changes_requested_review_root(&self) -> &Sha256Digest {
        &self.changes_requested_review_root
    }

    pub(crate) fn finding_batch_root(&self) -> &Sha256Digest {
        &self.finding_batch_root
    }

    pub(crate) fn replacement_semantic_digest(&self) -> &Sha256Digest {
        &self.replacement_semantic_digest
    }

    pub(crate) fn workspace_binding_digest(&self) -> &Sha256Digest {
        &self.workspace_binding_digest
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FrozenCandidateAuthorization {
    review_provenance: Option<crate::identity::PlanReviewProvenance>,
    reviewed_frozen: PlanRef,
    candidate_semantic_digest: Sha256Digest,
    review_coverage_root: Sha256Digest,
    publication_decision_root: Sha256Digest,
    workspace_binding_digest: Sha256Digest,
}

impl FrozenCandidateAuthorization {
    pub(crate) fn review_provenance(&self) -> Option<&crate::identity::PlanReviewProvenance> {
        self.review_provenance.as_ref()
    }
    pub(crate) fn with_review_provenance(
        mut self,
        proof: Option<crate::identity::PlanReviewProvenance>,
    ) -> Result<Self, PlanningError> {
        if let Some(proof) = &proof {
            proof
                .validate()
                .map_err(|code| PlanningError::new(PlanningErrorCode::InvalidEvent, code))?;
            if proof.frozen_ref() != &self.reviewed_frozen
                || proof.candidate_semantic_digest() != &self.candidate_semantic_digest
                || proof.workspace_binding_digest() != &self.workspace_binding_digest
                || proof.review_coverage_root() != &self.review_coverage_root
            {
                return Err(PlanningError::new(
                    PlanningErrorCode::InvalidEvent,
                    "review provenance binding",
                ));
            }
        }
        self.review_provenance = proof;
        Ok(self)
    }
    pub(crate) fn new(
        reviewed_frozen: PlanRef,
        candidate_semantic_digest: Sha256Digest,
        review_coverage_root: Sha256Digest,
        publication_decision_root: Sha256Digest,
        workspace_binding_digest: Sha256Digest,
    ) -> Result<Self, PlanningError> {
        validate_authorization_digests([
            &candidate_semantic_digest,
            &review_coverage_root,
            &publication_decision_root,
            &workspace_binding_digest,
        ])?;
        Ok(Self {
            review_provenance: None,
            reviewed_frozen,
            candidate_semantic_digest,
            review_coverage_root,
            publication_decision_root,
            workspace_binding_digest,
        })
    }

    pub(crate) fn reviewed_frozen(&self) -> &PlanRef {
        &self.reviewed_frozen
    }

    pub(crate) fn candidate_semantic_digest(&self) -> &Sha256Digest {
        &self.candidate_semantic_digest
    }

    pub(crate) fn review_coverage_root(&self) -> &Sha256Digest {
        &self.review_coverage_root
    }

    pub(crate) fn publication_decision_root(&self) -> &Sha256Digest {
        &self.publication_decision_root
    }

    pub(crate) fn workspace_binding_digest(&self) -> &Sha256Digest {
        &self.workspace_binding_digest
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SupersessionAuthorization {
    previous_approved: PlanRef,
    candidate_semantic_digest: Sha256Digest,
    supersession_decision_root: Sha256Digest,
}

impl SupersessionAuthorization {
    pub(crate) fn new(
        previous_approved: PlanRef,
        candidate_semantic_digest: Sha256Digest,
        supersession_decision_root: Sha256Digest,
    ) -> Result<Self, PlanningError> {
        validate_authorization_digests([&candidate_semantic_digest, &supersession_decision_root])?;
        Ok(Self {
            previous_approved,
            candidate_semantic_digest,
            supersession_decision_root,
        })
    }

    pub(crate) fn previous_approved(&self) -> &PlanRef {
        &self.previous_approved
    }

    pub(crate) fn candidate_semantic_digest(&self) -> &Sha256Digest {
        &self.candidate_semantic_digest
    }

    pub(crate) fn supersession_decision_root(&self) -> &Sha256Digest {
        &self.supersession_decision_root
    }
}

fn validate_authorization_digests<'a>(
    digests: impl IntoIterator<Item = &'a Sha256Digest>,
) -> Result<(), PlanningError> {
    if digests.into_iter().any(|digest| digest.as_str().is_empty()) {
        return Err(PlanningError::new(
            PlanningErrorCode::PublicationRequired,
            "authorization roots must be non-empty SHA-256 digests",
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PlanningCommand {
    SaveSurveyDraft {
        previous: Option<SurveyRevisionRef>,
        candidate: SurveyDraftRevision,
        markdown_body: String,
    },
    SavePlanDraft {
        previous: Option<PlanRef>,
        candidate: PlanRevision,
        markdown_body: String,
    },
    FreezePlan {
        previous: PlanRef,
        candidate: PlanRevision,
        markdown_body: String,
    },
    ReviseFrozenPlan {
        authorization: CandidateRevisionAuthorization,
        candidate: PlanRevision,
        markdown_body: String,
    },
    ApprovePlan {
        authorization: FrozenCandidateAuthorization,
        candidate: PlanRevision,
        markdown_body: String,
    },
    SupersedePlan {
        authorization: SupersessionAuthorization,
        candidate: PlanRevision,
        markdown_body: String,
    },
    SelectPlan {
        previous_selection: Option<PlanRef>,
        selected_plan: PlanRef,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlanningCommandEnvelope {
    pub operation_id: Sha256Digest,
    pub actor: ActorRef,
    pub expected_root: PlanningStateRoot,
    pub confirmation: HumanConfirmation,
    pub command: PlanningCommand,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlanningReceipt {
    pub event: EventReceipt,
    pub artifact: Option<ArtifactRef>,
    pub planning_root: PlanningStateRoot,
    pub selected_plan: Option<PlanRef>,
}
