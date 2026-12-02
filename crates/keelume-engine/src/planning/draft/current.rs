//! Planning's necessary current records, separate from historical requests.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

use keelume_model::artifact::{ArtifactRef, PublishedArtifact};
use keelume_model::canonical::{CanonicalJson, CanonicalPayload};
use keelume_model::current::{
    BeforeRoots, CurrentEventPayload, OwnerDelta, OwnerState, profile::CurrentOwner,
};
use keelume_model::declaration::DeclarationPayload;
use keelume_model::event::{EventReceipt, OperationAddress, StoredEvent};
use keelume_model::{
    DeclarationState, DeclaredContributionRoleV1, DeclaredContributionTargetV1,
    DeclaredContributionV1, DeclaredRef, GenerationId, PlanId, PlanRef, PlanRevision, Project,
    Sha256Digest, canonicalize_json_value_v1,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{
    PlanCandidateRouteV1, PlanCommitmentCorrespondenceV1, PlanningError, PlanningErrorCode,
    PlanningStateRoot, codec, publication, reducer,
};
use crate::identity::DeclaredParticipantBasisV1;
use crate::planning::coverage::{
    CheckedPlanComputationV1, PlanCommitmentEndpointV3, PlanSourceAssignmentPairEq,
};

/// The finite Planning continuation demand at one already acquired event cut.
/// It borrows that cut; it is neither current qualification nor write authority.
/// The shell supplies originals from its own source, never a different live view.
pub struct PlanningCommittedReadV1<'a> {
    planning: &'a PlanningCurrentV2,
    event: &'a StoredEvent,
    payload: &'a CurrentEventPayload,
    kind: PlanningCommittedKindV1,
    primary: Option<ArtifactRef>,
}

#[derive(Clone, Copy)]
enum PlanningCommittedKindV1 {
    Candidate,
    Decision,
    Issue,
}

/// The primary original has been matched; only a candidate's retained head
/// approval can add a second original. No caller-selected continuation is stored.
pub struct PreparedPlanningCommittedV1<'a> {
    read: PlanningCommittedReadV1<'a>,
    primary: Option<Arc<PublishedArtifact>>,
    approval: Option<(PlanRef, ArtifactRef)>,
}

impl<'a> PlanningCommittedReadV1<'a> {
    pub fn primary_reference(&self) -> Option<&ArtifactRef> {
        self.primary.as_ref()
    }

    pub fn resolve_primary(
        self,
        original: Option<Arc<PublishedArtifact>>,
    ) -> Result<PreparedPlanningCommittedV1<'a>, PlanningError> {
        match (&self.primary, &original) {
            (None, None) => {}
            (Some(expected), Some(actual)) if expected == &actual.reference => {}
            _ => return Err(invalid("Planning continuation primary original differs")),
        }
        let approval = match self.kind {
            PlanningCommittedKindV1::Candidate => {
                let Some(original) = original.as_ref() else {
                    return Err(invalid("Planning candidate primary original is absent"));
                };
                let DeclarationPayload::Plan(candidate) = &original.payload else {
                    return Err(invalid("Planning publication dependency is not Plan"));
                };
                self.planning
                    .head_approval_dependency(&candidate.id)
                    .map(|(reference, artifact)| (reference, artifact.clone()))
            }
            PlanningCommittedKindV1::Decision | PlanningCommittedKindV1::Issue => None,
        };
        Ok(PreparedPlanningCommittedV1 {
            read: self,
            primary: original,
            approval,
        })
    }
}

impl PreparedPlanningCommittedV1<'_> {
    pub fn approval_reference(&self) -> Option<&ArtifactRef> {
        self.approval.as_ref().map(|(_, artifact)| artifact)
    }

    /// Fold the admitted historical event with its exact originals. Each
    /// existing reducer retains its own event, before/after-root and receipt
    /// checks; this does not run today's Issue or permission gates on history.
    pub fn fold(
        self,
        original: Option<Arc<PublishedArtifact>>,
    ) -> Result<PlanningCurrentV2, PlanningError> {
        let approved = match (self.approval, original) {
            (None, None) => None,
            (Some((reference, expected)), Some(actual)) if expected == actual.reference => {
                Some(self.read.planning.resolve_approved(&reference, actual)?)
            }
            _ => return Err(invalid("Planning continuation approval original differs")),
        };
        match self.read.kind {
            PlanningCommittedKindV1::Candidate => {
                self.read.planning.apply_committed_delta_with_approved(
                    self.read.event,
                    self.read.payload,
                    self.primary
                        .ok_or_else(|| invalid("Planning candidate original is absent"))?,
                    approved.as_ref(),
                )
            }
            PlanningCommittedKindV1::Decision => self.read.planning.apply_committed_decision(
                self.read.event,
                self.read.payload,
                self.primary
                    .ok_or_else(|| invalid("Planning decision original is absent"))?,
            ),
            PlanningCommittedKindV1::Issue => self
                .read
                .planning
                .apply_committed_issue(self.read.event, self.read.payload),
        }
    }
}

impl PlanningCurrentV2 {
    /// One owner selects the required originals and reducer for an ordinary
    /// committed Planning event. Retirement is restored through its base, not
    /// admitted here; unknown routes never become a no-op.
    pub fn committed_event_read<'a>(
        &'a self,
        event: &'a StoredEvent,
        payload: &'a CurrentEventPayload,
    ) -> Result<PlanningCommittedReadV1<'a>, PlanningError> {
        let (kind, primary) = match payload.route.as_str() {
            "plan_save_draft" | "plan_freeze" | "plan_revise" => {
                let [reference] = event.artifacts.as_slice() else {
                    return Err(invalid(
                        "Planning candidate event requires one actual artifact",
                    ));
                };
                (PlanningCommittedKindV1::Candidate, Some(reference.clone()))
            }
            "plan_approve" | "plan_select" => (
                PlanningCommittedKindV1::Decision,
                Some(self.committed_decision_dependency(event, payload)?),
            ),
            "issue_record" | "issue_change" => (PlanningCommittedKindV1::Issue, None),
            _ => {
                return Err(invalid(
                    "Planning continuation requires an ordinary Planning route",
                ));
            }
        };
        Ok(PlanningCommittedReadV1 {
            planning: self,
            event,
            payload,
            kind,
            primary,
        })
    }
}

/// An event coordinate, not a receipt. No event digest enters a joint owner root.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanningCurrentCoordinateV2 {
    operation_epoch: keelume_model::OperationEpoch,
    operation_id: Sha256Digest,
    sequence: u64,
}

impl PlanningCurrentCoordinateV2 {
    pub fn operation_epoch(&self) -> keelume_model::OperationEpoch {
        self.operation_epoch
    }
    pub fn operation_id(&self) -> &Sha256Digest {
        &self.operation_id
    }
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct CurrentPlanMetadataV2 {
    artifact: ArtifactRef,
    coordinate: PlanningCurrentCoordinateV2,
    route: PlanCandidateRouteV1,
    previous: Option<PlanRef>,
    actor_reference: DeclaredRef,
    author_reference: DeclaredRef,
    workspace_binding_digest: Sha256Digest,
    request_fingerprint: Sha256Digest,
    commitment_correspondence: Option<Vec<PlanCommitmentCorrespondenceV1>>,
}

/// Immutable same-cut source plus the small facts absent from its declaration.
#[derive(Clone, Debug)]
pub struct CurrentPlanRecordV2 {
    artifact: Arc<PublishedArtifact>,
    metadata: CurrentPlanMetadataV2,
    participant_basis: DeclaredParticipantBasisV1,
    computation: OnceLock<Arc<CheckedPlanComputationV1>>,
}

impl PartialEq for CurrentPlanRecordV2 {
    fn eq(&self, other: &Self) -> bool {
        self.artifact == other.artifact
            && self.metadata == other.metadata
            && self.participant_basis == other.participant_basis
    }
}
impl Eq for CurrentPlanRecordV2 {}

impl CurrentPlanRecordV2 {
    fn computation(
        &self,
        project: &Project,
    ) -> Result<Arc<CheckedPlanComputationV1>, PlanningError> {
        if let Some(checked) = self.computation.get() {
            if checked.project() != project {
                return Err(invalid(
                    "checked candidate belongs to another complete Project",
                ));
            }
            return Ok(Arc::clone(checked));
        }
        let compiled = if self.candidate().state == DeclarationState::Frozen {
            reducer::require_complete_declared_candidate(project, self.candidate())?
        } else {
            crate::CoverageCompiler::checked(project, self.candidate()).map_err(invalid)?
        };
        let checked = compiled
            .bind_original(Arc::clone(&self.artifact))
            .map_err(invalid)?;
        let _ = self.computation.set(Arc::clone(&checked));
        Ok(Arc::clone(
            self.computation.get().expect("checked candidate installed"),
        ))
    }
    pub fn candidate(&self) -> &PlanRevision {
        match &self.artifact.payload {
            DeclarationPayload::Plan(candidate) => candidate,
            _ => unreachable!("checked current Plan dependency"),
        }
    }
    pub fn reference(&self) -> PlanRef {
        PlanRef {
            plan_id: self.candidate().id.clone(),
            revision: self.candidate().revision,
        }
    }
    pub fn artifact(&self) -> &PublishedArtifact {
        &self.artifact
    }
    pub fn markdown_body(&self) -> &str {
        &self.artifact.markdown_body
    }
    pub fn coordinate(&self) -> &PlanningCurrentCoordinateV2 {
        &self.metadata.coordinate
    }
    pub fn route(&self) -> PlanCandidateRouteV1 {
        self.metadata.route
    }
    pub fn previous(&self) -> Option<&PlanRef> {
        self.metadata.previous.as_ref()
    }
    pub fn participant_basis(&self) -> &DeclaredParticipantBasisV1 {
        &self.participant_basis
    }
    pub fn candidate_content_root(&self) -> &Sha256Digest {
        self.participant_basis.content_root()
    }
    pub fn request_fingerprint(&self) -> &Sha256Digest {
        &self.metadata.request_fingerprint
    }
    pub fn workspace_binding_digest(&self) -> &Sha256Digest {
        &self.metadata.workspace_binding_digest
    }
    pub fn commitment_correspondence(&self) -> Option<&[PlanCommitmentCorrespondenceV1]> {
        self.metadata.commitment_correspondence.as_deref()
    }
}

/// Necessary conclusion of an admitted approval. The Approved declaration is
/// an exact artifact dependency; a request body and historical review packets
/// are not copied into this metadata.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct CurrentApprovalMetadataV2 {
    artifact: ArtifactRef,
    coordinate: PlanningCurrentCoordinateV2,
    actor_reference: DeclaredRef,
    workspace_binding_digest: Sha256Digest,
    request_fingerprint: Sha256Digest,
    frozen_ref: PlanRef,
    candidate_content_root: Sha256Digest,
    approval_basis: super::PlanApprovalBasisV1,
    decision: super::DeclaredPlanDecisionV1,
    decision_subject_root: Sha256Digest,
    commitment_dispositions: Vec<super::PlanCommitmentDispositionV1>,
    before_commitments_root: Sha256Digest,
    after_commitments_root: Sha256Digest,
    reviewed_correspondence: Option<Vec<PlanCommitmentCorrespondenceV1>>,
    review_result_roots: Vec<Sha256Digest>,
    observed_at_unix_ms: u64,
}

/// A genuine approval retained by the Planning owner. There is deliberately no
/// public constructor or Deserialize implementation for this capability.
#[derive(Clone, Debug)]
pub struct CurrentApprovedPlanV2 {
    artifact: Option<Arc<PublishedArtifact>>,
    metadata: CurrentApprovalMetadataV2,
    participant_basis: DeclaredParticipantBasisV1,
    computation: Option<Arc<CheckedPlanComputationV1>>,
}

impl PartialEq for CurrentApprovedPlanV2 {
    fn eq(&self, other: &Self) -> bool {
        self.artifact == other.artifact
            && self.metadata == other.metadata
            && self.participant_basis == other.participant_basis
    }
}
impl Eq for CurrentApprovedPlanV2 {}

impl CurrentApprovedPlanV2 {
    pub(crate) fn computation(&self) -> Result<&Arc<CheckedPlanComputationV1>, PlanningError> {
        self.artifact()?;
        self.computation
            .as_ref()
            .ok_or_else(|| invalid("Approved original lacks its checked computation"))
    }
    pub fn as_json(&self) -> Value {
        json!({"reference":self.reference(),"artifact":self.metadata.artifact,"coordinate":self.metadata.coordinate,
            "candidate_root":self.metadata.candidate_content_root,"approval":self.metadata,"participant_basis":self.participant_basis})
    }
    pub fn candidate(&self) -> Result<&PlanRevision, PlanningError> {
        match &self.artifact()?.payload {
            DeclarationPayload::Plan(candidate) => Ok(candidate),
            _ => unreachable!("checked Approved Plan dependency"),
        }
    }
    pub fn reference(&self) -> PlanRef {
        PlanRef {
            plan_id: self.metadata.frozen_ref.plan_id.clone(),
            revision: keelume_model::Revision::new(self.metadata.frozen_ref.revision.get() + 1)
                .expect("checked Approved successor revision"),
        }
    }
    pub fn artifact(&self) -> Result<&PublishedArtifact, PlanningError> {
        self.artifact.as_deref().ok_or_else(|| {
            invalid("this Approved body was not acquired for the exact current operation")
        })
    }
    pub fn artifact_reference(&self) -> &ArtifactRef {
        &self.metadata.artifact
    }
    pub fn coordinate(&self) -> &PlanningCurrentCoordinateV2 {
        &self.metadata.coordinate
    }
    pub fn candidate_content_root(&self) -> &Sha256Digest {
        &self.metadata.candidate_content_root
    }
    pub fn participant_basis(&self) -> &DeclaredParticipantBasisV1 {
        &self.participant_basis
    }
    pub fn reviewed_frozen(&self) -> &PlanRef {
        &self.metadata.frozen_ref
    }
    pub fn request_fingerprint(&self) -> &Sha256Digest {
        &self.metadata.request_fingerprint
    }
}

/// One actual selection occurrence, not an ever-growing selection timeline.
/// The finite original selection request contains the important decision text
/// and exact before bindings, but no candidate body, packet or embedded history.
/// The actual committed receipt is retained outside the semantic-root projection.
/// Store's checked base/content bytes bind receipt digests; semantic after-roots
/// cannot include their own event receipt without a digest cycle.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CurrentPlanSelectionV2 {
    coordinate: PlanningCurrentCoordinateV2,
    request: super::PlanSelectionRequestV1,
    observation: super::PlanAdmissionObservationV1,
    previous_occurrence_root: Option<Sha256Digest>,
    occurrence_root: Sha256Digest,
    receipt: Option<EventReceipt>,
}

impl CurrentPlanSelectionV2 {
    fn semantic_value(&self) -> Value {
        let mut value = json!(self);
        value
            .as_object_mut()
            .expect("closed selection facts")
            .remove("receipt");
        value
    }
    pub fn coordinate(&self) -> &PlanningCurrentCoordinateV2 {
        &self.coordinate
    }
    pub fn selected_plan(&self) -> &PlanRef {
        &self.request.selected_plan
    }
    pub fn previous_selection(&self) -> Option<&PlanRef> {
        self.request.previous_selection.as_ref()
    }
    pub fn occurrence_root(&self) -> &Sha256Digest {
        &self.occurrence_root
    }
    pub fn request_fingerprint(&self) -> Result<Sha256Digest, PlanningError> {
        super::PlanDecisionRequestV1::Selection(self.request.clone()).request_digest()
    }
}

/// Borrowed view issued only by Planning from its exact current selected
/// occurrence and retained direct approval. It grants no workspace/lease.
pub struct SelectedApprovedPlanV2<'a> {
    project: &'a Project,
    generation_id: &'a GenerationId,
    approval: &'a CurrentApprovedPlanV2,
    selection: &'a CurrentPlanSelectionV2,
}

impl SelectedApprovedPlanV2<'_> {
    pub fn project(&self) -> &Project {
        self.project
    }
    pub fn generation_id(&self) -> &GenerationId {
        self.generation_id
    }
    pub fn approval(&self) -> &CurrentApprovedPlanV2 {
        self.approval
    }
    pub fn selection(&self) -> &CurrentPlanSelectionV2 {
        self.selection
    }
}

/// One current Planning state. Candidate continuation and retained direct
/// approvals have different lifetimes; immutable artifact bodies are shared.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlanningCurrentV2 {
    project: Project,
    generation_id: GenerationId,
    plans: BTreeMap<PlanId, Vec<Arc<CurrentPlanRecordV2>>>,
    approvals: BTreeMap<PlanId, Vec<Arc<CurrentApprovedPlanV2>>>,
    selection: Option<CurrentPlanSelectionV2>,
    decision_authority: super::PlanDecisionAuthorityV2,
    issues: IssueBookV1,
    root: PlanningStateRoot,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawState {
    plans: Vec<RawRecord>,
    approvals: Vec<RawRecord>,
    selection: Value,
    decision_authority: Value,
    issues: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRecord {
    metadata: Value,
    participant_basis: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCoordinate {
    operation_epoch: u64,
    operation_id: String,
    sequence: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMetadata {
    artifact: Value,
    coordinate: RawCoordinate,
    route: String,
    previous: Value,
    actor_reference: String,
    author_reference: String,
    workspace_binding_digest: String,
    request_fingerprint: String,
    commitment_correspondence: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawApprovalMetadata {
    artifact: Value,
    coordinate: RawCoordinate,
    actor_reference: String,
    workspace_binding_digest: String,
    request_fingerprint: String,
    frozen_ref: Value,
    candidate_content_root: String,
    approval_basis: Value,
    decision: Value,
    decision_subject_root: String,
    commitment_dispositions: Vec<Value>,
    before_commitments_root: String,
    after_commitments_root: String,
    reviewed_correspondence: Value,
    review_result_roots: Vec<String>,
    observed_at_unix_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDecisionObservation {
    observed_at_unix_ms: u64,
    prefix_sequence: u64,
    prefix_event_digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSelection {
    coordinate: RawCoordinate,
    request: Value,
    observation: RawDecisionObservation,
    previous_occurrence_root: Value,
    occurrence_root: String,
    receipt: Value,
}

fn decode_state(source: &CanonicalPayload) -> Result<RawState, PlanningError> {
    let value = source.as_value();
    if !value
        .as_object()
        .is_some_and(|row| row.contains_key("selection"))
    {
        return Err(invalid(
            "Planning current needs an explicit nullable selection",
        ));
    }
    serde_json::from_value(value.clone()).map_err(invalid)
}

impl PlanningCurrentV2 {
    /// Planning's current state/delta version, not an input-negotiated capability.
    pub const SUPPORTED_CURRENT_VERSION: u64 = 6;

    /// Presentation of an already Store-verified historical event. This is
    /// neither current admission nor reconstruction of a retired declaration.
    pub fn history_conclusion(
        &self,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
    ) -> Result<Value, PlanningError> {
        payload.validate().map_err(invalid)?;
        require_public_planning_event(&payload, event)?;
        match payload.route.as_str() {
            "issue_record" | "issue_change" => self.issue_history_conclusion(event, payload),
            "plan_approve" | "plan_select" => {
                let (_, delta) = self.decode_decision_delta(event, payload)?;
                Ok(match delta {
                    CurrentDecisionDeltaV2::Approval {
                        metadata,
                        resolved_grant,
                        observed_revocations,
                        ..
                    } => json!({
                        "kind":"plan_approval","frozen_ref":metadata.frozen_ref,"artifact":metadata.artifact,
                        "decision":metadata.decision,"decision_subject_root":metadata.decision_subject_root,
                        "commitment_dispositions":metadata.commitment_dispositions,"resolved_grant":resolved_grant,
                        "observed_revocations":observed_revocations,"review_result_roots":metadata.review_result_roots,
                        "observed_at_unix_ms":metadata.observed_at_unix_ms,
                    }),
                    CurrentDecisionDeltaV2::Selection {
                        selection,
                        resolved_grant,
                    } => json!({
                        "kind":"plan_selection","previous_selection":selection.request.previous_selection,
                        "selected_plan":selection.request.selected_plan,"occurrence_root":selection.occurrence_root,
                        "decision":selection.request.decision,"commitment_dispositions":selection.request.commitment_dispositions,
                        "approved_disposition_source":selection.request.approved_disposition_source,
                        "resolved_grant":resolved_grant,"observed_revocations":selection.request.envelope.observed_revocations,
                        "observed_at_unix_ms":selection.observation.observed_at_unix_ms(),
                    }),
                })
            }
            "plan_save_draft" | "plan_freeze" | "plan_revise" => {
                let delta = payload
                    .deltas
                    .iter()
                    .find(|row| row.owner == CurrentOwner::Planning)
                    .ok_or_else(|| invalid("historical Plan candidate has no Planning delta"))?;
                if delta.delta_version != PlanningCurrentV2::SUPPORTED_CURRENT_VERSION {
                    return Err(invalid("unsupported historical Planning delta"));
                }
                let raw: RawDelta =
                    serde_json::from_slice(delta.payload.as_bytes()).map_err(invalid)?;
                let metadata = decode_metadata(raw.metadata)?;
                if event.generation_id != self.generation_id
                    || metadata.coordinate.operation_epoch
                        != payload.operation_address.operation().operation_epoch
                    || metadata.coordinate.operation_id != event.operation_id
                    || metadata.coordinate.sequence != event.sequence
                    || metadata.request_fingerprint != payload.request_fingerprint
                    || metadata.actor_reference != event.actor
                    || event.action.as_str() != codec::DECLARED_PLAN_ACTION
                    || payload.route.as_str() != current_route_name(metadata.route)
                    || event.artifacts.as_slice() != [metadata.artifact.clone()]
                {
                    return Err(invalid(
                        "historical candidate metadata differs from its event",
                    ));
                }
                Ok(
                    json!({"kind":"plan_candidate","artifact":metadata.artifact,"previous":metadata.previous,
                    "author_reference":metadata.author_reference,"commitment_correspondence":metadata.commitment_correspondence}),
                )
            }
            _ => Err(invalid("unsupported Planning history route")),
        }
    }

    pub fn empty(project: Project, generation_id: GenerationId) -> Result<Self, PlanningError> {
        let plans = BTreeMap::new();
        let approvals = BTreeMap::new();
        let selection = None;
        let decision_authority = super::PlanDecisionAuthorityV2::default();
        let issues = IssueBookV1::default();
        let root = current_root(
            &project,
            &generation_id,
            &plans,
            &approvals,
            &selection,
            &decision_authority,
            &issues,
        )?;
        Ok(Self {
            project,
            generation_id,
            plans,
            approvals,
            selection,
            decision_authority,
            issues,
            root,
        })
    }

    pub fn project(&self) -> &Project {
        &self.project
    }
    pub fn generation_id(&self) -> &GenerationId {
        &self.generation_id
    }
    pub fn root(&self) -> &PlanningStateRoot {
        &self.root
    }
    pub fn approved(&self, reference: &PlanRef) -> Option<&CurrentApprovedPlanV2> {
        self.approvals
            .get(&reference.plan_id)?
            .iter()
            .find(|row| row.reference() == *reference)
            .map(Arc::as_ref)
    }
    /// Selection for one named operation, not a scan of historical Plan bodies.
    pub fn approval_dependency(&self, reference: &PlanRef) -> Result<&ArtifactRef, PlanningError> {
        self.approved(reference)
            .map(CurrentApprovedPlanV2::artifact_reference)
            .ok_or_else(|| invalid("requested direct approval is absent"))
    }
    /// The shell must acquire this exact artifact under its existing same-cut
    /// Store source guard. The returned body is transient and grants no write.
    pub fn resolve_approved(
        &self,
        reference: &PlanRef,
        artifact: Arc<PublishedArtifact>,
    ) -> Result<CurrentApprovedPlanV2, PlanningError> {
        let retained = self
            .approved(reference)
            .ok_or_else(|| invalid("requested direct approval is absent"))?;
        if retained.artifact.as_deref() == Some(artifact.as_ref()) {
            let checked = retained.computation()?;
            if checked.project() != &self.project || checked.original() != artifact.as_ref() {
                return Err(invalid(
                    "retained computation differs from the complete acquired original",
                ));
            }
            return Ok(retained.clone());
        }
        restore_approved(
            &self.project,
            &self.generation_id,
            retained.coordinate().sequence(),
            retained.metadata.clone(),
            retained.participant_basis.clone(),
            artifact,
        )
    }
    fn require_approved_source<'a>(
        &self,
        expected: Option<&PlanRef>,
        supplied: Option<&'a CurrentApprovedPlanV2>,
    ) -> Result<Option<&'a CurrentApprovedPlanV2>, PlanningError> {
        match (expected, supplied) {
            (None, None) => Ok(None),
            (Some(reference), Some(source)) => {
                let retained = self
                    .approved(reference)
                    .ok_or_else(|| invalid("necessary Approved baseline is absent"))?;
                if source.reference() != *reference
                    || source.metadata != retained.metadata
                    || source.participant_basis != retained.participant_basis
                {
                    return Err(invalid(
                        "Approved source belongs to another exact retained conclusion",
                    ));
                }
                source.artifact()?;
                if source.computation()?.project() != &self.project {
                    return Err(invalid(
                        "Approved computation belongs to another complete Project",
                    ));
                }
                Ok(Some(source))
            }
            _ => Err(invalid(
                "necessary Approved source must be acquired exactly; absence is not an empty baseline",
            )),
        }
    }
    pub fn latest_approved(&self, plan_id: &PlanId) -> Option<&CurrentApprovedPlanV2> {
        self.approvals
            .get(plan_id)
            .and_then(|rows| rows.last())
            .map(Arc::as_ref)
    }
    fn retained_coordinates(&self) -> impl Iterator<Item = &PlanningCurrentCoordinateV2> {
        self.plans
            .values()
            .flatten()
            .map(|row| row.coordinate())
            .chain(
                self.approvals
                    .values()
                    .flatten()
                    .map(|row| row.coordinate()),
            )
            .chain(self.selection.as_ref().map(|row| row.coordinate()))
            .chain(self.issues.coordinates())
    }

    pub fn selection(&self) -> Option<&CurrentPlanSelectionV2> {
        self.selection.as_ref()
    }
    pub fn selected_approved(&self) -> Result<SelectedApprovedPlanV2<'_>, PlanningError> {
        let selection = self.selection.as_ref().ok_or_else(|| {
            PlanningError::new(
                PlanningErrorCode::UnknownSelection,
                "no current selected Plan occurrence",
            )
        })?;
        let approval = self.approved(selection.selected_plan()).ok_or_else(|| {
            PlanningError::new(
                PlanningErrorCode::SelectionNotApproved,
                "selected direct approval is absent",
            )
        })?;
        approval.artifact()?;
        if approval.coordinate().sequence() >= selection.coordinate().sequence()
            || approval.candidate_content_root() != &selection.request.approved_candidate_root
        {
            return Err(invalid(
                "selection does not bind its actual prior direct approval",
            ));
        }
        Ok(SelectedApprovedPlanV2 {
            project: &self.project,
            generation_id: &self.generation_id,
            approval,
            selection,
        })
    }
    pub fn latest(&self, plan_id: &PlanId) -> Option<&CurrentPlanRecordV2> {
        self.plans
            .get(plan_id)
            .and_then(|rows| rows.last())
            .map(Arc::as_ref)
    }
    pub fn head_reference(&self, plan_id: &PlanId) -> Option<PlanRef> {
        self.latest(plan_id)
            .map(CurrentPlanRecordV2::reference)
            .into_iter()
            .chain(
                self.latest_approved(plan_id)
                    .map(CurrentApprovedPlanV2::reference),
            )
            .max_by_key(|reference| reference.revision)
    }
    pub fn review_predecessor(
        &self,
        reference: &PlanRef,
    ) -> Result<Option<&CurrentPlanRecordV2>, PlanningError> {
        let record = self
            .record(reference)
            .ok_or_else(|| invalid("retained review source is absent"))?;
        review_predecessor_reference(record, &self.approvals)?
            .as_ref()
            .map(|previous| {
                self.record(previous)
                    .ok_or_else(|| invalid("necessary predecessor Frozen body is absent"))
            })
            .transpose()
    }
    pub fn record(&self, reference: &PlanRef) -> Option<&CurrentPlanRecordV2> {
        self.plans
            .get(&reference.plan_id)?
            .iter()
            .find(|row| row.candidate().revision == reference.revision)
            .map(Arc::as_ref)
    }
    pub fn latest_records(&self) -> impl Iterator<Item = &CurrentPlanRecordV2> {
        self.plans
            .values()
            .filter_map(|rows| rows.last())
            .map(Arc::as_ref)
    }
    pub fn dependencies(&self) -> Vec<ArtifactRef> {
        self.plans
            .values()
            .flatten()
            .map(|row| row.metadata.artifact.clone())
            .chain(
                self.approvals
                    .values()
                    .flatten()
                    .map(|row| row.metadata.artifact.clone()),
            )
            .collect()
    }

    /// Select only the next publication slot for each currently known or
    /// physically observed Plan ID. Historical revisions are not scanned.
    pub fn publication_frontiers(
        &self,
        observed_ids: &[PlanId],
    ) -> Result<Vec<PlanRef>, PlanningError> {
        let ids = self
            .plans
            .keys()
            .cloned()
            .chain(observed_ids.iter().cloned())
            .collect::<BTreeSet<_>>();
        ids.into_iter()
            .map(|plan_id| {
                let revision = match self.head_reference(&plan_id) {
                    Some(reference) => reference
                        .revision
                        .get()
                        .checked_add(1)
                        .ok_or_else(|| invalid("Plan publication revision overflow"))?,
                    None => 1,
                };
                Ok(PlanRef {
                    plan_id,
                    revision: keelume_model::Revision::new(revision).map_err(invalid)?,
                })
            })
            .collect()
    }

    /// Presence here is unsettled publication, never event membership or
    /// Missing admission. The complete original request must bind it later.
    pub fn observe_publication_frontier(
        &self,
        frontier: &PlanRef,
        artifact: Option<&PublishedArtifact>,
    ) -> Result<Option<ArtifactRef>, PlanningError> {
        let Some(artifact) = artifact else {
            return Ok(None);
        };
        let DeclarationPayload::Plan(candidate) = &artifact.payload else {
            return Err(invalid(
                "Plan publication frontier contains another declaration family",
            ));
        };
        let expected = format!(
            ".keelume/plans/{}/revisions/{}.md",
            frontier.plan_id.as_str(),
            frontier.revision.get()
        );
        if artifact.reference.protocol != keelume_model::NG_PROTOCOL
            || artifact.reference.generation_id != self.generation_id
            || artifact.reference.path != expected
            || candidate.id != frontier.plan_id
            || candidate.revision != frontier.revision
            || artifact.plan_candidate_publication.is_none()
            || artifact.work_package_candidate_publication.is_some()
            || artifact.project_init.is_some()
        {
            return Err(invalid(
                "unsettled Plan publication does not bind its exact frontier",
            ));
        }
        Ok(Some(artifact.reference.clone()))
    }

    pub fn owner_state(&self) -> Result<OwnerState, PlanningError> {
        if self.selection.is_some() {
            self.retained_selection_receipt()?;
        }
        let plans = self
            .plans
            .values()
            .flatten()
            .map(|row| {
                json!({
                    "metadata": row.metadata,
                    "participant_basis": row.participant_basis,
                })
            })
            .collect::<Vec<_>>();
        let approvals = self
            .approvals
            .values()
            .flatten()
            .map(|row| {
                json!({
                    "metadata": row.metadata, "participant_basis": row.participant_basis,
                })
            })
            .collect::<Vec<_>>();
        Ok(OwnerState {
            owner: CurrentOwner::Planning,
            state_version: Self::SUPPORTED_CURRENT_VERSION,
            root: self.root.as_digest().clone(),
            payload: codec::declared_payload(&json!({
                "plans": plans, "approvals": approvals, "selection": self.selection,
                "decision_authority": self.decision_authority,
                "issues": self.issues.semantic_value(),
            }))?,
        })
    }

    pub fn required_artifacts(state: &OwnerState) -> Result<Vec<ArtifactRef>, PlanningError> {
        if state.owner != CurrentOwner::Planning
            || state.state_version != Self::SUPPORTED_CURRENT_VERSION
        {
            return Err(invalid("unsupported Planning dependency selection"));
        }
        let raw = decode_state(&state.payload)?;
        let selected = selected_reference(&raw.selection)?;
        let mut references = BTreeMap::new();
        for row in raw.plans {
            let metadata = decode_metadata(row.metadata)?;
            if references
                .insert(metadata.artifact.path.clone(), metadata.artifact)
                .is_some()
            {
                return Err(invalid("duplicate Planning dependency path"));
            }
        }
        let mut selected_found = selected.is_none();
        for row in raw.approvals {
            let metadata = decode_approval_metadata(row.metadata)?;
            if selected.as_ref().is_some_and(|reference| {
                reference.plan_id == metadata.frozen_ref.plan_id
                    && metadata.frozen_ref.revision.get().checked_add(1)
                        == Some(reference.revision.get())
            }) {
                if selected_found
                    || references
                        .insert(metadata.artifact.path.clone(), metadata.artifact)
                        .is_some()
                {
                    return Err(invalid("duplicate selected Approved dependency"));
                }
                selected_found = true;
            }
        }
        if !selected_found {
            return Err(invalid(
                "selected Plan lacks its exact direct approval dependency",
            ));
        }
        Ok(references.into_values().collect())
    }

    /// The anchored base supplies current facts, not a request for historical
    /// admission. Only its exact present dependencies are acquired and checked.
    pub fn from_owner_state(
        project: &Project,
        generation_id: &GenerationId,
        base_sequence: u64,
        state: &OwnerState,
        artifacts: Vec<Arc<PublishedArtifact>>,
    ) -> Result<Self, PlanningError> {
        if state.owner != CurrentOwner::Planning
            || state.state_version != Self::SUPPORTED_CURRENT_VERSION
            || base_sequence == 0
        {
            return Err(invalid("unsupported Planning current base"));
        }
        let raw = decode_state(&state.payload)?;
        // Acquisition-only map: no persistent index and no per-row full scan.
        let mut by_path = BTreeMap::new();
        for artifact in artifacts {
            if by_path
                .insert(artifact.reference.path.clone(), artifact)
                .is_some()
            {
                return Err(invalid("duplicate Planning dependency path"));
            }
        }
        let mut plans: BTreeMap<PlanId, Vec<Arc<CurrentPlanRecordV2>>> = BTreeMap::new();
        let mut operations = BTreeSet::new();
        let mut sequences = BTreeSet::new();
        let mut last_key = None;
        for row in raw.plans {
            let metadata = decode_metadata(row.metadata)?;
            let artifact = by_path
                .remove(&metadata.artifact.path)
                .ok_or_else(|| invalid("required current Plan dependency is absent"))?;
            let basis = DeclaredParticipantBasisV1::from_json(&bytes(&row.participant_basis)?)
                .map_err(invalid)?;
            let record = restore_record(
                project,
                generation_id,
                base_sequence,
                metadata,
                basis,
                artifact,
            )?;
            let key = (record.candidate().id.clone(), record.candidate().revision);
            if last_key.as_ref().is_some_and(|previous| previous >= &key)
                || !operations.insert((
                    record.coordinate().operation_epoch,
                    record.coordinate().operation_id.clone(),
                ))
                || !sequences.insert(record.coordinate().sequence)
            {
                return Err(invalid(
                    "unordered or duplicate current Plan records/coordinates",
                ));
            }
            last_key = Some(key);
            plans
                .entry(record.candidate().id.clone())
                .or_default()
                .push(Arc::new(record));
        }
        let mut approvals: BTreeMap<PlanId, Vec<Arc<CurrentApprovedPlanV2>>> = BTreeMap::new();
        let mut previous_key = None;
        for row in raw.approvals {
            let metadata = decode_approval_metadata(row.metadata)?;
            let artifact = by_path.remove(&metadata.artifact.path);
            let basis = DeclaredParticipantBasisV1::from_json(&bytes(&row.participant_basis)?)
                .map_err(invalid)?;
            let approved = match artifact {
                Some(artifact) => restore_approved(
                    project,
                    generation_id,
                    base_sequence,
                    metadata,
                    basis,
                    artifact,
                )?,
                None => {
                    restore_approval_facts(project, generation_id, base_sequence, metadata, basis)?
                }
            };
            let reference = approved.reference();
            let key = (reference.plan_id.clone(), reference.revision);
            if previous_key
                .as_ref()
                .is_some_and(|previous| previous >= &key)
                || !operations.insert((
                    approved.coordinate().operation_epoch,
                    approved.coordinate().operation_id.clone(),
                ))
                || !sequences.insert(approved.coordinate().sequence)
            {
                return Err(invalid(
                    "unordered or duplicate direct approvals/coordinates",
                ));
            }
            previous_key = Some(key);
            let rows = approvals.entry(reference.plan_id).or_default();
            if approved.metadata.approval_basis.previous_approved
                != rows.last().map(|previous| previous.reference())
                || rows.last().is_some_and(|previous| {
                    previous.coordinate().sequence() >= approved.coordinate().sequence()
                })
            {
                return Err(invalid(
                    "direct approval omits or changes its prior Approved baseline",
                ));
            }
            rows.push(Arc::new(approved));
        }
        if !by_path.is_empty() {
            return Err(invalid("unexpected current Plan dependency"));
        }
        validate_retained_records(project, generation_id, &plans, &approvals)?;
        let decision_authority =
            codec::current_decision_authority(&raw.decision_authority, &project.id, base_sequence)?;
        let selection = restore_selection(
            project,
            generation_id,
            base_sequence,
            raw.selection,
            &approvals,
        )?;
        if let Some(selection) = &selection {
            checked_selection_receipt(selection, generation_id, base_sequence)?;
        }
        if selection.as_ref().is_some_and(|row| {
            !operations.insert((
                row.coordinate().operation_epoch,
                row.coordinate().operation_id().clone(),
            )) || !sequences.insert(row.coordinate().sequence())
        }) {
            return Err(invalid(
                "current selection reuses another retained event coordinate",
            ));
        }
        let issues = IssueBookV1::restore(
            &project.id,
            generation_id,
            base_sequence,
            super::issues_wire::history(&raw.issues)?,
        )?;
        for coordinate in issues.coordinates() {
            if !operations.insert((
                coordinate.operation_epoch(),
                coordinate.operation_id().clone(),
            )) || !sequences.insert(coordinate.sequence())
            {
                return Err(invalid(
                    "Issue history reuses another Planning operation coordinate",
                ));
            }
        }
        for approved in approvals.values().flatten() {
            let required = selection
                .as_ref()
                .is_some_and(|row| row.selected_plan() == &approved.reference());
            if approved.artifact.is_some() != required {
                return Err(invalid(
                    "base must acquire exactly the selected Approved body, not historical bodies",
                ));
            }
        }
        let root = current_root(
            project,
            generation_id,
            &plans,
            &approvals,
            &selection,
            &decision_authority,
            &issues,
        )?;
        if root.as_digest() != &state.root {
            return Err(invalid(
                "Planning current root differs from anchored root vector",
            ));
        }
        Ok(Self {
            project: project.clone(),
            generation_id: generation_id.clone(),
            plans,
            approvals,
            selection,
            decision_authority,
            issues,
            root,
        })
    }
}

fn selected_reference(value: &Value) -> Result<Option<PlanRef>, PlanningError> {
    if value.is_null() {
        return Ok(None);
    }
    let raw: RawSelection = serde_json::from_value(value.clone()).map_err(invalid)?;
    Ok(Some(
        super::PlanSelectionRequestV1::from_json(&bytes(&raw.request)?)?.selected_plan,
    ))
}

fn decode_approval_metadata(value: Value) -> Result<CurrentApprovalMetadataV2, PlanningError> {
    if !value
        .as_object()
        .is_some_and(|row| row.contains_key("reviewed_correspondence"))
    {
        return Err(invalid(
            "Approved metadata needs explicit reviewed correspondence",
        ));
    }
    let raw: RawApprovalMetadata = serde_json::from_value(value).map_err(invalid)?;
    Ok(CurrentApprovalMetadataV2 {
        artifact: ArtifactRef::from_json(&bytes(&raw.artifact)?).map_err(invalid)?,
        coordinate: PlanningCurrentCoordinateV2 {
            operation_id: Sha256Digest::new(raw.coordinate.operation_id).map_err(invalid)?,
            operation_epoch: keelume_model::OperationEpoch::new(raw.coordinate.operation_epoch)
                .map_err(invalid)?,
            sequence: raw.coordinate.sequence,
        },
        actor_reference: DeclaredRef::new(raw.actor_reference).map_err(invalid)?,
        workspace_binding_digest: Sha256Digest::new(raw.workspace_binding_digest)
            .map_err(invalid)?,
        request_fingerprint: Sha256Digest::new(raw.request_fingerprint).map_err(invalid)?,
        frozen_ref: codec::parse_optional_plan_ref(&raw.frozen_ref)?
            .ok_or_else(|| invalid("Approved source Frozen reference is absent"))?,
        candidate_content_root: Sha256Digest::new(raw.candidate_content_root).map_err(invalid)?,
        approval_basis: codec::plan_approval_basis(&raw.approval_basis)?,
        decision: codec::declared_plan_decision(&raw.decision)?,
        decision_subject_root: Sha256Digest::new(raw.decision_subject_root).map_err(invalid)?,
        commitment_dispositions: raw
            .commitment_dispositions
            .iter()
            .map(codec::commitment_disposition)
            .collect::<Result<Vec<_>, _>>()?,
        before_commitments_root: Sha256Digest::new(raw.before_commitments_root).map_err(invalid)?,
        after_commitments_root: Sha256Digest::new(raw.after_commitments_root).map_err(invalid)?,
        reviewed_correspondence: match raw.reviewed_correspondence {
            Value::Null => None,
            value => Some(codec::plan_commitment_correspondence(&value)?),
        },
        review_result_roots: raw
            .review_result_roots
            .into_iter()
            .map(|value| Sha256Digest::new(value).map_err(invalid))
            .collect::<Result<Vec<_>, _>>()?,
        observed_at_unix_ms: raw.observed_at_unix_ms,
    })
}

fn declared_decision_subject(decision: &super::DeclaredPlanDecisionV1) -> &Sha256Digest {
    match decision {
        super::DeclaredPlanDecisionV1::Human { original, .. } => &original.subject_root,
        super::DeclaredPlanDecisionV1::Delegated { subject_root, .. } => subject_root,
    }
}

fn restore_approval_facts(
    project: &Project,
    generation_id: &GenerationId,
    cut_sequence: u64,
    metadata: CurrentApprovalMetadataV2,
    participant_basis: DeclaredParticipantBasisV1,
) -> Result<CurrentApprovedPlanV2, PlanningError> {
    let revision = metadata
        .frozen_ref
        .revision
        .get()
        .checked_add(1)
        .ok_or_else(|| invalid("Approved revision overflow"))?;
    let path = format!(
        ".keelume/plans/{}/revisions/{}.md",
        metadata.frozen_ref.plan_id.as_str(),
        revision
    );
    if metadata.artifact.protocol != keelume_model::NG_PROTOCOL
        || &metadata.artifact.generation_id != generation_id
        || metadata.artifact.path != path
        || metadata.coordinate.sequence < 2
        || metadata.coordinate.sequence > cut_sequence
        || metadata.review_result_roots.is_empty()
        || metadata
            .review_result_roots
            .iter()
            .collect::<BTreeSet<_>>()
            .len()
            != metadata.review_result_roots.len()
        || declared_decision_subject(&metadata.decision) != &metadata.decision_subject_root
        || participant_basis.generation_id() != generation_id
        || participant_basis.content_root() != &metadata.approval_basis.frozen_candidate_root
        || participant_basis.root() != &metadata.approval_basis.participant_basis_root
        || metadata
            .approval_basis
            .previous_approved
            .as_ref()
            .is_some_and(|previous| {
                previous.plan_id != metadata.frozen_ref.plan_id
                    || previous.revision >= metadata.frozen_ref.revision
            })
    {
        return Err(invalid(
            "retained direct approval identity, coordinate, participation or decision differs",
        ));
    }
    let _ = project; // Project identity is included in the enclosing anchored owner root.
    Ok(CurrentApprovedPlanV2 {
        artifact: None,
        metadata,
        participant_basis,
        computation: None,
    })
}

fn restore_approved(
    project: &Project,
    generation_id: &GenerationId,
    cut_sequence: u64,
    metadata: CurrentApprovalMetadataV2,
    participant_basis: DeclaredParticipantBasisV1,
    artifact: Arc<PublishedArtifact>,
) -> Result<CurrentApprovedPlanV2, PlanningError> {
    let mut retained = restore_approval_facts(
        project,
        generation_id,
        cut_sequence,
        metadata,
        participant_basis,
    )?;
    let metadata = &retained.metadata;
    let participant_basis = &retained.participant_basis;
    let DeclarationPayload::Plan(candidate) = &artifact.payload else {
        return Err(invalid("Approved dependency is not a Plan"));
    };
    if metadata.artifact != artifact.reference
        || candidate.state != DeclarationState::Approved
        || candidate.project_id != project.id
        || metadata.frozen_ref.plan_id != candidate.id
        || metadata.frozen_ref.revision.get().checked_add(1) != Some(candidate.revision.get())
        || metadata.coordinate.sequence < 2
        || metadata.coordinate.sequence > cut_sequence
        || metadata.review_result_roots.is_empty()
        || metadata
            .review_result_roots
            .iter()
            .collect::<BTreeSet<_>>()
            .len()
            != metadata.review_result_roots.len()
        || declared_decision_subject(&metadata.decision) != &metadata.decision_subject_root
    {
        return Err(invalid(
            "Approved artifact, source, decision or review conclusion differs",
        ));
    }
    let compiled = reducer::require_complete_declared_candidate(project, candidate)?;
    let semantic_json = CanonicalJson::new(
        crate::Compiler::semantic_projection(&artifact.payload).map_err(invalid)?,
    )
    .map_err(invalid)?;
    publication::validate_plan_artifact(
        publication::PlanArtifactFacts {
            generation_id,
            operation_epoch: metadata.coordinate.operation_epoch(),
            operation_id: &metadata.coordinate.operation_id,
            request_digest: &metadata.request_fingerprint,
            candidate,
            markdown_body: &artifact.markdown_body,
            semantic_json: &semantic_json,
        },
        &artifact,
    )?;
    let candidate_root = codec::candidate_content_root(
        generation_id,
        &project.id,
        candidate,
        &artifact.markdown_body,
        None,
    )?;
    let mut frozen = candidate.clone();
    frozen.revision = metadata.frozen_ref.revision;
    frozen.state = DeclarationState::Frozen;
    let frozen_root = codec::candidate_content_root(
        generation_id,
        &project.id,
        &frozen,
        &artifact.markdown_body,
        metadata.reviewed_correspondence.as_deref(),
    )?;
    if candidate_root != metadata.candidate_content_root
        || frozen_root != metadata.approval_basis.frozen_candidate_root
        || participant_basis.generation_id() != generation_id
        || participant_basis.content_root() != &frozen_root
        || participant_basis.root() != &metadata.approval_basis.participant_basis_root
    {
        return Err(invalid(
            "Approved promotion or retained Frozen participation differs",
        ));
    }
    let computation = compiled
        .bind_original(Arc::clone(&artifact))
        .map_err(invalid)?;
    if commitment_sources_root(computation.endpoint().map_err(invalid)?)?
        != metadata.after_commitments_root
    {
        return Err(invalid(
            "Approved body differs from its admitted commitment endpoint",
        ));
    }
    retained.artifact = Some(artifact);
    retained.computation = Some(computation);
    Ok(retained)
}

fn selection_occurrence_root(
    coordinate: &PlanningCurrentCoordinateV2,
    request: &super::PlanSelectionRequestV1,
    observation: &super::PlanAdmissionObservationV1,
    previous_occurrence_root: Option<&Sha256Digest>,
) -> Result<Sha256Digest, PlanningError> {
    let full = super::PlanDecisionRequestV1::Selection(request.clone());
    codec::declared_digest(&json!({
        "domain": "keelume/current/plan-selection/v2",
        "generation_id": full.generation_id(), "project_id": full.project_id(),
        "coordinate": coordinate, "request_fingerprint": full.request_digest()?,
        "observation": observation, "previous_occurrence_root": previous_occurrence_root,
    }))
}

fn restore_selection(
    project: &Project,
    generation_id: &GenerationId,
    base_sequence: u64,
    value: Value,
    approvals: &BTreeMap<PlanId, Vec<Arc<CurrentApprovedPlanV2>>>,
) -> Result<Option<CurrentPlanSelectionV2>, PlanningError> {
    if value.is_null() {
        return Ok(None);
    }
    if !value.as_object().is_some_and(|row| {
        row.contains_key("previous_occurrence_root") && row.contains_key("receipt")
    }) {
        return Err(invalid(
            "selection needs explicit predecessor and receipt bindings",
        ));
    }
    let raw: RawSelection = serde_json::from_value(value).map_err(invalid)?;
    let receipt = if raw.receipt.is_null() {
        None
    } else {
        Some(decode_selection_receipt(raw.receipt)?)
    };
    let request = super::PlanSelectionRequestV1::from_json(&bytes(&raw.request)?)?;
    let full = super::PlanDecisionRequestV1::Selection(request.clone());
    let coordinate = PlanningCurrentCoordinateV2 {
        operation_id: Sha256Digest::new(raw.coordinate.operation_id).map_err(invalid)?,
        operation_epoch: keelume_model::OperationEpoch::new(raw.coordinate.operation_epoch)
            .map_err(invalid)?,
        sequence: raw.coordinate.sequence,
    };
    let observation = super::PlanAdmissionObservationV1::new(
        raw.observation.observed_at_unix_ms,
        raw.observation.prefix_sequence,
        Sha256Digest::new(raw.observation.prefix_event_digest).map_err(invalid)?,
    );
    let previous_occurrence_root = match raw.previous_occurrence_root {
        Value::Null => None,
        value => Some(
            Sha256Digest::new(
                value
                    .as_str()
                    .ok_or_else(|| invalid("selection predecessor root must be a digest"))?,
            )
            .map_err(invalid)?,
        ),
    };
    let lookup = |reference: &PlanRef| {
        approvals
            .get(&reference.plan_id)
            .and_then(|rows| rows.iter().find(|row| row.reference() == *reference))
    };
    let target = lookup(&request.selected_plan)
        .ok_or_else(|| invalid("selected Plan lacks a retained direct approval"))?;
    if full.project_id() != &project.id
        || full.generation_id() != generation_id
        || full.operation_id() != coordinate.operation_id()
        || full.operation_epoch() != coordinate.operation_epoch()
        || coordinate.sequence < 2
        || coordinate.sequence > base_sequence
        || observation.prefix_sequence().checked_add(1) != Some(coordinate.sequence)
        || target.coordinate().sequence() >= coordinate.sequence
        || target.candidate_content_root() != &request.approved_candidate_root
        || request
            .approved_disposition_source
            .as_ref()
            .is_some_and(|source| {
                source.operation_epoch != target.coordinate().operation_epoch()
                    || &source.operation_id != target.coordinate().operation_id()
                    || &source.request_digest != target.request_fingerprint()
                    || request.previous_selection
                        != target.metadata.approval_basis.previous_approved
                    || !request.commitment_dispositions.is_empty()
            })
        || request.previous_selection.as_ref() == Some(&request.selected_plan)
        || request.previous_selection.is_some() != previous_occurrence_root.is_some()
        || request
            .previous_selection
            .as_ref()
            .is_some_and(|reference| lookup(reference).is_none())
        || declared_decision_subject(full.decision()) != &full.decision_subject_root()?
    {
        return Err(invalid(
            "selection identity, cut, direct approval or exact decision differs",
        ));
    }
    let occurrence_root = selection_occurrence_root(
        &coordinate,
        &request,
        &observation,
        previous_occurrence_root.as_ref(),
    )?;
    if occurrence_root != Sha256Digest::new(raw.occurrence_root).map_err(invalid)? {
        return Err(invalid("selection occurrence root differs"));
    }
    let selection = CurrentPlanSelectionV2 {
        coordinate,
        request,
        observation,
        previous_occurrence_root,
        occurrence_root,
        receipt,
    };
    if selection.receipt.is_some() {
        checked_selection_receipt(&selection, generation_id, base_sequence)?;
    }
    Ok(Some(selection))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSelectionReceipt {
    protocol: String,
    generation_id: String,
    operation_id: String,
    sequence: u64,
    draft_digest: String,
    event_digest: String,
}

fn decode_selection_receipt(value: Value) -> Result<EventReceipt, PlanningError> {
    let raw: RawSelectionReceipt = serde_json::from_value(value).map_err(invalid)?;
    Ok(EventReceipt {
        protocol: raw.protocol,
        generation_id: GenerationId::new(raw.generation_id).map_err(invalid)?,
        operation_id: Sha256Digest::new(raw.operation_id).map_err(invalid)?,
        sequence: raw.sequence,
        draft_digest: Sha256Digest::new(raw.draft_digest).map_err(invalid)?,
        event_digest: Sha256Digest::new(raw.event_digest).map_err(invalid)?,
    })
}

/// This checks the retained identity and coordinate. Historical membership and
/// exact receipt digest bytes are bound by Store's checked base/content, not by
/// an owner semantic root that would otherwise contain its own future receipt.
fn checked_selection_receipt<'a>(
    selection: &'a CurrentPlanSelectionV2,
    generation_id: &GenerationId,
    base_sequence: u64,
) -> Result<&'a EventReceipt, PlanningError> {
    let receipt = selection
        .receipt
        .as_ref()
        .ok_or_else(|| invalid("uncommitted selection has no retained actual event receipt"))?;
    let request = &selection.request.envelope;
    if receipt.protocol != keelume_model::NG_PROTOCOL
        || &receipt.generation_id != generation_id
        || request.generation_id != *generation_id
        || receipt.operation_id != selection.coordinate.operation_id
        || request.operation_id != selection.coordinate.operation_id
        || request.operation_epoch != selection.coordinate.operation_epoch
        || receipt.sequence != selection.coordinate.sequence
        || receipt.sequence < 2
        || receipt.sequence > base_sequence
        || selection.observation.prefix_sequence().checked_add(1) != Some(receipt.sequence)
    {
        return Err(invalid(
            "retained selection receipt differs from its original request, coordinate or base cut",
        ));
    }
    Ok(receipt)
}

fn decode_metadata(value: Value) -> Result<CurrentPlanMetadataV2, PlanningError> {
    // Serde Value otherwise allows a missing nullable field to become Null.
    if !value.as_object().is_some_and(|object| {
        object.contains_key("previous") && object.contains_key("commitment_correspondence")
    }) {
        return Err(invalid(
            "current Plan metadata needs explicit nullable fields",
        ));
    }
    let raw: RawMetadata = serde_json::from_value(value).map_err(invalid)?;
    let route = match raw.route.as_str() {
        "plan_save_draft" => PlanCandidateRouteV1::SaveDraft,
        "plan_freeze" => PlanCandidateRouteV1::Freeze,
        "plan_revise" => PlanCandidateRouteV1::ReviseFrozen,
        _ => return Err(invalid("unsupported current Plan route")),
    };
    let commitment_correspondence = match raw.commitment_correspondence {
        Value::Null => None,
        value => Some(codec::plan_commitment_correspondence(&value)?),
    };
    Ok(CurrentPlanMetadataV2 {
        artifact: ArtifactRef::from_json(&bytes(&raw.artifact)?).map_err(invalid)?,
        coordinate: PlanningCurrentCoordinateV2 {
            operation_id: Sha256Digest::new(raw.coordinate.operation_id).map_err(invalid)?,
            operation_epoch: keelume_model::OperationEpoch::new(raw.coordinate.operation_epoch)
                .map_err(invalid)?,
            sequence: raw.coordinate.sequence,
        },
        route,
        previous: codec::parse_optional_plan_ref(&raw.previous)?,
        actor_reference: DeclaredRef::new(raw.actor_reference).map_err(invalid)?,
        author_reference: DeclaredRef::new(raw.author_reference).map_err(invalid)?,
        workspace_binding_digest: Sha256Digest::new(raw.workspace_binding_digest)
            .map_err(invalid)?,
        request_fingerprint: Sha256Digest::new(raw.request_fingerprint).map_err(invalid)?,
        commitment_correspondence,
    })
}

fn restore_record(
    project: &Project,
    generation_id: &GenerationId,
    cut_sequence: u64,
    metadata: CurrentPlanMetadataV2,
    participant_basis: DeclaredParticipantBasisV1,
    artifact: Arc<PublishedArtifact>,
) -> Result<CurrentPlanRecordV2, PlanningError> {
    let DeclarationPayload::Plan(candidate) = &artifact.payload else {
        return Err(invalid("current Planning dependency is not a Plan"));
    };
    if metadata.artifact != artifact.reference
        || candidate.project_id != project.id
        || metadata.coordinate.sequence < 2
        || metadata.coordinate.sequence > cut_sequence
        || artifact.markdown_body.contains('\0')
        || artifact.markdown_body.chars().all(char::is_whitespace)
        || !matches!(
            (metadata.route, candidate.state),
            (PlanCandidateRouteV1::SaveDraft, DeclarationState::Draft)
                | (
                    PlanCandidateRouteV1::Freeze | PlanCandidateRouteV1::ReviseFrozen,
                    DeclarationState::Frozen
                )
        )
    {
        return Err(invalid(
            "current Plan artifact/coordinate/content binding differs",
        ));
    }
    match &metadata.previous {
        None if candidate.revision.get() == 1
            && metadata.route == PlanCandidateRouteV1::SaveDraft => {}
        Some(previous)
            if previous.plan_id == candidate.id
                && previous.revision.get().checked_add(1) == Some(candidate.revision.get()) => {}
        _ => {
            return Err(invalid(
                "current Plan has a nonconsecutive predecessor reference",
            ));
        }
    }
    let semantic_json = CanonicalJson::new(
        crate::Compiler::semantic_projection(&artifact.payload).map_err(invalid)?,
    )
    .map_err(invalid)?;
    publication::validate_plan_artifact(
        publication::PlanArtifactFacts {
            generation_id,
            operation_epoch: metadata.coordinate.operation_epoch(),
            operation_id: &metadata.coordinate.operation_id,
            request_digest: &metadata.request_fingerprint,
            candidate,
            markdown_body: &artifact.markdown_body,
            semantic_json: &semantic_json,
        },
        &artifact,
    )?;
    let content_root = codec::candidate_content_root(
        generation_id,
        &project.id,
        candidate,
        &artifact.markdown_body,
        metadata.commitment_correspondence.as_deref(),
    )?;
    let author = DeclaredContributionV1 {
        declared_reference: metadata.author_reference.clone(),
        role: DeclaredContributionRoleV1::Preparer,
        source_operation_epoch: metadata.coordinate.operation_epoch,
        source_operation_id: metadata.coordinate.operation_id.clone(),
        target: DeclaredContributionTargetV1::CandidateContent {
            content_root: content_root.clone(),
        },
    };
    if participant_basis.generation_id() != generation_id
        || participant_basis.content_root() != &content_root
        || participant_basis.previous_root().is_some() != metadata.previous.is_some()
        || !participant_basis.participants().contains(&author)
        || participant_basis.participants().iter().any(|row| {
            row.source_operation_epoch == metadata.coordinate.operation_epoch
                && row.source_operation_id == metadata.coordinate.operation_id
                && row.target != author.target
        })
    {
        return Err(invalid(
            "current Plan participant content/author binding differs",
        ));
    }
    Ok(CurrentPlanRecordV2 {
        artifact,
        metadata,
        participant_basis,
        computation: OnceLock::new(),
    })
}

fn review_predecessor_reference(
    record: &CurrentPlanRecordV2,
    approvals: &BTreeMap<PlanId, Vec<Arc<CurrentApprovedPlanV2>>>,
) -> Result<Option<PlanRef>, PlanningError> {
    match record.route() {
        PlanCandidateRouteV1::ReviseFrozen => record
            .previous()
            .cloned()
            .map(Some)
            .ok_or_else(|| invalid("revised Frozen source has no direct predecessor")),
        PlanCandidateRouteV1::Freeze => Ok(approvals
            .get(&record.candidate().id)
            .into_iter()
            .flatten()
            .filter(|row| row.coordinate().sequence() < record.coordinate().sequence())
            .last()
            .map(|row| row.reviewed_frozen().clone())),
        PlanCandidateRouteV1::SaveDraft => Err(invalid("a Draft cannot be a Review source")),
    }
}

fn retained_plan_references(
    plans: &BTreeMap<PlanId, Vec<Arc<CurrentPlanRecordV2>>>,
    approvals: &BTreeMap<PlanId, Vec<Arc<CurrentApprovedPlanV2>>>,
    plan_id: &PlanId,
) -> Result<BTreeSet<keelume_model::Revision>, PlanningError> {
    let rows = plans
        .get(plan_id)
        .ok_or_else(|| invalid("current Plan candidate rows are absent"))?;
    let latest = rows
        .last()
        .ok_or_else(|| invalid("current Plan row set is empty"))?;
    let mut retained = BTreeSet::from([latest.candidate().revision]);
    if let Some(previous) = latest.previous() {
        if rows.iter().any(|row| row.reference() == *previous) {
            retained.insert(previous.revision);
        } else if !approvals
            .get(plan_id)
            .into_iter()
            .flatten()
            .any(|row| row.reference() == *previous)
        {
            return Err(invalid("latest candidate's exact predecessor is absent"));
        }
    }
    if let Some(frozen) = rows
        .iter()
        .rev()
        .find(|row| row.candidate().state == DeclarationState::Frozen)
    {
        retained.insert(frozen.candidate().revision);
        if let Some(previous) = review_predecessor_reference(frozen, approvals)? {
            if !rows.iter().any(|row| {
                row.reference() == previous && row.candidate().state == DeclarationState::Frozen
            }) {
                return Err(invalid("necessary prior Review Frozen source is absent"));
            }
            retained.insert(previous.revision);
        }
    }
    Ok(retained)
}

fn validate_retained_records(
    project: &Project,
    generation_id: &GenerationId,
    plans: &BTreeMap<PlanId, Vec<Arc<CurrentPlanRecordV2>>>,
    approvals: &BTreeMap<PlanId, Vec<Arc<CurrentApprovedPlanV2>>>,
) -> Result<(), PlanningError> {
    for (id, rows) in plans {
        let required = retained_plan_references(plans, approvals, id)?;
        if rows
            .iter()
            .map(|row| row.candidate().revision)
            .collect::<BTreeSet<_>>()
            != required
        {
            return Err(invalid(
                "Planning base contains an omitted or unnecessary retained candidate",
            ));
        }
        for row in rows
            .iter()
            .filter(|row| row.candidate().state == DeclarationState::Frozen)
        {
            // This is the complete Frozen gate; endpoint-only work stays lazy.
            row.computation(project)?;
        }
        for row in rows {
            validate_saved_correspondence(row, approvals)?;
        }
        let latest = rows.last().expect("checked nonempty candidate rows");
        match latest.previous() {
            None => validate_current_link(project, generation_id, None, latest)?,
            Some(previous) => match rows.iter().find(|row| row.reference() == *previous) {
                Some(previous) => {
                    validate_current_link(project, generation_id, Some(previous), latest)?
                }
                None => {
                    let previous = approvals
                        .get(id)
                        .into_iter()
                        .flatten()
                        .find(|row| row.reference() == *previous)
                        .ok_or_else(|| invalid("Approved predecessor facts are absent"))?;
                    if latest.route() != PlanCandidateRouteV1::SaveDraft
                        || latest.candidate().state != DeclarationState::Draft
                        || previous.coordinate().sequence() >= latest.coordinate().sequence()
                    {
                        return Err(invalid(
                            "only a later saved Draft can directly succeed an Approved Plan",
                        ));
                    }
                    latest
                        .participant_basis()
                        .validate_successor(
                            Some(previous.participant_basis()),
                            generation_id,
                            latest.candidate_content_root(),
                            &current_additions(latest),
                        )
                        .map_err(invalid)?;
                }
            },
        }
    }
    for (id, rows) in approvals {
        let latest = rows
            .last()
            .ok_or_else(|| invalid("empty retained approval set"))?;
        let candidates = plans
            .get(id)
            .ok_or_else(|| invalid("Approved Plan has no necessary candidate state"))?;
        if let Some(frozen) = candidates
            .iter()
            .find(|row| row.reference() == *latest.reviewed_frozen())
        {
            if latest.coordinate().sequence() <= frozen.coordinate().sequence()
                || latest.metadata.approval_basis.frozen_candidate_root
                    != *frozen.candidate_content_root()
                || latest.participant_basis != *frozen.participant_basis()
            {
                return Err(invalid(
                    "latest approval differs from its retained actual Reviewed Frozen",
                ));
            }
        } else if candidates
            .last()
            .is_none_or(|row| row.candidate().revision < latest.reference().revision)
        {
            return Err(invalid(
                "current Approved head lacks its necessary reviewed Frozen source",
            ));
        }
    }
    Ok(())
}

fn validate_saved_correspondence(
    record: &CurrentPlanRecordV2,
    approvals: &BTreeMap<PlanId, Vec<Arc<CurrentApprovedPlanV2>>>,
) -> Result<(), PlanningError> {
    for declaration in record.commitment_correspondence().unwrap_or_default() {
        let approved = approvals
            .get(&declaration.baseline_approved.plan_id)
            .into_iter()
            .flatten()
            .find(|row| row.reference() == declaration.baseline_approved)
            .ok_or_else(|| {
                invalid("retained correspondence does not name an actual direct approval")
            })?;
        if approved.candidate_content_root() != &declaration.baseline_candidate_root
            || approved.coordinate().sequence() >= record.coordinate().sequence()
        {
            return Err(invalid(
                "retained correspondence Approved root or original ordering differs",
            ));
        }
    }
    Ok(())
}

fn current_additions(record: &CurrentPlanRecordV2) -> Vec<DeclaredContributionV1> {
    record
        .participant_basis
        .participants()
        .iter()
        .filter(|row| {
            row.source_operation_epoch == record.coordinate().operation_epoch()
                && &row.source_operation_id == record.coordinate().operation_id()
        })
        .cloned()
        .collect()
}

fn validate_current_link(
    project: &Project,
    generation_id: &GenerationId,
    previous: Option<&CurrentPlanRecordV2>,
    current: &CurrentPlanRecordV2,
) -> Result<(), PlanningError> {
    if previous.is_some_and(|old| old.coordinate().sequence >= current.coordinate().sequence) {
        return Err(invalid(
            "current Plan does not follow the actual retained predecessor",
        ));
    }
    validate_current_content(
        project,
        previous,
        CurrentCandidateContent {
            candidate: current.candidate(),
            markdown_body: current.markdown_body(),
            route: current.metadata.route,
            previous: current.metadata.previous.as_ref(),
            correspondence: current.commitment_correspondence(),
            semantic_json: &current.artifact.semantic_json,
        },
        None,
    )?;
    current
        .participant_basis
        .validate_successor(
            previous.map(CurrentPlanRecordV2::participant_basis),
            generation_id,
            current.candidate_content_root(),
            &current_additions(current),
        )
        .map_err(invalid)
}

struct CurrentCandidateContent<'a> {
    candidate: &'a PlanRevision,
    markdown_body: &'a str,
    route: PlanCandidateRouteV1,
    previous: Option<&'a PlanRef>,
    correspondence: Option<&'a [PlanCommitmentCorrespondenceV1]>,
    semantic_json: &'a CanonicalJson,
}

/// Shared by Missing preparation and committed continuation; neither path can
/// substitute a caller-selected predecessor or relax the complete Frozen gate.
fn validate_current_content(
    project: &Project,
    previous: Option<&CurrentPlanRecordV2>,
    current: CurrentCandidateContent<'_>,
    approved_previous: Option<&CurrentApprovedPlanV2>,
) -> Result<(), PlanningError> {
    if previous.is_some() && approved_previous.is_some() {
        return Err(invalid("a candidate has exactly one actual predecessor"));
    }
    let previous_ref = previous
        .map(CurrentPlanRecordV2::reference)
        .or_else(|| approved_previous.map(CurrentApprovedPlanV2::reference));
    match previous_ref.as_ref() {
        None if current.previous.is_none()
            && current.candidate.revision.get() == 1
            && current.route == PlanCandidateRouteV1::SaveDraft => {}
        Some(old)
            if current.previous == Some(old)
                && current.candidate.id == old.plan_id
                && old.revision.get().checked_add(1) == Some(current.candidate.revision.get()) => {}
        _ => {
            return Err(PlanningError::new(
                PlanningErrorCode::UnknownPreviousRevision,
                "candidate must advance the actual latest Plan exactly once",
            ));
        }
    }
    let previous_content = match (previous, approved_previous) {
        (Some(row), None) => Some((row.candidate(), row.markdown_body())),
        (None, Some(row)) => Some((row.candidate()?, row.artifact()?.markdown_body.as_str())),
        (None, None) => None,
        _ => unreachable!("checked exclusive predecessor"),
    };
    reducer::candidate_content_transition(
        project,
        previous_content,
        current.route,
        current.candidate,
        current.markdown_body,
    )?;
    if let Some(old) = previous {
        if current.route == PlanCandidateRouteV1::Freeze
            && old.commitment_correspondence() != current.correspondence
        {
            return Err(PlanningError::new(
                PlanningErrorCode::SemanticTransitionChanged,
                "Freeze must preserve the exact saved commitment correspondence",
            ));
        }
        if current.route == PlanCandidateRouteV1::ReviseFrozen
            && &old.artifact.semantic_json == current.semantic_json
            && old.commitment_correspondence() == current.correspondence
        {
            return Err(PlanningError::new(
                PlanningErrorCode::CandidateCorrectionUnchanged,
                "normal revision must change candidate semantics or typed commitment correspondence",
            ));
        }
    }
    Ok(())
}

/// Sealed current origin. Its stable source coordinate is not a guessed receipt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlanningCurrentOriginV2 {
    project: Project,
    generation_id: GenerationId,
    record: Arc<CurrentPlanRecordV2>,
    planning_root: PlanningStateRoot,
    current_binding: Sha256Digest,
    current: bool,
    review_predecessor: Option<PlanRef>,
    changed_correspondence_obligations: Vec<crate::CoverageObligationKeyV1>,
}

impl PlanningCurrentOriginV2 {
    pub fn project(&self) -> &Project {
        &self.project
    }
    pub fn generation_id(&self) -> &GenerationId {
        &self.generation_id
    }
    pub fn record(&self) -> &CurrentPlanRecordV2 {
        &self.record
    }
    pub fn reference(&self) -> PlanRef {
        self.record.reference()
    }
    pub fn candidate(&self) -> &PlanRevision {
        self.record.candidate()
    }
    pub fn markdown_body(&self) -> &str {
        self.record.markdown_body()
    }
    pub fn author_reference(&self) -> &DeclaredRef {
        &self.record.metadata.author_reference
    }
    pub fn candidate_root(&self) -> &Sha256Digest {
        self.record.candidate_content_root()
    }
    pub fn participant_basis(&self) -> &DeclaredParticipantBasisV1 {
        self.record.participant_basis()
    }
    pub fn source_coordinate(&self) -> &PlanningCurrentCoordinateV2 {
        self.record.coordinate()
    }
    pub fn planning_root(&self) -> &PlanningStateRoot {
        &self.planning_root
    }
    pub fn event_binding(&self) -> &Sha256Digest {
        self.record.workspace_binding_digest()
    }
    pub fn current_binding(&self) -> &Sha256Digest {
        &self.current_binding
    }
    pub fn is_current(&self) -> bool {
        self.current
    }
    pub fn review_predecessor(&self) -> Option<&PlanRef> {
        self.review_predecessor.as_ref()
    }
    pub fn changed_correspondence_obligations(&self) -> &[crate::CoverageObligationKeyV1] {
        &self.changed_correspondence_obligations
    }
}

impl PlanningCurrentV2 {
    pub fn review_origin(
        &self,
        reference: &PlanRef,
        workspace_binding_digest: &Sha256Digest,
    ) -> Result<PlanningCurrentOriginV2, PlanningError> {
        if self.head_reference(&reference.plan_id).as_ref() != Some(reference) {
            return Err(PlanningError::new(
                PlanningErrorCode::NotLatestFrozen,
                "current review origin requires the actual head, not an older approved source Frozen",
            ));
        }
        self.retained_review_origin(reference, workspace_binding_digest)
    }

    pub(crate) fn retained_review_origin(
        &self,
        reference: &PlanRef,
        workspace_binding_digest: &Sha256Digest,
    ) -> Result<PlanningCurrentOriginV2, PlanningError> {
        let record = self
            .plans
            .get(&reference.plan_id)
            .and_then(|rows| rows.iter().find(|row| row.reference() == *reference))
            .filter(|row| row.candidate().state == DeclarationState::Frozen)
            .ok_or_else(|| {
                invalid("retained Review source must be an actual necessary Frozen record")
            })?;
        let review_predecessor = review_predecessor_reference(record, &self.approvals)?;
        let previous = review_predecessor
            .as_ref()
            .map(|reference| {
                self.record(reference).ok_or_else(|| {
                    invalid("necessary correspondence comparison Frozen source is absent")
                })
            })
            .transpose()?;
        let changed_correspondence_obligations =
            current_correspondence_changes(&self.project, record, previous)?;
        Ok(PlanningCurrentOriginV2 {
            project: self.project.clone(),
            generation_id: self.generation_id.clone(),
            record: Arc::clone(record),
            planning_root: self.root.clone(),
            current_binding: workspace_binding_digest.clone(),
            current: self.head_reference(&reference.plan_id).as_ref() == Some(reference),
            review_predecessor,
            changed_correspondence_obligations,
        })
    }
}

/// Issued by Review after checking its current coverage and unresolved Findings.
/// The complete replacement fingerprint binds content, basis, and confirmation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlanningCurrentRevisionAuthorizationV2 {
    generation_id: GenerationId,
    project_id: keelume_model::ProjectId,
    predecessor: PlanRef,
    predecessor_coordinate: PlanningCurrentCoordinateV2,
    planning_root: PlanningStateRoot,
    participant_basis_root: Sha256Digest,
    review_root: Sha256Digest,
    finding_batch_root: Sha256Digest,
    request_fingerprint: Sha256Digest,
    workspace_binding_digest: Sha256Digest,
}

impl PlanningCurrentRevisionAuthorizationV2 {
    pub(crate) fn from_current_review(
        origin: &PlanningCurrentOriginV2,
        request: &super::PlanCandidateRequestV1,
    ) -> Result<Self, PlanningError> {
        let failure = || {
            PlanningError::new(
                PlanningErrorCode::RevisionAuthorizationRequired,
                "revision authorization must bind the current Frozen origin and complete original request",
            )
        };
        let basis = request.revision_basis().ok_or_else(failure)?;
        if request.route() != PlanCandidateRouteV1::ReviseFrozen
            || !origin.is_current()
            || request.generation_id() != origin.generation_id()
            || request.project_id() != &origin.project.id
            || request.previous() != Some(&origin.reference())
            || request.expected_planning_root() != origin.planning_root()
            || request.workspace_binding_digest() != origin.current_binding()
            || basis.participant_basis_root() != origin.participant_basis().root()
        {
            return Err(failure());
        }
        Ok(Self {
            generation_id: origin.generation_id.clone(),
            project_id: origin.project.id.clone(),
            predecessor: origin.reference(),
            predecessor_coordinate: origin.source_coordinate().clone(),
            planning_root: origin.planning_root.clone(),
            participant_basis_root: origin.participant_basis().root().clone(),
            review_root: basis.expected_review_state_root().clone(),
            finding_batch_root: basis.finding_batch_root().clone(),
            request_fingerprint: request.request_digest()?,
            workspace_binding_digest: origin.current_binding.clone(),
        })
    }
}

fn current_correspondence_changes(
    project: &Project,
    current: &CurrentPlanRecordV2,
    previous: Option<&CurrentPlanRecordV2>,
) -> Result<Vec<crate::CoverageObligationKeyV1>, PlanningError> {
    let declarations = current.commitment_correspondence().unwrap_or_default();
    let old_declarations = previous
        .and_then(CurrentPlanRecordV2::commitment_correspondence)
        .unwrap_or_default();
    if declarations.is_empty() && old_declarations.is_empty() {
        return Ok(Vec::new());
    }
    let sources = |record: &CurrentPlanRecordV2| {
        record
            .computation(project)?
            .endpoint()
            .cloned()
            .map_err(invalid)
    };
    let after = sources(current)?;
    let before = match previous {
        Some(previous) => sources(previous)?,
        None => crate::planning::coverage::PlanCommitmentEndpointV3::empty().map_err(invalid)?,
    };
    let changed =
        |rows: &[PlanCommitmentCorrespondenceV1],
         sources: &crate::planning::coverage::PlanCommitmentEndpointV3,
         others: &[PlanCommitmentCorrespondenceV1],
         other_sources: &crate::planning::coverage::PlanCommitmentEndpointV3| {
            let mut pair =
                crate::planning::coverage::PlanSourceAssignmentPairEq::new(sources, other_sources);
            let mut changed = BTreeSet::new();
            for row in rows {
                for group in &row.equivalences {
                    if !others.iter().any(|other| {
                        super::origin::correspondence_group_preserved_facts(
                            group, row, other, &mut pair,
                        )
                    }) {
                        changed.extend(group.after_sources.iter().cloned());
                    }
                }
            }
            changed.into_iter().collect::<Vec<_>>()
        };
    let new_ids = changed(declarations, &after, old_declarations, &before);
    let old_ids = changed(old_declarations, &before, declarations, &after);
    let obligations = |record: &CurrentPlanRecordV2, ids: &[Sha256Digest]| {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        record
            .computation(project)?
            .review_obligations(ids)
            .map_err(invalid)
    };
    let mut affected = obligations(current, &new_ids)?
        .into_iter()
        .collect::<BTreeSet<_>>();
    if let Some(previous) = previous {
        affected.extend(obligations(previous, &old_ids)?);
    }
    Ok(affected.into_iter().collect())
}

fn current_root(
    project: &Project,
    generation_id: &GenerationId,
    plans: &BTreeMap<PlanId, Vec<Arc<CurrentPlanRecordV2>>>,
    approvals: &BTreeMap<PlanId, Vec<Arc<CurrentApprovedPlanV2>>>,
    selection: &Option<CurrentPlanSelectionV2>,
    decision_authority: &super::PlanDecisionAuthorityV2,
    issues: &IssueBookV1,
) -> Result<PlanningStateRoot, PlanningError> {
    let rows = plans
        .values()
        .flatten()
        .map(|row| {
            json!({
                "metadata": row.metadata,
                "participant_basis_root": row.participant_basis.root(),
            })
        })
        .collect::<Vec<_>>();
    Ok(PlanningStateRoot(codec::declared_digest(&json!({
        "domain": "keelume/current/planning/v6", "project_id": project.id,
        "generation_id": generation_id, "plans": rows,
        "approvals": approvals.values().flatten().map(|row| json!({
            "metadata": row.metadata, "participant_basis_root": row.participant_basis.root(),
        })).collect::<Vec<_>>(),
        "selection": selection.as_ref().map(CurrentPlanSelectionV2::semantic_value),
        "decision_authority": decision_authority,
        "issues": issues.semantic_value(),
    }))?))
}

fn bytes(value: &Value) -> Result<Vec<u8>, PlanningError> {
    canonicalize_json_value_v1(value).map_err(invalid)
}

fn invalid(error: impl std::fmt::Display) -> PlanningError {
    PlanningError::new(PlanningErrorCode::InvalidEvent, error.to_string())
}

/// Transient complete-original admission; never serialized into current state.
#[derive(Clone, Debug)]
pub struct PreparedPlanningCurrentV2 {
    previous: PlanningCurrentV2,
    request: super::PlanCandidateRequestV1,
    coordinate: PlanningCurrentCoordinateV2,
    semantic_json: CanonicalJson,
    participant_basis: DeclaredParticipantBasisV1,
    additions: Vec<DeclaredContributionV1>,
    request_fingerprint: Sha256Digest,
    approved_previous: Option<CurrentApprovedPlanV2>,
}

#[derive(Clone, Debug)]
pub struct StagedPlanningCurrentV2 {
    previous: PlanningCurrentV2,
    next: PlanningCurrentV2,
    record: Arc<CurrentPlanRecordV2>,
    delta: OwnerDelta,
    first_result: keelume_model::canonical::CanonicalPayload,
    approved_previous: Option<CurrentApprovedPlanV2>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDelta {
    metadata: Value,
    additions: Vec<Value>,
    candidate_content_root: String,
    participant_basis_root: String,
}

struct CommittedPlanCandidate<'a> {
    candidate: &'a PlanRevision,
    metadata: CurrentPlanMetadataV2,
    content_root: Sha256Digest,
    basis_root: Sha256Digest,
    additions: Vec<Value>,
}

/// Joined candidate event bindings shared by continuation and exact historical reads.
/// Each caller first checks the public event identity, then its own source cut.
fn committed_plan_candidate<'a>(
    generation_id: &GenerationId,
    event: &StoredEvent,
    payload: &CurrentEventPayload,
    artifact: &'a PublishedArtifact,
) -> Result<CommittedPlanCandidate<'a>, PlanningError> {
    let delta = payload
        .deltas
        .iter()
        .find(|row| row.owner == CurrentOwner::Planning)
        .ok_or_else(|| invalid("committed Planning delta is absent"))?;
    if delta.delta_version != PlanningCurrentV2::SUPPORTED_CURRENT_VERSION {
        return Err(invalid("unsupported Planning delta version"));
    }
    let raw: RawDelta = serde_json::from_slice(delta.payload.as_bytes()).map_err(invalid)?;
    let metadata = decode_metadata(raw.metadata)?;
    let DeclarationPayload::Plan(candidate) = &artifact.payload else {
        return Err(invalid("committed Planning dependency is not Plan"));
    };
    let owners: &[CurrentOwner] = match metadata.route {
        PlanCandidateRouteV1::SaveDraft => &[CurrentOwner::Planning],
        _ => &[CurrentOwner::Planning, CurrentOwner::Review],
    };
    if event.generation_id != *generation_id
        || event.action.as_str() != codec::DECLARED_PLAN_ACTION
        || metadata.coordinate.operation_epoch
            != payload.operation_address.operation().operation_epoch
        || event.operation_id != metadata.coordinate.operation_id
        || event.sequence != metadata.coordinate.sequence
        || event.actor != metadata.actor_reference
        || event.subjects
            != [keelume_model::ObjectRef::PlanRevision {
                plan_id: candidate.id.clone(),
                revision: candidate.revision,
            }]
        || event.artifacts.as_slice() != [metadata.artifact.clone()]
        || artifact.reference != metadata.artifact
        || payload.request_fingerprint != metadata.request_fingerprint
        || payload.route.as_str() != current_route_name(metadata.route)
        || !payload
            .deltas
            .iter()
            .map(|row| row.owner)
            .eq(owners.iter().copied())
    {
        return Err(invalid(
            "committed Plan event header, coordinate, original or dependency differs",
        ));
    }
    let content_root = Sha256Digest::new(raw.candidate_content_root).map_err(invalid)?;
    let expected_basis_root = Sha256Digest::new(raw.participant_basis_root).map_err(invalid)?;
    Ok(CommittedPlanCandidate {
        candidate,
        metadata,
        content_root,
        basis_root: expected_basis_root,
        additions: raw.additions,
    })
}
impl PlanningCurrentV2 {
    /// Match a complete original against its actual located event, without
    /// rerunning Missing admission or reacquiring retired historical artifacts.
    pub fn lookup_operation(
        &self,
        request: &super::PlanCandidateRequestV1,
        event: Option<(&StoredEvent, &CurrentEventPayload)>,
    ) -> Result<Option<(keelume_model::canonical::CanonicalPayload, EventReceipt)>, PlanningError>
    {
        if request.generation_id() != &self.generation_id
            || request.project_id() != &self.project.id
        {
            return Err(PlanningError::new(
                PlanningErrorCode::GenerationMismatch,
                "operation original belongs to another generation/Project",
            ));
        }
        let Some((event, payload)) = event else {
            return Ok(None);
        };
        let conflict = || {
            PlanningError::new(
                PlanningErrorCode::OperationConflict,
                "operation belongs to another complete original request",
            )
        };
        payload.validate().map_err(invalid)?;
        require_public_planning_event(&payload, event)?;
        if event.generation_id != self.generation_id
            || payload.operation_address != OperationAddress::Public(request.operation_key())
            || event.operation_id != *request.operation_id()
            || payload.request_fingerprint != request.request_digest()?
            || payload.route.as_str() != current_route_name(request.route())
        {
            return Err(conflict());
        }
        let BeforeRoots::Initialized(before) = &payload.before_roots else {
            return Err(invalid("Planning original cannot be genesis"));
        };
        let owners: &[CurrentOwner] = match request.route() {
            PlanCandidateRouteV1::SaveDraft => &[CurrentOwner::Planning],
            _ => &[CurrentOwner::Planning, CurrentOwner::Review],
        };
        if !payload
            .deltas
            .iter()
            .map(|delta| delta.owner)
            .eq(owners.iter().copied())
            || payload.deltas[0].delta_version != PlanningCurrentV2::SUPPORTED_CURRENT_VERSION
        {
            return Err(invalid(
                "Planning original has a different joined owner delta set",
            ));
        }
        let raw: RawDelta =
            serde_json::from_slice(payload.deltas[0].payload.as_bytes()).map_err(invalid)?;
        let metadata = decode_metadata(raw.metadata)?;
        let [artifact] = event.artifacts.as_slice() else {
            return Err(invalid(
                "Planning original requires one canonical artifact identity",
            ));
        };
        let expected_metadata = CurrentPlanMetadataV2 {
            artifact: artifact.clone(),
            coordinate: PlanningCurrentCoordinateV2 {
                operation_id: request.operation_id().clone(),
                operation_epoch: request.operation_epoch(),
                sequence: event.sequence,
            },
            route: request.route(),
            previous: request.previous().cloned(),
            actor_reference: request.actor_reference().clone(),
            author_reference: request.author_reference().clone(),
            workspace_binding_digest: request.workspace_binding_digest().clone(),
            request_fingerprint: request.request_digest()?,
            commitment_correspondence: request.commitment_correspondence().map(<[_]>::to_vec),
        };
        let content_root = request.candidate_content_root()?;
        let additions = raw
            .additions
            .iter()
            .map(|value| DeclaredContributionV1::from_json_v1(&bytes(value)?).map_err(invalid))
            .collect::<Result<Vec<_>, PlanningError>>()?;
        if metadata != expected_metadata
            || Sha256Digest::new(raw.candidate_content_root).map_err(invalid)? != content_root
            || additions != request.declared_additions_for_root(&content_root)?
            || event.protocol != keelume_model::NG_PROTOCOL
            || event.schema_version != 1
            || event.sequence < 2
            || event.previous_digest.is_none()
            || event.action.as_str() != codec::DECLARED_PLAN_ACTION
            || event.actor != *request.actor_reference()
            || event.subjects
                != [keelume_model::ObjectRef::PlanRevision {
                    plan_id: request.candidate().id.clone(),
                    revision: request.candidate().revision,
                }]
            || before
                .iter()
                .find(|row| row.owner == CurrentOwner::Planning)
                .map(|row| &row.root)
                != Some(request.expected_planning_root().as_digest())
            || request.revision_basis().is_some_and(|basis| {
                before
                    .iter()
                    .find(|row| row.owner == CurrentOwner::Review)
                    .map(|row| &row.root)
                    != Some(basis.expected_review_state_root())
            })
        {
            return Err(invalid(
                "Planning original compact bindings differ from the complete request",
            ));
        }
        let after = payload
            .after_roots
            .iter()
            .find(|row| row.owner == CurrentOwner::Planning)
            .ok_or_else(|| invalid("Planning original after root is absent"))?;
        let basis_root = Sha256Digest::new(raw.participant_basis_root).map_err(invalid)?;
        let expected = planning_first_result(
            &self.generation_id,
            &self.project.id,
            &metadata,
            &request.candidate_ref(),
            &content_root,
            &basis_root,
            &after.root,
        )?;
        if payload.first_result != expected {
            return Err(invalid("Planning original first result differs"));
        }
        Ok(Some((
            payload.first_result.clone(),
            EventReceipt::from(event),
        )))
    }

    /// Missing-only admission. App must resolve the complete-original operation
    /// locator before calling this, and repeat that lookup under its writer cut.
    pub fn prepare_candidate(
        &self,
        request: &super::PlanCandidateRequestV1,
        workspace_binding_digest: &Sha256Digest,
        cut_sequence: u64,
        authorization: Option<&PlanningCurrentRevisionAuthorizationV2>,
    ) -> Result<PreparedPlanningCurrentV2, PlanningError> {
        self.prepare_candidate_with_sources(
            request,
            workspace_binding_digest,
            cut_sequence,
            authorization,
            &[],
        )
    }

    pub fn prepare_candidate_with_sources(
        &self,
        request: &super::PlanCandidateRequestV1,
        workspace_binding_digest: &Sha256Digest,
        cut_sequence: u64,
        authorization: Option<&PlanningCurrentRevisionAuthorizationV2>,
        approved_sources: &[CurrentApprovedPlanV2],
    ) -> Result<PreparedPlanningCurrentV2, PlanningError> {
        if request.generation_id() != &self.generation_id
            || request.project_id() != &self.project.id
        {
            return Err(PlanningError::new(
                PlanningErrorCode::GenerationMismatch,
                "candidate generation/Project differs from current source",
            ));
        }
        if request.expected_planning_root() != &self.root {
            return Err(PlanningError::new(
                PlanningErrorCode::StalePlanningRoot,
                "candidate expected Planning root is stale",
            ));
        }
        if request.workspace_binding_digest() != workspace_binding_digest {
            return Err(PlanningError::new(
                PlanningErrorCode::AuthorizationWorkspaceMismatch,
                "candidate workspace binding differs from current source",
            ));
        }
        if cut_sequence == 0
            || self.retained_coordinates().any(|coordinate| {
                coordinate.sequence() > cut_sequence
                    || (coordinate.operation_epoch() == request.operation_epoch()
                        && coordinate.operation_id() == request.operation_id())
            })
        {
            return Err(PlanningError::new(
                PlanningErrorCode::OperationConflict,
                "invalid writer cut or operation already present; resolve original request first",
            ));
        }
        let sequence = cut_sequence
            .checked_add(1)
            .ok_or_else(|| invalid("event sequence overflow"))?;
        self.validate_candidate_sources(request, approved_sources)?;
        let head = self.head_reference(&request.candidate().id);
        let previous = self
            .latest(&request.candidate().id)
            .filter(|row| Some(&row.reference()) == head.as_ref());
        let approved_previous = head
            .as_ref()
            .filter(|reference| self.approved(reference).is_some())
            .map(|reference| {
                approved_sources
                    .iter()
                    .find(|row| row.reference() == *reference)
                    .ok_or_else(|| invalid("actual Approved predecessor body was not acquired"))
            })
            .transpose()?;
        let semantic_json = CanonicalJson::new(
            crate::Compiler::semantic_projection(&DeclarationPayload::Plan(
                request.candidate().clone(),
            ))
            .map_err(invalid)?,
        )
        .map_err(invalid)?;
        validate_current_content(
            &self.project,
            previous,
            CurrentCandidateContent {
                candidate: request.candidate(),
                markdown_body: request.markdown_body(),
                route: request.route(),
                previous: request.previous(),
                correspondence: request.commitment_correspondence(),
                semantic_json: &semantic_json,
            },
            approved_previous,
        )?;
        match request.route() {
            PlanCandidateRouteV1::ReviseFrozen => {
                let reference = request
                    .previous()
                    .ok_or_else(|| invalid("revision predecessor is absent"))?;
                let origin = self.review_origin(reference, workspace_binding_digest)?;
                let expected =
                    PlanningCurrentRevisionAuthorizationV2::from_current_review(&origin, request)?;
                if authorization != Some(&expected) {
                    return Err(PlanningError::new(
                        PlanningErrorCode::RevisionAuthorizationRequired,
                        "revision requires Review authorization from this exact current cut",
                    ));
                }
            }
            _ if authorization.is_some() => {
                return Err(PlanningError::new(
                    PlanningErrorCode::InvalidRequest,
                    "save/freeze do not accept revision authorization",
                ));
            }
            _ => {}
        }
        let content_root = request.candidate_content_root()?;
        let additions = request.declared_additions_for_root(&content_root)?;
        let participant_basis = DeclaredParticipantBasisV1::extend(
            self.generation_id.clone(),
            previous
                .map(CurrentPlanRecordV2::participant_basis)
                .or_else(|| approved_previous.map(CurrentApprovedPlanV2::participant_basis)),
            content_root,
            additions.clone(),
        )
        .map_err(invalid)?;
        Ok(PreparedPlanningCurrentV2 {
            previous: self.clone(),
            request: request.clone(),
            coordinate: PlanningCurrentCoordinateV2 {
                operation_id: request.operation_id().clone(),
                operation_epoch: request.operation_epoch(),
                sequence,
            },
            semantic_json,
            participant_basis,
            additions,
            request_fingerprint: request.request_digest()?,
            approved_previous: approved_previous.cloned(),
        })
    }

    fn stage_record(&self, record: Arc<CurrentPlanRecordV2>) -> Result<Self, PlanningError> {
        let mut next = self.clone();
        let id = record.candidate().id.clone();
        next.plans.entry(id.clone()).or_default().push(record);
        let retained = retained_plan_references(&next.plans, &next.approvals, &id)?;
        next.plans
            .get_mut(&id)
            .expect("inserted current Plan")
            .retain(|row| retained.contains(&row.reference().revision));
        next.root = current_root(
            &next.project,
            &next.generation_id,
            &next.plans,
            &next.approvals,
            &next.selection,
            &next.decision_authority,
            &next.issues,
        )?;
        Ok(next)
    }

    /// Sole committed Planning continuation for base+tail, postcommit and cold
    /// recovery. Store supplies a physically verified actual event, not a draft.
    pub fn apply_committed_delta(
        &self,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
        artifact: Arc<PublishedArtifact>,
    ) -> Result<Self, PlanningError> {
        self.apply_committed_delta_with_approved(event, payload, artifact, None)
    }

    pub fn apply_committed_delta_with_approved(
        &self,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
        artifact: Arc<PublishedArtifact>,
        approved_source: Option<&CurrentApprovedPlanV2>,
    ) -> Result<Self, PlanningError> {
        payload.validate().map_err(invalid)?;
        require_public_planning_event(&payload, event)?;
        let BeforeRoots::Initialized(before) = &payload.before_roots else {
            return Err(invalid("Plan publication cannot initialize the generation"));
        };
        if before
            .iter()
            .find(|row| row.owner == CurrentOwner::Planning)
            .map(|row| &row.root)
            != Some(self.root.as_digest())
        {
            return Err(invalid(
                "committed Plan delta does not continue current Planning root",
            ));
        }
        let CommittedPlanCandidate {
            candidate,
            metadata,
            content_root,
            basis_root: expected_basis_root,
            additions,
        } = committed_plan_candidate(&self.generation_id, event, payload, &artifact)?;
        if self.retained_coordinates().any(|coordinate| {
            coordinate.sequence() >= event.sequence
                || (coordinate.operation_epoch() == metadata.coordinate.operation_epoch()
                    && coordinate.operation_id() == &event.operation_id)
        }) {
            return Err(invalid(
                "committed Plan coordinate is stale or repeats a retained operation",
            ));
        }
        let additions = additions
            .iter()
            .map(|value| DeclaredContributionV1::from_json_v1(&bytes(value)?).map_err(invalid))
            .collect::<Result<Vec<_>, PlanningError>>()?;
        let target = DeclaredContributionTargetV1::CandidateContent {
            content_root: content_root.clone(),
        };
        if additions.iter().any(|row| {
            row.source_operation_epoch != metadata.coordinate.operation_epoch()
                || row.source_operation_id != event.operation_id
                || row.target != target
        }) {
            return Err(invalid(
                "committed contributions do not bind this candidate operation/content",
            ));
        }
        let head = self.head_reference(&candidate.id);
        let previous = self
            .latest(&candidate.id)
            .filter(|row| Some(&row.reference()) == head.as_ref());
        let approved_ref = head
            .as_ref()
            .filter(|reference| self.approved(reference).is_some());
        let approved_previous = self.require_approved_source(approved_ref, approved_source)?;
        let basis = DeclaredParticipantBasisV1::extend(
            self.generation_id.clone(),
            previous
                .map(CurrentPlanRecordV2::participant_basis)
                .or_else(|| approved_previous.map(CurrentApprovedPlanV2::participant_basis)),
            content_root,
            additions,
        )
        .map_err(invalid)?;
        if basis.root() != &expected_basis_root {
            return Err(invalid("committed participant successor root differs"));
        }
        let record = Arc::new(restore_record(
            &self.project,
            &self.generation_id,
            event.sequence,
            metadata,
            basis,
            artifact,
        )?);
        validate_current_content(
            &self.project,
            previous,
            CurrentCandidateContent {
                candidate: record.candidate(),
                markdown_body: record.markdown_body(),
                route: record.route(),
                previous: record.previous(),
                correspondence: record.commitment_correspondence(),
                semantic_json: &record.artifact.semantic_json,
            },
            approved_previous,
        )?;
        validate_saved_correspondence(&record, &self.approvals)?;
        let next = self.stage_record(Arc::clone(&record))?;
        if payload
            .after_roots
            .iter()
            .find(|row| row.owner == CurrentOwner::Planning)
            .map(|row| &row.root)
            != Some(next.root.as_digest())
            || payload.first_result != current_first_result(&next, &record)?
        {
            return Err(invalid(
                "committed Planning result/root differs from its reduced delta",
            ));
        }
        Ok(next)
    }
}

impl PlanningCurrentV2 {
    /// An existing assessment may continue from its original Save while its
    /// exact Draft is current. Recover the pre-Save binding from that event.
    pub fn saved_draft_assessment(
        &self,
        mut request: super::PlanCandidateRequestV1,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
        baseline: Option<&CurrentApprovedPlanV2>,
    ) -> Result<(super::PlanCandidateRequestV1, Value), PlanningError> {
        let BeforeRoots::Initialized(before) = &payload.before_roots else {
            return Err(invalid("saved Draft has no original Planning cut"));
        };
        let original_root = before
            .iter()
            .find(|row| row.owner == CurrentOwner::Planning)
            .ok_or_else(|| invalid("saved Draft lacks its Planning root"))?;
        request.expected_planning_root = PlanningStateRoot(original_root.root.clone());
        self.lookup_operation(&request, Some((event, payload)))?;
        let row = self
            .latest(&request.candidate().id)
            .filter(|row| {
                request.route() == PlanCandidateRouteV1::SaveDraft
                    && row.candidate().state == DeclarationState::Draft
                    && row.reference() == request.candidate_ref()
                    && row.request_fingerprint() == &payload.request_fingerprint
                    && row.coordinate().sequence() == event.sequence
            })
            .ok_or_else(|| {
                PlanningError::new(
                    PlanningErrorCode::NotLatestDraft,
                    "assessment no longer names the current exact saved Plan Draft",
                )
            })?;
        let comparison =
            self.assessment_comparison(&request, &row.artifact().semantic_json, baseline)?;
        Ok((request, comparison))
    }

    fn assessment_comparison(
        &self,
        request: &super::PlanCandidateRequestV1,
        semantic_json: &CanonicalJson,
        baseline: Option<&CurrentApprovedPlanV2>,
    ) -> Result<Value, PlanningError> {
        let candidate = request.candidate();
        let expected = self.latest_approved(&candidate.id);
        if expected.map(CurrentApprovedPlanV2::artifact_reference)
            != baseline.map(CurrentApprovedPlanV2::artifact_reference)
            || expected.map(CurrentApprovedPlanV2::reference)
                != baseline.map(CurrentApprovedPlanV2::reference)
        {
            return Err(invalid(
                "assessment requires the actual latest Approved original of this Plan",
            ));
        }
        let decode = |value: &CanonicalJson| -> Result<Value, PlanningError> {
            let data: Value = serde_json::from_slice(value.as_bytes()).map_err(invalid)?;
            data.get("value")
                .filter(|row| row.is_object())
                .cloned()
                .ok_or_else(|| invalid("Plan semantic original lacks its object"))
        };
        let after = decode(semantic_json)?;
        let mut changed: std::collections::BTreeSet<String> = Default::default();
        let status = if let Some(prior) = baseline {
            let artifact = prior.artifact()?;
            let before = decode(&artifact.semantic_json)?;
            for field in before
                .as_object()
                .unwrap()
                .keys()
                .chain(after.as_object().unwrap().keys())
            {
                if before.get(field) != after.get(field) {
                    changed.insert(format!("/candidate/{field}"));
                }
            }
            if prior.candidate()?.sources != candidate.sources {
                changed.insert("/candidate/sources".to_owned());
            }
            if artifact.markdown_body != request.markdown_body() {
                changed.insert("/markdown_body".to_owned());
            }
            // A proposal can declare new correspondences. Omitting them does not withdraw an earlier approval.
            if request.commitment_correspondence().is_some_and(|claims| {
                !claims.is_empty()
                    && Some(claims) != prior.metadata.reviewed_correspondence.as_deref()
            }) {
                changed.insert("/commitment_correspondence".to_owned());
            }
            if changed.is_empty() {
                "no_relevant_change"
            } else {
                "relevant_change"
            }
        } else {
            "first"
        };
        let work = json!({"project_id":request.project_id(),"generation_id":request.generation_id(),"plan_id":candidate.id});
        let prior = baseline.map(CurrentApprovedPlanV2::reference);
        let digest = codec::declared_digest(&json!({"kind":"plan_assessment_subject","work":work,
            "prior_approved":prior,"semantic":after,"sources":candidate.sources,"markdown_body":request.markdown_body(),
            "commitment_correspondence":request.commitment_correspondence().unwrap_or_default()}))?;
        Ok(
            json!({"work":work,"candidate_ref":request.candidate_ref(),"candidate_content_root":request.candidate_content_root()?,
            "subject_digest":digest,"baseline_approved":prior,"structural_node":{"status":status,"changed_fields":changed},
            "approved_original":baseline.map(|row|json!({"reference":row.reference(),"candidate_content_root":row.candidate_content_root(),"artifact":row.artifact_reference(),"coordinate":row.coordinate()}))}),
        )
    }
}

impl PreparedPlanningCurrentV2 {
    /// Compare this admitted proposal to the same Plan's actual Approved predecessor.
    pub fn assessment_comparison(
        &self,
        baseline: Option<&CurrentApprovedPlanV2>,
    ) -> Result<Value, PlanningError> {
        self.previous
            .assessment_comparison(&self.request, &self.semantic_json, baseline)
    }

    pub fn request(&self) -> &super::PlanCandidateRequestV1 {
        &self.request
    }
    pub fn semantic_json(&self) -> &CanonicalJson {
        &self.semantic_json
    }
    pub fn participant_basis(&self) -> &DeclaredParticipantBasisV1 {
        &self.participant_basis
    }
    pub fn request_fingerprint(&self) -> &Sha256Digest {
        &self.request_fingerprint
    }
    pub fn coordinate(&self) -> &PlanningCurrentCoordinateV2 {
        &self.coordinate
    }
    pub fn publication_binding(
        &self,
    ) -> keelume_model::artifact::PlanCandidatePublicationBindingV1 {
        keelume_model::artifact::PlanCandidatePublicationBindingV1 {
            operation_epoch: self.request.operation_epoch(),
            operation_id: self.request.operation_id().clone(),
            request_digest: self.request_fingerprint.clone(),
        }
    }
    pub fn bind_artifact(
        &self,
        artifact: Arc<PublishedArtifact>,
    ) -> Result<StagedPlanningCurrentV2, PlanningError> {
        publication::validate_plan_artifact(
            publication::PlanArtifactFacts {
                generation_id: self.request.generation_id(),
                operation_epoch: self.request.operation_epoch(),
                operation_id: self.request.operation_id(),
                request_digest: &self.request_fingerprint,
                candidate: self.request.candidate(),
                markdown_body: self.request.markdown_body(),
                semantic_json: &self.semantic_json,
            },
            &artifact,
        )?;
        let metadata = CurrentPlanMetadataV2 {
            artifact: artifact.reference.clone(),
            coordinate: self.coordinate.clone(),
            route: self.request.route(),
            previous: self.request.previous().cloned(),
            actor_reference: self.request.actor_reference().clone(),
            author_reference: self.request.author_reference().clone(),
            workspace_binding_digest: self.request.workspace_binding_digest().clone(),
            request_fingerprint: self.request_fingerprint.clone(),
            commitment_correspondence: self.request.commitment_correspondence().map(<[_]>::to_vec),
        };
        let delta = OwnerDelta {
            owner: CurrentOwner::Planning,
            delta_version: PlanningCurrentV2::SUPPORTED_CURRENT_VERSION,
            payload: codec::declared_payload(&json!({
                "metadata": metadata, "additions": self.additions,
                "candidate_content_root": self.participant_basis.content_root(),
                "participant_basis_root": self.participant_basis.root(),
            }))?,
        };
        let record = Arc::new(CurrentPlanRecordV2 {
            artifact,
            metadata,
            participant_basis: self.participant_basis.clone(),
            computation: OnceLock::new(),
        });
        let next = self.previous.stage_record(Arc::clone(&record))?;
        let first_result = current_first_result(&next, &record)?;
        Ok(StagedPlanningCurrentV2 {
            previous: self.previous.clone(),
            next,
            record,
            delta,
            first_result,
            approved_previous: self.approved_previous.clone(),
        })
    }
}

impl StagedPlanningCurrentV2 {
    pub fn next(&self) -> &PlanningCurrentV2 {
        &self.next
    }
    pub fn delta(&self) -> &OwnerDelta {
        &self.delta
    }
    pub fn first_result(&self) -> &keelume_model::canonical::CanonicalPayload {
        &self.first_result
    }
    pub fn record(&self) -> &CurrentPlanRecordV2 {
        &self.record
    }
    pub fn event_action(&self) -> keelume_model::ValidatedText {
        keelume_model::ValidatedText::new(codec::DECLARED_PLAN_ACTION)
            .expect("fixed Planning action")
    }
    pub fn event_subjects(&self) -> Vec<keelume_model::ObjectRef> {
        vec![keelume_model::ObjectRef::PlanRevision {
            plan_id: self.record.candidate().id.clone(),
            revision: self.record.candidate().revision,
        }]
    }
    pub fn completed(
        &self,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
    ) -> Result<(PlanningCurrentV2, EventReceipt), PlanningError> {
        let actual = self.previous.apply_committed_delta_with_approved(
            event,
            payload,
            Arc::clone(&self.record.artifact),
            self.approved_previous.as_ref(),
        )?;
        if actual != self.next {
            return Err(invalid(
                "actual committed Planning state differs from staged candidate",
            ));
        }
        Ok((actual, EventReceipt::from(event)))
    }
}

fn current_first_result(
    state: &PlanningCurrentV2,
    record: &CurrentPlanRecordV2,
) -> Result<keelume_model::canonical::CanonicalPayload, PlanningError> {
    planning_first_result(
        &state.generation_id,
        &state.project.id,
        &record.metadata,
        &record.reference(),
        record.candidate_content_root(),
        record.participant_basis().root(),
        state.root.as_digest(),
    )
}

fn planning_first_result(
    generation_id: &GenerationId,
    project_id: &keelume_model::ProjectId,
    metadata: &CurrentPlanMetadataV2,
    reference: &PlanRef,
    content_root: &Sha256Digest,
    participant_basis_root: &Sha256Digest,
    planning_root: &Sha256Digest,
) -> Result<keelume_model::canonical::CanonicalPayload, PlanningError> {
    codec::declared_payload(&json!({
        "owner": "planning", "protocol": keelume_model::NG_PROTOCOL, "schema_version": 2,
        "generation_id": generation_id, "project_id": project_id,
        "operation_epoch": metadata.coordinate.operation_epoch,
        "operation_id": metadata.coordinate.operation_id, "route": metadata.route,
        "candidate_ref": reference, "candidate_root": content_root,
        "participant_basis_root": participant_basis_root,
        "request_digest": metadata.request_fingerprint, "artifact": metadata.artifact,
        "planning_root": planning_root,
    }))
}

fn current_route_name(route: PlanCandidateRouteV1) -> &'static str {
    match route {
        PlanCandidateRouteV1::SaveDraft => "plan_save_draft",
        PlanCandidateRouteV1::Freeze => "plan_freeze",
        PlanCandidateRouteV1::ReviseFrozen => "plan_revise",
    }
}

fn commitment_sources_root(
    sources: &crate::planning::coverage::PlanCommitmentEndpointV3,
) -> Result<Sha256Digest, PlanningError> {
    Ok(sources.root().clone())
}

#[derive(Clone, Debug)]
pub struct CurrentPlanApprovalPreparationV2 {
    frozen: PlanningCurrentOriginV2,
    baseline: Option<CurrentApprovedPlanV2>,
    pub previous_approved: Option<PlanRef>,
    pub lineage_root: Sha256Digest,
    pub delta: super::PlanCommitmentDeltaV1,
}

impl CurrentPlanApprovalPreparationV2 {
    pub fn frozen(&self) -> &PlanningCurrentOriginV2 {
        &self.frozen
    }
}

#[derive(Clone, Debug)]
pub struct CheckedCurrentPlanApprovalV2 {
    request: super::PlanApprovalRequestV1,
    preparation: CurrentPlanApprovalPreparationV2,
}

impl CheckedCurrentPlanApprovalV2 {
    pub fn origin(&self) -> &PlanningCurrentOriginV2 {
        &self.preparation.frozen
    }
    pub fn basis(&self) -> &super::PlanApprovalBasisV1 {
        &self.request.approval_basis
    }
    pub fn request_digest(&self) -> Result<Sha256Digest, PlanningError> {
        super::PlanDecisionRequestV1::Approval(self.request.clone()).request_digest()
    }
}

#[derive(Clone, Debug)]
enum CurrentDecisionPreparationV2 {
    Approval {
        subject: CheckedCurrentPlanApprovalV2,
        authorization: PlanningCurrentApprovalAuthorizationV2,
        semantic_json: CanonicalJson,
    },
    Selection {
        target: CurrentApprovedPlanV2,
    },
}

#[derive(Clone, Debug)]
pub struct PreparedCurrentPlanDecisionV2 {
    previous: PlanningCurrentV2,
    request: super::PlanDecisionRequestV1,
    observation: super::PlanAdmissionObservationV1,
    coordinate: PlanningCurrentCoordinateV2,
    resolved_grant: Option<super::PlanDecisionGrantV1>,
    preparation: CurrentDecisionPreparationV2,
}

#[derive(Clone, Debug)]
pub struct StagedCurrentPlanDecisionV2 {
    previous: PlanningCurrentV2,
    next: PlanningCurrentV2,
    request: super::PlanDecisionRequestV1,
    source_artifact: Arc<PublishedArtifact>,
    publication_artifact: Option<ArtifactRef>,
    delta: OwnerDelta,
    first_result: keelume_model::canonical::CanonicalPayload,
}

impl PlanningCurrentV2 {
    pub fn prepare_approval(
        &self,
        subject: &CheckedCurrentPlanApprovalV2,
        authorization: &PlanningCurrentApprovalAuthorizationV2,
        workspace: &Sha256Digest,
        observation: super::PlanAdmissionObservationV1,
    ) -> Result<PreparedCurrentPlanDecisionV2, PlanningError> {
        let request = super::PlanDecisionRequestV1::Approval(subject.request.clone());
        self.require_decision_envelope(&request, workspace)?;
        let coordinate = self.require_missing_decision(&request, &observation)?;
        let actual = self.review_origin(&subject.request.frozen_ref, workspace)?;
        if actual != *subject.origin()
            || authorization.request_fingerprint != request.request_digest()?
            || authorization.planning_root != self.root
            || authorization.frozen_coordinate != *actual.source_coordinate()
            || authorization.review_root
                != subject.request.approval_basis.expected_review_state_root
        {
            return Err(invalid(
                "approval subject/Review qualification differs from the actual current cut",
            ));
        }
        let resolved_grant =
            reducer::resolve_plan_decision(&request, &observation, &self.decision_authority)?;
        let semantic_json = CanonicalJson::new(
            crate::Compiler::semantic_projection(&DeclarationPayload::Plan(
                subject.request.candidate.clone(),
            ))
            .map_err(invalid)?,
        )
        .map_err(invalid)?;
        Ok(PreparedCurrentPlanDecisionV2 {
            previous: self.clone(),
            request,
            observation,
            coordinate,
            resolved_grant,
            preparation: CurrentDecisionPreparationV2::Approval {
                subject: subject.clone(),
                authorization: authorization.clone(),
                semantic_json,
            },
        })
    }

    pub fn prepare_selection(
        &self,
        request: &super::PlanSelectionRequestV1,
        target: &CurrentApprovedPlanV2,
        workspace: &Sha256Digest,
        observation: super::PlanAdmissionObservationV1,
    ) -> Result<PreparedCurrentPlanDecisionV2, PlanningError> {
        let full = super::PlanDecisionRequestV1::Selection(request.clone());
        self.require_decision_envelope(&full, workspace)?;
        let coordinate = self.require_missing_decision(&full, &observation)?;
        self.check_selection(request, workspace, target)?;
        let resolved_grant =
            reducer::resolve_plan_decision(&full, &observation, &self.decision_authority)?;
        Ok(PreparedCurrentPlanDecisionV2 {
            previous: self.clone(),
            request: full,
            observation,
            coordinate,
            resolved_grant,
            preparation: CurrentDecisionPreparationV2::Selection {
                target: target.clone(),
            },
        })
    }

    fn install_decision_authority(
        &mut self,
        coordinate: &PlanningCurrentCoordinateV2,
        decision: &super::DeclaredPlanDecisionV1,
        resolved: Option<&super::PlanDecisionGrantV1>,
        revocations: &[super::PlanGrantRevocationV1],
    ) -> Result<(), PlanningError> {
        match (decision, resolved) {
            (super::DeclaredPlanDecisionV1::Human { .. }, None) => {}
            (super::DeclaredPlanDecisionV1::Delegated { grant, .. }, Some(resolved)) => match grant
            {
                super::PlanDecisionGrantSourceV1::Inline { grant } if grant == resolved => {}
                super::PlanDecisionGrantSourceV1::Recorded {
                    operation_epoch,
                    operation_id,
                    grant_root,
                } if self
                    .decision_authority
                    .occurrences
                    .get(operation_epoch)
                    .and_then(|rows| rows.get(operation_id))
                    .is_some_and(|row| {
                        &row.grant_root == grant_root && row.sequence < coordinate.sequence()
                    })
                    && self.decision_authority.grants.get(grant_root) == Some(resolved) => {}
                _ => {
                    return Err(invalid(
                        "committed decision resolved a different exact grant original",
                    ));
                }
            },
            _ => {
                return Err(invalid(
                    "committed decision authority kind differs from admitted facts",
                ));
            }
        }
        let authority = self.decision_authority.with_committed_facts(
            coordinate.operation_epoch(),
            coordinate.operation_id(),
            coordinate.sequence(),
            resolved,
            revocations,
        )?;
        self.decision_authority = codec::current_decision_authority(
            &json!(authority),
            &self.project.id,
            coordinate.sequence(),
        )?;
        Ok(())
    }

    fn stage_approval(
        &self,
        mut approved: CurrentApprovedPlanV2,
        resolved: Option<&super::PlanDecisionGrantV1>,
        revocations: &[super::PlanGrantRevocationV1],
    ) -> Result<Self, PlanningError> {
        let frozen = self
            .latest(&approved.metadata.frozen_ref.plan_id)
            .filter(|row| {
                row.reference() == approved.metadata.frozen_ref
                    && row.candidate().state == DeclarationState::Frozen
            })
            .ok_or_else(|| invalid("approval must continue the actual latest Frozen"))?;
        let prior = self.latest_approved(&approved.metadata.frozen_ref.plan_id);
        if frozen.coordinate().sequence() >= approved.coordinate().sequence()
            || prior.is_some_and(|row| row.reference().revision >= frozen.reference().revision)
            || approved.metadata.approval_basis.previous_approved
                != prior.map(CurrentApprovedPlanV2::reference)
            || approved.metadata.approval_basis.frozen_candidate_root
                != *frozen.candidate_content_root()
            || approved.participant_basis != *frozen.participant_basis()
            || approved.metadata.reviewed_correspondence.as_deref()
                != frozen.commitment_correspondence()
            || approved.metadata.before_commitments_root
                != match prior {
                    Some(prior) => prior.metadata.after_commitments_root.clone(),
                    None => crate::planning::coverage::PlanCommitmentEndpointV3::empty()
                        .map_err(invalid)?
                        .root()
                        .clone(),
                }
        {
            return Err(invalid(
                "approval source, prior baseline or participation differs from current state",
            ));
        }
        if self.retained_coordinates().any(|coordinate| {
            coordinate.sequence() >= approved.coordinate().sequence()
                || (coordinate.operation_epoch() == approved.coordinate().operation_epoch()
                    && coordinate.operation_id() == approved.coordinate().operation_id())
        }) {
            return Err(invalid(
                "committed decision reuses a retained operation key or does not follow its cut",
            ));
        }
        let mut next = self.clone();
        next.install_decision_authority(
            approved.coordinate(),
            &approved.metadata.decision,
            resolved,
            revocations,
        )?;
        // This new approval is not selected by approving it. Keep the conclusion,
        // not another body on every normal current acquisition.
        approved.artifact = None;
        approved.computation = None;
        next.approvals
            .entry(approved.reference().plan_id)
            .or_default()
            .push(Arc::new(approved));
        next.root = current_root(
            &next.project,
            &next.generation_id,
            &next.plans,
            &next.approvals,
            &next.selection,
            &next.decision_authority,
            &next.issues,
        )?;
        Ok(next)
    }

    fn stage_selection(
        &self,
        selection: CurrentPlanSelectionV2,
        target: &CurrentApprovedPlanV2,
        resolved: Option<&super::PlanDecisionGrantV1>,
    ) -> Result<Self, PlanningError> {
        self.require_approved_source(Some(selection.selected_plan()), Some(target))?;
        let request = &selection.request;
        if request.previous_selection
            != self
                .selection
                .as_ref()
                .map(|row| row.selected_plan().clone())
            || selection.previous_occurrence_root.as_ref()
                != self
                    .selection
                    .as_ref()
                    .map(CurrentPlanSelectionV2::occurrence_root)
            || request.envelope.expected_planning_root != self.root
            || request.approved_candidate_root != *target.candidate_content_root()
            || target.coordinate().sequence() >= selection.coordinate().sequence()
            || self
                .selection
                .as_ref()
                .is_some_and(|row| row.coordinate().sequence() >= selection.coordinate().sequence())
            || request.previous_selection.as_ref() == Some(&request.selected_plan)
        {
            return Err(invalid(
                "committed selection does not advance the actual prior occurrence/approval",
            ));
        }
        if self.retained_coordinates().any(|coordinate| {
            coordinate.sequence() >= selection.coordinate().sequence()
                || (coordinate.operation_epoch() == selection.coordinate().operation_epoch()
                    && coordinate.operation_id() == selection.coordinate().operation_id())
        }) {
            return Err(invalid(
                "committed decision reuses a retained operation key or does not follow its cut",
            ));
        }
        let mut next = self.clone();
        next.install_decision_authority(
            selection.coordinate(),
            &request.decision,
            resolved,
            &request.envelope.observed_revocations,
        )?;
        for rows in next.approvals.values_mut() {
            for row in rows {
                let mut retained = row.as_ref().clone();
                retained.artifact = if retained.reference() == target.reference() {
                    target.artifact.clone()
                } else {
                    None
                };
                retained.computation = if retained.reference() == target.reference() {
                    target.computation.clone()
                } else {
                    None
                };
                *row = Arc::new(retained);
            }
        }
        next.selection = Some(selection);
        next.root = current_root(
            &next.project,
            &next.generation_id,
            &next.plans,
            &next.approvals,
            &next.selection,
            &next.decision_authority,
            &next.issues,
        )?;
        Ok(next)
    }
}

impl PreparedCurrentPlanDecisionV2 {
    pub fn resolved_grant(&self) -> Option<&super::PlanDecisionGrantV1> {
        self.resolved_grant.as_ref()
    }
    pub fn request(&self) -> &super::PlanDecisionRequestV1 {
        &self.request
    }
    pub fn observation(&self) -> &super::PlanAdmissionObservationV1 {
        &self.observation
    }
    pub fn coordinate(&self) -> &PlanningCurrentCoordinateV2 {
        &self.coordinate
    }
    pub fn declaration(&self) -> Option<DeclarationPayload> {
        match &self.request {
            super::PlanDecisionRequestV1::Approval(request) => {
                Some(DeclarationPayload::Plan(request.candidate.clone()))
            }
            super::PlanDecisionRequestV1::Selection(_) => None,
        }
    }
    pub fn semantic_json(&self) -> Option<&CanonicalJson> {
        match &self.preparation {
            CurrentDecisionPreparationV2::Approval { semantic_json, .. } => Some(semantic_json),
            CurrentDecisionPreparationV2::Selection { .. } => None,
        }
    }
    pub fn markdown_body(&self) -> Option<&str> {
        match &self.request {
            super::PlanDecisionRequestV1::Approval(request) => Some(&request.markdown_body),
            super::PlanDecisionRequestV1::Selection(_) => None,
        }
    }
    pub fn publication_binding(
        &self,
    ) -> Result<Option<keelume_model::artifact::PlanCandidatePublicationBindingV1>, PlanningError>
    {
        Ok(self.declaration().map(
            |_| keelume_model::artifact::PlanCandidatePublicationBindingV1 {
                operation_epoch: self.request.operation_epoch(),
                operation_id: self.request.operation_id().clone(),
                request_digest: self
                    .request
                    .request_digest()
                    .expect("prepared canonical decision request"),
            },
        ))
    }
    pub fn bind_artifact(
        &self,
        publication_artifact: Option<Arc<PublishedArtifact>>,
    ) -> Result<StagedCurrentPlanDecisionV2, PlanningError> {
        let (next, delta_value, source_artifact, publication) = match (
            &self.request,
            &self.preparation,
            publication_artifact,
        ) {
            (
                super::PlanDecisionRequestV1::Approval(request),
                CurrentDecisionPreparationV2::Approval {
                    subject,
                    authorization,
                    semantic_json,
                },
                Some(artifact),
            ) => {
                publication::validate_plan_artifact(
                    publication::PlanArtifactFacts {
                        generation_id: self.request.generation_id(),
                        operation_epoch: self.request.operation_epoch(),
                        operation_id: self.request.operation_id(),
                        request_digest: &self.request.request_digest()?,
                        candidate: &request.candidate,
                        markdown_body: &request.markdown_body,
                        semantic_json,
                    },
                    &artifact,
                )?;
                let metadata = CurrentApprovalMetadataV2 {
                    artifact: artifact.reference.clone(),
                    coordinate: self.coordinate.clone(),
                    actor_reference: self.request.actor_reference().clone(),
                    workspace_binding_digest: self.request.workspace_binding_digest().clone(),
                    request_fingerprint: self.request.request_digest()?,
                    frozen_ref: request.frozen_ref.clone(),
                    candidate_content_root: request.candidate_content_root()?,
                    approval_basis: request.approval_basis.clone(),
                    decision: request.decision.clone(),
                    decision_subject_root: self.request.decision_subject_root()?,
                    commitment_dispositions: request.commitment_dispositions.clone(),
                    before_commitments_root: commitment_sources_root(
                        &subject.preparation.delta.before_sources,
                    )?,
                    after_commitments_root: commitment_sources_root(
                        &subject.preparation.delta.after_sources,
                    )?,
                    reviewed_correspondence: subject
                        .origin()
                        .record()
                        .commitment_correspondence()
                        .map(<[_]>::to_vec),
                    review_result_roots: authorization.review_result_roots.clone(),
                    observed_at_unix_ms: self.observation.observed_at_unix_ms(),
                };
                let approved = restore_approved(
                    &self.previous.project,
                    &self.previous.generation_id,
                    self.coordinate.sequence(),
                    metadata.clone(),
                    subject.origin().participant_basis().clone(),
                    Arc::clone(&artifact),
                )?;
                let next = self.previous.stage_approval(
                    approved,
                    self.resolved_grant.as_ref(),
                    &self.request.envelope().observed_revocations,
                )?;
                let delta = json!({"kind": "approval", "metadata": metadata,
                    "participant_basis_root": subject.origin().participant_basis().root(),
                    "observation": self.observation, "resolved_grant": self.resolved_grant,
                    "observed_revocations": self.request.envelope().observed_revocations});
                let publication = Some(artifact.reference.clone());
                (next, delta, artifact, publication)
            }
            (
                super::PlanDecisionRequestV1::Selection(request),
                CurrentDecisionPreparationV2::Selection { target },
                None,
            ) => {
                let previous_occurrence_root = self
                    .previous
                    .selection
                    .as_ref()
                    .map(|row| row.occurrence_root().clone());
                let occurrence_root = selection_occurrence_root(
                    &self.coordinate,
                    request,
                    &self.observation,
                    previous_occurrence_root.as_ref(),
                )?;
                let selection = CurrentPlanSelectionV2 {
                    coordinate: self.coordinate.clone(),
                    request: request.clone(),
                    observation: self.observation.clone(),
                    previous_occurrence_root,
                    occurrence_root,
                    receipt: None,
                };
                let next = self.previous.stage_selection(
                    selection.clone(),
                    target,
                    self.resolved_grant.as_ref(),
                )?;
                let delta = json!({"kind": "selection", "selection": selection, "resolved_grant": self.resolved_grant});
                let artifact = target
                    .artifact
                    .as_ref()
                    .ok_or_else(|| invalid("selected target body was not acquired"))?;
                (next, delta, Arc::clone(artifact), None)
            }
            _ => {
                return Err(invalid(
                    "approval requires its exact publication; selection publishes no artifact",
                ));
            }
        };
        let first_result = current_decision_first_result(&next, &self.request)?;
        Ok(StagedCurrentPlanDecisionV2 {
            previous: self.previous.clone(),
            next,
            request: self.request.clone(),
            source_artifact,
            publication_artifact: publication,
            delta: OwnerDelta {
                owner: CurrentOwner::Planning,
                delta_version: PlanningCurrentV2::SUPPORTED_CURRENT_VERSION,
                payload: codec::declared_payload(&delta_value)?,
            },
            first_result,
        })
    }
}

impl StagedCurrentPlanDecisionV2 {
    pub fn next(&self) -> &PlanningCurrentV2 {
        &self.next
    }
    pub fn request(&self) -> &super::PlanDecisionRequestV1 {
        &self.request
    }
    pub fn delta(&self) -> &OwnerDelta {
        &self.delta
    }
    pub fn first_result(&self) -> &keelume_model::canonical::CanonicalPayload {
        &self.first_result
    }
    pub fn event_artifacts(&self) -> Vec<ArtifactRef> {
        self.publication_artifact.iter().cloned().collect()
    }
    pub fn event_action(&self) -> keelume_model::ValidatedText {
        keelume_model::ValidatedText::new(decision_action(self.request.route()))
            .expect("fixed Plan decision action")
    }
    pub fn event_subjects(&self) -> Vec<keelume_model::ObjectRef> {
        let target = self.request.target();
        vec![keelume_model::ObjectRef::PlanRevision {
            plan_id: target.plan_id,
            revision: target.revision,
        }]
    }
}

fn decision_action(route: super::PlanDecisionRouteV1) -> &'static str {
    match route {
        super::PlanDecisionRouteV1::PlanApprove => codec::DECLARED_APPROVAL_ACTION,
        super::PlanDecisionRouteV1::PlanSelect => codec::DECLARED_SELECTION_ACTION,
    }
}

fn current_decision_first_result(
    state: &PlanningCurrentV2,
    request: &super::PlanDecisionRequestV1,
) -> Result<keelume_model::canonical::CanonicalPayload, PlanningError> {
    let target = request.target();
    let approved = state
        .approved(&target)
        .ok_or_else(|| invalid("decision target direct approval is absent"))?;
    decision_first_result(
        &state.generation_id,
        &state.project.id,
        request.operation_epoch(),
        request.operation_id(),
        request.route(),
        &target,
        &request.request_digest()?,
        approved.candidate_content_root(),
        matches!(request, super::PlanDecisionRequestV1::Approval(_))
            .then_some(approved.artifact_reference()),
        if matches!(request, super::PlanDecisionRequestV1::Selection(_)) {
            state
                .selection
                .as_ref()
                .map(CurrentPlanSelectionV2::occurrence_root)
        } else {
            None
        },
        state.root.as_digest(),
    )
}

fn decision_first_result(
    generation_id: &GenerationId,
    project_id: &keelume_model::ProjectId,
    operation_epoch: keelume_model::OperationEpoch,
    operation_id: &Sha256Digest,
    route: super::PlanDecisionRouteV1,
    target: &PlanRef,
    request_fingerprint: &Sha256Digest,
    candidate_root: &Sha256Digest,
    artifact: Option<&ArtifactRef>,
    selection_occurrence_root: Option<&Sha256Digest>,
    planning_root: &Sha256Digest,
) -> Result<keelume_model::canonical::CanonicalPayload, PlanningError> {
    codec::declared_payload(&json!({
        "owner": "planning", "protocol": keelume_model::NG_PROTOCOL, "schema_version": 2,
        "generation_id": generation_id, "project_id": project_id,
        "operation_epoch": operation_epoch, "operation_id": operation_id,
        "route": route, "target": target, "request_digest": request_fingerprint,
        "candidate_root": candidate_root, "artifact": artifact,
        "selection_occurrence_root": selection_occurrence_root, "planning_root": planning_root,
    }))
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum RawCurrentDecisionDeltaV2 {
    Approval {
        metadata: Value,
        participant_basis_root: String,
        observation: RawDecisionObservation,
        resolved_grant: Value,
        observed_revocations: Vec<Value>,
    },
    Selection {
        selection: Value,
        resolved_grant: Value,
    },
}

enum CurrentDecisionDeltaV2 {
    Approval {
        metadata: CurrentApprovalMetadataV2,
        participant_basis_root: Sha256Digest,
        resolved_grant: Option<super::PlanDecisionGrantV1>,
        observed_revocations: Vec<super::PlanGrantRevocationV1>,
    },
    Selection {
        selection: CurrentPlanSelectionV2,
        resolved_grant: Option<super::PlanDecisionGrantV1>,
    },
}

fn require_public_planning_event(
    payload: &CurrentEventPayload,
    event: &StoredEvent,
) -> Result<(), PlanningError> {
    require_current_profile(&payload.profile)?;
    payload.validate_event_identity(event).map_err(invalid)?;
    if !matches!(&payload.operation_address, OperationAddress::Public(_))
        || event.protocol != keelume_model::NG_PROTOCOL
        || event.schema_version != 1
        || event.sequence < 2
        || event.previous_digest.is_none()
    {
        return Err(invalid(
            "Planning event is not a public operation with a valid non-genesis header",
        ));
    }
    Ok(())
}

fn require_current_profile(
    profile: &keelume_model::current::profile::CurrentProfile,
) -> Result<(), PlanningError> {
    if profile != &keelume_model::current::profile::CurrentProfile::product() {
        return Err(invalid("unsupported current Planning profile"));
    }
    Ok(())
}

impl PlanningCurrentV2 {
    fn decode_decision_delta<'a>(
        &self,
        event: &StoredEvent,
        payload: &'a CurrentEventPayload,
    ) -> Result<(&'a CurrentEventPayload, CurrentDecisionDeltaV2), PlanningError> {
        payload.validate().map_err(invalid)?;
        require_public_planning_event(&payload, event)?;
        let BeforeRoots::Initialized(before) = &payload.before_roots else {
            return Err(invalid("Plan decision cannot initialize a generation"));
        };
        let (route, owners): (super::PlanDecisionRouteV1, &[CurrentOwner]) =
            match payload.route.as_str() {
                "plan_approve" => (
                    super::PlanDecisionRouteV1::PlanApprove,
                    &[CurrentOwner::Planning],
                ),
                "plan_select" => (
                    super::PlanDecisionRouteV1::PlanSelect,
                    &[CurrentOwner::Planning, CurrentOwner::WorkPackage],
                ),
                _ => return Err(invalid("not a supported current Plan decision route")),
            };
        if event.protocol != keelume_model::NG_PROTOCOL
            || event.schema_version != 1
            || event.generation_id != self.generation_id
            || event.sequence < 2
            || event.previous_digest.is_none()
            || event.action.as_str() != decision_action(route)
            || !payload
                .deltas
                .iter()
                .map(|row| row.owner)
                .eq(owners.iter().copied())
            || payload.deltas[0].delta_version != PlanningCurrentV2::SUPPORTED_CURRENT_VERSION
        {
            return Err(invalid(
                "Plan decision event header/profile/joined effects differ",
            ));
        }
        let raw: RawCurrentDecisionDeltaV2 =
            serde_json::from_slice(payload.deltas[0].payload.as_bytes()).map_err(invalid)?;
        let decode_grant = |value: &Value| {
            if value.is_null() {
                Ok(None)
            } else {
                codec::plan_decision_grant(value).map(Some)
            }
        };
        let delta = match raw {
            RawCurrentDecisionDeltaV2::Approval {
                metadata,
                participant_basis_root,
                observation,
                resolved_grant,
                observed_revocations,
            } => {
                let metadata = decode_approval_metadata(metadata)?;
                let participant_basis_root =
                    Sha256Digest::new(participant_basis_root).map_err(invalid)?;
                let observation = super::PlanAdmissionObservationV1::new(
                    observation.observed_at_unix_ms,
                    observation.prefix_sequence,
                    Sha256Digest::new(observation.prefix_event_digest).map_err(invalid)?,
                );
                let target = PlanRef {
                    plan_id: metadata.frozen_ref.plan_id.clone(),
                    revision: keelume_model::Revision::new(
                        metadata
                            .frozen_ref
                            .revision
                            .get()
                            .checked_add(1)
                            .ok_or_else(|| invalid("Approved revision overflow"))?,
                    )
                    .map_err(invalid)?,
                };
                if route != super::PlanDecisionRouteV1::PlanApprove
                    || metadata.coordinate.operation_epoch()
                        != payload.operation_address.operation().operation_epoch
                    || metadata.coordinate.operation_id() != &event.operation_id
                    || metadata.coordinate.sequence() != event.sequence
                    || metadata.actor_reference != event.actor
                    || metadata.request_fingerprint != payload.request_fingerprint
                    || metadata.observed_at_unix_ms != observation.observed_at_unix_ms()
                    || participant_basis_root != metadata.approval_basis.participant_basis_root
                    || declared_decision_subject(&metadata.decision)
                        != &metadata.decision_subject_root
                    || event.artifacts.as_slice() != [metadata.artifact.clone()]
                    || event.subjects
                        != [keelume_model::ObjectRef::PlanRevision {
                            plan_id: target.plan_id,
                            revision: target.revision,
                        }]
                    || before
                        .iter()
                        .find(|row| row.owner == CurrentOwner::Review)
                        .map(|row| &row.root)
                        != Some(&metadata.approval_basis.expected_review_state_root)
                {
                    return Err(invalid(
                        "approval committed conclusion differs from event identity/Review cut",
                    ));
                }
                require_decision_observation(event, &observation)?;
                CurrentDecisionDeltaV2::Approval {
                    metadata,
                    participant_basis_root,
                    resolved_grant: decode_grant(&resolved_grant)?,
                    observed_revocations: observed_revocations
                        .iter()
                        .map(codec::plan_revocation)
                        .collect::<Result<Vec<_>, _>>()?,
                }
            }
            RawCurrentDecisionDeltaV2::Selection {
                selection,
                resolved_grant,
            } => {
                let mut selection = restore_selection(
                    &self.project,
                    &self.generation_id,
                    event.sequence,
                    selection,
                    &self.approvals,
                )?
                .ok_or_else(|| invalid("selection delta cannot be null"))?;
                let request = super::PlanDecisionRequestV1::Selection(selection.request.clone());
                let target = request.target();
                if route != super::PlanDecisionRouteV1::PlanSelect
                    || selection.receipt.is_some()
                    || selection.coordinate().operation_epoch()
                        != payload.operation_address.operation().operation_epoch
                    || selection.coordinate().operation_id() != &event.operation_id
                    || selection.coordinate().sequence() != event.sequence
                    || request.actor_reference() != &event.actor
                    || request.request_digest()? != payload.request_fingerprint
                    || !event.artifacts.is_empty()
                    || event.subjects
                        != [keelume_model::ObjectRef::PlanRevision {
                            plan_id: target.plan_id,
                            revision: target.revision,
                        }]
                    || before
                        .iter()
                        .find(|row| row.owner == CurrentOwner::Planning)
                        .map(|row| &row.root)
                        != Some(request.expected_planning_root().as_digest())
                {
                    return Err(invalid(
                        "selection committed conclusion differs from actual event identity/cut",
                    ));
                }
                require_decision_observation(event, &selection.observation)?;
                selection.receipt = Some(EventReceipt::from(event));
                CurrentDecisionDeltaV2::Selection {
                    selection,
                    resolved_grant: decode_grant(&resolved_grant)?,
                }
            }
        };
        Ok((payload, delta))
    }

    /// One continuation for base+tail, postcommit, cold restart and recovery.
    /// No historical grant expiry, Review admission or human policy is rerun.
    pub fn committed_decision_dependency(
        &self,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
    ) -> Result<ArtifactRef, PlanningError> {
        let (_, delta) = self.decode_decision_delta(event, payload)?;
        match delta {
            CurrentDecisionDeltaV2::Approval { metadata, .. } => Ok(metadata.artifact),
            CurrentDecisionDeltaV2::Selection { selection, .. } => {
                self.approval_dependency(selection.selected_plan()).cloned()
            }
        }
    }

    pub fn apply_committed_decision(
        &self,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
        source_artifact: Arc<PublishedArtifact>,
    ) -> Result<Self, PlanningError> {
        let (payload, delta) = self.decode_decision_delta(event, payload)?;
        let BeforeRoots::Initialized(before) = &payload.before_roots else {
            unreachable!()
        };
        if before
            .iter()
            .find(|row| row.owner == CurrentOwner::Planning)
            .map(|row| &row.root)
            != Some(self.root.as_digest())
        {
            return Err(invalid(
                "committed decision does not continue the exact Planning root",
            ));
        }
        let (next, route, target, candidate_root, artifact, occurrence_root) = match delta {
            CurrentDecisionDeltaV2::Approval {
                metadata,
                participant_basis_root,
                resolved_grant,
                observed_revocations,
                ..
            } => {
                let frozen = self
                    .record(&metadata.frozen_ref)
                    .ok_or_else(|| invalid("approval Frozen source is absent"))?;
                if frozen.participant_basis().root() != &participant_basis_root {
                    return Err(invalid(
                        "approval committed participation differs from its actual Frozen source",
                    ));
                }
                let approved = restore_approved(
                    &self.project,
                    &self.generation_id,
                    event.sequence,
                    metadata,
                    frozen.participant_basis().clone(),
                    source_artifact,
                )?;
                let target = approved.reference();
                let candidate_root = approved.candidate_content_root().clone();
                let artifact = Some(approved.artifact_reference().clone());
                let next =
                    self.stage_approval(approved, resolved_grant.as_ref(), &observed_revocations)?;
                (
                    next,
                    super::PlanDecisionRouteV1::PlanApprove,
                    target,
                    candidate_root,
                    artifact,
                    None,
                )
            }
            CurrentDecisionDeltaV2::Selection {
                selection,
                resolved_grant,
            } => {
                let target = self.resolve_approved(selection.selected_plan(), source_artifact)?;
                let reference = target.reference();
                let candidate_root = target.candidate_content_root().clone();
                let occurrence_root = Some(selection.occurrence_root().clone());
                let next = self.stage_selection(selection, &target, resolved_grant.as_ref())?;
                (
                    next,
                    super::PlanDecisionRouteV1::PlanSelect,
                    reference,
                    candidate_root,
                    None,
                    occurrence_root,
                )
            }
        };
        let expected = decision_first_result(
            &self.generation_id,
            &self.project.id,
            payload.operation_address.operation().operation_epoch,
            &event.operation_id,
            route,
            &target,
            &payload.request_fingerprint,
            &candidate_root,
            artifact.as_ref(),
            occurrence_root.as_ref(),
            next.root.as_digest(),
        )?;
        if payload
            .after_roots
            .iter()
            .find(|row| row.owner == CurrentOwner::Planning)
            .map(|row| &row.root)
            != Some(next.root.as_digest())
            || payload.first_result != expected
        {
            return Err(invalid(
                "committed Plan decision result/root differs from its reduced delta",
            ));
        }
        Ok(next)
    }

    pub fn lookup_decision(
        &self,
        request: &super::PlanDecisionRequestV1,
        event: Option<(&StoredEvent, &CurrentEventPayload)>,
    ) -> Result<Option<(keelume_model::canonical::CanonicalPayload, EventReceipt)>, PlanningError>
    {
        if request.generation_id() != &self.generation_id
            || request.project_id() != &self.project.id
        {
            return Err(PlanningError::new(
                PlanningErrorCode::GenerationMismatch,
                "decision original belongs to another generation/Project",
            ));
        }
        let Some((event, payload)) = event else {
            return Ok(None);
        };
        payload.validate().map_err(invalid)?;
        require_public_planning_event(&payload, event)?;
        let BeforeRoots::Initialized(_) = &payload.before_roots else {
            return Err(invalid("Plan decision original cannot be genesis"));
        };
        if payload.operation_address != OperationAddress::Public(request.operation_key())
            || event.operation_id != *request.operation_id()
            || payload.request_fingerprint != request.request_digest()?
        {
            return Err(PlanningError::new(
                PlanningErrorCode::OperationConflict,
                "operation belongs to another complete original decision",
            ));
        }
        let (payload, delta) = self.decode_decision_delta(event, payload)?;
        let BeforeRoots::Initialized(before) = &payload.before_roots else {
            unreachable!()
        };
        if before
            .iter()
            .find(|row| row.owner == CurrentOwner::Planning)
            .map(|row| &row.root)
            != Some(request.expected_planning_root().as_digest())
            || event.actor != *request.actor_reference()
        {
            return Err(invalid(
                "decision original does not bind its admitted before cut/courier",
            ));
        }
        let (candidate_root, artifact, occurrence_root) = match (request, delta) {
            (
                super::PlanDecisionRequestV1::Approval(request),
                CurrentDecisionDeltaV2::Approval {
                    metadata,
                    observed_revocations,
                    ..
                },
            ) => {
                if metadata.frozen_ref != request.frozen_ref
                    || metadata.approval_basis != request.approval_basis
                    || metadata.workspace_binding_digest
                        != request.envelope.workspace_binding_digest
                    || metadata.decision != request.decision
                    || metadata.commitment_dispositions != request.commitment_dispositions
                    || observed_revocations != request.envelope.observed_revocations
                    || metadata.candidate_content_root != request.candidate_content_root()?
                    || metadata.decision_subject_root
                        != super::PlanDecisionRequestV1::Approval(request.clone())
                            .decision_subject_root()?
                {
                    return Err(invalid(
                        "approval compact conclusion differs from complete original request",
                    ));
                }
                (
                    metadata.candidate_content_root,
                    Some(metadata.artifact),
                    None,
                )
            }
            (
                super::PlanDecisionRequestV1::Selection(request),
                CurrentDecisionDeltaV2::Selection { selection, .. },
            ) if request == &selection.request => (
                request.approved_candidate_root.clone(),
                None,
                Some(selection.occurrence_root),
            ),
            _ => return Err(invalid("decision compact route/original differs")),
        };
        let after = payload
            .after_roots
            .iter()
            .find(|row| row.owner == CurrentOwner::Planning)
            .ok_or_else(|| invalid("decision Planning after root is absent"))?;
        let expected = decision_first_result(
            &self.generation_id,
            &self.project.id,
            request.operation_epoch(),
            request.operation_id(),
            request.route(),
            &request.target(),
            &request.request_digest()?,
            &candidate_root,
            artifact.as_ref(),
            occurrence_root.as_ref(),
            &after.root,
        )?;
        if expected != payload.first_result {
            return Err(invalid("decision original first result differs"));
        }
        Ok(Some((
            payload.first_result.clone(),
            EventReceipt::from(event),
        )))
    }

    /// The live current consumer needs no historical event acquisition.
    pub fn retained_selection_receipt(&self) -> Result<EventReceipt, PlanningError> {
        let selection = self
            .selection
            .as_ref()
            .ok_or_else(|| invalid("Planning has no selected occurrence"))?;
        let approval = self
            .approved(selection.selected_plan())
            .ok_or_else(|| invalid("selected direct approval is absent"))?;
        if selection.request.envelope.project_id != self.project.id
            || approval.coordinate().sequence() >= selection.coordinate().sequence()
            || approval.candidate_content_root() != &selection.request.approved_candidate_root
        {
            return Err(invalid(
                "retained selection does not bind its prior direct approval",
            ));
        }
        checked_selection_receipt(
            selection,
            &self.generation_id,
            selection.coordinate().sequence(),
        )
        .cloned()
    }

    /// Optional historical comparison, never a fallback for missing current facts.
    pub fn selection_receipt(
        &self,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
    ) -> Result<EventReceipt, PlanningError> {
        let retained = self.retained_selection_receipt()?;
        if EventReceipt::from(event) != retained {
            return Err(invalid(
                "located event differs from the retained selection receipt",
            ));
        }
        let selection = self.selection.as_ref().expect("checked retained selection");
        let (_, actual) = self
            .lookup_decision(
                &super::PlanDecisionRequestV1::Selection(selection.request.clone()),
                Some((event, payload)),
            )?
            .ok_or_else(|| invalid("located current selection original is absent"))?;
        if actual != retained {
            return Err(invalid(
                "located selection original differs from retained receipt",
            ));
        }
        Ok(retained)
    }
}

fn require_decision_observation(
    event: &StoredEvent,
    observation: &super::PlanAdmissionObservationV1,
) -> Result<(), PlanningError> {
    if observation.prefix_sequence().checked_add(1) != Some(event.sequence)
        || event.previous_digest.as_ref() != Some(observation.prefix_event_digest())
    {
        return Err(invalid(
            "decision observation does not identify the actual event predecessor",
        ));
    }
    Ok(())
}

impl PlanningCurrentV2 {
    pub fn head_approval_dependency(&self, plan_id: &PlanId) -> Option<(PlanRef, &ArtifactRef)> {
        let reference = self.head_reference(plan_id)?;
        let approved = self.approved(&reference)?;
        Some((reference, approved.artifact_reference()))
    }

    pub fn review_correspondence_dependencies(
        &self,
        origin: &PlanningCurrentOriginV2,
    ) -> Result<Vec<(PlanRef, ArtifactRef)>, PlanningError> {
        if self.review_origin(&origin.reference(), origin.current_binding())? != *origin {
            return Err(invalid(
                "correspondence read origin differs from this current Planning cut",
            ));
        }
        let mut required = Vec::new();
        for declaration in origin
            .record()
            .commitment_correspondence()
            .unwrap_or_default()
        {
            let reference = &declaration.baseline_approved;
            let approved = self
                .approved(reference)
                .ok_or_else(|| invalid("saved correspondence baseline approval is absent"))?;
            if approved.candidate_content_root() != &declaration.baseline_candidate_root {
                return Err(invalid("saved correspondence baseline root differs"));
            }
            if !required.iter().any(|(saved, _)| saved == reference) {
                required.push((reference.clone(), approved.artifact_reference().clone()));
            }
        }
        Ok(required)
    }

    pub fn review_correspondence_projection(
        &self,
        origin: &PlanningCurrentOriginV2,
        sources: &[CurrentApprovedPlanV2],
    ) -> Result<Value, PlanningError> {
        let required = self.review_correspondence_dependencies(origin)?;
        if sources.len() != required.len() {
            return Err(invalid(
                "review correspondence requires exactly its named Approved sources",
            ));
        }
        if required.is_empty() {
            let source_bundle =
                crate::planning::coverage::PlanCommitmentSourceBundleV2::from_endpoints(&[])
                    .map_err(invalid)?;
            return Ok(json!({"source_bundle":source_bundle,"rows":[]}));
        }
        for (reference, _) in &required {
            let matches = sources
                .iter()
                .filter(|row| row.reference() == *reference)
                .collect::<Vec<_>>();
            let [source] = matches.as_slice() else {
                return Err(invalid(
                    "review correspondence source is absent or duplicated",
                ));
            };
            self.require_approved_source(Some(reference), Some(*source))?;
        }
        let after_computation = origin.record().computation(&self.project)?;
        let after_sources = after_computation.endpoint().map_err(invalid)?;
        let resolved = origin
            .record()
            .commitment_correspondence()
            .unwrap_or_default()
            .iter()
            .map(|declaration| {
                let baseline = sources
                    .iter()
                    .find(|row| row.reference() == declaration.baseline_approved)
                    .ok_or_else(|| invalid("saved correspondence source is absent"))?;
                Ok((
                    declaration,
                    baseline,
                    baseline.computation()?.endpoint().map_err(invalid)?,
                ))
            })
            .collect::<Result<Vec<_>, PlanningError>>()?;
        let mut endpoints = vec![after_sources];
        endpoints.extend(resolved.iter().map(|(_, _, before)| *before));
        let source_bundle =
            crate::planning::coverage::PlanCommitmentSourceBundleV2::from_endpoints(&endpoints)
                .map_err(invalid)?;
        let rows = resolved
            .iter()
            .map(|(declaration, baseline, before_sources)| {
                json!({"declaration":declaration,"baseline":baseline.as_json(),
                "before_sources":before_sources,"after_sources":after_sources})
            })
            .collect::<Vec<_>>();
        Ok(json!({"source_bundle":source_bundle,"rows":rows}))
    }

    fn candidate_source_references(
        &self,
        request: &super::PlanCandidateRequestV1,
    ) -> Result<Vec<PlanRef>, PlanningError> {
        let mut references = Vec::new();
        if let Some((reference, _)) = self.head_approval_dependency(&request.candidate().id) {
            references.push(reference);
        }
        let latest = self
            .latest_approved(&request.candidate().id)
            .map(CurrentApprovedPlanV2::reference);
        let selected = self
            .selection
            .as_ref()
            .map(CurrentPlanSelectionV2::selected_plan);
        for declaration in request.commitment_correspondence().unwrap_or_default() {
            if latest.as_ref() != Some(&declaration.baseline_approved)
                && selected != Some(&declaration.baseline_approved)
            {
                return Err(invalid(
                    "correspondence must name the actual latest prior Approved or selected Plan",
                ));
            }
            let baseline = self
                .approved(&declaration.baseline_approved)
                .ok_or_else(|| {
                    invalid("correspondence baseline is not a genuine direct approval")
                })?;
            if baseline.candidate_content_root() != &declaration.baseline_candidate_root {
                return Err(invalid(
                    "correspondence baseline root differs from actual approval",
                ));
            }
            if !references.contains(&declaration.baseline_approved) {
                references.push(declaration.baseline_approved.clone());
            }
        }
        Ok(references)
    }

    pub fn candidate_source_dependencies(
        &self,
        request: &super::PlanCandidateRequestV1,
    ) -> Result<Vec<(PlanRef, ArtifactRef)>, PlanningError> {
        self.candidate_source_references(request)?
            .into_iter()
            .map(|reference| {
                let artifact = self.approval_dependency(&reference)?.clone();
                Ok((reference, artifact))
            })
            .collect()
    }

    fn validate_candidate_sources(
        &self,
        request: &super::PlanCandidateRequestV1,
        sources: &[CurrentApprovedPlanV2],
    ) -> Result<(), PlanningError> {
        let required = self.candidate_source_references(request)?;
        if sources.len() != required.len() {
            return Err(invalid(
                "candidate must acquire exactly its necessary named Approved sources",
            ));
        }
        for reference in &required {
            let matches = sources
                .iter()
                .filter(|row| row.reference() == *reference)
                .collect::<Vec<_>>();
            let [source] = matches.as_slice() else {
                return Err(invalid(
                    "necessary Approved source is missing or duplicated",
                ));
            };
            self.require_approved_source(Some(reference), Some(source))?;
        }
        let declarations = request.commitment_correspondence().unwrap_or_default();
        if declarations.is_empty() {
            return Ok(());
        }
        let after_sources = crate::CoverageCompiler::commitment_sources(crate::CoverageInputV1 {
            project: self.project.clone(),
            candidate: request.candidate().clone(),
        })
        .map_err(invalid)?;
        for declaration in declarations {
            let source = sources
                .iter()
                .find(|row| row.reference() == declaration.baseline_approved)
                .ok_or_else(|| invalid("necessary correspondence baseline body is absent"))?;
            let before_sources = source.computation()?.endpoint().map_err(invalid)?;
            super::origin::validate_correspondence_members(
                declaration,
                before_sources,
                &after_sources,
            )?;
        }
        Ok(())
    }
}

impl StagedCurrentPlanDecisionV2 {
    pub fn completed(
        &self,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
    ) -> Result<(PlanningCurrentV2, EventReceipt), PlanningError> {
        let actual = self.previous.apply_committed_decision(
            event,
            payload,
            Arc::clone(&self.source_artifact),
        )?;
        let mut expected = self.next.clone();
        if matches!(&self.request, super::PlanDecisionRequestV1::Selection(_)) {
            expected
                .selection
                .as_mut()
                .expect("staged selection")
                .receipt = Some(EventReceipt::from(event));
        }
        if actual != expected {
            return Err(invalid(
                "actual committed decision state differs from staged result",
            ));
        }
        Ok((actual, EventReceipt::from(event)))
    }
}

/// Only Review can issue this after checking actual current coverage/readiness.
/// A caller boolean, serialized root, or prior candidate's qualification cannot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlanningCurrentApprovalAuthorizationV2 {
    request_fingerprint: Sha256Digest,
    planning_root: PlanningStateRoot,
    frozen_coordinate: PlanningCurrentCoordinateV2,
    review_root: Sha256Digest,
    review_result_roots: Vec<Sha256Digest>,
}

impl PlanningCurrentApprovalAuthorizationV2 {
    pub(crate) fn from_current_review(
        subject: &CheckedCurrentPlanApprovalV2,
        coverage: &Sha256Digest,
        review: &Sha256Digest,
        findings: &Sha256Digest,
        mut result_roots: Vec<Sha256Digest>,
    ) -> Result<Self, PlanningError> {
        let basis = subject.basis();
        if basis.review_coverage_root() != coverage
            || basis.expected_review_state_root() != review
            || basis.finding_batch_root() != findings
            || result_roots.is_empty()
        {
            return Err(invalid(
                "approval qualification differs from the actual ready Review cut",
            ));
        }
        result_roots.sort();
        result_roots.dedup();
        Ok(Self {
            request_fingerprint: subject.request_digest()?,
            planning_root: subject.origin().planning_root().clone(),
            frozen_coordinate: subject.origin().source_coordinate().clone(),
            review_root: review.clone(),
            review_result_roots: result_roots,
        })
    }
}

impl PlanningCurrentV2 {
    pub fn approval_preparation(
        &self,
        frozen: &PlanRef,
        workspace_binding_digest: &Sha256Digest,
        baseline: Option<&CurrentApprovedPlanV2>,
    ) -> Result<CurrentPlanApprovalPreparationV2, PlanningError> {
        let origin = self.review_origin(frozen, workspace_binding_digest)?;
        let previous_approved = self
            .latest_approved(&frozen.plan_id)
            .map(CurrentApprovedPlanV2::reference);
        let baseline = self.require_approved_source(previous_approved.as_ref(), baseline)?;
        let lineage_root = codec::declared_digest(&json!({
            "domain": "keelume/current/plan-approval-lineage/v2",
            "project_id": self.project.id, "generation_id": self.generation_id,
            "planning_root": self.root, "frozen_ref": frozen,
            "frozen_coordinate": origin.source_coordinate(),
            "frozen_candidate_root": origin.candidate_root(),
            "participant_basis_root": origin.participant_basis().root(),
            "previous_approved": baseline.map(|row| &row.metadata),
        }))?;
        let after = origin.record().computation(&self.project)?;
        let before = baseline
            .map(|row| row.computation()?.endpoint().map_err(invalid).cloned())
            .transpose()?;
        let delta = super::origin::commitment_delta_from_endpoints(
            &self.project,
            &self.generation_id,
            before,
            after.endpoint().map_err(invalid)?.clone(),
            &lineage_root,
        )?;
        Ok(CurrentPlanApprovalPreparationV2 {
            frozen: origin,
            baseline: baseline.cloned(),
            previous_approved,
            lineage_root,
            delta,
        })
    }

    pub fn approval_subject(
        &self,
        request: &super::PlanApprovalRequestV1,
        workspace: &Sha256Digest,
        baseline: Option<&CurrentApprovedPlanV2>,
    ) -> Result<CheckedCurrentPlanApprovalV2, PlanningError> {
        let full = super::PlanDecisionRequestV1::Approval(request.clone());
        self.require_decision_envelope(&full, workspace)?;
        let preparation = self.approval_preparation(&request.frozen_ref, workspace, baseline)?;
        let origin = preparation.frozen();
        let mut promoted = origin.candidate().clone();
        promoted.revision = keelume_model::Revision::new(
            promoted
                .revision
                .get()
                .checked_add(1)
                .ok_or_else(|| invalid("approval revision overflow"))?,
        )
        .map_err(invalid)?;
        promoted.state = DeclarationState::Approved;
        if request.candidate != promoted
            || request.markdown_body != origin.markdown_body()
            || &request.approval_basis.frozen_candidate_root != origin.candidate_root()
            || &request.approval_basis.participant_basis_root != origin.participant_basis().root()
            || request.approval_basis.previous_approved != preparation.previous_approved
            || request.approval_basis.lineage_root != preparation.lineage_root
            || request.approval_basis.commitment_delta_root != preparation.delta.root
        {
            return Err(invalid(
                "approval must preserve the exact current Frozen and bind its actual Approved comparison",
            ));
        }
        let baseline_ref = preparation
            .baseline
            .as_ref()
            .map(CurrentApprovedPlanV2::reference);
        let baseline_facts = baseline_ref.as_ref().zip(
            preparation
                .baseline
                .as_ref()
                .map(CurrentApprovedPlanV2::candidate_content_root),
        );
        reducer::validate_commitment_dispositions(
            &full,
            &preparation.delta,
            baseline_facts,
            origin.record().commitment_correspondence(),
        )?;
        Ok(CheckedCurrentPlanApprovalV2 {
            request: request.clone(),
            preparation,
        })
    }

    pub fn selection_preparation(
        &self,
        target: &CurrentApprovedPlanV2,
    ) -> Result<super::PlanSelectionPreparationV1, PlanningError> {
        let reference = target.reference();
        self.require_approved_source(Some(&reference), Some(target))?;
        let previous_selection = self
            .selection
            .as_ref()
            .map(|row| row.selected_plan().clone());
        if previous_selection.as_ref() == Some(&reference) {
            return Err(invalid(
                "selection must change the actual selected Plan occurrence",
            ));
        }
        let previous = previous_selection
            .as_ref()
            .map(|reference| {
                self.approved(reference)
                    .ok_or_else(|| invalid("current selected approval is absent"))
            })
            .transpose()?;
        let before = previous
            .map(|row| row.computation()?.endpoint().map_err(invalid).cloned())
            .transpose()?;
        let selection_lineage_root = codec::declared_digest(&json!({
            "domain": "keelume/current/plan-selection-lineage/v2",
            "project_id": self.project.id, "generation_id": self.generation_id,
            "planning_root": self.root,
            "previous_occurrence_root": self.selection.as_ref().map(CurrentPlanSelectionV2::occurrence_root),
            "previous_approval": previous.map(|row| &row.metadata), "target_approval": target.metadata,
        }))?;
        let delta = super::origin::commitment_delta_from_endpoints(
            &self.project,
            &self.generation_id,
            before,
            target.computation()?.endpoint().map_err(invalid)?.clone(),
            &selection_lineage_root,
        )?;
        let reusable_approval_dispositions = if previous_selection
            == target.metadata.approval_basis.previous_approved
            && commitment_sources_root(&delta.before_sources)?
                == target.metadata.before_commitments_root
            && commitment_sources_root(&delta.after_sources)?
                == target.metadata.after_commitments_root
        {
            Some(super::PlanApprovalDispositionSourceV1 {
                operation_epoch: target.coordinate().operation_epoch(),
                operation_id: target.coordinate().operation_id().clone(),
                request_digest: target.request_fingerprint().clone(),
            })
        } else {
            None
        };
        Ok(super::PlanSelectionPreparationV1 {
            previous_selection,
            selected_plan: reference,
            approved_candidate_root: target.candidate_content_root().clone(),
            selection_lineage_root,
            delta,
            reusable_approval_dispositions,
        })
    }

    fn check_selection(
        &self,
        request: &super::PlanSelectionRequestV1,
        workspace: &Sha256Digest,
        target: &CurrentApprovedPlanV2,
    ) -> Result<super::PlanSelectionPreparationV1, PlanningError> {
        let full = super::PlanDecisionRequestV1::Selection(request.clone());
        self.require_decision_envelope(&full, workspace)?;
        let prepared = self.selection_preparation(target)?;
        if request.selected_plan != prepared.selected_plan
            || request.previous_selection != prepared.previous_selection
            || request.approved_candidate_root != prepared.approved_candidate_root
            || request.selection_lineage_root != prepared.selection_lineage_root
            || request.commitment_delta_root != prepared.delta.root
        {
            return Err(invalid(
                "selection differs from the actual selected-to-target comparison",
            ));
        }
        if let Some(source) = &request.approved_disposition_source {
            if prepared.reusable_approval_dispositions.as_ref() != Some(source)
                || !request.commitment_dispositions.is_empty()
            {
                return Err(invalid(
                    "approval dispositions are not reusable for these exact endpoints",
                ));
            }
            // The admitted original's complete disposition policy is already
            // committed. Reuse checks exact source and endpoints, not today's
            // expiry/revocations of that historical approval authority.
        } else {
            let baseline = prepared
                .previous_selection
                .as_ref()
                .map(|reference| {
                    self.approved(reference)
                        .map(|approved| (reference, approved.candidate_content_root()))
                        .ok_or_else(|| invalid("selection baseline approval is absent"))
                })
                .transpose()?;
            reducer::validate_commitment_dispositions(
                &full,
                &prepared.delta,
                baseline,
                target.metadata.reviewed_correspondence.as_deref(),
            )?;
        }
        Ok(prepared)
    }

    fn require_decision_envelope(
        &self,
        request: &super::PlanDecisionRequestV1,
        workspace: &Sha256Digest,
    ) -> Result<(), PlanningError> {
        if request.generation_id() != &self.generation_id
            || request.project_id() != &self.project.id
        {
            return Err(PlanningError::new(
                PlanningErrorCode::GenerationMismatch,
                "decision Project/generation differs",
            ));
        }
        if request.expected_planning_root() != &self.root {
            return Err(PlanningError::new(
                PlanningErrorCode::StalePlanningRoot,
                "decision expected Planning root is stale",
            ));
        }
        if request.workspace_binding_digest() != workspace {
            return Err(PlanningError::new(
                PlanningErrorCode::AuthorizationWorkspaceMismatch,
                "decision workspace binding differs",
            ));
        }
        Ok(())
    }

    fn require_missing_decision(
        &self,
        request: &super::PlanDecisionRequestV1,
        observation: &super::PlanAdmissionObservationV1,
    ) -> Result<PlanningCurrentCoordinateV2, PlanningError> {
        let cut = observation.prefix_sequence();
        let coordinates = self.retained_coordinates();
        if cut == 0
            || coordinates.into_iter().any(|coordinate| {
                coordinate.sequence() > cut
                    || (coordinate.operation_epoch() == request.operation_epoch()
                        && coordinate.operation_id() == request.operation_id())
            })
        {
            return Err(PlanningError::new(
                PlanningErrorCode::OperationConflict,
                "invalid decision cut or operation already retained; resolve the exact original first",
            ));
        }
        Ok(PlanningCurrentCoordinateV2 {
            operation_id: request.operation_id().clone(),
            operation_epoch: request.operation_epoch(),
            sequence: cut
                .checked_add(1)
                .ok_or_else(|| invalid("decision sequence overflow"))?,
        })
    }
}

impl PlanningCurrentV2 {
    /// A saved candidate original is deliberately not an Approved WorkPackage context.
    pub fn qualification_candidate_original<'a>(
        &'a self,
        reference: &PlanRef,
        sources: &'a [CurrentApprovedPlanV2],
    ) -> Result<&'a PublishedArtifact, PlanningError> {
        if let Some(current) = self
            .latest(&reference.plan_id)
            .filter(|row| row.reference() == *reference)
        {
            if matches!(
                current.candidate().state,
                DeclarationState::Draft | DeclarationState::Frozen
            ) {
                return Ok(current.artifact());
            }
        }
        let matches = sources
            .iter()
            .filter(|source| source.reference() == *reference)
            .collect::<Vec<_>>();
        let [source] = matches.as_slice() else {
            return Err(invalid(
                "preview requires the exact saved candidate or acquired Approved original",
            ));
        };
        self.require_approved_source(Some(reference), Some(*source))?
            .expect("required original")
            .artifact()
    }

    pub fn commitment_preparation_dependencies(
        &self,
        reference: &PlanRef,
    ) -> Result<Vec<(PlanRef, ArtifactRef)>, PlanningError> {
        let saved = self.latest(&reference.plan_id).is_some_and(|row| {
            row.reference() == *reference
                && matches!(
                    row.candidate().state,
                    DeclarationState::Draft | DeclarationState::Frozen
                )
        });
        if !saved && self.approved(reference).is_none() {
            return Err(invalid(
                "preparation requires a saved Draft/Frozen or an actual Approved candidate",
            ));
        }
        let mut references = self
            .latest_approved(&reference.plan_id)
            .map(CurrentApprovedPlanV2::reference)
            .into_iter()
            .collect::<Vec<_>>();
        if let Some(selected) = self
            .selection
            .as_ref()
            .map(CurrentPlanSelectionV2::selected_plan)
        {
            if !references.contains(selected) {
                references.push(selected.clone());
            }
        }
        if !saved && !references.contains(reference) {
            references.push(reference.clone());
        }
        references
            .into_iter()
            .map(|reference| {
                Ok((
                    reference.clone(),
                    self.approval_dependency(&reference)?.clone(),
                ))
            })
            .collect()
    }

    pub fn commitment_source_preparation(
        &self,
        reference: &PlanRef,
        sources: &[CurrentApprovedPlanV2],
    ) -> Result<CurrentPlanCommitmentPreparationV1, PlanningError> {
        let required = self.commitment_preparation_dependencies(reference)?;
        if sources.len() != required.len() {
            return Err(invalid(
                "commitment preparation requires exactly the named direct Approved sources",
            ));
        }
        let original = self.qualification_candidate_original(reference, sources)?;
        let keelume_model::declaration::DeclarationPayload::Plan(candidate) = &original.payload
        else {
            return Err(invalid("preview original is not a Plan"));
        };
        let resolved = required
            .iter()
            .map(|(reference, _)| {
                let matches = sources
                    .iter()
                    .filter(|row| row.reference() == *reference)
                    .collect::<Vec<_>>();
                let [source] = matches.as_slice() else {
                    return Err(invalid("necessary Approved source is absent or duplicated"));
                };
                let source = self
                    .require_approved_source(Some(reference), Some(*source))?
                    .expect("required source");
                Ok((source, source.computation()?.endpoint().map_err(invalid)?))
            })
            .collect::<Result<Vec<_>, PlanningError>>()?;
        let computation = match self
            .latest(&reference.plan_id)
            .filter(|row| row.reference() == *reference)
        {
            Some(row) => row.computation(&self.project)?,
            None => Arc::clone(
                resolved
                    .iter()
                    .find(|(source, _)| source.reference() == *reference)
                    .ok_or_else(|| invalid("candidate Approved source is absent"))?
                    .0
                    .computation()?,
            ),
        };
        if computation.project() != &self.project || computation.original() != original {
            return Err(invalid(
                "preparation computation differs from its complete candidate original",
            ));
        }
        let after_sources = computation.endpoint().map_err(invalid)?;
        let mut endpoints = vec![after_sources];
        endpoints.extend(resolved.iter().map(|(_, before)| *before));
        let source_bundle =
            crate::planning::coverage::PlanCommitmentSourceBundleV2::from_endpoints(&endpoints)
                .map_err(invalid)?;
        let baselines = resolved.iter().map(|(source, before_sources)| {
            json!({"approved":source.as_json(),"candidate_root":source.candidate_content_root(),"before_sources":before_sources})
        }).collect::<Vec<_>>();
        let value = json!({"candidate":{"reference":reference,"artifact":original.reference,
                "state":candidate.state,"coordinate":self.record(reference).map(CurrentPlanRecordV2::coordinate),
                "participant_basis":self.record(reference).map(CurrentPlanRecordV2::participant_basis)},
            "candidate_root":original.reference.content_digest,"after_sources":after_sources,
            "prior_approved":self.latest_approved(&reference.plan_id).map(CurrentApprovedPlanV2::reference),
            "selected_plan":self.selection.as_ref().map(CurrentPlanSelectionV2::selected_plan),"baselines":baselines,
            "source_bundle":source_bundle});
        Ok(CurrentPlanCommitmentPreparationV1 {
            computation,
            value,
            planning_root: self.root.clone(),
            generation_id: self.generation_id.clone(),
        })
    }
}

/// One checked current preparation. Its private computation is not wire data
/// or approval; it is consumed only with the Planning basis that produced it.
pub struct CurrentPlanCommitmentPreparationV1 {
    computation: Arc<CheckedPlanComputationV1>,
    value: Value,
    planning_root: PlanningStateRoot,
    generation_id: GenerationId,
}
impl CurrentPlanCommitmentPreparationV1 {
    pub fn as_json(&self) -> Result<Value, PlanningError> {
        Ok(self.value.clone())
    }
    pub fn candidate_original(&self) -> &PublishedArtifact {
        self.computation.original()
    }
    pub(crate) fn checked_candidate(
        &self,
        planning: &PlanningCurrentV2,
    ) -> Result<&Arc<CheckedPlanComputationV1>, PlanningError> {
        if self.planning_root != planning.root
            || self.generation_id != planning.generation_id
            || self.computation.project() != &planning.project
        {
            return Err(invalid(
                "preparation belongs to another current Planning basis",
            ));
        }
        Ok(&self.computation)
    }
}

#[cfg(test)]
fn current_selection_content_observation()
-> (PlanningCurrentV2, CurrentPlanSelectionV2, StoredEvent) {
    // Owner-local content observation only: these declared values and event
    // bytes are synthetic, not Store membership, human approval or lifecycle proof.
    let digest = |digit: char| {
        Sha256Digest::new(format!("sha256:{}", digit.to_string().repeat(64))).unwrap()
    };
    let project = Project {
        schema_version: keelume_model::ModelSchemaVersion::V1,
        id: keelume_model::ProjectId::new("P").unwrap(),
        name: keelume_model::ValidatedText::new("Synthetic").unwrap(),
    };
    let generation = GenerationId::new(digest('a').as_str()).unwrap();
    let mut state = PlanningCurrentV2::empty(project, generation.clone()).unwrap();
    let reference = PlanRef {
        plan_id: PlanId::new("PLAN").unwrap(),
        revision: keelume_model::Revision::new(3).unwrap(),
    };
    let mut request = json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"generation_id":generation,
        "project_id":state.project.id,"operation_epoch":2,"operation_id":digest('e'),
        "route":"plan_select","actor_reference":"synthetic-decision-maker",
        "confirmation":{"actor_reference":"synthetic-decision-maker","statement":"Synthetic content observation"},
        "expected_planning_root":state.root,"workspace_binding_digest":digest('1'),
        "observed_revocations":[],"previous_selection":null,"selected_plan":reference,
        "approved_candidate_root":digest('c'),"selection_lineage_root":digest('2'),
        "commitment_delta_root":digest('3'),"approved_disposition_source":null,"commitment_dispositions":[],
        "decision":{"authority":"human","transport":"direct","original":{
            "decision_id":digest('4'),"actor_reference":"synthetic-decision-maker","subject_root":digest('0'),
            "statement":"Synthetic declaration, not actual approval","source_reference":"synthetic-only",
            "original_text":"Synthetic direct content test","permitted_couriers":null}},
    });
    let decision = codec::declared_plan_decision(&request["decision"]).unwrap();
    let basis =
        DeclaredParticipantBasisV1::extend(generation.clone(), None, digest('c'), Vec::new())
            .unwrap();
    let approval = CurrentApprovedPlanV2 {
        artifact: None,
        computation: None,
        participant_basis: basis.clone(),
        metadata: CurrentApprovalMetadataV2 {
            artifact: ArtifactRef {
                protocol: keelume_model::NG_PROTOCOL.into(),
                generation_id: generation.clone(),
                path: ".keelume/plans/PLAN/revisions/3.md".into(),
                raw_digest: digest('5'),
                content_digest: digest('6'),
                semantic_digest: digest('7'),
            },
            coordinate: PlanningCurrentCoordinateV2 {
                operation_epoch: keelume_model::OperationEpoch::new(1).unwrap(),
                operation_id: digest('b'),
                sequence: 3,
            },
            actor_reference: DeclaredRef::new("synthetic-decision-maker").unwrap(),
            workspace_binding_digest: digest('1'),
            request_fingerprint: digest('8'),
            frozen_ref: PlanRef {
                plan_id: reference.plan_id.clone(),
                revision: keelume_model::Revision::new(2).unwrap(),
            },
            candidate_content_root: digest('c'),
            approval_basis: super::PlanApprovalBasisV1 {
                frozen_candidate_root: digest('c'),
                participant_basis_root: basis.root().clone(),
                review_coverage_root: digest('1'),
                expected_review_state_root: digest('2'),
                finding_batch_root: digest('3'),
                previous_approved: None,
                lineage_root: digest('4'),
                commitment_delta_root: digest('5'),
            },
            decision,
            decision_subject_root: digest('0'),
            commitment_dispositions: Vec::new(),
            before_commitments_root: digest('1'),
            after_commitments_root: digest('2'),
            reviewed_correspondence: None,
            review_result_roots: vec![digest('3')],
            observed_at_unix_ms: 10,
        },
    };
    state
        .approvals
        .insert(reference.plan_id.clone(), vec![Arc::new(approval)]);
    state.root = current_root(
        &state.project,
        &generation,
        &state.plans,
        &state.approvals,
        &None,
        &state.decision_authority,
        &state.issues,
    )
    .unwrap();
    request["expected_planning_root"] = json!(state.root);
    let full = super::PlanDecisionRequestV1::from_json(&bytes(&request).unwrap()).unwrap();
    request["decision"]["original"]["subject_root"] = json!(full.decision_subject_root().unwrap());
    let full = super::PlanDecisionRequestV1::from_json(&bytes(&request).unwrap()).unwrap();
    let super::PlanDecisionRequestV1::Selection(request) = full.clone() else {
        unreachable!()
    };
    let coordinate = PlanningCurrentCoordinateV2 {
        operation_epoch: full.operation_epoch(),
        operation_id: full.operation_id().clone(),
        sequence: 5,
    };
    let observation = super::PlanAdmissionObservationV1::new(20, 4, digest('d'));
    let occurrence_root =
        selection_occurrence_root(&coordinate, &request, &observation, None).unwrap();
    let selection = CurrentPlanSelectionV2 {
        coordinate,
        request,
        observation,
        previous_occurrence_root: None,
        occurrence_root,
        receipt: None,
    };
    let owners = vec![
        CurrentOwner::Bootstrap,
        CurrentOwner::Planning,
        CurrentOwner::Review,
        CurrentOwner::WorkPackage,
        CurrentOwner::Attempt,
        CurrentOwner::Finding,
        CurrentOwner::Evidence,
        CurrentOwner::Release,
    ];
    let roots = owners
        .iter()
        .map(|owner| keelume_model::current::OwnerRoot {
            owner: *owner,
            root: if *owner == CurrentOwner::Planning {
                state.root.as_digest().clone()
            } else {
                digest('0')
            },
        })
        .collect::<Vec<_>>();
    let payload = CurrentEventPayload {
        payload_version: 3,
        profile: keelume_model::current::profile::CurrentProfile {
            state_format: 3,
            enabled_owners: owners,
        },
        operation_address: OperationAddress::Public(full.operation_key()),
        route: keelume_model::ValidatedText::new("plan_select").unwrap(),
        request_fingerprint: full.request_digest().unwrap(),
        before_roots: BeforeRoots::Initialized(roots.clone()),
        after_roots: roots,
        deltas: vec![
            OwnerDelta {
                owner: CurrentOwner::Planning,
                delta_version: PlanningCurrentV2::SUPPORTED_CURRENT_VERSION,
                payload: codec::declared_payload(
                    &json!({"kind":"selection","selection":selection,"resolved_grant":null}),
                )
                .unwrap(),
            },
            OwnerDelta {
                owner: CurrentOwner::WorkPackage,
                delta_version: 3,
                payload: codec::declared_payload(&json!({})).unwrap(),
            },
        ],
        first_result: codec::declared_payload(&json!({})).unwrap(),
    };
    let event = StoredEvent {
        schema_version: 1,
        protocol: keelume_model::NG_PROTOCOL.into(),
        generation_id: generation,
        sequence: 5,
        previous_digest: Some(digest('d')),
        operation_id: full.operation_id().clone(),
        draft_digest: digest('8'),
        actor: full.actor_reference().clone(),
        action: keelume_model::ValidatedText::new(decision_action(full.route())).unwrap(),
        subjects: vec![keelume_model::ObjectRef::PlanRevision {
            plan_id: reference.plan_id,
            revision: reference.revision,
        }],
        artifacts: Vec::new(),
        payload: payload.to_payload().unwrap(),
        event_digest: digest('9'),
    };
    (state, selection, event)
}

#[test]
fn current_selection_receipt_is_retained_without_semantic_digest_cycle() {
    let (mut state, staged, event) = current_selection_content_observation();
    let payload = CurrentEventPayload::from_payload(&event.payload).unwrap();
    let (
        _,
        CurrentDecisionDeltaV2::Selection {
            selection: committed,
            ..
        },
    ) = state.decode_decision_delta(&event, &payload).unwrap()
    else {
        panic!("selection delta")
    };
    assert_eq!(
        committed.receipt.as_ref(),
        Some(&EventReceipt::from(&event))
    );
    let root = |selection| {
        current_root(
            &state.project,
            &state.generation_id,
            &state.plans,
            &state.approvals,
            &Some(selection),
            &state.decision_authority,
            &state.issues,
        )
        .unwrap()
    };
    assert_eq!(root(staged.clone()), root(committed.clone()));
    state.selection = Some(staged);
    assert!(state.owner_state().is_err());
    state.root = root(committed.clone());
    state.selection = Some(committed.clone());
    assert_eq!(
        state.retained_selection_receipt().unwrap(),
        EventReceipt::from(&event)
    );
    let owner = state.owner_state().unwrap();
    let restore = |value| -> Result<CurrentPlanSelectionV2, PlanningError> {
        let restored = restore_selection(
            &state.project,
            &state.generation_id,
            7,
            value,
            &state.approvals,
        )?
        .unwrap();
        checked_selection_receipt(&restored, &state.generation_id, 7)?;
        Ok(restored)
    };
    assert_eq!(
        restore(owner.payload.as_value()["selection"].clone()).unwrap(),
        committed
    );
    for variant in 0..7 {
        let mut changed = json!(committed);
        match variant {
            0 => {
                changed.as_object_mut().unwrap().remove("receipt");
            }
            1 => changed["receipt"] = Value::Null,
            2 => changed["receipt"]["sequence"] = json!(6),
            3 => changed["receipt"]["operation_id"] = json!(event.draft_digest),
            4 => changed["receipt"]["generation_id"] = json!(event.draft_digest),
            5 => changed["coordinate"]["operation_epoch"] = json!(3),
            6 => changed["receipt"]["extra"] = json!(true),
            _ => unreachable!(),
        }
        assert!(
            restore(changed).is_err(),
            "retained receipt damage {variant}"
        );
    }
    // Receipt digest membership is deliberately checked by the outer Store base/content binding.
    let mut changed = json!(committed);
    changed["receipt"]["event_digest"] = json!(event.draft_digest);
    let changed = restore(changed).unwrap();
    assert_eq!(changed.occurrence_root(), committed.occurrence_root());
    assert_ne!(changed.receipt, committed.receipt);
}

#[test]
fn current_planning_selection_rejects_wrong_namespace_epoch_and_profile() {
    let (state, selection, event) = current_selection_content_observation();
    for variant in 0..7 {
        let mut changed = event.clone();
        let mut payload =
            serde_json::to_value(CurrentEventPayload::from_payload(&event.payload).unwrap())
                .unwrap();
        match variant {
            0 => payload["operation_address"]["namespace"] = json!("save_intent"),
            1 => payload["operation_address"]["operation"]["operation_epoch"] = json!(3),
            2 => {
                payload["operation_address"]["operation"]["operation_id"] =
                    json!(event.draft_digest)
            }
            3 => {
                payload["operation_address"]["operation"]["generation_id"] =
                    json!(event.draft_digest)
            }
            4 => payload["profile"]["state_format"] = json!(2),
            5 => payload["deltas"][0]["delta_version"] = json!(3),
            6 => {
                payload["deltas"][0]["payload"]["selection"]["receipt"] =
                    json!(EventReceipt::from(&event))
            }
            _ => unreachable!(),
        }
        changed.payload = codec::declared_payload(&payload).unwrap();
        assert!(
            CurrentEventPayload::from_payload(&changed.payload)
                .map_err(|error| error.to_string())
                .and_then(|payload| {
                    state
                        .decode_decision_delta(&changed, &payload)
                        .map(|_| ())
                        .map_err(|error| error.to_string())
                })
                .is_err(),
            "selection source damage {variant}"
        );
    }
    let full = super::PlanDecisionRequestV1::Selection(selection.request.clone());
    let mut request = json!(full);
    request["operation_epoch"] = json!(3);
    let changed = super::PlanDecisionRequestV1::from_json(&bytes(&request).unwrap()).unwrap();
    assert_ne!(full.operation_key(), changed.operation_key());
    assert_ne!(
        full.request_digest().unwrap(),
        changed.request_digest().unwrap()
    );
    assert_ne!(
        full.decision_subject_root().unwrap(),
        changed.decision_subject_root().unwrap()
    );
    for value in [Value::Null, json!(0), json!("2")] {
        request["operation_epoch"] = value;
        assert!(super::PlanDecisionRequestV1::from_json(&bytes(&request).unwrap()).is_err());
    }
    request.as_object_mut().unwrap().remove("operation_epoch");
    assert!(super::PlanDecisionRequestV1::from_json(&bytes(&request).unwrap()).is_err());
    let basis = state.approvals.values().next().unwrap()[0].participant_basis();
    let mut old = json!(basis);
    old["schema_version"] = json!(1);
    assert!(DeclaredParticipantBasisV1::from_json(&bytes(&old).unwrap()).is_err());
    let mut old = state.owner_state().unwrap();
    old.state_version = 3;
    assert!(PlanningCurrentV2::required_artifacts(&old).is_err());
}

// Same-cut lineage query over Planning-owned admitted approvals. This does not
// select a Plan or authorize a consumer's action.
impl PlanningCurrentV2 {
    pub fn approved_descends(
        &self,
        target: &PlanRef,
        ancestor: &PlanRef,
    ) -> Result<bool, PlanningError> {
        if target.plan_id != ancestor.plan_id {
            return Ok(false);
        }
        let mut current = self
            .approved(target)
            .ok_or_else(|| invalid("Approved lineage target is absent"))?;
        loop {
            if &current.reference() == ancestor {
                return Ok(true);
            }
            let Some(previous) = &current.metadata.approval_basis.previous_approved else {
                return Ok(false);
            };
            let before = self
                .approved(previous)
                .ok_or_else(|| invalid("Approved lineage named predecessor is absent"))?;
            if before.coordinate().sequence() >= current.coordinate().sequence() {
                return Err(invalid("Approved lineage does not precede its successor"));
            }
            current = before;
        }
    }
}

// Issue intake/change and all four consumers share this Planning-owned reducer.
use super::issues::*;
impl PlanningCurrentCoordinateV2 {
    pub(super) fn issue_coordinate(
        operation_epoch: keelume_model::OperationEpoch,
        operation_id: Sha256Digest,
        sequence: u64,
    ) -> Self {
        Self {
            operation_epoch,
            operation_id,
            sequence,
        }
    }
}
#[derive(Clone, Debug)]
pub struct PreparedIssueCurrentV1 {
    previous: PlanningCurrentV2,
    next: PlanningCurrentV2,
    request: IssueRequestV1,
    delta: OwnerDelta,
    first_result: CanonicalPayload,
}
impl PreparedIssueCurrentV1 {
    pub fn next(&self) -> &PlanningCurrentV2 {
        &self.next
    }
    pub fn delta(&self) -> &OwnerDelta {
        &self.delta
    }
    pub fn first_result(&self) -> &CanonicalPayload {
        &self.first_result
    }
    pub fn request(&self) -> &IssueRequestV1 {
        &self.request
    }
    pub fn event_action(&self) -> keelume_model::ValidatedText {
        keelume_model::ValidatedText::new(issue_action(self.request.route()))
            .expect("fixed Issue action")
    }
    pub fn event_subjects(&self) -> Vec<keelume_model::ObjectRef> {
        vec![keelume_model::ObjectRef::Project {
            project_id: self.request.project_id().clone(),
        }]
    }
    pub fn completed(
        &self,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
    ) -> Result<(PlanningCurrentV2, EventReceipt), PlanningError> {
        let next = self.previous.apply_committed_issue(event, payload)?;
        if next != self.next {
            return Err(invalid(
                "committed Issue state differs from prepared candidate",
            ));
        }
        Ok((next, EventReceipt::from(event)))
    }
}
fn issue_action(route: &str) -> &'static str {
    match route {
        "issue_record" => "keelume.issue.recorded.v1",
        "issue_change" => "keelume.issue.changed.v1",
        _ => "invalid",
    }
}
fn issue_first_result(
    occurrence: &IssueOccurrenceV1,
    planning_root: &Sha256Digest,
) -> Result<CanonicalPayload, PlanningError> {
    codec::declared_payload(
        &json!({"owner":"planning","protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"project_id":occurrence.request.project_id(),"generation_id":occurrence.request.generation_id(),"operation_epoch":occurrence.request.operation_epoch(),"operation_id":occurrence.request.operation_id(),"route":occurrence.request.route(),"request_digest":occurrence.request.request_digest()?,"issue_id":occurrence.request.issue_id()?,"issue_root":occurrence.after_issue_root,"coordinate":occurrence.coordinate,"planning_root":planning_root}),
    )
}
impl PlanningCurrentV2 {
    fn require_issue_identity(&self, request: &IssueRequestV1) -> Result<(), PlanningError> {
        if request.project_id() != &self.project.id
            || request.generation_id() != &self.generation_id
        {
            return Err(PlanningError::new(
                PlanningErrorCode::GenerationMismatch,
                "Issue request belongs to another Project/generation",
            ));
        }
        Ok(())
    }
    fn with_issue_book(&self, issues: IssueBookV1) -> Result<Self, PlanningError> {
        let mut next = self.clone();
        next.issues = issues;
        next.root = current_root(
            &next.project,
            &next.generation_id,
            &next.plans,
            &next.approvals,
            &next.selection,
            &next.decision_authority,
            &next.issues,
        )?;
        Ok(next)
    }
    pub fn issue_current_root(
        &self,
        id: &super::IssueIdV1,
    ) -> Result<&Sha256Digest, PlanningError> {
        self.issues.current_root(id)
    }

    pub fn prepare_issue_subject(
        &self,
        request: &IssueRequestV1,
    ) -> Result<IssueChangePreparationV1, PlanningError> {
        self.require_issue_identity(request)?;
        self.issues.preparation(request)
    }
    pub fn prepare_issue_decision(
        &self,
        input: &super::IssueDecisionPreparationRequestV1,
        prefix: u64,
    ) -> Result<IssueChangePreparationV1, PlanningError> {
        if input.project_id() != &self.project.id || input.generation_id() != &self.generation_id {
            return Err(PlanningError::new(
                PlanningErrorCode::GenerationMismatch,
                "Issue preparation belongs to another Project/generation",
            ));
        }
        self.issues.prepare_decision(input, prefix)
    }
    pub fn issue_mutation_demand(
        &self,
        request: &IssueRequestV1,
    ) -> Result<IssueReadDemandV1, PlanningError> {
        self.require_issue_identity(request)?;
        self.issues.demand(request)
    }
    pub fn prepare_issue(
        &self,
        request: &IssueRequestV1,
        workspace: &Sha256Digest,
        observation: super::PlanAdmissionObservationV1,
        facts: &IssueMutationFactsV1,
    ) -> Result<PreparedIssueCurrentV1, PlanningError> {
        self.require_issue_identity(request)?;
        if request.expected_planning_root() != &self.root
            || request.workspace_binding_digest() != workspace
        {
            return Err(invalid("Issue expected Planning/workspace cut is stale"));
        }
        let sequence = observation
            .prefix_sequence()
            .checked_add(1)
            .ok_or_else(|| invalid("Issue sequence overflow"))?;
        if observation.prefix_sequence() == 0
            || self.retained_coordinates().any(|c| {
                c.sequence() >= sequence
                    || (c.operation_epoch() == request.operation_epoch()
                        && c.operation_id() == request.operation_id())
            })
        {
            return Err(invalid(
                "Issue Missing admission has a reused operation or stale observed prefix",
            ));
        }
        let coordinate = PlanningCurrentCoordinateV2::issue_coordinate(
            request.operation_epoch(),
            request.operation_id().clone(),
            sequence,
        );
        let (book, occurrence) =
            self.issues
                .clone()
                .reduce(request, &observation, facts, coordinate)?;
        let next = self.with_issue_book(book)?;
        let delta = OwnerDelta {
            owner: CurrentOwner::Planning,
            delta_version: Self::SUPPORTED_CURRENT_VERSION,
            payload: codec::declared_payload(&json!({"kind":"issue","occurrence":occurrence}))?,
        };
        let first_result = issue_first_result(&occurrence, next.root.as_digest())?;
        Ok(PreparedIssueCurrentV1 {
            previous: self.clone(),
            next,
            request: request.clone(),
            delta,
            first_result,
        })
    }
    fn decode_issue_event(
        &self,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
    ) -> Result<IssueOccurrenceV1, PlanningError> {
        payload.validate().map_err(invalid)?;
        require_public_planning_event(payload, event)?;
        let delta = payload
            .deltas
            .iter()
            .find(|d| d.owner == CurrentOwner::Planning)
            .ok_or_else(|| invalid("Issue event lacks Planning delta"))?;
        if delta.delta_version != Self::SUPPORTED_CURRENT_VERSION {
            return Err(invalid("unsupported Issue delta version"));
        }
        let value = delta.payload.as_value();
        if !value.as_object().is_some_and(|o| {
            o.len() == 2 && o.get("kind") == Some(&json!("issue")) && o.contains_key("occurrence")
        }) {
            return Err(invalid("Issue delta requires exact kind/occurrence"));
        }
        let occurrence = super::issues_wire::occurrence(&value["occurrence"])?;
        let request = &occurrence.request;
        self.require_issue_identity(request)?;
        if payload.route.as_str() != request.route()
            || payload.operation_address != OperationAddress::Public(request.operation_key())
            || payload.request_fingerprint != request.request_digest()?
            || event.actor != *request.actor_reference()
            || event.action.as_str() != issue_action(request.route())
            || !event.artifacts.is_empty()
            || event.subjects
                != [keelume_model::ObjectRef::Project {
                    project_id: self.project.id.clone(),
                }]
            || occurrence.coordinate.sequence() != event.sequence
            || occurrence.coordinate.operation_epoch() != request.operation_epoch()
            || occurrence.coordinate.operation_id() != request.operation_id()
            || occurrence.observation.prefix_sequence().checked_add(1) != Some(event.sequence)
            || event.previous_digest.as_ref() != Some(occurrence.observation.prefix_event_digest())
        {
            return Err(invalid(
                "Issue original, event and observed prefix bindings differ",
            ));
        }
        let BeforeRoots::Initialized(before) = &payload.before_roots else {
            return Err(invalid("Issue event cannot be genesis"));
        };
        if before
            .iter()
            .find(|r| r.owner == CurrentOwner::Planning)
            .map(|r| &r.root)
            != Some(request.expected_planning_root().as_digest())
        {
            return Err(invalid("Issue before root differs from its original"));
        }
        let after = payload
            .after_roots
            .iter()
            .find(|r| r.owner == CurrentOwner::Planning)
            .ok_or_else(|| invalid("Issue after root missing"))?;
        if issue_first_result(&occurrence, &after.root)? != payload.first_result {
            return Err(invalid("Issue first result differs from actual occurrence"));
        }
        Ok(occurrence)
    }
    pub fn apply_committed_issue(
        &self,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
    ) -> Result<Self, PlanningError> {
        let occurrence = self.decode_issue_event(event, payload)?;
        if occurrence.request.expected_planning_root() != &self.root {
            return Err(invalid(
                "Issue delta does not continue current Planning root",
            ));
        }
        if self.retained_coordinates().any(|c| {
            c.sequence() >= event.sequence
                || (c.operation_epoch() == occurrence.coordinate.operation_epoch()
                    && c.operation_id() == occurrence.coordinate.operation_id())
        }) {
            return Err(invalid(
                "Issue delta reuses a retained operation coordinate",
            ));
        }
        let (book, actual) = self.issues.clone().reduce(
            &occurrence.request,
            &occurrence.observation,
            &occurrence.facts,
            occurrence.coordinate.clone(),
        )?;
        if actual != occurrence {
            return Err(invalid(
                "Issue durable conclusion differs from its admitted original reduction",
            ));
        }
        let next = self.with_issue_book(book)?;
        if payload
            .after_roots
            .iter()
            .find(|r| r.owner == CurrentOwner::Planning)
            .map(|r| &r.root)
            != Some(next.root.as_digest())
        {
            return Err(invalid("Issue reduced root differs from event"));
        }
        Ok(next)
    }
    pub fn lookup_issue(
        &self,
        request: &IssueRequestV1,
        event: Option<(&StoredEvent, &CurrentEventPayload)>,
    ) -> Result<Option<(CanonicalPayload, EventReceipt)>, PlanningError> {
        self.require_issue_identity(request)?;
        let Some((event, payload)) = event else {
            return Ok(None);
        };
        if payload.operation_address != OperationAddress::Public(request.operation_key())
            || payload.request_fingerprint != request.request_digest()?
        {
            return Err(PlanningError::new(
                PlanningErrorCode::OperationConflict,
                "Issue operation belongs to a different complete original",
            ));
        }
        let occurrence = self.decode_issue_event(event, payload)?;
        if occurrence.request != *request {
            return Err(PlanningError::new(
                PlanningErrorCode::OperationConflict,
                "Issue operation has another complete original",
            ));
        }
        if !self
            .issues
            .history
            .iter()
            .any(|h| h.as_ref() == &occurrence)
        {
            return Err(invalid(
                "located Issue event lacks its retained Planning conclusion",
            ));
        }
        Ok(Some((
            payload.first_result.clone(),
            EventReceipt::from(event),
        )))
    }
    pub fn issue_history_conclusion(
        &self,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
    ) -> Result<Value, PlanningError> {
        let o = self.decode_issue_event(event, payload)?;
        o.history_json()
    }
    pub fn issue_gate_demand(
        &self,
        target: &IssueGateTargetV1,
    ) -> Result<IssueReadDemandV1, PlanningError> {
        let mut demand = self.issues.gate_demand(target);
        // Release needs the actual gate Plan's lineage as well as the original
        // binding/link endpoints. WorkPackage-only demands keep their existing scope.
        if let IssueGateTargetV1::Release { plan, .. } = target
            && demand
                .commitments
                .iter()
                .any(|target| matches!(target, IssueCommitmentTargetV1::Plan { .. }))
        {
            let approved = self
                .approved(plan)
                .ok_or_else(|| invalid("Release Issue gate requires its exact Approved Plan"))?;
            demand.target(IssueCommitmentTargetV1::Plan {
                reference: plan.clone(),
                candidate_root: approved.candidate_content_root().clone(),
            });
        }
        Ok(demand)
    }
    pub fn issue_gate(
        &self,
        target: &IssueGateTargetV1,
        facts: &IssueGateFactsV1,
    ) -> Result<IssueGateOutcomeV1, PlanningError> {
        self.issues.gate(
            &self.project.id,
            &self.generation_id,
            self.root.as_digest(),
            target,
            facts,
        )
    }
    fn require_issue_read(&self, request: &IssueReadRequestV1) -> Result<(), PlanningError> {
        if request.project_id() != &self.project.id
            || request.generation_id() != &self.generation_id
            || request
                .expected_planning_root
                .as_ref()
                .is_some_and(|r| r != self.root.as_digest())
        {
            return Err(invalid("Issue read belongs to another or stale owner cut"));
        }
        Ok(())
    }
    pub fn read_issue_demand(
        &self,
        request: &IssueReadRequestV1,
    ) -> Result<IssueReadDemandV1, PlanningError> {
        self.require_issue_read(request)?;
        self.issues.read_demand(request)
    }
    pub fn read_issue(
        &self,
        request: &IssueReadRequestV1,
        references: &[IssueReferenceFactsV1],
    ) -> Result<Value, PlanningError> {
        self.require_issue_read(request)?;
        IssueMutationFactsV1::new(vec![], references.to_vec()).validate_cut(
            &self.project.id,
            &self.generation_id,
            self.root.as_digest(),
        )?;
        Ok(
            json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"project_id":self.project.id,"generation_id":self.generation_id,"planning_root":self.root,"result":self.issues.read(request,references)?,"authority":false}),
        )
    }
    pub fn issue_summary(&self) -> Value {
        self.issues.summary()
    }
}

fn issue_plan_members(
    candidate: &PlanRevision,
    endpoint: &crate::planning::coverage::PlanCommitmentEndpointV3,
) -> Result<Vec<IssueCommitmentMemberV1>, PlanningError> {
    endpoint.sources().iter().map(|source|{
        let source_ref=source.key.get("source_ref");
        let kind=if source.key["kind"]=="responsibility_source" {
            match source_ref.and_then(|r|r.get("kind")).and_then(Value::as_str){
                Some("goal")=>IssueCommitmentMemberKindV1::Goal,
                Some("requirement")=>{
                    let id=source_ref.and_then(|r|r.get("requirement_id")).and_then(Value::as_str).ok_or_else(||invalid("Planning source requirement identity is absent"))?;
                    let requirement=candidate.requirements.iter().find(|r|r.id.as_str()==id).ok_or_else(||invalid("Planning source requirement is absent from its exact candidate"))?;
                    IssueCommitmentMemberKindV1::Requirement{requirement_id:requirement.id.clone(),owner_work_package_id:requirement.owner_work_package_id.clone()}
                },
                _=>IssueCommitmentMemberKindV1::Other,
            }
        }else{IssueCommitmentMemberKindV1::Other};
        Ok(IssueCommitmentMemberV1{id:source.id.clone(),kind})
    }).collect()
}
fn issue_correspondence(
    rows: &[super::PlanCommitmentDispositionV1],
    before_target: Option<IssueCommitmentTargetV1>,
    after_target: IssueCommitmentTargetV1,
) -> Vec<IssueCommitmentCorrespondenceV1> {
    rows.iter()
        .map(|r| IssueCommitmentCorrespondenceV1 {
            before_target: before_target.clone(),
            after_target: after_target.clone(),
            before: r.before_sources.clone(),
            after: r.after_sources.clone(),
            relation: match r.relation {
                super::PlanCommitmentRelationV1::Equivalent => {
                    IssueCommitmentRelationV1::Equivalent
                }
                super::PlanCommitmentRelationV1::Change => IssueCommitmentRelationV1::Change,
                super::PlanCommitmentRelationV1::Remove => IssueCommitmentRelationV1::Remove,
                super::PlanCommitmentRelationV1::Add => IssueCommitmentRelationV1::Add,
            },
        })
        .collect()
}
impl PlanningCurrentV2 {
    fn prior_issue_approval(&self, plan: &PlanId, before: u64) -> Option<&CurrentApprovedPlanV2> {
        self.approvals
            .get(plan)?
            .iter()
            .rev()
            .find(|row| row.coordinate().sequence() < before)
            .map(Arc::as_ref)
    }

    fn issue_approval_for_frozen(&self, frozen: &PlanRef) -> Option<&CurrentApprovedPlanV2> {
        self.approvals
            .get(&frozen.plan_id)?
            .iter()
            .find(|approved| approved.metadata.frozen_ref == *frozen)
            .map(Arc::as_ref)
    }
}

/// Read-only Issue projection at one Planning cut. Only the contiguous Frozen
/// predecessors needed by this operation can supply additional endpoints.
pub struct PlanningIssueProjectionV1<'a> {
    owner: &'a PlanningCurrentV2,
    floor: Option<PlanRef>,
    next: Option<(PlanRef, u64)>,
    approved_inputs: Vec<(PlanRef, ArtifactRef)>,
    approved_endpoints: BTreeMap<keelume_model::Revision, PlanCommitmentEndpointV3>,
    originals: BTreeMap<(PlanId, keelume_model::Revision), HistoricalIssueFrozen>,
}

// A checked disposition may cover the actual correction only when both
// sides of its source group still have their complete reviewed content and
// responsibility assignments. Other changes in the same interval remain visible.
struct ReviewedIssueEquivalences {
    before: PlanCommitmentEndpointV3,
    after: PlanCommitmentEndpointV3,
    groups: Vec<(Vec<Sha256Digest>, Vec<Sha256Digest>)>,
}

impl ReviewedIssueEquivalences {
    fn from_dispositions(
        rows: &[super::PlanCommitmentDispositionV1],
        before: PlanCommitmentEndpointV3,
        after: PlanCommitmentEndpointV3,
    ) -> Option<Self> {
        let groups: Vec<_> = rows
            .iter()
            .filter(|row| row.relation == super::PlanCommitmentRelationV1::Equivalent)
            .map(|row| (row.before_sources.clone(), row.after_sources.clone()))
            .collect();
        (!groups.is_empty()).then_some(Self {
            before,
            after,
            groups,
        })
    }
}

fn issue_member_matches(id: &Sha256Digest, pair: &mut PlanSourceAssignmentPairEq<'_>) -> bool {
    match (
        pair.left.sources.binary_search_by(|s| s.id.cmp(id)),
        pair.right.sources.binary_search_by(|s| s.id.cmp(id)),
    ) {
        (Ok(l), Ok(r)) => pair.same_source_content(&pair.left.sources[l], &pair.right.sources[r]),
        (Err(_), Err(_)) => true,
        _ => false,
    }
}

struct HistoricalIssueFrozen {
    metadata: CurrentPlanMetadataV2,
    root: Sha256Digest,
    endpoint: crate::planning::coverage::PlanCommitmentEndpointV3,
    members: Vec<IssueCommitmentMemberV1>,
}

impl PlanningCurrentV2 {
    fn retained_issue_projection(&self) -> PlanningIssueProjectionV1<'_> {
        PlanningIssueProjectionV1 {
            owner: self,
            floor: None,
            next: None,
            approved_inputs: Vec::new(),
            approved_endpoints: BTreeMap::new(),
            originals: BTreeMap::new(),
        }
    }

    pub fn issue_projection(
        &self,
        reference: &PlanRef,
        demand: &IssueReadDemandV1,
    ) -> PlanningIssueProjectionV1<'_> {
        let mut read = self.retained_issue_projection();
        let mut anchor = reference.clone();
        let mut floor = reference.clone();
        for target in &demand.commitments {
            if let IssueCommitmentTargetV1::Plan {
                reference: other, ..
            } = target
                && other.plan_id == reference.plan_id
            {
                if other.revision < floor.revision {
                    floor = other.clone();
                }
                if other.revision > anchor.revision {
                    anchor = other.clone();
                }
            }
        }
        read.floor = Some(floor);
        let comparison_ceiling = anchor.revision;
        if self.record(&anchor).is_none() && self.approved(&anchor).is_none() {
            // Start at the containing approval even when it reviewed this
            // exact Frozen: its sequence bounds acquisition of the original.
            // Earlier revisions still require the actual predecessor edges.
            let containing = self
                .approvals
                .get(&anchor.plan_id)
                .into_iter()
                .flatten()
                .find(|a| a.reviewed_frozen().revision >= anchor.revision)
                .map(|a| a.reference())
                .or_else(|| self.head_reference(&anchor.plan_id));
            let Some(containing) = containing else {
                return read;
            };
            anchor = containing;
        }
        let floor = read.floor.as_ref().expect("named reference");
        if floor.revision < comparison_ceiling
            && let Some(approvals) = self.approvals.get(&anchor.plan_id)
        {
            let first = approvals.partition_point(|a| a.reference().revision < floor.revision);
            for (i, approved) in approvals.iter().enumerate().skip(first.saturating_sub(1)) {
                let reference = approved.reference();
                if reference.revision >= comparison_ceiling {
                    break;
                }
                // An older baseline is needed only to interpret a governed
                // equivalence whose reviewed endpoint lies inside this interval.
                let overlaps_equivalence =
                    approvals.get(i + 1).is_some_and(|next| {
                        next.reviewed_frozen().revision <= comparison_ceiling
                            && next.reviewed_frozen().revision > floor.revision
                            && next.metadata.commitment_dispositions.iter().any(|row| {
                                row.relation == super::PlanCommitmentRelationV1::Equivalent
                            })
                    });
                if approved.artifact.is_none()
                    && (reference.revision >= floor.revision || overlaps_equivalence)
                {
                    read.approved_inputs
                        .push((reference, approved.artifact_reference().clone()));
                }
            }
        }
        read.seek_original(anchor, None);
        read
    }

    pub fn issue_plan_commitment_facts(
        &self,
        reference: &PlanRef,
    ) -> Result<IssueCommitmentFactsV1, PlanningError> {
        self.retained_issue_projection()
            .issue_plan_commitment_facts(reference)
    }

    pub fn issue_plan_target_facts(
        &self,
        target: &IssueCommitmentTargetV1,
    ) -> Result<Option<IssueCommitmentFactsV1>, PlanningError> {
        self.retained_issue_projection()
            .issue_plan_target_facts(target)
    }
}

impl PlanningIssueProjectionV1<'_> {
    fn historical(&self, reference: &PlanRef) -> Option<&HistoricalIssueFrozen> {
        self.originals
            .get(&(reference.plan_id.clone(), reference.revision))
    }

    fn opens_reviewed_chain(&self, approval: &CurrentApprovedPlanV2) -> bool {
        // A compact Approved delta can hide a change followed by a
        // restoration. Read the reviewed Frozen chain whenever an Issue
        // comparison starts before its final Frozen endpoint.
        let reviewed = approval.reviewed_frozen();
        self.floor.as_ref().is_some_and(|floor| {
            floor.plan_id == reviewed.plan_id && floor.revision < reviewed.revision
        })
    }

    fn seek_original(&mut self, mut reference: PlanRef, mut before: Option<u64>) {
        self.next = None;
        while self
            .floor
            .as_ref()
            .is_some_and(|floor| reference.revision >= floor.revision)
        {
            if let Some(approval) = self
                .owner
                .approved(&reference)
                .or_else(|| self.owner.issue_approval_for_frozen(&reference))
            {
                if self.opens_reviewed_chain(approval) {
                    if reference != *approval.reviewed_frozen() {
                        reference = approval.reviewed_frozen().clone();
                        before = Some(approval.coordinate().sequence());
                        continue;
                    }
                } else {
                    let Some(previous) = &approval.metadata.approval_basis.previous_approved else {
                        break;
                    };
                    reference = previous.clone();
                    before = Some(approval.coordinate().sequence());
                    continue;
                }
            }
            let metadata = self
                .owner
                .record(&reference)
                .map(|record| &record.metadata)
                .or_else(|| self.historical(&reference).map(|row| &row.metadata));
            let Some(metadata) = metadata else {
                self.next = before.map(|sequence| (reference, sequence));
                break;
            };
            before = Some(metadata.coordinate.sequence());
            match metadata.route {
                PlanCandidateRouteV1::ReviseFrozen => {
                    let Some(prior) = &metadata.previous else {
                        break;
                    };
                    reference = prior.clone();
                }
                PlanCandidateRouteV1::Freeze => {
                    let Some(prior) = self
                        .owner
                        .prior_issue_approval(&reference.plan_id, metadata.coordinate.sequence())
                    else {
                        break;
                    };
                    reference = prior.reference();
                }
                PlanCandidateRouteV1::SaveDraft => break,
            }
        }
    }

    pub fn next_original(&self) -> Option<&PlanRef> {
        self.next.as_ref().map(|(reference, _)| reference)
    }

    pub fn supply_original(
        &mut self,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
        artifact: &PublishedArtifact,
    ) -> Result<(), PlanningError> {
        let (reference, before) = self
            .next
            .as_ref()
            .ok_or_else(|| invalid("no historical Frozen original was requested"))?;
        payload.validate().map_err(invalid)?;
        require_public_planning_event(payload, event)?;
        let CommittedPlanCandidate {
            candidate,
            metadata,
            content_root,
            ..
        } = committed_plan_candidate(&self.owner.generation_id, event, payload, artifact)?;
        let root = codec::candidate_content_root(
            &self.owner.generation_id,
            &self.owner.project.id,
            candidate,
            &artifact.markdown_body,
            metadata.commitment_correspondence.as_deref(),
        )?;
        if event.sequence >= *before
            || !matches!(
                metadata.route,
                PlanCandidateRouteV1::Freeze | PlanCandidateRouteV1::ReviseFrozen
            )
            || candidate.state != DeclarationState::Frozen
            || candidate.project_id != self.owner.project.id
            || candidate.id != reference.plan_id
            || candidate.revision != reference.revision
            || !metadata.previous.as_ref().is_some_and(|prior| {
                prior.plan_id == reference.plan_id
                    && prior.revision.get().checked_add(1) == Some(reference.revision.get())
            })
            || self
                .owner
                .issue_approval_for_frozen(reference)
                .is_some_and(|approved| {
                    approved.metadata.approval_basis.frozen_candidate_root != root
                })
            || content_root != root
        {
            return Err(invalid(
                "historical Issue Frozen original differs from its admitted predecessor",
            ));
        }
        let semantic_json = CanonicalJson::new(
            crate::Compiler::semantic_projection(&artifact.payload).map_err(invalid)?,
        )
        .map_err(invalid)?;
        publication::validate_plan_artifact(
            publication::PlanArtifactFacts {
                generation_id: &self.owner.generation_id,
                operation_epoch: metadata.coordinate.operation_epoch(),
                operation_id: metadata.coordinate.operation_id(),
                request_digest: &metadata.request_fingerprint,
                candidate,
                markdown_body: &artifact.markdown_body,
                semantic_json: &semantic_json,
            },
            artifact,
        )?;
        let endpoint = crate::CoverageCompiler::commitment_sources(crate::CoverageInputV1 {
            project: self.owner.project.clone(),
            candidate: candidate.clone(),
        })
        .map_err(invalid)?;
        let members = issue_plan_members(candidate, &endpoint)?;
        let reference = reference.clone();
        let before = *before;
        self.originals.insert(
            (reference.plan_id.clone(), reference.revision),
            HistoricalIssueFrozen {
                metadata,
                root,
                endpoint,
                members,
            },
        );
        self.seek_original(reference, Some(before));
        Ok(())
    }

    pub fn next_approved_input(&self) -> Option<&ArtifactRef> {
        self.approved_inputs.last().map(|(_, artifact)| artifact)
    }

    pub fn supply_approved_endpoint(
        &mut self,
        artifact: Arc<PublishedArtifact>,
    ) -> Result<(), PlanningError> {
        let (reference, expected) = self
            .approved_inputs
            .last()
            .ok_or_else(|| invalid("no historical Approved comparison original was requested"))?;
        if &artifact.reference != expected {
            return Err(invalid(
                "historical Approved comparison original differs from its request",
            ));
        }
        let approved = self.owner.resolve_approved(reference, artifact)?;
        let endpoint = approved.computation()?.endpoint().map_err(invalid)?.clone();
        self.approved_endpoints.insert(reference.revision, endpoint);
        self.approved_inputs.pop();
        Ok(())
    }

    fn comparison_endpoint(
        &self,
        reference: &PlanRef,
    ) -> Result<
        (
            IssueCommitmentTargetV1,
            crate::planning::coverage::PlanCommitmentEndpointV3,
        ),
        PlanningError,
    > {
        let (root, endpoint) = if let Some(record) = self.owner.record(reference) {
            (
                record.candidate_content_root(),
                record
                    .computation(&self.owner.project)?
                    .endpoint()
                    .map_err(invalid)?
                    .clone(),
            )
        } else if let Some(approved) = self.owner.approved(reference) {
            let endpoint = if let Some(acquired) = self.approved_endpoints.get(&reference.revision)
            {
                acquired.clone()
            } else {
                approved.computation()?.endpoint().map_err(invalid)?.clone()
            };
            (approved.candidate_content_root(), endpoint)
        } else {
            let historical = self
                .historical(reference)
                .ok_or_else(|| invalid("necessary exact Frozen commitment endpoint is absent"))?;
            (&historical.root, historical.endpoint.clone())
        };
        Ok((
            IssueCommitmentTargetV1::Plan {
                reference: reference.clone(),
                candidate_root: root.clone(),
            },
            endpoint,
        ))
    }

    fn correction_changes(
        &self,
        prior: &PlanRef,
        current: &PlanRef,
        reviewed: Option<&ReviewedIssueEquivalences>,
    ) -> Result<Vec<IssueCommitmentCorrespondenceV1>, PlanningError> {
        let (before_target, before) = self.comparison_endpoint(prior)?;
        let (after_target, after) = self.comparison_endpoint(current)?;
        let mut equivalents = Vec::new();
        let mut covered = BTreeSet::new();
        if let Some(reviewed) = reviewed {
            let mut left = PlanSourceAssignmentPairEq::new(&reviewed.before, &before);
            let mut right = PlanSourceAssignmentPairEq::new(&reviewed.after, &after);
            for (old, new) in &reviewed.groups {
                if old.iter().chain(new).all(|id| {
                    issue_member_matches(id, &mut left) && issue_member_matches(id, &mut right)
                }) {
                    covered.extend(old.iter().cloned());
                    equivalents.push(IssueCommitmentCorrespondenceV1 {
                        before_target: Some(before_target.clone()),
                        after_target: after_target.clone(),
                        before: old.clone(),
                        after: new.clone(),
                        relation: IssueCommitmentRelationV1::Equivalent,
                    });
                }
            }
        }
        // Reuse the same exact member content and responsibility assignment
        // comparison as approval. Stable source keys alone do not prove carry.
        let delta = super::origin::commitment_delta_from_endpoints(
            &self.owner.project,
            &self.owner.generation_id,
            Some(before),
            after,
            self.owner.root.as_digest(),
        )?;
        equivalents.extend(
            delta
                .changed_before
                .into_iter()
                .filter(|id| !covered.contains(id))
                .map(|id| {
                    let retained = delta.changed_after.binary_search(&id).is_ok();
                    IssueCommitmentCorrespondenceV1 {
                        before_target: Some(before_target.clone()),
                        after_target: after_target.clone(),
                        after: if retained { vec![id.clone()] } else { vec![] },
                        before: vec![id],
                        relation: if retained {
                            IssueCommitmentRelationV1::Change
                        } else {
                            IssueCommitmentRelationV1::Remove
                        },
                    }
                }),
        );
        Ok(equivalents)
    }

    fn issue_plan_lineage(
        &self,
        reference: &PlanRef,
    ) -> Result<(Vec<PlanRef>, Vec<IssueCommitmentCorrespondenceV1>), PlanningError> {
        self.issue_plan_lineage_with_review(reference, None)
    }

    fn issue_plan_lineage_with_review(
        &self,
        reference: &PlanRef,
        mut reviewed: Option<ReviewedIssueEquivalences>,
    ) -> Result<(Vec<PlanRef>, Vec<IssueCommitmentCorrespondenceV1>), PlanningError> {
        let mut ancestry = Vec::new();
        let mut correspondence = Vec::new();
        let mut next = Some(reference.clone());
        while let Some(reference) = next {
            if ancestry.contains(&reference) {
                return Err(invalid("cyclic Planning Issue lineage"));
            }
            ancestry.push(reference.clone());
            if let Some(approved) = self
                .owner
                .approved(&reference)
                .or_else(|| self.owner.issue_approval_for_frozen(&reference))
            {
                let expanded = self.opens_reviewed_chain(approved);
                let from_approval = ancestry.iter().rev().nth(1) == Some(&approved.reference())
                    && reference == *approved.reviewed_frozen();
                if !from_approval {
                    reviewed = None;
                    if expanded
                        && let Some(baseline) = &approved.metadata.approval_basis.previous_approved
                        && approved
                            .metadata
                            .commitment_dispositions
                            .iter()
                            .any(|row| row.relation == super::PlanCommitmentRelationV1::Equivalent)
                    {
                        reviewed = ReviewedIssueEquivalences::from_dispositions(
                            &approved.metadata.commitment_dispositions,
                            self.comparison_endpoint(baseline)?.1,
                            self.comparison_endpoint(approved.reviewed_frozen())?.1,
                        );
                    }
                    let before_target = approved
                        .metadata
                        .approval_basis
                        .previous_approved
                        .as_ref()
                        .map(|reference| {
                            let prior = self.owner.approved(reference).ok_or_else(|| {
                                invalid("Issue Plan correspondence baseline is absent")
                            })?;
                            Ok::<_, PlanningError>(IssueCommitmentTargetV1::Plan {
                                reference: reference.clone(),
                                candidate_root: prior.candidate_content_root().clone(),
                            })
                        })
                        .transpose()?;
                    // The approved disposition describes the commitments already
                    // present in this exact reviewed Frozen original. Promotion to
                    // Approved does not introduce another change after that link.
                    let after_target = IssueCommitmentTargetV1::Plan {
                        reference: approved.metadata.frozen_ref.clone(),
                        candidate_root: approved
                            .metadata
                            .approval_basis
                            .frozen_candidate_root
                            .clone(),
                    };
                    let mut rows = issue_correspondence(
                        &approved.metadata.commitment_dispositions,
                        before_target,
                        after_target,
                    );
                    rows.extend(correspondence);
                    correspondence = rows;
                }
                if !expanded {
                    if reference != *approved.reviewed_frozen() {
                        ancestry.push(approved.reviewed_frozen().clone());
                    }
                    next = approved.metadata.approval_basis.previous_approved.clone();
                    continue;
                }
                if reference != *approved.reviewed_frozen() {
                    next = Some(approved.reviewed_frozen().clone());
                    continue;
                }
            }
            if let Some((metadata, root)) = self
                .owner
                .record(&reference)
                .map(|r| (&r.metadata, r.candidate_content_root()))
                .or_else(|| self.historical(&reference).map(|r| (&r.metadata, &r.root)))
            {
                let mut rows = Vec::new();
                if metadata.route == PlanCandidateRouteV1::ReviseFrozen
                    && let Some(previous) = &metadata.previous
                    && self.floor.as_ref().is_some_and(|floor| {
                        floor.plan_id == previous.plan_id && floor.revision <= previous.revision
                    })
                {
                    rows = self.correction_changes(previous, &reference, reviewed.as_ref())?;
                } else if metadata.route == PlanCandidateRouteV1::Freeze
                    && let Some(prior) = self
                        .owner
                        .prior_issue_approval(&reference.plan_id, metadata.coordinate.sequence())
                    && self
                        .floor
                        .as_ref()
                        .is_some_and(|floor| floor.revision <= prior.reference().revision)
                {
                    rows =
                        self.correction_changes(&prior.reference(), &reference, reviewed.as_ref())?;
                }
                for declaration in metadata
                    .commitment_correspondence
                    .as_deref()
                    .unwrap_or_default()
                {
                    for equivalence in &declaration.equivalences {
                        rows.push(IssueCommitmentCorrespondenceV1 {
                            before_target: Some(IssueCommitmentTargetV1::Plan {
                                reference: declaration.baseline_approved.clone(),
                                candidate_root: declaration.baseline_candidate_root.clone(),
                            }),
                            after_target: IssueCommitmentTargetV1::Plan {
                                reference: reference.clone(),
                                candidate_root: root.clone(),
                            },
                            before: equivalence.before_sources.clone(),
                            after: equivalence.after_sources.clone(),
                            relation: IssueCommitmentRelationV1::Equivalent,
                        });
                    }
                }
                rows.extend(correspondence);
                correspondence = rows;
                next = if metadata.route == PlanCandidateRouteV1::Freeze {
                    // Freeze preserves its Draft's complete commitment content
                    // and correspondence. The existing review-predecessor rule
                    // identifies its real prior Approved baseline independently
                    // of how many intermediate Draft bodies have been retired.
                    let baseline = self
                        .owner
                        .prior_issue_approval(&reference.plan_id, metadata.coordinate.sequence())
                        .map(CurrentApprovedPlanV2::reference);
                    if let Some(previous) = metadata.previous.as_ref()
                        && baseline.as_ref() != Some(previous)
                        && !ancestry.contains(previous)
                    {
                        // Keep the recorded navigation edge without inventing
                        // source facts for an unavailable Draft endpoint.
                        ancestry.push(previous.clone());
                    }
                    baseline
                } else {
                    let prior = metadata.previous.as_ref();
                    // Beyond this request's oldest selected endpoint, an evicted
                    // correction contributes no Issue comparison or source claim.
                    if metadata.route == PlanCandidateRouteV1::ReviseFrozen
                        && prior.is_some_and(|p| {
                            self.owner.record(p).is_none()
                                && self.historical(p).is_none()
                                && self.floor.as_ref().is_some_and(|floor| {
                                    floor.plan_id == p.plan_id && p.revision < floor.revision
                                })
                        })
                    {
                        None
                    } else {
                        prior.cloned()
                    }
                };
            } else {
                return Err(invalid("Planning Issue lineage original is unavailable"));
            }
        }
        Ok((ancestry, correspondence))
    }
    fn issue_plan_members_at(
        &self,
        reference: &PlanRef,
    ) -> Result<(Sha256Digest, Vec<IssueCommitmentMemberV1>), PlanningError> {
        if let Some(record) = self.owner.record(reference) {
            let computation = record.computation(&self.owner.project)?;
            return Ok((
                record.candidate_content_root().clone(),
                issue_plan_members(record.candidate(), computation.endpoint().map_err(invalid)?)?,
            ));
        }
        if let Some(original) = self.historical(reference) {
            return Ok((original.root.clone(), original.members.clone()));
        }
        let (approved, root) = if let Some(approved) = self.owner.approved(reference) {
            (approved, approved.candidate_content_root())
        } else {
            let approved = self
                .owner
                .issue_approval_for_frozen(reference)
                .ok_or_else(|| invalid("Issue Plan original is absent"))?;
            (
                approved,
                &approved.metadata.approval_basis.frozen_candidate_root,
            )
        };
        if approved.artifact.is_some() {
            // The acquired Approved original has already proved preservation of
            // this exact Frozen candidate, including its content root. Only its
            // checked commitment members are projected under that Frozen root.
            return Ok((
                root.clone(),
                issue_plan_members(
                    approved.candidate()?,
                    approved.computation()?.endpoint().map_err(invalid)?,
                )?,
            ));
        }
        let target = IssueCommitmentTargetV1::Plan {
            reference: reference.clone(),
            candidate_root: root.clone(),
        };
        self.owner
            .issues
            .retained_plan_sources(&target)
            .map(|sources| (root.clone(), sources))
            .ok_or_else(|| invalid("necessary exact Plan commitment original must be acquired"))
    }
    fn issue_plan_facts_from(
        &self,
        reference: PlanRef,
        root: Sha256Digest,
        sources: Vec<IssueCommitmentMemberV1>,
        origin: IssueCommitmentOriginV1,
        ancestry: Vec<PlanRef>,
        correspondence: Vec<IssueCommitmentCorrespondenceV1>,
    ) -> Result<IssueCommitmentFactsV1, PlanningError> {
        let target = IssueCommitmentTargetV1::Plan {
            reference: reference.clone(),
            candidate_root: root,
        };
        let mut source_endpoints = vec![IssueCommitmentSourceEndpointV1 {
            target: target.clone(),
            sources: sources.clone(),
        }];
        for ancestor in &ancestry {
            if ancestor == &reference {
                continue;
            }
            if let Ok((root, members)) = self.issue_plan_members_at(ancestor) {
                let endpoint = IssueCommitmentSourceEndpointV1 {
                    target: IssueCommitmentTargetV1::Plan {
                        reference: ancestor.clone(),
                        candidate_root: root,
                    },
                    sources: members,
                };
                if !source_endpoints.iter().any(|e| e.target == endpoint.target) {
                    source_endpoints.push(endpoint);
                }
            }
        }
        Ok(IssueCommitmentFactsV1 {
            project_id: self.owner.project.id.clone(),
            generation_id: self.owner.generation_id.clone(),
            planning_root: self.owner.root.as_digest().clone(),
            owner_root: self.owner.root.as_digest().clone(),
            target,
            origin,
            plan: reference,
            plan_ancestry: ancestry,
            work_package_ancestry: vec![],
            sources,
            source_endpoints,
            correspondence,
        })
    }
    pub fn issue_plan_commitment_facts(
        &self,
        reference: &PlanRef,
    ) -> Result<IssueCommitmentFactsV1, PlanningError> {
        let (root, sources) = self.issue_plan_members_at(reference)?;
        let (ancestry, correspondence) = self.issue_plan_lineage(reference)?;
        self.issue_plan_facts_from(
            reference.clone(),
            root,
            sources,
            IssueCommitmentOriginV1::Committed,
            ancestry,
            correspondence,
        )
    }
    /// Passive exact-target acquisition. A missing original is not a
    /// commitment proof; retained-but-unacquired originals keep their error so
    /// the shell can acquire the necessary dependency under its source guard.
    pub fn issue_plan_target_facts(
        &self,
        target: &IssueCommitmentTargetV1,
    ) -> Result<Option<IssueCommitmentFactsV1>, PlanningError> {
        let IssueCommitmentTargetV1::Plan { reference, .. } = target else {
            return Err(invalid(
                "Planning Issue target acquisition requires a Plan target",
            ));
        };
        if self.historical(reference).is_none()
            && self.owner.record(reference).is_none()
            && self.owner.approved(reference).is_none()
            && self.owner.issue_approval_for_frozen(reference).is_none()
        {
            return Ok(None);
        }
        let facts = self.issue_plan_commitment_facts(reference)?;
        if facts.target() != target {
            return Ok(None);
        }
        Ok(Some(facts))
    }
    pub fn issue_plan_commitment_facts_with_original(
        &self,
        original: &CurrentApprovedPlanV2,
    ) -> Result<IssueCommitmentFactsV1, PlanningError> {
        let reference = original.reference();
        let retained = self.owner.approved(&reference).ok_or_else(|| {
            invalid("acquired Issue Plan original is not a retained direct approval")
        })?;
        if retained.metadata != original.metadata
            || retained.participant_basis != original.participant_basis
        {
            return Err(invalid(
                "acquired Issue Plan original differs from current approval",
            ));
        }
        let computation = original.computation()?;
        if computation.project() != &self.owner.project {
            return Err(invalid("acquired Issue Plan original has another Project"));
        }
        let sources = issue_plan_members(
            original.candidate()?,
            computation.endpoint().map_err(invalid)?,
        )?;
        let (ancestry, correspondence) = self.issue_plan_lineage(&reference)?;
        self.issue_plan_facts_from(
            reference,
            original.candidate_content_root().clone(),
            sources,
            IssueCommitmentOriginV1::Committed,
            ancestry,
            correspondence,
        )
    }
    pub fn issue_approval_preparation_facts(
        &self,
        frozen: &PlanRef,
        baseline: Option<&CurrentApprovedPlanV2>,
    ) -> Result<Option<IssueCommitmentFactsV1>, PlanningError> {
        let Some(record) = self.owner.record(frozen) else {
            return Ok(None);
        };
        if record.candidate().state != DeclarationState::Frozen {
            return Ok(None);
        }
        let preparation =
            self.owner
                .approval_preparation(frozen, record.workspace_binding_digest(), baseline)?;
        if preparation.previous_approved.is_some()
            && (!preparation.delta.changed_before.is_empty()
                || !preparation.delta.changed_after.is_empty())
        {
            return Ok(None);
        }
        let mut candidate = record.candidate().clone();
        candidate.revision = keelume_model::Revision::new(
            candidate
                .revision
                .get()
                .checked_add(1)
                .ok_or_else(|| invalid("Issue preview revision overflow"))?,
        )
        .map_err(invalid)?;
        candidate.state = DeclarationState::Approved;
        let reference = PlanRef {
            plan_id: candidate.id.clone(),
            revision: candidate.revision,
        };
        let root = codec::candidate_content_root(
            &self.owner.generation_id,
            &self.owner.project.id,
            &candidate,
            record.markdown_body(),
            None,
        )?;
        let sources = issue_plan_members(&candidate, &preparation.delta.after_sources)?;
        let (mut ancestry, correspondence) = self.issue_plan_lineage(frozen)?;
        ancestry.insert(0, reference.clone());
        let origin = IssueCommitmentOriginV1::PlanApprovalPreview {
            frozen: frozen.clone(),
            candidate: reference.clone(),
            candidate_root: root.clone(),
        };
        self.issue_plan_facts_from(reference, root, sources, origin, ancestry, correspondence)
            .map(Some)
    }
}
impl PreparedCurrentPlanDecisionV2 {
    pub fn issue_commitment_facts(
        &self,
        projection: &PlanningIssueProjectionV1<'_>,
    ) -> Result<Option<IssueCommitmentFactsV1>, PlanningError> {
        let (
            super::PlanDecisionRequestV1::Approval(request),
            CurrentDecisionPreparationV2::Approval { subject, .. },
        ) = (&self.request, &self.preparation)
        else {
            return Ok(None);
        };
        if self.previous.root != projection.owner.root
            || self.previous.generation_id != projection.owner.generation_id
        {
            return Err(invalid(
                "Issue projection belongs to another prepared approval cut",
            ));
        }
        let reference = PlanRef {
            plan_id: request.candidate.id.clone(),
            revision: request.candidate.revision,
        };
        let root = request.candidate_content_root()?;
        let sources =
            issue_plan_members(&request.candidate, &subject.preparation.delta.after_sources)?;
        let reviewed = ReviewedIssueEquivalences::from_dispositions(
            &request.commitment_dispositions,
            subject.preparation.delta.before_sources.clone(),
            subject.preparation.delta.after_sources.clone(),
        );
        let (mut ancestry, mut correspondence) =
            projection.issue_plan_lineage_with_review(&request.frozen_ref, reviewed)?;
        ancestry.insert(0, reference.clone());
        let before_target =
            subject
                .preparation
                .baseline
                .as_ref()
                .map(|baseline| IssueCommitmentTargetV1::Plan {
                    reference: baseline.reference(),
                    candidate_root: baseline.candidate_content_root().clone(),
                });
        correspondence.extend(issue_correspondence(
            &request.commitment_dispositions,
            before_target,
            IssueCommitmentTargetV1::Plan {
                reference: request.frozen_ref.clone(),
                candidate_root: request.approval_basis.frozen_candidate_root.clone(),
            },
        ));
        let origin = IssueCommitmentOriginV1::PreparedPlanApproval {
            frozen: request.frozen_ref.clone(),
            candidate: reference.clone(),
            candidate_root: root.clone(),
        };
        let mut facts = projection.issue_plan_facts_from(
            reference,
            root,
            sources,
            origin,
            ancestry,
            correspondence,
        )?;
        if let Some(baseline) = &subject.preparation.baseline {
            let prior = projection.issue_plan_commitment_facts_with_original(baseline)?;
            for endpoint in prior.source_endpoints {
                if !facts
                    .source_endpoints
                    .iter()
                    .any(|e| e.target == endpoint.target)
                {
                    facts.source_endpoints.push(endpoint);
                }
            }
        }
        Ok(Some(facts))
    }
}

impl PlanningCurrentV2 {
    /// Compose a narrow, explicitly selected candidate intent. This is not
    /// admission: App must acquire named originals and run the existing policy.
    pub fn candidate_intent_request(
        &self,
        value: &Value,
        epoch: keelume_model::OperationEpoch,
        workspace: &Sha256Digest,
    ) -> Result<super::PlanCandidateRequestV1, PlanningError> {
        let input = value
            .as_object()
            .ok_or_else(|| invalid("candidate intent must be an object"))?;
        let mut keys = vec![
            "protocol",
            "schema_version",
            "operation_id",
            "route",
            "actor_reference",
            "author_reference",
            "confirmation",
            "previous",
            "candidate",
            "markdown_body",
            "additional_contributions",
        ];
        if value["route"] == "plan_revise" {
            keys.push("revision_basis");
        }
        if input.contains_key("commitment_correspondence") {
            keys.push("commitment_correspondence");
        }
        if input.len() != keys.len()
            || keys.iter().any(|key| !input.contains_key(*key))
            || value["protocol"] != keelume_model::NG_PROTOCOL
            || !matches!(value["schema_version"].as_u64(), Some(1 | 2))
        {
            return Err(invalid(
                "candidate intent requires its exact keelume/1 schema 1 or 2 fields",
            ));
        }
        let mut request = value.clone();
        if value["schema_version"] == 2 {
            // Resolve the author's exact clauses before computing participation's
            // content target. The legacy intent keeps its complete digest refs.
            crate::CoverageCompiler::prepare_responsibility_source_refs(&mut request["candidate"])
                .map_err(invalid)?;
        }
        request["schema_version"] = json!(2);
        request["generation_id"] = json!(self.generation_id);
        request["project_id"] = json!(self.project.id);
        request["operation_epoch"] = json!(epoch);
        request["expected_planning_root"] = json!(self.root);
        request["workspace_binding_digest"] = json!(workspace);
        if let Some(rows) = request.get_mut("commitment_correspondence") {
            for row in rows
                .as_array_mut()
                .ok_or_else(|| invalid("correspondence must be an array"))?
            {
                let map = row
                    .as_object()
                    .ok_or_else(|| invalid("correspondence must be an object"))?;
                if map.len() != 2
                    || !map.contains_key("baseline_original")
                    || !map.contains_key("equivalences")
                {
                    return Err(invalid(
                        "intent correspondence requires baseline_original and equivalences",
                    ));
                }
                let reference =
                    PlanRef::from_json_v1(&bytes(&row["baseline_original"]["reference"])?)
                        .map_err(invalid)?;
                let approved = self
                    .approved(&reference)
                    .ok_or_else(|| invalid("selected correspondence baseline is absent"))?;
                if row["baseline_original"] != approved.as_json() {
                    return Err(invalid(
                        "selected correspondence original differs from the retained approval",
                    ));
                }
                *row = json!({"baseline_approved":reference,
                    "baseline_candidate_root":approved.candidate_content_root(),"equivalences":row["equivalences"]});
            }
        }
        // The human declares participation; only its operation/content envelope
        // is derived. No author, role, confirmation or correspondence is invented.
        request["additional_contributions"] = json!([]);
        let provisional = super::PlanCandidateRequestV1::from_json(&bytes(&request)?)?;
        let target = json!({"kind":"candidate_content","content_root":provisional.candidate_content_root()?});
        let additions = value["additional_contributions"].as_array()
            .ok_or_else(|| invalid("additional_contributions must be an array"))?
            .iter().map(|row| {
                let map = row.as_object().ok_or_else(|| invalid("contribution must be an object"))?;
                if map.len() != 2 || !map.contains_key("declared_reference") || !map.contains_key("role") {
                    return Err(invalid("intent contribution requires declared_reference and role"));
                }
                Ok(json!({"declared_reference":row["declared_reference"],"role":row["role"],
                    "source_operation_epoch":epoch,"source_operation_id":provisional.operation_id(),"target":target}))
            }).collect::<Result<Vec<_>, PlanningError>>()?;
        request["additional_contributions"] = json!(additions);
        super::PlanCandidateRequestV1::from_json(&bytes(&request)?)
    }
}
