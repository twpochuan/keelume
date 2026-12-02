//! Pure, incremental planning replay over explicitly supplied observations.
//! Store still owns event-chain/byte validation and fresh reads. Read-reference
//! selection is not a proof; append_event independently checks the whole fold.

use keelume_model::artifact::{ArtifactRef, PublishedArtifact};
use keelume_model::declaration::DeclarationPayload;
use keelume_model::event::StoredEvent;
use keelume_model::{
    DeclarationState, PlanId, PlanRef, PlanRevision, Project, ProjectId, Sha256Digest, SurveyId,
    canonical::CanonicalPayload, canonicalize_json_value_v1,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CompletedPlanDecisionV1 {
    pub(super) request: super::PlanDecisionRequestV1,
    pub(super) receipt: super::PlanDecisionReceiptV1,
    pub(super) resolved_grant: Option<super::PlanDecisionGrantV1>,
    pub(super) observation: super::PlanAdmissionObservationV1,
}
impl CompletedPlanDecisionV1 {
    pub fn resolved_grant(&self) -> Option<&super::PlanDecisionGrantV1> {
        self.resolved_grant.as_ref()
    }
    pub fn request(&self) -> &super::PlanDecisionRequestV1 {
        &self.request
    }
    pub fn receipt(&self) -> &super::PlanDecisionReceiptV1 {
        &self.receipt
    }
    pub fn match_request(
        &self,
        request: &super::PlanDecisionRequestV1,
    ) -> Result<Option<super::PlanDecisionReceiptV1>, PlanningError> {
        if request.operation_id() != self.request.operation_id() {
            return Ok(None);
        }
        if request != &self.request {
            return Err(PlanningError::new(
                PlanningErrorCode::OperationConflict,
                "operation is bound to a different complete Plan decision original",
            ));
        }
        Ok(Some(self.receipt.clone()))
    }
}

impl PlanningReplayV1 {
    pub fn owns_decision_action(action: &str) -> bool {
        matches!(
            action,
            codec::DECLARED_APPROVAL_ACTION | codec::DECLARED_SELECTION_ACTION
        )
    }
    pub fn decision_input_from_event(
        event: &StoredEvent,
    ) -> Result<
        (
            super::PlanDecisionRequestV1,
            super::PlanAdmissionObservationV1,
        ),
        PlanningError,
    > {
        codec::declared_decision_event(event)
    }
    pub fn decision_history(&self) -> &[CompletedPlanDecisionV1] {
        &self.declared_decisions
    }
    pub fn lookup_decision_operation(
        &self,
        request: &super::PlanDecisionRequestV1,
    ) -> Result<Option<super::PlanDecisionReceiptV1>, PlanningError> {
        let (project, generation) = self.declared_project()?;
        if request.generation_id() != generation || request.project_id() != &project.id {
            return Err(PlanningError::new(
                PlanningErrorCode::GenerationMismatch,
                "decision Project/generation differs",
            ));
        }
        match self
            .declared_decisions
            .iter()
            .find(|row| row.request.operation_id() == request.operation_id())
        {
            Some(completed) => completed.match_request(request),
            None => Ok(None),
        }
    }
    /// App rebuilds the sealed prepared value using the PRE-EVENT Planning and
    /// Review folds and the original persisted observation. No stored proof is
    /// decoded as authority. All fallible checks precede the in-memory commit.
    pub fn append_decision_event(
        &mut self,
        event: &StoredEvent,
        artifact: Option<&PublishedArtifact>,
        prepared: super::PreparedPlanDecisionV1,
    ) -> Result<CompletedPlanDecisionV1, PlanningError> {
        if prepared.previous != self.state
            || self
                .last_event
                .as_ref()
                .is_some_and(|last| event.sequence <= last.sequence)
        {
            return Err(PlanningError::new(
                PlanningErrorCode::InvalidEvent,
                "prepared decision does not extend this exact Planning prefix",
            ));
        }
        let admitted = prepared.bind_artifact(artifact)?;
        let receipt = admitted.completed_receipt(event)?;
        let selection = match &admitted.request {
            super::PlanDecisionRequestV1::Selection(request) => Some(PlanningSelectionFact {
                sequence: event.sequence,
                previous_selection: request.previous_selection.clone(),
                selected_plan: request.selected_plan.clone(),
                event_digest: event.event_digest.clone(),
            }),
            _ => None,
        };
        let selection_commitment = selection
            .as_ref()
            .map(|fact| self.selection_commitment.advance(fact))
            .transpose()?;
        let completed = CompletedPlanDecisionV1 {
            request: admitted.request.clone(),
            receipt: receipt.clone(),
            resolved_grant: admitted.resolved_grant,
            observation: admitted.observation,
        };
        self.state = admitted.next;
        if matches!(
            &completed.request,
            super::PlanDecisionRequestV1::Approval(_)
        ) {
            let target = completed.request.target();
            self.declared_events
                .insert((target.plan_id, target.revision), receipt.event().clone());
        }
        if let Some(fact) = selection {
            self.selections.push(fact);
            self.selection_commitment = selection_commitment.expect("checked selection successor");
        }
        self.declared_decisions.push(completed.clone());
        self.event_source_root = advance_event_source(&self.event_source_root, event);
        self.last_event = Some(PlanningEventCoordinate::from_event(event));
        Ok(completed)
    }
}

use std::collections::BTreeMap;

use super::{
    PlanRevisionRecord, PlanningCommand, PlanningError, PlanningErrorCode, PlanningState,
    PlanningStateRoot, SurveyRevisionRecord,
    codec::{self, DecodedPlanningEvent, decode_planning_event, request_digest},
    reducer::{ValidatedTransition, apply_transition, initial_state, validate_command},
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlanningSelectionFact {
    pub sequence: u64,
    pub previous_selection: Option<PlanRef>,
    pub selected_plan: PlanRef,
    pub event_digest: Sha256Digest,
}

/// Complete owner-produced occurrences, not a partial PlanningState. Store
/// supplies complete same-cut canonical selection events for indexed restore.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlanningSelectionTimeline {
    project_id: ProjectId,
    source: PlanningSourceCut,
    occurrences: Vec<PlanningSelectionFact>,
    commitment: SelectionCommitment,
}

impl PlanningSelectionTimeline {
    pub fn project_id(&self) -> &ProjectId {
        &self.project_id
    }
    pub fn source(&self) -> &PlanningSourceCut {
        &self.source
    }
    pub fn occurrences(&self) -> &[PlanningSelectionFact] {
        &self.occurrences
    }
    pub fn selected_plan(&self) -> Option<&PlanRef> {
        self.occurrences.last().map(|fact| &fact.selected_plan)
    }

    pub(super) fn selection_successor(
        &self,
        event: &StoredEvent,
        decoded: &DecodedPlanningEvent,
        previous: &SelectionCommitment,
    ) -> Result<Self, PlanningError> {
        let fact = selection_fact(event, decoded).ok_or_else(current_cache_error)?;
        if &self.commitment != previous
            || self.source.sequence.checked_add(1) != Some(event.sequence)
            || self.source.event_digest != event.previous_digest
            || fact.previous_selection.as_ref() != self.selected_plan()
        {
            return Err(current_cache_error());
        }
        let mut next = self.clone();
        next.commitment = next.commitment.advance(&fact)?;
        next.occurrences.push(fact);
        next.source = PlanningSourceCut {
            sequence: event.sequence,
            event_digest: Some(event.event_digest.clone()),
        };
        Ok(next)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct SelectionCommitment {
    count: u64,
    digest: Sha256Digest,
}

impl SelectionCommitment {
    fn empty() -> Self {
        Self {
            count: 0,
            digest: crate::compile::sha256(b"keelume-planning-selection-sequence-v1"),
        }
    }

    fn advance(&self, fact: &PlanningSelectionFact) -> Result<Self, PlanningError> {
        Ok(Self {
            count: self.count.checked_add(1).ok_or_else(current_cache_error)?,
            digest: crate::compile::sha256(
                &[
                    self.digest.as_str().as_bytes(),
                    &fact.sequence.to_be_bytes(),
                    fact.event_digest.as_str().as_bytes(),
                ]
                .concat(),
            ),
        })
    }
}

fn selection_fact(
    event: &StoredEvent,
    decoded: &DecodedPlanningEvent,
) -> Option<PlanningSelectionFact> {
    match &decoded.command {
        PlanningCommand::SelectPlan {
            previous_selection,
            selected_plan,
        } => Some(PlanningSelectionFact {
            sequence: event.sequence,
            previous_selection: previous_selection.clone(),
            selected_plan: selected_plan.clone(),
            event_digest: event.event_digest.clone(),
        }),
        _ => None,
    }
}

/// Common ledger cut supplied by the caller, not a Store freshness proof.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanningSourceCut {
    pub sequence: u64,
    pub event_digest: Option<Sha256Digest>,
}

/// Typed decoding of an opaque index row, not proof of source completeness.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PlanningRevisionSummary {
    Plan(PlanRevisionRecord),
    Survey(SurveyRevisionRecord),
}

impl PlanningRevisionSummary {
    pub fn artifact(&self) -> &ArtifactRef {
        match self {
            Self::Plan(row) => &row.artifact,
            Self::Survey(row) => &row.artifact,
        }
    }

    pub fn encode_payload(&self) -> Result<CanonicalPayload, PlanningError> {
        let value = match self {
            Self::Plan(row) => {
                serde_json::json!({"schema_version":if row.participant_basis.is_some() {3} else {1},"kind":"plan","record":row})
            }
            Self::Survey(row) => {
                serde_json::json!({"schema_version":1,"kind":"survey","record":row})
            }
        };
        CanonicalPayload::new(
            canonicalize_json_value_v1(&value).map_err(|_| current_cache_error())?,
        )
        .map_err(|_| current_cache_error())
    }

    pub fn decode_payload(payload: &CanonicalPayload) -> Result<Self, PlanningError> {
        let wire: WirePlanningSummary =
            serde_json::from_slice(payload.as_bytes()).map_err(|_| current_cache_error())?;
        if !matches!(wire.schema_version, 1 | 3) {
            return Err(current_cache_error());
        }
        let row = wire.record;
        let participant_basis = row
            .participant_basis
            .map(|value| {
                crate::identity::ParticipantBasisV3::from_json(value)
                    .map_err(|_| current_cache_error())
            })
            .transpose()?;
        if (wire.schema_version == 3) != participant_basis.is_some()
            || (participant_basis.is_some() && wire.kind != "plan")
        {
            return Err(current_cache_error());
        }
        let artifact = ArtifactRef {
            protocol: row.artifact.protocol,
            generation_id: keelume_model::GenerationId::new(row.artifact.generation_id)
                .map_err(|_| current_cache_error())?,
            path: row.artifact.path,
            raw_digest: cache_digest(row.artifact.raw_digest)?,
            content_digest: cache_digest(row.artifact.content_digest)?,
            semantic_digest: cache_digest(row.artifact.semantic_digest)?,
        };
        let semantic_digest = cache_digest(row.semantic_digest)?;
        if semantic_digest != artifact.semantic_digest {
            return Err(current_cache_error());
        }
        let state = match row.state.as_str() {
            "draft" => DeclarationState::Draft,
            "frozen" => DeclarationState::Frozen,
            "approved" => DeclarationState::Approved,
            "superseded" => DeclarationState::Superseded,
            _ => return Err(current_cache_error()),
        };
        let plan_ref = |value: serde_json::Value| {
            PlanRef::from_json_v1(
                &canonicalize_json_value_v1(&value).map_err(|_| current_cache_error())?,
            )
            .map_err(|_| current_cache_error())
        };
        let survey_ref =
            |value: serde_json::Value| -> Result<super::SurveyRevisionRef, PlanningError> {
                let wire: WireSummarySurveyRef =
                    serde_json::from_value(value).map_err(|_| current_cache_error())?;
                Ok(super::SurveyRevisionRef {
                    survey_id: SurveyId::new(wire.survey_id).map_err(|_| current_cache_error())?,
                    revision: keelume_model::Revision::new(wire.revision)
                        .map_err(|_| current_cache_error())?,
                })
            };
        let summary = match wire.kind.as_str() {
            "plan" => Self::Plan(PlanRevisionRecord {
                declared: None,
                declared_approval: None,
                participant_basis,
                reference: plan_ref(row.reference)?,
                state,
                artifact,
                semantic_digest,
                previous: row.previous.map(plan_ref).transpose()?,
            }),
            "survey" => Self::Survey(SurveyRevisionRecord {
                reference: survey_ref(row.reference)?,
                state,
                artifact,
                semantic_digest,
                previous: row.previous.map(survey_ref).transpose()?,
            }),
            _ => return Err(current_cache_error()),
        };
        if summary.encode_payload()?.as_bytes() != payload.as_bytes() {
            return Err(current_cache_error());
        }
        Ok(summary)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WirePlanningSummary {
    schema_version: u64,
    kind: String,
    record: WireSummaryRecord,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireSummaryRecord {
    #[serde(default)]
    participant_basis: Option<serde_json::Value>,
    reference: serde_json::Value,
    state: String,
    artifact: WireSummaryArtifact,
    semantic_digest: String,
    previous: Option<serde_json::Value>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireSummaryArtifact {
    protocol: String,
    generation_id: String,
    path: String,
    raw_digest: String,
    content_digest: String,
    semantic_digest: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireSummarySurveyRef {
    survey_id: String,
    revision: u64,
}

/// The last owner event is independent of the latest revision: a selection can
/// add no revision and even leave the root unchanged.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanningEventCoordinate {
    sequence: u64,
    event_digest: Sha256Digest,
    operation_id: Sha256Digest,
}

impl PlanningEventCoordinate {
    fn from_event(event: &StoredEvent) -> Self {
        Self {
            sequence: event.sequence,
            event_digest: event.event_digest.clone(),
            operation_id: event.operation_id.clone(),
        }
    }
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    pub fn event_digest(&self) -> &Sha256Digest {
        &self.event_digest
    }
    pub fn operation_id(&self) -> &Sha256Digest {
        &self.operation_id
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct PlanningCurrentCheckpoint {
    schema_version: u64,
    producer: String,
    project_id: ProjectId,
    source: PlanningSourceCut,
    last_event: Option<PlanningEventCoordinate>,
    selected_plan: Option<PlanRef>,
    root: PlanningStateRoot,
    selections: SelectionCommitment,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WirePlanningCheckpoint {
    schema_version: u64,
    producer: String,
    project_id: String,
    source: WirePlanningCut,
    last_event: Option<WirePlanningCoordinate>,
    selected_plan: Option<serde_json::Value>,
    root: String,
    selections: WireSelectionCommitment,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireSelectionCommitment {
    count: u64,
    digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WirePlanningCut {
    sequence: u64,
    event_digest: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WirePlanningCoordinate {
    sequence: u64,
    event_digest: String,
    operation_id: String,
}

/// A sealed read projection, deliberately not a partial PlanningState or an
/// operation receipt. Historical callers still require the complete fold.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlanningCurrentReadBasis {
    checkpoint: PlanningCurrentCheckpoint,
    plans: BTreeMap<PlanId, PlanRevisionRecord>,
    surveys: BTreeMap<SurveyId, SurveyRevisionRecord>,
    selected: Option<PlanRevisionRecord>,
}

impl PlanningCurrentReadBasis {
    pub fn current_checkpoint(&self) -> Result<CanonicalPayload, PlanningError> {
        encode_current_checkpoint(&self.checkpoint)
    }

    /// Carry the checked owner through an unrelated canonical successor.
    /// Planning transitions still need their owner reducer, never a fabricated
    /// partial historical state. False asks the caller for its original full path.
    pub fn advance_unrelated(&mut self, event: &StoredEvent) -> Result<bool, PlanningError> {
        if self.checkpoint.source.sequence.checked_add(1) != Some(event.sequence)
            || self.checkpoint.source.event_digest != event.previous_digest
        {
            return Err(current_cache_error());
        }
        if event.action.as_str().starts_with("keelume.planning.") {
            return Ok(false);
        }
        self.checkpoint.source = PlanningSourceCut {
            sequence: event.sequence,
            event_digest: Some(event.event_digest.clone()),
        };
        Ok(true)
    }
    pub fn project_id(&self) -> &ProjectId {
        &self.checkpoint.project_id
    }
    pub fn source(&self) -> &PlanningSourceCut {
        &self.checkpoint.source
    }
    pub fn root(&self) -> &PlanningStateRoot {
        &self.checkpoint.root
    }
    pub fn selected(&self) -> Option<&PlanRevisionRecord> {
        self.selected.as_ref()
    }
    pub fn latest_plan(&self, id: &PlanId) -> Option<&PlanRevisionRecord> {
        self.plans.get(id)
    }
    pub fn latest_survey(&self, id: &SurveyId) -> Option<&SurveyRevisionRecord> {
        self.surveys.get(id)
    }
}

/// An untrusted lookup plan until finish checks the exact canonical anchor.
/// Store/App must supply complete same-cut rows and the owner completion
/// marker, including explicit empty coverage. Root arithmetic cannot prove
/// that a caller chose the actual last owner event in the canonical prefix.
pub struct PlanningCurrentRestore {
    candidate: PlanningCurrentReadBasis,
    state: PlanningState,
}

/// Complete revision rows validated against one current checkpoint and its
/// canonical anchor. This is a new-command basis, not historical replay proof.
/// The full state stays private; read consumers discard it after restoration.
#[derive(Debug)]
pub struct PlanningPublicationBasis {
    pub(super) state: PlanningState,
    current: PlanningCurrentReadBasis,
    selections: Option<PlanningSelectionTimeline>,
}

impl PlanningPublicationBasis {
    pub fn source(&self) -> &PlanningSourceCut {
        self.current.source()
    }

    pub fn advance_unrelated(&mut self, event: &StoredEvent) -> Result<bool, PlanningError> {
        let advanced = self.current.advance_unrelated(event)?;
        if advanced && let Some(timeline) = self.selections.as_mut() {
            timeline.source = self.current.source().clone();
        }
        Ok(advanced)
    }

    /// Canonical event identities plus the complete-set commitment. The caller
    /// retains Store's source/completeness guard; this is not freshness proof.
    pub fn with_selection_events(mut self, events: &[StoredEvent]) -> Result<Self, PlanningError> {
        let checkpoint = &self.current.checkpoint;
        let mut commitment = SelectionCommitment::empty();
        let mut occurrences: Vec<PlanningSelectionFact> = Vec::with_capacity(events.len());
        for event in events {
            let decoded = checked_event_identity(event, None)?;
            let fact = selection_fact(event, &decoded).ok_or_else(current_cache_error)?;
            if fact.sequence == 0
                || fact.sequence > checkpoint.source.sequence
                || (fact.sequence == checkpoint.source.sequence
                    && Some(&fact.event_digest) != checkpoint.source.event_digest.as_ref())
                || occurrences
                    .last()
                    .is_some_and(|last| last.sequence >= fact.sequence)
                || fact.previous_selection.as_ref()
                    != occurrences.last().map(|last| &last.selected_plan)
                || checkpoint
                    .last_event
                    .as_ref()
                    .is_none_or(|last| last.sequence < fact.sequence)
            {
                return Err(current_cache_error());
            }
            commitment = commitment.advance(&fact)?;
            occurrences.push(fact);
        }
        if commitment != checkpoint.selections
            || occurrences.last().map(|fact| &fact.selected_plan)
                != checkpoint.selected_plan.as_ref()
        {
            return Err(current_cache_error());
        }
        self.selections = Some(PlanningSelectionTimeline {
            project_id: checkpoint.project_id.clone(),
            source: checkpoint.source.clone(),
            occurrences,
            commitment,
        });
        Ok(self)
    }

    pub fn selection_timeline(&self) -> Option<&PlanningSelectionTimeline> {
        self.selections.as_ref()
    }

    pub(super) fn selection_commitment(&self) -> Result<&SelectionCommitment, PlanningError> {
        self.selections
            .as_ref()
            .map(|timeline| &timeline.commitment)
            .ok_or_else(current_cache_error)
    }

    pub fn into_current(self) -> PlanningCurrentReadBasis {
        self.current
    }
}

impl PlanningCurrentRestore {
    pub fn prepare<'a>(
        project: &ProjectId,
        source: &PlanningSourceCut,
        payload: &CanonicalPayload,
        plans: impl IntoIterator<Item = &'a PlanRevisionRecord>,
        surveys: impl IntoIterator<Item = &'a SurveyRevisionRecord>,
    ) -> Result<Self, PlanningError> {
        let wire: WirePlanningCheckpoint =
            serde_json::from_slice(payload.as_bytes()).map_err(|_| current_cache_error())?;
        let checkpoint = PlanningCurrentCheckpoint {
            schema_version: wire.schema_version,
            producer: wire.producer,
            project_id: ProjectId::new(wire.project_id).map_err(|_| current_cache_error())?,
            source: PlanningSourceCut {
                sequence: wire.source.sequence,
                event_digest: wire.source.event_digest.map(cache_digest).transpose()?,
            },
            last_event: wire
                .last_event
                .map(|row| {
                    Ok::<_, PlanningError>(PlanningEventCoordinate {
                        sequence: row.sequence,
                        event_digest: cache_digest(row.event_digest)?,
                        operation_id: cache_digest(row.operation_id)?,
                    })
                })
                .transpose()?,
            selected_plan: wire
                .selected_plan
                .map(|value| {
                    PlanRef::from_json_v1(
                        &canonicalize_json_value_v1(&value).map_err(|_| current_cache_error())?,
                    )
                    .map_err(|_| current_cache_error())
                })
                .transpose()?,
            root: PlanningStateRoot(cache_digest(wire.root)?),
            selections: SelectionCommitment {
                count: wire.selections.count,
                digest: cache_digest(wire.selections.digest)?,
            },
        };
        validate_current_cut(&checkpoint)?;
        if &checkpoint.project_id != project
            || &checkpoint.source != source
            || encode_current_checkpoint(&checkpoint)?.as_bytes() != payload.as_bytes()
        {
            return Err(current_cache_error());
        }
        let state =
            checked_revision_state(project, checkpoint.selected_plan.as_ref(), plans, surveys)?;
        if state.root != checkpoint.root
            || (checkpoint.last_event.is_none()
                && (!state.plans.is_empty()
                    || !state.surveys.is_empty()
                    || state.selected_plan.is_some()))
        {
            return Err(current_cache_error());
        }
        let selected = state.selected_plan.as_ref().and_then(|reference| {
            state
                .plans
                .get(&reference.plan_id)?
                .iter()
                .find(|row| &row.reference == reference)
                .cloned()
        });
        let latest_plans = state
            .plans
            .iter()
            .filter_map(|(id, rows)| rows.last().map(|row| (id.clone(), row.clone())))
            .collect();
        let latest_surveys = state
            .surveys
            .iter()
            .filter_map(|(id, rows)| rows.last().map(|row| (id.clone(), row.clone())))
            .collect();
        Ok(Self {
            state,
            candidate: PlanningCurrentReadBasis {
                checkpoint,
                plans: latest_plans,
                surveys: latest_surveys,
                selected,
            },
        })
    }

    pub fn anchor(&self) -> Option<&PlanningEventCoordinate> {
        self.candidate.checkpoint.last_event.as_ref()
    }

    /// Checks header/artifact, original actor/request self-consistency and the
    /// independently recomputed complete root. This does not re-run historical
    /// SourceRef preservation, authorize a mutation, or compare the anchor's
    /// historical workspace binding with today's Git binding.
    pub fn finish(
        self,
        event: Option<&StoredEvent>,
        artifact: Option<&PublishedArtifact>,
    ) -> Result<PlanningCurrentReadBasis, PlanningError> {
        self.finish_publication(event, artifact)
            .map(PlanningPublicationBasis::into_current)
    }

    /// Same complete-row and anchor checks as read restoration. The caller
    /// must retain Store's sealed completeness/freshness at the identical cut;
    /// new commands still undergo the original policy and predecessor checks.
    pub fn finish_publication(
        self,
        event: Option<&StoredEvent>,
        artifact: Option<&PublishedArtifact>,
    ) -> Result<PlanningPublicationBasis, PlanningError> {
        validate_summary_anchor(
            &self.state,
            &self.candidate.checkpoint.last_event,
            event,
            artifact,
        )?;
        Ok(PlanningPublicationBasis {
            state: self.state,
            current: self.candidate,
            selections: None,
        })
    }
}

/// Complete original-cut revision inventory; read-only, never new-command authority.
pub struct PlanningHistoryBasis {
    state: PlanningState,
    source: PlanningSourceCut,
}

impl PlanningHistoryBasis {
    pub fn selected(&self) -> Option<&PlanRevisionRecord> {
        let reference = self.state.selected_plan()?;
        self.state
            .plans
            .get(&reference.plan_id)?
            .iter()
            .find(|record| &record.reference == reference)
    }

    pub fn prepare<'a>(
        project: &ProjectId,
        source: &PlanningSourceCut,
        plans: impl IntoIterator<Item = &'a PlanRevisionRecord>,
        surveys: impl IntoIterator<Item = &'a SurveyRevisionRecord>,
        event: Option<&StoredEvent>,
        artifact: Option<&PublishedArtifact>,
    ) -> Result<Self, PlanningError> {
        if (source.sequence == 0) != source.event_digest.is_none()
            || event.is_some_and(|event| {
                event.sequence == 0
                    || event.sequence > source.sequence
                    || (event.sequence == source.sequence
                        && Some(&event.event_digest) != source.event_digest.as_ref())
            })
        {
            return Err(current_cache_error());
        }
        let selected = event
            .map(|event| checked_event_identity(event, artifact))
            .transpose()?
            .and_then(|decoded| decoded.resulting_selected_plan);
        let state = checked_revision_state(project, selected.as_ref(), plans, surveys)?;
        if event.is_none() && (!state.plans.is_empty() || !state.surveys.is_empty()) {
            return Err(current_cache_error());
        }
        let anchor = event.map(PlanningEventCoordinate::from_event);
        validate_summary_anchor(&state, &anchor, event, artifact)?;
        Ok(Self {
            state,
            source: source.clone(),
        })
    }
    pub fn source(&self) -> &PlanningSourceCut {
        &self.source
    }
    pub(crate) fn checked_state(&self) -> &PlanningState {
        &self.state
    }
}

fn checked_revision_state<'a>(
    project: &ProjectId,
    selected: Option<&PlanRef>,
    plans: impl IntoIterator<Item = &'a PlanRevisionRecord>,
    surveys: impl IntoIterator<Item = &'a SurveyRevisionRecord>,
) -> Result<PlanningState, PlanningError> {
    let mut complete_plans: BTreeMap<PlanId, Vec<PlanRevisionRecord>> = BTreeMap::new();
    let mut complete_surveys: BTreeMap<SurveyId, Vec<SurveyRevisionRecord>> = BTreeMap::new();
    let root = super::reducer::state_root_from_rows(
        project,
        selected,
        plans.into_iter().inspect(|row| {
            complete_plans
                .entry(row.reference.plan_id.clone())
                .or_default()
                .push((*row).clone());
        }),
        surveys.into_iter().inspect(|row| {
            complete_surveys
                .entry(row.reference.survey_id.clone())
                .or_default()
                .push((*row).clone());
        }),
    )?;
    if selected.is_some_and(|reference| {
        complete_plans
            .get(&reference.plan_id)
            .and_then(|rows| rows.iter().find(|row| &row.reference == reference))
            .is_none_or(|row| row.state != DeclarationState::Approved)
    }) {
        return Err(current_cache_error());
    }
    Ok(PlanningState {
        project_id: project.clone(),
        plans: complete_plans,
        surveys: complete_surveys,
        selected_plan: selected.cloned(),
        root,
    })
}

fn validate_summary_anchor(
    state: &PlanningState,
    anchor: &Option<PlanningEventCoordinate>,
    event: Option<&StoredEvent>,
    artifact: Option<&PublishedArtifact>,
) -> Result<(), PlanningError> {
    match (anchor, event) {
        (None, None) if artifact.is_none() => {}
        (Some(coordinate), Some(event)) => {
            if coordinate != &PlanningEventCoordinate::from_event(event)
                || codec::event_artifact_reference(event)? != artifact.map(|a| &a.reference)
            {
                return Err(current_cache_error());
            }
            let decoded = checked_event_identity(event, artifact)?;
            if decoded.resulting_root != state.root
                || decoded.resulting_selected_plan != state.selected_plan
            {
                return Err(current_cache_error());
            }
            let (previous_plan, previous_survey) = match &decoded.command {
                PlanningCommand::SavePlanDraft { previous, .. } => (previous.clone(), None),
                PlanningCommand::FreezePlan { previous, .. } => (Some(previous.clone()), None),
                PlanningCommand::ReviseFrozenPlan { authorization, .. } => {
                    (Some(authorization.previous_frozen().clone()), None)
                }
                PlanningCommand::ApprovePlan { authorization, .. } => {
                    (Some(authorization.reviewed_frozen().clone()), None)
                }
                PlanningCommand::SupersedePlan { authorization, .. } => {
                    (Some(authorization.previous_approved().clone()), None)
                }
                PlanningCommand::SaveSurveyDraft { previous, .. } => (None, previous.clone()),
                PlanningCommand::SelectPlan { selected_plan, .. } => {
                    if Some(selected_plan) != state.selected_plan.as_ref() {
                        return Err(current_cache_error());
                    }
                    (None, None)
                }
            };
            match artifact.map(|artifact| (&artifact.payload, &artifact.reference)) {
                Some((DeclarationPayload::Plan(plan), reference)) => {
                    let expected = PlanRevisionRecord {
                        declared: None,
                        declared_approval: None,
                        participant_basis: decoded.participant_basis.clone(),
                        reference: PlanRef {
                            plan_id: plan.id.clone(),
                            revision: plan.revision,
                        },
                        state: plan.state,
                        artifact: reference.clone(),
                        semantic_digest: reference.semantic_digest.clone(),
                        previous: previous_plan,
                    };
                    if plan.project_id != state.project_id
                        || state.plans.get(&plan.id).and_then(|rows| rows.last()) != Some(&expected)
                    {
                        return Err(current_cache_error());
                    }
                }
                Some((DeclarationPayload::Survey(survey), reference)) => {
                    let expected = SurveyRevisionRecord {
                        reference: super::SurveyRevisionRef {
                            survey_id: survey.id.clone(),
                            revision: survey.revision,
                        },
                        state: survey.state,
                        artifact: reference.clone(),
                        semantic_digest: reference.semantic_digest.clone(),
                        previous: previous_survey,
                    };
                    if survey.project_id != state.project_id
                        || state.surveys.get(&survey.id).and_then(|rows| rows.last())
                            != Some(&expected)
                    {
                        return Err(current_cache_error());
                    }
                }
                None => {}
                _ => return Err(current_cache_error()),
            }
        }
        _ => return Err(current_cache_error()),
    }

    Ok(())
}

fn cache_digest(value: String) -> Result<Sha256Digest, PlanningError> {
    Sha256Digest::new(value).map_err(|_| current_cache_error())
}

fn current_cache_error() -> PlanningError {
    PlanningError::new(
        PlanningErrorCode::InvalidEvent,
        "Planning current cache is inconsistent",
    )
}

fn validate_current_cut(checkpoint: &PlanningCurrentCheckpoint) -> Result<(), PlanningError> {
    if checkpoint.schema_version != 2
        || checkpoint.producer != "keelume-planning-current-v2"
        || (checkpoint.selections.count == 0
            && checkpoint.selections != SelectionCommitment::empty())
        || (checkpoint.selections.count == 0) != checkpoint.selected_plan.is_none()
        || (checkpoint.source.sequence == 0) != checkpoint.source.event_digest.is_none()
        || checkpoint.last_event.as_ref().is_some_and(|last| {
            last.sequence == 0
                || last.sequence > checkpoint.source.sequence
                || (last.sequence == checkpoint.source.sequence
                    && Some(&last.event_digest) != checkpoint.source.event_digest.as_ref())
        })
    {
        return Err(current_cache_error());
    }
    Ok(())
}

fn encode_current_checkpoint(
    checkpoint: &PlanningCurrentCheckpoint,
) -> Result<CanonicalPayload, PlanningError> {
    let value = serde_json::to_value(checkpoint).map_err(|_| current_cache_error())?;
    CanonicalPayload::new(canonicalize_json_value_v1(&value).map_err(|_| current_cache_error())?)
        .map_err(|_| current_cache_error())
}

pub(crate) struct PlanningSnapshot {
    pub state: PlanningState,
    pub selections: PlanningSelectionTimeline,
}

/// An owner-checked planning projection, not a current Store authority handle.
/// The caller supplies the Project ID and planning events in ledger order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlanningReplayV1 {
    pub(super) declared_decisions: Vec<CompletedPlanDecisionV1>,
    pub(super) declared_context: Option<(Project, keelume_model::GenerationId)>,
    pub(super) declared_events:
        BTreeMap<(PlanId, keelume_model::Revision), keelume_model::event::EventReceipt>,
    state: PlanningState,
    selections: Vec<PlanningSelectionFact>,
    pub(super) selection_commitment: SelectionCommitment,
    event_source_root: Sha256Digest,
    last_event: Option<PlanningEventCoordinate>,
    // Transient facts from the original fold, never a new authority/index or
    // changed legacy root. Retain unique actors only until a V3 basis exists.
    pub(super) legacy_plan_authors: BTreeMap<PlanId, Vec<keelume_model::ActorRef>>,
}

/// Completed owner fold, not pending replay state or a Store freshness proof.
/// Only append_event can construct it. A loader may retain only the target
/// operation/origin result, without cloning the whole historical state.
///
/// ```compile_fail
/// use keelume_engine::planning::draft::ReplayedPlanningEventV1;
/// use keelume_model::event::StoredEvent;
/// fn forge(event: StoredEvent) -> ReplayedPlanningEventV1 {
///     ReplayedPlanningEventV1 { event, decoded: todo!() }
/// }
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplayedPlanningEventV1 {
    event: StoredEvent,
    decoded: DecodedPlanningEvent,
}

impl ReplayedPlanningEventV1 {
    /// A completed full fold produces this immutable row; it retains no event
    /// body in the index. Selection deliberately produces no revision row.
    pub fn revision_summary(&self) -> Option<PlanningRevisionSummary> {
        revision_summary(&self.decoded)
    }
    /// Retention selection only; this does not create or validate authority.
    pub fn is_plan_revision(&self, reference: &PlanRef) -> bool {
        self.event.action.as_str() == codec::PLAN_ACTION
            && self.event.subjects.as_slice()
                == [keelume_model::ObjectRef::PlanRevision {
                    plan_id: reference.plan_id.clone(),
                    revision: reference.revision,
                }]
    }

    pub fn event(&self) -> &StoredEvent {
        &self.event
    }

    /// Revalidate the original, later artifact read against the complete fold's
    /// event and decoded identity. No raw replay authorization is returned.
    pub fn validate_reloaded(
        &self,
        event: &StoredEvent,
        artifact: Option<&PublishedArtifact>,
    ) -> Result<(), PlanningError> {
        let decoded = decode_planning_event(event, artifact)?;
        if event != &self.event || decoded != self.decoded {
            return Err(PlanningError::new(
                PlanningErrorCode::InvalidEvent,
                "reloaded planning event differs from its completed replay",
            ));
        }
        Ok(())
    }
}

fn revision_summary(decoded: &DecodedPlanningEvent) -> Option<PlanningRevisionSummary> {
    let artifact = decoded.artifact.clone()?;
    let (plan, previous) = match &decoded.command {
        PlanningCommand::SavePlanDraft {
            candidate,
            previous,
            ..
        } => (candidate, previous.clone()),
        PlanningCommand::FreezePlan {
            candidate,
            previous,
            ..
        } => (candidate, Some(previous.clone())),
        PlanningCommand::ReviseFrozenPlan {
            candidate,
            authorization,
            ..
        } => (candidate, Some(authorization.previous_frozen().clone())),
        PlanningCommand::ApprovePlan {
            candidate,
            authorization,
            ..
        } => (candidate, Some(authorization.reviewed_frozen().clone())),
        PlanningCommand::SupersedePlan {
            candidate,
            authorization,
            ..
        } => (candidate, Some(authorization.previous_approved().clone())),
        PlanningCommand::SaveSurveyDraft {
            candidate,
            previous,
            ..
        } => {
            return Some(PlanningRevisionSummary::Survey(SurveyRevisionRecord {
                reference: super::SurveyRevisionRef {
                    survey_id: candidate.id.clone(),
                    revision: candidate.revision,
                },
                state: candidate.state,
                semantic_digest: artifact.semantic_digest.clone(),
                artifact,
                previous: previous.clone(),
            }));
        }
        PlanningCommand::SelectPlan { .. } => return None,
    };
    Some(PlanningRevisionSummary::Plan(PlanRevisionRecord {
        declared: None,
        declared_approval: None,
        participant_basis: decoded.participant_basis.clone(),
        reference: PlanRef {
            plan_id: plan.id.clone(),
            revision: plan.revision,
        },
        state: plan.state,
        semantic_digest: artifact.semantic_digest.clone(),
        artifact,
        previous,
    }))
}

#[derive(Clone, Debug)]
pub struct PlanningCurrentUpdate {
    checkpoint: CanonicalPayload,
    revision: Option<PlanningRevisionSummary>,
}

impl PlanningCurrentUpdate {
    pub fn checkpoint(&self) -> &CanonicalPayload {
        &self.checkpoint
    }
    pub fn revision_summary(&self) -> Option<&PlanningRevisionSummary> {
        self.revision.as_ref()
    }
}

// Only the checked prepared transition supplies a complete next state here.
pub(super) fn prepared_current_update(
    next: &PlanningState,
    event: &StoredEvent,
    decoded: &DecodedPlanningEvent,
    previous_selections: &SelectionCommitment,
) -> Result<PlanningCurrentUpdate, PlanningError> {
    let selections = match selection_fact(event, decoded) {
        Some(fact) => previous_selections.advance(&fact)?,
        None => previous_selections.clone(),
    };
    let checkpoint = PlanningCurrentCheckpoint {
        schema_version: 2,
        producer: "keelume-planning-current-v2".into(),
        project_id: next.project_id.clone(),
        source: PlanningSourceCut {
            sequence: event.sequence,
            event_digest: Some(event.event_digest.clone()),
        },
        last_event: Some(PlanningEventCoordinate::from_event(event)),
        selected_plan: next.selected_plan.clone(),
        root: next.root.clone(),
        selections,
    };
    validate_current_cut(&checkpoint)?;
    Ok(PlanningCurrentUpdate {
        checkpoint: encode_current_checkpoint(&checkpoint)?,
        revision: revision_summary(decoded),
    })
}

impl PlanningReplayV1 {
    /// Classify the closed owner action set without exposing wire decoding.
    pub fn owns_action(action: &str) -> bool {
        codec::is_planning_action(action) || Self::owns_candidate_action(action)
    }

    pub fn into_state(self) -> PlanningState {
        self.state
    }

    /// Incremental Project selection over each original referenced-artifact
    /// read. The candidate is ordinary data, not a replay or authority proof.
    pub fn select_project_artifact(
        project: &mut Option<Project>,
        artifact: &PublishedArtifact,
    ) -> Result<(), PlanningError> {
        if let DeclarationPayload::Project(candidate) = &artifact.payload {
            let expected = crate::Compiler::semantic_projection(&DeclarationPayload::Project(
                candidate.clone(),
            ))
            .map_err(|error| {
                PlanningError::new(PlanningErrorCode::ProjectMismatch, error.to_string())
            })?;
            if expected != artifact.semantic_json.as_bytes() {
                return Err(PlanningError::new(
                    PlanningErrorCode::ProjectMismatch,
                    "Project artifact semantic projection is invalid",
                ));
            }
            match project {
                None => *project = Some(candidate.clone()),
                Some(existing) if existing == candidate => {}
                Some(_) => {
                    return Err(PlanningError::new(
                        PlanningErrorCode::ProjectMismatch,
                        "Store authority references multiple Projects",
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn from_referenced_project(project: Option<Project>) -> Result<Self, PlanningError> {
        Self::new(
            project
                .ok_or_else(|| {
                    PlanningError::new(
                        PlanningErrorCode::ProjectMismatch,
                        "Store authority does not reference a Project",
                    )
                })?
                .id,
        )
    }

    pub fn new(project_id: ProjectId) -> Result<Self, PlanningError> {
        Ok(Self {
            declared_context: None,
            declared_decisions: Vec::new(),
            declared_events: BTreeMap::new(),
            state: initial_state(project_id)?,
            selections: Vec::new(),
            selection_commitment: SelectionCommitment::empty(),
            event_source_root: event_source_seed(),
            last_event: None,
            legacy_plan_authors: BTreeMap::new(),
        })
    }

    pub fn state(&self) -> &PlanningState {
        &self.state
    }

    /// Compact output from the complete owner fold. The caller binds the common
    /// Store cut; revision rows belong in the historical index, not this payload.
    pub fn current_checkpoint(
        &self,
        source: PlanningSourceCut,
    ) -> Result<CanonicalPayload, PlanningError> {
        let checkpoint = PlanningCurrentCheckpoint {
            schema_version: 2,
            producer: "keelume-planning-current-v2".into(),
            project_id: self.state.project_id.clone(),
            source,
            last_event: self.last_event.clone(),
            selected_plan: self.state.selected_plan.clone(),
            root: self.state.root.clone(),
            selections: self.selection_commitment.clone(),
        };
        validate_current_cut(&checkpoint)?;
        encode_current_checkpoint(&checkpoint)
    }

    pub fn selections(&self) -> &[PlanningSelectionFact] {
        &self.selections
    }

    /// Bind this checked fold to the same Store-validated history observation.
    /// This is not a replacement for canonical byte/hash-chain verification or
    /// a claim of freshness. Every owner event contributes, including repeated
    /// selections that preserve the state root; unrelated owners do not.
    pub fn validate_event_source(&self, events: &[StoredEvent]) -> Result<(), PlanningError> {
        let observed = events
            .iter()
            .filter(|event| {
                event.action.as_str().starts_with("keelume.planning.")
                    || Self::owns_candidate_action(event.action.as_str())
            })
            .fold(event_source_seed(), |root, event| {
                advance_event_source(&root, event)
            });
        if self.event_source_root != observed {
            return Err(PlanningError::new(
                PlanningErrorCode::InvalidEvent,
                "planning replay differs from supplied event source",
            ));
        }
        Ok(())
    }

    /// Preserve the original event-header checks before reading its artifact.
    /// No command or private replay authorization escapes this selection.
    pub fn event_artifact_reference(
        event: &StoredEvent,
    ) -> Result<Option<&ArtifactRef>, PlanningError> {
        if Self::owns_candidate_action(event.action.as_str()) {
            codec::declared_event_request(event)?;
            return Ok(event.artifacts.first());
        }
        codec::event_artifact_reference(event)
    }

    /// Select the second, predecessor read only after the original actor,
    /// request, state-root and transition checks. This is just a read request.
    pub fn preserved_plan_artifact_reference(
        &self,
        event: &StoredEvent,
        artifact: Option<&PublishedArtifact>,
    ) -> Result<Option<ArtifactRef>, PlanningError> {
        let (decoded, _) =
            checked_transition(&self.state, event, artifact, self.legacy_authors_for(event))?;
        preserved_plan_artifact_reference(&self.state, &decoded.command)
    }

    /// Recheck the complete event fold, including the loaded artifact bindings,
    /// preserved sources and resulting roots. Failure leaves the receiver intact.
    /// Supplied values are observations, not proof of Store reads or freshness.
    pub fn append_event(
        &self,
        _event: &StoredEvent,
        _artifact: Option<&PublishedArtifact>,
        _preserved_plan: Option<&PublishedArtifact>,
    ) -> Result<ReplayedPlanningEventV1, PlanningError> {
        // Retired event binding is not a DeclaredRef conversion or an Exact path.
        Err(not_yet_migrated())
    }

    pub(crate) fn into_snapshot(self) -> PlanningSnapshot {
        let selections = PlanningSelectionTimeline {
            project_id: self.state.project_id.clone(),
            source: PlanningSourceCut {
                sequence: self.last_event.as_ref().map_or(0, |event| event.sequence),
                event_digest: self
                    .last_event
                    .as_ref()
                    .map(|event| event.event_digest.clone()),
            },
            occurrences: self.selections,
            commitment: self.selection_commitment,
        };
        PlanningSnapshot {
            state: self.state,
            selections,
        }
    }

    fn legacy_authors_for(&self, event: &StoredEvent) -> Option<&[keelume_model::ActorRef]> {
        match event.subjects.first() {
            Some(keelume_model::ObjectRef::PlanRevision { plan_id, .. }) => {
                self.legacy_plan_authors.get(plan_id).map(Vec::as_slice)
            }
            _ => None,
        }
    }
}

// Private observation identity only: never serialized or included in canonical
// state roots. Fixed-width sequence and digest encodings bind order and gaps
// without retaining a second copy of historical events.
fn event_source_seed() -> Sha256Digest {
    crate::compile::sha256(b"keelume-planning-observation-sequence-v1")
}

/// A completed new-generation owner fold. It cannot be constructed from a
/// request, a cache row or an authorization serialized inside an event.
#[derive(Clone, Debug)]
pub struct CompletedPlanCandidateV1 {
    request: super::PlanCandidateRequestV1,
    receipt: super::PlanCandidateReceiptV1,
}

impl CompletedPlanCandidateV1 {
    pub fn request(&self) -> &super::PlanCandidateRequestV1 {
        &self.request
    }
    pub fn receipt(&self) -> &super::PlanCandidateReceiptV1 {
        &self.receipt
    }
    /// Exact is historical semantics, including the original workspace/roots,
    /// actor, author and confirmation. No current admission is rerun here.
    pub fn match_request(
        &self,
        request: &super::PlanCandidateRequestV1,
    ) -> Result<Option<super::PlanCandidateReceiptV1>, PlanningError> {
        if request.operation_id() != self.request.operation_id() {
            return Ok(None);
        }
        if request != &self.request {
            return Err(PlanningError::new(
                PlanningErrorCode::OperationConflict,
                "operation is already bound to another complete Plan request",
            ));
        }
        Ok(Some(self.receipt.clone()))
    }
}

impl PlanningReplayV1 {
    /// The application supplies the canonical Project/genesis observation from
    /// its single qualified Store cut. This pure value is not a freshness proof.
    pub fn from_generation(
        project: Project,
        generation: keelume_model::GenerationId,
    ) -> Result<Self, PlanningError> {
        let mut replay = Self::new(project.id.clone())?;
        replay.state.root =
            super::reducer::declared_state_root(&project, &generation, &replay.state)?;
        replay.declared_context = Some((project, generation));
        Ok(replay)
    }

    pub fn owns_candidate_action(action: &str) -> bool {
        action == codec::DECLARED_PLAN_ACTION
    }

    /// Request selection before deriving revision authorization from the
    /// already-folded Review prefix; no authorization is decoded from payload.
    pub fn candidate_request_from_event(
        event: &StoredEvent,
    ) -> Result<super::PlanCandidateRequestV1, PlanningError> {
        codec::declared_event_request(event)
    }

    pub(super) fn declared_project(
        &self,
    ) -> Result<(&Project, &keelume_model::GenerationId), PlanningError> {
        self.declared_context
            .as_ref()
            .map(|(project, generation)| (project, generation))
            .ok_or_else(|| {
                PlanningError::new(
                    PlanningErrorCode::GenerationMismatch,
                    "new-generation Planning requires the canonical Project and generation",
                )
            })
    }

    /// The same full policy is used for sequential replay and current recovery.
    /// The caller must derive revise authorization from the PRE-EVENT Review
    /// fold. Stored bindings are comparisons, never deserialized proof tokens.
    /// Any error leaves all Planning rows, roots and origin facts unchanged.
    pub fn append_candidate_event(
        &mut self,
        event: &StoredEvent,
        artifact: &PublishedArtifact,
        authorization: Option<&super::CandidateRevisionAuthorization>,
    ) -> Result<CompletedPlanCandidateV1, PlanningError> {
        let request = codec::declared_event_request(event)?;
        if self
            .last_event
            .as_ref()
            .is_some_and(|last| event.sequence <= last.sequence)
        {
            return Err(PlanningError::new(
                PlanningErrorCode::InvalidEvent,
                "Planning events must be folded in ledger order",
            ));
        }
        let prepared =
            self.prepare_candidate(&request, request.workspace_binding_digest(), authorization)?;
        let prepared_event = prepared.bind_artifact(artifact)?;
        let receipt = prepared_event.completed_receipt(event)?;
        // All fallible checks precede this commit to the in-memory owner fold.
        self.state = prepared_event.next;
        self.declared_events.insert(
            (request.candidate.id.clone(), request.candidate.revision),
            receipt.event().clone(),
        );
        self.event_source_root = advance_event_source(&self.event_source_root, event);
        self.last_event = Some(PlanningEventCoordinate::from_event(event));
        Ok(CompletedPlanCandidateV1 { request, receipt })
    }
}
fn advance_event_source(root: &Sha256Digest, event: &StoredEvent) -> Sha256Digest {
    crate::compile::sha256(
        &[
            root.as_str().as_bytes(),
            &event.sequence.to_be_bytes(),
            event.event_digest.as_str().as_bytes(),
        ]
        .concat(),
    )
}

/// The complete historical event fold, shared by sequential replay and an
/// indexed origin with a complete, independently root-checked before-state.
/// Neither a current post-state nor raw decoded wire is a completed fold.
pub(super) fn complete_event(
    state: &PlanningState,
    event: &StoredEvent,
    artifact: Option<&PublishedArtifact>,
    preserved_plan: Option<&PublishedArtifact>,
    legacy_authors: Option<&[keelume_model::ActorRef]>,
) -> Result<(PlanningState, ReplayedPlanningEventV1), PlanningError> {
    let (decoded, transition) = checked_transition(state, event, artifact, legacy_authors)?;
    require_preserved_plan_sources(state, &decoded.command, preserved_plan)?;
    if transition.semantic_digest()
        != decoded
            .artifact
            .as_ref()
            .map(|reference| &reference.semantic_digest)
    {
        return Err(PlanningError::new(
            PlanningErrorCode::InvalidEvent,
            "event transition semantic digest differs from artifact reference",
        ));
    }
    let next = apply_transition(state, &transition, decoded.artifact.clone())?;
    if next.root != decoded.resulting_root || next.selected_plan != decoded.resulting_selected_plan
    {
        return Err(PlanningError::new(
            PlanningErrorCode::ResultingRootMismatch,
            "stored resulting planning root or selection does not replay",
        ));
    }
    Ok((
        next,
        ReplayedPlanningEventV1 {
            event: event.clone(),
            decoded,
        },
    ))
}

pub(super) fn checked_transition(
    state: &PlanningState,
    event: &StoredEvent,
    artifact: Option<&PublishedArtifact>,
    legacy_authors: Option<&[keelume_model::ActorRef]>,
) -> Result<(DecodedPlanningEvent, ValidatedTransition), PlanningError> {
    let (decoded, mut transition) = checked_transition_input(state, event, artifact)?;
    check_transition_participants(state, event, &decoded, &mut transition, legacy_authors)?;
    Ok((decoded, transition))
}

pub(super) fn check_transition_participants(
    _state: &PlanningState,
    _event: &StoredEvent,
    _decoded: &DecodedPlanningEvent,
    _transition: &mut ValidatedTransition,
    _legacy_authors: Option<&[keelume_model::ActorRef]>,
) -> Result<(), PlanningError> {
    // Retired event binding is not a DeclaredRef conversion or an Exact path.
    Err(not_yet_migrated())
}

/// Shared pre-participant checks for replay and indexed acquisition planning.
/// This is not a completed event or receipt.
pub(super) fn checked_transition_input(
    state: &PlanningState,
    event: &StoredEvent,
    artifact: Option<&PublishedArtifact>,
) -> Result<(DecodedPlanningEvent, ValidatedTransition), PlanningError> {
    let decoded = checked_event_identity(event, artifact)?;
    if decoded.expected_root != state.root {
        return Err(PlanningError::new(
            PlanningErrorCode::StalePlanningRoot,
            "event expected_planning_root does not equal replay state",
        ));
    }
    let transition = validate_command(state, &decoded.command)?;
    Ok((decoded, transition))
}

// Self-consistency is shared by full replay and a current-cache anchor. The
// latter has a post-state, so it must not run a before-state transition check.
pub(super) fn not_yet_migrated() -> PlanningError {
    PlanningError::new(
        PlanningErrorCode::InvalidEvent,
        "not_yet_migrated: Planning event binding belongs to NG-002/NG-003",
    )
}

pub(super) fn checked_event_identity(
    _event: &StoredEvent,
    _artifact: Option<&PublishedArtifact>,
) -> Result<DecodedPlanningEvent, PlanningError> {
    // Retired event binding is not a DeclaredRef conversion or an Exact path.
    Err(not_yet_migrated())
}

pub(super) fn preserved_plan_artifact_reference(
    state: &PlanningState,
    command: &PlanningCommand,
) -> Result<Option<ArtifactRef>, PlanningError> {
    let Some((previous, _)) = preserved_plan_candidates(command) else {
        return Ok(None);
    };
    let previous_record = state
        .plans
        .get(&previous.plan_id)
        .and_then(|records| records.iter().find(|record| &record.reference == previous))
        .ok_or_else(|| {
            PlanningError::new(
                PlanningErrorCode::InvalidEvent,
                "validated transition has no previous Plan artifact",
            )
        })?;
    Ok(Some(previous_record.artifact.clone()))
}

pub(super) fn require_preserved_plan_sources(
    state: &PlanningState,
    command: &PlanningCommand,
    artifact: Option<&PublishedArtifact>,
) -> Result<(), PlanningError> {
    let Some((previous, candidate)) = preserved_plan_candidates(command) else {
        if artifact.is_some() {
            return Err(PlanningError::new(
                PlanningErrorCode::InvalidEvent,
                "planning transition does not consume a previous Plan artifact",
            ));
        }
        return Ok(());
    };
    let expected = preserved_plan_artifact_reference(state, command)?;
    let artifact = artifact.ok_or_else(|| {
        PlanningError::new(
            PlanningErrorCode::InvalidEvent,
            "previous Plan artifact is missing",
        )
    })?;
    if Some(&artifact.reference) != expected.as_ref() {
        return Err(PlanningError::new(
            PlanningErrorCode::InvalidEvent,
            "loaded previous Plan artifact does not match its immutable revision record",
        ));
    }
    let DeclarationPayload::Plan(previous_plan) = &artifact.payload else {
        return Err(PlanningError::new(
            PlanningErrorCode::InvalidEvent,
            "previous Plan record does not reference a Plan artifact",
        ));
    };
    if previous_plan.id != previous.plan_id || previous_plan.revision != previous.revision {
        return Err(PlanningError::new(
            PlanningErrorCode::InvalidEvent,
            "previous Plan artifact does not match its immutable revision record",
        ));
    }
    codec::validate_artifact_semantic(
        &artifact.semantic_json,
        &artifact.reference,
        &artifact.payload,
    )?;
    if previous_plan.sources != candidate.sources {
        return Err(PlanningError::new(
            PlanningErrorCode::IllegalTransition,
            "non-Draft Plan transition cannot change SourceRef provenance",
        ));
    }
    Ok(())
}

fn preserved_plan_candidates(command: &PlanningCommand) -> Option<(&PlanRef, &PlanRevision)> {
    match command {
        PlanningCommand::FreezePlan {
            previous,
            candidate,
            ..
        } => Some((previous, candidate)),
        PlanningCommand::ReviseFrozenPlan {
            authorization,
            candidate,
            ..
        } => Some((authorization.previous_frozen(), candidate)),
        PlanningCommand::ApprovePlan {
            authorization,
            candidate,
            ..
        } => Some((authorization.reviewed_frozen(), candidate)),
        PlanningCommand::SupersedePlan {
            authorization,
            candidate,
            ..
        } => Some((authorization.previous_approved(), candidate)),
        PlanningCommand::SaveSurveyDraft { .. }
        | PlanningCommand::SavePlanDraft { .. }
        | PlanningCommand::SelectPlan { .. } => None,
    }
}
