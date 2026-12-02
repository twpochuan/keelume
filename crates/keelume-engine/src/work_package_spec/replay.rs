//! Pure WorkPackageSpec replay; observations are not Store freshness proofs.
use super::{state::*, *};
use keelume_model::artifact::PublishedArtifact;
use keelume_model::canonical::CanonicalPayload;
use keelume_model::event::StoredEvent;
use keelume_model::{
    ActorRef, DeclarationState, PlanRef, ProjectId, Sha256Digest, WorkPackageId, WorkPackageSpecRef,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone)]
pub(crate) struct RecordEventMeta {
    pub actor: ActorRef,
    pub sequence: u64,
    pub event_digest: Sha256Digest,
    pub resulting_state_root: Sha256Digest,
    pub approval_authorization: Option<WorkPackageSpecApprovalAuthorizationV1>,
}

/// A single canonical revision bound to complete same-cut owner root rows.
/// This does not stand in for a complete historical WorkPackageSpec snapshot.
pub struct WorkPackageSpecReadinessObservationV1 {
    pub(super) source: WorkPackageSpecSourceCutV1,
    pub(super) owner_root: Sha256Digest,
    pub(super) project_id: ProjectId,
    pub(super) plan_provenance_root: Sha256Digest,
    pub(super) record: WorkPackageSpecRevisionRecordV1,
    pub(super) event: RecordEventMeta,
    pub(super) latest_approved: bool,
}

/// A complete owner-checked projection. Raw event metadata cannot be supplied by adapters.
/// ```compile_fail
/// let _ = keelume_engine::work_package_spec::WorkPackageSpecReplayV1 { state: panic!() };
/// ```
pub struct WorkPackageSpecReplayV1 {
    pub(super) state: WorkPackageSpecStateV1,
    pub(super) record_events: BTreeMap<(WorkPackageId, u64), RecordEventMeta>,
    pub(super) event_source_root: Sha256Digest,
    pub(super) state_roots: Vec<(u64, Sha256Digest)>,
    last_event: Option<WorkPackageSpecEventCoordinateV1>,
    retained_operation: Option<Sha256Digest>,
    retained: Option<ReplayedWorkPackageSpecEventV1>,
    contexts: Vec<(PlanRef, WorkPackageSpecPlanContextV1)>,
}
impl WorkPackageSpecReplayV1 {
    pub(super) fn legacy_preparation_authors(
        &self,
        reference: &WorkPackageSpecRef,
    ) -> Result<Vec<ActorRef>, WorkPackageSpecErrorV1> {
        let mut cursor = Some(reference);
        let mut authors = Vec::new();
        while let Some(reference) = cursor {
            let row = self.revision(reference)?;
            let meta = self
                .record_events
                .get(&(reference.work_package_id.clone(), reference.revision.get()))
                .ok_or_else(|| {
                    WorkPackageSpecErrorV1::upstream("participant_legacy_origins_required")
                })?;
            if !authors.contains(&meta.actor) {
                authors.push(meta.actor.clone());
            }
            cursor = row.previous.as_ref();
        }
        Ok(authors)
    }
    /// Checked record lookup for application read selection.
    pub fn revision(
        &self,
        reference: &WorkPackageSpecRef,
    ) -> Result<&WorkPackageSpecRevisionRecordV1, WorkPackageSpecErrorV1> {
        record(&self.state, reference)
    }

    pub fn state(&self) -> &WorkPackageSpecStateV1 {
        &self.state
    }
}

/// Observations at the existing per-event reads. They are not authorization tokens.
pub struct WorkPackageSpecReplayEventFactsV1<'a> {
    pub event_artifact: Option<&'a PublishedArtifact>,
    pub plan_context: Option<&'a WorkPackageSpecPlanContextV1>,
    pub previous_frozen_artifact: Option<&'a PublishedArtifact>,
    pub frozen_artifact: Option<&'a PublishedArtifact>,
}

impl WorkPackageSpecReplayV1 {
    /// Bind an independently acquired context to this owner's immutable Plan
    /// source. A first/new PlanRef may legitimately have no retained context yet;
    /// later reads for the same ref must not replace its approved provenance.
    pub(super) fn validate_context(
        &self,
        context: &WorkPackageSpecPlanContextV1,
    ) -> Result<(), WorkPackageSpecErrorV1> {
        if context.project.id != self.state.project_id
            || self.contexts.iter().any(|(reference, retained)| {
                reference == context.plan_ref() && retained.provenance != context.provenance
            })
        {
            return Err(plan_error(
                WorkPackageSpecErrorCodeV1::PlanProvenanceMismatch,
                context.plan_ref(),
            ));
        }
        Ok(())
    }

    pub fn new(project_id: keelume_model::ProjectId) -> Result<Self, WorkPackageSpecErrorV1> {
        let state = empty_state(project_id)?;
        let state_roots = vec![(0, state.state_root.clone())];
        Ok(Self {
            state,
            record_events: BTreeMap::new(),
            event_source_root: event_source_seed(),
            state_roots,
            last_event: None,
            retained_operation: None,
            retained: None,
            contexts: Vec::new(),
        })
    }
    pub fn is_work_package_spec_action(action: &str) -> bool {
        wire::is_work_package_spec_action(action)
    }
    pub fn event_artifact_reference(
        &self,
        event: &StoredEvent,
    ) -> Result<Option<keelume_model::artifact::ArtifactRef>, WorkPackageSpecErrorV1> {
        checked_inc(self.state.stats.replayed_events)?;
        if !wire::is_work_package_spec_action(event.action.as_str()) {
            return Ok(None);
        }
        wire::event_artifact_reference(event)
    }
    fn decode(
        &self,
        event: &StoredEvent,
        artifact: Option<&PublishedArtifact>,
    ) -> Result<wire::DecodedEvent, WorkPackageSpecErrorV1> {
        checked_inc(self.state.stats.replayed_events)?;
        let decoded = wire::decode_event(event, artifact)?;
        if decoded.expected_state_root != self.state.state_root {
            return Err(wire::invalid_event(event));
        }
        Ok(decoded)
    }
    /// Original post-decode, pre-Plan-read checks. No private decoded value escapes.
    pub fn event_context_reference(
        &self,
        event: &StoredEvent,
        artifact: Option<&PublishedArtifact>,
    ) -> Result<Option<PlanRef>, WorkPackageSpecErrorV1> {
        let decoded = self.decode(event, artifact)?;
        let record = &decoded.record;
        validate_record_header(&self.state, record, &decoded)?;
        if !self
            .contexts
            .iter()
            .any(|(reference, _)| reference == &record.plan_ref)
        {
            return Ok(Some(record.plan_ref.clone()));
        }
        Ok(None)
    }
    fn context_for<'a>(
        &'a self,
        record: &WorkPackageSpecRevisionRecordV1,
        supplied: Option<&'a WorkPackageSpecPlanContextV1>,
    ) -> Result<&'a WorkPackageSpecPlanContextV1, WorkPackageSpecErrorV1> {
        let context = self
            .contexts
            .iter()
            .find(|(reference, _)| reference == &record.plan_ref)
            .map(|(_, context)| context)
            .or(supplied)
            .ok_or_else(|| {
                plan_error(
                    WorkPackageSpecErrorCodeV1::PlanProvenanceMismatch,
                    &record.plan_ref,
                )
            })?;
        if context.plan_ref() != &record.plan_ref || context.project.id != self.state.project_id {
            return Err(plan_error(
                WorkPackageSpecErrorCodeV1::PlanProvenanceMismatch,
                &record.plan_ref,
            ));
        }
        Ok(context)
    }
    fn validate_decoded_record(
        &self,
        _event: &StoredEvent,
        _decoded: &wire::DecodedEvent,
        _context: Option<&WorkPackageSpecPlanContextV1>,
    ) -> Result<(), WorkPackageSpecErrorV1> {
        // Retired event binding is not a DeclaredRef conversion or an Exact path.
        Err(wire::not_yet_migrated())
    }
    pub fn event_previous_frozen_artifact_reference(
        &self,
        event: &StoredEvent,
        artifact: Option<&PublishedArtifact>,
        context: Option<&WorkPackageSpecPlanContextV1>,
    ) -> Result<Option<keelume_model::artifact::ArtifactRef>, WorkPackageSpecErrorV1> {
        let decoded = self.decode(event, artifact)?;
        self.validate_decoded_record(event, &decoded, context)?;
        let record = &decoded.record;
        validate_record_insertion(&self.state, record)?;
        if record.state != DeclarationState::Frozen
            || record.revision_edge != WorkPackageSpecRevisionEdgeV1::CorrectFrozen
        {
            return Ok(None);
        }
        let previous = record.previous.as_ref().ok_or_else(|| {
            work_package_error(
                WorkPackageSpecErrorCodeV1::RevisionLineageMismatch,
                &record.work_package_spec_ref,
            )
        })?;
        let old = state::record(&self.state, previous)?;
        if old.state != DeclarationState::Frozen {
            return Err(work_package_error(
                WorkPackageSpecErrorCodeV1::RevisionLineageMismatch,
                &record.work_package_spec_ref,
            ));
        }
        if &old.plan_ref != self.context_for(record, context)?.plan_ref() {
            return Err(work_package_error(
                WorkPackageSpecErrorCodeV1::UnsupportedWorkPackageSpecState,
                previous,
            ));
        }
        Ok(Some(old.artifact_ref.clone()))
    }
    pub fn event_frozen_artifact_reference(
        &self,
        event: &StoredEvent,
        artifact: Option<&PublishedArtifact>,
        context: Option<&WorkPackageSpecPlanContextV1>,
        previous_artifact: Option<&PublishedArtifact>,
    ) -> Result<Option<keelume_model::artifact::ArtifactRef>, WorkPackageSpecErrorV1> {
        let previous_ref =
            self.event_previous_frozen_artifact_reference(event, artifact, context)?;
        let decoded = self.decode(event, artifact)?;
        let record = &decoded.record;
        if record.state != DeclarationState::Frozen {
            return Ok(None);
        }
        let context = self.context_for(record, context)?;
        if let Some(reference) = previous_ref {
            let previous = record.previous.as_ref().expect("checked predecessor");
            let artifact = previous_artifact.ok_or_else(|| artifact_error(&reference))?;
            let mut stats = self.state.stats.clone();
            stats.replayed_events = checked_inc(stats.replayed_events)?;
            stats.revision_records = checked_inc(stats.revision_records)?;
            compiler::validate_replay_previous(
                &self.state,
                &self.record_events,
                context,
                previous,
                stats,
                artifact,
            )?;
        }
        if &record.plan_ref != context.plan_ref() {
            return Err(work_package_error(
                WorkPackageSpecErrorCodeV1::UnsupportedWorkPackageSpecState,
                &record.work_package_spec_ref,
            ));
        }
        Ok(Some(record.artifact_ref.clone()))
    }
    /// Consuming fold: failure cannot expose partially applied owner state.
    /// All selectors are optional conveniences; this gate repeats the full checks.
    pub fn append_event(
        mut self,
        event: &StoredEvent,
        _facts: WorkPackageSpecReplayEventFactsV1<'_>,
    ) -> Result<Self, WorkPackageSpecErrorV1> {
        // Retired event binding is not a DeclaredRef conversion or an Exact path.
        if event.action.as_str() == "keelume.project.initialized.v1" {
            self.state.stats.replayed_events = checked_inc(self.state.stats.replayed_events)?;
            return Ok(self);
        }
        Err(wire::not_yet_migrated())
    }
    pub fn finish(mut self) -> Result<Self, WorkPackageSpecErrorV1> {
        self.state.stats.finish()?;
        Ok(self)
    }
}

// Private, constant-size observation identity. This does not alter persisted
// state roots or substitute for Store's canonical chain verification.
fn event_source_seed() -> Sha256Digest {
    crate::compile::sha256(b"keelume-work_package-spec-observation-sequence-v1")
}

/// A canonical chain coordinate, not a raw-prefix hash or Store freshness proof.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageSpecSourceCutV1 {
    pub sequence: u64,
    pub event_digest: Option<Sha256Digest>,
}

/// Root-only history-index input. These coordinates are ledger sequences,
/// never the independent ordinal of a Review correction chain.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WorkPackageSpecRootSummaryV1 {
    Revision {
        work_package_spec_ref: WorkPackageSpecRef,
        event_sequence: u64,
        root: Sha256Digest,
    },
    Review {
        candidate_root: Sha256Digest,
        packet_root: Sha256Digest,
        event_sequence: u64,
        root: Sha256Digest,
    },
}

/// Complete roots from one checked owner fold. The caller still supplies
/// canonical integrity and same-cut freshness; this is not write authority.
pub struct WorkPackageSpecRootSummariesV1 {
    rows: Vec<WorkPackageSpecRootSummaryV1>,
    last_event: Option<WorkPackageSpecEventCoordinateV1>,
}

impl WorkPackageSpecRootSummariesV1 {
    pub fn rows(&self) -> &[WorkPackageSpecRootSummaryV1] {
        &self.rows
    }
    pub fn last_event(&self) -> Option<&WorkPackageSpecEventCoordinateV1> {
        self.last_event.as_ref()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageSpecEventCoordinateV1 {
    sequence: u64,
    event_digest: Sha256Digest,
    operation_id: Sha256Digest,
}

impl WorkPackageSpecEventCoordinateV1 {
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
struct WorkPackageSpecCurrentCheckpointV1 {
    schema_version: u64,
    producer: String,
    project_id: ProjectId,
    source: WorkPackageSpecSourceCutV1,
    last_event: Option<WorkPackageSpecEventCoordinateV1>,
    root: Sha256Digest,
    latest_revision_by_work_package: BTreeMap<WorkPackageId, WorkPackageSpecRef>,
    latest_approved_by_work_package: BTreeMap<WorkPackageId, WorkPackageSpecRef>,
    latest_approved_by_work_package_and_plan: Vec<WorkPackagePlanRevisionRowV1>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireCurrentCheckpoint {
    schema_version: u64,
    producer: String,
    project_id: String,
    source: WireCurrentCut,
    last_event: Option<WireCurrentCoordinate>,
    root: String,
    latest_revision_by_work_package: BTreeMap<String, serde_json::Value>,
    latest_approved_by_work_package: BTreeMap<String, serde_json::Value>,
    latest_approved_by_work_package_and_plan: Vec<WireCurrentPlanRow>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireCurrentCut {
    sequence: u64,
    event_digest: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireCurrentCoordinate {
    sequence: u64,
    event_digest: String,
    operation_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireCurrentPlanRow {
    work_package_id: String,
    plan_ref: serde_json::Value,
    work_package_spec_ref: serde_json::Value,
}

/// Sealed raw-current lookup only. This is not a partial WorkPackageSpecState,
/// Snapshot, approval proof, Review result, or mutation capability.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkPackageSpecCurrentReadBasisV1 {
    checkpoint: WorkPackageSpecCurrentCheckpointV1,
}

impl WorkPackageSpecCurrentReadBasisV1 {
    /// Initial owner root for a source whose requested historical cut has no
    /// WorkPackageSpec predecessor. The caller proves that absence from its complete
    /// Store index; this is a value, never a reconstructed historical State.
    pub fn historical_initial_root(&self) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
        Ok(empty_state(self.project_id().clone())?.state_root)
    }

    /// Decode one Store-selected historical anchor at this source cut. The
    /// generation producer already validated history; this rechecks original
    /// event/request/artifact bindings, not every intervening policy or root
    /// adjacency. A superseded Review result is valid here: no current-tip gate.
    pub fn observed_historical_state_root(
        &self,
        event: &StoredEvent,
        artifact: Option<&PublishedArtifact>,
    ) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
        validate_current_observation(self.source(), event)?;
        let decoded = wire::decode_event(event, artifact)?;
        if self.checkpoint.last_event.as_ref()
            == Some(&WorkPackageSpecEventCoordinateV1::from_event(event))
            && &decoded.resulting_state_root != self.root()
        {
            return Err(current_error());
        }
        Ok(decoded.resulting_state_root)
    }

    pub fn historical_event_artifact_reference(
        &self,
        event: &StoredEvent,
    ) -> Result<Option<keelume_model::artifact::ArtifactRef>, WorkPackageSpecErrorV1> {
        validate_current_observation(self.source(), event)?;
        wire::event_artifact_reference(event)
    }

    /// Locate the Plan and direct correction predecessor of an exact current
    /// Frozen record. This grants no mutation or workspace authorization.
    pub fn review_references(
        &self,
        records: &[WorkPackageRecordRootsRowV1],
        reviews: &[ReviewChainRowV1],
        reference: &WorkPackageSpecRef,
        event: &StoredEvent,
        artifact: &PublishedArtifact,
    ) -> Result<(PlanRef, Option<WorkPackageSpecRef>), WorkPackageSpecErrorV1> {
        WorkPackageSpecCurrentRestoreV1::prepare(
            self.project_id(),
            self.source(),
            &self.current_checkpoint()?,
            records,
            reviews,
        )?;
        let (record, _) = checked_review_record(self, records, event, artifact)?;
        if self.latest(&reference.work_package_id) != Some(reference)
            || &record.work_package_spec_ref != reference
        {
            return Err(current_error());
        }
        let previous = if record.revision_edge == WorkPackageSpecRevisionEdgeV1::CorrectFrozen {
            Some(record.previous.clone().ok_or_else(current_error)?)
        } else {
            None
        };
        Ok((record.plan_ref, previous))
    }
    /// Identity-only locators for acquiring all current tips of this Frozen
    /// candidate and its direct correction predecessor. Not review admission
    /// or approval authority; App must bind every observation to this source.
    pub fn review_candidate_roots(
        &self,
        records: &[WorkPackageRecordRootsRowV1],
        reviews: &[ReviewChainRowV1],
        reference: &WorkPackageSpecRef,
        observations: &[(&StoredEvent, &PublishedArtifact)],
        context: &WorkPackageSpecPlanContextV1,
    ) -> Result<Vec<(WorkPackageSpecRef, Sha256Digest)>, WorkPackageSpecErrorV1> {
        let checked = CheckedReviewRecords::from_observations(
            self,
            records,
            reviews,
            reference,
            observations,
            context,
        )?;
        Ok(checked.identities)
    }

    /// Complete related record/tip inputs, without materializing a partial
    /// WorkPackageSpecState. The row inventory is complete for this owner root; the
    /// supplied events must cover every matching key exactly once. Source
    /// authenticity/currentness still belongs to App's Store acquisition.
    #[allow(clippy::too_many_arguments)]
    pub fn review_matrix(
        &self,
        records: &[WorkPackageRecordRootsRowV1],
        reviews: &[ReviewChainRowV1],
        reference: &WorkPackageSpecRef,
        observations: &[(&StoredEvent, &PublishedArtifact)],
        review_events: &[&StoredEvent],
        context: &WorkPackageSpecPlanContextV1,
    ) -> Result<WorkPackageSpecReviewCoverageV1, WorkPackageSpecErrorV1> {
        let read = self.review_read(
            records,
            reviews,
            reference,
            observations,
            review_events,
            context,
        )?;
        read.checked
            .matrix(&read.project, &read.context, &read.results)
    }

    /// Retain only owner-checked packet inputs, not a WorkPackageSpec state, inventory
    /// or mutation capability. App must prove unchanged inputs before reuse.
    #[allow(clippy::too_many_arguments)]
    pub fn review_read(
        &self,
        records: &[WorkPackageRecordRootsRowV1],
        reviews: &[ReviewChainRowV1],
        reference: &WorkPackageSpecRef,
        observations: &[(&StoredEvent, &PublishedArtifact)],
        review_events: &[&StoredEvent],
        context: &WorkPackageSpecPlanContextV1,
    ) -> Result<WorkPackageSpecReviewReadV1, WorkPackageSpecErrorV1> {
        let checked = CheckedReviewRecords::from_observations(
            self,
            records,
            reviews,
            reference,
            observations,
            context,
        )?;
        let results = checked.review_results(self, reviews, review_events)?;
        Ok(WorkPackageSpecReviewReadV1 {
            project: self.project_id().clone(),
            context: context.clone(),
            checked,
            results,
        })
    }

    /// Complete related inputs, not an approval or workspace authorization.
    #[allow(clippy::too_many_arguments)]
    pub fn review_publication(
        &self,
        records: &[WorkPackageRecordRootsRowV1],
        reviews: &[ReviewChainRowV1],
        reference: &WorkPackageSpecRef,
        observations: &[(&StoredEvent, &PublishedArtifact)],
        review_events: &[&StoredEvent],
        context: &WorkPackageSpecPlanContextV1,
    ) -> Result<WorkPackageSpecReviewPublicationV1, WorkPackageSpecErrorV1> {
        let checked = CheckedReviewRecords::from_observations(
            self,
            records,
            reviews,
            reference,
            observations,
            context,
        )?;
        let results = checked.review_results(self, reviews, review_events)?;
        let matrix = checked.matrix(self.project_id(), context, &results)?;
        Ok(WorkPackageSpecReviewPublicationV1 {
            current: self.clone(),
            records: records.to_vec(),
            reviews: reviews.to_vec(),
            observed: checked
                .records
                .into_iter()
                .map(|(record, _, _)| record)
                .collect(),
            review: ReviewPublication {
                matrix,
                results,
                context: context.clone(),
            },
        })
    }

    pub fn root(&self) -> &Sha256Digest {
        &self.checkpoint.root
    }
    pub fn project_id(&self) -> &ProjectId {
        &self.checkpoint.project_id
    }
    pub fn source(&self) -> &WorkPackageSpecSourceCutV1 {
        &self.checkpoint.source
    }
    pub fn latest(&self, work_package: &WorkPackageId) -> Option<&WorkPackageSpecRef> {
        self.checkpoint
            .latest_revision_by_work_package
            .get(work_package)
    }
    pub fn latest_approved(&self, work_package: &WorkPackageId) -> Option<&WorkPackageSpecRef> {
        self.checkpoint
            .latest_approved_by_work_package
            .get(work_package)
    }
    pub fn current_checkpoint(&self) -> Result<CanonicalPayload, WorkPackageSpecErrorV1> {
        encode_current(&self.checkpoint)
    }

    /// Only unrelated exact successors can reuse this owner basis. An owner
    /// transition must go through its checked reducer, not this read capability.
    pub fn advance_unrelated(
        &mut self,
        event: &StoredEvent,
    ) -> Result<bool, WorkPackageSpecErrorV1> {
        if self.checkpoint.source.sequence.checked_add(1) != Some(event.sequence)
            || self.checkpoint.source.event_digest != event.previous_digest
        {
            return Err(current_error());
        }
        if event
            .action
            .as_str()
            .starts_with("keelume.work_package_spec.")
        {
            return Ok(false);
        }
        self.checkpoint.source = WorkPackageSpecSourceCutV1 {
            sequence: event.sequence,
            event_digest: Some(event.event_digest.clone()),
        };
        Ok(true)
    }
}

/// Construction-closed immutable inputs for a single Frozen packet. There are
/// at most two records and only their related review tips. No current gate,
/// Store source proof or approval authorization can be obtained from this read.
pub struct WorkPackageSpecReviewReadV1 {
    project: ProjectId,
    context: WorkPackageSpecPlanContextV1,
    checked: CheckedReviewRecords,
    results: BTreeMap<(Sha256Digest, Sha256Digest), WorkPackageSpecReviewResultV1>,
}

impl std::fmt::Debug for WorkPackageSpecReviewReadV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkPackageSpecReviewReadV1")
            .field("candidate", &self.checked.identities[0])
            .finish_non_exhaustive()
    }
}

impl WorkPackageSpecReviewReadV1 {
    pub fn matrix(
        &self,
        reference: &WorkPackageSpecRef,
        requested_plan: Option<&PlanRef>,
        requested_previous: Option<&WorkPackageSpecRef>,
    ) -> Result<WorkPackageSpecReviewCoverageV1, WorkPackageSpecErrorV1> {
        if &self.checked.identities[0].0 != reference
            || requested_plan.is_some_and(|plan| plan != self.context.plan_ref())
        {
            return Err(current_error());
        }
        let matrix = self
            .checked
            .matrix(&self.project, &self.context, &self.results)?;
        let previous = matrix
            .delta
            .as_ref()
            .and_then(|_| self.checked.identities.get(1).map(|(r, _)| r));
        if requested_previous != previous {
            return Err(current_error());
        }
        Ok(matrix)
    }
}

/// Request-local observations only. This is neither a current checkpoint nor
/// a replay container, and cannot stand in for either one's completeness.
struct CheckedReviewRecords {
    // Current Frozen first, then exactly its direct CorrectFrozen predecessor.
    records: Vec<(
        WorkPackageSpecRevisionRecordV1,
        RecordEventMeta,
        PublishedArtifact,
    )>,
    identities: Vec<(WorkPackageSpecRef, Sha256Digest)>,
}

impl CheckedReviewRecords {
    fn from_observations(
        current: &WorkPackageSpecCurrentReadBasisV1,
        records: &[WorkPackageRecordRootsRowV1],
        reviews: &[ReviewChainRowV1],
        reference: &WorkPackageSpecRef,
        observations: &[(&StoredEvent, &PublishedArtifact)],
        context: &WorkPackageSpecPlanContextV1,
    ) -> Result<Self, WorkPackageSpecErrorV1> {
        WorkPackageSpecCurrentRestoreV1::prepare(
            current.project_id(),
            current.source(),
            &current.current_checkpoint()?,
            records,
            reviews,
        )?;
        if current.latest(&reference.work_package_id) != Some(reference)
            || current.project_id() != &context.project.id
        {
            return Err(current_error());
        }
        let mut decoded_records = Vec::new();
        for (event, artifact) in observations {
            let (record, meta) = checked_review_record(current, records, event, artifact)?;
            if record.plan_ref != *context.plan_ref() {
                return Err(current_error());
            }
            decoded_records.push((record, meta, (*artifact).clone()));
        }
        let index = decoded_records
            .iter()
            .position(|(r, _, _)| &r.work_package_spec_ref == reference)
            .ok_or_else(current_error)?;
        decoded_records.swap(0, index);
        let target = &decoded_records[0].0;
        if target.revision_edge == WorkPackageSpecRevisionEdgeV1::CorrectFrozen {
            if decoded_records.len() != 2
                || target.previous.as_ref() != Some(&decoded_records[1].0.work_package_spec_ref)
                || decoded_records[1].1.sequence >= decoded_records[0].1.sequence
            {
                return Err(current_error());
            }
        } else if decoded_records.len() != 1 {
            return Err(current_error());
        }
        let identities = decoded_records
            .iter()
            .map(|(record, event, _)| {
                let (risk_class, _) = compiler::risk_topology(&record.risk.flags);
                let candidate = compiler::candidate_identity(
                    context,
                    record,
                    event,
                    risk_class,
                    &record.risk.flags,
                )?;
                Ok((
                    record.work_package_spec_ref.clone(),
                    candidate.candidate_root,
                ))
            })
            .collect::<Result<Vec<_>, WorkPackageSpecErrorV1>>()?;
        Ok(Self {
            records: decoded_records,
            identities,
        })
    }

    fn review_results(
        &self,
        current: &WorkPackageSpecCurrentReadBasisV1,
        reviews: &[ReviewChainRowV1],
        events: &[&StoredEvent],
    ) -> Result<
        BTreeMap<(Sha256Digest, Sha256Digest), WorkPackageSpecReviewResultV1>,
        WorkPackageSpecErrorV1,
    > {
        let expected = reviews
            .iter()
            .filter(|row| {
                self.identities
                    .iter()
                    .any(|(_, root)| root == &row.candidate_root)
            })
            .count();
        if events.len() != expected {
            return Err(current_error());
        }
        if let Some(event) = events.first() {
            validate_current_observation(current.source(), event)?;
            return Err(wire::not_yet_migrated());
        }
        Ok(BTreeMap::new())
    }

    fn matrix(
        &self,
        project: &ProjectId,
        context: &WorkPackageSpecPlanContextV1,
        results: &BTreeMap<(Sha256Digest, Sha256Digest), WorkPackageSpecReviewResultV1>,
    ) -> Result<WorkPackageSpecReviewCoverageV1, WorkPackageSpecErrorV1> {
        let input = |index: usize| {
            let (record, event, artifact) = &self.records[index];
            compiler::ReviewRecord {
                record,
                event: Some(event),
                artifact,
            }
        };
        let stats = WorkPackageSpecStatsV1 {
            revision_records: self.records.len() as u64,
            ..WorkPackageSpecStatsV1::default()
        };
        let matrix = if self.records.len() == 2 {
            compiler::prepare_delta_from_records(
                project,
                context,
                input(1),
                input(0),
                results,
                stats,
            )?
        } else {
            compiler::prepare_initial_from_record(project, context, input(0), stats)?
        };
        if matrix.candidate.candidate_root != self.identities[0].1 {
            return Err(current_error());
        }
        if self.identities.len() == 2
            && matrix.delta.as_ref().map(|delta| &delta.old_candidate_root)
                != Some(&self.identities[1].1)
        {
            return Err(current_error());
        }
        // Missing/Finding results are legitimate; evaluation is validation,
        // never a ready-for-approval condition for recording a new Review.
        let matrix = compiler::select_review_basis(matrix, results, None)?;
        gate::evaluate_review_results(results, &matrix)?;
        Ok(matrix)
    }
}

fn checked_review_record(
    current: &WorkPackageSpecCurrentReadBasisV1,
    records: &[WorkPackageRecordRootsRowV1],
    event: &StoredEvent,
    artifact: &PublishedArtifact,
) -> Result<(WorkPackageSpecRevisionRecordV1, RecordEventMeta), WorkPackageSpecErrorV1> {
    let checked = checked_record_observation(current.source(), records, event, artifact)?;
    if checked.0.state != DeclarationState::Frozen {
        return Err(current_error());
    }
    Ok(checked)
}

fn checked_record_observation(
    _source: &WorkPackageSpecSourceCutV1,
    _records: &[WorkPackageRecordRootsRowV1],
    _event: &StoredEvent,
    _artifact: &PublishedArtifact,
) -> Result<(WorkPackageSpecRevisionRecordV1, RecordEventMeta), WorkPackageSpecErrorV1> {
    // Retired event binding is not a DeclaredRef conversion or an Exact path.
    Err(wire::not_yet_migrated())
}

impl WorkPackageSpecCurrentReadBasisV1 {
    #[allow(clippy::too_many_arguments)]
    pub fn readiness_observation(
        &self,
        planning: &crate::planning::draft::PlanningPublicationBasis,
        records: &[WorkPackageRecordRootsRowV1],
        reviews: &[ReviewChainRowV1],
        reference: &WorkPackageSpecRef,
        event: &StoredEvent,
        artifact: &PublishedArtifact,
    ) -> Result<WorkPackageSpecReadinessObservationV1, WorkPackageSpecErrorV1> {
        CurrentReadinessRows::new(self, planning, records, reviews)?
            .observe(reference, event, artifact)
    }
}

/// Complete immutable rows are checked once per collector, never once per WorkPackage.
/// This is an owner-local borrowing view, not another cache or a partial State.
pub(super) struct CurrentReadinessRows<'a> {
    current: &'a WorkPackageSpecCurrentReadBasisV1,
    planning: &'a crate::planning::draft::PlanningPublicationBasis,
    records: &'a [WorkPackageRecordRootsRowV1],
}

impl<'a> CurrentReadinessRows<'a> {
    pub(super) fn new(
        current: &'a WorkPackageSpecCurrentReadBasisV1,
        planning: &'a crate::planning::draft::PlanningPublicationBasis,
        records: &'a [WorkPackageRecordRootsRowV1],
        reviews: &[ReviewChainRowV1],
    ) -> Result<Self, WorkPackageSpecErrorV1> {
        if planning.checked_state().project_id != *current.project_id()
            || planning.source().sequence != current.source().sequence
            || planning.source().event_digest != current.source().event_digest
        {
            return Err(current_error());
        }
        WorkPackageSpecCurrentRestoreV1::prepare(
            current.project_id(),
            current.source(),
            &current.current_checkpoint()?,
            records,
            reviews,
        )?;
        Ok(Self {
            current,
            planning,
            records,
        })
    }

    pub(super) fn validate_context(
        &self,
        context: &WorkPackageSpecPlanContextV1,
    ) -> Result<(), WorkPackageSpecErrorV1> {
        if context.project.id != *self.current.project_id()
            || context.provenance.root
                != super::approved_plan_provenance_root(
                    self.planning.checked_state(),
                    context.plan_ref(),
                )?
        {
            return Err(plan_error(
                WorkPackageSpecErrorCodeV1::PlanProvenanceMismatch,
                context.plan_ref(),
            ));
        }
        Ok(())
    }

    pub(super) fn plan_rows(&self) -> &[WorkPackagePlanRevisionRowV1] {
        &self
            .current
            .checkpoint
            .latest_approved_by_work_package_and_plan
    }

    pub(super) fn record_rows(&self) -> &[WorkPackageRecordRootsRowV1] {
        self.records
    }

    pub(super) fn is_latest(&self, reference: &WorkPackageSpecRef) -> bool {
        self.current.latest_approved(&reference.work_package_id) == Some(reference)
    }

    pub(super) fn validate_observation(
        &self,
        observation: &WorkPackageSpecReadinessObservationV1,
    ) -> Result<(), WorkPackageSpecErrorV1> {
        if observation.source != *self.current.source()
            || observation.owner_root != *self.current.root()
        {
            return Err(current_error());
        }
        Ok(())
    }

    pub(super) fn observe(
        &self,
        reference: &WorkPackageSpecRef,
        event: &StoredEvent,
        artifact: &PublishedArtifact,
    ) -> Result<WorkPackageSpecReadinessObservationV1, WorkPackageSpecErrorV1> {
        // Sortedness was checked above. Each requested record now uses one key
        // lookup, not a repeated scan of the complete work_package-root inventory.
        let index = self
            .records
            .binary_search_by(|row| row.work_package_id.cmp(&reference.work_package_id))
            .map_err(|_| current_error())?;
        let (record, event) = checked_record_observation(
            self.current.source(),
            &self.records[index..=index],
            event,
            artifact,
        )?;
        if &record.work_package_spec_ref != reference {
            return Err(current_error());
        }
        Ok(WorkPackageSpecReadinessObservationV1 {
            source: self.current.source().clone(),
            owner_root: self.current.root().clone(),
            project_id: self.current.project_id().clone(),
            plan_provenance_root: super::approved_plan_provenance_root(
                self.planning.checked_state(),
                &record.plan_ref,
            )?,
            latest_approved: self.is_latest(reference),
            record,
            event,
        })
    }
}

fn validate_current_observation(
    source: &WorkPackageSpecSourceCutV1,
    event: &StoredEvent,
) -> Result<(), WorkPackageSpecErrorV1> {
    if event.schema_version != 1
        || event.sequence == 0
        || event.sequence > source.sequence
        || (event.sequence == source.sequence
            && Some(&event.event_digest) != source.event_digest.as_ref())
    {
        return Err(current_error());
    }
    Ok(())
}

/// Untrusted until finish validates the exact canonical last-owner event.
/// Store/App must supply complete same-cut root rows and explicit owner
/// coverage (including known-empty). Root arithmetic cannot discover the
/// canonical last owner or establish cache/source freshness by itself.
pub struct WorkPackageSpecCurrentRestoreV1<'a> {
    candidate: WorkPackageSpecCurrentReadBasisV1,
    records: &'a [WorkPackageRecordRootsRowV1],
}

#[cfg(test)]
thread_local! {
    static CURRENT_RESTORE_PASSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
#[cfg(test)]
pub(super) fn current_restore_passes() -> usize {
    CURRENT_RESTORE_PASSES.with(std::cell::Cell::get)
}

impl<'a> WorkPackageSpecCurrentRestoreV1<'a> {
    pub fn prepare(
        project: &ProjectId,
        source: &WorkPackageSpecSourceCutV1,
        payload: &CanonicalPayload,
        records: &'a [WorkPackageRecordRootsRowV1],
        reviews: &'a [ReviewChainRowV1],
    ) -> Result<Self, WorkPackageSpecErrorV1> {
        #[cfg(test)]
        CURRENT_RESTORE_PASSES.with(|passes| passes.set(passes.get() + 1));
        let wire: WireCurrentCheckpoint =
            serde_json::from_slice(payload.as_bytes()).map_err(|_| current_error())?;
        let checkpoint = WorkPackageSpecCurrentCheckpointV1 {
            schema_version: wire.schema_version,
            producer: wire.producer,
            project_id: ProjectId::new(wire.project_id).map_err(|_| current_error())?,
            source: WorkPackageSpecSourceCutV1 {
                sequence: wire.source.sequence,
                event_digest: wire.source.event_digest.map(current_digest).transpose()?,
            },
            last_event: wire
                .last_event
                .map(|row| {
                    Ok::<_, WorkPackageSpecErrorV1>(WorkPackageSpecEventCoordinateV1 {
                        sequence: row.sequence,
                        event_digest: current_digest(row.event_digest)?,
                        operation_id: current_digest(row.operation_id)?,
                    })
                })
                .transpose()?,
            root: current_digest(wire.root)?,
            latest_revision_by_work_package: decode_current_map(
                wire.latest_revision_by_work_package,
            )?,
            latest_approved_by_work_package: decode_current_map(
                wire.latest_approved_by_work_package,
            )?,
            latest_approved_by_work_package_and_plan: wire
                .latest_approved_by_work_package_and_plan
                .into_iter()
                .map(|row| {
                    Ok::<_, WorkPackageSpecErrorV1>(WorkPackagePlanRevisionRowV1 {
                        work_package_id: WorkPackageId::new(row.work_package_id)
                            .map_err(|_| current_error())?,
                        plan_ref: PlanRef::from_json_v1(&current_model_bytes(&row.plan_ref)?)
                            .map_err(|_| current_error())?,
                        work_package_spec_ref: WorkPackageSpecRef::from_json_v1(
                            &current_model_bytes(&row.work_package_spec_ref)?,
                        )
                        .map_err(|_| current_error())?,
                    })
                })
                .collect::<Result<_, _>>()?,
        };
        validate_current_checkpoint(&checkpoint)?;
        if &checkpoint.project_id != project
            || &checkpoint.source != source
            || encode_current(&checkpoint)?.as_bytes() != payload.as_bytes()
        {
            return Err(current_error());
        }
        if checkpoint.last_event.is_none() && (!records.is_empty() || !reviews.is_empty()) {
            return Err(current_error());
        }
        let root = checked_summary_root(
            project,
            &checkpoint.latest_revision_by_work_package,
            &checkpoint.latest_approved_by_work_package,
            &checkpoint.latest_approved_by_work_package_and_plan,
            records,
            reviews,
        )?;
        if root != checkpoint.root {
            return Err(current_error());
        }
        Ok(Self {
            candidate: WorkPackageSpecCurrentReadBasisV1 { checkpoint },
            records,
        })
    }

    pub fn anchor(&self) -> Option<&WorkPackageSpecEventCoordinateV1> {
        self.candidate.checkpoint.last_event.as_ref()
    }

    /// Locate only the artifact required by this exact historical anchor.
    /// This does not grant a raw-current basis; finish still checks its body.
    pub fn anchor_artifact_reference(
        &self,
        event: &StoredEvent,
    ) -> Result<Option<keelume_model::artifact::ArtifactRef>, WorkPackageSpecErrorV1> {
        if self.anchor() != Some(&WorkPackageSpecEventCoordinateV1::from_event(event)) {
            return Err(current_error());
        }
        wire::event_artifact_reference(event)
    }

    /// Verifies the checkpoint anchor and preserves the retired event refusal.
    pub fn finish(
        self,
        event: Option<&StoredEvent>,
        artifact: Option<&PublishedArtifact>,
    ) -> Result<WorkPackageSpecCurrentReadBasisV1, WorkPackageSpecErrorV1> {
        validate_summary_anchor(
            self.anchor(),
            &self.candidate.checkpoint.latest_revision_by_work_package,
            self.candidate.root(),
            self.records,
            event,
            artifact,
        )?;
        Ok(self.candidate)
    }
}

fn checked_summary_root(
    project: &ProjectId,
    latest: &BTreeMap<WorkPackageId, WorkPackageSpecRef>,
    approved: &BTreeMap<WorkPackageId, WorkPackageSpecRef>,
    approved_by_plan: &[WorkPackagePlanRevisionRowV1],
    records: &[WorkPackageRecordRootsRowV1],
    reviews: &[ReviewChainRowV1],
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    // Revision ordinal is committed by each work_package's ordered root vector.
    // No uncommitted status/Plan/Artifact metadata is inferred from roots.
    if records.len() != latest.len()
        || records
            .windows(2)
            .any(|w| w[0].work_package_id >= w[1].work_package_id)
        || records.iter().any(|row| {
            row.record_roots.is_empty()
                || latest
                    .get(&row.work_package_id)
                    .is_none_or(|r| r.revision.get() != row.record_roots.len() as u64)
        })
        || reviews.windows(2).any(|w| {
            (&w[0].candidate_root, &w[0].packet_root) >= (&w[1].candidate_root, &w[1].packet_root)
        })
    {
        return Err(current_error());
    }
    let valid_ref = |reference: &WorkPackageSpecRef| {
        latest
            .get(&reference.work_package_id)
            .is_some_and(|latest| reference.revision <= latest.revision)
    };
    if approved.values().any(|r| !valid_ref(r))
        || approved_by_plan.iter().any(|r| {
            r.work_package_id != r.work_package_spec_ref.work_package_id
                || !valid_ref(&r.work_package_spec_ref)
        })
        || approved_by_plan
            .windows(2)
            .any(|w| json_bytes(&w[0]) >= json_bytes(&w[1]))
    {
        return Err(current_error());
    }
    let mut plan_keys = std::collections::BTreeSet::new();
    let mut approved_from_plans: BTreeMap<WorkPackageId, WorkPackageSpecRef> = BTreeMap::new();
    for row in approved_by_plan {
        if !plan_keys.insert((row.work_package_id.clone(), json_bytes(&row.plan_ref))) {
            return Err(current_error());
        }
        let current = approved_from_plans
            .entry(row.work_package_id.clone())
            .or_insert_with(|| row.work_package_spec_ref.clone());
        if row.work_package_spec_ref.revision > current.revision {
            *current = row.work_package_spec_ref.clone();
        }
    }
    if &approved_from_plans != approved {
        return Err(current_error());
    }
    let root = roots::state_root_from_parts(
        project,
        latest,
        approved,
        approved_by_plan,
        records
            .iter()
            .map(|r| (&r.work_package_id, r.record_roots.iter())),
        reviews
            .iter()
            .map(|r| (&r.candidate_root, &r.packet_root, &r.result_root)),
    )?;

    Ok(root)
}

fn validate_summary_anchor(
    anchor: Option<&WorkPackageSpecEventCoordinateV1>,
    latest: &BTreeMap<WorkPackageId, WorkPackageSpecRef>,
    root: &Sha256Digest,
    records: &[WorkPackageRecordRootsRowV1],
    event: Option<&StoredEvent>,
    artifact: Option<&PublishedArtifact>,
) -> Result<(), WorkPackageSpecErrorV1> {
    match (anchor, event) {
        (None, None) if artifact.is_none() => {}
        (Some(anchor), Some(event)) => {
            if anchor != &WorkPackageSpecEventCoordinateV1::from_event(event)
                || wire::event_artifact_reference(event)?.as_ref() != artifact.map(|a| &a.reference)
            {
                return Err(current_error());
            }
            let decoded = wire::decode_event(event, artifact)?;
            if decoded.resulting_state_root != *root {
                return Err(current_error());
            }
            let record = decoded.record;
            let matches = latest.get(&record.work_package_spec_ref.work_package_id)
                == Some(&record.work_package_spec_ref)
                && records
                    .iter()
                    .find(|r| r.work_package_id == record.work_package_spec_ref.work_package_id)
                    .and_then(|r| r.record_roots.last())
                    == Some(&record.record_root);
            if !matches {
                return Err(current_error());
            }
        }
        _ => return Err(current_error()),
    }

    Ok(())
}

/// Complete original-cut structural inventory, not current readiness or a
/// mutation basis. Semantic validation is a separate completion phase.
pub struct WorkPackageSpecHistoryBasisV1 {
    pub(super) project_id: ProjectId,
    pub(super) source: WorkPackageSpecSourceCutV1,
    pub(super) observations: Vec<WorkPackageSpecReadinessObservationV1>,
}

impl WorkPackageSpecHistoryBasisV1 {
    /// Selection uses the index result already checked during restoration;
    /// this does not grant current readiness or mutation authority.
    pub fn latest_approved(&self, work_package: &WorkPackageId) -> Option<&WorkPackageSpecRef> {
        self.observations
            .iter()
            .find(|observation| {
                observation.latest_approved
                    && &observation.record.work_package_spec_ref.work_package_id == work_package
            })
            .map(|observation| &observation.record.work_package_spec_ref)
    }

    pub fn event_artifact_reference(
        event: &StoredEvent,
    ) -> Result<Option<keelume_model::artifact::ArtifactRef>, WorkPackageSpecErrorV1> {
        wire::event_artifact_reference(event)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn prepare(
        project: &ProjectId,
        source: &WorkPackageSpecSourceCutV1,
        planning: &crate::planning::draft::PlanningHistoryBasis,
        records: &[WorkPackageRecordRootsRowV1],
        reviews: &[ReviewChainRowV1],
        revisions: &[(StoredEvent, &PublishedArtifact)],
        anchor: Option<&StoredEvent>,
        artifact: Option<&PublishedArtifact>,
    ) -> Result<Self, WorkPackageSpecErrorV1> {
        let (_, observations) = Self::prepare_inventory(
            project, source, planning, records, reviews, revisions, anchor, artifact,
        )?;
        Ok(Self {
            project_id: project.clone(),
            source: source.clone(),
            observations,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_inventory(
        project: &ProjectId,
        source: &WorkPackageSpecSourceCutV1,
        planning: &crate::planning::draft::PlanningHistoryBasis,
        records: &[WorkPackageRecordRootsRowV1],
        reviews: &[ReviewChainRowV1],
        revisions: &[(StoredEvent, &PublishedArtifact)],
        anchor: Option<&StoredEvent>,
        artifact: Option<&PublishedArtifact>,
    ) -> Result<
        (
            WorkPackageSpecCurrentReadBasisV1,
            Vec<WorkPackageSpecReadinessObservationV1>,
        ),
        WorkPackageSpecErrorV1,
    > {
        if project != &planning.checked_state().project_id
            || source.sequence != planning.source().sequence
            || source.event_digest != planning.source().event_digest
            || (source.sequence == 0) != source.event_digest.is_none()
        {
            return Err(current_error());
        }
        let expected: Vec<_> = records
            .iter()
            .flat_map(|row| {
                (1..=row.record_roots.len() as u64).map(move |revision| (row, revision))
            })
            .collect();
        if revisions.len() != expected.len() {
            return Err(current_error());
        }
        let mut latest = BTreeMap::new();
        let mut approved = BTreeMap::new();
        let mut approved_by_plan = Vec::new();
        let mut checked = Vec::new();
        for ((event, artifact), (row, revision)) in revisions.iter().zip(expected) {
            let work_package = &row.work_package_id;
            let (record, meta) =
                checked_record_observation(source, std::slice::from_ref(row), event, artifact)?;
            if &record.work_package_spec_ref.work_package_id != work_package
                || record.work_package_spec_ref.revision.get() != revision
            {
                return Err(current_error());
            }
            validate_record_insertion_parts(&record, latest.get(work_package), false)?;
            update_record_indexes(&mut latest, &mut approved, &mut approved_by_plan, &record);
            let provenance =
                super::approved_plan_provenance_root(planning.checked_state(), &record.plan_ref)?;
            if record.state == DeclarationState::Approved {
                checked.push((record, meta, provenance));
            }
        }
        let root = checked_summary_root(
            project,
            &latest,
            &approved,
            &approved_by_plan,
            records,
            reviews,
        )?;
        if let Some(event) = anchor {
            validate_current_observation(source, event)?;
        }
        if anchor.is_none() && (!records.is_empty() || !reviews.is_empty()) {
            return Err(current_error());
        }
        let coordinate = anchor.map(WorkPackageSpecEventCoordinateV1::from_event);
        validate_summary_anchor(
            coordinate.as_ref(),
            &latest,
            &root,
            records,
            anchor,
            artifact,
        )?;
        let observations = checked
            .into_iter()
            .map(
                |(record, event, provenance)| WorkPackageSpecReadinessObservationV1 {
                    source: source.clone(),
                    owner_root: root.clone(),
                    project_id: project.clone(),
                    plan_provenance_root: provenance,
                    latest_approved: approved.get(&record.work_package_spec_ref.work_package_id)
                        == Some(&record.work_package_spec_ref),
                    record,
                    event,
                },
            )
            .collect();
        let current = WorkPackageSpecCurrentReadBasisV1 {
            checkpoint: WorkPackageSpecCurrentCheckpointV1 {
                schema_version: 1,
                producer: "keelume-work_package-spec-current-v1".into(),
                project_id: project.clone(),
                source: source.clone(),
                last_event: coordinate,
                root,
                latest_revision_by_work_package: latest,
                latest_approved_by_work_package: approved,
                latest_approved_by_work_package_and_plan: approved_by_plan,
            },
        };
        Ok((current, observations))
    }

    pub fn semantic_demands(
        &self,
    ) -> impl Iterator<Item = (&PlanRef, &keelume_model::artifact::ArtifactRef)> {
        self.observations.iter().map(|observation| {
            (
                &observation.record.plan_ref,
                &observation.record.artifact_ref,
            )
        })
    }
}

impl WorkPackageSpecCurrentReadBasisV1 {
    /// Restore the complete original inventory, not a receipt or write grant.
    /// Historical retries must additionally reconstruct the original quote and
    /// finish the actual event with the ordinary publication transition.
    #[allow(clippy::too_many_arguments)]
    pub fn from_history_observations(
        project: &ProjectId,
        source: &WorkPackageSpecSourceCutV1,
        planning: &crate::planning::draft::PlanningHistoryBasis,
        records: &[WorkPackageRecordRootsRowV1],
        reviews: &[ReviewChainRowV1],
        revisions: &[(StoredEvent, &PublishedArtifact)],
        anchor: Option<&StoredEvent>,
        artifact: Option<&PublishedArtifact>,
    ) -> Result<Self, WorkPackageSpecErrorV1> {
        WorkPackageSpecHistoryBasisV1::prepare_inventory(
            project, source, planning, records, reviews, revisions, anchor, artifact,
        )
        .map(|(current, _)| current)
    }
}

impl WorkPackageSpecReplayV1 {
    /// Export only the affected root and compact current from a complete fold
    /// retaining this exact last owner event. This is cache data, not a shortcut
    /// around prepare/finish or proof of canonical source freshness.
    pub fn current_update(
        &self,
        event: &StoredEvent,
        artifact: Option<&PublishedArtifact>,
    ) -> Result<(CanonicalPayload, WorkPackageSpecRootSummaryV1), WorkPackageSpecErrorV1> {
        if self.retained_event().map(|retained| retained.event()) != Some(event)
            || self.last_event.as_ref()
                != Some(&WorkPackageSpecEventCoordinateV1::from_event(event))
            || wire::event_artifact_reference(event)?.as_ref() != artifact.map(|a| &a.reference)
        {
            return Err(current_error());
        }
        let decoded = wire::decode_event(event, artifact)?;
        if decoded.resulting_state_root != self.state.state_root {
            return Err(current_error());
        }
        let record = decoded.record;
        if self.revision(&record.work_package_spec_ref)? != &record {
            return Err(current_error());
        }
        let row = WorkPackageSpecRootSummaryV1::Revision {
            work_package_spec_ref: record.work_package_spec_ref,
            event_sequence: event.sequence,
            root: record.record_root,
        };
        Ok((
            self.current_checkpoint(WorkPackageSpecSourceCutV1 {
                sequence: event.sequence,
                event_digest: Some(event.event_digest.clone()),
            })?,
            row,
        ))
    }

    /// Export compact current maps from this complete checked fold. The caller
    /// retains canonical same-cut coverage; the cut is not independently proven.
    pub fn current_checkpoint(
        &self,
        source: WorkPackageSpecSourceCutV1,
    ) -> Result<CanonicalPayload, WorkPackageSpecErrorV1> {
        let checkpoint = WorkPackageSpecCurrentCheckpointV1 {
            schema_version: 1,
            producer: "keelume-work_package-spec-current-v1".into(),
            project_id: self.state.project_id.clone(),
            source,
            last_event: self.last_event.clone(),
            root: self.state.state_root.clone(),
            latest_revision_by_work_package: self.state.latest_revision_by_work_package.clone(),
            latest_approved_by_work_package: self.state.latest_approved_by_work_package.clone(),
            latest_approved_by_work_package_and_plan: self
                .state
                .latest_approved_by_work_package_and_plan
                .clone(),
        };
        validate_current_checkpoint(&checkpoint)?;
        encode_current(&checkpoint)
    }

    /// Export once during explicit rebuild, not after every event. This scans
    /// the supplied history and builds one owner digest-to-sequence map; it
    /// does not parse payloads, repeat policy, or expose private record metadata.
    pub fn current_root_summaries(
        &self,
        events: &[StoredEvent],
    ) -> Result<WorkPackageSpecRootSummariesV1, WorkPackageSpecErrorV1> {
        let mut sequences = BTreeMap::new();
        let mut last_event = None;
        for event in events {
            if !event
                .action
                .as_str()
                .starts_with("keelume.work_package_spec.")
            {
                continue;
            }
            if !wire::is_work_package_spec_action(event.action.as_str())
                || sequences
                    .insert(&event.event_digest, event.sequence)
                    .is_some()
            {
                return Err(current_error());
            }
            last_event = Some(WorkPackageSpecEventCoordinateV1::from_event(event));
        }
        if event_source_root(events) != self.event_source_root || last_event != self.last_event {
            return Err(current_error());
        }
        let mut rows = Vec::new();
        for records in self.state.records_by_work_package.values() {
            for record in records {
                let reference = &record.work_package_spec_ref;
                let metadata = self
                    .record_events
                    .get(&(reference.work_package_id.clone(), reference.revision.get()))
                    .ok_or_else(current_error)?;
                if sequences.get(&metadata.event_digest) != Some(&metadata.sequence) {
                    return Err(current_error());
                }
                rows.push(WorkPackageSpecRootSummaryV1::Revision {
                    work_package_spec_ref: reference.clone(),
                    event_sequence: metadata.sequence,
                    root: record.record_root.clone(),
                });
            }
        }
        for ((candidate, packet), result) in &self.state.review_chains_by_candidate {
            let event_sequence = result
                .event_digest
                .as_ref()
                .and_then(|digest| sequences.get(digest))
                .copied()
                .ok_or_else(current_error)?;
            rows.push(WorkPackageSpecRootSummaryV1::Review {
                candidate_root: candidate.clone(),
                packet_root: packet.clone(),
                event_sequence,
                root: result.result_root.clone(),
            });
        }
        Ok(WorkPackageSpecRootSummariesV1 { rows, last_event })
    }

    /// Separate history-index inputs, never embedded in the current checkpoint.
    /// These are roots only, not deserializable records or Review authority.
    pub fn current_root_rows(&self) -> (Vec<WorkPackageRecordRootsRowV1>, Vec<ReviewChainRowV1>) {
        let records = self
            .state
            .records_by_work_package
            .iter()
            .map(|(work_package, records)| WorkPackageRecordRootsRowV1 {
                work_package_id: work_package.clone(),
                record_roots: records.iter().map(|r| r.record_root.clone()).collect(),
            })
            .collect();
        let reviews = self
            .state
            .review_chains_by_candidate
            .iter()
            .map(|((candidate, packet), result)| ReviewChainRowV1 {
                candidate_root: candidate.clone(),
                packet_root: packet.clone(),
                result_root: result.result_root.clone(),
            })
            .collect();
        (records, reviews)
    }
}

#[derive(Clone)]
struct ReviewPublication {
    matrix: WorkPackageSpecReviewCoverageV1,
    results: BTreeMap<(Sha256Digest, Sha256Digest), WorkPackageSpecReviewResultV1>,
    context: WorkPackageSpecPlanContextV1,
}

/// Complete Frozen/predecessor/tip inputs at one owner cut. Application still
/// proves Store authenticity/currentness and Missing operation admission.
pub struct WorkPackageSpecReviewPublicationV1 {
    current: WorkPackageSpecCurrentReadBasisV1,
    records: Vec<WorkPackageRecordRootsRowV1>,
    reviews: Vec<ReviewChainRowV1>,
    observed: Vec<WorkPackageSpecRevisionRecordV1>,
    review: ReviewPublication,
}

impl WorkPackageSpecReviewPublicationV1 {
    pub fn bind_indexed(
        self,
        request: &WorkPackageSpecIndexedReviewV1,
        correction: Option<(&Sha256Digest, &keelume_model::ValidatedText)>,
        baseline: Option<(&StoredEvent, &PublishedArtifact)>,
    ) -> Result<WorkPackageSpecPublicationBeforeV1, WorkPackageSpecErrorV1> {
        request.admit_new_from_record(
            self.current.latest(&request.frozen_ref.work_package_id),
            &self.observed[0],
        )?;
        self.bind_historical_indexed(request, correction, baseline)
    }

    /// Resolve the original request mode without today's new-operation
    /// admission. A completed historical transition and matcher are still
    /// required; this method never issues a receipt or write authorization.
    pub fn bind_historical_indexed(
        self,
        request: &WorkPackageSpecIndexedReviewV1,
        correction: Option<(&Sha256Digest, &keelume_model::ValidatedText)>,
        baseline: Option<(&StoredEvent, &PublishedArtifact)>,
    ) -> Result<WorkPackageSpecPublicationBeforeV1, WorkPackageSpecErrorV1> {
        request.context_reference_from_record(
            self.current.latest(&request.frozen_ref.work_package_id),
            &self.observed[0],
        )?;
        let command = request.resolve_corrected_matrix(&self.review.matrix, correction)?;
        self.bind_command(&command, baseline)
    }

    pub fn bind_command(
        mut self,
        command: &WorkPackageSpecCommandV1,
        baseline: Option<(&StoredEvent, &PublishedArtifact)>,
    ) -> Result<WorkPackageSpecPublicationBeforeV1, WorkPackageSpecErrorV1> {
        let command = normalize_command(command.clone())?;
        let reference = match &command {
            WorkPackageSpecCommandV1::RecordReviewResult { frozen_ref, .. }
            | WorkPackageSpecCommandV1::CorrectReviewResult { frozen_ref, .. } => frozen_ref,
            WorkPackageSpecCommandV1::Approve {
                frozen_ref,
                candidate,
                ..
            } if candidate.work_package_id == frozen_ref.work_package_id => frozen_ref,
            WorkPackageSpecCommandV1::ReviseFrozen {
                previous_frozen,
                candidate,
                ..
            } if candidate.work_package_id == previous_frozen.work_package_id => previous_frozen,
            _ => return Err(current_error()),
        };
        if reference != &self.observed[0].work_package_spec_ref {
            return Err(current_error());
        }
        if let WorkPackageSpecCommandV1::RecordReviewResult { draft, .. }
        | WorkPackageSpecCommandV1::CorrectReviewResult { draft, .. } = &command
        {
            self.review.matrix = compiler::select_review_basis(
                self.review.matrix,
                &self.review.results,
                draft.review_identity.as_ref(),
            )?;
        }
        match (
            self.current.latest_approved(&reference.work_package_id),
            baseline,
        ) {
            (None, None) => (),
            (Some(required), Some((event, artifact))) => {
                let (record, _) = checked_record_observation(
                    self.current.source(),
                    &self.records,
                    event,
                    artifact,
                )?;
                if &record.work_package_spec_ref != required
                    || record.state != DeclarationState::Approved
                {
                    return Err(current_error());
                }
                self.observed.push(record);
            }
            _ => return Err(current_error()),
        }
        let stats = WorkPackageSpecStatsV1 {
            revision_records: self.observed.len() as u64,
            ..WorkPackageSpecStatsV1::default()
        };
        Ok(WorkPackageSpecPublicationBeforeV1 {
            current: self.current,
            records: self.records,
            reviews: self.reviews,
            command,
            observed: self.observed,
            stats,
            review: Some(self.review),
        })
    }
}

/// Complete root inventory plus the checked records needed for one command.
/// This capability is bound to one normalized command. App must additionally
/// prove one Store/Planning generation; these owner roots do not prove freshness.
#[derive(Clone)]
pub struct WorkPackageSpecPublicationBeforeV1 {
    current: WorkPackageSpecCurrentReadBasisV1,
    records: Vec<WorkPackageRecordRootsRowV1>,
    reviews: Vec<ReviewChainRowV1>,
    command: WorkPackageSpecCommandV1,
    observed: Vec<WorkPackageSpecRevisionRecordV1>,
    stats: WorkPackageSpecStatsV1,
    review: Option<ReviewPublication>,
}

impl WorkPackageSpecPublicationBeforeV1 {
    /// A first modern bridge needs the actual legacy author lineage. Current
    /// carries only checked command-local records; callers must use Full then.
    pub fn requires_legacy_participant_origins(&self) -> bool {
        super::mutation::preparation_predecessor(&self.command)
            .and_then(|r| self.observed(r))
            .is_some_and(|r| r.participant_basis.is_none())
    }
    pub fn preparation_basis(&self) -> Option<&crate::identity::ParticipantBasisV3> {
        super::mutation::preparation_predecessor(&self.command)
            .and_then(|r| self.observed(r))
            .and_then(|r| r.participant_basis.as_ref())
    }
    /// Proposed native statement, never a review result or write grant.
    pub fn review_statement(
        &self,
        reviewer: &ActorRef,
        transmitter: &ActorRef,
    ) -> Result<serde_json::Value, WorkPackageSpecErrorV1> {
        let review = self.review.as_ref().ok_or_else(current_error)?;
        super::mutation::review_statement(
            &review.matrix,
            &review.results,
            reviewer,
            transmitter,
            &self.command,
        )
    }
    /// Interpret an existing indexed request against its original complete
    /// matrix. New-operation mode restrictions intentionally do not apply.
    pub fn resolve_historical_indexed(
        &self,
        request: &WorkPackageSpecIndexedReviewV1,
        correction: Option<(&Sha256Digest, &keelume_model::ValidatedText)>,
    ) -> Result<WorkPackageSpecCommandV1, WorkPackageSpecErrorV1> {
        let review = self.review.as_ref().ok_or_else(current_error)?;
        let record = self
            .observed(&request.frozen_ref)
            .ok_or_else(current_error)?;
        request.context_reference_from_record(
            self.current.latest(&request.frozen_ref.work_package_id),
            record,
        )?;
        request.resolve_corrected_matrix(&review.matrix, correction)
    }

    pub fn from_observations(
        current: WorkPackageSpecCurrentReadBasisV1,
        records: &[WorkPackageRecordRootsRowV1],
        reviews: &[ReviewChainRowV1],
        command: &WorkPackageSpecCommandV1,
        observations: &[(&StoredEvent, &PublishedArtifact)],
    ) -> Result<Self, WorkPackageSpecErrorV1> {
        let command = normalize_command(command.clone())?;
        let (candidate, previous) = match &command {
            WorkPackageSpecCommandV1::SaveDraft {
                candidate,
                previous,
                ..
            } => (candidate, previous.as_ref()),
            WorkPackageSpecCommandV1::Freeze {
                candidate,
                previous_draft,
                ..
            } => (candidate, Some(previous_draft)),
            _ => return Err(current_error()),
        };
        // Recheck the complete row/root contract, without pretending an anchor
        // was read. The incoming current basis already has a checked anchor.
        WorkPackageSpecCurrentRestoreV1::prepare(
            current.project_id(),
            current.source(),
            &current.current_checkpoint()?,
            records,
            reviews,
        )?;
        let mut required = Vec::new();
        if let Some(reference) = current.latest_approved(&candidate.work_package_id) {
            required.push(reference);
        }
        if let Some(reference) = previous
            && !required.contains(&reference)
        {
            required.push(reference);
        }
        if observations.len() != required.len() {
            return Err(current_error());
        }
        let mut observed = Vec::<WorkPackageSpecRevisionRecordV1>::new();
        for (event, artifact) in observations {
            if event.schema_version != 1
                || event.sequence == 0
                || event.sequence > current.source().sequence
                || (event.sequence == current.source().sequence
                    && Some(&event.event_digest) != current.source().event_digest.as_ref())
            {
                return Err(current_error());
            }
            let decoded = wire::decode_event(event, Some(artifact))?;
            let record = decoded.record;
            if !required.contains(&&record.work_package_spec_ref)
                || observed
                    .iter()
                    .any(|prior| prior.work_package_spec_ref == record.work_package_spec_ref)
                || records
                    .iter()
                    .find(|r| r.work_package_id == record.work_package_spec_ref.work_package_id)
                    .and_then(|r| {
                        usize::try_from(record.work_package_spec_ref.revision.get() - 1)
                            .ok()
                            .and_then(|index| r.record_roots.get(index))
                    })
                    != Some(&record.record_root)
            {
                return Err(current_error());
            }
            validate_record_phase(&record)?;
            super::quote::artifact_candidate(&record, artifact)?;
            if current.latest_approved(&candidate.work_package_id)
                == Some(&record.work_package_spec_ref)
                && record.state != DeclarationState::Approved
            {
                return Err(current_error());
            }
            observed.push(record);
        }
        let stats = WorkPackageSpecStatsV1 {
            revision_records: observed.len() as u64,
            ..WorkPackageSpecStatsV1::default()
        };
        Ok(Self {
            current,
            records: records.to_vec(),
            reviews: reviews.to_vec(),
            command,
            observed,
            stats,
            review: None,
        })
    }

    pub fn root(&self) -> &Sha256Digest {
        self.current.root()
    }
    pub fn source(&self) -> &WorkPackageSpecSourceCutV1 {
        self.current.source()
    }
    pub fn project_id(&self) -> &ProjectId {
        self.current.project_id()
    }
    pub fn command(&self) -> &WorkPackageSpecCommandV1 {
        &self.command
    }
    pub fn count_operation_lookup(&mut self) -> Result<(), WorkPackageSpecErrorV1> {
        self.stats.operation_lookups = checked_inc(self.stats.operation_lookups)?;
        Ok(())
    }
    fn publication(
        &self,
    ) -> (
        &keelume_model::WorkPackageSpecRevision,
        Option<&WorkPackageSpecRef>,
    ) {
        match &self.command {
            WorkPackageSpecCommandV1::SaveDraft {
                candidate,
                previous,
                ..
            } => (candidate, previous.as_ref()),
            WorkPackageSpecCommandV1::Freeze {
                candidate,
                previous_draft,
                ..
            } => (candidate, Some(previous_draft)),
            WorkPackageSpecCommandV1::Approve {
                candidate,
                frozen_ref,
                ..
            } => (candidate, Some(frozen_ref)),
            WorkPackageSpecCommandV1::ReviseFrozen {
                candidate,
                previous_frozen,
                ..
            } => (candidate, Some(previous_frozen)),
            _ => unreachable!("record-publication commands carry a declaration"),
        }
    }
    fn observed(&self, reference: &WorkPackageSpecRef) -> Option<&WorkPackageSpecRevisionRecordV1> {
        self.observed
            .iter()
            .find(|record| &record.work_package_spec_ref == reference)
    }
    fn validate_expected(&self, expected: &Sha256Digest) -> Result<(), WorkPackageSpecErrorV1> {
        if self.root() != expected {
            return Err(WorkPackageSpecErrorV1::local(
                WorkPackageSpecErrorCodeV1::StaleStateRoot,
                Some(WorkPackageSpecObjectKeyV1::State(Some(json_value(
                    expected,
                )))),
            ));
        }
        Ok(())
    }
    fn scope(
        &self,
        expected: &Sha256Digest,
        candidate: Option<&PublishedArtifact>,
        baseline: Option<&PublishedArtifact>,
    ) -> Result<super::quote::ScopeQuotation, WorkPackageSpecErrorV1> {
        self.validate_expected(expected)?;
        let candidate = self.command_candidate(candidate)?;
        let mut stats = self.stats.clone();
        stats.scope_baseline_lookups = checked_inc(stats.scope_baseline_lookups)?;
        let approved = self
            .current
            .latest_approved(&candidate.work_package_id)
            .and_then(|reference| self.observed(reference));
        super::quote::scope_for_candidate(candidate, approved, baseline, stats)
    }
    fn command_candidate(
        &self,
        artifact: Option<&PublishedArtifact>,
    ) -> Result<keelume_model::WorkPackageSpecRevision, WorkPackageSpecErrorV1> {
        match &self.command {
            WorkPackageSpecCommandV1::RecordReviewResult { frozen_ref, .. }
            | WorkPackageSpecCommandV1::CorrectReviewResult { frozen_ref, .. } => {
                let record = self.observed(frozen_ref).ok_or_else(current_error)?;
                super::quote::artifact_candidate(
                    record,
                    artifact.ok_or_else(|| artifact_error(&record.artifact_ref))?,
                )
            }
            _ => Ok(self.publication().0.clone()),
        }
    }
    pub fn candidate_artifact_reference(
        &self,
        expected: &Sha256Digest,
    ) -> Result<Option<&keelume_model::artifact::ArtifactRef>, WorkPackageSpecErrorV1> {
        self.validate_expected(expected)?;
        match &self.command {
            WorkPackageSpecCommandV1::RecordReviewResult { frozen_ref, .. }
            | WorkPackageSpecCommandV1::CorrectReviewResult { frozen_ref, .. } => Ok(Some(
                &self
                    .observed(frozen_ref)
                    .ok_or_else(current_error)?
                    .artifact_ref,
            )),
            _ => Ok(None),
        }
    }
    pub fn baseline_artifact_reference(
        &self,
        expected: &Sha256Digest,
        candidate: Option<&PublishedArtifact>,
    ) -> Result<Option<&keelume_model::artifact::ArtifactRef>, WorkPackageSpecErrorV1> {
        self.validate_expected(expected)?;
        let candidate = self.command_candidate(candidate)?;
        checked_inc(self.stats.scope_baseline_lookups)?;
        Ok(self
            .current
            .latest_approved(&candidate.work_package_id)
            .and_then(|reference| self.observed(reference))
            .map(|record| &record.artifact_ref))
    }
    pub fn predecessor_artifact_reference(
        &self,
        expected: &Sha256Digest,
        candidate: Option<&PublishedArtifact>,
        baseline: Option<&PublishedArtifact>,
    ) -> Result<Option<&keelume_model::artifact::ArtifactRef>, WorkPackageSpecErrorV1> {
        self.scope(expected, candidate, baseline)?;
        Ok(command_predecessor(&self.command)
            .and_then(|reference| self.observed(reference))
            .map(|record| &record.artifact_ref))
    }
    pub fn quote(
        &self,
        actor: ActorRef,
        expected: Sha256Digest,
        facts: WorkPackageSpecQuoteFactsV1<'_>,
    ) -> Result<WorkPackageSpecMutationQuoteV1, WorkPackageSpecErrorV1> {
        self.scope(&expected, facts.candidate, facts.approved_baseline)?
            .finish(
                actor,
                expected,
                &self.command,
                command_predecessor(&self.command).and_then(|reference| self.observed(reference)),
                facts.predecessor,
            )
    }
    pub fn primary_context_reference(&self) -> Result<PlanRef, WorkPackageSpecErrorV1> {
        if let Some(review) = &self.review {
            let reference = &review.matrix.candidate.work_package_spec_ref;
            let prior = self.observed(reference).ok_or_else(current_error)?;
            match &self.command {
                WorkPackageSpecCommandV1::RecordReviewResult { .. }
                | WorkPackageSpecCommandV1::CorrectReviewResult { .. } => {
                    super::mutation::review_predecessor(
                        self.current.latest(&reference.work_package_id),
                        Some(prior),
                        reference,
                    )?;
                }
                WorkPackageSpecCommandV1::Approve { candidate, .. } => {
                    super::mutation::approval_predecessor(
                        self.current.latest(&candidate.work_package_id),
                        Some(prior),
                        reference,
                        candidate,
                    )?;
                    if prior.revision_edge == WorkPackageSpecRevisionEdgeV1::CorrectFrozen
                        && prior.previous.is_none()
                    {
                        return Err(work_package_error(
                            WorkPackageSpecErrorCodeV1::RevisionLineageMismatch,
                            reference,
                        ));
                    }
                }
                WorkPackageSpecCommandV1::ReviseFrozen { candidate, .. } => {
                    super::mutation::correction_predecessor(
                        self.current.latest(&candidate.work_package_id),
                        Some(prior),
                        reference,
                        candidate,
                    )?;
                }
                _ => return Err(current_error()),
            }
            return Ok(prior.plan_ref.clone());
        }
        let (candidate, previous) = self.publication();
        match &self.command {
            WorkPackageSpecCommandV1::SaveDraft { plan_ref, .. } => {
                require_state(candidate, DeclarationState::Draft)?;
                validate_next_from_latest(
                    self.current.latest(&candidate.work_package_id),
                    previous,
                    candidate,
                )?;
                Ok(plan_ref.clone())
            }
            WorkPackageSpecCommandV1::Freeze { previous_draft, .. } => {
                let prior = super::mutation::freeze_predecessor(
                    self.current.latest(&candidate.work_package_id),
                    self.observed(previous_draft),
                    previous_draft,
                    candidate,
                )?;
                Ok(prior.plan_ref.clone())
            }
            _ => unreachable!("constructor accepts only SaveDraft or Freeze"),
        }
    }
    pub(super) fn prepare_record(
        &self,
        context: Option<&WorkPackageSpecPlanContextV1>,
        actor: &ActorRef,
        binding: &Sha256Digest,
        confirmation: Option<Sha256Digest>,
        mut stats: WorkPackageSpecStatsV1,
        modern: Option<&WorkPackageSpecModernMetadataV3>,
    ) -> Result<super::mutation::PreparedMutation, WorkPackageSpecErrorV1> {
        let plan = self.primary_context_reference()?;
        let context = context
            .filter(|context| {
                context.plan_ref() == &plan
                    && &context.project.id == self.project_id()
                    && self
                        .review
                        .as_ref()
                        .is_none_or(|review| review.context.provenance == context.provenance)
            })
            .ok_or_else(|| plan_error(WorkPackageSpecErrorCodeV1::PlanProvenanceMismatch, &plan))?;
        let mut prepared = match &self.command {
            WorkPackageSpecCommandV1::SaveDraft { .. } => super::mutation::prepare_draft_record(
                context,
                self.publication()
                    .1
                    .and_then(|reference| self.observed(reference)),
                &self.command,
                binding,
                confirmation,
                stats,
            ),
            WorkPackageSpecCommandV1::Freeze { previous_draft, .. } => {
                super::mutation::prepare_frozen_record(
                    context,
                    self.observed(previous_draft).ok_or_else(current_error)?,
                    &self.command,
                    actor,
                    binding,
                    confirmation,
                    stats,
                )
            }
            WorkPackageSpecCommandV1::RecordReviewResult { .. }
            | WorkPackageSpecCommandV1::CorrectReviewResult { .. } => {
                let review = self.review.as_ref().ok_or_else(current_error)?;
                super::mutation::prepare_review_result(
                    &review.matrix,
                    &review.results,
                    actor,
                    &self.command,
                    stats,
                    modern,
                )
            }
            WorkPackageSpecCommandV1::Approve { frozen_ref, .. } => {
                let review = self.review.as_ref().ok_or_else(current_error)?;
                let authorization = gate::approval_authorization_for_results(
                    &review.results,
                    &review.matrix,
                    binding,
                )?;
                super::mutation::prepare_approved_record(
                    self.observed(frozen_ref).ok_or_else(current_error)?,
                    &self.command,
                    authorization,
                    binding,
                    confirmation,
                    stats,
                )
            }
            WorkPackageSpecCommandV1::ReviseFrozen {
                previous_frozen, ..
            } => {
                let prior = self.observed(previous_frozen).ok_or_else(current_error)?;
                let (preflight, intent) = super::mutation::correction_candidate(
                    context,
                    prior,
                    &self.command,
                    &mut stats,
                )?;
                let review = self.review.as_ref().ok_or_else(current_error)?;
                let authorization = gate::correction_authorization_for_results(
                    &review.results,
                    &review.matrix,
                    binding,
                    &intent,
                )?;
                super::mutation::prepare_corrected_record(
                    prior,
                    &self.command,
                    preflight,
                    authorization,
                    actor,
                    binding,
                    confirmation,
                    stats,
                )
            }
        }?;
        let prior = super::mutation::preparation_predecessor(&self.command)
            .and_then(|reference| self.observed(reference));
        prepared.bind_preparation(prior, &self.command, actor, modern, None)?;
        Ok(prepared)
    }

    // Root arithmetic is shared by preview and actual successor; neither path
    // materializes a partial WorkPackageSpecState with fabricated historical records.
    fn insert_record(
        &mut self,
        record: &WorkPackageSpecRevisionRecordV1,
    ) -> Result<(), WorkPackageSpecErrorV1> {
        let reference = &record.work_package_spec_ref;
        let index = self
            .records
            .binary_search_by(|row| row.work_package_id.cmp(&reference.work_package_id));
        let duplicate = index
            .ok()
            .is_some_and(|i| reference.revision.get() <= self.records[i].record_roots.len() as u64);
        validate_record_insertion_parts(
            record,
            self.current.latest(&reference.work_package_id),
            duplicate,
        )?;
        update_record_indexes(
            &mut self.current.checkpoint.latest_revision_by_work_package,
            &mut self.current.checkpoint.latest_approved_by_work_package,
            &mut self
                .current
                .checkpoint
                .latest_approved_by_work_package_and_plan,
            record,
        );
        match index {
            Ok(i) => self.records[i]
                .record_roots
                .push(record.record_root.clone()),
            Err(i) => self.records.insert(
                i,
                WorkPackageRecordRootsRowV1 {
                    work_package_id: reference.work_package_id.clone(),
                    record_roots: vec![record.record_root.clone()],
                },
            ),
        }
        self.recompute_root()
    }
    fn recompute_root(&mut self) -> Result<(), WorkPackageSpecErrorV1> {
        self.current.checkpoint.root = roots::state_root_from_parts(
            self.project_id(),
            &self.current.checkpoint.latest_revision_by_work_package,
            &self.current.checkpoint.latest_approved_by_work_package,
            &self
                .current
                .checkpoint
                .latest_approved_by_work_package_and_plan,
            self.records
                .iter()
                .map(|r| (&r.work_package_id, r.record_roots.iter())),
            self.reviews
                .iter()
                .map(|r| (&r.candidate_root, &r.packet_root, &r.result_root)),
        )?;
        Ok(())
    }
    pub(super) fn preview_root(
        &self,
        record: Option<&WorkPackageSpecRevisionRecordV1>,
        result: Option<&WorkPackageSpecReviewResultV1>,
    ) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
        let mut preview = self.clone();
        match (record, result) {
            (Some(record), None) => preview.insert_record(record)?,
            (None, Some(result)) => preview.insert_result(result)?,
            _ => return Err(current_error()),
        }
        Ok(preview.current.checkpoint.root)
    }
    fn insert_result(
        &mut self,
        result: &WorkPackageSpecReviewResultV1,
    ) -> Result<(), WorkPackageSpecErrorV1> {
        let review = self.review.as_mut().ok_or_else(current_error)?;
        let key = (result.candidate_root.clone(), result.packet_root.clone());
        correction::validate_transition(review.results.get(&key), result)?;
        review.results.insert(key, result.clone());
        let row = ReviewChainRowV1 {
            candidate_root: result.candidate_root.clone(),
            packet_root: result.packet_root.clone(),
            result_root: result.result_root.clone(),
        };
        match self.reviews.binary_search_by(|r| {
            (&r.candidate_root, &r.packet_root).cmp(&(&row.candidate_root, &row.packet_root))
        }) {
            Ok(i) => self.reviews[i] = row,
            Err(i) => self.reviews.insert(i, row),
        }
        self.recompute_root()
    }
    pub fn event_artifact_reference(
        event: &StoredEvent,
    ) -> Result<Option<keelume_model::artifact::ArtifactRef>, WorkPackageSpecErrorV1> {
        wire::event_artifact_reference(event)
    }
    pub fn revision_artifact_reference(
        event: &StoredEvent,
    ) -> Result<keelume_model::artifact::ArtifactRef, WorkPackageSpecErrorV1> {
        wire::event_artifact_reference(event)?.ok_or_else(current_error)
    }
    pub fn append_publication(
        self,
        _event: &StoredEvent,
        _artifact: Option<&PublishedArtifact>,
        _context: &WorkPackageSpecPlanContextV1,
    ) -> Result<WorkPackageSpecPublicationSuccessorV1, WorkPackageSpecErrorV1> {
        // Retired event binding is not a DeclaredRef conversion or an Exact path.
        Err(wire::not_yet_migrated())
    }
}

/// Actual decoded successor, never just the preparer's predicted root.
pub struct WorkPackageSpecPublicationSuccessorV1 {
    current: WorkPackageSpecCurrentReadBasisV1,
    event: StoredEvent,
    row: WorkPackageSpecRootSummaryV1,
    pub(super) stats: WorkPackageSpecStatsV1,
}
impl WorkPackageSpecPublicationSuccessorV1 {
    pub fn event(&self) -> &StoredEvent {
        &self.event
    }
    pub fn root(&self) -> &Sha256Digest {
        self.current.root()
    }
    pub fn current_update(
        &self,
    ) -> Result<(CanonicalPayload, WorkPackageSpecRootSummaryV1), WorkPackageSpecErrorV1> {
        Ok((self.current.current_checkpoint()?, self.row.clone()))
    }
}

fn current_error() -> WorkPackageSpecErrorV1 {
    WorkPackageSpecErrorV1::local(WorkPackageSpecErrorCodeV1::InvalidEvent, None)
}
fn current_digest(value: String) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    Sha256Digest::new(value).map_err(|_| current_error())
}
fn current_model_bytes(value: &serde_json::Value) -> Result<Vec<u8>, WorkPackageSpecErrorV1> {
    keelume_model::canonicalize_json_value_v1(value).map_err(|_| current_error())
}
fn decode_current_map(
    rows: BTreeMap<String, serde_json::Value>,
) -> Result<BTreeMap<WorkPackageId, WorkPackageSpecRef>, WorkPackageSpecErrorV1> {
    rows.into_iter()
        .map(|(id, value)| {
            let work_package = WorkPackageId::new(id).map_err(|_| current_error())?;
            let reference = WorkPackageSpecRef::from_json_v1(&current_model_bytes(&value)?)
                .map_err(|_| current_error())?;
            if work_package != reference.work_package_id {
                return Err(current_error());
            }
            Ok((work_package, reference))
        })
        .collect()
}
fn validate_current_checkpoint(
    checkpoint: &WorkPackageSpecCurrentCheckpointV1,
) -> Result<(), WorkPackageSpecErrorV1> {
    if checkpoint.schema_version != 1
        || checkpoint.producer != "keelume-work_package-spec-current-v1"
        || (checkpoint.source.sequence == 0) != checkpoint.source.event_digest.is_none()
        || checkpoint.last_event.as_ref().is_some_and(|last| {
            last.sequence == 0
                || last.sequence > checkpoint.source.sequence
                || (last.sequence == checkpoint.source.sequence
                    && Some(&last.event_digest) != checkpoint.source.event_digest.as_ref())
        })
    {
        return Err(current_error());
    }
    Ok(())
}
fn encode_current(
    checkpoint: &WorkPackageSpecCurrentCheckpointV1,
) -> Result<CanonicalPayload, WorkPackageSpecErrorV1> {
    let value = serde_json::to_value(checkpoint).map_err(|_| current_error())?;
    CanonicalPayload::new(
        keelume_model::canonicalize_json_value_v1(&value).map_err(|_| current_error())?,
    )
    .map_err(|_| current_error())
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
pub(super) fn event_source_root(events: &[StoredEvent]) -> Sha256Digest {
    events
        .iter()
        .filter(|event| {
            event
                .action
                .as_str()
                .starts_with("keelume.work_package_spec.")
        })
        .fold(event_source_seed(), |root, event| {
            advance_event_source(&root, event)
        })
}

fn validate_record_header(
    state: &WorkPackageSpecStateV1,
    record: &WorkPackageSpecRevisionRecordV1,
    decoded: &wire::DecodedEvent,
) -> Result<(), WorkPackageSpecErrorV1> {
    let candidate = super::quote::command_candidate(state, &decoded.command, None)?;
    if work_package_ref(&candidate) != record.work_package_spec_ref
        || candidate.state != record.state
    {
        return Err(artifact_error(&record.artifact_ref));
    }
    if record.event_workspace_binding_digest != decoded.event_workspace_binding_digest
        || record.human_confirmation_root != decoded.human_confirmation_root
    {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::InvalidRecordPhase,
            &record.work_package_spec_ref,
        ));
    }
    Ok(())
}

/// Only a completed fold can construct this historical event identity.
/// ```compile_fail
/// let _ = keelume_engine::work_package_spec::ReplayedWorkPackageSpecEventV1 { event: panic!() };
/// ```
pub struct ReplayedWorkPackageSpecEventV1 {
    event: StoredEvent,
}
impl ReplayedWorkPackageSpecEventV1 {
    pub fn event(&self) -> &StoredEvent {
        &self.event
    }
}
impl WorkPackageSpecReplayV1 {
    pub fn for_operation(
        project_id: keelume_model::ProjectId,
        operation: Sha256Digest,
    ) -> Result<Self, WorkPackageSpecErrorV1> {
        let mut replay = Self::new(project_id)?;
        replay.retained_operation = Some(operation);
        Ok(replay)
    }
    pub fn retained_event(&self) -> Option<&ReplayedWorkPackageSpecEventV1> {
        self.retained.as_ref()
    }
    pub fn count_operation_lookup(&mut self) -> Result<(), WorkPackageSpecErrorV1> {
        self.state.stats.operation_lookups = checked_inc(self.state.stats.operation_lookups)?;
        Ok(())
    }
}

#[cfg(test)]
pub(super) mod retired_binding_contract {
    use super::*;
    // Direct private-guard probes used by the owner-local retired-binding test.
    // These values do not construct a Plan context or completed publication.
    pub(in crate::work_package_spec) fn assert_retired_record_bindings_refused(
        replay: &WorkPackageSpecReplayV1,
        event: &StoredEvent,
        artifact: &PublishedArtifact,
        envelope: &WorkPackageSpecCommandEnvelopeV1,
        _quote: &WorkPackageSpecMutationQuoteV1,
        record: &WorkPackageSpecRevisionRecordV1,
    ) {
        let decoded = wire::DecodedEvent {
            command_intent_digest: None,
            expected_state_root: envelope.expected_state_root.clone(),
            resulting_state_root: Sha256Digest::zero(),
            work_package_spec_ref: record.work_package_spec_ref.clone(),
            event_workspace_binding_digest: record.event_workspace_binding_digest.clone(),
            human_confirmation_root: None,
            command: envelope.command.clone(),
            record: record.clone(),
        };
        let error = replay
            .validate_decoded_record(event, &decoded, None)
            .unwrap_err();
        assert_eq!(
            error.code,
            WorkPackageSpecErrorCodeV1::UpstreamContractViolation
        );
        assert!(error.detail.contains("not_yet_migrated:"));
        let source = WorkPackageSpecSourceCutV1 {
            sequence: event.sequence,
            event_digest: Some(event.event_digest.clone()),
        };
        let error = checked_record_observation(&source, &[], event, artifact)
            .err()
            .expect("raw event is not a checked record observation");
        assert_eq!(
            error.code,
            WorkPackageSpecErrorCodeV1::UpstreamContractViolation
        );
        assert!(error.detail.contains("not_yet_migrated:"));
    }
}
