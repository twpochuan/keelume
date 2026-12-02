//! Complete WorkPackageSpec readiness and semantic projections. Collectors expose no
//! authority output until every approved revision has passed its owner gate.
use super::{state::*, *};
use keelume_model::artifact::{ArtifactRef, PublishedArtifact};
use keelume_model::declaration::DeclarationPayload;
use keelume_model::{DeclarationState, PlanRef, Sha256Digest, WorkPackageSpecRef};
use std::collections::BTreeMap;
#[derive(Clone, Debug)]
pub struct WorkPackageSpecApprovalFact {
    pub(crate) sequence: u64,
    pub(crate) plan_ref: PlanRef,
    pub(crate) readiness: WorkPackageSpecReadinessV1,
    // Transient projection of already checked durable bindings. None means an
    // unclassified bound Plan, not a proven empty responsibility set. Approvals
    // share immutable content with their checked context; equality stays by value.
    pub(super) bound_responsibilities:
        Option<BTreeMap<keelume_model::ValidatedText, std::sync::Arc<serde_json::Value>>>,
}

pub struct WorkPackageSpecSnapshot {
    pub(crate) state: WorkPackageSpecStateV1,
    pub(crate) approvals: Vec<WorkPackageSpecApprovalFact>,
    event_source_root: Sha256Digest,
    state_roots: Vec<(u64, Sha256Digest)>,
}

/// Owner-checked semantic witness projection. Construction remains behind the
/// WorkPackageSpec loader's artifact, preflight and binding checks, not a raw map API.
/// ```compile_fail
/// let _ = keelume_engine::work_package_spec::WorkPackageSpecSemanticWitnessSnapshot { state: panic!(), roots_by_revision: vec![] };
/// ```
pub struct WorkPackageSpecSemanticWitnessSnapshot {
    pub(crate) state: WorkPackageSpecStateV1,
    event_source_root: Sha256Digest,
    roots_by_revision: Vec<(WorkPackageSpecRef, SemanticRevisionRoots)>,
}

#[derive(Clone, Debug)]
struct SemanticRevisionRoots {
    witnesses: BTreeMap<keelume_model::VerificationId, Vec<Sha256Digest>>,
    dependencies: BTreeMap<keelume_model::VerificationId, VerificationPlanDependencyV1>,
}

/// One owner-checked revision, not a partial Full state or current readiness.
/// Source/freshness binding remains the acquisition caller's responsibility.
#[derive(Clone, Debug)]
pub struct WorkPackageSpecSemanticRevisionV1 {
    project_id: keelume_model::ProjectId,
    record: WorkPackageSpecRevisionRecordV1,
    latest_approved: bool,
    roots: SemanticRevisionRoots,
}

impl WorkPackageSpecSemanticRevisionV1 {
    pub fn project_id(&self) -> &keelume_model::ProjectId {
        &self.project_id
    }
    pub fn record(&self) -> &WorkPackageSpecRevisionRecordV1 {
        &self.record
    }
    pub fn is_latest_approved(&self) -> bool {
        self.latest_approved
    }
    pub fn roots(&self) -> &BTreeMap<keelume_model::VerificationId, Vec<Sha256Digest>> {
        &self.roots.witnesses
    }
    pub fn plan_dependencies(
        &self,
    ) -> &BTreeMap<keelume_model::VerificationId, VerificationPlanDependencyV1> {
        &self.roots.dependencies
    }
}

impl WorkPackageSpecSemanticWitnessSnapshot {
    pub fn state(&self) -> &WorkPackageSpecStateV1 {
        &self.state
    }

    pub fn revision(
        &self,
        reference: &WorkPackageSpecRef,
    ) -> Option<WorkPackageSpecSemanticRevisionV1> {
        let record = self
            .state
            .records(&reference.work_package_id)
            .iter()
            .find(|record| record.work_package_spec_ref() == reference)?;
        Some(WorkPackageSpecSemanticRevisionV1 {
            project_id: self.state.project_id().clone(),
            record: record.clone(),
            latest_approved: self.state.latest_approved(&reference.work_package_id)
                == Some(reference),
            roots: self
                .roots_by_revision
                .iter()
                .find(|(candidate, _)| candidate == reference)?
                .1
                .clone(),
        })
    }

    /// Bind this complete owner projection to the Store-validated source used
    /// by its acquired Evidence consumer. Not a freshness or mutation proof.
    pub fn validate_event_source(
        &self,
        events: &[keelume_model::event::StoredEvent],
    ) -> Result<(), WorkPackageSpecErrorV1> {
        if self.event_source_root != super::replay::event_source_root(events) {
            return Err(WorkPackageSpecErrorV1::upstream(
                "semantic_snapshot_event_source",
            ));
        }
        Ok(())
    }

    pub fn roots(
        &self,
        reference: &WorkPackageSpecRef,
    ) -> Option<&BTreeMap<keelume_model::VerificationId, Vec<Sha256Digest>>> {
        self.roots_by_revision
            .iter()
            .find(|(candidate, _)| candidate == reference)
            .map(|(_, roots)| &roots.witnesses)
    }
}

impl WorkPackageSpecApprovalFact {
    fn from_checked_revision(
        sequence: u64,
        record: &WorkPackageSpecRevisionRecordV1,
        readiness: WorkPackageSpecReadinessV1,
        context: &WorkPackageSpecPlanContextV1,
    ) -> Self {
        Self {
            sequence,
            plan_ref: record.plan_ref.clone(),
            readiness,
            bound_responsibilities: context.coverage.responsibility_definitions.as_ref().map(
                |definitions| {
                    definitions
                        .iter()
                        .filter(|definition| {
                            record.milestone_bindings.iter().any(|binding| {
                                binding.definition_id == definition.id
                                    && binding.definition_root == definition.root
                            })
                        })
                        .map(|definition| {
                            (
                                definition.declared_id.clone(),
                                definition.exact_content.clone(),
                            )
                        })
                        .collect()
                },
            ),
        }
    }

    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    pub fn plan_ref(&self) -> &PlanRef {
        &self.plan_ref
    }
    pub fn readiness(&self) -> &WorkPackageSpecReadinessV1 {
        &self.readiness
    }
}

/// A checked revision's identity and provenance, without risk/review bodies or
/// duplicate declaration content. Construction stays inside the WorkPackageSpec owner.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct WorkPackageSpecRevisionMetadataV1 {
    reference: WorkPackageSpecRef,
    previous: Option<WorkPackageSpecRef>,
    plan_ref: PlanRef,
    state: DeclarationState,
    semantic_digest: Sha256Digest,
    artifact_ref: ArtifactRef,
}
impl WorkPackageSpecRevisionMetadataV1 {
    fn from_record(record: &WorkPackageSpecRevisionRecordV1) -> Self {
        Self {
            reference: record.work_package_spec_ref.clone(),
            previous: record.previous.clone(),
            plan_ref: record.plan_ref.clone(),
            state: record.state,
            semantic_digest: record.semantic_digest.clone(),
            artifact_ref: record.artifact_ref.clone(),
        }
    }
    pub(crate) fn work_package_spec_ref(&self) -> &WorkPackageSpecRef {
        &self.reference
    }
    pub(crate) fn previous(&self) -> &Option<WorkPackageSpecRef> {
        &self.previous
    }
    pub(crate) fn plan_ref(&self) -> &PlanRef {
        &self.plan_ref
    }
    pub(crate) fn state(&self) -> DeclarationState {
        self.state
    }
    pub(crate) fn semantic_digest(&self) -> &Sha256Digest {
        &self.semantic_digest
    }
    pub(crate) fn artifact_ref(&self) -> &ArtifactRef {
        &self.artifact_ref
    }
}

/// Complete historical approval facts and revision provenance, not a full WorkPackageSpec state/replay or a
/// current write capability. Only the owner collector can seal this inventory.
pub struct WorkPackageSpecApprovalHistoryV1 {
    project_id: keelume_model::ProjectId,
    source: WorkPackageSpecSourceCutV1,
    owner_root: Sha256Digest,
    approvals: Vec<WorkPackageSpecApprovalFact>,
    revisions: Vec<WorkPackageSpecRevisionMetadataV1>,
    publication_sequences: Vec<u64>,
}
impl WorkPackageSpecApprovalHistoryV1 {
    pub fn project_id(&self) -> &keelume_model::ProjectId {
        &self.project_id
    }
    pub fn source(&self) -> &WorkPackageSpecSourceCutV1 {
        &self.source
    }
    pub fn owner_root(&self) -> &Sha256Digest {
        &self.owner_root
    }
    pub fn approvals(&self) -> &[WorkPackageSpecApprovalFact] {
        &self.approvals
    }
    pub(crate) fn revisions(&self) -> &[WorkPackageSpecRevisionMetadataV1] {
        &self.revisions
    }
    pub(crate) fn revisions_before(
        &self,
        before: u64,
    ) -> impl Iterator<Item = WorkPackageSpecRevisionMetadataV1> + '_ {
        self.publication_sequences
            .iter()
            .zip(&self.revisions)
            .filter(move |(sequence, _)| **sequence < before)
            .map(|(_, revision)| revision.clone())
    }
}

/// Visit every canonical revision, not just latest-by-Plan or an adapter's
/// claimed Approved subset. Root-only rows cannot prove a revision's state.
/// Review event bodies are not needed; failed input never advances the cursor.
pub struct WorkPackageSpecCurrentApprovalProjectionV1<'a> {
    current: &'a WorkPackageSpecCurrentReadBasisV1,
    cursor: CurrentRevisionCursor<'a>,
    approvals: Vec<WorkPackageSpecApprovalFact>,
    revisions: Vec<WorkPackageSpecRevisionMetadataV1>,
    publication_sequences: Vec<u64>,
}
impl<'a> WorkPackageSpecCurrentApprovalProjectionV1<'a> {
    pub fn new(
        current: &'a WorkPackageSpecCurrentReadBasisV1,
        planning: &'a crate::planning::draft::PlanningPublicationBasis,
        records: &'a [WorkPackageRecordRootsRowV1],
        reviews: &[ReviewChainRowV1],
    ) -> Result<Self, WorkPackageSpecErrorV1> {
        Ok(Self {
            current,
            cursor: CurrentRevisionCursor::new(current, planning, records, reviews)?,
            approvals: Vec::new(),
            revisions: Vec::new(),
            publication_sequences: Vec::new(),
        })
    }
    pub fn next_revision(&self) -> Result<Option<WorkPackageSpecRef>, WorkPackageSpecErrorV1> {
        self.cursor.next()
    }
    pub fn observe_revision(
        &self,
        event: &keelume_model::event::StoredEvent,
        artifact: &PublishedArtifact,
    ) -> Result<WorkPackageSpecReadinessObservationV1, WorkPackageSpecErrorV1> {
        self.cursor.observe(event, artifact)
    }
    pub fn append_revision(
        &mut self,
        observation: WorkPackageSpecReadinessObservationV1,
        context: Option<&WorkPackageSpecPlanContextV1>,
        artifact: &PublishedArtifact,
    ) -> Result<(), WorkPackageSpecErrorV1> {
        let expected = self.cursor.validate_expected(&observation)?;
        let approval = if observation.approval_plan_ref().is_some() {
            let context = context.ok_or_else(|| {
                work_package_error(WorkPackageSpecErrorCodeV1::ReadinessMismatch, &expected)
            })?;
            self.cursor.rows.validate_context(context)?;
            let readiness = observation.historical_readiness(context, artifact)?;
            Some(WorkPackageSpecApprovalFact::from_checked_revision(
                observation.event.sequence,
                &observation.record,
                readiness,
                context,
            ))
        } else {
            // Skipped revisions still bind these bytes; Approved revisions use
            // the shared readiness body's provenance-before-artifact order.
            super::quote::artifact_candidate(&observation.record, artifact)?;
            None
        };
        // All fallible checks precede changes to either inventory or the cursor.
        // Keep Draft/Frozen ancestry as well as Approved revisions.
        self.revisions
            .push(WorkPackageSpecRevisionMetadataV1::from_record(
                &observation.record,
            ));
        self.publication_sequences.push(observation.event.sequence);
        if let Some(approval) = approval {
            self.approvals.push(approval);
        }
        self.cursor.advance();
        Ok(())
    }
    pub fn finish(mut self) -> Result<WorkPackageSpecApprovalHistoryV1, WorkPackageSpecErrorV1> {
        finish_approval_facts(self.next_revision()?.is_none(), &mut self.approvals)?;
        Ok(WorkPackageSpecApprovalHistoryV1 {
            project_id: self.current.project_id().clone(),
            source: self.current.source().clone(),
            owner_root: self.current.root().clone(),
            approvals: self.approvals,
            revisions: self.revisions,
            publication_sequences: self.publication_sequences,
        })
    }
}

/// The two concrete Current collectors share canonical inventory traversal;
/// approval and semantic policy remain distinct. No caller-supplied subset.
struct CurrentRevisionCursor<'a> {
    rows: super::replay::CurrentReadinessRows<'a>,
    work_package_index: usize,
    revision_index: usize,
}
impl<'a> CurrentRevisionCursor<'a> {
    fn new(
        current: &'a WorkPackageSpecCurrentReadBasisV1,
        planning: &'a crate::planning::draft::PlanningPublicationBasis,
        records: &'a [WorkPackageRecordRootsRowV1],
        reviews: &[ReviewChainRowV1],
    ) -> Result<Self, WorkPackageSpecErrorV1> {
        Ok(Self {
            rows: super::replay::CurrentReadinessRows::new(current, planning, records, reviews)?,
            work_package_index: 0,
            revision_index: 0,
        })
    }
    fn next(&self) -> Result<Option<WorkPackageSpecRef>, WorkPackageSpecErrorV1> {
        let Some(row) = self.rows.record_rows().get(self.work_package_index) else {
            return Ok(None);
        };
        let revision = u64::try_from(self.revision_index)
            .ok()
            .and_then(|index| index.checked_add(1))
            .and_then(|ordinal| keelume_model::Revision::new(ordinal).ok())
            .ok_or_else(|| WorkPackageSpecErrorV1::upstream("approval_revision_cursor"))?;
        Ok(Some(WorkPackageSpecRef {
            work_package_id: row.work_package_id.clone(),
            revision,
        }))
    }
    fn observe(
        &self,
        event: &keelume_model::event::StoredEvent,
        artifact: &PublishedArtifact,
    ) -> Result<WorkPackageSpecReadinessObservationV1, WorkPackageSpecErrorV1> {
        let reference = self
            .next()?
            .ok_or_else(|| WorkPackageSpecErrorV1::upstream("approval_snapshot_complete"))?;
        self.rows.observe(&reference, event, artifact)
    }
    fn validate_expected(
        &self,
        observation: &WorkPackageSpecReadinessObservationV1,
    ) -> Result<WorkPackageSpecRef, WorkPackageSpecErrorV1> {
        self.rows.validate_observation(observation)?;
        let expected = self
            .next()?
            .ok_or_else(|| WorkPackageSpecErrorV1::upstream("approval_snapshot_complete"))?;
        if observation.record.work_package_spec_ref != expected {
            return Err(work_package_error(
                WorkPackageSpecErrorCodeV1::ReadinessMismatch,
                &expected,
            ));
        }
        Ok(expected)
    }
    fn advance(&mut self) {
        self.revision_index += 1;
        if self.revision_index
            == self.rows.record_rows()[self.work_package_index]
                .record_roots
                .len()
        {
            self.work_package_index += 1;
            self.revision_index = 0;
        }
    }
}

/// Sealed complete semantic inventory, not Full replay or current readiness.
pub struct WorkPackageSpecSemanticRevisionsV1 {
    project_id: keelume_model::ProjectId,
    source: WorkPackageSpecSourceCutV1,
    revisions: BTreeMap<(keelume_model::WorkPackageId, u64), WorkPackageSpecSemanticRevisionV1>,
}
impl WorkPackageSpecSemanticRevisionsV1 {
    pub fn project_id(&self) -> &keelume_model::ProjectId {
        &self.project_id
    }
    pub fn source(&self) -> &WorkPackageSpecSourceCutV1 {
        &self.source
    }
    pub fn revision(
        &self,
        reference: &WorkPackageSpecRef,
    ) -> Option<&WorkPackageSpecSemanticRevisionV1> {
        self.revisions
            .get(&(reference.work_package_id.clone(), reference.revision.get()))
    }
}

impl WorkPackageSpecHistoryBasisV1 {
    /// Complete the same Approved semantic policy as Full/Current, without
    /// current readiness or a fabricated historical checkpoint.
    pub fn complete_semantic(
        self,
        inputs: &[(WorkPackageSpecPlanContextV1, &PublishedArtifact)],
    ) -> Result<WorkPackageSpecSemanticRevisionsV1, WorkPackageSpecErrorV1> {
        if self.observations.len() != inputs.len() {
            return Err(WorkPackageSpecErrorV1::upstream(
                "semantic_snapshot_incomplete",
            ));
        }
        let mut revisions = BTreeMap::new();
        for (observation, (context, artifact)) in self.observations.into_iter().zip(inputs) {
            let revision = observation.semantic_revision(context, artifact)?;
            revisions.insert(
                (
                    revision
                        .record
                        .work_package_spec_ref
                        .work_package_id
                        .clone(),
                    revision.record.work_package_spec_ref.revision.get(),
                ),
                revision,
            );
        }
        Ok(WorkPackageSpecSemanticRevisionsV1 {
            project_id: self.project_id,
            source: self.source,
            revisions,
        })
    }
}

pub struct WorkPackageSpecCurrentSemanticProjectionV1<'a> {
    current: &'a WorkPackageSpecCurrentReadBasisV1,
    cursor: CurrentRevisionCursor<'a>,
    revisions: BTreeMap<(keelume_model::WorkPackageId, u64), WorkPackageSpecSemanticRevisionV1>,
}
impl<'a> WorkPackageSpecCurrentSemanticProjectionV1<'a> {
    pub fn new(
        current: &'a WorkPackageSpecCurrentReadBasisV1,
        planning: &'a crate::planning::draft::PlanningPublicationBasis,
        records: &'a [WorkPackageRecordRootsRowV1],
        reviews: &[ReviewChainRowV1],
    ) -> Result<Self, WorkPackageSpecErrorV1> {
        Ok(Self {
            current,
            cursor: CurrentRevisionCursor::new(current, planning, records, reviews)?,
            revisions: BTreeMap::new(),
        })
    }
    pub fn next_revision(&self) -> Result<Option<WorkPackageSpecRef>, WorkPackageSpecErrorV1> {
        self.cursor.next()
    }
    pub fn observe_revision(
        &self,
        event: &keelume_model::event::StoredEvent,
        artifact: &PublishedArtifact,
    ) -> Result<WorkPackageSpecReadinessObservationV1, WorkPackageSpecErrorV1> {
        self.cursor.observe(event, artifact)
    }
    pub fn append_revision(
        &mut self,
        observation: WorkPackageSpecReadinessObservationV1,
        context: Option<&WorkPackageSpecPlanContextV1>,
        artifact: &PublishedArtifact,
    ) -> Result<(), WorkPackageSpecErrorV1> {
        let expected = self.cursor.validate_expected(&observation)?;
        let revision = if observation.approval_plan_ref().is_some() {
            let context = context.ok_or_else(|| {
                work_package_error(WorkPackageSpecErrorCodeV1::ReadinessMismatch, &expected)
            })?;
            self.cursor.rows.validate_context(context)?;
            Some(observation.semantic_revision(context, artifact)?)
        } else {
            super::quote::artifact_candidate(&observation.record, artifact)?;
            None
        };
        if let Some(revision) = revision {
            self.revisions.insert(
                (expected.work_package_id, expected.revision.get()),
                revision,
            );
        }
        self.cursor.advance();
        Ok(())
    }
    pub fn finish(self) -> Result<WorkPackageSpecSemanticRevisionsV1, WorkPackageSpecErrorV1> {
        if self.cursor.next()?.is_some() {
            return Err(WorkPackageSpecErrorV1::upstream(
                "semantic_snapshot_incomplete",
            ));
        }
        Ok(WorkPackageSpecSemanticRevisionsV1 {
            project_id: self.current.project_id().clone(),
            source: self.current.source().clone(),
            revisions: self.revisions,
        })
    }
}
impl WorkPackageSpecSnapshot {
    pub fn state(&self) -> &WorkPackageSpecStateV1 {
        &self.state
    }
    pub fn approvals(&self) -> &[WorkPackageSpecApprovalFact] {
        &self.approvals
    }
    pub(crate) fn revisions(&self) -> impl Iterator<Item = WorkPackageSpecRevisionMetadataV1> {
        self.state
            .records_by_work_package
            .values()
            .flat_map(|records| records.iter())
            .map(WorkPackageSpecRevisionMetadataV1::from_record)
    }
    pub(crate) fn state_roots(&self) -> &[(u64, Sha256Digest)] {
        &self.state_roots
    }
    /// Bind the complete owner fold, including review results, to an explicit
    /// Store-validated event source. No current-generation or byte-audit claim.
    pub fn validate_event_source(
        &self,
        events: &[keelume_model::event::StoredEvent],
    ) -> Result<(), WorkPackageSpecErrorV1> {
        if self.event_source_root != super::replay::event_source_root(events) {
            return Err(WorkPackageSpecErrorV1::upstream(
                "work_package_spec_snapshot_event_source",
            ));
        }
        Ok(())
    }
}

fn approved_references(replay: &WorkPackageSpecReplayV1) -> Vec<WorkPackageSpecRef> {
    replay
        .state
        .records_by_work_package
        .values()
        .flat_map(|records| records.iter())
        .filter(|record| record.state == DeclarationState::Approved)
        .map(|record| record.work_package_spec_ref.clone())
        .collect()
}

pub struct WorkPackageSpecSemanticWitnessProjectionV1 {
    replay: WorkPackageSpecReplayV1,
    approved: Vec<WorkPackageSpecRef>,
    roots: Vec<(WorkPackageSpecRef, SemanticRevisionRoots)>,
}
impl WorkPackageSpecSemanticWitnessProjectionV1 {
    pub fn new(replay: WorkPackageSpecReplayV1) -> Self {
        let approved = approved_references(&replay);
        Self {
            replay,
            approved,
            roots: Vec::new(),
        }
    }
    pub fn next_revision(&self) -> Option<(WorkPackageSpecRef, PlanRef, ArtifactRef)> {
        let reference = self.approved.get(self.roots.len())?;
        let record = record(&self.replay.state, reference).expect("indexed approved record");
        Some((
            reference.clone(),
            record.plan_ref.clone(),
            record.artifact_ref.clone(),
        ))
    }
    pub fn append_revision(
        &mut self,
        context: &WorkPackageSpecPlanContextV1,
        published: &PublishedArtifact,
    ) -> Result<(), WorkPackageSpecErrorV1> {
        let (reference, plan_ref, _) = self
            .next_revision()
            .ok_or_else(|| WorkPackageSpecErrorV1::upstream("semantic_snapshot_complete"))?;
        let record = record(&self.replay.state, &reference)?;
        self.replay.validate_context(context)?;
        if context.plan_ref() != &plan_ref || context.project.id != self.replay.state.project_id {
            return Err(plan_error(
                WorkPackageSpecErrorCodeV1::PlanProvenanceMismatch,
                &plan_ref,
            ));
        }
        let roots = semantic_revision_roots(record, context, published)?;
        self.roots.push((reference, roots));
        Ok(())
    }
    pub fn finish(self) -> Result<WorkPackageSpecSemanticWitnessSnapshot, WorkPackageSpecErrorV1> {
        if self.roots.len() != self.approved.len() {
            return Err(WorkPackageSpecErrorV1::upstream(
                "semantic_snapshot_incomplete",
            ));
        }
        Ok(WorkPackageSpecSemanticWitnessSnapshot {
            state: self.replay.state,
            event_source_root: self.replay.event_source_root,
            roots_by_revision: self.roots,
        })
    }

    /// Transfer the checked replay to a later full approval consumer.
    pub fn finish_retaining_replay(
        self,
    ) -> Result<
        (
            WorkPackageSpecSemanticWitnessSnapshot,
            WorkPackageSpecReplayV1,
        ),
        WorkPackageSpecErrorV1,
    > {
        if self.roots.len() != self.approved.len() {
            return Err(WorkPackageSpecErrorV1::upstream(
                "semantic_snapshot_incomplete",
            ));
        }
        Ok((
            WorkPackageSpecSemanticWitnessSnapshot {
                state: self.replay.state.clone(),
                event_source_root: self.replay.event_source_root.clone(),
                roots_by_revision: self.roots,
            },
            self.replay,
        ))
    }
}

pub struct WorkPackageSpecApprovalProjectionV1 {
    replay: WorkPackageSpecReplayV1,
    approved: Vec<WorkPackageSpecRef>,
    approvals: Vec<WorkPackageSpecApprovalFact>,
}
impl WorkPackageSpecApprovalProjectionV1 {
    pub fn new(replay: WorkPackageSpecReplayV1) -> Self {
        let approved = approved_references(&replay);
        Self {
            replay,
            approved,
            approvals: Vec::new(),
        }
    }
    pub fn next_revision(
        &self,
    ) -> Result<Option<(WorkPackageSpecRef, PlanRef, ArtifactRef)>, WorkPackageSpecErrorV1> {
        let Some(reference) = self.approved.get(self.approvals.len()) else {
            return Ok(None);
        };
        let record = record(&self.replay.state, reference)?;
        // Original event-presence check precedes the Plan context read.
        self.replay
            .record_events
            .get(&(reference.work_package_id.clone(), reference.revision.get()))
            .ok_or_else(|| {
                work_package_error(WorkPackageSpecErrorCodeV1::ReadinessMismatch, reference)
            })?;
        Ok(Some((
            reference.clone(),
            record.plan_ref.clone(),
            record.artifact_ref.clone(),
        )))
    }
    pub fn artifact_reference(
        &self,
        context: &WorkPackageSpecPlanContextV1,
        reference: &WorkPackageSpecRef,
    ) -> Result<&ArtifactRef, WorkPackageSpecErrorV1> {
        readiness_reference(&self.replay, context, reference, false)
    }
    pub fn append_revision(
        &mut self,
        context: &WorkPackageSpecPlanContextV1,
        artifact: &PublishedArtifact,
    ) -> Result<(), WorkPackageSpecErrorV1> {
        let (reference, _, _) = self
            .next_revision()?
            .ok_or_else(|| WorkPackageSpecErrorV1::upstream("approval_snapshot_complete"))?;
        let readiness = historical_readiness(&self.replay, artifact, context, &reference)?;
        let event = self
            .replay
            .record_events
            .get(&(reference.work_package_id.clone(), reference.revision.get()))
            .expect("checked event");
        self.approvals
            .push(WorkPackageSpecApprovalFact::from_checked_revision(
                event.sequence,
                record(&self.replay.state, &reference).expect("checked revision"),
                readiness,
                context,
            ));
        Ok(())
    }
    pub fn finish(mut self) -> Result<WorkPackageSpecSnapshot, WorkPackageSpecErrorV1> {
        self.finish_approvals()?;
        Ok(WorkPackageSpecSnapshot {
            state: self.replay.state,
            approvals: self.approvals,
            event_source_root: self.replay.event_source_root,
            state_roots: self.replay.state_roots,
        })
    }

    /// Complete all approval checks before transferring the same folded replay
    /// to another owner projection. Only the completed state is cloned, and
    /// both snapshots remain transient preparation inputs.
    pub fn finish_retaining_replay(
        mut self,
    ) -> Result<(WorkPackageSpecSnapshot, WorkPackageSpecReplayV1), WorkPackageSpecErrorV1> {
        self.finish_approvals()?;
        Ok((
            WorkPackageSpecSnapshot {
                state: self.replay.state.clone(),
                approvals: self.approvals,
                event_source_root: self.replay.event_source_root.clone(),
                state_roots: self.replay.state_roots.clone(),
            },
            self.replay,
        ))
    }

    fn finish_approvals(&mut self) -> Result<(), WorkPackageSpecErrorV1> {
        finish_approval_facts(
            self.approvals.len() == self.approved.len(),
            &mut self.approvals,
        )
    }
}

fn finish_approval_facts(
    complete: bool,
    approvals: &mut [WorkPackageSpecApprovalFact],
) -> Result<(), WorkPackageSpecErrorV1> {
    if !complete {
        return Err(WorkPackageSpecErrorV1::upstream(
            "approval_snapshot_incomplete",
        ));
    }
    approvals.sort_by_key(|fact| fact.sequence);
    Ok(())
}

impl WorkPackageSpecReplayV1 {
    pub fn readiness_artifact_reference(
        &self,
        context: &WorkPackageSpecPlanContextV1,
        reference: &WorkPackageSpecRef,
    ) -> Result<&ArtifactRef, WorkPackageSpecErrorV1> {
        readiness_reference(self, context, reference, true)
    }
    pub fn readiness_checked(
        &self,
        context: &WorkPackageSpecPlanContextV1,
        reference: &WorkPackageSpecRef,
        artifact: &PublishedArtifact,
    ) -> Result<WorkPackageSpecReadinessV1, WorkPackageSpecErrorV1> {
        current_readiness(self, artifact, context, reference)
    }
}
pub(super) fn readiness_reference<'a>(
    replay: &'a WorkPackageSpecReplayV1,
    context: &WorkPackageSpecPlanContextV1,
    reference: &WorkPackageSpecRef,
    current: bool,
) -> Result<&'a ArtifactRef, WorkPackageSpecErrorV1> {
    let record = record(&replay.state, reference)?;
    replay.validate_context(context)?;
    if record.state != DeclarationState::Approved
        || record.plan_ref != context.provenance.plan_ref
        || (current
            && replay
                .state
                .latest_approved_by_work_package
                .get(&reference.work_package_id)
                != Some(reference))
    {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::ReadinessMismatch,
            reference,
        ));
    }
    Ok(&record.artifact_ref)
}
pub(super) fn current_readiness(
    replay: &WorkPackageSpecReplayV1,
    artifact: &PublishedArtifact,
    context: &WorkPackageSpecPlanContextV1,
    reference: &WorkPackageSpecRef,
) -> Result<WorkPackageSpecReadinessV1, WorkPackageSpecErrorV1> {
    let record = record(&replay.state, reference)?;
    if record.state != DeclarationState::Approved
        || replay
            .state
            .latest_approved_by_work_package
            .get(&reference.work_package_id)
            != Some(reference)
        || record.plan_ref != context.provenance.plan_ref
    {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::ReadinessMismatch,
            reference,
        ));
    }
    historical_readiness(replay, artifact, context, reference)
}

pub(super) fn historical_readiness(
    replay: &WorkPackageSpecReplayV1,
    artifact: &PublishedArtifact,
    context: &WorkPackageSpecPlanContextV1,
    reference: &WorkPackageSpecRef,
) -> Result<WorkPackageSpecReadinessV1, WorkPackageSpecErrorV1> {
    let record = record(&replay.state, reference)?;
    replay.validate_context(context)?;
    readiness_body(
        record,
        artifact,
        context,
        replay
            .record_events
            .get(&(reference.work_package_id.clone(), reference.revision.get())),
        replay.state.stats.clone(),
    )
}

impl WorkPackageSpecReadinessObservationV1 {
    /// Historical Approved revisions may provide witnesses even when a newer
    /// Approved revision exists. This does not grant current readiness.
    pub fn semantic_revision(
        self,
        context: &WorkPackageSpecPlanContextV1,
        artifact: &PublishedArtifact,
    ) -> Result<WorkPackageSpecSemanticRevisionV1, WorkPackageSpecErrorV1> {
        self.validate_context(context)?;
        if self.record.state != DeclarationState::Approved
            || self.record.plan_ref != *context.plan_ref()
        {
            return Err(artifact_error(&self.record.artifact_ref));
        }
        let roots = semantic_revision_roots(&self.record, context, artifact)?;
        Ok(WorkPackageSpecSemanticRevisionV1 {
            project_id: self.project_id,
            record: self.record,
            latest_approved: self.latest_approved,
            roots,
        })
    }

    pub fn plan_ref(&self) -> &PlanRef {
        &self.record.plan_ref
    }

    pub fn approval_plan_ref(&self) -> Option<&PlanRef> {
        (self.record.state == DeclarationState::Approved).then_some(&self.record.plan_ref)
    }

    /// Current readiness still requires the globally latest Approved revision;
    /// the historical approval collector deliberately does not apply this gate.
    pub fn readiness(
        &self,
        context: &WorkPackageSpecPlanContextV1,
        artifact: &PublishedArtifact,
    ) -> Result<WorkPackageSpecReadinessV1, WorkPackageSpecErrorV1> {
        self.validate_context(context)?;
        if !self.latest_approved {
            return Err(work_package_error(
                WorkPackageSpecErrorCodeV1::ReadinessMismatch,
                &self.record.work_package_spec_ref,
            ));
        }
        self.historical_readiness(context, artifact)
    }

    fn validate_context(
        &self,
        context: &WorkPackageSpecPlanContextV1,
    ) -> Result<(), WorkPackageSpecErrorV1> {
        if self.project_id != context.project.id
            || self.plan_provenance_root != context.provenance.root
        {
            return Err(plan_error(
                WorkPackageSpecErrorCodeV1::PlanProvenanceMismatch,
                context.plan_ref(),
            ));
        }
        Ok(())
    }

    fn historical_readiness(
        &self,
        context: &WorkPackageSpecPlanContextV1,
        artifact: &PublishedArtifact,
    ) -> Result<WorkPackageSpecReadinessV1, WorkPackageSpecErrorV1> {
        self.validate_context(context)?;
        readiness_body(
            &self.record,
            artifact,
            context,
            Some(&self.event),
            WorkPackageSpecStatsV1::default(),
        )
    }
}

/// Full collection and indexed single-revision observations consume the same
/// artifact, preflight, risk and binding policy. No caller supplies roots.
fn semantic_revision_roots(
    record: &WorkPackageSpecRevisionRecordV1,
    context: &WorkPackageSpecPlanContextV1,
    published: &PublishedArtifact,
) -> Result<SemanticRevisionRoots, WorkPackageSpecErrorV1> {
    let DeclarationPayload::WorkPackageSpec(candidate) = &published.payload else {
        return Err(artifact_error(&record.artifact_ref));
    };
    let drafts = record
        .milestone_bindings
        .iter()
        .map(|binding| MilestoneVerificationBindingDraftV1 {
            definition_id: binding.definition_id.clone(),
            verification_ids: binding.verification_ids.clone(),
        })
        .collect::<Vec<_>>();
    let preflight = compiler::preflight(
        context,
        candidate,
        &record.risk,
        &drafts,
        &mut WorkPackageSpecStatsV1::default(),
    )?;
    if published.reference != record.artifact_ref
        || work_package_ref(candidate) != record.work_package_spec_ref
        || preflight.semantic_digest != record.semantic_digest
        || preflight.risk_root != record.risk_root
        || preflight.bindings != record.milestone_bindings
    {
        return Err(artifact_error(&record.artifact_ref));
    }
    Ok(SemanticRevisionRoots {
        witnesses: preflight.semantic_witness_roots,
        dependencies: preflight.plan_dependency_roots,
    })
}

/// One readiness policy for Full, the complete approval collector and the
/// current single-revision observation. Acquisition statistics remain real.
fn readiness_body(
    record: &WorkPackageSpecRevisionRecordV1,
    artifact: &PublishedArtifact,
    context: &WorkPackageSpecPlanContextV1,
    event: Option<&super::replay::RecordEventMeta>,
    stats: WorkPackageSpecStatsV1,
) -> Result<WorkPackageSpecReadinessV1, WorkPackageSpecErrorV1> {
    let reference = &record.work_package_spec_ref;
    if record.state != DeclarationState::Approved || record.plan_ref != context.provenance.plan_ref
    {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::ReadinessMismatch,
            reference,
        ));
    }
    let candidate = super::quote::artifact_candidate(record, artifact)?;
    let event = event.ok_or_else(|| {
        work_package_error(WorkPackageSpecErrorCodeV1::ReadinessMismatch, reference)
    })?;
    let authorization = event.approval_authorization.as_ref().ok_or_else(|| {
        work_package_error(WorkPackageSpecErrorCodeV1::ReadinessMismatch, reference)
    })?;
    if Some(&authorization.authorization_root) != record.approval_authorization_root.as_ref()
        || authorization.frozen_ref
            != record.previous.clone().ok_or_else(|| {
                work_package_error(WorkPackageSpecErrorCodeV1::ReadinessMismatch, reference)
            })?
    {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::ReadinessMismatch,
            reference,
        ));
    }
    let mut allowed_paths = candidate.allowed_paths.clone();
    allowed_paths.sort_by_cached_key(json_bytes);
    let mut binding_roots = record.binding_roots.clone();
    binding_roots.sort_by_cached_key(json_bytes);
    let mut readiness = WorkPackageSpecReadinessV1 {
        plan_ref: record.plan_ref.clone(),
        plan_semantic_digest: context.provenance.plan_semantic_digest.clone(),
        plan_provenance_root: context.provenance.root.clone(),
        work_package_id: reference.work_package_id.clone(),
        work_package_spec_ref: reference.clone(),
        work_package_spec_semantic_digest: record.semantic_digest.clone(),
        approved_record_root: record.record_root.clone(),
        approval_authorization_root: authorization.authorization_root.clone(),
        allowed_paths,
        workset_policy: candidate.workset_policy.clone(),
        milestone_binding_roots: binding_roots,
        readiness_root: Sha256Digest::zero(),
        stats,
    };
    readiness.readiness_root = roots::readiness_root(
        &readiness.plan_ref,
        &readiness.plan_semantic_digest,
        &readiness.plan_provenance_root,
        &readiness.work_package_id,
        &readiness.work_package_spec_ref,
        &readiness.work_package_spec_semantic_digest,
        &readiness.approved_record_root,
        &readiness.approval_authorization_root,
        &readiness.allowed_paths,
        &readiness.milestone_binding_roots,
        readiness.workset_policy.as_ref(),
    )?;
    readiness.stats.finish()?;
    Ok(readiness)
}
