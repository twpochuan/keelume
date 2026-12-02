use keelume_model::artifact::{ArtifactRef, PublishedArtifact};
use keelume_model::declaration::DeclarationPayload;
use keelume_model::event::StoredEvent;
use keelume_model::{
    ActorRef, DeclarationState, ObjectRef, PlanRef, PlanRevision, Project, Sha256Digest,
    WorkspaceBinding,
};

use super::{
    PlanRevisionRecord, PlanningError, PlanningErrorCode, PlanningPublicationBasis,
    PlanningReplayV1, PlanningRevisionSummary, PlanningState, PlanningStateRoot,
    ReplayedPlanningEventV1, codec, reducer, replay,
};

/// Planning's declared origin from a completed fold. Native identities are not
/// synthesized from DeclaredRef. Historical origins remain inspectable but are
/// never accepted as current Frozen revision authorization.
#[derive(Clone, Debug, serde::Serialize)]
pub struct DeclaredPlanningReviewOriginV1 {
    project: Project,
    generation_id: keelume_model::GenerationId,
    record: PlanRevisionRecord,
    source_event: keelume_model::event::EventReceipt,
    planning_root: PlanningStateRoot,
    current_binding: Sha256Digest,
    current: bool,
}

impl DeclaredPlanningReviewOriginV1 {
    fn declared(&self) -> &super::DeclaredPlanRevisionV1 {
        self.record
            .declared
            .as_ref()
            .expect("origin construction checked declared row")
    }
    pub fn project(&self) -> &Project {
        &self.project
    }
    pub fn generation_id(&self) -> &keelume_model::GenerationId {
        &self.generation_id
    }
    pub fn record(&self) -> &PlanRevisionRecord {
        &self.record
    }
    pub fn candidate(&self) -> &PlanRevision {
        &self.declared().request.candidate
    }
    pub fn markdown_body(&self) -> &str {
        &self.declared().request.markdown_body
    }
    pub fn author_reference(&self) -> &keelume_model::DeclaredRef {
        &self.declared().request.author_reference
    }
    pub fn candidate_root(&self) -> &Sha256Digest {
        &self.declared().candidate_root
    }
    pub fn participant_basis(&self) -> &crate::identity::DeclaredParticipantBasisV1 {
        &self.declared().participant_basis
    }
    pub fn source_event(&self) -> &keelume_model::event::EventReceipt {
        &self.source_event
    }
    pub fn planning_root(&self) -> &PlanningStateRoot {
        &self.planning_root
    }
    pub fn event_binding(&self) -> &Sha256Digest {
        &self.declared().request.workspace_binding_digest
    }
    pub fn current_binding(&self) -> &Sha256Digest {
        &self.current_binding
    }
    pub fn is_current(&self) -> bool {
        self.current
    }
}

impl PlanningReplayV1 {
    pub fn declared_review_origin(
        &self,
        reference: &PlanRef,
        workspace_binding_digest: &Sha256Digest,
    ) -> Result<DeclaredPlanningReviewOriginV1, PlanningError> {
        let origin = self.declared_historical_origin(reference, workspace_binding_digest)?;
        if !origin.current {
            return Err(PlanningError::new(
                PlanningErrorCode::NotLatestFrozen,
                "review origin is not the latest Frozen candidate",
            ));
        }
        Ok(origin)
    }

    /// Immutable historical content at this current observation cut. `current`
    /// is derived from the actual latest row, never asserted by the caller.
    pub fn declared_historical_origin(
        &self,
        reference: &PlanRef,
        workspace_binding_digest: &Sha256Digest,
    ) -> Result<DeclaredPlanningReviewOriginV1, PlanningError> {
        let (project, generation) = self.declared_project()?;
        let rows = self
            .state()
            .plans
            .get(&reference.plan_id)
            .ok_or_else(origin_error)?;
        let record = rows
            .iter()
            .find(|row| &row.reference == reference)
            .ok_or_else(origin_error)?;
        let declared = record.declared.as_ref().ok_or_else(origin_error)?;
        if record.state != DeclarationState::Frozen
            || declared.request.generation_id() != generation
        {
            return Err(PlanningError::new(
                PlanningErrorCode::NotLatestFrozen,
                "origin requires a declared Frozen candidate",
            ));
        }
        reducer::require_complete_declared_candidate(project, declared.request.candidate())?;
        let source_event = self
            .declared_events
            .get(&(reference.plan_id.clone(), reference.revision))
            .ok_or_else(origin_error)?
            .clone();
        Ok(DeclaredPlanningReviewOriginV1 {
            project: project.clone(),
            generation_id: generation.clone(),
            record: record.clone(),
            source_event,
            planning_root: self.state().root.clone(),
            current_binding: workspace_binding_digest.clone(),
            current: rows.last().is_some_and(|row| &row.reference == reference),
        })
    }
}

/// Concrete sealed input to Planning, called by Review only after its complete
/// durable prefix establishes unresolved findings and all review bindings.
/// There is intentionally no public constructor or Deserialize implementation.
impl super::CandidateRevisionAuthorization {
    pub(crate) fn from_declared_review(
        origin: &DeclaredPlanningReviewOriginV1,
        request: &super::PlanCandidateRequestV1,
    ) -> Result<Self, PlanningError> {
        let replacement =
            reducer::prepare_declared_revision(&origin.project, Some(&origin.record), request)?;
        let binding = declared_authorization_binding(origin, &replacement)?;
        let replacement_semantic = crate::compile::sha256(
            &crate::Compiler::semantic_projection(&DeclarationPayload::Plan(
                request.candidate().clone(),
            ))
            .map_err(|error| {
                PlanningError::new(PlanningErrorCode::InvalidRequest, error.to_string())
            })?,
        );
        let mut authorization = Self::new(
            origin.record.reference.clone(),
            origin.record.semantic_digest.clone(),
            binding.review_state_root.clone(),
            binding.finding_batch_root.clone(),
            replacement_semantic,
            binding.workspace_binding_digest.clone(),
        )?;
        authorization.declared_binding = Some(binding);
        Ok(authorization)
    }
}

pub(super) fn declared_authorization_binding(
    origin: &DeclaredPlanningReviewOriginV1,
    replacement: &super::DeclaredPlanRevisionV1,
) -> Result<super::model::DeclaredRevisionAuthorizationBindingV1, PlanningError> {
    let request = replacement.request();
    let invalid = || {
        PlanningError::new(
            PlanningErrorCode::RevisionAuthorizationRequired,
            "revision authorization must bind the current Frozen origin and complete replacement",
        )
    };
    if !origin.current
        || request.route() != super::PlanCandidateRouteV1::ReviseFrozen
        || request.generation_id() != origin.generation_id()
        || request.project_id() != &origin.project.id
        || request.previous() != Some(&origin.record.reference)
        || request.expected_planning_root() != origin.planning_root()
        || request.workspace_binding_digest() != origin.current_binding()
    {
        return Err(invalid());
    }
    let basis = request.revision_basis().ok_or_else(invalid)?;
    if basis.participant_basis_root() != origin.participant_basis().root()
        || replacement.participant_basis().previous_root()
            != Some(origin.participant_basis().root())
    {
        return Err(invalid());
    }
    Ok(super::model::DeclaredRevisionAuthorizationBindingV1 {
        generation_id: origin.generation_id.clone(),
        project_id: origin.project.id.clone(),
        previous_frozen: origin.record.reference.clone(),
        predecessor_event_digest: origin.source_event.event_digest.clone(),
        expected_planning_root: origin.planning_root.clone(),
        predecessor_candidate_root: origin.candidate_root().clone(),
        predecessor_participant_basis_root: origin.participant_basis().root().clone(),
        review_state_root: basis.expected_review_state_root().clone(),
        finding_batch_root: basis.finding_batch_root().clone(),
        replacement_request_digest: request.request_digest()?,
        replacement_candidate_root: replacement.candidate_root().clone(),
        replacement_participant_basis_root: replacement.participant_basis().root().clone(),
        workspace_binding_digest: origin.current_binding.clone(),
    })
}

/// Original snapshot events, retained completed folds for matching origins,
/// and the original subsequent artifact reads, in matching event order.
pub struct PlanningReviewOriginFactsV1<'a> {
    pub events: &'a [StoredEvent],
    pub replayed: &'a [ReplayedPlanningEventV1],
    pub artifacts: &'a [PublishedArtifact],
}

/// Complete Planning-owned origin checks over caller observations. This is not
/// a fresh Store/Git handle, and raw decoded publication proofs never escape.
///
/// ```compile_fail
/// use keelume_engine::planning::draft::PlanningReviewOriginV1;
/// use keelume_model::ActorRef;
/// fn change_author(origin: &mut PlanningReviewOriginV1, actor: ActorRef) {
///     origin.author = actor;
/// }
/// ```
#[derive(Clone, Debug)]
pub struct PlanningReviewOriginV1 {
    candidate: PlanRevision,
    prior_review_identities: Vec<crate::identity::ReviewIdentityV3>,
    participant_basis: Option<crate::identity::ParticipantBasisV3>,
    author: ActorRef,
    event_digest: Sha256Digest,
    planning_root: PlanningStateRoot,
    event_binding: Sha256Digest,
    current_binding: Sha256Digest,
}

impl PlanningReviewOriginV1 {
    /// Original sources of the review which authorized this revision, if any.
    /// They came through a completed event fold, not current native files.
    pub fn prior_review_identities(&self) -> &[crate::identity::ReviewIdentityV3] {
        &self.prior_review_identities
    }
    pub fn participant_basis(&self) -> Option<&crate::identity::ParticipantBasisV3> {
        self.participant_basis.as_ref()
    }
    pub fn candidate(&self) -> &PlanRevision {
        &self.candidate
    }
    pub fn author(&self) -> &ActorRef {
        &self.author
    }
    pub fn event_digest(&self) -> &Sha256Digest {
        &self.event_digest
    }
    pub fn planning_root(&self) -> &PlanningStateRoot {
        &self.planning_root
    }
    pub fn event_binding(&self) -> &Sha256Digest {
        &self.event_binding
    }
    pub fn current_binding(&self) -> &Sha256Digest {
        &self.current_binding
    }
}

impl PlanningState {
    /// Preserve eligibility before acquisition and select the exact completed
    /// publications needed for this origin. Drafts introduce no Review proof.
    fn review_origin_references(
        &self,
        binding: &WorkspaceBinding,
        project: &Project,
        candidate: &PlanRevision,
        require_latest: bool,
    ) -> Result<Vec<PlanRef>, PlanningError> {
        self.review_origin_records(binding, project, candidate, require_latest)
            .map(|records| {
                records
                    .iter()
                    .map(|record| record.reference.clone())
                    .collect()
            })
    }

    fn review_origin_records(
        &self,
        binding: &WorkspaceBinding,
        project: &Project,
        candidate: &PlanRevision,
        require_latest: bool,
    ) -> Result<Vec<&PlanRevisionRecord>, PlanningError> {
        let current = self.origin_record(binding, project, candidate, require_latest)?;
        let mut required = vec![current];
        // Legacy origin acquisition and roots keep their original contract.
        if current.participant_basis.is_none() {
            return Ok(required);
        }
        let records = self.plans.get(&candidate.id).ok_or_else(origin_error)?;
        let mut record = current;
        while let Some(previous) = &record.previous {
            if previous.plan_id != candidate.id || previous.revision >= record.reference.revision {
                return Err(origin_error());
            }
            record = records
                .iter()
                .find(|row| &row.reference == previous)
                .ok_or_else(origin_error)?;
            match record.state {
                DeclarationState::Draft => continue,
                DeclarationState::Approved => required.push(record),
                // A Frozen predecessor was reviewed by the current revision's
                // own publication; do not borrow an older approval instead.
                DeclarationState::Frozen => {}
                _ => return Err(origin_error()),
            }
            break;
        }
        Ok(required)
    }

    /// Select just this event's original read, after its original header checks.
    fn review_origin_artifact_reference<'a>(
        &self,
        binding: &WorkspaceBinding,
        project: &Project,
        candidate: &PlanRevision,
        require_latest: bool,
        event: &'a StoredEvent,
    ) -> Result<Option<&'a ArtifactRef>, PlanningError> {
        let records = self.review_origin_records(binding, project, candidate, require_latest)?;
        if !records
            .iter()
            .any(|record| origin_event_matches(event, record))
        {
            return Ok(None);
        }
        codec::event_artifact_reference(event)
    }

    /// Complete origin closure. Facts contain one completed owner fold and one
    /// later artifact read for every header-matching event, in event order.
    /// Omission, extra facts, ambiguity and candidate/author drift deny.
    fn review_origin(
        &self,
        _binding: &WorkspaceBinding,
        _project: &Project,
        _candidate: &PlanRevision,
        _require_latest: bool,
        _facts: PlanningReviewOriginFactsV1<'_>,
    ) -> Result<PlanningReviewOriginV1, PlanningError> {
        // Retired event binding is not a DeclaredRef conversion or an Exact path.
        Err(replay::not_yet_migrated())
    }

    fn origin_record(
        &self,
        binding: &WorkspaceBinding,
        project: &Project,
        candidate: &PlanRevision,
        require_latest: bool,
    ) -> Result<&PlanRevisionRecord, PlanningError> {
        let state = self;
        if state.project_id != project.id
            || state.project_id != candidate.project_id
            || state.project_id != binding.project_id
            || candidate.state != DeclarationState::Frozen
        {
            return Err(origin_error());
        }
        let reference = PlanRef {
            plan_id: candidate.id.clone(),
            revision: candidate.revision,
        };
        let records = state.plans.get(&candidate.id).ok_or_else(origin_error)?;
        let record = records
            .iter()
            .find(|record| record.reference == reference)
            .ok_or_else(origin_error)?;
        if (require_latest && records.last() != Some(record))
            || record.reference != reference
            || record.state != DeclarationState::Frozen
            || record.semantic_digest != record.artifact.semantic_digest
        {
            return Err(origin_error());
        }
        Ok(record)
    }
}

impl PlanningReplayV1 {
    pub fn review_origin_references(
        &self,
        binding: &WorkspaceBinding,
        project: &Project,
        candidate: &PlanRevision,
        require_latest: bool,
    ) -> Result<Vec<PlanRef>, PlanningError> {
        self.state()
            .review_origin_references(binding, project, candidate, require_latest)
    }

    pub fn review_origin_artifact_reference<'a>(
        &self,
        binding: &WorkspaceBinding,
        project: &Project,
        candidate: &PlanRevision,
        require_latest: bool,
        event: &'a StoredEvent,
    ) -> Result<Option<&'a ArtifactRef>, PlanningError> {
        self.state().review_origin_artifact_reference(
            binding,
            project,
            candidate,
            require_latest,
            event,
        )
    }

    pub fn review_origin(
        &self,
        binding: &WorkspaceBinding,
        project: &Project,
        candidate: &PlanRevision,
        require_latest: bool,
        facts: PlanningReviewOriginFactsV1<'_>,
    ) -> Result<PlanningReviewOriginV1, PlanningError> {
        self.state()
            .review_origin(binding, project, candidate, require_latest, facts)
    }
}

/// Transient, complete historical before-state for one requested event. It is
/// neither a fabricated replay nor a current post-state. Store must supply the
/// complete same-cut revision coordinates and matching event set; Engine checks
/// their owner identities, roots, transition and SourceRef preservation.
pub struct PlanningHistoricalEventRestore<'a> {
    before: PlanningState,
    event: &'a StoredEvent,
    artifact: Option<&'a PublishedArtifact>,
}

/// Indexed acquisition cannot attest legacy authors. This outcome requests
/// their complete original fold, not Missing, a policy waiver or a receipt.
pub enum PlanningOriginPreparation<'a> {
    Ready(PlanningHistoricalEventRestore<'a>),
    LegacyOriginsRequired,
}

impl PlanningHistoricalEventRestore<'_> {
    pub fn predecessor_reference(&self) -> Result<Option<ArtifactRef>, PlanningError> {
        let (decoded, _) =
            replay::checked_transition(&self.before, self.event, self.artifact, None)?;
        replay::preserved_plan_artifact_reference(&self.before, &decoded.command)
    }

    pub fn finish(
        self,
        predecessor: Option<&PublishedArtifact>,
    ) -> Result<ReplayedPlanningEventV1, PlanningError> {
        replay::complete_event(&self.before, self.event, self.artifact, predecessor, None)
            .map(|(_, completed)| completed)
    }
}

impl PlanningPublicationBasis {
    pub fn review_origin_references(
        &self,
        binding: &WorkspaceBinding,
        project: &Project,
        candidate: &PlanRevision,
        require_latest: bool,
    ) -> Result<Vec<PlanRef>, PlanningError> {
        self.state
            .review_origin_references(binding, project, candidate, require_latest)
    }

    pub fn review_origin_artifact_reference<'a>(
        &self,
        binding: &WorkspaceBinding,
        project: &Project,
        candidate: &PlanRevision,
        require_latest: bool,
        event: &'a StoredEvent,
    ) -> Result<Option<&'a ArtifactRef>, PlanningError> {
        self.state.review_origin_artifact_reference(
            binding,
            project,
            candidate,
            require_latest,
            event,
        )
    }

    pub fn review_origin(
        &self,
        binding: &WorkspaceBinding,
        project: &Project,
        candidate: &PlanRevision,
        require_latest: bool,
        facts: PlanningReviewOriginFactsV1<'_>,
    ) -> Result<PlanningReviewOriginV1, PlanningError> {
        self.state
            .review_origin(binding, project, candidate, require_latest, facts)
    }

    /// Restore the exact pre-event owner state from all immutable revision
    /// summaries and the checked selection timeline. The original stored
    /// expected root independently rejects missing/misdated predecessor rows.
    /// This intentionally retains O(revision rows) root work, not event replay.
    pub fn prepare_review_origin_event<'a>(
        &self,
        rows: &[(u64, PlanningRevisionSummary)],
        event: &'a StoredEvent,
        artifact: &'a PublishedArtifact,
    ) -> Result<PlanningOriginPreparation<'a>, PlanningError> {
        let before = self.state_before(rows, event.sequence)?;
        let (decoded, mut transition) =
            replay::checked_transition_input(&before, event, Some(artifact))?;
        if decoded.participant_basis.is_some()
            && reducer::participant_predecessor(&before, &transition)
                .is_some_and(|record| record.participant_basis.is_none())
        {
            return Ok(PlanningOriginPreparation::LegacyOriginsRequired);
        }
        replay::check_transition_participants(&before, event, &decoded, &mut transition, None)?;
        Ok(PlanningOriginPreparation::Ready(
            PlanningHistoricalEventRestore {
                before,
                event,
                artifact: Some(artifact),
            },
        ))
    }

    /// Origins and Exact retry share the same before-state and complete fold.
    /// Selection events have no artifact; they are not exempt from policy.
    pub fn prepare_historical_event<'a>(
        &self,
        rows: &[(u64, PlanningRevisionSummary)],
        event: &'a StoredEvent,
        artifact: Option<&'a PublishedArtifact>,
    ) -> Result<PlanningHistoricalEventRestore<'a>, PlanningError> {
        let before = self.state_before(rows, event.sequence)?;
        replay::checked_transition(&before, event, artifact, None)?;
        Ok(PlanningHistoricalEventRestore {
            before,
            event,
            artifact,
        })
    }

    /// One owner-local projection for historical consumers. Coordinates come
    /// from the same Store generation; the complete revision set is checked
    /// before filtering. This is a before-state, never a fabricated replay.
    pub(crate) fn state_before(
        &self,
        rows: &[(u64, PlanningRevisionSummary)],
        before_sequence: u64,
    ) -> Result<PlanningState, PlanningError> {
        use std::collections::{BTreeMap, BTreeSet};
        let timeline = self.selection_timeline().ok_or_else(origin_error)?;
        if timeline.source() != self.source()
            || before_sequence == 0
            || before_sequence > self.source().sequence
        {
            return Err(origin_error());
        }
        let mut plans: BTreeMap<_, Vec<_>> = BTreeMap::new();
        let mut surveys: BTreeMap<_, Vec<_>> = BTreeMap::new();
        let mut before = reducer::initial_state(self.state.project_id.clone())?;
        let mut sequences = BTreeSet::new();
        for (sequence, row) in rows {
            if *sequence == 0 || *sequence > self.source().sequence || !sequences.insert(*sequence)
            {
                return Err(origin_error());
            }
            match row {
                PlanningRevisionSummary::Plan(row) => {
                    plans
                        .entry(row.reference.plan_id.clone())
                        .or_default()
                        .push(row.clone());
                    if *sequence < before_sequence {
                        before
                            .plans
                            .entry(row.reference.plan_id.clone())
                            .or_default()
                            .push(row.clone());
                    }
                }
                PlanningRevisionSummary::Survey(row) => {
                    surveys
                        .entry(row.reference.survey_id.clone())
                        .or_default()
                        .push(row.clone());
                    if *sequence < before_sequence {
                        before
                            .surveys
                            .entry(row.reference.survey_id.clone())
                            .or_default()
                            .push(row.clone());
                    }
                }
            }
        }
        if plans != self.state.plans || surveys != self.state.surveys {
            return Err(origin_error());
        }
        before.selected_plan = timeline
            .occurrences()
            .iter()
            .take_while(|selection| selection.sequence < before_sequence)
            .last()
            .map(|selection| selection.selected_plan.clone());
        before.root = reducer::state_root(&before)?;
        Ok(before)
    }
}

fn origin_event_matches(event: &StoredEvent, record: &PlanRevisionRecord) -> bool {
    event.action.as_str() == codec::PLAN_ACTION
        && event.subjects.as_slice()
            == [ObjectRef::PlanRevision {
                plan_id: record.reference.plan_id.clone(),
                revision: record.reference.revision,
            }]
        && event.artifacts.as_slice() == [record.artifact.clone()]
}

fn commitment_error(detail: impl Into<String>) -> PlanningError {
    PlanningError::new(PlanningErrorCode::InvalidRequest, detail)
}

pub(super) fn commitment_delta(
    project: &Project,
    generation: &keelume_model::GenerationId,
    before: Option<&PlanRevision>,
    after: &PlanRevision,
    comparison_root: &Sha256Digest,
) -> Result<super::PlanCommitmentDeltaV1, PlanningError> {
    let sources = |candidate: &PlanRevision| {
        crate::CoverageCompiler::commitment_sources(crate::CoverageInputV1 {
            project: project.clone(),
            candidate: candidate.clone(),
        })
        .map_err(|error| commitment_error(error.to_string()))
    };
    commitment_delta_from_endpoints(
        project,
        generation,
        before.map(sources).transpose()?,
        sources(after)?,
        comparison_root,
    )
}

pub(super) fn commitment_delta_from_endpoints(
    project: &Project,
    generation: &keelume_model::GenerationId,
    before: Option<crate::planning::coverage::PlanCommitmentEndpointV3>,
    after_sources: crate::planning::coverage::PlanCommitmentEndpointV3,
    comparison_root: &Sha256Digest,
) -> Result<super::PlanCommitmentDeltaV1, PlanningError> {
    let before_sources = match before {
        Some(before) => before,
        None => crate::planning::coverage::PlanCommitmentEndpointV3::empty()
            .map_err(|error| commitment_error(error.to_string()))?,
    };
    let mut pair =
        crate::planning::coverage::PlanSourceAssignmentPairEq::new(&before_sources, &after_sources);
    let unchanged_sources = before_sources
        .sources
        .iter()
        .filter(|old| {
            after_sources
                .sources
                .binary_search_by(|new| new.id.cmp(&old.id))
                .is_ok_and(|index| pair.same_source_content(old, &after_sources.sources[index]))
        })
        .map(|source| source.id.clone())
        .collect::<Vec<_>>();
    let changed_before = before_sources
        .sources
        .iter()
        .filter(|source| unchanged_sources.binary_search(&source.id).is_err())
        .map(|source| source.id.clone())
        .collect::<Vec<_>>();
    let changed_after = after_sources
        .sources
        .iter()
        .filter(|source| unchanged_sources.binary_search(&source.id).is_err())
        .map(|source| source.id.clone())
        .collect::<Vec<_>>();
    let root = codec::declared_digest(&serde_json::json!({
        "algorithm":"keelume.plan.commitment-delta.v2", "project_id":project.id,
        "generation_id":generation, "comparison_root":comparison_root,
        "before_commitments_root":before_sources.root(), "after_commitments_root":after_sources.root(),
        "unchanged_sources":unchanged_sources, "changed_before":changed_before, "changed_after":changed_after,
    }))?;
    Ok(super::PlanCommitmentDeltaV1 {
        before_sources,
        after_sources,
        unchanged_sources,
        changed_before,
        changed_after,
        root,
    })
}

impl PlanningReplayV1 {
    pub fn approval_preparation(
        &self,
        frozen: &PlanRef,
        workspace_binding_digest: &Sha256Digest,
    ) -> Result<super::PlanApprovalPreparationV1, PlanningError> {
        self.approval_preparation_at(frozen, workspace_binding_digest, true)
    }

    fn approval_preparation_at(
        &self,
        frozen: &PlanRef,
        workspace_binding_digest: &Sha256Digest,
        require_current: bool,
    ) -> Result<super::PlanApprovalPreparationV1, PlanningError> {
        let origin = if require_current {
            self.declared_review_origin(frozen, workspace_binding_digest)?
        } else {
            self.declared_historical_origin(frozen, workspace_binding_digest)?
        };
        let lineage = self.approval_lineage(&origin)?;
        let before = lineage
            .previous_approved
            .as_ref()
            .map(|reference| {
                self.declared_plan_record(reference)?
                    .declared_content()
                    .map(|row| row.0)
            })
            .transpose()?;
        let delta = commitment_delta(
            origin.project(),
            origin.generation_id(),
            before,
            origin.candidate(),
            &lineage.root,
        )?;
        Ok(super::PlanApprovalPreparationV1 {
            frozen: origin,
            lineage,
            delta,
        })
    }

    fn approval_lineage(
        &self,
        origin: &DeclaredPlanningReviewOriginV1,
    ) -> Result<super::PlanApprovalLineageV1, PlanningError> {
        let frozen = &origin.record.reference;
        let rows = self
            .state()
            .plans
            .get(&frozen.plan_id)
            .ok_or_else(origin_error)?;
        let end = rows
            .iter()
            .position(|row| &row.reference == frozen)
            .ok_or_else(origin_error)?;
        let previous_index = rows[..end]
            .iter()
            .rposition(|row| row.state == DeclarationState::Approved);
        let previous_approved = previous_index.map(|index| rows[index].reference.clone());
        let start = match previous_index {
            Some(index) => {
                let approval = rows[index]
                    .declared_approval
                    .as_ref()
                    .ok_or_else(origin_error)?;
                let predecessor = &approval.request.frozen_ref;
                let start = rows[..index]
                    .iter()
                    .position(|row| &row.reference == predecessor)
                    .ok_or_else(origin_error)?;
                if start.checked_add(1) != Some(index)
                    || rows[start].state != DeclarationState::Frozen
                {
                    return Err(origin_error());
                }
                start
            }
            None => 0,
        };
        let records = rows[start..=end].to_vec();
        for pair in records.windows(2) {
            if pair[1].previous.as_ref() != Some(&pair[0].reference)
                || pair[0].reference.revision.get().checked_add(1)
                    != Some(pair[1].reference.revision.get())
            {
                return Err(origin_error());
            }
        }
        let events = records
            .iter()
            .map(|row| {
                self.declared_events
                    .get(&(row.reference.plan_id.clone(), row.reference.revision))
                    .cloned()
                    .ok_or_else(origin_error)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let root = codec::declared_digest(&serde_json::json!({
            "algorithm":"keelume.plan.approval-lineage.v1", "generation_id":origin.generation_id(),
            "project_id":origin.project().id, "frozen_ref":frozen,
            "previous_approved":previous_approved, "records":records, "events":events,
        }))?;
        Ok(super::PlanApprovalLineageV1 {
            previous_approved,
            records,
            events,
            root,
        })
    }

    pub fn approved_successor_lineage(
        &self,
        origin: &DeclaredPlanningReviewOriginV1,
    ) -> Result<Option<super::CheckedApprovedPlanLineageV1>, PlanningError> {
        let request = &origin.declared().request;
        if request.route == super::PlanCandidateRouteV1::ReviseFrozen {
            return Ok(None);
        }
        let checked =
            self.declared_review_origin(&origin.record.reference, origin.current_binding())?;
        if checked.record != origin.record
            || checked.source_event != origin.source_event
            || checked.planning_root != origin.planning_root
        {
            return Err(origin_error());
        }
        let lineage = self.approval_lineage(&checked)?;
        let Some(previous) = &lineage.previous_approved else {
            return Ok(None);
        };
        let approved = lineage
            .records
            .iter()
            .find(|row| &row.reference == previous)
            .and_then(|row| row.declared_approval.as_ref())
            .ok_or_else(origin_error)?;
        Ok(Some(super::CheckedApprovedPlanLineageV1 {
            current_frozen: origin.record.reference.clone(),
            current_candidate_root: origin.candidate_root().clone(),
            current_event_digest: origin.source_event.event_digest.clone(),
            planning_root: origin.planning_root.clone(),
            workspace_binding_digest: origin.current_binding.clone(),
            previous_frozen: approved.request.frozen_ref.clone(),
        }))
    }

    fn resolve_commitment_correspondence(
        &self,
        candidate: &PlanRevision,
        declarations: &[super::PlanCommitmentCorrespondenceV1],
    ) -> Result<Vec<super::ResolvedPlanCommitmentCorrespondenceV1>, PlanningError> {
        if declarations.is_empty() {
            return Ok(Vec::new());
        }
        let (project, _) = self.declared_project()?;
        let after_sources = crate::CoverageCompiler::commitment_sources(crate::CoverageInputV1 {
            project: project.clone(),
            candidate: candidate.clone(),
        })
        .map_err(|error| commitment_error(error.to_string()))?;
        declarations
            .iter()
            .map(|declaration| {
                let baseline = self
                    .state()
                    .plans
                    .get(&declaration.baseline_approved.plan_id)
                    .and_then(|rows| {
                        rows.iter()
                            .find(|row| row.reference == declaration.baseline_approved)
                    })
                    .ok_or_else(|| {
                        commitment_error("correspondence baseline is not a canonical revision")
                    })?;
                let approved = baseline.declared_approval.as_ref().ok_or_else(|| {
                    commitment_error("correspondence baseline is not a genuinely Approved Plan")
                })?;
                if baseline.state != DeclarationState::Approved
                    || approved.candidate_root != declaration.baseline_candidate_root
                {
                    return Err(commitment_error(
                        "correspondence baseline/root differs from canonical approval",
                    ));
                }
                let before_sources =
                    crate::CoverageCompiler::commitment_sources(crate::CoverageInputV1 {
                        project: project.clone(),
                        candidate: approved.request.candidate.clone(),
                    })
                    .map_err(|error| commitment_error(error.to_string()))?;
                validate_correspondence_members(declaration, &before_sources, &after_sources)?;
                Ok(super::ResolvedPlanCommitmentCorrespondenceV1 {
                    declaration: declaration.clone(),
                    baseline: baseline.clone(),
                    before_sources,
                    after_sources: after_sources.clone(),
                })
            })
            .collect()
    }

    pub(super) fn validate_candidate_correspondence(
        &self,
        request: &super::PlanCandidateRequestV1,
    ) -> Result<(), PlanningError> {
        let declarations = request.commitment_correspondence().unwrap_or_default();
        let prior_approved = self
            .state()
            .plans
            .get(&request.candidate.id)
            .and_then(|rows| {
                rows.iter()
                    .rev()
                    .find(|row| row.state == DeclarationState::Approved)
            });
        for declaration in declarations {
            if prior_approved.map(|row| &row.reference) != Some(&declaration.baseline_approved)
                && self.state().selected_plan.as_ref() != Some(&declaration.baseline_approved)
            {
                return Err(commitment_error(
                    "correspondence must name the actual latest prior Approved or actual selected Plan at this prefix",
                ));
            }
        }
        self.resolve_commitment_correspondence(&request.candidate, declarations)?;
        Ok(())
    }

    pub fn commitment_source_preparation(
        &self,
        reference: &PlanRef,
    ) -> Result<super::PlanCommitmentSourcePreparationV1, PlanningError> {
        let (project, _) = self.declared_project()?;
        let rows = self
            .state()
            .plans
            .get(&reference.plan_id)
            .ok_or_else(origin_error)?;
        let current = rows
            .last()
            .filter(|row| &row.reference == reference)
            .ok_or_else(|| {
                commitment_error("correspondence preparation requires the latest saved candidate")
            })?;
        if !matches!(
            current.state,
            DeclarationState::Draft | DeclarationState::Frozen
        ) {
            return Err(commitment_error(
                "correspondence preparation requires a Draft or Frozen candidate",
            ));
        }
        let declared = current.declared.as_ref().ok_or_else(origin_error)?;
        let sources = |candidate: &PlanRevision| {
            crate::CoverageCompiler::commitment_sources(crate::CoverageInputV1 {
                project: project.clone(),
                candidate: candidate.clone(),
            })
            .map_err(|error| commitment_error(error.to_string()))
        };
        let prior_approved = rows
            .iter()
            .rev()
            .find(|row| row.state == DeclarationState::Approved)
            .map(|row| row.reference.clone());
        let mut references = prior_approved.iter().cloned().collect::<Vec<_>>();
        if let Some(selected) = &self.state().selected_plan {
            if !references.contains(selected) {
                references.push(selected.clone());
            }
        }
        let baselines = references
            .iter()
            .map(|baseline| {
                let row = self.declared_plan_record(baseline)?;
                let approved = row.declared_approval.as_ref().ok_or_else(origin_error)?;
                Ok(super::PlanCommitmentBaselineV1 {
                    approved: row.clone(),
                    candidate_root: approved.candidate_root.clone(),
                    before_sources: sources(&approved.request.candidate)?,
                })
            })
            .collect::<Result<Vec<_>, PlanningError>>()?;
        Ok(super::PlanCommitmentSourcePreparationV1 {
            candidate: current.clone(),
            candidate_root: declared.candidate_root.clone(),
            after_sources: sources(&declared.request.candidate)?,
            prior_approved,
            selected_plan: self.state().selected_plan.clone(),
            baselines,
        })
    }
}

fn correspondence_members_match(
    ids: &[Sha256Digest],
    pair: &mut crate::planning::coverage::PlanSourceAssignmentPairEq<'_>,
) -> bool {
    let left = pair.left;
    let right = pair.right;
    ids.iter().all(|id| {
        let old = left.sources.binary_search_by(|row| row.id.cmp(id));
        let new = right.sources.binary_search_by(|row| row.id.cmp(id));
        match (old, new) {
            (Ok(a), Ok(b)) => {
                left.sources[a].root == right.sources[b].root
                    && pair.same_source_content(&left.sources[a], &right.sources[b])
            }
            _ => false,
        }
    })
}

fn correspondence_changed_sources(
    sources: &[super::ResolvedPlanCommitmentCorrespondenceV1],
    others: &[super::ResolvedPlanCommitmentCorrespondenceV1],
) -> Vec<Sha256Digest> {
    let mut changed = std::collections::BTreeSet::new();
    for source in sources {
        let mut preserved = vec![false; source.declaration.equivalences.len()];
        for other in others {
            if source.baseline != other.baseline {
                continue;
            }
            let mut before = crate::planning::coverage::PlanSourceAssignmentPairEq::new(
                &source.before_sources,
                &other.before_sources,
            );
            let mut after = crate::planning::coverage::PlanSourceAssignmentPairEq::new(
                &source.after_sources,
                &other.after_sources,
            );
            for (index, group) in source.declaration.equivalences.iter().enumerate() {
                if !preserved[index]
                    && correspondence_members_match(&group.before_sources, &mut before)
                    && correspondence_group_preserved_facts(
                        group,
                        &source.declaration,
                        &other.declaration,
                        &mut after,
                    )
                {
                    preserved[index] = true;
                }
            }
        }
        for (group, preserved) in source.declaration.equivalences.iter().zip(preserved) {
            if !preserved {
                changed.extend(group.after_sources.iter().cloned());
            }
        }
    }
    changed.into_iter().collect()
}

/// Exact Approved identity/root fixes the immutable before-source universe;
/// after members and the complete reviewed group must still match. Current
/// callers supply only conclusions already admitted against genuine approvals.
pub(super) fn correspondence_group_preserved_facts(
    group: &super::PlanCommitmentEquivalenceV1,
    source: &super::PlanCommitmentCorrespondenceV1,
    other: &super::PlanCommitmentCorrespondenceV1,
    pair: &mut crate::planning::coverage::PlanSourceAssignmentPairEq<'_>,
) -> bool {
    source.baseline_approved == other.baseline_approved
        && source.baseline_candidate_root == other.baseline_candidate_root
        && other.equivalences.iter().any(|old| old == group)
        && correspondence_members_match(&group.after_sources, pair)
}

impl PlanningReplayV1 {
    pub fn historical_commitment_correspondence_projection(
        &self,
        origin: &DeclaredPlanningReviewOriginV1,
    ) -> Result<serde_json::Value, PlanningError> {
        let rows = self.historical_commitment_correspondence(origin)?;
        let endpoints = rows
            .iter()
            .flat_map(|row| [&row.before_sources, &row.after_sources])
            .collect::<Vec<_>>();
        let source_bundle =
            crate::planning::coverage::PlanCommitmentSourceBundleV2::from_endpoints(&endpoints)
                .map_err(|error| commitment_error(error.to_string()))?;
        Ok(serde_json::json!({"source_bundle":source_bundle,"rows":rows}))
    }

    /// Full source projection for a current or historical Frozen declaration.
    /// Unlike the sealed carry context this does not claim current admission.
    pub fn historical_commitment_correspondence(
        &self,
        origin: &DeclaredPlanningReviewOriginV1,
    ) -> Result<Vec<super::ResolvedPlanCommitmentCorrespondenceV1>, PlanningError> {
        let checked =
            self.declared_historical_origin(&origin.record.reference, origin.current_binding())?;
        if checked.record != origin.record
            || checked.source_event != origin.source_event
            || checked.planning_root != origin.planning_root
        {
            return Err(origin_error());
        }
        self.resolve_commitment_correspondence(
            origin.candidate(),
            origin
                .declared()
                .request
                .commitment_correspondence()
                .unwrap_or_default(),
        )
    }

    /// This derives both sides from immutable canonical rows at the same cut.
    /// It is also produced during the original event-prefix replay; callers
    /// cannot supply an equivalence/carry boolean or projected source bag.
    pub fn frozen_commitment_context(
        &self,
        origin: &DeclaredPlanningReviewOriginV1,
    ) -> Result<Option<super::CheckedPlanCommitmentCorrespondenceV1>, PlanningError> {
        let checked =
            self.declared_review_origin(&origin.record.reference, origin.current_binding())?;
        if checked.record != origin.record
            || checked.source_event != origin.source_event
            || checked.planning_root != origin.planning_root
        {
            return Err(origin_error());
        }
        let request = &origin.declared().request;
        let previous_frozen = if request.route == super::PlanCandidateRouteV1::ReviseFrozen {
            Some(request.previous.clone().ok_or_else(origin_error)?)
        } else {
            self.approved_successor_lineage(origin)?
                .map(|proof| proof.previous_frozen)
        };
        let previous_origin = previous_frozen
            .as_ref()
            .map(|reference| self.declared_historical_origin(reference, origin.current_binding()))
            .transpose()?;
        let current_declarations = request.commitment_correspondence().unwrap_or_default();
        let previous_declarations = previous_origin
            .as_ref()
            .and_then(|old| old.declared().request.commitment_correspondence())
            .unwrap_or_default();
        if current_declarations.is_empty() && previous_declarations.is_empty() {
            return Ok(None);
        }
        let resolved =
            self.resolve_commitment_correspondence(origin.candidate(), current_declarations)?;
        let previous_resolved = match &previous_origin {
            Some(old) => {
                self.resolve_commitment_correspondence(old.candidate(), previous_declarations)?
            }
            None => Vec::new(),
        };
        let current_ids = correspondence_changed_sources(&resolved, &previous_resolved);
        let previous_ids = correspondence_changed_sources(&previous_resolved, &resolved);
        let obligations = |candidate: &PlanRevision, ids: &[Sha256Digest]| {
            if ids.is_empty() {
                return Ok(Vec::new());
            }
            crate::CoverageCompiler::commitment_review_obligations(
                crate::CoverageInputV1 {
                    project: origin.project.clone(),
                    candidate: candidate.clone(),
                },
                ids,
            )
            .map_err(|error| commitment_error(error.to_string()))
        };
        let mut changed_review_obligations = obligations(origin.candidate(), &current_ids)?
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>();
        if let Some(old) = &previous_origin {
            // Removed groups/members are resolved against the OLD candidate.
            // Missing current members are never errors or silently discarded.
            changed_review_obligations.extend(obligations(old.candidate(), &previous_ids)?);
        }
        Ok(Some(super::CheckedPlanCommitmentCorrespondenceV1 {
            current_frozen: origin.record.reference.clone(),
            current_candidate_root: origin.candidate_root().clone(),
            current_event_digest: origin.source_event.event_digest.clone(),
            planning_root: origin.planning_root.clone(),
            workspace_binding_digest: origin.current_binding.clone(),
            previous_frozen,
            resolved,
            previous_resolved,
            changed_review_obligations: changed_review_obligations.into_iter().collect(),
        }))
    }
}

impl PlanningReplayV1 {
    fn require_decision_envelope(
        &self,
        request: &super::PlanDecisionRequestV1,
        workspace: &Sha256Digest,
    ) -> Result<(), PlanningError> {
        let (project, generation) = self.declared_project()?;
        if request.generation_id() != generation || request.project_id() != &project.id {
            return Err(PlanningError::new(
                PlanningErrorCode::GenerationMismatch,
                "decision Project/generation differs",
            ));
        }
        if request.expected_planning_root() != &self.state().root {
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

    fn declared_plan_record(
        &self,
        reference: &PlanRef,
    ) -> Result<&PlanRevisionRecord, PlanningError> {
        self.state()
            .plans
            .get(&reference.plan_id)
            .and_then(|rows| rows.iter().find(|row| &row.reference == reference))
            .ok_or_else(|| commitment_error("exact canonical Plan revision is absent"))
    }

    pub fn approval_subject(
        &self,
        request: &super::PlanApprovalRequestV1,
        workspace: &Sha256Digest,
    ) -> Result<super::CheckedPlanApprovalV1, PlanningError> {
        let full = super::PlanDecisionRequestV1::Approval(request.clone());
        self.require_decision_envelope(&full, workspace)?;
        let prepared = self.approval_preparation(&request.frozen_ref, workspace)?;
        let origin = &prepared.frozen;
        let mut promoted = origin.candidate().clone();
        promoted.revision = keelume_model::Revision::new(
            promoted
                .revision
                .get()
                .checked_add(1)
                .ok_or_else(|| commitment_error("approval revision overflow"))?,
        )
        .map_err(|error| commitment_error(error.to_string()))?;
        promoted.state = DeclarationState::Approved;
        if request.candidate != promoted
            || request.markdown_body != origin.markdown_body()
            || &request.approval_basis.frozen_candidate_root != origin.candidate_root()
            || &request.approval_basis.participant_basis_root != origin.participant_basis().root()
            || request.approval_basis.previous_approved != prepared.lineage.previous_approved
            || request.approval_basis.lineage_root != prepared.lineage.root
            || request.approval_basis.commitment_delta_root != prepared.delta.root
        {
            return Err(commitment_error(
                "approval must preserve exact Frozen content and bind the complete prior Approved lineage/delta",
            ));
        }
        let baseline = prepared
            .lineage
            .previous_approved
            .as_ref()
            .map(|reference| self.declared_plan_record(reference))
            .transpose()?;
        reducer::validate_commitment_dispositions(
            &full,
            &prepared.delta,
            approved_disposition_baseline(baseline)?,
            origin.declared().request.commitment_correspondence(),
        )?;
        Ok(super::CheckedPlanApprovalV1 {
            request: request.clone(),
            preparation: prepared,
        })
    }

    pub fn selection_preparation(
        &self,
        target: &PlanRef,
    ) -> Result<super::PlanSelectionPreparationV1, PlanningError> {
        let (project, generation) = self.declared_project()?;
        reducer::validate_command(
            self.state(),
            &super::PlanningCommand::SelectPlan {
                previous_selection: self.state().selected_plan.clone(),
                selected_plan: target.clone(),
            },
        )?;
        let target_record = self.declared_plan_record(target)?;
        let approved = target_record.declared_approval.as_ref().ok_or_else(|| {
            commitment_error("selection requires a genuine new-generation approval")
        })?;
        let previous = self
            .state()
            .selected_plan
            .as_ref()
            .map(|reference| self.declared_plan_record(reference))
            .transpose()?;
        let timeline = self
            .selections()
            .iter()
            .map(|fact| {
                serde_json::json!({
                    "sequence":fact.sequence,"previous_selection":fact.previous_selection,
                    "selected_plan":fact.selected_plan,"event_digest":fact.event_digest,
                })
            })
            .collect::<Vec<_>>();
        let selection_lineage_root = codec::declared_digest(&serde_json::json!({
            "algorithm":"keelume.plan.selection-lineage.v1", "generation_id":generation,
            "project_id":project.id,"planning_root":self.state().root,
            "previous":previous,"target":target_record,"selection_timeline":timeline,
        }))?;
        let before = previous
            .map(|row| row.declared_content().map(|content| content.0))
            .transpose()?;
        let delta = commitment_delta(
            project,
            generation,
            before,
            &approved.request.candidate,
            &selection_lineage_root,
        )?;
        let original = self.approval_preparation_at(
            &approved.request.frozen_ref,
            &approved.request.envelope.workspace_binding_digest,
            false,
        )?;
        let reusable = if self.state().selected_plan
            == approved.request.approval_basis.previous_approved
            && original.lineage.root == approved.request.approval_basis.lineage_root
            && original.delta.root == approved.request.approval_basis.commitment_delta_root
            && original.delta.before_sources == delta.before_sources
            && original.delta.after_sources == delta.after_sources
        {
            Some(super::PlanApprovalDispositionSourceV1 {
                operation_epoch: approved.request.envelope.operation_epoch,
                operation_id: approved.request.envelope.operation_id.clone(),
                request_digest: super::PlanDecisionRequestV1::Approval(approved.request.clone())
                    .request_digest()?,
            })
        } else {
            None
        };
        Ok(super::PlanSelectionPreparationV1 {
            previous_selection: self.state().selected_plan.clone(),
            selected_plan: target.clone(),
            approved_candidate_root: approved.candidate_root.clone(),
            selection_lineage_root,
            delta,
            reusable_approval_dispositions: reusable,
        })
    }

    pub(super) fn check_selection(
        &self,
        request: &super::PlanSelectionRequestV1,
        workspace: &Sha256Digest,
    ) -> Result<super::PlanSelectionPreparationV1, PlanningError> {
        let full = super::PlanDecisionRequestV1::Selection(request.clone());
        self.require_decision_envelope(&full, workspace)?;
        let prepared = self.selection_preparation(&request.selected_plan)?;
        if request.previous_selection != prepared.previous_selection
            || request.approved_candidate_root != prepared.approved_candidate_root
            || request.selection_lineage_root != prepared.selection_lineage_root
            || request.commitment_delta_root != prepared.delta.root
        {
            return Err(commitment_error(
                "selection must bind the actual selected-to-target comparison",
            ));
        }
        let target = self
            .declared_plan_record(&request.selected_plan)?
            .declared_approval
            .as_ref()
            .ok_or_else(origin_error)?;
        let frozen = self
            .declared_plan_record(&target.request.frozen_ref)?
            .declared
            .as_ref()
            .ok_or_else(origin_error)?;
        let baseline = prepared
            .previous_selection
            .as_ref()
            .map(|reference| self.declared_plan_record(reference))
            .transpose()?;
        if let Some(source) = &request.approved_disposition_source {
            if prepared.reusable_approval_dispositions.as_ref() != Some(source)
                || !request.commitment_dispositions.is_empty()
            {
                return Err(commitment_error(
                    "approval disposition reuse is not applicable to these exact endpoints",
                ));
            }
            let original = self.approval_preparation_at(
                &target.request.frozen_ref,
                &target.request.envelope.workspace_binding_digest,
                false,
            )?;
            reducer::validate_commitment_dispositions(
                &super::PlanDecisionRequestV1::Approval(target.request.clone()),
                &original.delta,
                approved_disposition_baseline(baseline)?,
                frozen.request.commitment_correspondence(),
            )?;
        } else {
            reducer::validate_commitment_dispositions(
                &full,
                &prepared.delta,
                approved_disposition_baseline(baseline)?,
                frozen.request.commitment_correspondence(),
            )?;
        }
        Ok(prepared)
    }
}

impl super::PlanApprovalReviewQualificationV1 {
    pub(crate) fn from_review(
        subject: &super::CheckedPlanApprovalV1,
        coverage: &Sha256Digest,
        review_state: &Sha256Digest,
        findings: &Sha256Digest,
    ) -> Result<Self, PlanningError> {
        let origin = subject.origin();
        let basis = subject.basis();
        if basis.review_coverage_root() != coverage
            || basis.expected_review_state_root() != review_state
            || basis.finding_batch_root() != findings
            || !origin.is_current()
        {
            return Err(commitment_error(
                "qualified Review roots differ from the exact approval request",
            ));
        }
        Ok(Self {
            binding: super::model::PlanApprovalReviewBindingV1 {
                request_digest: subject.request_digest()?,
                frozen_ref: origin.record().reference.clone(),
                frozen_candidate_root: origin.candidate_root().clone(),
                frozen_event_digest: origin.source_event().event_digest.clone(),
                participant_basis_root: origin.participant_basis().root().clone(),
                planning_root: origin.planning_root().clone(),
                review_coverage_root: coverage.clone(),
                review_state_root: review_state.clone(),
                finding_batch_root: findings.clone(),
            },
        })
    }
}

pub(super) fn validate_correspondence_members(
    declaration: &super::PlanCommitmentCorrespondenceV1,
    before_sources: &crate::planning::coverage::PlanCommitmentEndpointV3,
    after_sources: &crate::planning::coverage::PlanCommitmentEndpointV3,
) -> Result<(), PlanningError> {
    for group in &declaration.equivalences {
        if !group.before_sources.iter().all(|id| {
            before_sources
                .sources
                .binary_search_by(|row| row.id.cmp(id))
                .is_ok()
        }) || !group.after_sources.iter().all(|id| {
            after_sources
                .sources
                .binary_search_by(|row| row.id.cmp(id))
                .is_ok()
        }) {
            return Err(commitment_error(
                "correspondence member is absent from its actual baseline/candidate",
            ));
        }
    }
    Ok(())
}

fn approved_disposition_baseline(
    record: Option<&PlanRevisionRecord>,
) -> Result<Option<(&PlanRef, &Sha256Digest)>, PlanningError> {
    record
        .map(|record| {
            let approved = record.declared_approval.as_ref().ok_or_else(|| {
                commitment_error("commitment baseline is not a genuine declared approval")
            })?;
            Ok((&record.reference, &approved.candidate_root))
        })
        .transpose()
}

fn origin_error() -> PlanningError {
    PlanningError::new(
        PlanningErrorCode::InvalidEvent,
        "review origin requires exactly one current accepted Plan revision event",
    )
}
