use super::policy::*;
use super::*;
use crate::attempt::replay::AttemptAcceptedSnapshot;
use crate::compile::DeclarationBatch;
use crate::{AttemptReadinessV1, AttemptStateV1, Engine, WorkPackageSpecStateV1};
use crate::{
    attempt::AttemptSnapshot, planning::draft::PlanningReplayV1,
    work_package_spec::WorkPackageSpecSnapshot,
};
use keelume_model::artifact::{ArtifactRef, PublishedArtifact};
use keelume_model::declaration::DeclarationPayload;
use keelume_model::event::StoredEvent;
use keelume_model::{
    ActorRef, AttemptId, AttemptState, FindingCategory, FindingId, FindingSeverity, FindingState,
    ProjectId, Sha256Digest, WorkPackageSpecRef,
};
use std::collections::{BTreeMap, BTreeSet};

/// Pure Finding decisions from original owner observations, not I/O freshness.
#[derive(Clone, Copy, Debug, Default)]
pub struct FindingCompiler;

impl FindingCompiler {
    /// Strict caller draft for a proposed statement, never admitted provenance.
    pub fn decode_review_draft(
        value: serde_json::Value,
    ) -> Result<FindingRecordDraftV1, FindingErrorV1> {
        wire::decode_review_draft(value)
    }
    /// Proposed input only. Source authentication belongs to Application;
    /// these typed Attempt facts establish the candidate and exclusions.
    pub fn review_statement(
        attempt: &crate::AttemptRecordV1,
        draft: &FindingRecordDraftV1,
        reviewer: &ActorRef,
        transmitter: &ActorRef,
    ) -> Result<serde_json::Value, FindingErrorV1> {
        review_statement(
            draft,
            reviewer,
            transmitter,
            &attempt.attempt().id,
            &attempt.attempt().plan,
            &attempt.attempt().work_package_spec,
            attempt.attempt().state,
            attempt.fixed_diff_root().as_ref(),
            attempt.participant_basis().as_ref(),
        )
    }

    pub fn current_review_statement(
        facts: &FindingRecordPolicyFactsV1,
        draft: &FindingRecordDraftV1,
        reviewer: &ActorRef,
        transmitter: &ActorRef,
    ) -> Result<serde_json::Value, FindingErrorV1> {
        let event = draft
            .origin_attempt_id
            .as_ref()
            .and_then(|id| facts.attempts.get(id))
            .ok_or_else(FindingErrorV1::upstream)?;
        review_statement(
            draft,
            reviewer,
            transmitter,
            &event.identity.attempt_id,
            &event.identity.plan_ref,
            &event.identity.work_package_spec_ref,
            event.baseline.attempt_state(),
            event.baseline.fixed_diff_root().as_ref(),
            event.identity.participant_basis.as_ref(),
        )
    }

    /// Consume only a sealed current record and its exact bounded event set.
    /// Attempt validates receipts; Finding owns the original progress decoder.
    pub fn observe_current_attempt(
        current: &crate::attempt::replay::AttemptCurrentBasis,
        record_event: &StoredEvent,
        progress_events: &[StoredEvent],
    ) -> Result<FindingCurrentAttemptObservationV1, FindingErrorV1> {
        current
            .validate_record_event(record_event)
            .and_then(|()| current.validate_progress_events(progress_events))
            .map_err(|_| FindingErrorV1::upstream())?;
        let anchor = wire::decode_attempt_replay_anchor(record_event)?;
        let mut progress = FindingAttemptProgressFactV1::default();
        for event in progress_events {
            merge_attempt_progress(
                &mut progress,
                wire::decode_attempt_replay_anchor(event)?.progress_delta,
            );
        }
        Ok(FindingCurrentAttemptObservationV1 {
            source: current.source().clone(),
            attempt_head_root: current.state_root().clone(),
            event: FindingAttemptEventFactV1 {
                sequence: record_event.sequence,
                expected_state_root: anchor.expected_state_root,
                state_root: anchor.state_root,
                baseline: anchor.baseline,
                identity: anchor.identity,
                progress,
            },
        })
    }
}

impl FindingPolicyFactsV1 {
    pub fn validate_head_engine(&self, engine: &Engine) -> Result<(), FindingErrorV1> {
        policy_validate_head_engine(
            &self.project_id,
            &self.project_semantic_digest,
            &self.plans,
            &self.work_package_specs,
            &self.selections,
            &self.approvals,
            engine,
        )
    }

    /// Assemble after all three owner projections checked the same validated
    /// event source. This consumes observations without replaying any owner.
    pub fn from_checked(
        project: &ProjectId,
        events: &[StoredEvent],
        planning: &PlanningReplayV1,
        work_packages: &WorkPackageSpecSnapshot,
        attempts: &AttemptSnapshot,
        artifacts: &[&PublishedArtifact],
    ) -> Result<Self, FindingErrorV1> {
        Self::from_accepted_facts(
            project,
            events,
            planning,
            work_packages,
            attempts.accepted_facts(),
            artifacts,
        )
    }

    /// Same policy assembly with only the complete accepted timeline and root
    /// from Attempt. Full record history is not a prerequisite of this consumer.
    pub fn from_accepted_facts(
        project: &ProjectId,
        events: &[StoredEvent],
        planning: &PlanningReplayV1,
        work_packages: &WorkPackageSpecSnapshot,
        attempts: &AttemptAcceptedSnapshot,
        artifacts: &[&PublishedArtifact],
    ) -> Result<Self, FindingErrorV1> {
        if &planning.state().project_id != project
            || work_packages.state().project_id() != project
            || attempts.project_id() != project
        {
            return Err(FindingErrorV1::upstream());
        }
        planning
            .validate_event_source(events)
            .map_err(|_| FindingErrorV1::upstream())?;
        work_packages
            .validate_event_source(events)
            .map_err(|_| FindingErrorV1::upstream())?;
        attempts
            .validate_event_source(events)
            .map_err(|_| FindingErrorV1::upstream())?;
        let artifacts_by_path = policy_artifacts(artifacts)?;
        let (project_declaration, project_semantic_digest, project_sequence) =
            policy_project(events, &artifacts_by_path, project)?;
        let PolicyDeclarations {
            plans,
            work_package_specs,
            active_plans,
            active_work_package_specs,
        } = policy_declarations(
            project,
            planning.state().plans.values().flatten(),
            work_packages.revisions(),
            &artifacts_by_path,
        )?;
        let mut attempt_events = Vec::<FindingAttemptEventFactV1>::new();
        let mut attempt_progress = BTreeMap::<AttemptId, FindingAttemptProgressFactV1>::new();
        for event in events
            .iter()
            .filter(|event| event.action.as_str().starts_with("keelume.attempt."))
        {
            let anchor = wire::decode_attempt_replay_anchor(event)?;
            if attempt_events
                .last()
                .is_some_and(|previous| previous.state_root != anchor.expected_state_root)
            {
                return Err(FindingErrorV1::upstream());
            }
            let progress = attempt_progress
                .entry(anchor.baseline.attempt_id().clone())
                .or_default();
            merge_attempt_progress(progress, anchor.progress_delta);
            attempt_events.push(FindingAttemptEventFactV1 {
                sequence: event.sequence,
                expected_state_root: anchor.expected_state_root,
                state_root: anchor.state_root,
                baseline: anchor.baseline,
                identity: anchor.identity,
                progress: progress.clone(),
            });
        }
        let attempt_head_root = attempts.state_root().clone();
        if attempt_events
            .last()
            .is_some_and(|event| event.state_root != attempt_head_root)
        {
            return Err(FindingErrorV1::upstream());
        }
        let attempt_initial_root = attempt_events.first().map_or_else(
            || attempt_head_root.clone(),
            |event| event.expected_state_root.clone(),
        );
        let active_root_demands = policy_active_root_demands(
            events,
            project_declaration,
            project_sequence,
            planning.selections(),
            work_packages.approvals(),
            &active_plans,
            &active_work_package_specs,
        )?;
        Ok(Self {
            project_id: project.clone(),
            project_semantic_digest,
            head_sequence: events.last().map_or(0, |event| event.sequence),
            head_event_digest: events.last().map(|event| event.event_digest.clone()),
            event_source_root: policy_event_source_root(events),
            plans,
            work_package_specs,
            selections: planning.selections().to_vec(),
            approvals: work_packages.approvals().to_vec(),
            accepted: attempts.accepted().to_vec(),
            work_package_spec_state_roots: work_packages.state_roots().to_vec(),
            attempt_initial_root,
            attempt_head_root,
            attempt_events,
            active_root_demands,
        })
    }

    /// Exact historical v2 demands only; never substitutes for a head root.
    pub(super) fn active_root_before(
        &self,
        sequence: u64,
    ) -> Result<&Sha256Digest, FindingErrorV1> {
        let index = self
            .active_root_demands
            .binary_search_by_key(&sequence, |(sequence, _)| *sequence)
            .map_err(|_| FindingErrorV1::canonicalization())?;
        Ok(&self.active_root_demands[index].1)
    }

    pub(super) fn validate_event_source(
        &self,
        project: &ProjectId,
        events: &[StoredEvent],
    ) -> Result<(), FindingErrorV1> {
        if &self.project_id != project
            || self.head_sequence != events.last().map_or(0, |event| event.sequence)
            || self.head_event_digest != events.last().map(|event| event.event_digest.clone())
            || self.event_source_root != policy_event_source_root(events)
        {
            return Err(FindingErrorV1::upstream());
        }
        Ok(())
    }
}

impl FindingHeadFactsV1 {
    /// Read-only original-cut projection of complete qualified inventories.
    /// The caller supplies a Store-checked cut and its canonical WorkPackageSpec root.
    /// Shared by query continuation and Exact retry; never uses today's selection.
    pub fn at_source(
        self,
        planning: &crate::planning::draft::PlanningPublicationBasis,
        planning_rows: &[(u64, crate::planning::draft::PlanningRevisionSummary)],
        work_packages: &crate::work_package_spec::WorkPackageSpecApprovalHistoryV1,
        source: crate::planning::draft::PlanningSourceCut,
        work_package_root: Sha256Digest,
        project_artifact: &PublishedArtifact,
        artifacts: &[&PublishedArtifact],
    ) -> Result<(Self, Engine), FindingErrorV1> {
        let project = self.project_id.clone();
        let project = &project;
        if self.source != *planning.source()
            || work_packages.project_id() != project
            || work_packages.source().sequence != self.source.sequence
            || work_packages.source().event_digest != self.source.event_digest
            || source.sequence > self.source.sequence
            || (source.sequence == 0) != source.event_digest.is_none()
            || (source.sequence == self.source.sequence
                && source.event_digest != self.source.event_digest)
        {
            return Err(FindingErrorV1::upstream());
        }
        let before_sequence = source
            .sequence
            .checked_add(1)
            .ok_or_else(FindingErrorV1::upstream)?;
        let before = if source == *planning.source() {
            planning.checked_state().clone()
        } else {
            planning
                .state_before(planning_rows, before_sequence)
                .map_err(|_| FindingErrorV1::upstream())?
        };
        let mut head = self;
        let artifacts = policy_artifacts(artifacts)?;
        let declarations = policy_declarations(
            project,
            before.plans.values().flatten(),
            work_packages.revisions_before(before_sequence),
            &artifacts,
        )?;
        head.plans = declarations.plans;
        head.work_package_specs = declarations.work_package_specs;
        head.selections
            .retain(|selection| selection.sequence < before_sequence);
        head.approvals
            .retain(|approval| approval.sequence() < before_sequence);
        head.source = source;
        head.work_package_spec_state_root = work_package_root;
        let selected = head
            .selections
            .last()
            .map(|selection| selection.selected_plan.clone());
        let plan = selected
            .as_ref()
            .map(|reference| {
                declarations
                    .active_plans
                    .get(&(
                        reference.plan_id.as_str().to_owned(),
                        reference.revision.get(),
                    ))
                    .copied()
                    .ok_or_else(FindingErrorV1::upstream)
            })
            .transpose()?;
        let latest = head
            .approvals
            .iter()
            .map(|approval| {
                let reference = approval.readiness().work_package_spec_ref();
                (reference.work_package_id.clone(), reference.clone())
            })
            .collect();
        let DeclarationPayload::Project(project_declaration) = &project_artifact.payload else {
            return Err(FindingErrorV1::upstream());
        };
        let engine = Engine::from_input(policy_compilation_input(
            project_declaration,
            plan,
            selected,
            policy_selected_specs(plan, &latest),
            &declarations.active_work_package_specs,
        )?)
        .map_err(|_| FindingErrorV1::canonicalization())?;
        head.validate_head_engine(&engine)?;
        Ok((head, engine))
    }
    pub fn source(&self) -> &crate::planning::draft::PlanningSourceCut {
        &self.source
    }

    /// Owner seals bind complete metadata/approval/selection inventories. App
    /// still acquires the canonical artifacts and final freshness at this cut.
    pub fn from_current(
        project: &ProjectId,
        planning: &crate::planning::draft::PlanningPublicationBasis,
        work_packages: &crate::work_package_spec::WorkPackageSpecApprovalHistoryV1,
        project_artifact: &PublishedArtifact,
        artifacts: &[&PublishedArtifact],
    ) -> Result<Self, FindingErrorV1> {
        let declarations = policy_artifacts(artifacts)?;
        Self::from_current_declarations(
            project,
            planning,
            work_packages,
            project_artifact,
            &declarations,
        )
    }

    /// Consume the same borrowed declarations as the subsequent compilation.
    /// Reference/owner/cut checks remain Finding policy, not batch authority.
    pub fn from_current_declarations(
        project: &ProjectId,
        planning: &crate::planning::draft::PlanningPublicationBasis,
        work_packages: &crate::work_package_spec::WorkPackageSpecApprovalHistoryV1,
        project_artifact: &PublishedArtifact,
        artifacts: &DeclarationBatch<'_>,
    ) -> Result<Self, FindingErrorV1> {
        let selections = planning
            .selection_timeline()
            .ok_or_else(FindingErrorV1::upstream)?;
        if &planning.checked_state().project_id != project
            || selections.project_id() != project
            || work_packages.project_id() != project
            || selections.source() != planning.source()
            || work_packages.source().sequence != planning.source().sequence
            || work_packages.source().event_digest != planning.source().event_digest
            || project_artifact.reference.path.as_str() != ".keelume/project.md"
        {
            return Err(FindingErrorV1::upstream());
        }
        let published = policy_artifact(
            artifacts,
            &project_artifact.reference,
            &project_artifact.reference.semantic_digest,
        )?;
        if published != project_artifact {
            return Err(FindingErrorV1::upstream());
        }
        let DeclarationPayload::Project(declaration) = &published.payload else {
            return Err(FindingErrorV1::upstream());
        };
        if &declaration.id != project {
            return Err(FindingErrorV1::upstream());
        }
        let declarations = policy_declarations(
            project,
            planning.checked_state().plans.values().flatten(),
            work_packages.revisions().iter().cloned(),
            artifacts,
        )?;
        Ok(Self {
            project_id: project.clone(),
            project_semantic_digest: published.reference.semantic_digest.clone(),
            source: planning.source().clone(),
            plans: declarations.plans,
            work_package_specs: declarations.work_package_specs,
            selections: selections.occurrences().to_vec(),
            approvals: work_packages.approvals().to_vec(),
            work_package_spec_state_root: work_packages.owner_root().clone(),
        })
    }

    pub fn validate_head_engine(&self, engine: &Engine) -> Result<(), FindingErrorV1> {
        policy_validate_head_engine(
            &self.project_id,
            &self.project_semantic_digest,
            &self.plans,
            &self.work_package_specs,
            &self.selections,
            &self.approvals,
            engine,
        )
    }
}

impl FindingRecordPolicyFactsV1 {
    /// Original-cut facts from complete owner inventories at a later checked
    /// generation. No Full source fingerprint is fabricated, and no current
    /// policy decision is substituted for the original event's decision.
    pub fn from_historical(
        project: &ProjectId,
        boundary: &StoredEvent,
        planning: &crate::planning::draft::PlanningPublicationBasis,
        planning_rows: &[(u64, crate::planning::draft::PlanningRevisionSummary)],
        work_packages: &crate::work_package_spec::WorkPackageSpecApprovalHistoryV1,
        work_package_root: Sha256Digest,
        project_artifact: &PublishedArtifact,
        artifacts: &[&PublishedArtifact],
        attempts: &crate::attempt::replay::AttemptHistoricalInventory,
        progress: Option<(&AttemptId, &[StoredEvent])>,
    ) -> Result<Self, FindingErrorV1> {
        let head = FindingHeadFactsV1::from_current(
            project,
            planning,
            work_packages,
            project_artifact,
            artifacts,
        )?;
        if attempts.project_id() != project
            || attempts.source().sequence.checked_add(1) != Some(boundary.sequence)
            || attempts.source().event_digest != boundary.previous_digest
        {
            return Err(FindingErrorV1::upstream());
        }
        let (head, engine) = head.at_source(
            planning,
            planning_rows,
            work_packages,
            crate::planning::draft::PlanningSourceCut {
                sequence: attempts.source().sequence,
                event_digest: attempts.source().event_digest.clone(),
            },
            work_package_root,
            project_artifact,
            artifacts,
        )?;
        let mut facts = Self {
            engine,
            head,
            attempt_root: attempts.state_root().clone(),
            attempts: BTreeMap::new(),
            progress_attempts: BTreeSet::new(),
            accepted: attempts.accepted().clone(),
        };
        for event in attempts.events() {
            let anchor = wire::decode_attempt_replay_anchor(event)?;
            facts.attempts.insert(
                anchor.baseline.attempt_id().clone(),
                FindingAttemptEventFactV1 {
                    sequence: event.sequence,
                    expected_state_root: anchor.expected_state_root,
                    state_root: anchor.state_root,
                    baseline: anchor.baseline,
                    identity: anchor.identity,
                    progress: FindingAttemptProgressFactV1::default(),
                },
            );
        }
        if let Some((id, events)) = progress {
            let (events, complete) = attempts
                .progress_events(id, events)
                .map_err(|_| FindingErrorV1::upstream())?;
            if !complete {
                return Err(FindingErrorV1::upstream());
            }
            let fact = facts
                .attempts
                .get_mut(id)
                .ok_or_else(FindingErrorV1::upstream)?;
            for event in &events {
                merge_attempt_progress(
                    &mut fact.progress,
                    wire::decode_attempt_replay_anchor(event)?.progress_delta,
                );
            }
            facts.progress_attempts.insert(id.clone());
        }
        Ok(facts)
    }

    /// Add only the exact requested records at the same cut. The inventory
    /// supplies accepted summaries; the observations validate canonical progress.
    /// Neither input alone substitutes for the other's completeness guarantee.
    pub fn with_progress(
        mut self,
        inventory: &crate::attempt::replay::AttemptCurrentInventory,
        observations: Vec<FindingCurrentAttemptObservationV1>,
    ) -> Result<Self, FindingErrorV1> {
        if inventory.project_id() != &self.head.project_id
            || inventory.source().sequence != self.head.source.sequence
            || inventory.source().event_digest != self.head.source.event_digest
            || inventory.state_root() != &self.attempt_root
        {
            return Err(FindingErrorV1::upstream());
        }
        for observed in observations {
            let id = observed.event.baseline.attempt_id().clone();
            if observed.source != *inventory.source()
                || observed.attempt_head_root != self.attempt_root
                || observed.event.identity.project_id != self.head.project_id
                || !self.progress_attempts.insert(id.clone())
            {
                return Err(FindingErrorV1::upstream());
            }
            if observed.event.baseline.attempt_state() == AttemptState::Accepted {
                let readiness = inventory
                    .publication_basis()
                    .readiness(&id)
                    .map_err(|_| FindingErrorV1::upstream())?;
                if readiness.accepted_record_root() != observed.event.baseline.attempt_record_root()
                {
                    return Err(FindingErrorV1::upstream());
                }
                self.accepted.insert(id.clone(), readiness);
            }
            if let Some(previous) = self.attempts.insert(id, observed.event) {
                let current = self
                    .attempts
                    .get(previous.baseline.attempt_id())
                    .expect("just inserted");
                if previous.sequence != current.sequence || previous.baseline != current.baseline {
                    return Err(FindingErrorV1::upstream());
                }
            }
        }
        Ok(self)
    }

    pub fn from_current(
        head: FindingHeadFactsV1,
        engine: Engine,
        inventory: &crate::attempt::replay::AttemptCurrentInventory,
    ) -> Result<Self, FindingErrorV1> {
        // Preserve acquisition order: head/catalog before Attempt inventory.
        // All later Record policy uses this same owned, immutable Engine.
        head.validate_head_engine(&engine)?;
        if head.project_id != *inventory.project_id()
            || head.source.sequence != inventory.source().sequence
            || head.source.event_digest != inventory.source().event_digest
        {
            return Err(FindingErrorV1::upstream());
        }
        let mut attempts = BTreeMap::new();
        for event in inventory.events() {
            let anchor = wire::decode_attempt_replay_anchor(event)?;
            let id = anchor.baseline.attempt_id().clone();
            let fact = FindingAttemptEventFactV1 {
                sequence: event.sequence,
                expected_state_root: anchor.expected_state_root,
                state_root: anchor.state_root,
                baseline: anchor.baseline,
                identity: anchor.identity,
                // Record, disposition and reopen never consult progress.
                // Link/Resolve must acquire their separate progress/proof facts.
                progress: FindingAttemptProgressFactV1::default(),
            };
            if attempts.insert(id, fact).is_some() {
                return Err(FindingErrorV1::upstream());
            }
        }
        Ok(Self {
            engine,
            head,
            attempt_root: inventory.state_root().clone(),
            attempts,
            progress_attempts: BTreeSet::new(),
            accepted: BTreeMap::new(),
        })
    }
}

fn policy_validate_head_engine(
    project_id: &ProjectId,
    project_semantic_digest: &Sha256Digest,
    plans: &BTreeMap<(String, u64), FindingPlanPolicyFactV1>,
    work_package_specs: &BTreeMap<(String, u64), FindingWorkPackagePolicyFactV1>,
    selections: &[crate::planning::draft::PlanningSelectionFact],
    approvals: &[crate::work_package_spec::WorkPackageSpecApprovalFact],
    engine: &Engine,
) -> Result<(), FindingErrorV1> {
    let project = engine
        .current
        .input
        .project
        .as_ref()
        .ok_or_else(FindingErrorV1::upstream)?;
    if &project.id != project_id
        || policy_payload_digest(&DeclarationPayload::Project(project.clone()))?
            != *project_semantic_digest
    {
        return Err(FindingErrorV1::upstream());
    }
    let selected = selections.last().map(|fact| &fact.selected_plan);
    if engine.current.selected_plan.as_ref() != selected {
        return Err(FindingErrorV1::upstream());
    }
    let mut latest = BTreeMap::new();
    for approval in approvals {
        let reference = approval.readiness().work_package_spec_ref();
        latest.insert(reference.work_package_id.clone(), reference.clone());
    }
    let mut expected_specs = Vec::new();
    if let Some(reference) = selected {
        let fact = plans
            .get(&(
                reference.plan_id.as_str().to_owned(),
                reference.revision.get(),
            ))
            .ok_or_else(FindingErrorV1::upstream)?;
        let declaration = engine
            .current
            .input
            .plans
            .iter()
            .find(|plan| plan.id == reference.plan_id && plan.revision == reference.revision)
            .ok_or_else(FindingErrorV1::upstream)?;
        if fact.state != keelume_model::DeclarationState::Approved
            || declaration.state != keelume_model::DeclarationState::Approved
            || policy_payload_digest(&DeclarationPayload::Plan(declaration.clone()))?
                != fact.semantic_digest
        {
            return Err(FindingErrorV1::upstream());
        }
        expected_specs.extend(
            fact.work_package_ids
                .iter()
                .filter_map(|work_package| latest.get(work_package).cloned()),
        );
    }
    expected_specs.sort_by(|left, right| {
        left.work_package_id
            .as_str()
            .cmp(right.work_package_id.as_str())
    });
    expected_specs.dedup();
    if engine.current.selected_work_package_specs != expected_specs {
        return Err(FindingErrorV1::upstream());
    }
    for reference in expected_specs {
        let fact = work_package_specs
            .get(&(
                reference.work_package_id.as_str().to_owned(),
                reference.revision.get(),
            ))
            .ok_or_else(FindingErrorV1::upstream)?;
        let declaration = engine
            .current
            .input
            .work_package_specs
            .iter()
            .find(|work_package| {
                work_package.work_package_id == reference.work_package_id
                    && work_package.revision == reference.revision
            })
            .ok_or_else(FindingErrorV1::upstream)?;
        if fact.state != keelume_model::DeclarationState::Approved
            || declaration.state != keelume_model::DeclarationState::Approved
            || policy_payload_digest(&DeclarationPayload::WorkPackageSpec(declaration.clone()))?
                != fact.semantic_digest
        {
            return Err(FindingErrorV1::upstream());
        }
    }
    Ok(())
}

struct PolicyDeclarations<'a> {
    plans: BTreeMap<(String, u64), FindingPlanPolicyFactV1>,
    work_package_specs: BTreeMap<(String, u64), FindingWorkPackagePolicyFactV1>,
    active_plans: BTreeMap<(String, u64), &'a keelume_model::PlanRevision>,
    active_work_package_specs: BTreeMap<(String, u64), &'a keelume_model::WorkPackageSpecRevision>,
}

fn policy_artifacts<'a>(
    artifacts: &[&'a PublishedArtifact],
) -> Result<DeclarationBatch<'a>, FindingErrorV1> {
    DeclarationBatch::new(artifacts.iter().copied()).map_err(|_| FindingErrorV1::upstream())
}

fn policy_declarations<'a, 'r>(
    project: &ProjectId,
    plan_records: impl IntoIterator<Item = &'r crate::planning::draft::PlanRevisionRecord>,
    work_package_records: impl IntoIterator<
        Item = crate::work_package_spec::WorkPackageSpecRevisionMetadataV1,
    >,
    artifacts_by_path: &DeclarationBatch<'a>,
) -> Result<PolicyDeclarations<'a>, FindingErrorV1> {
    let mut plans = BTreeMap::new();
    let mut active_plans = BTreeMap::new();
    for record in plan_records {
        let published =
            policy_artifact(artifacts_by_path, &record.artifact, &record.semantic_digest)?;
        let DeclarationPayload::Plan(plan) = &published.payload else {
            return Err(FindingErrorV1::upstream());
        };
        if plan.project_id != *project
            || plan.id != record.reference.plan_id
            || plan.revision != record.reference.revision
            || plan.state != record.state
        {
            return Err(FindingErrorV1::upstream());
        }
        let fact = FindingPlanPolicyFactV1 {
            reference: record.reference.clone(),
            previous: record.previous.clone(),
            state: record.state,
            semantic_digest: record.semantic_digest.clone(),
            work_package_ids: plan
                .milestones
                .iter()
                .flat_map(|milestone| milestone.work_package_ids.iter().cloned())
                .collect(),
            requirements: plan.requirements.clone(),
        };
        let key = (
            record.reference.plan_id.as_str().to_owned(),
            record.reference.revision.get(),
        );
        active_plans.insert(key.clone(), plan);
        if plans.insert(key, fact).is_some() {
            return Err(FindingErrorV1::upstream());
        }
    }
    let mut work_package_specs = BTreeMap::new();
    let mut active_work_package_specs = BTreeMap::new();
    for record in work_package_records {
        let published = policy_artifact(
            artifacts_by_path,
            record.artifact_ref(),
            record.semantic_digest(),
        )?;
        let DeclarationPayload::WorkPackageSpec(work_package) = &published.payload else {
            return Err(FindingErrorV1::upstream());
        };
        let reference = record.work_package_spec_ref();
        if work_package.work_package_id != reference.work_package_id
            || work_package.revision != reference.revision
            || work_package.state != record.state()
        {
            return Err(FindingErrorV1::upstream());
        }
        let fact = FindingWorkPackagePolicyFactV1 {
            reference: reference.clone(),
            previous: record.previous().clone(),
            plan_ref: record.plan_ref().clone(),
            state: record.state(),
            semantic_digest: record.semantic_digest().clone(),
            owned_requirements: work_package.owned_requirements.clone(),
            acceptance: work_package.acceptance.clone(),
        };
        let key = (
            reference.work_package_id.as_str().to_owned(),
            reference.revision.get(),
        );
        active_work_package_specs.insert(key.clone(), work_package);
        if work_package_specs.insert(key, fact).is_some() {
            return Err(FindingErrorV1::upstream());
        }
    }
    Ok(PolicyDeclarations {
        plans,
        work_package_specs,
        active_plans,
        active_work_package_specs,
    })
}

fn policy_project<'a>(
    events: &[StoredEvent],
    artifacts: &DeclarationBatch<'a>,
    project_id: &ProjectId,
) -> Result<(&'a keelume_model::Project, Sha256Digest, u64), FindingErrorV1> {
    let mut project: Option<(&keelume_model::Project, Sha256Digest, u64)> = None;
    for event in events {
        for reference in &event.artifacts {
            let candidate = artifacts
                .artifact(reference.path.as_str())
                .ok_or_else(FindingErrorV1::upstream)?;
            if !matches!(&candidate.payload, DeclarationPayload::Project(_)) {
                continue;
            }
            let artifact = policy_artifact(artifacts, reference, &reference.semantic_digest)?;
            let DeclarationPayload::Project(value) = &artifact.payload else {
                return Err(FindingErrorV1::upstream());
            };
            if &value.id != project_id {
                return Err(FindingErrorV1::upstream());
            }
            match &project {
                Some((previous, _, _)) if *previous != value => {
                    return Err(FindingErrorV1::upstream());
                }
                Some(_) => {}
                None => project = Some((value, reference.semantic_digest.clone(), event.sequence)),
            }
        }
    }
    project.ok_or_else(FindingErrorV1::upstream)
}

type PolicyActiveSelectionKey = (Option<(String, u64)>, Vec<(String, u64)>);

/// One timeline walk and an original Compiler call per distinct demanded
/// active selection. Cost includes those active graphs, not merely events.
fn policy_active_root_demands(
    events: &[StoredEvent],
    project: &keelume_model::Project,
    project_sequence: u64,
    selections: &[crate::planning::draft::PlanningSelectionFact],
    approvals: &[crate::work_package_spec::WorkPackageSpecApprovalFact],
    plans: &BTreeMap<(String, u64), &keelume_model::PlanRevision>,
    specs: &BTreeMap<(String, u64), &keelume_model::WorkPackageSpecRevision>,
) -> Result<Vec<(u64, Sha256Digest)>, FindingErrorV1> {
    let mut selection_pos = 0;
    let mut approval_pos = 0;
    let mut selected: Option<keelume_model::PlanRef> = None;
    let mut latest = BTreeMap::<keelume_model::WorkPackageId, WorkPackageSpecRef>::new();
    let mut roots = BTreeMap::<PolicyActiveSelectionKey, Sha256Digest>::new();
    let mut demands = Vec::new();
    for event in events {
        if !wire::is_finding_action(event.action.as_str()) {
            continue;
        }
        let decoded = wire::decode_payload(event.payload.as_bytes())?;
        if decoded.request.mutation_quote.schema_version() != 2 {
            continue;
        }
        if project_sequence >= event.sequence {
            return Err(FindingErrorV1::upstream());
        }
        while let Some(fact) = selections.get(selection_pos) {
            if fact.sequence >= event.sequence {
                break;
            }
            selected = Some(fact.selected_plan.clone());
            selection_pos += 1;
        }
        while let Some(fact) = approvals.get(approval_pos) {
            if fact.sequence() >= event.sequence {
                break;
            }
            let reference = fact.readiness().work_package_spec_ref();
            latest.insert(reference.work_package_id.clone(), reference.clone());
            approval_pos += 1;
        }
        let plan_key = selected.as_ref().map(|reference| {
            (
                reference.plan_id.as_str().to_owned(),
                reference.revision.get(),
            )
        });
        let plan = plan_key
            .as_ref()
            .map(|key| plans.get(key).copied().ok_or_else(FindingErrorV1::upstream))
            .transpose()?;
        // Match the raw active selection: global latest approval per WorkPackage,
        // restricted to WorkPackage IDs present in the selected Plan.
        let selected_specs = policy_selected_specs(plan, &latest);
        let key = (
            plan_key,
            selected_specs
                .iter()
                .map(|reference| {
                    (
                        reference.work_package_id.as_str().to_owned(),
                        reference.revision.get(),
                    )
                })
                .collect::<Vec<_>>(),
        );
        let root = if let Some(root) = roots.get(&key) {
            root.clone()
        } else {
            let input =
                policy_compilation_input(project, plan, selected.clone(), selected_specs, specs)?;
            let root = crate::Compiler::compile(input)
                .map_err(|_| FindingErrorV1::canonicalization())?
                .active_root;
            roots.insert(key, root.clone());
            root
        };
        demands.push((event.sequence, root));
    }
    Ok(demands)
}

fn policy_selected_specs(
    plan: Option<&keelume_model::PlanRevision>,
    latest: &BTreeMap<keelume_model::WorkPackageId, WorkPackageSpecRef>,
) -> Vec<WorkPackageSpecRef> {
    let mut specs = plan
        .into_iter()
        .flat_map(|plan| plan.milestones.iter())
        .flat_map(|milestone| milestone.work_package_ids.iter())
        .filter_map(|work_package| latest.get(work_package).cloned())
        .collect::<Vec<_>>();
    specs.sort_by(|left, right| {
        left.work_package_id
            .as_str()
            .cmp(right.work_package_id.as_str())
    });
    specs.dedup();
    specs
}

fn policy_compilation_input(
    project: &keelume_model::Project,
    plan: Option<&keelume_model::PlanRevision>,
    selected: Option<keelume_model::PlanRef>,
    selected_specs: Vec<WorkPackageSpecRef>,
    specs: &BTreeMap<(String, u64), &keelume_model::WorkPackageSpecRevision>,
) -> Result<crate::CompilationInput, FindingErrorV1> {
    let declarations = selected_specs
        .iter()
        .map(|reference| {
            specs
                .get(&(
                    reference.work_package_id.as_str().to_owned(),
                    reference.revision.get(),
                ))
                .copied()
                .cloned()
                .ok_or_else(FindingErrorV1::upstream)
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(crate::CompilationInput {
        project: Some(project.clone()),
        surveys: Vec::new(),
        plans: plan.into_iter().cloned().collect(),
        work_package_specs: declarations,
        selection: crate::ActiveSelection {
            selected_plan: selected,
            work_package_specs: selected_specs,
        },
    })
}

fn policy_artifact<'a>(
    artifacts: &DeclarationBatch<'a>,
    expected: &ArtifactRef,
    expected_semantic: &Sha256Digest,
) -> Result<&'a PublishedArtifact, FindingErrorV1> {
    let artifact = artifacts
        .artifact(expected.path.as_str())
        .ok_or_else(FindingErrorV1::upstream)?;
    if artifact.reference != *expected || &artifact.reference.semantic_digest != expected_semantic {
        return Err(FindingErrorV1::upstream());
    }
    let semantic = artifacts
        .semantic_digest(expected.path.as_str())
        .map_err(|_| FindingErrorV1::upstream())?;
    if &semantic != expected_semantic {
        return Err(FindingErrorV1::upstream());
    }
    Ok(artifact)
}

pub(super) fn policy_event_source_root(events: &[StoredEvent]) -> Sha256Digest {
    use sha2::{Digest, Sha256};
    let mut fingerprint = Sha256::new();
    fingerprint.update(b"keelume-finding-transient-typed-source-v1");
    for event in events {
        // Bind typed content, not just the caller-supplied digest header.
        let bytes = serde_json::to_vec(event).expect("StoredEvent serialization");
        fingerprint.update((bytes.len() as u64).to_le_bytes());
        fingerprint.update(bytes);
    }
    Sha256Digest::new(format!("sha256:{:x}", fingerprint.finalize()))
        .expect("SHA-256 is a valid digest")
}

fn policy_payload_digest(payload: &DeclarationPayload) -> Result<Sha256Digest, FindingErrorV1> {
    crate::Compiler::semantic_projection(payload)
        .map(|bytes| crate::compile::sha256(&bytes))
        .map_err(|_| FindingErrorV1::upstream())
}

fn merge_attempt_progress(
    progress: &mut FindingAttemptProgressFactV1,
    delta: FindingAttemptProgressFactV1,
) {
    if delta.last_submit.is_some() {
        progress.last_submit = delta.last_submit;
    }
    if delta.last_review.is_some() {
        progress.last_review = delta.last_review;
    }
    if delta.last_changes_requested.is_some() {
        progress.last_changes_requested = delta.last_changes_requested;
    }
    if delta.last_resume.is_some() {
        progress.last_resume = delta.last_resume;
    }
    if delta.last_abort.is_some() {
        progress.last_abort = delta.last_abort;
    }
}

/// The latest owner-checked Attempt observation before the Finding event,
/// never the final record from a later ledger head.
pub(super) fn classification_origin_from_event(
    actor: &ActorRef,
    draft: &FindingRecordDraftV1,
    origin_role: FindingOriginRoleV1,
    observed: Option<&FindingAttemptEventFactV1>,
) -> Result<Option<AttemptState>, FindingErrorV1> {
    let Some(attempt_id) = draft.origin_attempt_id.as_ref() else {
        if origin_role != FindingOriginRoleV1::Human {
            return Err(local(
                FindingErrorCodeV1::ActorMismatch,
                FindingObjectKeyV1::Actor {
                    actor: Some(actor.clone()),
                },
            ));
        }
        return Ok(None);
    };
    let observed = observed.ok_or_else(|| {
        local(
            FindingErrorCodeV1::AttemptMismatch,
            FindingObjectKeyV1::Attempt {
                attempt_id: Some(attempt_id.clone()),
            },
        )
    })?;
    let identity = &observed.identity;
    if &identity.attempt_id != attempt_id
        || observed.baseline.attempt_id() != attempt_id
        || identity.plan_ref != draft.plan_ref
        || identity.work_package_spec_ref != draft.work_package_spec_ref
    {
        return Err(local(
            FindingErrorCodeV1::AttemptMismatch,
            FindingObjectKeyV1::Attempt {
                attempt_id: Some(attempt_id.clone()),
            },
        ));
    }
    let state = observed.baseline.attempt_state();
    validate_origin_actor(
        actor,
        draft,
        origin_role,
        state,
        &identity.implementer,
        observed.baseline.fixed_diff_root().as_ref(),
        identity.participant_basis.as_ref(),
    )?;
    Ok(Some(state))
}

/// The baseline must already match the actual opening anchor. Both current
/// event and accepted readiness come from the same before-event cursor.
pub(super) fn post_finding_accepted_event(
    baseline: &FindingAttemptBaselineV1,
    current: &FindingAttemptEventFactV1,
    readiness: &FindingAttemptReadinessV1,
) -> bool {
    let anchor = &current.baseline;
    let Some(current_fixed) = anchor.fixed_diff_root().as_ref() else {
        return false;
    };
    let Some(submit) = current.progress.last_submit.as_ref() else {
        return false;
    };
    let Some(review) = current.progress.last_review.as_ref() else {
        return false;
    };
    let common = baseline.attempt_id() == anchor.attempt_id()
        && &current.identity.attempt_id == anchor.attempt_id()
        && anchor.attempt_state() == AttemptState::Accepted
        && readiness.attempt_id() == anchor.attempt_id()
        && readiness.project_id() == &current.identity.project_id
        && readiness.plan_ref() == &current.identity.plan_ref
        && readiness.work_package_spec_ref() == &current.identity.work_package_spec_ref
        && readiness.accepted_record_root() == anchor.attempt_record_root()
        && readiness.fixed_diff_root() == current_fixed
        && readiness.pass_review_root() == &review.root
        && review.verdict == keelume_model::ReviewVerdict::Pass
        && review.fixed_diff_root == *current_fixed
        && review.ordinal == anchor.review_count()
        && review.ordinal > baseline.review_count()
        && submit.ordinal == anchor.historical_fixed_diff_count()
        && submit.ordinal > baseline.historical_fixed_diff_count()
        && submit.root == *current_fixed
        && submit.sequence < review.sequence
        && review.sequence <= current.sequence
        && baseline.lifecycle_count() <= anchor.lifecycle_count()
        && baseline.fixed_diff_root().as_ref() != Some(current_fixed);
    if !common {
        return false;
    }
    match baseline.attempt_state() {
        AttemptState::InProgress => true,
        AttemptState::ReviewPending => {
            let Some(changes) = current.progress.last_changes_requested.as_ref() else {
                return false;
            };
            let Some(resume) = current.progress.last_resume.as_ref() else {
                return false;
            };
            baseline.historical_fixed_diff_count() > 0
                && baseline.fixed_diff_root().is_some()
                && changes.ordinal > baseline.review_count()
                && changes.ordinal < review.ordinal
                && resume.ordinal > baseline.lifecycle_count()
                && resume.ordinal <= anchor.lifecycle_count()
                && changes.sequence < resume.sequence
                && resume.sequence < submit.sequence
        }
        _ => false,
    }
}

pub(super) fn post_finding_aborted_event(
    baseline: &FindingAttemptBaselineV1,
    current: &FindingAttemptEventFactV1,
) -> bool {
    baseline.attempt_id() == current.baseline.attempt_id()
        && current.baseline.attempt_state() == AttemptState::Aborted
        && current.progress.last_abort.as_ref().is_some_and(|abort| {
            abort.ordinal > baseline.lifecycle_count()
                && abort.ordinal == current.baseline.lifecycle_count()
                && abort.sequence <= current.sequence
        })
}

/// Distinct original reads retained at their original branch points. These
/// observations confer no authority; complete preparation repeats all checks.
#[derive(Clone, Copy)]
pub struct FindingQuoteObservationsV1<'a> {
    pub classification_attempts: Option<&'a AttemptStateV1>,
    pub work_package_specs: &'a WorkPackageSpecStateV1,
    pub attempts: &'a AttemptStateV1,
    pub resolution_readiness: Option<&'a AttemptReadinessV1>,
    pub correction_work_package_specs: Option<&'a WorkPackageSpecStateV1>,
    pub basis_attempts: Option<&'a AttemptStateV1>,
    pub correction_readiness: Option<&'a AttemptReadinessV1>,
}

pub(super) fn classify_record_facts(
    engine: &Engine,
    observed_attempts: Option<&AttemptStateV1>,
    actor: &ActorRef,
    draft: &FindingRecordDraftV1,
    origin_role: FindingOriginRoleV1,
) -> Result<FindingRecordV1, FindingErrorV1> {
    classification_acceptance(engine, draft)?;
    let origin_state = if let Some(attempt_id) = &draft.origin_attempt_id {
        let attempts = observed_attempts.ok_or_else(FindingErrorV1::upstream)?;
        validate_attempt_project(engine, attempts)?;
        let attempt_record = attempts.record(attempt_id).ok_or_else(|| {
            local(
                FindingErrorCodeV1::AttemptMismatch,
                FindingObjectKeyV1::Attempt {
                    attempt_id: Some(attempt_id.clone()),
                },
            )
        })?;
        if attempt_record.attempt().plan != draft.plan_ref
            || attempt_record.attempt().work_package_spec != draft.work_package_spec_ref
        {
            return Err(local(
                FindingErrorCodeV1::AttemptMismatch,
                FindingObjectKeyV1::Attempt {
                    attempt_id: Some(attempt_id.clone()),
                },
            ));
        }
        validate_origin_actor(
            actor,
            draft,
            origin_role,
            attempt_record.attempt().state,
            attempt_record.implementer(),
            attempt_record.fixed_diff_root().as_ref(),
            attempt_record.participant_basis().as_ref(),
        )?;
        Some(attempt_record.attempt().state)
    } else {
        if origin_role != FindingOriginRoleV1::Human {
            return Err(local(
                FindingErrorCodeV1::ActorMismatch,
                FindingObjectKeyV1::Actor {
                    actor: Some(actor.clone()),
                },
            ));
        }
        None
    };
    classified_record_from_origin_state(actor, draft, origin_role, origin_state)
}

/// Shared role policy for Full observations and Current/before-event facts.
fn validate_origin_actor(
    actor: &ActorRef,
    draft: &FindingRecordDraftV1,
    role: FindingOriginRoleV1,
    state: AttemptState,
    implementer: &ActorRef,
    fixed: Option<&Sha256Digest>,
    participants: Option<&crate::identity::ParticipantBasisV3>,
) -> Result<(), FindingErrorV1> {
    let valid = if let Some(source) = &draft.review_origin {
        let participants = participants.ok_or_else(FindingErrorV1::upstream)?;
        let fixed = fixed.ok_or_else(FindingErrorV1::upstream)?;
        source.schema_version == 3
            && role == FindingOriginRoleV1::Reviewer
            && state == AttemptState::ReviewPending
            && source.identity.transmitter() == actor
            && source.identity.validates(
                "finding",
                source.identity.reviewer(),
                fixed,
                participants,
                &review_disposition(draft)?,
                None,
                None,
            )
            && participants.independence_of(source.identity.executor())
                == crate::identity::ExecutorRelationV3::Different
    } else {
        match role {
            FindingOriginRoleV1::Implementer => {
                state == AttemptState::InProgress && implementer == actor
            }
            FindingOriginRoleV1::Reviewer => {
                state == AttemptState::ReviewPending && implementer.session_id != actor.session_id
            }
            FindingOriginRoleV1::Human => true,
        }
    };
    if valid {
        Ok(())
    } else {
        Err(local(
            FindingErrorCodeV1::ActorMismatch,
            FindingObjectKeyV1::Actor {
                actor: Some(actor.clone()),
            },
        ))
    }
}

fn review_disposition(draft: &FindingRecordDraftV1) -> Result<Sha256Digest, FindingErrorV1> {
    let mut draft = draft.clone();
    draft.review_origin = None;
    // Classification is the same closed policy used by Record, not an App
    // approximation. No source or result root feeds back into the statement.
    let (severity, impact, correction_mode) =
        classification(draft.category, Some(AttemptState::ReviewPending));
    Ok(roots::digest(&roots::canonical_bytes(
        &serde_json::json!({
            "algorithm":"keelume-finding-review-disposition-v3", "draft":draft,
            "origin_role":"reviewer", "severity":severity,
            "impact":impact, "correction_mode":correction_mode,
        }),
    )?))
}

fn review_statement(
    draft: &FindingRecordDraftV1,
    reviewer: &ActorRef,
    transmitter: &ActorRef,
    attempt: &AttemptId,
    plan: &keelume_model::PlanRef,
    work_package: &WorkPackageSpecRef,
    state: AttemptState,
    fixed: Option<&Sha256Digest>,
    participants: Option<&crate::identity::ParticipantBasisV3>,
) -> Result<serde_json::Value, FindingErrorV1> {
    if draft.review_origin.is_some()
        || draft.origin_attempt_id.as_ref() != Some(attempt)
        || &draft.plan_ref != plan
        || &draft.work_package_spec_ref != work_package
        || state != AttemptState::ReviewPending
    {
        return Err(FindingErrorV1::upstream());
    }
    Ok(
        serde_json::json!({"schema_version":3,"owner_kind":"finding",
        "reviewer":reviewer,"transmitter":transmitter,
        "candidate_root":fixed.ok_or_else(FindingErrorV1::upstream)?,
        "participant_basis_root":participants.ok_or_else(FindingErrorV1::upstream)?.root(),
        "disposition_digest":review_disposition(draft)?,
        "review_coverage_root":null,"packet_index":null}),
    )
}

pub(super) fn classification(
    category: FindingCategory,
    origin_state: Option<AttemptState>,
) -> (FindingSeverity, FindingImpactV1, FindingCorrectionModeV1) {
    match category {
        FindingCategory::CurrentAcBlocker => (
            FindingSeverity::Blocking,
            FindingImpactV1::WorkPackage,
            if origin_state.is_some_and(|state| {
                !matches!(state, AttemptState::Accepted | AttemptState::Aborted)
            }) {
                FindingCorrectionModeV1::CurrentAttempt
            } else {
                FindingCorrectionModeV1::NewWorkPackageRevision
            },
        ),
        FindingCategory::SafetyOrIntegrity => (
            FindingSeverity::Blocking,
            FindingImpactV1::WorkPackage,
            FindingCorrectionModeV1::NewWorkPackageRevision,
        ),
        FindingCategory::PlanError => (
            FindingSeverity::Blocking,
            FindingImpactV1::Plan,
            FindingCorrectionModeV1::PlanRevision,
        ),
        FindingCategory::NewRequirement => (
            FindingSeverity::Major,
            FindingImpactV1::None,
            FindingCorrectionModeV1::None,
        ),
        FindingCategory::EdgeCase | FindingCategory::Optimization => (
            FindingSeverity::Minor,
            FindingImpactV1::None,
            FindingCorrectionModeV1::None,
        ),
    }
}

pub(super) fn classified_record_from_origin_state(
    actor: &ActorRef,
    draft: &FindingRecordDraftV1,
    origin_role: FindingOriginRoleV1,
    origin_state: Option<AttemptState>,
) -> Result<FindingRecordV1, FindingErrorV1> {
    if draft.review_origin.is_some()
        && (origin_role != FindingOriginRoleV1::Reviewer
            || origin_state != Some(AttemptState::ReviewPending))
    {
        return Err(FindingErrorV1::upstream());
    }
    let (severity, impact, correction_mode) = classification(draft.category, origin_state);
    let mut record = FindingRecordV1 {
        schema_version: if draft.review_origin.is_some() { 3 } else { 1 },
        review_origin: draft.review_origin.clone(),
        acceptance_ids: draft.acceptance_ids.clone(),
        category: draft.category,
        correction_mode,
        corrective_plan_ref: None,
        corrective_work_package_spec_ref: None,
        disposition_note: None,
        finding_id: draft.finding_id.clone(),
        impact,
        opened_by: draft
            .review_origin
            .as_ref()
            .map_or(actor, |source| source.identity.reviewer())
            .clone(),
        origin_attempt_id: draft.origin_attempt_id.clone(),
        origin_role,
        plan_ref: draft.plan_ref.clone(),
        promotion_plan_ref: None,
        resolution_attempt_id: None,
        resolution_readiness_root: None,
        severity,
        state: FindingState::Open,
        summary: draft.summary.clone(),
        work_package_spec_ref: draft.work_package_spec_ref.clone(),
        record_root: Sha256Digest::zero(),
    };
    record.record_root = roots::record_root(&record)?;
    Ok(record)
}

pub(super) fn quote_for_facts(
    engine: &Engine,
    facts: &FindingPolicyFactsV1,
    observed: FindingQuoteObservationsV1<'_>,
    state: &FindingStateV1,
    baselines: &BTreeMap<FindingId, Option<FindingAttemptBaselineV1>>,
    actor: ActorRef,
    command: FindingCommandV1,
) -> Result<FindingMutationQuoteV1, FindingErrorV1> {
    let mut cursor = FindingPolicyCursorV1::new(facts)?;
    cursor.advance_to_head()?;
    let cursor = cursor.view();
    let finding_id = command_finding_id(&command).clone();
    let existing = state.records.get(&finding_id);
    let record = match &command {
        FindingCommandV1::Record { draft, origin_role } => {
            if existing.is_some() {
                return Err(local(
                    FindingErrorCodeV1::DuplicateFinding,
                    FindingObjectKeyV1::Finding {
                        finding_id: Some(finding_id),
                    },
                ));
            }
            classify_record_facts(
                engine,
                observed.classification_attempts,
                &actor,
                draft,
                *origin_role,
            )?
        }
        FindingCommandV1::Disposition { .. }
        | FindingCommandV1::Reopen { .. }
        | FindingCommandV1::LinkCorrective { .. }
        | FindingCommandV1::Resolve { .. } => existing.cloned().ok_or_else(|| {
            local(
                FindingErrorCodeV1::UnknownFinding,
                FindingObjectKeyV1::Finding {
                    finding_id: Some(finding_id.clone()),
                },
            )
        })?,
    };
    let attempt_state = observed.attempts;
    let origin_attempt_baseline = match &command {
        FindingCommandV1::Record { draft, .. } => draft
            .origin_attempt_id
            .as_ref()
            .map(|attempt_id| {
                attempt_state
                    .record(attempt_id)
                    .ok_or_else(|| {
                        local(
                            FindingErrorCodeV1::AttemptMismatch,
                            FindingObjectKeyV1::Attempt {
                                attempt_id: Some(attempt_id.clone()),
                            },
                        )
                    })
                    .and_then(baseline_from_record)
            })
            .transpose()?,
        _ => baselines
            .get(&finding_id)
            .cloned()
            .ok_or_else(FindingErrorV1::canonicalization)?,
    };
    quote_for_record_view(
        engine,
        cursor,
        &state.project_id,
        &state.state_root,
        existing,
        origin_attempt_baseline,
        actor,
        command,
        record,
        observed.resolution_readiness,
    )
}

/// Full and Current keep distinct acquisition proofs, but construct and
/// validate exactly the same quote here. No source or permission callback.
pub(super) fn quote_for_record_view(
    engine: &Engine,
    view: &FindingPolicyViewV1<'_>,
    project: &ProjectId,
    root: &Sha256Digest,
    existing: Option<&FindingRecordV1>,
    origin_attempt_baseline: Option<FindingAttemptBaselineV1>,
    actor: ActorRef,
    command: FindingCommandV1,
    record: FindingRecordV1,
    observed_resolution: Option<&AttemptReadinessV1>,
) -> Result<FindingMutationQuoteV1, FindingErrorV1> {
    let finding_id = command_finding_id(&command).clone();
    let affected_attempt_ids = view.affected_attempt_ids(&record, &command)?;
    let resolution_readiness = match &command {
        FindingCommandV1::Resolve {
            proof: FindingResolutionProofV1::AcceptedAttempt { attempt_id },
            ..
        } => {
            let readiness = observed_resolution.ok_or_else(|| {
                local(
                    FindingErrorCodeV1::ResolutionNotAccepted,
                    FindingObjectKeyV1::Attempt {
                        attempt_id: Some(attempt_id.clone()),
                    },
                )
            })?;
            Some(readiness_snapshot(readiness))
        }
        _ => None,
    };
    let basis_plan_ref = engine
        .current
        .selected_plan
        .clone()
        .unwrap_or_else(|| record.plan_ref().clone());
    let mut quote = FindingMutationQuoteV1 {
        schema_version: 2,
        actor,
        affected_attempt_ids,
        basis: FindingMutationBasisV1 {
            active_root: engine.current.active_root.clone(),
            attempt_state_root: Some(view.attempt_state_root().clone()),
            finding_record_root: existing.map(|record| record.record_root().clone()),
            origin_attempt_baseline,
            plan_ref: basis_plan_ref,
            project_id: project.clone(),
            work_package_spec_ref: record.work_package_spec_ref().clone(),
            work_package_spec_state_root: view.work_package_spec_state_root().clone(),
        },
        command_root: roots::command_root(&command)?,
        expected_finding_state_root: root.clone(),
        finding_id,
        resolution_readiness,
        command,
        quote_root: Sha256Digest::zero(),
    };
    quote.quote_root = roots::quote_root(&quote)?;
    let checked = view.validate_record_quote(
        project,
        root,
        existing,
        existing.and_then(|_| quote.basis.origin_attempt_baseline.as_ref()),
        &quote,
        &engine.current.active_root,
    )?;
    if checked != record {
        return Err(FindingErrorV1::upstream());
    }
    Ok(quote)
}

pub(super) fn validate_attempt_resolution_facts(
    engine: &Engine,
    observed_attempts: Option<&AttemptStateV1>,
    record: &FindingRecordV1,
    baseline: Option<&FindingAttemptBaselineV1>,
    attempt_id: &AttemptId,
    readiness: Option<&FindingAttemptReadinessV1>,
) -> Result<(), FindingErrorV1> {
    let readiness = readiness.ok_or_else(|| {
        local(
            FindingErrorCodeV1::ResolutionNotAccepted,
            FindingObjectKeyV1::Attempt {
                attempt_id: Some(attempt_id.clone()),
            },
        )
    })?;
    let expected_work_package = match record.correction_mode {
        FindingCorrectionModeV1::CurrentAttempt => {
            if let Some(linked) = record.corrective_work_package_spec_ref.as_ref() {
                linked
            } else {
                if record.origin_attempt_id.as_ref() != Some(attempt_id) {
                    return Err(resolution_mismatch(attempt_id));
                }
                let baseline = baseline.ok_or_else(|| resolution_mismatch(attempt_id))?;
                let attempts = observed_attempts.ok_or_else(FindingErrorV1::upstream)?;
                validate_attempt_project(engine, attempts)?;
                let attempt = attempts
                    .record(attempt_id)
                    .ok_or_else(|| resolution_mismatch(attempt_id))?;
                if !post_finding_accepted(baseline, attempt, readiness) {
                    return Err(local(
                        FindingErrorCodeV1::ResolutionNotAccepted,
                        FindingObjectKeyV1::Attempt {
                            attempt_id: Some(attempt_id.clone()),
                        },
                    ));
                }
                record.work_package_spec_ref()
            }
        }
        FindingCorrectionModeV1::NewWorkPackageRevision => record
            .corrective_work_package_spec_ref
            .as_ref()
            .ok_or_else(|| resolution_mismatch(attempt_id))?,
        _ => return Err(resolution_mismatch(attempt_id)),
    };
    if readiness.attempt_id() != attempt_id
        || readiness.plan_ref() != record.plan_ref()
        || readiness.work_package_spec_ref() != expected_work_package
    {
        return Err(resolution_mismatch(attempt_id));
    }
    if !plan_is_current_approved(engine, record.plan_ref())
        || !engine
            .current
            .selected_work_package_specs
            .contains(expected_work_package)
    {
        return Err(local(
            FindingErrorCodeV1::ResolutionNotCurrent,
            FindingObjectKeyV1::Attempt {
                attempt_id: Some(attempt_id.clone()),
            },
        ));
    }
    Ok(())
}

pub(super) fn apply_command_facts(
    engine: &Engine,
    observed_attempts: Option<&AttemptStateV1>,
    state: &mut FindingStateV1,
    actor: &ActorRef,
    command: &FindingCommandV1,
    resolution_readiness: Option<&FindingAttemptReadinessV1>,
) -> Result<FindingRecordV1, FindingErrorV1> {
    let finding_id = command_finding_id(command);
    let mut record = match command {
        FindingCommandV1::Record { draft, origin_role } => {
            classify_record_facts(engine, observed_attempts, actor, draft, *origin_role)?
        }
        _ => state.records.get(finding_id).cloned().ok_or_else(|| {
            local(
                FindingErrorCodeV1::UnknownFinding,
                FindingObjectKeyV1::Finding {
                    finding_id: Some(finding_id.clone()),
                },
            )
        })?,
    };
    record = apply_record_command(record, command, resolution_readiness)?;
    state.records.insert(finding_id.clone(), record.clone());
    Ok(record)
}

/// One record transition for Full and Current. Callers supply a policy-checked
/// predecessor/classification; this function grants no command authority.
pub(super) fn apply_record_command(
    mut record: FindingRecordV1,
    command: &FindingCommandV1,
    resolution_readiness: Option<&FindingAttemptReadinessV1>,
) -> Result<FindingRecordV1, FindingErrorV1> {
    let finding_id = command_finding_id(command);
    if record.finding_id() != finding_id {
        return Err(FindingErrorV1::upstream());
    }
    match command {
        FindingCommandV1::Record { .. } => {}
        FindingCommandV1::Disposition { decision, .. } => match decision {
            FindingDispositionDraftV1::Defer { note } => {
                if record.severity == FindingSeverity::Blocking {
                    return Err(illegal(finding_id));
                }
                reducer::transition(&mut record, FindingState::Deferred)?;
                record.disposition_note = Some(note.clone());
            }
            FindingDispositionDraftV1::Promote { note, plan_ref } => {
                if record.severity == FindingSeverity::Blocking {
                    return Err(illegal(finding_id));
                }
                reducer::transition(&mut record, FindingState::Promoted)?;
                record.disposition_note = Some(note.clone());
                record.promotion_plan_ref = Some(plan_ref.clone());
            }
            FindingDispositionDraftV1::Invalidate { note } => {
                reducer::transition(&mut record, FindingState::Invalidated)?;
                record.disposition_note = Some(note.clone());
            }
        },
        FindingCommandV1::Reopen { note, .. } => {
            reducer::transition(&mut record, FindingState::Open)?;
            record.disposition_note = Some(note.clone());
        }
        FindingCommandV1::LinkCorrective { target, .. } => match target {
            FindingCorrectiveTargetV1::WorkPackageSpec {
                approved_work_package_spec_ref,
            } => {
                record.corrective_work_package_spec_ref =
                    Some(approved_work_package_spec_ref.clone());
                record.corrective_plan_ref = None;
            }
            FindingCorrectiveTargetV1::Plan { approved_plan_ref } => {
                record.corrective_plan_ref = Some(approved_plan_ref.clone());
                record.corrective_work_package_spec_ref = None;
            }
        },
        FindingCommandV1::Resolve { proof, .. } => {
            reducer::transition(&mut record, FindingState::Resolved)?;
            match proof {
                FindingResolutionProofV1::AcceptedAttempt { attempt_id } => {
                    let readiness = resolution_readiness.ok_or_else(|| {
                        local(
                            FindingErrorCodeV1::ResolutionNotAccepted,
                            FindingObjectKeyV1::Attempt {
                                attempt_id: Some(attempt_id.clone()),
                            },
                        )
                    })?;
                    record.resolution_attempt_id = Some(attempt_id.clone());
                    record.resolution_readiness_root = Some(readiness.readiness_root().clone());
                }
                FindingResolutionProofV1::ApprovedPlan { plan_ref } => {
                    record.corrective_plan_ref = Some(plan_ref.clone());
                    record.resolution_attempt_id = None;
                    record.resolution_readiness_root = None;
                }
            }
        }
    }
    record.record_root = roots::record_root(&record)?;
    Ok(record)
}

pub(super) fn validate_attempt_project(
    engine: &Engine,
    state: &AttemptStateV1,
) -> Result<(), FindingErrorV1> {
    if engine
        .current
        .input
        .project
        .as_ref()
        .map(|project| &project.id)
        != Some(state.project_id())
    {
        return Err(FindingErrorV1::upstream());
    }
    Ok(())
}
pub(super) fn validate_work_package_project(
    engine: &Engine,
    state: &WorkPackageSpecStateV1,
) -> Result<(), FindingErrorV1> {
    if engine
        .current
        .input
        .project
        .as_ref()
        .map(|project| &project.id)
        != Some(state.project_id())
    {
        return Err(FindingErrorV1::upstream());
    }
    Ok(())
}
pub(super) fn classification_acceptance(
    engine: &Engine,
    draft: &FindingRecordDraftV1,
) -> Result<Vec<keelume_model::AcceptanceId>, FindingErrorV1> {
    let work_package_spec =
        validate_current(engine, &draft.plan_ref, &draft.work_package_spec_ref)?;
    let mut acceptance_ids = draft.acceptance_ids.clone();
    let original = acceptance_ids.clone();
    acceptance_ids.sort();
    acceptance_ids.dedup();
    let known = work_package_spec
        .acceptance
        .iter()
        .map(|criterion| &criterion.id)
        .collect::<BTreeSet<_>>();
    if acceptance_ids != original
        || (draft.category == FindingCategory::CurrentAcBlocker) != !acceptance_ids.is_empty()
        || acceptance_ids.iter().any(|id| !known.contains(id))
    {
        return Err(local(
            FindingErrorCodeV1::CategoryBasisMismatch,
            FindingObjectKeyV1::Finding {
                finding_id: Some(draft.finding_id.clone()),
            },
        ));
    }
    Ok(acceptance_ids)
}
