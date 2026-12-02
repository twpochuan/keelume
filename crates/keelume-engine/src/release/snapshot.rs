//! Pure complete Release matrix and its inseparable actor exclusions.
//! Caller observations are checked for composition, not certified as fresh I/O.
use super::policy::*;
use super::replay::{last_digest, last_sequence, require_same_authority_head, validate_headers};
use super::{ReleaseErrorCodeV1, ReleaseErrorV1, ReleaseSnapshotV1, ReleaseStatsV1, roots, wire};
use crate::attempt::replay::{AttemptReplayV1, AttemptSnapshot};
use crate::evidence::EvidenceCompiler;
use crate::finding::{
    FindingEvaluationV1, FindingWorkPackageBlockerV1, FindingWorkPackageCompatibilityV1,
};
use crate::{
    ActiveSelection, AttemptStateV1, CompilationInput, Compiler, EvidenceStateV1,
    PlanTransitionProjectionV1,
};
use keelume_model::{
    ActorId, PlanRevision, ProjectId, Sha256Digest, WorkPackageId, WorkPackageSpecRevision,
    event::StoredEvent,
};
use std::collections::{BTreeMap, BTreeSet};

/// No constructor accepts a caller-authored snapshot or actor sets.
pub struct ReleaseSnapshotContextV1 {
    pub(super) snapshot: ReleaseSnapshotV1,
    pub(super) implementer_sessions: BTreeSet<ActorId>,
    pub(super) pass_reviewer_sessions: BTreeSet<ActorId>,
    review_participants: Vec<keelume_model::ParticipantV3>,
    finding_state_root: Sha256Digest,
    removed_work_package_blockers: Vec<FindingWorkPackageBlockerV1>,
}
impl ReleaseSnapshotContextV1 {
    pub fn snapshot(&self) -> &ReleaseSnapshotV1 {
        &self.snapshot
    }
    pub fn into_snapshot(self) -> ReleaseSnapshotV1 {
        self.snapshot
    }
    /// Pending Findings are transient context, never serialized snapshot rows.
    pub fn finding_state_root(&self) -> &Sha256Digest {
        &self.finding_state_root
    }
    pub fn removed_work_package_blockers(&self) -> &[FindingWorkPackageBlockerV1] {
        &self.removed_work_package_blockers
    }
    pub fn ready_for_reconciliation(&self) -> bool {
        self.snapshot.ready_for_reconciliation && self.removed_work_package_blockers.is_empty()
    }
    fn review_basis(&self) -> Result<crate::identity::ParticipantBasisV3, ReleaseErrorV1> {
        let actor = self
            .review_participants
            .iter()
            .find(|row| row.executor.is_some())
            .ok_or_else(|| ReleaseErrorV1::store(ReleaseErrorCodeV1::ReviewerNotFresh))?;
        crate::identity::ParticipantBasisV3::extend(
            None,
            self.snapshot.release_basis_root.clone(),
            &actor.actor,
            self.review_participants.clone(),
        )
        .map_err(|_| ReleaseErrorV1::canonicalization())
    }
    pub fn review_statement(
        &self,
        review: &super::ReleaseReviewConfirmationV1,
        transmitter: &keelume_model::ActorRef,
    ) -> Result<serde_json::Value, ReleaseErrorV1> {
        // A new proposal observes this cut. An already authored report instead
        // retains its original observation under the same semantic basis.
        if review.observed_snapshot_root != self.snapshot.snapshot_root {
            return Err(actor_error(
                ReleaseErrorCodeV1::ReviewConfirmationMismatch,
                &review.actor,
            ));
        }
        self.review_source_statement(review, transmitter)
    }
    /// Expected content for an existing report, not proof of its source or
    /// historical observation. Application must verify the original report;
    /// confirmation then checks its identity against this complete basis.
    pub fn review_source_statement(
        &self,
        review: &super::ReleaseReviewConfirmationV1,
        transmitter: &keelume_model::ActorRef,
    ) -> Result<serde_json::Value, ReleaseErrorV1> {
        if review.schema_version != 3
            || review.review_origin.is_some()
            || review.release_basis_root != self.snapshot.release_basis_root
        {
            return Err(actor_error(
                ReleaseErrorCodeV1::ReviewConfirmationMismatch,
                &review.actor,
            ));
        }
        if !self.ready_for_reconciliation() {
            return Err(release_incomplete(&self.snapshot));
        }
        let basis = self.review_basis()?;
        Ok(
            serde_json::json!({"schema_version":3,"owner_kind":"release",
            "reviewer":review.actor,"transmitter":transmitter,
            "candidate_root":review.observed_snapshot_root,"participant_basis_root":basis.root(),
            "disposition_digest":release_disposition(review)?,"review_coverage_root":null,"packet_index":null}),
        )
    }
    /// Observed identity comes from Application source admission, never a public
    /// trusted-facts input. Both read-only confirmation and reconcile use this.
    pub fn confirm_review(
        &self,
        mut review: super::ReleaseReviewConfirmationV1,
        identity: crate::identity::ReviewIdentityV3,
    ) -> Result<super::ReleaseReviewConfirmationV1, ReleaseErrorV1> {
        self.review_source_statement(&review, identity.transmitter())?;
        review.review_origin = Some(super::ReleaseReviewOriginV3 {
            schema_version: 3,
            identity,
            participants: self.review_basis()?,
        });
        self.validate_review(&review)?;
        Ok(review)
    }
    pub(super) fn validate_review(
        &self,
        review: &super::ReleaseReviewConfirmationV1,
    ) -> Result<Sha256Digest, ReleaseErrorV1> {
        validate_modern_review(review, &self.snapshot, &self.review_basis()?)
    }
}
pub struct ReleaseSnapshotPreparationV1<'a> {
    project_id: ProjectId,
    head: &'a [StoredEvent],
    projection: &'a PlanTransitionProjectionV1,
    finding_evaluation: &'a FindingEvaluationV1,
    plan: PlanRevision,
    work_package_specs: BTreeMap<(WorkPackageId, u64), WorkPackageSpecRevision>,
    topological_work_packages: Vec<WorkPackageId>,
    active_root: Sha256Digest,
    stats: ReleaseStatsV1,
}
pub struct PreparedReleaseSnapshotV1<'a> {
    head: &'a [StoredEvent],
    projection: &'a PlanTransitionProjectionV1,
    finding_evaluation: &'a FindingEvaluationV1,
    attempts: &'a AttemptStateV1,
    evidence: &'a EvidenceStateV1,
    context: ReleaseSnapshotContextV1,
}

/// The Current matrix has qualified complete owner inventories, but referenced
/// Evidence must still be hydrated from its exact events before it can escape.
/// Application remains responsible for actual final Store/Git freshness.
pub struct PreparedCurrentReleaseSnapshotV1<'a> {
    context: ReleaseSnapshotContextV1,
    evidence: &'a crate::evidence::EvidenceCurrentV1,
    sequences: Vec<u64>,
}

/// Two sealed producer forms, one matrix policy. Neither variant accepts a
/// caller-authored projection or loses the same-cut Finding evaluation.
#[derive(Clone, Copy)]
pub enum ReleaseEffectiveReadV1<'a> {
    Admitted(&'a crate::plan_transition::evaluation::PlanTransitionCurrentEvaluationV1),
    Refreshed(&'a crate::plan_transition::evaluation::PlanTransitionRefreshedReadV1),
}

struct EffectiveProjectionParts<'a> {
    project: &'a ProjectId,
    target: &'a keelume_model::PlanRef,
    root: &'a Sha256Digest,
    active_root: &'a Sha256Digest,
    sequence: u64,
    digest: &'a Option<Sha256Digest>,
    finding_root: &'a Sha256Digest,
    attempt_root: &'a Sha256Digest,
    rows: &'a [crate::plan_transition::EffectiveWorkPackageRowV1],
}
impl<'a> ReleaseEffectiveReadV1<'a> {
    fn projection(self) -> EffectiveProjectionParts<'a> {
        // Only representation differs; composition/eligibility rules below are
        // shared. No Current value is inflated into historical Full state.
        match self {
            Self::Admitted(value) => {
                let p = value.projection();
                EffectiveProjectionParts {
                    project: p.project_id(),
                    target: p.target_plan_ref(),
                    root: p.projection_root(),
                    active_root: p.target_active_root(),
                    sequence: *p.snapshot_last_sequence(),
                    digest: p.snapshot_last_event_digest(),
                    finding_root: p.finding_state_root(),
                    attempt_root: p.attempt_state_root(),
                    rows: p.rows(),
                }
            }
            Self::Refreshed(value) => {
                let p = value.projection();
                EffectiveProjectionParts {
                    project: p.project_id(),
                    target: p.target_plan_ref(),
                    root: p.projection_root(),
                    active_root: p.target_active_root(),
                    sequence: *p.snapshot_last_sequence(),
                    digest: p.snapshot_last_event_digest(),
                    finding_root: p.finding_state_root(),
                    attempt_root: p.attempt_state_root(),
                    rows: p.rows(),
                }
            }
        }
    }
    pub fn project_id(self) -> &'a ProjectId {
        self.projection().project
    }
    pub fn source(self) -> &'a crate::planning::draft::PlanningSourceCut {
        self.finding().source()
    }
    pub fn rows(self) -> &'a [crate::plan_transition::EffectiveWorkPackageRowV1] {
        self.projection().rows
    }
    fn finding(self) -> &'a crate::finding::FindingHeadEvaluationV1 {
        match self {
            Self::Admitted(value) => value.finding_evaluation(),
            Self::Refreshed(value) => value.finding_evaluation(),
        }
    }
}

impl<'a> PreparedCurrentReleaseSnapshotV1<'a> {
    pub fn prepare(
        evaluated: &crate::plan_transition::evaluation::PlanTransitionCurrentEvaluationV1,
        attempts: &crate::attempt::replay::AttemptRawReadBasis,
        selected_attempts: &[crate::attempt::replay::AttemptCurrentBasis],
        evidence: &'a crate::evidence::EvidenceCurrentV1,
    ) -> Result<Self, ReleaseErrorV1> {
        Self::prepare_read(
            ReleaseEffectiveReadV1::Admitted(evaluated),
            attempts,
            selected_attempts,
            evidence,
        )
    }

    pub fn prepare_read(
        evaluated: ReleaseEffectiveReadV1<'_>,
        attempts: &crate::attempt::replay::AttemptRawReadBasis,
        selected_attempts: &[crate::attempt::replay::AttemptCurrentBasis],
        evidence: &'a crate::evidence::EvidenceCurrentV1,
    ) -> Result<Self, ReleaseErrorV1> {
        let projection = evaluated.projection();
        let finding = evaluated.finding();
        let project = projection.project;
        let cut = finding.source();
        if finding.project_id() != project
            || finding.current_plan_ref() != projection.target
            || finding.finding_state_root() != projection.finding_root
            || cut.sequence != projection.sequence
            || &cut.event_digest != projection.digest
            || attempts.project_id() != project
            || attempts.source().sequence != cut.sequence
            || attempts.source().event_digest != cut.event_digest
            || attempts.state_root() != projection.attempt_root
            || evidence.source().sequence != cut.sequence
            || evidence.source().event_digest != cut.event_digest
            || evidence.project_id() != project
        {
            return Err(upstream_store());
        }
        let mut records = BTreeMap::new();
        for basis in selected_attempts {
            if basis.project_id() != project
                || basis.source() != attempts.source()
                || basis.state_root() != attempts.state_root()
                || records
                    .insert(basis.record().attempt().id.clone(), basis.record())
                    .is_some()
            {
                return Err(upstream_store());
            }
        }
        let expected = projection
            .rows
            .iter()
            .filter_map(|row| {
                row.accepted()
                    .as_ref()
                    .map(|accepted| accepted.attempt_id().clone())
            })
            .collect::<BTreeSet<_>>();
        if records.keys().cloned().collect::<BTreeSet<_>>() != expected {
            return Err(upstream_store());
        }
        // A missing foreign/unselected dependency must fail before selection.
        if evidence
            .records()
            .records()
            .any(|(_, row)| row.project_id() != project)
        {
            return Err(upstream_store());
        }
        let (plan, specifications, topological_work_packages, active_root) = match evaluated {
            ReleaseEffectiveReadV1::Admitted(value) => {
                let compiled = value.engine().compiled();
                (
                    find_plan(&compiled.input, projection.target)?,
                    selected_specs(&compiled.input, &compiled.input.selection)?,
                    compiled.topological_work_packages.as_slice(),
                    &compiled.active_root,
                )
            }
            ReleaseEffectiveReadV1::Refreshed(value) => {
                let compiled = value.compilation();
                (
                    compiled.plan().ok_or_else(upstream_store)?,
                    compiled
                        .work_package_specs()
                        .iter()
                        .map(|spec| {
                            (
                                (spec.work_package_id.clone(), spec.revision.get()),
                                spec.clone(),
                            )
                        })
                        .collect(),
                    compiled.topological_work_packages(),
                    compiled.active_root(),
                )
            }
        };
        if active_root != projection.active_root
            || plan.id != projection.target.plan_id
            || plan.revision != projection.target.revision
        {
            return Err(upstream_store());
        }
        let mut stats = ReleaseStatsV1::default();
        ReleaseStatsV1::increment(&mut stats.plan_transition_evaluations)?;
        ReleaseStatsV1::increment(&mut stats.compiler_loads)?;
        ReleaseStatsV1::increment(&mut stats.attempt_snapshot_loads)?;
        ReleaseStatsV1::increment(&mut stats.evidence_loads)?;
        let index = index_evidence(
            evidence
                .records()
                .records()
                .map(|(_, row)| EvidenceFacts::from_summary(row)),
            &mut stats,
        )?;
        let context = ReleaseMatrixInputs {
            project_id: project,
            target_plan: projection.target,
            projection_root: projection.root,
            rows: projection.rows,
            plan,
            work_package_specs: &specifications,
            topological_work_packages,
            active_root,
            sequence: cut.sequence,
            event_digest: cut.event_digest.clone(),
            finding_root: finding.finding_state_root(),
            blockers: finding
                .decisions()
                .work_package_blockers()
                .values()
                .collect(),
        }
        .build(
            &records,
            &index,
            attempts.state_root(),
            evidence.records().state_root(),
            stats,
        )?;
        let proof_roots = context
            .snapshot
            .capability_rows
            .iter()
            .flat_map(|row| &row.verification_rows)
            .filter_map(|row| row.evidence_record_root.as_ref())
            .collect::<BTreeSet<_>>();
        let sequences = evidence
            .records()
            .records()
            .filter(|(_, row)| proof_roots.contains(row.record_root()))
            .map(|(sequence, _)| sequence)
            .collect();
        Ok(Self {
            context,
            evidence,
            sequences,
        })
    }

    pub fn evidence_sequences(&self) -> &[u64] {
        &self.sequences
    }

    pub fn complete(
        mut self,
        events: &[StoredEvent],
    ) -> Result<ReleaseSnapshotContextV1, ReleaseErrorV1> {
        if events.len() != self.sequences.len() {
            return Err(upstream_store());
        }
        for (event, sequence) in events.iter().zip(&self.sequences) {
            if event.sequence != *sequence {
                return Err(upstream_store());
            }
            self.evidence.hydrate(event).map_err(map_evidence_error)?;
        }
        self.context.snapshot.stats.finish()?;
        self.context.snapshot.snapshot_root = roots::snapshot(&self.context.snapshot)?;
        Ok(self.context)
    }
}
impl<'a> ReleaseSnapshotPreparationV1<'a> {
    /// Borrow an already checked complete effective Engine. The full declaration
    /// source, exact selection, root and work_package set are checked again; a compact
    /// current compilation or caller-authored projection is not sufficient.
    pub fn prepare_checked(
        project_id: &ProjectId,
        head: &'a [StoredEvent],
        planning_project: &ProjectId,
        projection: &'a PlanTransitionProjectionV1,
        engine: &crate::Engine,
        finding_evaluation: &'a FindingEvaluationV1,
    ) -> Result<Self, ReleaseErrorV1> {
        Self::validate_planning_project(project_id, planning_project)?;
        Self::validate_projection_project(project_id, projection)?;
        let compiled = engine.compiled();
        crate::plan_transition::evaluation::validate_compilation_source(&compiled.input, head)
            .map_err(|_| upstream_store())?;
        let selection = ActiveSelection {
            selected_plan: Some(projection.target_plan_ref().clone()),
            work_package_specs: projection
                .rows()
                .iter()
                .filter_map(|row| {
                    row.work_package_spec()
                        .as_ref()
                        .map(|proof| proof.work_package_spec_ref().clone())
                })
                .collect(),
        };
        if compiled.input.selection != selection
            || &compiled.active_root != projection.target_active_root()
            || compiled.input.project.as_ref().map(|project| &project.id) != Some(project_id)
        {
            return Err(upstream_plan(projection.target_plan_ref().clone()));
        }
        require_work_package_sets(projection, &compiled.topological_work_packages)?;
        let plan = find_plan(&compiled.input, projection.target_plan_ref())?.clone();
        let work_package_specs = selected_specs(&compiled.input, &selection)?;
        let mut stats = ReleaseStatsV1::default();
        count_replay(head, &mut stats)?;
        // Logical producer uses, not claims of additional acquisition/compilation.
        ReleaseStatsV1::increment(&mut stats.plan_transition_evaluations)?;
        ReleaseStatsV1::increment(&mut stats.compiler_loads)?;
        Ok(Self {
            project_id: project_id.clone(),
            head,
            projection,
            finding_evaluation,
            plan,
            work_package_specs,
            topological_work_packages: compiled.topological_work_packages.clone(),
            active_root: compiled.active_root.clone(),
            stats,
        })
    }
    /// Rejection-only acquisition gates; prepare() repeats project validation.
    pub fn validate_planning_project(
        project_id: &ProjectId,
        planning_project: &ProjectId,
    ) -> Result<(), ReleaseErrorV1> {
        if project_id != planning_project {
            return Err(ReleaseErrorV1::workspace(
                ReleaseErrorCodeV1::WorkspaceMismatch,
            ));
        }
        Ok(())
    }
    pub fn validate_projection_project(
        project_id: &ProjectId,
        projection: &PlanTransitionProjectionV1,
    ) -> Result<(), ReleaseErrorV1> {
        Self::validate_planning_project(project_id, projection.project_id())
    }
    pub fn prepare(
        project_id: &ProjectId,
        head: &'a [StoredEvent],
        planning_project: &ProjectId,
        projection: &'a PlanTransitionProjectionV1,
        mut compilation_input: CompilationInput,
        finding_evaluation: &'a FindingEvaluationV1,
    ) -> Result<Self, ReleaseErrorV1> {
        Self::validate_planning_project(project_id, planning_project)?;
        Self::validate_projection_project(project_id, projection)?;
        let mut stats = ReleaseStatsV1::default();
        count_replay(head, &mut stats)?;
        ReleaseStatsV1::increment(&mut stats.plan_transition_evaluations)?;
        let selected_work_package_specs = projection
            .rows()
            .iter()
            .filter_map(|row| {
                row.work_package_spec()
                    .as_ref()
                    .map(|proof| proof.work_package_spec_ref().clone())
            })
            .collect::<Vec<_>>();
        let selection = ActiveSelection {
            selected_plan: Some(projection.target_plan_ref().clone()),
            work_package_specs: selected_work_package_specs,
        };
        ReleaseStatsV1::increment(&mut stats.compiler_loads)?;
        let plan = find_plan(&compilation_input, projection.target_plan_ref())?.clone();
        let work_package_specs = selected_specs(&compilation_input, &selection)?;
        compilation_input.selection = selection;
        let compiled = Compiler::compile(compilation_input).map_err(|_| upstream_store())?;
        if &compiled.active_root != projection.target_active_root() {
            return Err(upstream_plan(projection.target_plan_ref().clone()));
        }
        require_work_package_sets(&projection, &compiled.topological_work_packages)?;

        Ok(Self {
            project_id: project_id.clone(),
            head,
            projection,
            finding_evaluation,
            plan,
            work_package_specs,
            topological_work_packages: compiled.topological_work_packages,
            active_root: compiled.active_root,
            stats,
        })
    }
    /// At the original post-Attempt/pre-Evidence read point.
    pub fn validate_attempts(&self, attempts: &AttemptStateV1) -> Result<(), ReleaseErrorV1> {
        if attempts.project_id() != &self.project_id
            || attempts.state_root() != self.projection.attempt_state_root()
        {
            return Err(upstream_store());
        }
        Ok(())
    }
    pub fn prepare_rows(
        self,
        attempts: &'a AttemptStateV1,
        evidence: &'a EvidenceStateV1,
    ) -> Result<PreparedReleaseSnapshotV1<'a>, ReleaseErrorV1> {
        self.validate_attempts(attempts)?;
        // Evidence's current replay checks artifacts/read sets, while its
        // service separately rejects every foreign-project manifest. Retain
        // that gate before rows can ignore unrelated/incompatible records.
        validate_evidence_project(&self.project_id, evidence)?;
        let mut stats = self.stats.clone();
        ReleaseStatsV1::increment(&mut stats.attempt_snapshot_loads)?;
        ReleaseStatsV1::increment(&mut stats.evidence_loads)?;
        let evidence_index = index_evidence(
            evidence.records().iter().map(EvidenceFacts::from_record),
            &mut stats,
        )?;
        let records = self
            .projection
            .rows()
            .iter()
            .filter_map(|row| row.accepted().as_ref())
            .filter_map(|accepted| attempts.record(accepted.attempt_id()))
            .map(|record| (record.attempt().id.clone(), record))
            .collect();
        let context = ReleaseMatrixInputs {
            project_id: &self.project_id,
            target_plan: self.projection.target_plan_ref(),
            projection_root: self.projection.projection_root(),
            rows: self.projection.rows(),
            plan: &self.plan,
            work_package_specs: &self.work_package_specs,
            topological_work_packages: &self.topological_work_packages,
            active_root: &self.active_root,
            sequence: last_sequence(self.head),
            event_digest: last_digest(self.head),
            finding_root: self.finding_evaluation.finding_state_root(),
            blockers: self
                .finding_evaluation
                .work_package_blockers()
                .values()
                .collect(),
        }
        .build(
            &records,
            &evidence_index,
            attempts.state_root(),
            evidence.state_root(),
            stats,
        )?;
        Ok(PreparedReleaseSnapshotV1 {
            head: self.head,
            projection: self.projection,
            finding_evaluation: self.finding_evaluation,
            attempts,
            evidence,
            context,
        })
    }
}

/// One matrix/actor/obligation producer; acquisition-specific seals are checked
/// before this private input is constructed. It cannot publish caller matrices.
struct ReleaseMatrixInputs<'a> {
    project_id: &'a ProjectId,
    target_plan: &'a keelume_model::PlanRef,
    projection_root: &'a Sha256Digest,
    rows: &'a [crate::plan_transition::EffectiveWorkPackageRowV1],
    plan: &'a PlanRevision,
    work_package_specs: &'a BTreeMap<(WorkPackageId, u64), WorkPackageSpecRevision>,
    topological_work_packages: &'a [WorkPackageId],
    active_root: &'a Sha256Digest,
    sequence: u64,
    event_digest: Option<Sha256Digest>,
    finding_root: &'a Sha256Digest,
    blockers: Vec<&'a FindingWorkPackageBlockerV1>,
}
impl ReleaseMatrixInputs<'_> {
    fn build(
        self,
        attempts: &BTreeMap<keelume_model::AttemptId, &crate::attempt::AttemptRecordV1>,
        evidence_index: &EvidenceIndex<'_>,
        attempt_root: &Sha256Digest,
        evidence_root: &Sha256Digest,
        mut stats: ReleaseStatsV1,
    ) -> Result<ReleaseSnapshotContextV1, ReleaseErrorV1> {
        let mut capability_rows = Vec::new();
        let mut implementer_sessions = BTreeSet::new();
        let mut pass_reviewer_sessions = BTreeSet::new();
        let mut review_participants = Vec::new();
        for work_package_id in self.topological_work_packages {
            ReleaseStatsV1::increment(&mut stats.work_package_rows_visited)?;
            let row = self
                .rows
                .iter()
                .find(|row| row.work_package_id() == work_package_id)
                .ok_or_else(|| upstream_work_package(work_package_id.clone()))?;
            let work_package_spec = row.work_package_spec().as_ref().and_then(|proof| {
                self.work_package_specs
                    .get(&spec_key(proof.work_package_spec_ref()))
            });
            let (capability, actors) = build_capability(
                row,
                work_package_spec,
                row.accepted()
                    .as_ref()
                    .and_then(|accepted| attempts.get(accepted.attempt_id()).copied()),
                evidence_index,
                self.project_id,
                &mut stats,
            )?;
            if let Some(actors) = actors {
                review_participants.extend(actors.participants);
                implementer_sessions.insert(actors.implementer.session_id);
                pass_reviewer_sessions.insert(actors.pass_reviewer.session_id);
            }
            capability_rows.push(capability);
        }
        capability_rows.sort_by(|left, right| left.work_package_id.cmp(&right.work_package_id));

        let capabilities = capability_rows
            .iter()
            .map(|row| (row.work_package_id.clone(), row))
            .collect::<BTreeMap<_, _>>();
        let mut requirement_rows = Vec::new();
        for requirement in &self.plan.requirements {
            ReleaseStatsV1::increment(&mut stats.requirements_visited)?;
            let capability = capabilities
                .get(&requirement.owner_work_package_id)
                .copied()
                .ok_or_else(|| upstream_work_package(requirement.owner_work_package_id.clone()))?;
            let work_package_spec = self
                .work_package_specs
                .values()
                .find(|spec| spec.work_package_id == requirement.owner_work_package_id);
            requirement_rows.push(build_requirement(
                requirement,
                work_package_spec,
                capability,
            )?);
        }
        requirement_rows.sort_by(|left, right| left.requirement_id.cmp(&right.requirement_id));

        let release_basis_root =
            roots::basis(self.active_root, &capability_rows, &requirement_rows)?;
        let ready_for_reconciliation = !requirement_rows.is_empty()
            && !capability_rows.is_empty()
            && capability_rows.iter().all(|row| row.release_eligible)
            && requirement_rows.iter().all(|row| row.release_eligible);

        let snapshot = ReleaseSnapshotV1 {
            schema_version: 1,
            project_id: self.project_id.clone(),
            target_plan_ref: self.target_plan.clone(),
            authority_last_sequence: self.sequence,
            authority_last_event_digest: self.event_digest.clone(),
            target_active_root: self.active_root.clone(),
            effective_projection_root: self.projection_root.clone(),
            evidence_state_root: evidence_root.clone(),
            attempt_state_root: attempt_root.clone(),
            capability_rows,
            requirement_rows,
            release_basis_root,
            ready_for_reconciliation,
            snapshot_root: Sha256Digest::zero(),
            stats,
        };
        // Finding owns applicability. Release only retains already-classified
        // removed-work_package obligations, sorted for a deterministic first denial.
        let mut removed_work_package_blockers = self
            .blockers
            .iter()
            .copied()
            .filter(|blocker| {
                blocker.compatibility() == FindingWorkPackageCompatibilityV1::RemovedWorkPackage
            })
            .cloned()
            .collect::<Vec<_>>();
        removed_work_package_blockers.sort_by(|left, right| {
            left.work_package_id()
                .cmp(right.work_package_id())
                .then_with(|| left.finding_id().cmp(right.finding_id()))
        });
        Ok(ReleaseSnapshotContextV1 {
            snapshot,
            implementer_sessions,
            pass_reviewer_sessions,
            review_participants,
            finding_state_root: self.finding_root.clone(),
            removed_work_package_blockers,
        })
    }
}
impl PreparedReleaseSnapshotV1<'_> {
    /// Call before the original final workspace revalidation. Completion repeats it.
    pub fn validate_tail(&self, tail: &[StoredEvent]) -> Result<(), ReleaseErrorV1> {
        require_same_authority_head(
            last_sequence(tail),
            &last_digest(tail),
            &self.context.snapshot,
        )
    }
    pub fn complete(
        self,
        tail: &[StoredEvent],
    ) -> Result<ReleaseSnapshotContextV1, ReleaseErrorV1> {
        self.validate_completion_source(tail)?;
        let replayed = AttemptReplayV1::replay(self.context.snapshot.project_id.clone(), self.head)
            .map_err(map_attempt_error)?;
        self.finish_completion(tail, replayed.state())
    }
    /// Reuses a checked Attempt producer only for its exact typed event source.
    /// This does not certify Store/Git freshness; the caller must retain its
    /// original final authority/workspace observations before completion.
    pub fn complete_checked(
        self,
        tail: &[StoredEvent],
        attempts: &AttemptSnapshot,
    ) -> Result<ReleaseSnapshotContextV1, ReleaseErrorV1> {
        self.validate_completion_source(tail)?;
        attempts
            .validate_event_source(self.head)
            .map_err(map_attempt_error)?;
        self.finish_completion(tail, attempts.state())
    }
    fn validate_completion_source(&self, tail: &[StoredEvent]) -> Result<(), ReleaseErrorV1> {
        self.validate_tail(tail)?;
        // Source consistency is checked after the original tail/workspace gates,
        // preserving I/O and error precedence while rejecting mixed pure inputs.
        validate_headers(self.head)?;
        validate_headers(tail)?;
        if *self.projection.snapshot_last_sequence() != last_sequence(self.head)
            || self.projection.snapshot_last_event_digest() != &last_digest(self.head)
        {
            return Err(upstream_store());
        }
        Ok(())
    }
    fn finish_completion(
        mut self,
        tail: &[StoredEvent],
        checked_attempts: &AttemptStateV1,
    ) -> Result<ReleaseSnapshotContextV1, ReleaseErrorV1> {
        if checked_attempts.state_root() != self.attempts.state_root() {
            return Err(upstream_store());
        }
        // A decoded ledger is only a same-source comparator. The Evidence input
        // still must come from its complete current producer, never this ledger.
        let ledger = EvidenceCompiler::read_ledger(self.head).map_err(map_evidence_error)?;
        if ledger.records() != self.evidence.records() {
            return Err(upstream_store());
        }
        // Preserve the original tail, workspace, Attempt and Evidence gates.
        // No context escapes until its pending state is bound to the exact
        // target, full typed head and Finding root of this projection.
        self.finding_evaluation
            .validate_event_source(self.head)
            .map_err(|_| upstream_store())?;
        if self.finding_evaluation.project_id() != &self.context.snapshot.project_id
            || self.finding_evaluation.current_plan_ref() != self.projection.target_plan_ref()
            || self.finding_evaluation.finding_state_root() != self.projection.finding_state_root()
        {
            return Err(upstream_store());
        }
        count_replay(tail, &mut self.context.snapshot.stats)?;
        self.context.snapshot.stats.finish()?;
        self.context.snapshot.snapshot_root = roots::snapshot(&self.context.snapshot)?;
        Ok(self.context)
    }
}
fn count_replay(events: &[StoredEvent], stats: &mut ReleaseStatsV1) -> Result<(), ReleaseErrorV1> {
    ReleaseStatsV1::increment(&mut stats.snapshot_replays)?;
    ReleaseStatsV1::add(&mut stats.ledger_events_seen, events.len())?;
    ReleaseStatsV1::add(
        &mut stats.release_events_seen,
        events
            .iter()
            .filter(|event| event.action.as_str() == wire::ACTION)
            .count(),
    )?;
    Ok(())
}
