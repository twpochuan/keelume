//! Pure start quote construction; effective roots enter only from PlanTransition's checked producer.
use super::workspace::AttemptWorksetObservationsV1;
use super::*;
use crate::WorkPackageSpecReadinessV1;
use keelume_model::path::PathRule;
use keelume_model::{ActorRef, AttemptId, PlanRef, RepoRelativePath, Sha256Digest, SourceRef};

impl AttemptStartQuoteV1 {
    /// Compare the direct quote with the requested owner-produced readiness at
    /// the original point before loading the effective-plan observations.
    pub fn validate_direct_readiness(
        &self,
        readiness: &WorkPackageSpecReadinessV1,
    ) -> Result<(), AttemptErrorV1> {
        if self.work_package_spec_readiness_root != *readiness.readiness_root()
            || self.plan_ref != *readiness.plan_ref()
            || self.plan_provenance_root != *readiness.plan_provenance_root()
            || self.allowed_paths != *readiness.allowed_paths()
            || self.workset_policy != *readiness.workset_policy()
        {
            return Err(work_package_not_current(readiness.work_package_spec_ref()));
        }
        Ok(())
    }

    /// Effective provenance may be carried; its selected WorkPackageSpec and path
    /// scope must still match the caller's requested approved readiness.
    pub fn validate_effective_readiness(
        &self,
        readiness: &WorkPackageSpecReadinessV1,
    ) -> Result<(), AttemptErrorV1> {
        if self.work_package_spec_ref != *readiness.work_package_spec_ref()
            || self.allowed_paths != *readiness.allowed_paths()
            || self.workset_policy != *readiness.workset_policy()
        {
            return Err(work_package_not_current(readiness.work_package_spec_ref()));
        }
        Ok(())
    }
}

pub(crate) struct PreparedStartQuote {
    pub(crate) quote: AttemptStartQuoteV1,
    pub(crate) workspace_receipt: AttemptWorkspaceReceiptV1,
    pub(crate) baseline_inventory: AttemptBaselineInventoryV1,
    pub(crate) continuation: Option<AttemptContinuationBasisV1>,
}

/// Acquisition plan derived only from the checked owner, not caller-supplied
/// roots/baselines. It is neither a Start authorization nor a lease.
#[derive(Clone, Debug)]
pub struct AttemptContinuationBasisV1 {
    reference: AttemptContinuationV1,
    base_commit: keelume_model::GitCommitId,
    baseline: AttemptBaselineInventoryV1,
    participants: crate::identity::ParticipantBasisV3,
    saved_commits: Vec<keelume_model::GitCommitId>,
}
impl AttemptContinuationBasisV1 {
    pub fn base_commit(&self) -> &keelume_model::GitCommitId {
        &self.base_commit
    }
    pub fn saved_commits(&self) -> &[keelume_model::GitCommitId] {
        &self.saved_commits
    }
    pub fn predecessor(&self) -> &AttemptId {
        &self.reference.attempt_id
    }
    pub fn participant_basis(&self) -> &crate::identity::ParticipantBasisV3 {
        &self.participants
    }
}

/// Raw Git facts for the caller's requested predecessor. Policy re-derives the
/// required commits and range from its owner; this cannot replace that history.
#[derive(Clone, Debug)]
pub struct AttemptContinuationFactsV1 {
    pub continue_from: AttemptId,
    pub saved_commits: Vec<(
        keelume_model::GitCommitId,
        super::workspace::AttemptAncestryObservationV1,
    )>,
    pub cumulative_changed_paths: Vec<RepoRelativePath>,
    pub paths: Vec<super::workspace::AttemptPathObservationV1>,
}

pub(super) fn continuation_error(id: &AttemptId, required: bool) -> AttemptErrorV1 {
    AttemptErrorV1::local(
        if required {
            AttemptErrorCodeV1::ContinuationRequired
        } else {
            AttemptErrorCodeV1::ContinuationMismatch
        },
        Some(AttemptObjectKeyV1::Attempt(Some(id.clone()))),
    )
}

/// Sole predecessor selection rule, also used by replay and indexed Exact.
pub(super) fn select_predecessor<'a>(
    project: &keelume_model::ProjectId,
    work_package: &keelume_model::WorkPackageId,
    actor: &ActorRef,
    policy: Option<&keelume_model::WorksetPolicyV1>,
    requested: Option<&AttemptId>,
    latest: Option<&'a AttemptRecordV1>,
) -> Result<Option<&'a AttemptRecordV1>, AttemptErrorV1> {
    let enabled = policy.is_some_and(|policy| policy.canonical_projection.is_some());
    if let Some(id) = requested {
        let record = latest
            .filter(|record| {
                enabled
                    && &record.attempt.id == id
                    && &record.attempt.project_id == project
                    && &record.attempt.work_package_spec.work_package_id == work_package
                    && record.attempt.state == keelume_model::AttemptState::Aborted
                    && &record.implementer == actor
                    && record.participant_basis.is_some()
            })
            .ok_or_else(|| continuation_error(id, false))?;
        return Ok(Some(record));
    }
    if enabled
        && let Some(record) = latest
        && record.attempt.state == keelume_model::AttemptState::Aborted
    {
        return Err(continuation_error(&record.attempt.id, true));
    }
    Ok(None)
}

pub fn continuation_basis(
    state: &AttemptStateV1,
    work_package: &keelume_model::WorkPackageId,
    actor: &ActorRef,
    policy: Option<&keelume_model::WorksetPolicyV1>,
    requested: Option<&AttemptId>,
) -> Result<Option<AttemptContinuationBasisV1>, AttemptErrorV1> {
    let Some(record) = select_predecessor(
        &state.project_id,
        work_package,
        actor,
        policy,
        requested,
        state.latest_record(work_package),
    )?
    else {
        return Ok(None);
    };
    let saved_commits = super::workspace::lineage_saved_commits(state, record)?;
    Ok(Some(AttemptContinuationBasisV1 {
        reference: AttemptContinuationV1 {
            schema_version: keelume_model::ModelSchemaVersion::V1,
            attempt_id: record.attempt.id.clone(),
            record_root: record.record_root.clone(),
        },
        base_commit: record.attempt.base_commit.clone(),
        baseline: record.baseline_inventory.clone(),
        participants: record
            .participant_basis
            .clone()
            .expect("selected known basis"),
        saved_commits,
    }))
}

/// Complete sources for the same start policy, never a partial Full state.
#[derive(Clone, Copy)]
pub(crate) enum AttemptStartFacts<'a> {
    Full(&'a AttemptStateV1),
    Current(&'a super::replay::AttemptCurrentInventory),
}
impl AttemptStartFacts<'_> {
    fn continuation(
        &self,
        work_package: &keelume_model::WorkPackageId,
        actor: &ActorRef,
        policy: Option<&keelume_model::WorksetPolicyV1>,
        requested: Option<&AttemptId>,
    ) -> Result<Option<AttemptContinuationBasisV1>, AttemptErrorV1> {
        match self {
            Self::Full(state) => continuation_basis(state, work_package, actor, policy, requested),
            Self::Current(inventory) => {
                if requested.is_some() {
                    return Err(AttemptErrorV1::upstream(
                        "attempt_continuation_full_required",
                    ));
                }
                let latest = if policy.is_some_and(|p| p.canonical_projection.is_some()) {
                    inventory.latest_start_record(work_package)?
                } else {
                    None
                };
                select_predecessor(self.project_id(), work_package, actor, policy, None, latest)?;
                Ok(None)
            }
        }
    }
    fn project_id(&self) -> &keelume_model::ProjectId {
        match self {
            Self::Full(state) => &state.project_id,
            Self::Current(inventory) => inventory.project_id(),
        }
    }
    fn state_root(&self) -> &Sha256Digest {
        match self {
            Self::Full(state) => &state.state_root,
            Self::Current(inventory) => inventory.state_root(),
        }
    }
    pub(super) fn stats(&self) -> AttemptStatsV1 {
        match self {
            Self::Full(state) => state.stats.clone(),
            Self::Current(inventory) => inventory.start_stats(),
        }
    }
    pub(super) fn validate_scope(
        &self,
        receipt: &AttemptWorkspaceReceiptV1,
        paths: &[RepoRelativePath],
        stats: AttemptStatsV1,
    ) -> Result<AttemptStatsV1, AttemptErrorV1> {
        match self {
            Self::Full(state) => validate_scope_records(
                state
                    .current_by_work_package
                    .values()
                    .map(|id| state.records.get(id).ok_or_else(|| reducer::corrupt(id))),
                receipt,
                paths,
                stats,
            ),
            Self::Current(inventory) => validate_scope_records(
                inventory.nonterminal_records().map(Ok),
                receipt,
                paths,
                stats,
            ),
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_effective_start_quote(
    workspace: &keelume_model::workspace::CapsuleWorkspaceFactsV1,
    observations: &AttemptWorksetObservationsV1,
    attempt_state: AttemptStartFacts<'_>,
    actor: ActorRef,
    attempt_id: AttemptId,
    target_plan_ref: PlanRef,
    readiness: &WorkPackageSpecReadinessV1,
    target_plan_provenance_root: Sha256Digest,
    effective_work_package_spec_root: Sha256Digest,
    dependency_readiness_roots: Vec<Sha256Digest>,
    codex_task_source: Option<SourceRef>,
    continuation: Option<&AttemptContinuationFactsV1>,
) -> Result<PreparedStartQuote, AttemptErrorV1> {
    let mut stats = attempt_state.stats();
    for _ in &dependency_readiness_roots {
        stats.dependency_edges_visited = checked_inc(stats.dependency_edges_visited)?;
    }
    prepare_quote(
        workspace,
        observations,
        attempt_state,
        stats,
        actor,
        attempt_id,
        target_plan_ref,
        readiness,
        target_plan_provenance_root,
        effective_work_package_spec_root,
        dependency_readiness_roots,
        codex_task_source,
        continuation,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn prepare_quote(
    workspace: &keelume_model::workspace::CapsuleWorkspaceFactsV1,
    observations: &AttemptWorksetObservationsV1,
    attempt_state: AttemptStartFacts<'_>,
    stats: AttemptStatsV1,
    actor: ActorRef,
    attempt_id: AttemptId,
    target_plan_ref: PlanRef,
    readiness: &WorkPackageSpecReadinessV1,
    target_plan_provenance_root: Sha256Digest,
    effective_work_package_spec_root: Sha256Digest,
    mut dependency_readiness_roots: Vec<Sha256Digest>,
    codex_task_source: Option<SourceRef>,
    continuation_facts: Option<&AttemptContinuationFactsV1>,
) -> Result<PreparedStartQuote, AttemptErrorV1> {
    dependency_readiness_roots.sort();
    dependency_readiness_roots.dedup();
    let continuation = attempt_state.continuation(
        &readiness.work_package_spec_ref().work_package_id,
        &actor,
        readiness.workset_policy().as_ref(),
        continuation_facts.map(|facts| &facts.continue_from),
    )?;
    let workset = observations.workset_with_policy(
        &attempt_id,
        continuation.as_ref().map(|basis| &basis.baseline),
        readiness.workset_policy().as_ref(),
        &workspace.binding,
    )?;
    if !workset.tracked_changes.is_empty() {
        return Err(AttemptErrorV1::local(
            AttemptErrorCodeV1::DirtyStart,
            Some(AttemptObjectKeyV1::Workspace(Some(attempt_id))),
        ));
    }
    if &workspace.binding.project_id != attempt_state.project_id() {
        return Err(AttemptErrorV1::local(
            AttemptErrorCodeV1::ProjectMismatch,
            Some(AttemptObjectKeyV1::Project(Some(
                workspace.binding.project_id.clone(),
            ))),
        ));
    }
    let workspace_receipt = super::workspace::workspace_receipt(workspace, &attempt_id)?;
    let baseline_inventory = match &continuation {
        Some(basis) => basis.baseline.clone(),
        None => super::workspace::baseline(&observations.final_inventory)?,
    };
    let mut allowed_paths = readiness.allowed_paths().clone();
    allowed_paths.sort();
    allowed_paths.dedup();
    let mut stats = attempt_state.validate_scope(&workspace_receipt, &allowed_paths, stats)?;
    if let Some(basis) = &continuation {
        let facts = continuation_facts.expect("basis requires requested predecessor");
        if facts.saved_commits.len() != basis.saved_commits.len()
            || facts.saved_commits.iter().zip(&basis.saved_commits).any(
                |((commit, ancestry), required)| {
                    commit != required
                        || *ancestry != super::workspace::AttemptAncestryObservationV1::Ancestor
                },
            )
        {
            return Err(continuation_error(&facts.continue_from, false));
        }
        super::workspace::require_clean_workset(&workset, &attempt_id)?;
        let proof = observations
            .project_delivery_paths(
                &attempt_id,
                readiness.workset_policy().as_ref(),
                &workspace.binding,
                &basis.base_commit,
                &facts.cumulative_changed_paths,
            )?
            .ok_or_else(|| continuation_error(&facts.continue_from, false))?;
        super::workspace::authorize_scope_paths(
            &attempt_id,
            &allowed_paths,
            &observations.final_inventory,
            &proof.delivery_paths(),
            &facts.paths,
            &mut stats,
        )?;
    }

    let mut quote = AttemptStartQuoteV1 {
        continue_from: continuation.as_ref().map(|basis| basis.reference.clone()),
        actor,
        expected_state_root: attempt_state.state_root().clone(),
        attempt_id,
        project_id: workspace.binding.project_id.clone(),
        plan_ref: target_plan_ref,
        work_package_spec_ref: readiness.work_package_spec_ref().clone(),
        plan_provenance_root: target_plan_provenance_root,
        work_package_spec_readiness_root: effective_work_package_spec_root,
        dependency_readiness_roots,
        workspace_receipt_root: workspace_receipt.root.clone(),
        baseline_inventory_root: baseline_inventory.root.clone(),
        allowed_paths,
        workset_policy: readiness.workset_policy().clone(),
        codex_task_source,
        quote_root: Sha256Digest::zero(),
        stats,
    };
    quote.quote_root = roots::start_quote_root(&quote)?;
    quote.stats.finish()?;
    Ok(PreparedStartQuote {
        quote,
        workspace_receipt,
        baseline_inventory,
        continuation,
    })
}

pub(super) fn visit_active_scope(
    current_id: &AttemptId,
    same_repository: bool,
    current_paths: &[RepoRelativePath],
    candidate_rules: &[PathRule],
    stats: &mut AttemptStatsV1,
    conflict: &mut Option<AttemptId>,
) -> Result<(), AttemptErrorV1> {
    stats.active_attempts_visited = checked_inc(stats.active_attempts_visited)?;
    stats.records_visited = checked_inc(stats.records_visited)?;
    if !same_repository {
        return Ok(());
    }

    let current_rules = current_paths
        .iter()
        .cloned()
        .map(PathRule::Tree)
        .collect::<Vec<_>>();
    let mut overlaps = false;
    for left in candidate_rules {
        for right in &current_rules {
            stats.scope_overlap_comparisons = checked_inc(stats.scope_overlap_comparisons)?;
            overlaps |= left.overlaps(right);
        }
    }
    if overlaps && conflict.as_ref().is_none_or(|known| current_id < known) {
        *conflict = Some(current_id.clone());
    }
    Ok(())
}

pub struct DirectAttemptStartV1 {
    attempt_state: AttemptStateV1,
    planning: crate::PlanningState,
    work_package_specs: crate::WorkPackageSpecStateV1,
    selected: PlanRef,
    actor: ActorRef,
    attempt_id: AttemptId,
    requested_ref: keelume_model::WorkPackageSpecRef,
    codex_task_source: Option<SourceRef>,
    readiness: Option<WorkPackageSpecReadinessV1>,
    dependencies: Vec<keelume_model::WorkPackageId>,
    next_dependency: usize,
    dependency_roots: Vec<Sha256Digest>,
}
impl DirectAttemptStartV1 {
    #[allow(clippy::too_many_arguments)]
    pub fn from_snapshots(
        attempts: super::replay::AttemptReplayV1<'_>,
        planning: &crate::planning::draft::PlanningReplayV1,
        work_package_specs: &crate::WorkPackageSpecStateV1,
        actor: ActorRef,
        attempt_id: AttemptId,
        requested_ref: keelume_model::WorkPackageSpecRef,
        codex_task_source: Option<SourceRef>,
    ) -> Result<Self, AttemptErrorV1> {
        Self::from_loaded(
            attempts.into_state(),
            planning.state().clone(),
            work_package_specs.clone(),
            actor,
            attempt_id,
            requested_ref,
            codex_task_source,
        )
    }
    /// Rejection-only selector before loading WorkPackageSpec at its original read point.
    pub fn selected_plan(planning: &crate::PlanningState) -> Result<PlanRef, AttemptErrorV1> {
        planning.selected_plan().cloned().ok_or_else(|| {
            AttemptErrorV1::local(
                AttemptErrorCodeV1::NoSelectedPlan,
                Some(AttemptObjectKeyV1::Plan(None)),
            )
        })
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) fn from_loaded(
        attempt_state: AttemptStateV1,
        planning: crate::PlanningState,
        work_package_specs: crate::WorkPackageSpecStateV1,
        actor: ActorRef,
        attempt_id: AttemptId,
        requested_ref: keelume_model::WorkPackageSpecRef,
        codex_task_source: Option<SourceRef>,
    ) -> Result<Self, AttemptErrorV1> {
        let selected = Self::selected_plan(&planning)?;
        if work_package_specs.latest_approved(&requested_ref.work_package_id)
            != Some(&requested_ref)
        {
            return Err(work_package_not_current(&requested_ref));
        }
        Ok(Self {
            attempt_state,
            planning,
            work_package_specs,
            selected,
            actor,
            attempt_id,
            requested_ref,
            codex_task_source,
            readiness: None,
            dependencies: Vec::new(),
            next_dependency: 0,
            dependency_roots: Vec::new(),
        })
    }
    pub fn plan_artifact_reference(
        &self,
        readiness: &WorkPackageSpecReadinessV1,
    ) -> Result<&keelume_model::artifact::ArtifactRef, AttemptErrorV1> {
        if self.selected != *readiness.plan_ref() {
            return Err(selected_plan_error(readiness.plan_ref()));
        }
        let record = self
            .planning
            .plans
            .get(&self.selected.plan_id)
            .and_then(|records| {
                records
                    .iter()
                    .find(|record| record.reference == self.selected)
            })
            .ok_or_else(|| selected_plan_error(&self.selected))?;
        if record.state != keelume_model::DeclarationState::Approved {
            return Err(selected_plan_error(&self.selected));
        }
        Ok(&record.artifact)
    }
    pub fn bind_plan(
        &mut self,
        readiness: WorkPackageSpecReadinessV1,
        published: &keelume_model::artifact::PublishedArtifact,
        project: &keelume_model::ProjectId,
    ) -> Result<(), AttemptErrorV1> {
        if self.readiness.is_some() {
            return Err(selected_plan_error(&self.selected));
        }
        let artifact = self.plan_artifact_reference(&readiness)?;
        let keelume_model::declaration::DeclarationPayload::Plan(plan) = &published.payload else {
            return Err(selected_plan_error(&self.selected));
        };
        let record = self
            .planning
            .plans
            .get(&self.selected.plan_id)
            .unwrap()
            .iter()
            .find(|record| record.reference == self.selected)
            .unwrap();
        if plan.id != self.selected.plan_id
            || plan.revision != self.selected.revision
            || plan.state != keelume_model::DeclarationState::Approved
            || &plan.project_id != project
            || &published.reference != artifact
            || published.reference.semantic_digest != record.semantic_digest
            || !plan_contains_work_package(plan, &self.requested_ref.work_package_id)
        {
            return if !plan_contains_work_package(plan, &self.requested_ref.work_package_id) {
                Err(AttemptErrorV1::local(
                    AttemptErrorCodeV1::WorkPackageNotInPlan,
                    Some(AttemptObjectKeyV1::WorkPackageSpec(Some(
                        self.requested_ref.clone(),
                    ))),
                ))
            } else {
                Err(selected_plan_error(&self.selected))
            };
        }
        // Public complete producer binds the checked sources, while the shell still
        // supplies its original workspace Project observation at this read point.
        if &self.attempt_state.project_id != project
            || &self.planning.project_id != project
            || self.work_package_specs.project_id() != project
            || readiness.work_package_spec_ref() != &self.requested_ref
        {
            return Err(work_package_not_current(&self.requested_ref));
        }
        self.validate_readiness_source(&self.requested_ref, &readiness)?;
        let mut upstream = std::collections::BTreeSet::new();
        for edge in &plan.execution_dependencies {
            if edge.downstream_work_package_id == self.requested_ref.work_package_id {
                self.attempt_state.stats.dependency_edges_visited =
                    checked_inc(self.attempt_state.stats.dependency_edges_visited)?;
                upstream.insert(edge.upstream_work_package_id.clone());
            }
        }
        self.dependencies = upstream.into_iter().collect();
        self.readiness = Some(readiness);
        Ok(())
    }
    pub fn next_dependency(
        &self,
    ) -> Result<Option<&keelume_model::WorkPackageSpecRef>, AttemptErrorV1> {
        let Some(work_package_id) = self.dependencies.get(self.next_dependency) else {
            return Ok(None);
        };
        self.work_package_specs
            .latest_approved(work_package_id)
            .map(Some)
            .ok_or_else(|| dependency_error(work_package_id))
    }
    fn validate_readiness_source(
        &self,
        reference: &keelume_model::WorkPackageSpecRef,
        readiness: &WorkPackageSpecReadinessV1,
    ) -> Result<(), AttemptErrorV1> {
        let mismatch = || work_package_not_current(reference);
        let work_package = self
            .work_package_specs
            .records(&reference.work_package_id)
            .iter()
            .find(|record| record.work_package_spec_ref() == reference)
            .ok_or_else(mismatch)?;
        let plan = self
            .planning
            .plans
            .get(&self.selected.plan_id)
            .and_then(|records| {
                records
                    .iter()
                    .find(|record| record.reference == self.selected)
            })
            .ok_or_else(mismatch)?;
        let provenance =
            crate::work_package_spec::approved_plan_provenance_root(&self.planning, &self.selected)
                .map_err(|_| mismatch())?;
        if work_package.state() != keelume_model::DeclarationState::Approved
            || work_package.plan_ref() != &self.selected
            || readiness.work_package_spec_ref() != reference
            || readiness.plan_ref() != &self.selected
            || readiness.approved_record_root() != work_package.record_root()
            || work_package.approval_authorization_root().as_ref()
                != Some(readiness.approval_authorization_root())
            || readiness.work_package_spec_semantic_digest() != work_package.semantic_digest()
            || readiness.plan_semantic_digest() != &plan.semantic_digest
            || readiness.plan_provenance_root() != &provenance
        {
            return Err(mismatch());
        }
        Ok(())
    }
    pub fn append_dependency(
        &mut self,
        readiness: &WorkPackageSpecReadinessV1,
    ) -> Result<(), AttemptErrorV1> {
        let work_package_id = self
            .dependencies
            .get(self.next_dependency)
            .ok_or_else(|| work_package_not_current(&self.requested_ref))?
            .clone();
        if self
            .next_dependency()?
            .is_none_or(|reference| reference != readiness.work_package_spec_ref())
            || readiness.plan_ref() != &self.selected
        {
            return Err(dependency_error(&work_package_id));
        }
        self.validate_readiness_source(readiness.work_package_spec_ref(), readiness)
            .map_err(|_| dependency_error(&work_package_id))?;
        let mut matched = false;
        for record in self.attempt_state.records.values() {
            self.attempt_state.stats.records_visited =
                checked_inc(self.attempt_state.stats.records_visited)?;
            if record.attempt.state == keelume_model::AttemptState::Accepted
                && record.attempt.plan == self.selected
                && record.attempt.work_package_spec == *readiness.work_package_spec_ref()
            {
                let proof =
                    super::replay::readiness_from_record(record, AttemptStatsV1::default())?;
                self.dependency_roots.push(proof.readiness_root);
                matched = true;
            }
        }
        if !matched {
            return Err(dependency_error(&work_package_id));
        }
        self.next_dependency += 1;
        Ok(())
    }
    pub fn finish(
        self,
        workspace: &keelume_model::workspace::CapsuleWorkspaceFactsV1,
        observations: &AttemptWorksetObservationsV1,
    ) -> Result<AttemptStartQuoteV1, AttemptErrorV1> {
        if self.next_dependency != self.dependencies.len() {
            return Err(dependency_error(&self.dependencies[self.next_dependency]));
        }
        let readiness = self
            .readiness
            .ok_or_else(|| work_package_not_current(&self.requested_ref))?;
        prepare_quote(
            workspace,
            observations,
            AttemptStartFacts::Full(&self.attempt_state),
            self.attempt_state.stats.clone(),
            self.actor,
            self.attempt_id,
            self.selected,
            &readiness,
            readiness.plan_provenance_root().clone(),
            readiness.readiness_root().clone(),
            self.dependency_roots,
            self.codex_task_source,
            None,
        )
        .map(|prepared| prepared.quote)
    }
}
fn work_package_not_current(reference: &keelume_model::WorkPackageSpecRef) -> AttemptErrorV1 {
    AttemptErrorV1::local(
        AttemptErrorCodeV1::WorkPackageSpecNotCurrent,
        Some(AttemptObjectKeyV1::WorkPackageSpec(Some(reference.clone()))),
    )
}
fn selected_plan_error(reference: &PlanRef) -> AttemptErrorV1 {
    AttemptErrorV1::local(
        AttemptErrorCodeV1::SelectedPlanMismatch,
        Some(AttemptObjectKeyV1::Plan(Some(reference.clone()))),
    )
}
fn dependency_error(work_package: &keelume_model::WorkPackageId) -> AttemptErrorV1 {
    AttemptErrorV1::local(
        AttemptErrorCodeV1::DependencyNotAccepted,
        Some(AttemptObjectKeyV1::Dependency(Some(work_package.clone()))),
    )
}
fn plan_contains_work_package(
    plan: &keelume_model::PlanRevision,
    work_package_id: &keelume_model::WorkPackageId,
) -> bool {
    plan.milestones
        .iter()
        .any(|milestone| milestone.work_package_ids.contains(work_package_id))
        || plan.selected_frontier.contains(work_package_id)
        || plan
            .requirements
            .iter()
            .any(|requirement| requirement.owner_work_package_id == *work_package_id)
        || plan.execution_dependencies.iter().any(|edge| {
            edge.upstream_work_package_id == *work_package_id
                || edge.downstream_work_package_id == *work_package_id
        })
}

impl AttemptStartConfirmationV1 {
    pub fn create(
        actor: ActorRef,
        quote: &AttemptStartQuoteV1,
        authorization: &AttemptCapsuleAuthorizationV1,
        statement: keelume_model::ValidatedText,
    ) -> Result<Self, AttemptErrorV1> {
        let mut confirmation = AttemptStartConfirmationV1 {
            actor,
            start_quote_root: quote.quote_root.clone(),
            capsule_authorization_root: authorization.authorization_root.clone(),
            statement,
            confirmation_root: Sha256Digest::zero(),
        };
        confirmation.confirmation_root = roots::confirmation_root(&confirmation)?;
        Ok(confirmation)
    }
}
#[allow(dead_code, reason = "crate-private CPBN-010 producer seam")]
pub(crate) fn authorize_capsule_for_quote(
    quote: &AttemptStartQuoteV1,
    capsule_digest: Sha256Digest,
) -> Result<AttemptCapsuleAuthorizationV1, AttemptErrorV1> {
    let mut authorization = AttemptCapsuleAuthorizationV1 {
        start_quote_root: quote.quote_root.clone(),
        capsule_digest,
        authorization_root: Sha256Digest::zero(),
    };
    authorization.authorization_root = roots::capsule_authorization_root(&authorization)?;
    Ok(authorization)
}

fn validate_scope_records<'a>(
    records: impl Iterator<Item = Result<&'a AttemptRecordV1, AttemptErrorV1>>,
    workspace_receipt: &AttemptWorkspaceReceiptV1,
    allowed_paths: &[RepoRelativePath],
    mut stats: AttemptStatsV1,
) -> Result<AttemptStatsV1, AttemptErrorV1> {
    let candidate_rules = allowed_paths
        .iter()
        .cloned()
        .map(PathRule::Tree)
        .collect::<Vec<_>>();
    let mut conflict: Option<AttemptId> = None;
    for current in records {
        let current = current?;
        visit_active_scope(
            &current.attempt.id,
            super::workspace::same_scope_repository(&current.workspace_receipt, workspace_receipt),
            &current.attempt.allowed_paths,
            &candidate_rules,
            &mut stats,
            &mut conflict,
        )?;
    }
    if let Some(conflict) = conflict {
        return Err(AttemptErrorV1::local(
            AttemptErrorCodeV1::PathCollision,
            Some(AttemptObjectKeyV1::Attempt(Some(conflict))),
        ));
    }

    Ok(stats)
}
