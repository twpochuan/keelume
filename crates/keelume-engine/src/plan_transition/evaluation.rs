//! Complete pure effective-plan evaluation over checked owner snapshots.
//! Snapshot observations are supplied by Application, not cross-time capabilities.
use super::*;
use crate::attempt::command::{PreparedAttemptCommandV1, PreparedAttemptEventV1};
use crate::attempt::replay::{AttemptAcceptedSnapshot, AttemptCurrentBasis};
use crate::attempt::workspace::AttemptActionFactsV1;
use crate::attempt::{AttemptAcceptedFact, AttemptSnapshot};
use crate::attempt::{AttemptCommandV1, AttemptErrorCodeV1, AttemptErrorV1, AttemptObjectKeyV1};
use crate::planning::draft::{PlanningReplayV1, PlanningSelectionTimeline, PlanningSnapshot};
use crate::work_package_spec::{WorkPackageSpecApprovalFact, WorkPackageSpecSnapshot};
use crate::{
    ActiveSelection, CapsuleService, ClaimKey, CompilationInput, Engine, ExecutionActorContextV1,
    ExecutionCapsuleV1, ExecutionCommandIntentV1, ExecutionRoleV1, WorkPackageSpecReadinessV1,
};
use keelume_model::event::StoredEvent;
use keelume_model::{
    ActorRef, AttemptId, PlanRef, ProjectId, Sha256Digest, WorkPackageId, WorkPackageSpecRef,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone)]
struct EffectiveEntry {
    work_package_spec: EffectiveWorkPackageSpecProofV1,
    accepted: Option<EffectiveAcceptedCapabilityV1>,
}

type EffectiveMap = BTreeMap<WorkPackageId, EffectiveEntry>;
type PlanKey = (String, u64);
type WorkPackageSpecKey = (String, u64);
type ApprovalIndex = BTreeMap<(PlanKey, WorkPackageId), Vec<WorkPackageSpecApprovalFact>>;
type AcceptedIndex = BTreeMap<(PlanKey, WorkPackageSpecKey), Vec<AttemptAcceptedFact>>;

/// Request-local selection result, before Finding applies its own obligation
/// policy. Source wrappers share this carry/overlay fold without retaining an
/// event ledger or fabricating a complete owner state.
struct EffectiveSelection {
    base_input: CompilationInput,
    engine: Engine,
    target_plan_provenance_root: Sha256Digest,
    history: SelectionHistoryV1,
    target: PlanRef,
    latest: SelectionOccurrenceV1,
    effective: EffectiveMap,
    folds: Vec<PlanTransitionFoldV1>,
    head_overlay_root: Sha256Digest,
    head_approval_roots: Vec<Sha256Digest>,
    head_accepted_roots: Vec<Sha256Digest>,
    last_sequence: u64,
    last_event_digest: Option<Sha256Digest>,
    stats: PlanTransitionStatsV1,
}

pub struct PlanTransitionEvaluationV1 {
    read: PlanTransitionReadEvaluationV1,
    attempts: AttemptSnapshot,
}

/// Effective read policy without a full Attempt record catalog. The complete
/// wrapper retains that catalog for Start, Action, Evidence and Release.
pub struct PlanTransitionReadEvaluationV1 {
    projection: PlanTransitionProjectionV1,
    engine: Engine,
    target_plan_provenance_root: Sha256Digest,
    work_package_specs: WorkPackageSpecSnapshot,
    finding: crate::finding::FindingReplayV1,
    finding_evaluation: crate::finding::FindingEvaluationV1,
}

/// Qualified, request-local Current inputs. Admission failures may select a
/// complete source fallback; after admission, evaluation failures are policy
/// results, not cache misses. This never fabricates a full owner snapshot.
pub struct PreparedPlanTransitionCurrentV1<'a> {
    raw: Engine,
    planning: &'a crate::planning::draft::PlanningPublicationBasis,
    work_packages: &'a crate::work_package_spec::WorkPackageSpecApprovalHistoryV1,
    attempts: &'a crate::attempt::replay::AttemptRawReadBasis,
    head: &'a crate::finding::FindingHeadFactsV1,
    findings: &'a crate::finding::FindingCurrentV1,
    retain_read_basis: bool,
}

/// Request-local facts for one new selection's derived fold publication. The
/// ordinary Planning command is already validated; this is not a Select gate.
pub struct PreparedSelectionFoldV1 {
    input: CompilationInput,
    timeline: PlanningSelectionTimeline,
    approvals: Vec<WorkPackageSpecApprovalFact>,
    accepted: Vec<AttemptAcceptedFact>,
}

impl PreparedSelectionFoldV1 {
    pub fn prepare(
        input: CompilationInput,
        planning: &crate::planning::draft::PlanningPublicationBasis,
        work_packages: &crate::work_package_spec::WorkPackageSpecApprovalHistoryV1,
        attempts: &crate::attempt::replay::AttemptRawReadBasis,
    ) -> Result<Self, PlanTransitionErrorV1> {
        validate_selection_catalog(
            SelectionCatalog::Input(&input),
            planning,
            work_packages,
            attempts,
        )?;
        Ok(Self {
            input,
            timeline: planning.selection_timeline().ok_or_else(upstream)?.clone(),
            approvals: work_packages.approvals().to_vec(),
            accepted: attempts.accepted().to_vec(),
        })
    }

    pub fn finish(
        self,
        prepared: &crate::planning::draft::PreparedPlanningEventV1,
        event: &StoredEvent,
    ) -> Result<Sha256Digest, PlanTransitionErrorV1> {
        let (planning, selections) = prepared
            .selection_successor(&self.timeline, event)
            .map_err(|_| upstream())?;
        let selection = compile_effective_selection(
            planning,
            &selections,
            self.input,
            None,
            &self.approvals,
            &self.accepted,
            event.sequence,
            Some(event.event_digest.clone()),
            PlanTransitionStatsV1::default(),
        )?;
        selection
            .folds
            .into_iter()
            .find(|fold| fold.selection_sequence == event.sequence)
            .map(|fold| fold.fold_root)
            .ok_or_else(upstream)
    }
}

enum SelectionCatalog<'a> {
    Input(&'a CompilationInput),
    Engine(&'a Engine),
}

fn validate_selection_catalog(
    catalog: SelectionCatalog<'_>,
    planning: &crate::planning::draft::PlanningPublicationBasis,
    work_packages: &crate::work_package_spec::WorkPackageSpecApprovalHistoryV1,
    attempts: &crate::attempt::replay::AttemptRawReadBasis,
) -> Result<(), PlanTransitionErrorV1> {
    let input = match catalog {
        SelectionCatalog::Input(input) => input,
        SelectionCatalog::Engine(engine) => &engine.compiled().input,
    };
    let state = planning.checked_state();
    let cut = planning.source();
    let timeline = planning.selection_timeline().ok_or_else(upstream)?;
    let project = input.project.as_ref().ok_or_else(upstream)?;
    if project.id != state.project_id
        || timeline.project_id() != &state.project_id
        || work_packages.project_id() != &state.project_id
        || attempts.project_id() != &state.project_id
        || timeline.source() != cut
        || work_packages.source().sequence != cut.sequence
        || work_packages.source().event_digest != cut.event_digest
        || attempts.source().sequence != cut.sequence
        || attempts.source().event_digest != cut.event_digest
    {
        return Err(upstream());
    }
    let mut expected = state
        .surveys
        .values()
        .flatten()
        .map(|row| row.semantic_digest.clone())
        .chain(
            state
                .plans
                .values()
                .flatten()
                .map(|row| row.semantic_digest.clone()),
        )
        .chain(
            work_packages
                .revisions()
                .iter()
                .map(|row| row.semantic_digest().clone()),
        )
        .collect::<BTreeSet<_>>();
    let project_bytes = crate::Compiler::semantic_projection(
        &keelume_model::declaration::DeclarationPayload::Project(project.clone()),
    )
    .map_err(|_| upstream())?;
    expected.insert(crate::compile::sha256(&project_bytes));
    let observed = match catalog {
        SelectionCatalog::Input(input) => {
            std::borrow::Cow::Owned(compilation_semantic_inventory(input)?)
        }
        SelectionCatalog::Engine(engine) => engine
            .declaration_semantic_inventory()
            .map_err(|_| upstream())?,
    };
    if observed.as_ref() != &expected {
        return Err(upstream());
    }
    Ok(())
}

/// Same-cut effective result. Retain the Finding evaluation for consumers of
/// the effective selection; the raw selected-plan evaluation is not equivalent
/// when approvals or accepted capabilities are carried from an earlier Plan.
pub struct PlanTransitionCurrentEvaluationV1 {
    engine: Engine,
    projection: PlanTransitionProjectionV1,
    provenance: Sha256Digest,
    finding: crate::finding::FindingHeadEvaluationV1,
    read_basis: Option<PlanTransitionReadBasisV1>,
}

/// Read-only reuse of a fully admitted selection. This retains current
/// obligations and root bindings, not historical folds or a declaration catalog.
/// Application must prove unchanged selection/owners and the new source cut.
#[derive(Debug)]
pub struct PlanTransitionReadBasisV1 {
    projection_root: Sha256Digest,
    target_plan_provenance_root: Sha256Digest,
    fold_roots_digest: Sha256Digest,
    head_approval_roots: Vec<Sha256Digest>,
    head_accepted_roots: Vec<Sha256Digest>,
    obligations: crate::finding::FindingReadObligationsV1,
    // Only the requested Pending WorkPackage's admitted proof, never approval history.
    pending_approval: Option<WorkPackageSpecApprovalFact>,
}

/// Sealed read-only composition produced by refreshing a fully checked basis.
/// The Finding evaluation includes obligations absent from displayed WorkPackage rows.
/// It grants no Attempt or mutation authorization and fabricates no Full Engine.
pub struct PlanTransitionRefreshedReadV1 {
    compilation: crate::CurrentCompilation,
    projection: PlanTransitionCurrentV1,
    finding: crate::finding::FindingHeadEvaluationV1,
    target_plan_provenance_root: Sha256Digest,
    pending_approval: Option<WorkPackageSpecApprovalFact>,
}
impl PlanTransitionRefreshedReadV1 {
    /// Qualification only. A different WorkPackage is admitted by the original path.
    pub fn retains_pending_work_package(&self, work_package: &WorkPackageId) -> bool {
        self.pending_approval.as_ref().is_some_and(|fact| {
            &fact.readiness.work_package_spec_ref().work_package_id == work_package
        })
    }

    pub fn check_pending_work_package(
        &self,
        work_package: &WorkPackageId,
    ) -> Result<Option<keelume_model::WorksetPolicyV1>, PlanTransitionErrorV1> {
        self.pending_input(work_package)
            .map(|input| input.readiness.workset_policy().clone())
    }

    fn pending_input(
        &self,
        work_package: &WorkPackageId,
    ) -> Result<EffectiveStartInput, PlanTransitionErrorV1> {
        effective_start_input(
            self.projection.target_plan_ref(),
            self.projection.rows(),
            &self.target_plan_provenance_root,
            self.pending_approval
                .as_ref()
                .map(std::slice::from_ref)
                .unwrap_or(&[]),
            work_package,
        )
    }

    /// Presentation only. The fresh quote, binder and Finding gate are run,
    /// but their prepared command capability never escapes this read API.
    /// ```compile_fail
    /// # fn cannot_start(capsule: keelume_engine::ExecutionCapsuleV1,
    /// # command: keelume_engine::attempt::command::PreparedAttemptCommandV1) {
    /// command.prepare_start(capsule);
    /// # }
    /// ```
    pub fn generate_pending(
        &self,
        inventory: &crate::attempt::replay::AttemptCurrentInventory,
        findings: &crate::finding::FindingCurrentV1,
        actor: ActorRef,
        attempt_id: AttemptId,
        work_package_id: WorkPackageId,
        codex_task_source: Option<keelume_model::SourceRef>,
        workspace: &keelume_model::workspace::CapsuleWorkspaceFactsV1,
        observations: &crate::attempt::workspace::AttemptWorksetObservationsV1,
    ) -> Result<ExecutionCapsuleV1, PlanTransitionErrorV1> {
        let input = self.pending_input(&work_package_id)?;
        validate_capsule_inventory(
            inventory,
            self.projection.project_id(),
            self.projection.attempt_state_root(),
            *self.projection.snapshot_last_sequence(),
            self.projection.snapshot_last_event_digest().as_ref(),
            &attempt_id,
        )?;
        let prepared = crate::attempt::prepare_effective_start_quote(
            workspace,
            observations,
            crate::attempt::start::AttemptStartFacts::Current(inventory),
            actor,
            attempt_id.clone(),
            input.target_plan_ref,
            &input.readiness,
            input.target_plan_provenance_root,
            input.effective_work_package_spec_root,
            input.dependency_readiness_roots,
            codex_task_source,
            None,
        )
        .map_err(|cause| work_package_error(work_package_id.clone()).with_attempt_cause(cause))?;
        let pending = PlanTransitionService::pending_capsule_from_current_facts(
            &self.compilation,
            &self.projection,
            &prepared.workspace_receipt,
            prepared.quote,
        )
        .map_err(|_| work_package_error(work_package_id))?;
        if input.work_package_blocked {
            findings
                .authorize_read_pending_start(&self.compilation, &self.finding, inventory, &pending)
                .map_err(|_| action_error(&ExecutionCommandIntentV1::Start { attempt_id }))?;
        }
        Ok(pending.capsule().clone())
    }

    pub fn compilation(&self) -> &crate::CurrentCompilation {
        &self.compilation
    }
    pub fn projection(&self) -> &PlanTransitionCurrentV1 {
        &self.projection
    }
    pub fn finding_evaluation(&self) -> &crate::finding::FindingHeadEvaluationV1 {
        &self.finding
    }
    pub fn into_current(self) -> (crate::CurrentCompilation, PlanTransitionCurrentV1) {
        (self.compilation, self.projection)
    }

    /// Strict effective qualification, retained separately from presentation.
    pub fn generate_active(
        &self,
        inventory: &crate::attempt::replay::AttemptCurrentInventory,
        attempt_id: &AttemptId,
        workspace: &keelume_model::workspace::CapsuleWorkspaceFactsV1,
        actor_context: ExecutionActorContextV1,
    ) -> Result<ExecutionCapsuleV1, PlanTransitionErrorV1> {
        validate_capsule_inventory(
            inventory,
            self.projection.project_id(),
            self.projection.attempt_state_root(),
            *self.projection.snapshot_last_sequence(),
            self.projection.snapshot_last_event_digest().as_ref(),
            attempt_id,
        )?;
        let record = inventory
            .current_record(attempt_id)
            .ok_or_else(|| attempt_error(attempt_id.clone()))?;
        validate_effective_record_parts(
            self.projection.target_plan_ref(),
            self.projection.projection_root(),
            self.projection.rows(),
            &self.target_plan_provenance_root,
            record,
        )?;
        CapsuleService::generate_active_from_read(
            &self.compilation,
            inventory,
            attempt_id,
            workspace,
            actor_context,
        )
        .map_err(|_| attempt_error(attempt_id.clone()))
    }

    pub fn generate_active_presentation(
        &self,
        inventory: &crate::attempt::replay::AttemptCurrentInventory,
        findings: &crate::finding::FindingCurrentV1,
        attempt_id: &AttemptId,
        workspace: &keelume_model::workspace::CapsuleWorkspaceFactsV1,
        actor_context: ExecutionActorContextV1,
    ) -> Result<ExecutionCapsuleV1, PlanTransitionErrorV1> {
        validate_capsule_inventory(
            inventory,
            self.projection.project_id(),
            self.projection.attempt_state_root(),
            *self.projection.snapshot_last_sequence(),
            self.projection.snapshot_last_event_digest().as_ref(),
            attempt_id,
        )?;
        let record = inventory
            .current_record(attempt_id)
            .ok_or_else(|| attempt_error(attempt_id.clone()))?;
        let gate = findings
            .presentation_gate(&self.finding, inventory, record)
            .map_err(|_| attempt_error(attempt_id.clone()))?;
        let capsule = CapsuleService::generate_active_from_read(
            &self.compilation,
            inventory,
            attempt_id,
            workspace,
            actor_context,
        )
        .map_err(|_| attempt_error(attempt_id.clone()))?;
        active_presentation(
            capsule,
            validate_effective_record_parts(
                self.projection.target_plan_ref(),
                self.projection.projection_root(),
                self.projection.rows(),
                &self.target_plan_provenance_root,
                record,
            ),
            &gate,
        )
    }
}

impl PlanTransitionReadBasisV1 {
    pub fn refresh(
        &self,
        compilation: &crate::CurrentCompilation,
        previous: &PlanTransitionCurrentV1,
        findings: &crate::finding::FindingCurrentV1,
        folds: &[(u64, &Sha256Digest)],
        attempts: Option<&crate::attempt::replay::AttemptRawReadBasis>,
    ) -> Option<Result<(Self, PlanTransitionRefreshedReadV1), PlanTransitionErrorV1>> {
        if previous.projection_root() != &self.projection_root
            || compilation.active_root() != previous.target_active_root()
            || compilation.project().id != *previous.project_id()
            || self.obligations.source().sequence != *previous.snapshot_last_sequence()
            || &self.obligations.source().event_digest != previous.snapshot_last_event_digest()
        {
            return None;
        }
        let evaluated = self.obligations.evaluate(findings)?;
        Some((|| {
            if roots::fold_roots_digest(folds.iter().copied())? != self.fold_roots_digest {
                return Err(upstream());
            }
            let (obligations, evaluated) = evaluated.map_err(|_| upstream())?;
            let mut effective: EffectiveMap = previous
                .rows()
                .iter()
                .filter_map(|row| {
                    row.work_package_spec().as_ref().map(|work_package_spec| {
                        (
                            row.work_package_id().clone(),
                            EffectiveEntry {
                                work_package_spec: work_package_spec.clone(),
                                accepted: row.accepted().clone(),
                            },
                        )
                    })
                })
                .collect();
            let mut head_accepted_roots = self.head_accepted_roots.clone();
            if let Some(attempts) = attempts {
                if attempts.project_id() != previous.project_id()
                    || attempts.source().sequence != findings.source().sequence
                    || attempts.source().event_digest != findings.source().event_digest
                {
                    return Err(upstream());
                }
                // A fixed selection's carried capabilities belong to its
                // historical folds. Only current Direct approvals receive a
                // new head overlay, with the same accepted policy as Full.
                let accepted = accepted_index(attempts.accepted())?;
                head_accepted_roots.clear();
                for entry in effective.values_mut() {
                    if entry.work_package_spec.mode != EffectiveProofModeV1::Direct {
                        continue;
                    }
                    entry.accepted = latest_accepted(
                        &accepted,
                        previous.target_plan_ref(),
                        entry.work_package_spec.work_package_spec_ref(),
                        findings.source().sequence,
                    )
                    .map(|fact| direct_accepted(fact, &entry.work_package_spec))
                    .transpose()?;
                    if let Some(accepted) = &entry.accepted {
                        head_accepted_roots.push(accepted.attempt_readiness_root.clone());
                    }
                }
                roots::sort_digests(&mut head_accepted_roots);
            }
            let dependencies = previous
                .rows()
                .iter()
                .map(|row| {
                    (
                        row.work_package_id().clone(),
                        row.dependency_work_package_ids().clone(),
                    )
                })
                .collect();
            let mut stats = PlanTransitionStatsV1::default();
            stats.finding_records =
                u64::try_from(findings.active_records().count()).map_err(|_| stats_overflow())?;
            stats.finding_producer_loads = 1;
            let (blockers, rows) = effective_rows(
                compilation.topological_work_packages(),
                &dependencies,
                &effective,
                &previous
                    .rows()
                    .iter()
                    .filter_map(|row| {
                        row.responsibility_qualification().map(|qualification| {
                            (row.work_package_id().clone(), qualification.clone())
                        })
                    })
                    .collect(),
                evaluated.decisions(),
                &mut stats,
            )?;
            stats.finish()?;
            let mut current = previous.clone();
            current.snapshot_last_sequence = findings.source().sequence;
            current.snapshot_last_event_digest = findings.source().event_digest.clone();
            current.finding_state_root = findings.state_root().clone();
            if let Some(attempts) = attempts {
                current.attempt_state_root = attempts.state_root().clone();
            }
            current.head_overlay_root = roots::head_overlay_root(
                previous.target_plan_ref(),
                findings.source().sequence,
                &self.head_approval_roots,
                &head_accepted_roots,
            )?;
            current.active_plan_blocker_roots = blockers;
            current.rows = rows;
            current.stats = stats;
            current.projection_root =
                roots::current_projection_root(&current, folds.iter().copied())?;
            let basis = Self {
                projection_root: current.projection_root().clone(),
                target_plan_provenance_root: self.target_plan_provenance_root.clone(),
                fold_roots_digest: self.fold_roots_digest.clone(),
                head_approval_roots: self.head_approval_roots.clone(),
                head_accepted_roots,
                obligations,
                pending_approval: self.pending_approval.clone(),
            };
            Ok((
                basis,
                PlanTransitionRefreshedReadV1 {
                    compilation: compilation.clone(),
                    projection: current,
                    finding: evaluated,
                    target_plan_provenance_root: self.target_plan_provenance_root.clone(),
                    pending_approval: self.pending_approval.clone(),
                },
            ))
        })())
    }
}

impl PlanTransitionCurrentEvaluationV1 {
    /// Called only after the initial Pending read succeeds. Bind and retain
    /// one exact approval; refresh rechecks its six proof identities each time.
    pub fn retain_pending_work_package(
        &mut self,
        work_packages: &crate::work_package_spec::WorkPackageSpecApprovalHistoryV1,
        work_package: &WorkPackageId,
    ) -> Result<(), PlanTransitionErrorV1> {
        self.check_start_work_package(work_packages, work_package)?;
        let row = self
            .projection
            .row(work_package)
            .ok_or_else(|| work_package_error(work_package.clone()))?;
        let fact = matching_start_approval(row, work_packages.approvals(), work_package)?.clone();
        if let Some(basis) = &mut self.read_basis {
            basis.pending_approval = Some(fact);
        }
        Ok(())
    }

    pub fn into_current_read(
        self,
    ) -> Result<
        (
            crate::CurrentCompilation,
            PlanTransitionCurrentV1,
            Option<PlanTransitionReadBasisV1>,
        ),
        crate::EngineError,
    > {
        Ok((
            self.engine.into_current()?,
            self.projection.into_current(),
            self.read_basis,
        ))
    }
    pub fn authorize_attempt_action(
        &self,
        inventory: &crate::attempt::replay::AttemptCurrentInventory,
        head: &crate::finding::FindingHeadFactsV1,
        findings: &crate::finding::FindingCurrentV1,
        actor: ActorRef,
        attempt_id: AttemptId,
        intent: ExecutionCommandIntentV1,
        workspace: &keelume_model::workspace::CapsuleWorkspaceFactsV1,
    ) -> Result<EffectiveAttemptActionV1, PlanTransitionErrorV1> {
        self.authorize_attempt_action_with_source(
            inventory, head, findings, actor, attempt_id, intent, workspace, None,
        )
    }

    pub fn authorize_attempt_action_with_source(
        &self,
        inventory: &crate::attempt::replay::AttemptCurrentInventory,
        head: &crate::finding::FindingHeadFactsV1,
        findings: &crate::finding::FindingCurrentV1,
        actor: ActorRef,
        attempt_id: AttemptId,
        intent: ExecutionCommandIntentV1,
        workspace: &keelume_model::workspace::CapsuleWorkspaceFactsV1,
        review: Option<(
            &crate::identity::ReviewIdentityV3,
            &keelume_model::ValidatedText,
        )>,
    ) -> Result<EffectiveAttemptActionV1, PlanTransitionErrorV1> {
        authorize_action(
            ActionSource::Current {
                evaluated: self,
                inventory,
                head,
                findings,
            },
            actor,
            attempt_id,
            intent,
            workspace,
            review,
        )
    }

    /// Capsule reads reuse this evaluated cut. They do not repeat effective
    /// selection or turn an arbitrary caller-supplied record into authority.
    pub fn generate_active(
        &self,
        inventory: &crate::attempt::replay::AttemptCurrentInventory,
        attempt_id: &AttemptId,
        workspace: &keelume_model::workspace::CapsuleWorkspaceFactsV1,
        actor_context: ExecutionActorContextV1,
    ) -> Result<ExecutionCapsuleV1, PlanTransitionErrorV1> {
        validate_capsule_inventory(
            inventory,
            self.projection.project_id(),
            self.projection.attempt_state_root(),
            *self.projection.snapshot_last_sequence(),
            self.projection.snapshot_last_event_digest().as_ref(),
            attempt_id,
        )?;
        let record = inventory
            .current_record(attempt_id)
            .ok_or_else(|| attempt_error(attempt_id.clone()))?;
        validate_effective_record_parts(
            self.projection.target_plan_ref(),
            self.projection.projection_root(),
            self.projection.rows(),
            &self.provenance,
            record,
        )?;
        CapsuleService::generate_active_from_inventory(
            &self.engine,
            inventory,
            attempt_id,
            workspace,
            actor_context,
        )
        .map_err(|_| attempt_error(attempt_id.clone()))
    }

    /// Read-only projection, not publication or command authority. Same-cut
    /// facts are mandatory even when current delivery qualification is absent.
    pub fn generate_active_presentation(
        &self,
        inventory: &crate::attempt::replay::AttemptCurrentInventory,
        findings: &crate::finding::FindingCurrentV1,
        attempt_id: &AttemptId,
        workspace: &keelume_model::workspace::CapsuleWorkspaceFactsV1,
        actor_context: ExecutionActorContextV1,
    ) -> Result<ExecutionCapsuleV1, PlanTransitionErrorV1> {
        validate_capsule_inventory(
            inventory,
            self.projection.project_id(),
            self.projection.attempt_state_root(),
            *self.projection.snapshot_last_sequence(),
            self.projection.snapshot_last_event_digest().as_ref(),
            attempt_id,
        )?;
        let record = inventory
            .current_record(attempt_id)
            .ok_or_else(|| attempt_error(attempt_id.clone()))?;
        let gate = findings
            .presentation_gate(&self.finding, inventory, record)
            .map_err(|_| attempt_error(attempt_id.clone()))?;
        let capsule = CapsuleService::generate_active_from_inventory(
            &self.engine,
            inventory,
            attempt_id,
            workspace,
            actor_context,
        )
        .map_err(|_| attempt_error(attempt_id.clone()))?;
        active_presentation(
            capsule,
            validate_effective_record_parts(
                self.projection.target_plan_ref(),
                self.projection.projection_root(),
                self.projection.rows(),
                &self.provenance,
                record,
            ),
            &gate,
        )
    }

    pub fn engine(&self) -> &Engine {
        &self.engine
    }
    pub fn projection(&self) -> &PlanTransitionProjectionV1 {
        &self.projection
    }
    pub fn finding_evaluation(&self) -> &crate::finding::FindingHeadEvaluationV1 {
        &self.finding
    }
    pub fn into_parts(self) -> (Engine, PlanTransitionProjectionV1) {
        (self.engine, self.projection)
    }
}

fn validate_capsule_inventory(
    inventory: &crate::attempt::replay::AttemptCurrentInventory,
    project: &ProjectId,
    root: &Sha256Digest,
    sequence: u64,
    digest: Option<&Sha256Digest>,
    attempt_id: &AttemptId,
) -> Result<(), PlanTransitionErrorV1> {
    if inventory.project_id() != project
        || inventory.state_root() != root
        || inventory.source().sequence != sequence
        || inventory.source().event_digest.as_ref() != digest
    {
        return Err(attempt_error(attempt_id.clone()));
    }
    Ok(())
}

impl<'a> PreparedPlanTransitionCurrentV1<'a> {
    pub fn admit(
        raw: Engine,
        planning: &'a crate::planning::draft::PlanningPublicationBasis,
        work_packages: &'a crate::work_package_spec::WorkPackageSpecApprovalHistoryV1,
        attempts: &'a crate::attempt::replay::AttemptRawReadBasis,
        head: &'a crate::finding::FindingHeadFactsV1,
        findings: &'a crate::finding::FindingCurrentV1,
    ) -> Result<Self, PlanTransitionErrorV1> {
        Self::validate_source(planning, work_packages, attempts, head, findings)?;
        // Keep ordinary admission's source-before-head error order.
        head.validate_head_engine(&raw).map_err(|_| upstream())?;
        Self::from_checked_head(raw, planning, work_packages, attempts, head, findings)
    }

    pub fn admit_checked(
        checked: crate::finding::CheckedFindingHeadEngineV1<'a>,
        planning: &'a crate::planning::draft::PlanningPublicationBasis,
        work_packages: &'a crate::work_package_spec::WorkPackageSpecApprovalHistoryV1,
        attempts: &'a crate::attempt::replay::AttemptRawReadBasis,
        findings: &'a crate::finding::FindingCurrentV1,
    ) -> Result<Self, PlanTransitionErrorV1> {
        let (raw, head) = checked.into_parts();
        Self::validate_source(planning, work_packages, attempts, head, findings)?;
        Self::from_checked_head(raw, planning, work_packages, attempts, head, findings)
    }

    fn validate_source(
        planning: &crate::planning::draft::PlanningPublicationBasis,
        work_packages: &crate::work_package_spec::WorkPackageSpecApprovalHistoryV1,
        attempts: &crate::attempt::replay::AttemptRawReadBasis,
        head: &crate::finding::FindingHeadFactsV1,
        findings: &crate::finding::FindingCurrentV1,
    ) -> Result<(), PlanTransitionErrorV1> {
        let state = planning.checked_state();
        let cut = planning.source();
        let timeline = planning.selection_timeline().ok_or_else(upstream)?;
        if timeline.project_id() != &state.project_id
            || work_packages.project_id() != &state.project_id
            || attempts.project_id() != &state.project_id
            || timeline.source() != cut
            || work_packages.source().sequence != cut.sequence
            || work_packages.source().event_digest != cut.event_digest
            || attempts.source().sequence != cut.sequence
            || attempts.source().event_digest != cut.event_digest
            || head.source() != cut
            || findings.source().sequence != cut.sequence
            || findings.source().event_digest != cut.event_digest
        {
            return Err(upstream());
        }
        Ok(())
    }

    fn from_checked_head(
        raw: Engine,
        planning: &'a crate::planning::draft::PlanningPublicationBasis,
        work_packages: &'a crate::work_package_spec::WorkPackageSpecApprovalHistoryV1,
        attempts: &'a crate::attempt::replay::AttemptRawReadBasis,
        head: &'a crate::finding::FindingHeadFactsV1,
        findings: &'a crate::finding::FindingCurrentV1,
    ) -> Result<Self, PlanTransitionErrorV1> {
        validate_selection_catalog(
            SelectionCatalog::Engine(&raw),
            planning,
            work_packages,
            attempts,
        )?;
        Ok(Self {
            raw,
            planning,
            work_packages,
            attempts,
            head,
            findings,
            retain_read_basis: false,
        })
    }

    /// ReadView alone requests the bounded refresh seal. Mutation/Capsule/
    /// Release evaluation keeps the same policy without retaining extra facts.
    pub fn retaining_read_basis(mut self) -> Self {
        self.retain_read_basis = true;
        self
    }

    pub fn evaluate(self) -> Result<(Engine, PlanTransitionProjectionV1), PlanTransitionErrorV1> {
        self.evaluate_with_facts()
            .map(PlanTransitionCurrentEvaluationV1::into_parts)
    }

    pub fn evaluate_with_facts(
        self,
    ) -> Result<PlanTransitionCurrentEvaluationV1, PlanTransitionErrorV1> {
        evaluate_current_input(
            &self.raw,
            self.planning,
            self.work_packages,
            self.attempts,
            self.head,
            self.findings,
            self.retain_read_basis,
        )
    }

    /// Effective capsule policy over the complete current Attempt inventory.
    /// Keep the admitted raw graph available to the shared selection compiler.
    /// This is same-call input reuse, not a cross-source authorization cache.
    pub fn generate_active(
        self,
        inventory: &crate::attempt::replay::AttemptCurrentInventory,
        attempt_id: &AttemptId,
        workspace: &keelume_model::workspace::CapsuleWorkspaceFactsV1,
        actor_context: ExecutionActorContextV1,
    ) -> Result<ExecutionCapsuleV1, PlanTransitionErrorV1> {
        // Preserve admission's inventory-before-evaluation error ordering.
        validate_capsule_inventory(
            inventory,
            self.attempts.project_id(),
            self.attempts.state_root(),
            self.attempts.source().sequence,
            self.attempts.source().event_digest.as_ref(),
            attempt_id,
        )?;
        self.evaluate_with_facts()?
            .generate_active(inventory, attempt_id, workspace, actor_context)
    }

    /// Both results remain deferred so a mixed reader preserves its original
    /// family error order. Effective evaluation may reuse the checked raw graph
    /// only with an identical complete catalog and exact selection.
    pub fn evaluate_retaining_raw(
        self,
    ) -> (
        Result<crate::CurrentCompilation, crate::EngineError>,
        Result<(Engine, PlanTransitionProjectionV1), PlanTransitionErrorV1>,
    ) {
        let (raw, effective) = self.evaluate_retaining_raw_with_facts();
        (
            raw,
            effective.map(PlanTransitionCurrentEvaluationV1::into_parts),
        )
    }

    pub fn evaluate_retaining_raw_with_facts(
        self,
    ) -> (
        Result<crate::CurrentCompilation, crate::EngineError>,
        Result<PlanTransitionCurrentEvaluationV1, PlanTransitionErrorV1>,
    ) {
        let effective = evaluate_current_input(
            &self.raw,
            self.planning,
            self.work_packages,
            self.attempts,
            self.head,
            self.findings,
            self.retain_read_basis,
        );
        (self.raw.into_current(), effective)
    }
}

fn evaluate_current_input(
    raw: &Engine,
    planning: &crate::planning::draft::PlanningPublicationBasis,
    work_packages: &crate::work_package_spec::WorkPackageSpecApprovalHistoryV1,
    attempts: &crate::attempt::replay::AttemptRawReadBasis,
    head: &crate::finding::FindingHeadFactsV1,
    findings: &crate::finding::FindingCurrentV1,
    retain_read_basis: bool,
) -> Result<PlanTransitionCurrentEvaluationV1, PlanTransitionErrorV1> {
    let mut stats = PlanTransitionStatsV1::default();
    PlanTransitionStatsV1::increment(&mut stats.planning_producer_loads)?;
    PlanTransitionStatsV1::increment(&mut stats.compiler_producer_loads)?;
    PlanTransitionStatsV1::increment(&mut stats.work_package_spec_producer_loads)?;
    PlanTransitionStatsV1::increment(&mut stats.attempt_producer_loads)?;
    for _ in attempts.accepted() {
        PlanTransitionStatsV1::increment(&mut stats.accepted_attempt_events)?;
    }
    let mut selection = compile_effective_selection(
        planning.checked_state(),
        planning
            .selection_timeline()
            .expect("admitted complete timeline"),
        raw.compiled().input.clone(),
        Some(raw),
        work_packages.approvals(),
        attempts.accepted(),
        planning.source().sequence,
        planning.source().event_digest.clone(),
        stats,
    )?;
    let (obligations, evaluation) = if retain_read_basis {
        let (basis, evaluation) = crate::finding::FindingCompiler::read_obligations(
            head,
            findings,
            &selection.target,
            &selection.engine.compiled().selected_work_package_specs,
        )
        .map_err(|_| upstream())?;
        (Some(basis), evaluation)
    } else {
        (
            None,
            crate::finding::FindingCompiler::evaluate_head_current(
                head,
                findings,
                &selection.target,
                &selection.engine.compiled().selected_work_package_specs,
            )
            .map_err(|_| upstream())?,
        )
    };
    PlanTransitionStatsV1::increment(&mut selection.stats.finding_producer_loads)?;
    let head_approval_roots = std::mem::take(&mut selection.head_approval_roots);
    let head_accepted_roots = std::mem::take(&mut selection.head_accepted_roots);
    let visited = u64::try_from(findings.active_records().count()).map_err(|_| stats_overflow())?;
    let (projection, engine, provenance) = finish_effective_selection(
        selection,
        work_packages.approvals(),
        work_packages.owner_root(),
        attempts.state_root(),
        findings.state_root(),
        evaluation.decisions(),
        visited,
    )?;
    Ok(PlanTransitionCurrentEvaluationV1 {
        read_basis: obligations
            .map(|obligations| {
                Ok::<_, PlanTransitionErrorV1>(PlanTransitionReadBasisV1 {
                    projection_root: projection.projection_root().clone(),
                    target_plan_provenance_root: provenance.clone(),
                    fold_roots_digest: roots::fold_roots_digest(
                        projection
                            .folds()
                            .iter()
                            .map(|fold| (*fold.selection_sequence(), fold.fold_root())),
                    )?,
                    head_approval_roots,
                    head_accepted_roots,
                    obligations,
                    pending_approval: None,
                })
            })
            .transpose()?,
        engine,
        projection,
        provenance,
        finding: evaluation,
    })
}

pub(super) struct EffectiveStartInput {
    pub(super) target_plan_ref: PlanRef,
    pub(super) target_plan_provenance_root: Sha256Digest,
    pub(super) work_package_spec_ref: WorkPackageSpecRef,
    pub(super) effective_work_package_spec_root: Sha256Digest,
    pub(super) readiness: WorkPackageSpecReadinessV1,
    pub(super) dependency_readiness_roots: Vec<Sha256Digest>,
    pub(super) row_root: Sha256Digest,
    pub(super) work_package_blocked: bool,
}

impl PlanTransitionEvaluationV1 {
    /// Rejection-only request routing before any owner observations are loaded.
    pub fn check_action_target(
        attempt_id: &AttemptId,
        intent: &ExecutionCommandIntentV1,
    ) -> Result<(), PlanTransitionErrorV1> {
        if intent.attempt_id() != attempt_id {
            return Err(action_error(intent));
        }
        Ok(())
    }

    pub fn from_snapshots(
        project: &ProjectId,
        events: &[StoredEvent],
        planning: PlanningReplayV1,
        base_input: CompilationInput,
        work_package_specs: WorkPackageSpecSnapshot,
        attempts: AttemptSnapshot,
        finding_facts: &crate::finding::FindingPolicyFactsV1,
    ) -> Result<Self, PlanTransitionErrorV1> {
        let read = PlanTransitionReadEvaluationV1::from_snapshots(
            project,
            events,
            planning,
            base_input,
            work_package_specs,
            attempts.accepted_facts(),
            finding_facts,
        )?;
        Ok(Self { read, attempts })
    }
    pub fn projection(&self) -> &PlanTransitionProjectionV1 {
        self.read.projection()
    }
    pub fn into_projection(self) -> PlanTransitionProjectionV1 {
        self.read.projection
    }
    pub fn engine(&self) -> &Engine {
        self.read.engine()
    }
    pub fn work_package_specs(&self) -> &WorkPackageSpecSnapshot {
        &self.read.work_package_specs
    }
    pub fn attempts(&self) -> &AttemptSnapshot {
        &self.attempts
    }
    pub fn findings(&self) -> &crate::finding::FindingReplayV1 {
        &self.read.finding
    }
    pub fn finding_evaluation(&self) -> &crate::finding::FindingEvaluationV1 {
        self.read.finding_evaluation()
    }

    /// Move the original catalog and checked owners after Release materialization.
    /// The consumer must compile its distinct raw selection, not reuse this Engine.
    pub fn into_finding_read_parts(
        self,
    ) -> (
        CompilationInput,
        AttemptSnapshot,
        crate::finding::FindingReplayV1,
    ) {
        (
            self.read.engine.into_input(),
            self.attempts,
            self.read.finding,
        )
    }
    /// Call only after all requested consumers have finished borrowing the
    /// full owner snapshots. Historical scratch is dropped by this transfer.
    pub fn into_current(
        self,
    ) -> Result<(crate::CurrentCompilation, PlanTransitionCurrentV1), PlanTransitionErrorV1> {
        self.read.into_current()
    }

    pub fn generate_active(
        &self,
        attempt_id: &AttemptId,
        workspace: &keelume_model::workspace::CapsuleWorkspaceFactsV1,
        actor_context: ExecutionActorContextV1,
    ) -> Result<ExecutionCapsuleV1, PlanTransitionErrorV1> {
        effective_attempt_record(self, attempt_id)?;
        CapsuleService::generate_active_from_facts(
            &self.read.engine,
            &self.attempts.state,
            attempt_id,
            workspace,
            actor_context,
        )
        .map_err(|_| attempt_error(attempt_id.clone()))
    }

    pub fn generate_active_presentation(
        &self,
        attempt_id: &AttemptId,
        workspace: &keelume_model::workspace::CapsuleWorkspaceFactsV1,
        actor_context: ExecutionActorContextV1,
    ) -> Result<ExecutionCapsuleV1, PlanTransitionErrorV1> {
        let record = self
            .attempts
            .state
            .record(attempt_id)
            .ok_or_else(|| attempt_error(attempt_id.clone()))?;
        let gate = self
            .read
            .finding
            .presentation_gate(
                &self.read.finding_evaluation,
                self.attempts.state.state_root(),
                record,
            )
            .map_err(|_| attempt_error(attempt_id.clone()))?;
        let capsule = CapsuleService::generate_active_from_facts(
            &self.read.engine,
            &self.attempts.state,
            attempt_id,
            workspace,
            actor_context,
        )
        .map_err(|_| attempt_error(attempt_id.clone()))?;
        active_presentation(
            capsule,
            validate_effective_record(&self.read, record),
            &gate,
        )
    }

    pub fn authorize_attempt_action(
        &self,
        actor: ActorRef,
        attempt_id: AttemptId,
        intent: ExecutionCommandIntentV1,
        workspace: &keelume_model::workspace::CapsuleWorkspaceFactsV1,
    ) -> Result<EffectiveAttemptActionV1, PlanTransitionErrorV1> {
        self.authorize_attempt_action_with_source(actor, attempt_id, intent, workspace, None)
    }

    pub fn authorize_attempt_action_with_source(
        &self,
        actor: ActorRef,
        attempt_id: AttemptId,
        intent: ExecutionCommandIntentV1,
        workspace: &keelume_model::workspace::CapsuleWorkspaceFactsV1,
        review: Option<(
            &crate::identity::ReviewIdentityV3,
            &keelume_model::ValidatedText,
        )>,
    ) -> Result<EffectiveAttemptActionV1, PlanTransitionErrorV1> {
        authorize_action(
            ActionSource::Full(self),
            actor,
            attempt_id,
            intent,
            workspace,
            review,
        )
    }
}

/// Acquisition representations differ; command ordering and policy do not.
enum ActionSource<'a> {
    Full(&'a PlanTransitionEvaluationV1),
    Current {
        evaluated: &'a PlanTransitionCurrentEvaluationV1,
        inventory: &'a crate::attempt::replay::AttemptCurrentInventory,
        head: &'a crate::finding::FindingHeadFactsV1,
        findings: &'a crate::finding::FindingCurrentV1,
    },
}

fn authorize_action(
    source: ActionSource<'_>,
    actor: ActorRef,
    attempt_id: AttemptId,
    intent: ExecutionCommandIntentV1,
    workspace: &keelume_model::workspace::CapsuleWorkspaceFactsV1,
    review: Option<(
        &crate::identity::ReviewIdentityV3,
        &keelume_model::ValidatedText,
    )>,
) -> Result<EffectiveAttemptActionV1, PlanTransitionErrorV1> {
    PlanTransitionEvaluationV1::check_action_target(&attempt_id, &intent)?;
    let (engine, projection, provenance, record) = match &source {
        ActionSource::Full(evaluated) => (
            &evaluated.read.engine,
            &evaluated.read.projection,
            &evaluated.read.target_plan_provenance_root,
            evaluated.attempts.state.record(&attempt_id),
        ),
        ActionSource::Current {
            evaluated,
            inventory,
            ..
        } => {
            validate_capsule_inventory(
                inventory,
                evaluated.projection.project_id(),
                evaluated.projection.attempt_state_root(),
                *evaluated.projection.snapshot_last_sequence(),
                evaluated.projection.snapshot_last_event_digest().as_ref(),
                &attempt_id,
            )?;
            (
                &evaluated.engine,
                &evaluated.projection,
                &evaluated.provenance,
                inventory.current_record(&attempt_id),
            )
        }
    };
    let record = record.ok_or_else(|| attempt_error(attempt_id.clone()))?;
    // Neither exit nor a genuine negative review certifies current delivery.
    // Keep their actor/source/fixed-diff/state/Finding checks below, without
    // requiring a successful adoption of today's obligations first.
    if !matches!(
        intent,
        ExecutionCommandIntentV1::Abort { .. }
            | ExecutionCommandIntentV1::RecordReview {
                verdict: keelume_model::ReviewVerdict::ChangesRequested,
                ..
            }
    ) {
        validate_effective_record_parts(
            projection.target_plan_ref(),
            projection.projection_root(),
            projection.rows(),
            provenance,
            record,
        )?;
    }
    let role = if matches!(intent, ExecutionCommandIntentV1::RecordReview { .. }) {
        ExecutionRoleV1::Reviewer
    } else {
        ExecutionRoleV1::Implementer
    };
    let actor_context = match (review, &intent) {
        (Some((source, summary)), ExecutionCommandIntentV1::RecordReview { verdict, .. }) => {
            if source.transmitter() != &actor {
                return Err(actor_error(actor));
            }
            ExecutionActorContextV1::for_attempt_review(
                record,
                source.clone(),
                *verdict,
                summary.clone(),
            )
            .map_err(|_| actor_error(actor.clone()))?
        }
        (None, _) => ExecutionActorContextV1::new(actor.clone(), role),
        _ => return Err(actor_error(actor)),
    };
    let capsule = match &source {
        ActionSource::Full(evaluated) => CapsuleService::generate_active_from_facts(
            engine,
            &evaluated.attempts.state,
            &attempt_id,
            workspace,
            actor_context.clone(),
        ),
        ActionSource::Current { inventory, .. } => CapsuleService::generate_active_from_inventory(
            engine,
            inventory,
            &attempt_id,
            workspace,
            actor_context.clone(),
        ),
    }
    .map_err(|_| actor_error(actor.clone()))?;
    let base_action = CapsuleService::authorize_attempt_command(&capsule, &actor_context, &intent)
        .map_err(|_| action_error(&intent))?;
    let finding = match &source {
        ActionSource::Full(evaluated) => evaluated.read.finding.authorize_attempt_command(
            engine,
            &evaluated.read.finding_evaluation,
            &evaluated.attempts.state,
            record,
            base_action,
            &intent,
        ),
        ActionSource::Current {
            evaluated,
            inventory,
            head,
            findings,
        } => findings.authorize_current_attempt_command(
            engine,
            head,
            &evaluated.finding,
            inventory,
            record,
            base_action,
            &intent,
        ),
    }
    .map_err(|_| action_error(&intent))?;
    Ok(EffectiveAttemptActionV1 {
        project: projection.project_id().clone(),
        actor_context,
        intent,
        record: record.clone(),
        effective_projection_root: projection.projection_root().clone(),
        finding,
    })
}

impl PlanTransitionReadEvaluationV1 {
    /// Rebuild-only root summaries of the checked immutable selection history.
    /// Finding affects the head, not a fold sealed at a selection's cutoff.
    pub fn historical_fold_roots(
        events: &[StoredEvent],
        planning: &PlanningReplayV1,
        input: CompilationInput,
        work_packages: &WorkPackageSpecSnapshot,
        attempts: &AttemptAcceptedSnapshot,
    ) -> Result<Vec<(u64, Sha256Digest)>, PlanTransitionErrorV1> {
        planning
            .validate_event_source(events)
            .map_err(|_| upstream())?;
        work_packages
            .validate_event_source(events)
            .map_err(|_| upstream())?;
        attempts
            .validate_event_source(events)
            .map_err(|_| upstream())?;
        validate_compilation_source(&input, events)?;
        let project = &planning.state().project_id;
        if work_packages.state.project_id() != project
            || attempts.project_id() != project
            || input.project.as_ref().map(|p| &p.id) != Some(project)
        {
            return Err(upstream());
        }
        if planning.selections().is_empty() {
            return Ok(Vec::new());
        }
        let snapshot = planning.clone().into_snapshot();
        let evaluated = compile_effective_selection(
            &snapshot.state,
            &snapshot.selections,
            input,
            None,
            &work_packages.approvals,
            attempts.accepted(),
            events.last().map_or(0, |event| event.sequence),
            events.last().map(|event| event.event_digest.clone()),
            PlanTransitionStatsV1::default(),
        )?;
        Ok(evaluated
            .folds
            .into_iter()
            .map(|fold| (fold.selection_sequence, fold.fold_root))
            .collect())
    }

    pub fn from_snapshots(
        project: &ProjectId,
        events: &[StoredEvent],
        planning: PlanningReplayV1,
        base_input: CompilationInput,
        work_package_specs: WorkPackageSpecSnapshot,
        attempts: &AttemptAcceptedSnapshot,
        finding_facts: &crate::finding::FindingPolicyFactsV1,
    ) -> Result<Self, PlanTransitionErrorV1> {
        planning
            .validate_event_source(events)
            .map_err(|_| upstream())?;
        work_package_specs
            .validate_event_source(events)
            .map_err(|_| upstream())?;
        validate_compilation_source(&base_input, events)?;
        attempts
            .validate_event_source(events)
            .map_err(|_| upstream())?;
        from_loaded(
            project,
            events,
            planning.into_snapshot(),
            base_input,
            work_package_specs,
            attempts,
            finding_facts,
        )
    }
    pub fn projection(&self) -> &PlanTransitionProjectionV1 {
        &self.projection
    }
    pub fn engine(&self) -> &Engine {
        &self.engine
    }
    pub fn finding_evaluation(&self) -> &crate::finding::FindingEvaluationV1 {
        &self.finding_evaluation
    }
    pub fn into_current(
        self,
    ) -> Result<(crate::CurrentCompilation, PlanTransitionCurrentV1), PlanTransitionErrorV1> {
        let compilation = self.engine.into_current().map_err(|_| upstream())?;
        Ok((compilation, self.projection.into_current()))
    }
    /// Only the requested checked record is needed, but its complete Attempt
    /// root and source cut must match this effective evaluation. Preserve the
    /// effective-freshness gate before any Capsule actor/policy decision.
    pub fn generate_active_from_current(
        &self,
        basis: &AttemptCurrentBasis,
        workspace: &keelume_model::workspace::CapsuleWorkspaceFactsV1,
        actor_context: ExecutionActorContextV1,
    ) -> Result<ExecutionCapsuleV1, PlanTransitionErrorV1> {
        self.validate_active_basis(basis)?;
        validate_effective_record(self, basis.record())?;
        CapsuleService::generate_active_from_current(&self.engine, basis, workspace, actor_context)
            .map_err(|_| attempt_error(basis.record().attempt().id.clone()))
    }

    pub fn generate_active_presentation_from_current(
        &self,
        basis: &AttemptCurrentBasis,
        workspace: &keelume_model::workspace::CapsuleWorkspaceFactsV1,
        actor_context: ExecutionActorContextV1,
    ) -> Result<ExecutionCapsuleV1, PlanTransitionErrorV1> {
        self.validate_active_basis(basis)?;
        let record = basis.record();
        let gate = self
            .finding
            .presentation_gate(&self.finding_evaluation, basis.state_root(), record)
            .map_err(|_| attempt_error(record.attempt().id.clone()))?;
        let capsule = CapsuleService::generate_active_from_current(
            &self.engine,
            basis,
            workspace,
            actor_context,
        )
        .map_err(|_| attempt_error(record.attempt().id.clone()))?;
        active_presentation(capsule, validate_effective_record(self, record), &gate)
    }

    fn validate_active_basis(
        &self,
        basis: &AttemptCurrentBasis,
    ) -> Result<(), PlanTransitionErrorV1> {
        let id = &basis.record().attempt().id;
        if basis.project_id() != self.projection.project_id()
            || basis.state_root() != self.projection.attempt_state_root()
            || basis.source().sequence != *self.projection.snapshot_last_sequence()
            || basis.source().event_digest != *self.projection.snapshot_last_event_digest()
        {
            return Err(attempt_error(id.clone()));
        }
        Ok(())
    }
}

/// Source and pinned declarations have already been checked. Missing delivery
/// qualification is display data here; its command/publication gates remain
/// strict. Capsule owns the action vocabulary, Finding owns correction policy.
fn active_presentation(
    capsule: ExecutionCapsuleV1,
    delivery: Result<(), PlanTransitionErrorV1>,
    finding: &crate::finding::FindingGateV1,
) -> Result<ExecutionCapsuleV1, PlanTransitionErrorV1> {
    let attempt_id = capsule.attempt_context().attempt_id().clone();
    CapsuleService::restrict_active_presentation(
        capsule,
        delivery.is_ok(),
        finding.checkpoint_allowed(),
        finding.submit_allowed(),
    )
    .map_err(|_| attempt_error(attempt_id))
}

/// Exact checked command/record composition. An AllowedAction is display data,
/// never a substitute for this complete evaluated + Finding result.
pub struct EffectiveAttemptActionV1 {
    project: ProjectId,
    actor_context: ExecutionActorContextV1,
    intent: ExecutionCommandIntentV1,
    record: crate::AttemptRecordV1,
    effective_projection_root: Sha256Digest,
    finding: crate::FindingAttemptAuthorizationV1,
}
impl EffectiveAttemptActionV1 {
    pub fn action(&self) -> &keelume_model::AllowedAction {
        self.finding.base_action()
    }
    pub fn effective_projection_root(&self) -> &Sha256Digest {
        &self.effective_projection_root
    }
    pub(crate) fn validate_for(
        &self,
        record: &crate::AttemptRecordV1,
        actor: &ActorRef,
        intent: &ExecutionCommandIntentV1,
    ) -> Result<(), PlanTransitionErrorV1> {
        if &self.project != &record.attempt().project_id
            || self.actor_context.actor() != actor
            || &self.intent != intent
            || &self.record != record
        {
            return Err(action_error(intent));
        }
        Ok(())
    }
}

pub(super) fn validate_project(
    planning: &PlanningSnapshot,
    project: &ProjectId,
) -> Result<(), PlanTransitionErrorV1> {
    if &planning.state.project_id != project {
        return Err(PlanTransitionErrorV1::new(
            PlanTransitionErrorCodeV1::SelectionProjectMismatch,
            None,
        ));
    }
    Ok(())
}

fn from_loaded(
    project: &ProjectId,
    events: &[StoredEvent],
    planning: PlanningSnapshot,
    base_input: CompilationInput,
    work_package_specs: WorkPackageSpecSnapshot,
    attempts: &AttemptAcceptedSnapshot,
    finding_facts: &crate::finding::FindingPolicyFactsV1,
) -> Result<PlanTransitionReadEvaluationV1, PlanTransitionErrorV1> {
    validate_project(&planning, project)?;
    if work_package_specs.state.project_id() != project
        || attempts.project_id() != project
        || base_input.project.as_ref().map(|value| &value.id) != Some(project)
    {
        return Err(upstream());
    }
    let mut stats = PlanTransitionStatsV1::default();
    PlanTransitionStatsV1::increment(&mut stats.snapshot_replays)?;
    PlanTransitionStatsV1::increment(&mut stats.planning_producer_loads)?;
    PlanTransitionStatsV1::increment(&mut stats.compiler_producer_loads)?;
    PlanTransitionStatsV1::increment(&mut stats.work_package_spec_producer_loads)?;
    PlanTransitionStatsV1::increment(&mut stats.attempt_producer_loads)?;
    for event in events {
        PlanTransitionStatsV1::increment(&mut stats.ledger_events_seen)?;
        if event
            .action
            .as_str()
            .starts_with("keelume.work_package_spec.")
        {
            PlanTransitionStatsV1::increment(&mut stats.work_package_spec_events)?;
        }
    }
    for _ in attempts.accepted() {
        PlanTransitionStatsV1::increment(&mut stats.accepted_attempt_events)?;
    }
    let mut selection = compile_effective_selection(
        &planning.state,
        &planning.selections,
        base_input,
        None,
        &work_package_specs.approvals,
        attempts.accepted(),
        events.last().map_or(0, |event| event.sequence),
        events.last().map(|event| event.event_digest.clone()),
        stats,
    )?;
    // Full alone owns historical reconstruction and its source fingerprint.
    // Preserve the selection -> replay -> evaluation error order.
    let finding =
        crate::finding::FindingCompiler::replay_with_facts(project, events, finding_facts)
            .map_err(|_| upstream())?;
    PlanTransitionStatsV1::increment(&mut selection.stats.finding_producer_loads)?;
    let finding_evaluation = crate::finding::FindingCompiler::evaluate_current(
        finding_facts,
        &finding,
        &selection.target,
        &selection
            .engine
            .compiled()
            .input
            .selection
            .work_package_specs,
    )
    .map_err(|_| upstream())?;
    let finding_records =
        u64::try_from(finding.state().records().count()).map_err(|_| stats_overflow())?;
    let (projection, engine, target_plan_provenance_root) = finish_effective_selection(
        selection,
        &work_package_specs.approvals,
        work_package_specs.state.state_root(),
        attempts.state_root(),
        finding.state().state_root(),
        finding_evaluation.decisions(),
        finding_records,
    )?;
    Ok(PlanTransitionReadEvaluationV1 {
        projection,
        engine,
        target_plan_provenance_root,
        work_package_specs,
        finding,
        finding_evaluation,
    })
}

/// Only checked owner wrappers call this computation. Source acquisition,
/// completeness and representation-specific seals remain at those wrappers.
fn compile_effective_selection(
    planning: &crate::planning::draft::PlanningState,
    selections: &PlanningSelectionTimeline,
    base_input: CompilationInput,
    precompiled: Option<&Engine>,
    approvals: &[WorkPackageSpecApprovalFact],
    accepted: &[AttemptAcceptedFact],
    last_sequence: u64,
    last_event_digest: Option<Sha256Digest>,
    mut stats: PlanTransitionStatsV1,
) -> Result<EffectiveSelection, PlanTransitionErrorV1> {
    let history = selection_history(selections, &mut stats)?;
    let target = history.current_target.clone().ok_or_else(|| {
        PlanTransitionErrorV1::new(
            PlanTransitionErrorCodeV1::NoCurrentSelection,
            Some(PlanTransitionObjectKeyV1::Selection { sequence: None }),
        )
    })?;
    require_approved_target(planning, &target)?;
    let target_plan_provenance_root =
        crate::work_package_spec::approved_plan_provenance_root(planning, &target)
            .map_err(|_| upstream())?;

    let approval_index = approval_index(approvals)?;
    let accepted_index = accepted_index(accepted)?;
    let mut effective = EffectiveMap::new();
    let mut folds = Vec::new();
    let mut prior_occurrence: Option<&SelectionOccurrenceV1> = None;
    // Retain only the last graph from this immutable catalog and this call.
    let mut previous_engine = None;

    for occurrence in &history.occurrences {
        let target_plan = occurrence.selected_plan.clone();
        let target_work_packages = plan_work_packages(&base_input, &target_plan)?;
        let target_direct = direct_map(
            &approval_index,
            &accepted_index,
            &target_plan,
            occurrence.sequence,
            occurrence.sequence,
            &target_work_packages,
            &mut stats,
        )?;

        let (source_plan, source_map, source_active_root, source_engine) =
            if let Some(previous) = prior_occurrence {
                let source_plan = previous.selected_plan.clone();
                let source_work_packages = plan_work_packages(&base_input, &source_plan)?;
                let direct_source = direct_map(
                    &approval_index,
                    &accepted_index,
                    &source_plan,
                    occurrence.sequence,
                    previous.sequence,
                    &source_work_packages,
                    &mut stats,
                )?;
                let source_map = source_overlay(
                    &effective,
                    direct_source.clone(),
                    &accepted_index,
                    &source_plan,
                    occurrence.sequence,
                )?;
                let source_active_engine = compile_selection(
                    &base_input,
                    Some(&source_plan),
                    &direct_source,
                    previous_engine.take(),
                    precompiled,
                    &mut stats,
                )?;
                let source_active_root = source_active_engine.compiled().active_root.clone();
                let source_engine = compile_selection(
                    &base_input,
                    Some(&source_plan),
                    &source_map,
                    Some(source_active_engine),
                    precompiled,
                    &mut stats,
                )?;
                (
                    Some(source_plan),
                    source_map,
                    source_active_root,
                    source_engine,
                )
            } else {
                let empty = compile_selection(
                    &base_input,
                    None,
                    &EffectiveMap::new(),
                    None,
                    precompiled,
                    &mut stats,
                )?;
                (
                    None,
                    EffectiveMap::new(),
                    empty.compiled().active_root.clone(),
                    empty,
                )
            };

        let mut candidate = target_direct.clone();
        let mut carried_ids = Vec::new();
        let mut invalidated_ids = Vec::new();
        for (work_package_id, entry) in &source_map {
            PlanTransitionStatsV1::increment(&mut stats.carry_candidates_visited)?;
            if candidate.contains_key(work_package_id) {
                continue;
            }
            if !target_work_packages.contains(work_package_id) {
                invalidated_ids.push(work_package_id.clone());
                continue;
            }
            candidate.insert(
                work_package_id.clone(),
                carry_entry(entry, &target_plan, occurrence.sequence)?,
            );
            carried_ids.push(work_package_id.clone());
        }

        let candidate_engine = compile_selection(
            &base_input,
            Some(&target_plan),
            &candidate,
            None,
            precompiled,
            &mut stats,
        )
        .map_err(|_| {
            PlanTransitionErrorV1::new(
                PlanTransitionErrorCodeV1::TargetCandidateInvalid,
                Some(PlanTransitionObjectKeyV1::Plan {
                    plan_ref: Some(target_plan.clone()),
                }),
            )
        })?;
        let impact = source_engine.compare_compiled(&candidate_engine);
        PlanTransitionStatsV1::increment(&mut stats.impact_comparisons)?;
        stats.impact_claims_visited = stats
            .impact_claims_visited
            .checked_add(impact.stats.reverse_claims_visited as u64)
            .ok_or_else(stats_overflow)?;
        let impact_root = roots::impact_root(&impact)?;
        let target_candidate_active_root = candidate_engine.compiled().active_root.clone();

        for work_package_id in carried_ids.clone() {
            if impact.affected.contains(&ClaimKey::WorkPackageSpecRoot {
                work_package_id: work_package_id.clone(),
            }) {
                candidate.remove(&work_package_id);
                carried_ids.retain(|known| known != &work_package_id);
                invalidated_ids.push(work_package_id);
            }
        }
        let final_engine = compile_selection(
            &base_input,
            Some(&target_plan),
            &candidate,
            Some(candidate_engine),
            precompiled,
            &mut stats,
        )?;
        roots::sort_work_package_ids(&mut carried_ids);
        roots::sort_work_package_ids(&mut invalidated_ids);
        let mut direct_ids = target_direct.keys().cloned().collect::<Vec<_>>();
        roots::sort_work_package_ids(&mut direct_ids);
        let mut fold = PlanTransitionFoldV1 {
            selection_sequence: occurrence.sequence,
            selection_occurrence_root: occurrence.occurrence_root.clone(),
            source_plan_ref: source_plan,
            target_plan_ref: target_plan.clone(),
            source_active_root,
            source_effective_root: source_engine.compiled().active_root.clone(),
            target_candidate_active_root,
            change_impact_root: impact_root,
            direct_work_package_ids: direct_ids,
            carried_work_package_ids: carried_ids,
            invalidated_work_package_ids: invalidated_ids,
            fold_root: Sha256Digest::zero(),
            impact: Some(impact),
        };
        fold.fold_root = roots::fold_root(&fold)?;
        folds.push(fold);
        effective = candidate;
        prior_occurrence = Some(occurrence);
        PlanTransitionStatsV1::increment(&mut stats.selection_folds)?;
        previous_engine = Some(final_engine);
    }

    let latest = history
        .occurrences
        .last()
        .expect("nonempty history established above")
        .clone();
    let target_work_packages = plan_work_packages(&base_input, &target)?;
    let head_direct = direct_map(
        &approval_index,
        &accepted_index,
        &target,
        last_sequence,
        latest.sequence,
        &target_work_packages,
        &mut stats,
    )?;
    let mut approval_roots = Vec::new();
    let mut accepted_roots = Vec::new();
    for (work_package_id, direct) in head_direct {
        let changed = effective.get(&work_package_id).is_none_or(|known| {
            known.work_package_spec.effective_work_package_spec_root
                != direct.work_package_spec.effective_work_package_spec_root
        });
        if changed {
            PlanTransitionStatsV1::increment(&mut stats.head_work_package_overlays)?;
        }
        approval_roots.push(direct.work_package_spec.approved_record_root.clone());
        if let Some(accepted) = &direct.accepted {
            accepted_roots.push(accepted.attempt_readiness_root.clone());
        }
        effective.insert(work_package_id, direct);
    }
    roots::sort_digests(&mut approval_roots);
    roots::sort_digests(&mut accepted_roots);
    let head_overlay_root =
        roots::head_overlay_root(&target, last_sequence, &approval_roots, &accepted_roots)?;
    let engine = compile_selection(
        &base_input,
        Some(&target),
        &effective,
        previous_engine,
        precompiled,
        &mut stats,
    )?;

    Ok(EffectiveSelection {
        base_input,
        engine,
        target_plan_provenance_root,
        history,
        target,
        latest,
        effective,
        folds,
        head_overlay_root,
        head_approval_roots: approval_roots,
        head_accepted_roots: accepted_roots,
        last_sequence,
        last_event_digest,
        stats,
    })
}

/// Finding owns applicability; transition combines its checked decisions with
/// accepted capabilities and dependency order. No Direct/Carried-specific
/// blocker policy belongs here or in a separate Current implementation.
fn finish_effective_selection(
    selection: EffectiveSelection,
    approvals: &[WorkPackageSpecApprovalFact],
    work_package_spec_state_root: &Sha256Digest,
    attempt_state_root: &Sha256Digest,
    finding_state_root: &Sha256Digest,
    decisions: &crate::finding::FindingDecisionsV1,
    finding_records: u64,
) -> Result<(PlanTransitionProjectionV1, Engine, Sha256Digest), PlanTransitionErrorV1> {
    let EffectiveSelection {
        base_input,
        engine,
        target_plan_provenance_root,
        history,
        target,
        latest,
        effective,
        folds,
        head_overlay_root,
        head_approval_roots: _,
        head_accepted_roots: _,
        last_sequence,
        last_event_digest,
        mut stats,
    } = selection;
    stats.finding_records = finding_records;
    let dependencies = target_dependencies(&base_input, &target)?;
    let current_approvals = effective
        .iter()
        .map(|(work_package, entry)| {
            let proof = &entry.work_package_spec;
            let fact = approvals
                .iter()
                .find(|fact| matches_effective_approval(fact, proof))
                .ok_or_else(upstream)?;
            Ok((work_package.clone(), fact))
        })
        .collect::<Result<BTreeMap<_, _>, PlanTransitionErrorV1>>()?;
    let plan = base_input
        .plans
        .iter()
        .find(|plan| plan.id == target.plan_id && plan.revision == target.revision)
        .ok_or_else(upstream)?;
    let qualifications =
        crate::work_package_spec::WorkPackageSpecCompiler::current_responsibility_qualifications(
            base_input.project.as_ref().ok_or_else(upstream)?,
            plan,
            &current_approvals,
        )
        .map_err(|_| upstream())?;
    let (active_plan_blockers, rows) = effective_rows(
        &engine.compiled().topological_work_packages,
        &dependencies,
        &effective,
        &qualifications,
        decisions,
        &mut stats,
    )?;
    stats.finish()?;
    let mut projection = PlanTransitionProjectionV1 {
        schema_version: 1,
        project_id: history.project_id.clone(),
        target_plan_ref: target,
        target_active_root: engine.compiled().active_root.clone(),
        selection_history: history,
        snapshot_last_sequence: last_sequence,
        snapshot_last_event_digest: last_event_digest,
        latest_selection_sequence: latest.sequence,
        latest_selection_event_digest: latest.event_digest,
        folds,
        head_overlay_root,
        work_package_spec_state_root: work_package_spec_state_root.clone(),
        attempt_state_root: attempt_state_root.clone(),
        finding_state_root: finding_state_root.clone(),
        active_plan_blocker_roots: active_plan_blockers,
        rows,
        projection_root: Sha256Digest::zero(),
        stats,
    };
    projection.projection_root = roots::projection_root(&projection)?;
    roots::verify_projection(&projection)?;
    Ok((projection, engine, target_plan_provenance_root))
}

fn effective_rows(
    topological_work_packages: &[WorkPackageId],
    dependencies: &BTreeMap<WorkPackageId, Vec<WorkPackageId>>,
    effective: &EffectiveMap,
    qualifications: &BTreeMap<
        WorkPackageId,
        crate::work_package_spec::WorkPackageSpecResponsibilityQualificationV1,
    >,
    decisions: &crate::finding::FindingDecisionsV1,
    stats: &mut PlanTransitionStatsV1,
) -> Result<(Vec<Sha256Digest>, Vec<EffectiveWorkPackageRowV1>), PlanTransitionErrorV1> {
    // Index Finding's checked policy result; do not infer obligations from proof provenance.
    let mut active_plan_blockers = decisions.active_plan_blocker_roots().clone();
    for _ in &active_plan_blockers {
        PlanTransitionStatsV1::increment(&mut stats.blocker_index_entries)?;
    }
    let mut work_package_blockers = BTreeMap::<WorkPackageId, Vec<Sha256Digest>>::new();
    for blocker in decisions.work_package_blockers().values() {
        PlanTransitionStatsV1::increment(&mut stats.blocker_lookups)?;
        work_package_blockers
            .entry(blocker.work_package_id().clone())
            .or_default()
            .push(blocker.record_root().clone());
        PlanTransitionStatsV1::increment(&mut stats.blocker_index_entries)?;
    }
    roots::sort_digests(&mut active_plan_blockers);

    let mut rows_by_work_package = BTreeMap::<WorkPackageId, EffectiveWorkPackageRowV1>::new();
    for work_package_id in topological_work_packages {
        let entry = effective.get(work_package_id);
        let qualification = qualifications.get(work_package_id).ok_or_else(upstream)?;
        let mut row_work_package_blockers = Vec::new();
        PlanTransitionStatsV1::increment(&mut stats.blocker_lookups)?;
        if let Some(indexed) = work_package_blockers.get(work_package_id) {
            row_work_package_blockers.extend(indexed.iter().cloned());
        }
        roots::sort_digests(&mut row_work_package_blockers);
        let dependency_work_package_ids = dependencies
            .get(work_package_id)
            .cloned()
            .unwrap_or_default();
        let dependency_ready = dependency_work_package_ids.iter().all(|upstream| {
            rows_by_work_package
                .get(upstream)
                .is_some_and(|row| row.dependency_ready && row.accepted_usable)
        });
        for _ in &dependency_work_package_ids {
            PlanTransitionStatsV1::increment(&mut stats.dependency_edges_visited)?;
        }
        let accepted_usable = entry.and_then(|value| value.accepted.as_ref()).is_some()
            && qualification.is_complete()
            && row_work_package_blockers.is_empty()
            && active_plan_blockers.is_empty();
        let start_eligible = entry.is_some()
            && qualification.is_complete()
            && dependency_ready
            && row_work_package_blockers.is_empty()
            && active_plan_blockers.is_empty();
        let mut row = EffectiveWorkPackageRowV1 {
            work_package_id: work_package_id.clone(),
            work_package_spec: entry.map(|value| value.work_package_spec.clone()),
            accepted: entry.and_then(|value| value.accepted.clone()),
            responsibility_qualification: Some(qualification.clone()),
            active_work_package_blocker_roots: row_work_package_blockers,
            active_plan_blocker_roots: active_plan_blockers.clone(),
            dependency_work_package_ids,
            dependency_ready,
            accepted_usable,
            start_eligible,
            row_root: Sha256Digest::zero(),
        };
        row.row_root = roots::row_root(&row)?;
        rows_by_work_package.insert(work_package_id.clone(), row);
        PlanTransitionStatsV1::increment(&mut stats.work_package_rows_emitted)?;
    }
    let rows = rows_by_work_package.into_values().collect::<Vec<_>>();
    Ok((active_plan_blockers, rows))
}

/// CompilationInput is ordinary candidate data. Bind its declarations to the
/// referenced artifacts of the supplied Store-checked event source before it
/// contributes to a complete public evaluation.
pub(crate) fn validate_compilation_source(
    input: &CompilationInput,
    events: &[StoredEvent],
) -> Result<(), PlanTransitionErrorV1> {
    let observed = compilation_semantic_inventory(input)?;
    let referenced = events
        .iter()
        .flat_map(|event| event.artifacts.iter())
        .map(|artifact| artifact.semantic_digest.clone())
        .collect::<BTreeSet<_>>();
    if observed != referenced {
        return Err(upstream());
    }
    Ok(())
}

fn compilation_semantic_inventory(
    input: &CompilationInput,
) -> Result<BTreeSet<Sha256Digest>, PlanTransitionErrorV1> {
    input.semantic_inventory().map_err(|_| upstream())
}

fn effective_start_input(
    target_plan_ref: &PlanRef,
    rows: &[EffectiveWorkPackageRowV1],
    provenance: &Sha256Digest,
    approvals: &[WorkPackageSpecApprovalFact],
    work_package_id: &WorkPackageId,
) -> Result<EffectiveStartInput, PlanTransitionErrorV1> {
    let row = rows
        .iter()
        .find(|row| row.work_package_id() == work_package_id)
        .ok_or_else(|| work_package_error(work_package_id.clone()))?;
    let proof = row
        .work_package_spec()
        .as_ref()
        .ok_or_else(|| work_package_error(work_package_id.clone()))?;
    if !row.active_work_package_blocker_roots().is_empty()
        && proof.mode() != EffectiveProofModeV1::Direct
    {
        return Err(work_package_error(work_package_id.clone()));
    }
    if !row.responsibilities_current()
        || !row.dependency_ready()
        || !row.active_plan_blocker_roots().is_empty()
    {
        return Err(work_package_error(work_package_id.clone()));
    }
    if row.active_work_package_blocker_roots().is_empty() && !row.start_eligible() {
        return Err(work_package_error(work_package_id.clone()));
    }
    let fact = matching_start_approval(row, approvals, work_package_id)?;
    let mut dependency_readiness_roots = Vec::new();
    for dependency_work_package_id in row.dependency_work_package_ids() {
        let dependency = rows
            .iter()
            .find(|row| row.work_package_id() == dependency_work_package_id)
            .ok_or_else(|| work_package_error(work_package_id.clone()))?;
        if !dependency.accepted_usable() {
            return Err(work_package_error(work_package_id.clone()));
        }
        let accepted = dependency
            .accepted()
            .as_ref()
            .ok_or_else(|| work_package_error(work_package_id.clone()))?;
        dependency_readiness_roots.push(accepted.attempt_readiness_root().clone());
    }
    dependency_readiness_roots.sort();
    dependency_readiness_roots.dedup();
    Ok(EffectiveStartInput {
        target_plan_ref: target_plan_ref.clone(),
        target_plan_provenance_root: provenance.clone(),
        work_package_spec_ref: proof.work_package_spec_ref().clone(),
        effective_work_package_spec_root: proof.effective_work_package_spec_root().clone(),
        readiness: fact.readiness.clone(),
        dependency_readiness_roots,
        row_root: row.row_root().clone(),
        work_package_blocked: !row.active_work_package_blocker_roots().is_empty(),
    })
}

fn matching_start_approval<'a>(
    row: &EffectiveWorkPackageRowV1,
    approvals: &'a [WorkPackageSpecApprovalFact],
    work_package_id: &WorkPackageId,
) -> Result<&'a WorkPackageSpecApprovalFact, PlanTransitionErrorV1> {
    let proof = row
        .work_package_spec()
        .as_ref()
        .ok_or_else(|| work_package_error(work_package_id.clone()))?;
    approvals
        .iter()
        .find(|fact| matches_effective_approval(fact, proof))
        .ok_or_else(|| work_package_error(work_package_id.clone()))
}

fn matches_effective_approval(
    fact: &WorkPackageSpecApprovalFact,
    proof: &EffectiveWorkPackageSpecProofV1,
) -> bool {
    fact.sequence == *proof.source_event_sequence()
        && fact.plan_ref == *proof.source_plan_ref()
        && fact.readiness.work_package_spec_ref() == proof.work_package_spec_ref()
        && fact.readiness.readiness_root() == proof.readiness_root()
        && fact.readiness.approved_record_root() == proof.approved_record_root()
        && fact.readiness.approval_authorization_root() == proof.approval_authorization_root()
}

fn effective_attempt_record<'a>(
    evaluated: &'a PlanTransitionEvaluationV1,
    attempt_id: &AttemptId,
) -> Result<&'a crate::AttemptRecordV1, PlanTransitionErrorV1> {
    let record = evaluated
        .attempts
        .state
        .record(attempt_id)
        .ok_or_else(|| attempt_error(attempt_id.clone()))?;
    validate_effective_record(&evaluated.read, record)?;
    Ok(record)
}

fn validate_effective_record(
    evaluated: &PlanTransitionReadEvaluationV1,
    record: &crate::AttemptRecordV1,
) -> Result<(), PlanTransitionErrorV1> {
    validate_effective_record_parts(
        evaluated.projection.target_plan_ref(),
        evaluated.projection.projection_root(),
        evaluated.projection.rows(),
        &evaluated.target_plan_provenance_root,
        record,
    )
}

fn validate_effective_record_parts(
    target_plan_ref: &PlanRef,
    projection_root: &Sha256Digest,
    rows: &[EffectiveWorkPackageRowV1],
    target_plan_provenance_root: &Sha256Digest,
    record: &crate::AttemptRecordV1,
) -> Result<(), PlanTransitionErrorV1> {
    let attempt_id = &record.attempt().id;
    if record.attempt().plan != *target_plan_ref {
        return Err(PlanTransitionErrorV1::new(
            PlanTransitionErrorCodeV1::EffectiveProjectionStale,
            Some(PlanTransitionObjectKeyV1::Projection {
                projection_root: Some(projection_root.clone()),
            }),
        ));
    }
    let row = rows
        .iter()
        .find(|row| row.work_package_id() == &record.attempt().work_package_spec.work_package_id)
        .ok_or_else(|| attempt_error(attempt_id.clone()))?;
    let proof = row
        .work_package_spec()
        .as_ref()
        .ok_or_else(|| attempt_error(attempt_id.clone()))?;
    let dependency_not_ready =
        row.dependency_work_package_ids()
            .iter()
            .any(|dependency_work_package_id| {
                rows.iter()
                    .find(|row| row.work_package_id() == dependency_work_package_id)
                    .is_none_or(|dependency| !dependency.accepted_usable())
            });
    if proof.work_package_spec_ref() != &record.attempt().work_package_spec
        || !row.responsibilities_current()
        || proof.effective_work_package_spec_root() != record.work_package_spec_readiness_root()
        || target_plan_provenance_root != record.plan_provenance_root()
        || !row.active_plan_blocker_roots().is_empty()
        || (!row.active_work_package_blocker_roots().is_empty()
            && proof.mode() != EffectiveProofModeV1::Direct)
        || !row.dependency_ready()
        || dependency_not_ready
    {
        return Err(PlanTransitionErrorV1::new(
            PlanTransitionErrorCodeV1::EffectiveProjectionStale,
            Some(PlanTransitionObjectKeyV1::Attempt {
                attempt_id: Some(attempt_id.clone()),
            }),
        ));
    }
    Ok(())
}

pub(super) fn work_package_error(work_package_id: WorkPackageId) -> PlanTransitionErrorV1 {
    PlanTransitionErrorV1::new(
        PlanTransitionErrorCodeV1::EffectiveWorkPackageNotReady,
        Some(PlanTransitionObjectKeyV1::WorkPackage {
            work_package_id: Some(work_package_id),
        }),
    )
}

fn attempt_error(attempt_id: AttemptId) -> PlanTransitionErrorV1 {
    PlanTransitionErrorV1::new(
        PlanTransitionErrorCodeV1::CommandNotAllowed,
        Some(PlanTransitionObjectKeyV1::Attempt {
            attempt_id: Some(attempt_id),
        }),
    )
}

fn actor_error(actor: ActorRef) -> PlanTransitionErrorV1 {
    PlanTransitionErrorV1::new(
        PlanTransitionErrorCodeV1::ActorMismatch,
        Some(PlanTransitionObjectKeyV1::Actor { actor: Some(actor) }),
    )
}

pub(super) fn action_error(intent: &ExecutionCommandIntentV1) -> PlanTransitionErrorV1 {
    PlanTransitionErrorV1::new(
        PlanTransitionErrorCodeV1::CommandNotAllowed,
        Some(PlanTransitionObjectKeyV1::Action {
            action: Some(
                match intent {
                    ExecutionCommandIntentV1::Start { .. } => "start",
                    ExecutionCommandIntentV1::Checkpoint { .. } => "checkpoint",
                    ExecutionCommandIntentV1::Submit { .. } => "submit",
                    ExecutionCommandIntentV1::RecordReview { .. } => "record_review",
                    ExecutionCommandIntentV1::Resume { .. } => "resume",
                    ExecutionCommandIntentV1::Abort { .. } => "abort",
                }
                .to_owned(),
            ),
        }),
    )
}

fn selection_history(
    planning: &PlanningSelectionTimeline,
    stats: &mut PlanTransitionStatsV1,
) -> Result<SelectionHistoryV1, PlanTransitionErrorV1> {
    let mut occurrences = Vec::new();
    let mut previous_sequence = 0_u64;
    let mut previous_plan: Option<PlanRef> = None;
    for fact in planning.occurrences() {
        PlanTransitionStatsV1::increment(&mut stats.selection_events)?;
        if fact.sequence == 0 || fact.sequence <= previous_sequence {
            return Err(selection_error(
                PlanTransitionErrorCodeV1::InvalidSelectionEvent,
                Some(fact.sequence),
            ));
        }
        if fact.previous_selection != previous_plan {
            return Err(selection_error(
                PlanTransitionErrorCodeV1::SelectionChainMismatch,
                Some(fact.sequence),
            ));
        }
        let mut occurrence = SelectionOccurrenceV1 {
            sequence: fact.sequence,
            previous_selection: fact.previous_selection.clone(),
            selected_plan: fact.selected_plan.clone(),
            event_digest: fact.event_digest.clone(),
            occurrence_root: Sha256Digest::zero(),
        };
        occurrence.occurrence_root = roots::occurrence_root(&occurrence)?;
        previous_sequence = fact.sequence;
        previous_plan = Some(fact.selected_plan.clone());
        occurrences.push(occurrence);
    }
    if previous_plan.as_ref() != planning.selected_plan() {
        return Err(selection_error(
            PlanTransitionErrorCodeV1::SelectionChainMismatch,
            occurrences.last().map(|item| item.sequence),
        ));
    }
    let mut history = SelectionHistoryV1 {
        schema_version: 1,
        project_id: planning.project_id().clone(),
        latest_sequence: occurrences.last().map(|item| item.sequence),
        current_target: occurrences.last().map(|item| item.selected_plan.clone()),
        occurrences,
        history_root: Sha256Digest::zero(),
    };
    history.history_root = roots::history_root(&history)?;
    Ok(history)
}

fn require_approved_target(
    planning: &crate::planning::draft::PlanningState,
    target: &PlanRef,
) -> Result<(), PlanTransitionErrorV1> {
    let approved = planning
        .plans
        .get(&target.plan_id)
        .into_iter()
        .flatten()
        .any(|record| {
            record.reference == *target && record.state == keelume_model::DeclarationState::Approved
        });
    if !approved {
        return Err(target_not_approved(target));
    }
    Ok(())
}

fn approval_index(
    facts: &[WorkPackageSpecApprovalFact],
) -> Result<ApprovalIndex, PlanTransitionErrorV1> {
    let mut index = ApprovalIndex::new();
    let mut previous = 0_u64;
    for fact in facts {
        if fact.sequence == 0 || fact.sequence <= previous {
            return Err(PlanTransitionErrorV1::new(
                PlanTransitionErrorCodeV1::WorkPackageSpecTimelineMismatch,
                Some(PlanTransitionObjectKeyV1::WorkPackageSpec {
                    work_package_spec_ref: Some(fact.readiness.work_package_spec_ref().clone()),
                }),
            ));
        }
        previous = fact.sequence;
        index
            .entry((
                plan_key(&fact.plan_ref),
                fact.readiness.work_package_id().clone(),
            ))
            .or_default()
            .push(fact.clone());
    }
    Ok(index)
}

fn accepted_index(facts: &[AttemptAcceptedFact]) -> Result<AcceptedIndex, PlanTransitionErrorV1> {
    let mut index = AcceptedIndex::new();
    let mut previous = 0_u64;
    for fact in facts {
        if fact.sequence == 0 || fact.sequence <= previous {
            return Err(PlanTransitionErrorV1::new(
                PlanTransitionErrorCodeV1::AttemptTimelineMismatch,
                Some(PlanTransitionObjectKeyV1::Attempt {
                    attempt_id: Some(fact.readiness.attempt_id().clone()),
                }),
            ));
        }
        previous = fact.sequence;
        index
            .entry((
                plan_key(fact.readiness.plan_ref()),
                work_package_spec_key(fact.readiness.work_package_spec_ref()),
            ))
            .or_default()
            .push(fact.clone());
    }
    Ok(index)
}

#[allow(clippy::too_many_arguments)]
fn direct_map(
    approvals: &ApprovalIndex,
    accepted: &AcceptedIndex,
    plan_ref: &PlanRef,
    cutoff: u64,
    selection_sequence: u64,
    target_work_packages: &BTreeSet<WorkPackageId>,
    stats: &mut PlanTransitionStatsV1,
) -> Result<EffectiveMap, PlanTransitionErrorV1> {
    let mut output = EffectiveMap::new();
    let expected_plan = plan_key(plan_ref);
    for ((plan, work_package_id), facts) in approvals {
        if plan != &expected_plan || !target_work_packages.contains(work_package_id) {
            continue;
        }
        let Some(fact) = facts.iter().rev().find(|fact| fact.sequence <= cutoff) else {
            continue;
        };
        let mut work_package_spec = EffectiveWorkPackageSpecProofV1 {
            mode: EffectiveProofModeV1::Direct,
            work_package_id: work_package_id.clone(),
            target_plan_ref: plan_ref.clone(),
            source_plan_ref: plan_ref.clone(),
            source_selection_sequence: selection_sequence,
            source_event_sequence: fact.sequence,
            carried_selection_sequences: Vec::new(),
            provenance_plan_refs: vec![plan_ref.clone()],
            work_package_spec_ref: fact.readiness.work_package_spec_ref().clone(),
            work_package_spec_semantic_digest: fact
                .readiness
                .work_package_spec_semantic_digest()
                .clone(),
            approved_record_root: fact.readiness.approved_record_root().clone(),
            approval_authorization_root: fact.readiness.approval_authorization_root().clone(),
            readiness_root: fact.readiness.readiness_root().clone(),
            effective_work_package_spec_root: Sha256Digest::zero(),
        };
        work_package_spec.effective_work_package_spec_root =
            roots::work_package_spec_root(&work_package_spec)?;
        let accepted = latest_accepted(
            accepted,
            plan_ref,
            work_package_spec.work_package_spec_ref(),
            cutoff,
        )
        .map(|fact| direct_accepted(fact, &work_package_spec))
        .transpose()?;
        output.insert(
            work_package_id.clone(),
            EffectiveEntry {
                work_package_spec,
                accepted,
            },
        );
        PlanTransitionStatsV1::increment(&mut stats.direct_work_package_overlays)?;
    }
    Ok(output)
}

fn source_overlay(
    previous: &EffectiveMap,
    direct: EffectiveMap,
    accepted_index: &AcceptedIndex,
    source_plan: &PlanRef,
    cutoff: u64,
) -> Result<EffectiveMap, PlanTransitionErrorV1> {
    let mut output = previous.clone();
    for (work_package_id, entry) in direct {
        output.insert(work_package_id, entry);
    }
    for entry in output.values_mut() {
        if let Some(fact) = latest_accepted(
            accepted_index,
            source_plan,
            entry.work_package_spec.work_package_spec_ref(),
            cutoff,
        ) {
            entry.accepted = Some(direct_accepted(fact, &entry.work_package_spec)?);
        } else if entry.accepted.as_ref().is_some_and(|accepted| {
            accepted.work_package_spec_ref == entry.work_package_spec.work_package_spec_ref
                && accepted.effective_work_package_spec_root
                    == entry.work_package_spec.effective_work_package_spec_root
        }) {
            // The exact prior capability remains bound to the unchanged source proof.
        } else {
            entry.accepted = None;
        }
    }
    Ok(output)
}

fn latest_accepted<'a>(
    index: &'a AcceptedIndex,
    plan_ref: &PlanRef,
    work_package_spec_ref: &WorkPackageSpecRef,
    cutoff: u64,
) -> Option<&'a AttemptAcceptedFact> {
    index
        .get(&(
            plan_key(plan_ref),
            work_package_spec_key(work_package_spec_ref),
        ))
        .and_then(|facts| facts.iter().rev().find(|fact| fact.sequence <= cutoff))
}

fn direct_accepted(
    fact: &AttemptAcceptedFact,
    work_package_spec: &EffectiveWorkPackageSpecProofV1,
) -> Result<EffectiveAcceptedCapabilityV1, PlanTransitionErrorV1> {
    if fact.readiness.work_package_spec_ref() != &work_package_spec.work_package_spec_ref
        || fact.readiness.plan_ref() != &work_package_spec.target_plan_ref
    {
        return Err(PlanTransitionErrorV1::new(
            PlanTransitionErrorCodeV1::AttemptTimelineMismatch,
            Some(PlanTransitionObjectKeyV1::Attempt {
                attempt_id: Some(fact.readiness.attempt_id().clone()),
            }),
        ));
    }
    let mut accepted = EffectiveAcceptedCapabilityV1 {
        mode: EffectiveProofModeV1::Direct,
        target_plan_ref: work_package_spec.target_plan_ref.clone(),
        source_plan_ref: work_package_spec.target_plan_ref.clone(),
        source_event_sequence: fact.sequence,
        carried_selection_sequences: Vec::new(),
        attempt_id: fact.readiness.attempt_id().clone(),
        work_package_spec_ref: fact.readiness.work_package_spec_ref().clone(),
        attempt_readiness_root: fact.readiness.readiness_root().clone(),
        accepted_record_root: fact.readiness.accepted_record_root().clone(),
        effective_work_package_spec_root: work_package_spec
            .effective_work_package_spec_root
            .clone(),
        effective_accepted_root: Sha256Digest::zero(),
    };
    accepted.effective_accepted_root = roots::accepted_root(&accepted)?;
    Ok(accepted)
}

fn carry_entry(
    entry: &EffectiveEntry,
    target: &PlanRef,
    sequence: u64,
) -> Result<EffectiveEntry, PlanTransitionErrorV1> {
    let mut work_package_spec = entry.work_package_spec.clone();
    work_package_spec.mode = EffectiveProofModeV1::Carried;
    work_package_spec.target_plan_ref = target.clone();
    work_package_spec.carried_selection_sequences.push(sequence);
    work_package_spec.provenance_plan_refs.push(target.clone());
    work_package_spec.effective_work_package_spec_root =
        roots::work_package_spec_root(&work_package_spec)?;
    let accepted = entry
        .accepted
        .as_ref()
        .filter(|accepted| {
            accepted.work_package_spec_ref == work_package_spec.work_package_spec_ref
        })
        .map(|source| {
            let mut accepted = source.clone();
            accepted.mode = EffectiveProofModeV1::Carried;
            accepted.target_plan_ref = target.clone();
            accepted.carried_selection_sequences.push(sequence);
            accepted.effective_work_package_spec_root =
                work_package_spec.effective_work_package_spec_root.clone();
            accepted.effective_accepted_root = roots::accepted_root(&accepted)?;
            Ok::<_, PlanTransitionErrorV1>(accepted)
        })
        .transpose()?;
    Ok(EffectiveEntry {
        work_package_spec,
        accepted,
    })
}

fn compile_selection(
    base: &CompilationInput,
    plan_ref: Option<&PlanRef>,
    entries: &EffectiveMap,
    reusable: Option<Engine>,
    precompiled: Option<&Engine>,
    stats: &mut PlanTransitionStatsV1,
) -> Result<Engine, PlanTransitionErrorV1> {
    let mut selection = ActiveSelection {
        selected_plan: plan_ref.cloned(),
        work_package_specs: entries
            .values()
            .map(|entry| entry.work_package_spec.work_package_spec_ref.clone())
            .collect(),
    };
    selection.work_package_specs.sort_by(|left, right| {
        (
            left.work_package_id.as_str().as_bytes(),
            left.revision.get(),
        )
            .cmp(&(
                right.work_package_id.as_str().as_bytes(),
                right.revision.get(),
            ))
    });
    // Private callers pass only a graph compiled from this invocation's base.
    // Proof provenance is still folded independently; it is not a cache key.
    let reusable = match reusable {
        Some(engine) if engine.compiled().input.selection == selection => return Ok(engine),
        other => other,
    };
    // Unlike the private previous_engine chain, this candidate may have been
    // compiled before the fold. Compare complete typed declarations, including
    // provenance and inactive content, not only IDs, semantic digests or roots.
    // A mismatch must never replace the base input used by the normal compiler.
    if let Some(engine) = precompiled {
        let input = &engine.compiled().input;
        if input.selection == selection
            && input.project == base.project
            && input.surveys == base.surveys
            && input.plans == base.plans
            && input.work_package_specs == base.work_package_specs
        {
            return Ok(engine.clone());
        }
    }
    let mut input = match reusable {
        Some(engine) => engine.into_input(),
        None => base.clone(),
    };
    input.selection = selection;
    PlanTransitionStatsV1::increment(&mut stats.compilation_runs)?;
    Engine::from_input(input).map_err(|_| {
        PlanTransitionErrorV1::new(
            PlanTransitionErrorCodeV1::TargetCandidateInvalid,
            Some(PlanTransitionObjectKeyV1::Plan {
                plan_ref: plan_ref.cloned(),
            }),
        )
    })
}

fn plan_work_packages(
    input: &CompilationInput,
    reference: &PlanRef,
) -> Result<BTreeSet<WorkPackageId>, PlanTransitionErrorV1> {
    let plan = input
        .plans
        .iter()
        .find(|plan| plan.id == reference.plan_id && plan.revision == reference.revision)
        .ok_or_else(|| target_not_approved(reference))?;
    let mut work_packages = BTreeSet::new();
    for milestone in &plan.milestones {
        work_packages.extend(milestone.work_package_ids.iter().cloned());
    }
    work_packages.extend(plan.selected_frontier.iter().cloned());
    work_packages.extend(
        plan.requirements
            .iter()
            .map(|value| value.owner_work_package_id.clone()),
    );
    for edge in &plan.execution_dependencies {
        work_packages.insert(edge.upstream_work_package_id.clone());
        work_packages.insert(edge.downstream_work_package_id.clone());
    }
    Ok(work_packages)
}

#[cfg(test)]
#[test]
fn selection_reuse_requires_complete_catalog_and_selection() {
    use keelume_model::{
        DeclarationState, ModelSchemaVersion, OpaqueLocator, Project, Revision, SourceKind,
        SourceRef, SurveyDraftRevision, SurveyId, ValidatedText,
    };
    let project = Project {
        schema_version: ModelSchemaVersion::V1,
        id: ProjectId::new("REUSE").unwrap(),
        name: ValidatedText::new("Same-call graph reuse").unwrap(),
    };
    let mut input = CompilationInput::new(ActiveSelection {
        selected_plan: None,
        work_package_specs: Vec::new(),
    });
    input.project = Some(project.clone());
    input.surveys.push(SurveyDraftRevision {
        schema_version: ModelSchemaVersion::V1,
        id: SurveyId::new("HISTORY").unwrap(),
        project_id: project.id,
        revision: Revision::new(1).unwrap(),
        state: DeclarationState::Superseded,
        body: ValidatedText::new("Inactive declaration").unwrap(),
        sources: Vec::new(),
    });
    let raw = Engine::from_input(input.clone()).unwrap();
    let evaluate = |base: &CompilationInput, plan: Option<&PlanRef>, candidate| {
        let mut stats = PlanTransitionStatsV1::default();
        let result = compile_selection(
            base,
            plan,
            &EffectiveMap::new(),
            None,
            candidate,
            &mut stats,
        );
        (result, stats.compilation_runs)
    };
    let (matched, runs) = evaluate(&input, None, Some(&raw));
    assert_eq!(matched.unwrap().compiled(), raw.compiled());
    assert_eq!(runs, 0);

    // Same IDs, selection, active root and semantic projection, but different
    // inactive provenance. The borrowed candidate must not replace base data.
    input.surveys[0].sources.push(SourceRef {
        kind: SourceKind::File,
        locator: OpaqueLocator::new("different-source.md").unwrap(),
        observed_digest: None,
    });
    let (ordinary, _) = evaluate(&input, None, None);
    let ordinary = ordinary.unwrap();
    assert_eq!(ordinary.compiled().active_root, raw.compiled().active_root);
    let (mismatched, runs) = evaluate(&input, None, Some(&raw));
    assert_eq!(mismatched.unwrap().compiled(), ordinary.compiled());
    assert_eq!(runs, 1);

    let unknown = PlanRef {
        plan_id: keelume_model::PlanId::new("ABSENT").unwrap(),
        revision: Revision::new(1).unwrap(),
    };
    let base = &raw.compiled().input;
    let (ordinary, _) = evaluate(base, Some(&unknown), None);
    let (mismatched, runs) = evaluate(base, Some(&unknown), Some(&raw));
    assert_eq!(mismatched.unwrap_err(), ordinary.unwrap_err());
    assert_eq!(runs, 1);
}

fn target_dependencies(
    input: &CompilationInput,
    reference: &PlanRef,
) -> Result<BTreeMap<WorkPackageId, Vec<WorkPackageId>>, PlanTransitionErrorV1> {
    let plan = input
        .plans
        .iter()
        .find(|plan| plan.id == reference.plan_id && plan.revision == reference.revision)
        .ok_or_else(|| target_not_approved(reference))?;
    let mut output = BTreeMap::<WorkPackageId, Vec<WorkPackageId>>::new();
    for edge in &plan.execution_dependencies {
        output
            .entry(edge.downstream_work_package_id.clone())
            .or_default()
            .push(edge.upstream_work_package_id.clone());
    }
    for values in output.values_mut() {
        roots::sort_work_package_ids(values);
    }
    Ok(output)
}

fn selection_error(
    code: PlanTransitionErrorCodeV1,
    sequence: Option<u64>,
) -> PlanTransitionErrorV1 {
    PlanTransitionErrorV1::new(
        code,
        Some(PlanTransitionObjectKeyV1::Selection { sequence }),
    )
}

fn target_not_approved(plan_ref: &PlanRef) -> PlanTransitionErrorV1 {
    PlanTransitionErrorV1::new(
        PlanTransitionErrorCodeV1::SelectionTargetNotApproved,
        Some(PlanTransitionObjectKeyV1::Plan {
            plan_ref: Some(plan_ref.clone()),
        }),
    )
}

fn upstream() -> PlanTransitionErrorV1 {
    PlanTransitionErrorV1::new(PlanTransitionErrorCodeV1::UpstreamAuthority, None)
}

fn stats_overflow() -> PlanTransitionErrorV1 {
    PlanTransitionErrorV1::new(PlanTransitionErrorCodeV1::StatsOverflow, None)
}

fn plan_key(reference: &PlanRef) -> PlanKey {
    (
        reference.plan_id.as_str().to_owned(),
        reference.revision.get(),
    )
}

fn work_package_spec_key(reference: &WorkPackageSpecRef) -> WorkPackageSpecKey {
    (
        reference.work_package_id.as_str().to_owned(),
        reference.revision.get(),
    )
}

impl PlanTransitionEvaluationV1 {
    /// Rejection-only work_package selector before the shell's start-workset observation.
    pub fn check_start_work_package(
        &self,
        work_package_id: &WorkPackageId,
    ) -> Result<Option<keelume_model::WorksetPolicyV1>, PlanTransitionErrorV1> {
        effective_start_input(
            self.read.projection.target_plan_ref(),
            self.read.projection.rows(),
            &self.read.target_plan_provenance_root,
            &self.read.work_package_specs.approvals,
            work_package_id,
        )
        .map(|input| input.readiness.workset_policy().clone())
    }

    pub fn start_continuation_basis(
        &self,
        work_package: &WorkPackageId,
        actor: &ActorRef,
        requested: Option<&AttemptId>,
    ) -> Result<Option<crate::attempt::start::AttemptContinuationBasisV1>, PlanTransitionErrorV1>
    {
        let policy = self.check_start_work_package(work_package)?;
        crate::attempt::start::continuation_basis(
            &self.attempts.state,
            work_package,
            actor,
            policy.as_ref(),
            requested,
        )
        .map_err(|cause| work_package_error(work_package.clone()).with_attempt_cause(cause))
    }

    pub fn start_allowed_paths(
        &self,
        work_package: &WorkPackageId,
    ) -> Result<Vec<keelume_model::RepoRelativePath>, PlanTransitionErrorV1> {
        effective_start_input(
            self.read.projection.target_plan_ref(),
            self.read.projection.rows(),
            &self.read.target_plan_provenance_root,
            &self.read.work_package_specs.approvals,
            work_package,
        )
        .map(|input| input.readiness.allowed_paths().clone())
    }

    pub fn prepare_pending_start(
        &self,
        actor: ActorRef,
        attempt_id: AttemptId,
        work_package_id: WorkPackageId,
        codex_task_source: Option<keelume_model::SourceRef>,
        workspace: &keelume_model::workspace::CapsuleWorkspaceFactsV1,
        observations: &crate::attempt::workspace::AttemptWorksetObservationsV1,
    ) -> Result<PreparedEffectiveAttemptStartV1, PlanTransitionErrorV1> {
        self.prepare_pending_start_continuing(
            actor,
            attempt_id,
            work_package_id,
            codex_task_source,
            workspace,
            observations,
            None,
        )
    }

    pub fn prepare_pending_start_continuing(
        &self,
        actor: ActorRef,
        attempt_id: AttemptId,
        work_package_id: WorkPackageId,
        codex_task_source: Option<keelume_model::SourceRef>,
        workspace: &keelume_model::workspace::CapsuleWorkspaceFactsV1,
        observations: &crate::attempt::workspace::AttemptWorksetObservationsV1,
        continuation: Option<&crate::attempt::start::AttemptContinuationFactsV1>,
    ) -> Result<PreparedEffectiveAttemptStartV1, PlanTransitionErrorV1> {
        prepare_pending_start_from_source(
            ActionSource::Full(self),
            &self.read.work_package_specs.approvals,
            actor,
            attempt_id,
            work_package_id,
            codex_task_source,
            workspace,
            observations,
            continuation,
        )
    }
}

impl PlanTransitionCurrentEvaluationV1 {
    pub fn check_start_work_package(
        &self,
        work_packages: &crate::work_package_spec::WorkPackageSpecApprovalHistoryV1,
        work_package: &WorkPackageId,
    ) -> Result<Option<keelume_model::WorksetPolicyV1>, PlanTransitionErrorV1> {
        if work_packages.project_id() != self.projection.project_id()
            || work_packages.owner_root() != self.projection.work_package_spec_state_root()
            || work_packages.source().sequence != *self.projection.snapshot_last_sequence()
            || work_packages.source().event_digest.as_ref()
                != self.projection.snapshot_last_event_digest().as_ref()
        {
            return Err(upstream());
        }
        effective_start_input(
            self.projection.target_plan_ref(),
            self.projection.rows(),
            &self.provenance,
            work_packages.approvals(),
            work_package,
        )
        .map(|input| input.readiness.workset_policy().clone())
    }

    pub fn prepare_pending_start(
        &self,
        work_packages: &crate::work_package_spec::WorkPackageSpecApprovalHistoryV1,
        inventory: &crate::attempt::replay::AttemptCurrentInventory,
        head: &crate::finding::FindingHeadFactsV1,
        findings: &crate::finding::FindingCurrentV1,
        actor: ActorRef,
        attempt_id: AttemptId,
        work_package_id: WorkPackageId,
        codex_task_source: Option<keelume_model::SourceRef>,
        workspace: &keelume_model::workspace::CapsuleWorkspaceFactsV1,
        observations: &crate::attempt::workspace::AttemptWorksetObservationsV1,
    ) -> Result<PreparedEffectiveAttemptStartV1, PlanTransitionErrorV1> {
        self.check_start_work_package(work_packages, &work_package_id)?;
        validate_capsule_inventory(
            inventory,
            self.projection.project_id(),
            self.projection.attempt_state_root(),
            *self.projection.snapshot_last_sequence(),
            self.projection.snapshot_last_event_digest().as_ref(),
            &attempt_id,
        )?;
        prepare_pending_start_from_source(
            ActionSource::Current {
                evaluated: self,
                inventory,
                head,
                findings,
            },
            work_packages.approvals(),
            actor,
            attempt_id,
            work_package_id,
            codex_task_source,
            workspace,
            observations,
            None,
        )
    }
}

fn prepare_pending_start_from_source(
    source: ActionSource<'_>,
    approvals: &[WorkPackageSpecApprovalFact],
    actor: ActorRef,
    attempt_id: AttemptId,
    work_package_id: WorkPackageId,
    codex_task_source: Option<keelume_model::SourceRef>,
    workspace: &keelume_model::workspace::CapsuleWorkspaceFactsV1,
    observations: &crate::attempt::workspace::AttemptWorksetObservationsV1,
    continuation: Option<&crate::attempt::start::AttemptContinuationFactsV1>,
) -> Result<PreparedEffectiveAttemptStartV1, PlanTransitionErrorV1> {
    use crate::attempt::start::AttemptStartFacts;
    let (engine, projection, provenance, attempts) = match &source {
        ActionSource::Full(evaluated) => (
            &evaluated.read.engine,
            &evaluated.read.projection,
            &evaluated.read.target_plan_provenance_root,
            AttemptStartFacts::Full(&evaluated.attempts.state),
        ),
        ActionSource::Current {
            evaluated,
            inventory,
            ..
        } => (
            &evaluated.engine,
            &evaluated.projection,
            &evaluated.provenance,
            AttemptStartFacts::Current(inventory),
        ),
    };
    let input = effective_start_input(
        projection.target_plan_ref(),
        projection.rows(),
        provenance,
        approvals,
        &work_package_id,
    )?;
    let prepared = crate::attempt::prepare_effective_start_quote(
        workspace,
        observations,
        attempts,
        actor.clone(),
        attempt_id.clone(),
        input.target_plan_ref.clone(),
        &input.readiness,
        input.target_plan_provenance_root,
        input.effective_work_package_spec_root,
        input.dependency_readiness_roots,
        codex_task_source,
        continuation,
    )
    .map_err(|cause| work_package_error(work_package_id.clone()).with_attempt_cause(cause))?;
    let pending =
        PlanTransitionService::pending_capsule_from_prepared(engine, projection, &prepared)
            .map_err(|_| work_package_error(work_package_id.clone()))?;
    let finding_pending_authorization_root = if input.work_package_blocked {
        let authorization = match &source {
            ActionSource::Full(evaluated) => evaluated.read.finding.authorize_pending_start(
                engine,
                &evaluated.read.finding_evaluation,
                &pending,
            ),
            ActionSource::Current {
                evaluated,
                inventory,
                head,
                findings,
            } => findings.authorize_current_pending_start(
                engine,
                head,
                &evaluated.finding,
                inventory,
                &pending,
            ),
        }
        .map_err(|_| {
            action_error(&ExecutionCommandIntentV1::Start {
                attempt_id: attempt_id.clone(),
            })
        })?;
        Some(authorization.authorization_root().clone())
    } else {
        None
    };
    let mut receipt = super::PlanTransitionPendingDecisionReceiptV1 {
        schema_version: 1,
        target_plan_ref: input.target_plan_ref,
        work_package_spec_ref: input.work_package_spec_ref,
        effective_projection_root: projection.projection_root().clone(),
        effective_row_root: input.row_root,
        attempt_quote_root: pending.quote().quote_root().clone(),
        execution_capsule_digest: pending.capsule().capsule_digest().clone(),
        capsule_authorization_root: pending.authorization().authorization_root().clone(),
        finding_pending_authorization_root: finding_pending_authorization_root.clone(),
        decision_receipt_root: Sha256Digest::zero(),
    };
    receipt.decision_receipt_root = roots::receipt_root(&receipt)?;
    Ok(PreparedEffectiveAttemptStartV1 {
        pending: PlanTransitionPendingStartV1 {
            pending,
            receipt,
            finding_pending_authorization_root,
        },
        prepared,
    })
}

pub struct PreparedEffectiveAttemptStartV1 {
    pending: PlanTransitionPendingStartV1,
    prepared: crate::attempt::PreparedStartQuote,
}
impl PreparedEffectiveAttemptStartV1 {
    pub fn delivery_base_commit(&self) -> &keelume_model::GitCommitId {
        self.prepared
            .continuation
            .as_ref()
            .map(|basis| basis.base_commit())
            .unwrap_or(&self.prepared.workspace_receipt.binding().base_commit)
    }
    pub fn previous_participant_basis_root(&self) -> Option<&Sha256Digest> {
        self.prepared
            .continuation
            .as_ref()
            .map(|basis| basis.participant_basis().root())
    }
    pub fn pending(&self) -> &PlanTransitionPendingStartV1 {
        &self.pending
    }
    pub fn into_pending(self) -> PlanTransitionPendingStartV1 {
        self.pending
    }
    fn into_parts(
        self,
    ) -> (
        PlanTransitionPendingStartV1,
        crate::attempt::PreparedStartQuote,
    ) {
        (self.pending, self.prepared)
    }
}

// Effective authorization composes the sealed Attempt opening with this owner's
// checked producers. Attempt retains workspace policy, local reducers and wire.
impl PreparedAttemptCommandV1 {
    pub fn prepare_start(
        self,
        checked: PreparedEffectiveAttemptStartV1,
    ) -> Result<PreparedAttemptEventV1, AttemptErrorV1> {
        self.check_start()?;
        let (effective_pending, prepared) = checked.into_parts();
        self.check_prepared_start(&prepared)?;
        let AttemptCommandV1::Start {
            quote,
            capsule_authorization: authorization,
            ..
        } = &self.envelope().command
        else {
            return Err(AttemptErrorV1::upstream("attempt_start_route"));
        };
        if authorization.start_quote_root() != quote.quote_root()
            || effective_pending.authorization() != authorization
        {
            return Err(AttemptErrorV1::local(
                AttemptErrorCodeV1::CapsuleAuthorizationMismatch,
                Some(AttemptObjectKeyV1::CapsuleAuthorization(Some(
                    authorization.authorization_root().clone(),
                ))),
            ));
        }
        // The authorization's canonical root must still be checked after the
        // effective equality above, and before confirmation/local event creation.
        self.prepare_start_event(prepared)
    }

    pub fn prepare_action(
        self,
        effective: &EffectiveAttemptActionV1,
        facts: &AttemptActionFactsV1,
    ) -> Result<PreparedAttemptEventV1, AttemptErrorV1> {
        let current = self.current_record()?;
        let intent = self.effective_intent()?;
        effective
            .validate_for(current, &self.envelope().actor, &intent)
            .map_err(|_| {
                AttemptErrorV1::local(
                    AttemptErrorCodeV1::WorkPackageSpecNotCurrent,
                    Some(AttemptObjectKeyV1::WorkPackageSpec(Some(
                        current.attempt().work_package_spec.clone(),
                    ))),
                )
            })?;
        self.prepare_workspace_action(facts)
    }

    /// Explicit rebind consumes the real effective selection and Finding gate,
    /// without constructing a Capsule against the obsolete physical binding.
    pub fn prepare_effective_rebind(
        self,
        evaluated: &PlanTransitionEvaluationV1,
        facts: &crate::attempt::workspace::AttemptRecoveryTargetFactsV1,
    ) -> Result<PreparedAttemptEventV1, AttemptErrorV1> {
        let current = self.current_record()?;
        let AttemptCommandV1::Recover { request } = &self.envelope().command else {
            return Err(AttemptErrorV1::upstream("recovery_command_required"));
        };
        let projection = evaluated.projection();
        if projection.attempt_state_root() != &self.envelope().expected_state_root
            || *projection.snapshot_last_sequence() != request.expected_authority_head.sequence
            || projection.snapshot_last_event_digest().as_ref()
                != Some(&request.expected_authority_head.event_digest)
            || evaluated.attempts().state().record(&current.attempt().id) != Some(current)
        {
            return Err(AttemptErrorV1::upstream("recovery_evaluation_cut_mismatch"));
        }
        validate_effective_record(&evaluated.read, current)
            .map_err(|_| AttemptErrorV1::upstream("recovery_effective_work_package_not_current"))?;
        let gate = evaluated
            .findings()
            .gate(
                evaluated.engine(),
                evaluated.finding_evaluation(),
                evaluated.attempts(),
                &current.attempt().plan,
                &current.attempt().work_package_spec,
                Some(&current.attempt().id),
            )
            .map_err(|error| {
                AttemptErrorV1::upstream(format!("recovery_finding_{}", error.code.as_str()))
            })?;
        crate::attempt::workspace::validate_recovery_eligibility(
            current,
            gate.write_lease_allowed(),
            gate.resume_allowed(),
            gate.submit_allowed(),
        )?;
        self.prepare_recovery_rebind(facts)
    }
}
