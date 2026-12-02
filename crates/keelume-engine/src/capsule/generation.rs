use keelume_model::declaration::DeclarationPayload;
use keelume_model::workspace::CapsuleWorkspaceFactsV1;
use keelume_model::{
    ActorRef, AttemptId, ModelSchemaVersion, PlanRef, PlanRevision, Sha256Digest,
    WorkPackageSpecRef, WorkPackageSpecRevision,
};

use crate::{AttemptRecordV1, AttemptStateV1, ClaimKey, Compiler, Engine};

use super::{
    AttemptContextV1, CapsuleErrorCodeV1, CapsuleErrorV1, CapsuleFreshnessV1, CapsuleSectionKeyV1,
    CapsuleSectionV1, CapsuleSectionValueV1, CapsuleSectionsV1, ExecutionActorContextV1,
    ExecutionCapsuleV1, ExecutionObjectKeyV1, ExecutionRoleV1, PendingStartCapsuleV1,
    SectionQueryV1, policy, roots,
};

// Presentation target only: references compact sections without discarding authority.
const SOFT_CAPSULE_BYTES: usize = 32_768;

/// Borrowed declaration/graph inputs for the one capsule policy. Current reads
/// contain only the selected declarations; historical section reads stay Full.
#[derive(Clone, Copy)]
pub(super) struct CapsuleInputs<'a> {
    project: &'a keelume_model::Project,
    plans: &'a [PlanRevision],
    work_package_specs: &'a [WorkPackageSpecRevision],
    selected_plan: Option<&'a PlanRef>,
    selected_work_packages: &'a [WorkPackageSpecRef],
    active_root: &'a Sha256Digest,
    graph: &'a crate::CommitmentGraph,
}

impl<'a> CapsuleInputs<'a> {
    pub(super) fn full(engine: &'a Engine) -> Self {
        let compiled = engine.compiled();
        Self {
            project: compiled.input.project.as_ref().expect("compiled Project"),
            plans: &compiled.input.plans,
            work_package_specs: &compiled.input.work_package_specs,
            selected_plan: compiled.selected_plan.as_ref(),
            selected_work_packages: &compiled.selected_work_package_specs,
            active_root: &compiled.active_root,
            graph: &compiled.graph,
        }
    }

    pub(super) fn current(compilation: &'a crate::CurrentCompilation) -> Self {
        Self {
            project: compilation.project(),
            plans: compilation.plan().map(std::slice::from_ref).unwrap_or(&[]),
            work_package_specs: compilation.work_package_specs(),
            selected_plan: compilation.selection().selected_plan.as_ref(),
            selected_work_packages: compilation.selected_work_package_specs(),
            active_root: compilation.active_root(),
            graph: compilation.graph(),
        }
    }
}

pub(super) fn prepare_pending_from_quote(
    inputs: CapsuleInputs<'_>,
    workspace: &crate::AttemptWorkspaceReceiptV1,
    quote: crate::AttemptStartQuoteV1,
    delivery_base: Option<&keelume_model::GitCommitId>,
) -> Result<PendingStartCapsuleV1, CapsuleErrorV1> {
    quote
        .verify_workspace_receipt(workspace)
        .map_err(|_| CapsuleErrorV1::local(CapsuleErrorCodeV1::UpstreamAuthority, None))?;
    if &inputs.project.id != quote.project_id()
        || quote.continue_from().is_some() != delivery_base.is_some()
        || inputs.selected_plan != Some(quote.plan_ref())
        || !inputs
            .selected_work_packages
            .contains(quote.work_package_spec_ref())
    {
        return Err(CapsuleErrorV1::local(
            CapsuleErrorCodeV1::UpstreamAuthority,
            None,
        ));
    }
    let actor = quote.actor().clone();
    let actor_context = ExecutionActorContextV1::new(actor.clone(), ExecutionRoleV1::Implementer);
    let attempt_context = AttemptContextV1::pending_start(
        quote.attempt_id().clone(),
        delivery_base
            .unwrap_or(&workspace.binding().base_commit)
            .clone(),
        quote.quote_root().clone(),
        quote.work_package_spec_readiness_root().clone(),
        quote.workspace_receipt_root().clone(),
    )
    .with_continuation(quote.continue_from().clone());
    let capsule = build(
        inputs,
        quote.plan_ref(),
        quote.work_package_spec_ref(),
        actor_context,
        attempt_context,
        CapsuleFreshnessV1::new(true, true, true),
        &actor,
        Some(quote.allowed_paths()),
        quote.workset_policy().as_ref(),
    )?;
    let authorization =
        crate::attempt::authorize_capsule_for_quote(&quote, capsule.capsule_digest().clone())
            .map_err(|_| CapsuleErrorV1::local(CapsuleErrorCodeV1::UpstreamAuthority, None))?;
    Ok(PendingStartCapsuleV1 {
        quote,
        capsule,
        authorization,
    })
}

pub(super) fn generate_active(
    engine: &Engine,
    attempt_state: &AttemptStateV1,
    attempt_id: &AttemptId,
    workspace: &CapsuleWorkspaceFactsV1,
    actor_context: ExecutionActorContextV1,
) -> Result<ExecutionCapsuleV1, CapsuleErrorV1> {
    let record = attempt_state.record(attempt_id).ok_or_else(|| {
        CapsuleErrorV1::local(
            CapsuleErrorCodeV1::AttemptNotFound,
            Some(ExecutionObjectKeyV1::Attempt {
                attempt_id: Some(attempt_id.clone()),
            }),
        )
    })?;
    generate_active_record(
        CapsuleInputs::full(engine),
        record,
        attempt_state.state_root(),
        workspace,
        actor_context,
    )
}

pub(super) fn generate_active_record(
    inputs: CapsuleInputs<'_>,
    record: &AttemptRecordV1,
    state_root: &Sha256Digest,
    workspace: &CapsuleWorkspaceFactsV1,
    actor_context: ExecutionActorContextV1,
) -> Result<ExecutionCapsuleV1, CapsuleErrorV1> {
    actor_context
        .validate_record(record)
        .map_err(|_| CapsuleErrorV1::local(CapsuleErrorCodeV1::AttemptMismatch, None))?;
    let attempt = record.attempt();
    let selected_plan_current = inputs.selected_plan == Some(&attempt.plan);
    let work_package_spec_current = inputs
        .selected_work_packages
        .iter()
        .any(|reference| reference == &attempt.work_package_spec);
    let workspace_identity_current = workspace_identity_current(record, workspace);
    let attempt_context = AttemptContextV1::active(
        attempt.id.clone(),
        record.record_root().clone(),
        state_root.clone(),
        attempt.base_commit.clone(),
        attempt.checkpoint.clone(),
        attempt.implementation_commit.clone(),
        attempt.state,
        record.workspace_receipt_root().clone(),
        record.effective_binding().clone(),
        record
            .effective_binding()
            .as_ref()
            .map(|_| record.effective_binding_root())
            .transpose()
            .map_err(|_| {
                CapsuleErrorV1::local(CapsuleErrorCodeV1::CanonicalizationFailure, None)
            })?,
        record
            .participant_basis()
            .as_ref()
            .map(|basis| basis.root().clone()),
    )
    .with_continuation(record.continue_from().clone());
    build(
        inputs,
        &attempt.plan,
        &attempt.work_package_spec,
        actor_context,
        attempt_context,
        CapsuleFreshnessV1::new(
            selected_plan_current,
            work_package_spec_current,
            workspace_identity_current,
        ),
        record.implementer(),
        Some(&attempt.allowed_paths),
        record.workset_policy().as_ref(),
    )
}

pub(super) fn generate_active_inventory(
    inputs: CapsuleInputs<'_>,
    inventory: &crate::attempt::replay::AttemptCurrentInventory,
    attempt_id: &AttemptId,
    workspace: &CapsuleWorkspaceFactsV1,
    actor_context: ExecutionActorContextV1,
) -> Result<ExecutionCapsuleV1, CapsuleErrorV1> {
    let record = inventory
        .current_record(attempt_id)
        .ok_or_else(|| CapsuleErrorV1::local(CapsuleErrorCodeV1::AttemptNotFound, None))?;
    if &inputs.project.id != inventory.project_id() {
        return Err(CapsuleErrorV1::local(
            CapsuleErrorCodeV1::UpstreamAuthority,
            None,
        ));
    }
    generate_active_record(
        inputs,
        record,
        inventory.state_root(),
        workspace,
        actor_context,
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "each argument is one sealed root carrier in the closed capsule build"
)]
fn build(
    inputs: CapsuleInputs<'_>,
    plan_ref: &PlanRef,
    work_package_spec_ref: &WorkPackageSpecRef,
    actor_context: ExecutionActorContextV1,
    attempt_context: AttemptContextV1,
    freshness: CapsuleFreshnessV1,
    implementer: &ActorRef,
    attempt_allowed_paths: Option<&Vec<keelume_model::RepoRelativePath>>,
    workset_policy: Option<&keelume_model::WorksetPolicyV1>,
) -> Result<ExecutionCapsuleV1, CapsuleErrorV1> {
    let plan = find_plan(inputs.plans, plan_ref)?;
    let work_package_spec =
        find_work_package_spec(inputs.work_package_specs, work_package_spec_ref)?;
    if workset_policy != work_package_spec.workset_policy.as_ref() {
        return Err(CapsuleErrorV1::local(
            CapsuleErrorCodeV1::AttemptMismatch,
            None,
        ));
    }
    if let Some(paths) = attempt_allowed_paths {
        let mut expected = work_package_spec.allowed_paths.clone();
        expected.sort();
        expected.dedup();
        let mut actual = paths.clone();
        actual.sort();
        actual.dedup();
        if expected != actual {
            return Err(CapsuleErrorV1::local(
                CapsuleErrorCodeV1::AttemptMismatch,
                Some(ExecutionObjectKeyV1::Attempt {
                    attempt_id: Some(attempt_context.attempt_id().clone()),
                }),
            ));
        }
    }
    let project = inputs.project;
    let plan_semantic_digest = semantic_digest(DeclarationPayload::Plan(plan.clone()))?;
    let work_package_spec_semantic_digest = semantic_digest(DeclarationPayload::WorkPackageSpec(
        work_package_spec.clone(),
    ))?;
    let sections = inline_sections(plan_ref, work_package_spec_ref, plan, work_package_spec)?;
    let plan_claim_root = freshness
        .selected_plan_current()
        .then(|| {
            inputs
                .graph
                .node(&ClaimKey::PlanRoot)
                .map(|node| node.root.clone())
        })
        .flatten();
    let work_package_claim_root = freshness
        .work_package_spec_current()
        .then(|| {
            inputs
                .graph
                .node(&ClaimKey::WorkPackageSpecRoot {
                    work_package_id: work_package_spec_ref.work_package_id.clone(),
                })
                .map(|node| node.root.clone())
        })
        .flatten();
    let mut capsule = ExecutionCapsuleV1 {
        schema_version: ModelSchemaVersion::V1,
        project_id: project.id.clone(),
        actor_context,
        active_root: inputs.active_root.clone(),
        plan_ref: plan_ref.clone(),
        plan_semantic_digest,
        plan_claim_root,
        work_package_spec_ref: work_package_spec_ref.clone(),
        work_package_spec_semantic_digest,
        work_package_claim_root,
        sections,
        attempt_context,
        freshness,
        allowed_actions: keelume_model::AllowedActionSet {
            schema_version: ModelSchemaVersion::V1,
            actor: implementer.clone(),
            context_digest: Sha256Digest::zero(),
            actions: Vec::new(),
        },
        capsule_digest: Sha256Digest::zero(),
    };
    let action_context = roots::action_context_root(&capsule)?;
    capsule.allowed_actions = policy::build_allowed_actions(
        &capsule.actor_context,
        &capsule.attempt_context,
        &capsule.freshness,
        implementer,
        action_context,
    );
    seal_with_compaction(capsule)
}

pub(super) fn seal_with_compaction(
    mut capsule: ExecutionCapsuleV1,
) -> Result<ExecutionCapsuleV1, CapsuleErrorV1> {
    capsule.capsule_digest = roots::capsule_root(&capsule)?;
    if roots::canonical_bytes(&capsule)?.len() <= SOFT_CAPSULE_BYTES {
        return Ok(capsule);
    }
    for section in CapsuleSectionKeyV1::REPLACEMENT_ORDER {
        capsule.sections.replace_with_reference(
            section,
            &capsule.plan_ref,
            &capsule.work_package_spec_ref,
        );
        capsule.capsule_digest = roots::capsule_root(&capsule)?;
        if roots::canonical_bytes(&capsule)?.len() <= SOFT_CAPSULE_BYTES {
            return Ok(capsule);
        }
    }
    Ok(capsule)
}

fn inline_sections(
    plan_ref: &PlanRef,
    work_package_spec_ref: &WorkPackageSpecRef,
    plan: &PlanRevision,
    spec: &WorkPackageSpecRevision,
) -> Result<CapsuleSectionsV1, CapsuleErrorV1> {
    macro_rules! inline {
        ($section:expr, $work_package:expr, $value:expr) => {{
            let value = $value;
            CapsuleSectionV1::inline(
                roots::section_root(plan_ref, $section, $work_package, &value)?,
                value,
            )
        }};
    }
    Ok(CapsuleSectionsV1 {
        workset_policy: spec
            .workset_policy
            .as_ref()
            .map(|policy| {
                Ok::<_, CapsuleErrorV1>(super::CapsuleWorksetPolicyV1 {
                    summary: crate::attempt::workspace::AttemptWorksetPolicySummaryV1::new(
                        policy,
                        work_package_spec_ref,
                    ),
                    rules: CapsuleSectionV1::reference(SectionQueryV1 {
                        plan_ref: plan_ref.clone(),
                        section: CapsuleSectionKeyV1::WorksetPolicy,
                        section_root: roots::section_root(
                            plan_ref,
                            CapsuleSectionKeyV1::WorksetPolicy,
                            Some(work_package_spec_ref),
                            policy,
                        )?,
                        work_package_spec_ref: Some(work_package_spec_ref.clone()),
                    }),
                })
            })
            .transpose()?,
        plan_goal: inline!(CapsuleSectionKeyV1::PlanGoal, None, plan.goal.clone()),
        plan_non_goals: inline!(
            CapsuleSectionKeyV1::PlanNonGoals,
            None,
            plan.non_goals.clone()
        ),
        work_package_outcome: inline!(
            CapsuleSectionKeyV1::WorkPackageOutcome,
            Some(work_package_spec_ref),
            spec.goal.clone()
        ),
        work_package_in_scope: inline!(
            CapsuleSectionKeyV1::WorkPackageInScope,
            Some(work_package_spec_ref),
            spec.in_scope.clone()
        ),
        work_package_out_of_scope: inline!(
            CapsuleSectionKeyV1::WorkPackageOutOfScope,
            Some(work_package_spec_ref),
            spec.out_of_scope.clone()
        ),
        acceptance: inline!(
            CapsuleSectionKeyV1::Acceptance,
            Some(work_package_spec_ref),
            spec.acceptance.clone()
        ),
        stop_conditions: inline!(
            CapsuleSectionKeyV1::StopConditions,
            Some(work_package_spec_ref),
            spec.stop_conditions.clone()
        ),
        allowed_paths: inline!(
            CapsuleSectionKeyV1::AllowedPaths,
            Some(work_package_spec_ref),
            spec.allowed_paths.clone()
        ),
    })
}

pub(super) fn expand_section(
    engine: &Engine,
    query: &SectionQueryV1,
) -> Result<CapsuleSectionValueV1, CapsuleErrorV1> {
    let plan = find_plan(&engine.compiled().input.plans, &query.plan_ref)?;
    let value = match query.section {
        CapsuleSectionKeyV1::PlanGoal => CapsuleSectionValueV1::PlanGoal(plan.goal.clone()),
        CapsuleSectionKeyV1::PlanNonGoals => {
            CapsuleSectionValueV1::PlanNonGoals(plan.non_goals.clone())
        }
        section => {
            let work_package_ref = query
                .work_package_spec_ref
                .as_ref()
                .ok_or_else(|| invalid_reference(section))?;
            let spec = find_work_package_spec(
                &engine.compiled().input.work_package_specs,
                work_package_ref,
            )?;
            match section {
                CapsuleSectionKeyV1::WorksetPolicy => CapsuleSectionValueV1::WorksetPolicy(
                    spec.workset_policy
                        .clone()
                        .ok_or_else(|| invalid_reference(section))?,
                ),
                CapsuleSectionKeyV1::WorkPackageOutcome => {
                    CapsuleSectionValueV1::WorkPackageOutcome(spec.goal.clone())
                }
                CapsuleSectionKeyV1::WorkPackageInScope => {
                    CapsuleSectionValueV1::WorkPackageInScope(spec.in_scope.clone())
                }
                CapsuleSectionKeyV1::WorkPackageOutOfScope => {
                    CapsuleSectionValueV1::WorkPackageOutOfScope(spec.out_of_scope.clone())
                }
                CapsuleSectionKeyV1::Acceptance => {
                    CapsuleSectionValueV1::Acceptance(spec.acceptance.clone())
                }
                CapsuleSectionKeyV1::StopConditions => {
                    CapsuleSectionValueV1::StopConditions(spec.stop_conditions.clone())
                }
                CapsuleSectionKeyV1::AllowedPaths => {
                    CapsuleSectionValueV1::AllowedPaths(spec.allowed_paths.clone())
                }
                CapsuleSectionKeyV1::PlanGoal | CapsuleSectionKeyV1::PlanNonGoals => unreachable!(),
            }
        }
    };
    if section_value_root(
        &query.plan_ref,
        query.work_package_spec_ref.as_ref(),
        &value,
    )? != query.section_root
    {
        return Err(invalid_reference(query.section));
    }
    Ok(value)
}

fn section_value_root(
    plan_ref: &PlanRef,
    work_package_ref: Option<&WorkPackageSpecRef>,
    value: &CapsuleSectionValueV1,
) -> Result<Sha256Digest, CapsuleErrorV1> {
    match value {
        CapsuleSectionValueV1::WorksetPolicy(value) => roots::section_root(
            plan_ref,
            CapsuleSectionKeyV1::WorksetPolicy,
            work_package_ref,
            value,
        ),
        CapsuleSectionValueV1::PlanGoal(value) => {
            roots::section_root(plan_ref, CapsuleSectionKeyV1::PlanGoal, None, value)
        }
        CapsuleSectionValueV1::PlanNonGoals(value) => {
            roots::section_root(plan_ref, CapsuleSectionKeyV1::PlanNonGoals, None, value)
        }
        CapsuleSectionValueV1::WorkPackageOutcome(value) => roots::section_root(
            plan_ref,
            CapsuleSectionKeyV1::WorkPackageOutcome,
            work_package_ref,
            value,
        ),
        CapsuleSectionValueV1::WorkPackageInScope(value) => roots::section_root(
            plan_ref,
            CapsuleSectionKeyV1::WorkPackageInScope,
            work_package_ref,
            value,
        ),
        CapsuleSectionValueV1::WorkPackageOutOfScope(value) => roots::section_root(
            plan_ref,
            CapsuleSectionKeyV1::WorkPackageOutOfScope,
            work_package_ref,
            value,
        ),
        CapsuleSectionValueV1::Acceptance(value) => roots::section_root(
            plan_ref,
            CapsuleSectionKeyV1::Acceptance,
            work_package_ref,
            value,
        ),
        CapsuleSectionValueV1::StopConditions(value) => roots::section_root(
            plan_ref,
            CapsuleSectionKeyV1::StopConditions,
            work_package_ref,
            value,
        ),
        CapsuleSectionValueV1::AllowedPaths(value) => roots::section_root(
            plan_ref,
            CapsuleSectionKeyV1::AllowedPaths,
            work_package_ref,
            value,
        ),
    }
}

fn find_plan<'a>(
    plans: &'a [PlanRevision],
    reference: &PlanRef,
) -> Result<&'a PlanRevision, CapsuleErrorV1> {
    plans
        .iter()
        .find(|plan| plan.id == reference.plan_id && plan.revision == reference.revision)
        .ok_or_else(|| {
            CapsuleErrorV1::local(
                CapsuleErrorCodeV1::PinnedDeclarationMissing,
                Some(ExecutionObjectKeyV1::Plan {
                    plan_ref: Some(reference.clone()),
                }),
            )
        })
}

fn find_work_package_spec<'a>(
    work_package_specs: &'a [WorkPackageSpecRevision],
    reference: &WorkPackageSpecRef,
) -> Result<&'a WorkPackageSpecRevision, CapsuleErrorV1> {
    work_package_specs
        .iter()
        .find(|spec| {
            spec.work_package_id == reference.work_package_id && spec.revision == reference.revision
        })
        .ok_or_else(|| {
            CapsuleErrorV1::local(
                CapsuleErrorCodeV1::PinnedDeclarationMissing,
                Some(ExecutionObjectKeyV1::WorkPackageSpec {
                    work_package_spec_ref: Some(reference.clone()),
                }),
            )
        })
}

fn semantic_digest(payload: DeclarationPayload) -> Result<Sha256Digest, CapsuleErrorV1> {
    let bytes = Compiler::semantic_projection(&payload)
        .map_err(|_| CapsuleErrorV1::local(CapsuleErrorCodeV1::UpstreamAuthority, None))?;
    roots::digest_bytes(&bytes)
}

fn workspace_identity_current(
    record: &AttemptRecordV1,
    workspace: &CapsuleWorkspaceFactsV1,
) -> bool {
    // Attempt owns physical/head identity. Presentation must not carry a
    // second rule which can drift when an explicit recovery binding is added.
    crate::attempt::workspace::validate_record_identity(record, workspace).is_ok()
}

fn invalid_reference(section: CapsuleSectionKeyV1) -> CapsuleErrorV1 {
    CapsuleErrorV1::local(
        CapsuleErrorCodeV1::InvalidSectionReference,
        Some(ExecutionObjectKeyV1::Section {
            section: Some(section),
        }),
    )
}
