use crate::error::AppError;
use std::{borrow::Cow, path::Path};

use keelume_git::{RevalidationMode, WorkspaceAuthority};
use keelume_model::artifact::{ArtifactRef, PublishedArtifact};
use keelume_model::event::StoredEvent;
use keelume_model::{ModelValue, PlanRef, Sha256Digest};
use keelume_store::{Store, read::OwnedReadAcquisition, replay::AuthoritySnapshot};

use keelume_engine::planning::draft::{PlanningError, PlanningErrorCode, PlanningReplayV1};

#[cfg(test)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PlanningService;

pub(crate) struct CurrentPlanSourceV2 {
    pub(crate) store: Store,
    pub(crate) view: crate::read_view::acquisition::CurrentReadV2,
    pub(crate) authority: WorkspaceAuthority,
}

/// Explicit recovery Abort acquisition: no implementation checkout capability.
pub(crate) struct CurrentRecoveryAbortSourceV2 {
    pub(crate) store: Store,
    pub(crate) view: crate::read_view::acquisition::CurrentReadV2,
    pub(crate) authority: keelume_git::CanonicalAuthority,
}

impl CurrentRecoveryAbortSourceV2 {
    pub(crate) fn open(canonical_root: &Path) -> Result<Self, AppError> {
        let (store, view) = crate::read_view::acquisition::open_current_source(canonical_root)?;
        let authority = keelume_git::CanonicalAuthority::bind(keelume_git::ProjectLocator {
            project_id: view.initialized()?.bootstrap.project().id.clone(),
            canonical_root: canonical_root.to_owned(),
        })?;
        authority.revalidate()?;
        view.check(&store)?;
        Ok(Self {
            store,
            view,
            authority,
        })
    }
}

use keelume_engine::planning::draft::{
    IssueCommitmentTargetV1, IssueReadDemandV1, PlanningIssueProjectionV1,
};

fn issue_range<'a>(
    reference: &'a PlanRef,
    demand: &'a IssueReadDemandV1,
) -> (&'a PlanRef, keelume_model::Revision) {
    let mut newest = reference;
    let mut oldest = reference.revision;
    for target in &demand.commitments {
        if let IssueCommitmentTargetV1::Plan {
            reference: selected,
            ..
        } = target
            && selected.plan_id == reference.plan_id
        {
            oldest = oldest.min(selected.revision);
            if selected.revision > newest.revision {
                newest = selected;
            }
        }
    }
    (newest, oldest)
}

/// Acquire only the exact Plan artifacts missing from the checked owner facts.
/// The checked owner frame joins these originals for live and historical cuts.
fn issue_facts(
    store: &Store,
    view: &mut crate::read_view::acquisition::CurrentReadV2,
    demand: keelume_engine::planning::draft::IssueReadDemandV1,
    commitments: Vec<keelume_engine::planning::draft::IssueCommitmentFactsV1>,
    supplied: Option<(&keelume_model::PlanId, &PlanningIssueProjectionV1<'_>)>,
) -> Result<
    (
        Vec<keelume_engine::planning::draft::IssueCommitmentFactsV1>,
        Vec<keelume_engine::planning::draft::IssueReferenceFactsV1>,
    ),
    AppError,
> {
    let owners = view.initialized()?.clone();
    view.issue_originals.facts_at_cut(
        store,
        &view.source,
        &owners,
        view.source.cut().last_sequence,
        demand,
        commitments,
        supplied,
    )
}

pub(crate) fn issue_mutation_facts(
    store: &Store,
    view: &mut crate::read_view::acquisition::CurrentReadV2,
    request: &keelume_engine::planning::draft::IssueRequestV1,
) -> Result<keelume_engine::planning::draft::IssueMutationFactsV1, AppError> {
    prepare_issue_mutation_facts(store, view, request, Vec::new())
}

pub(super) fn prepare_issue_mutation_facts(
    store: &Store,
    view: &mut crate::read_view::acquisition::CurrentReadV2,
    request: &keelume_engine::planning::draft::IssueRequestV1,
    selections: Vec<(
        PlanRef,
        keelume_engine::planning::draft::IssueCommitmentFactsV1,
    )>,
) -> Result<keelume_engine::planning::draft::IssueMutationFactsV1, AppError> {
    let demand = view
        .initialized()?
        .planning
        .issue_mutation_demand(request)?;
    // Preparation already checked each exact selected endpoint down to its own
    // revision. Reuse it only if that includes the mutation's comparison floor.
    let held = demand
        .commitments
        .iter()
        .filter(|target| matches!(target, IssueCommitmentTargetV1::Plan { .. }))
        .map(|target| {
            selections
                .iter()
                .find(|(reference, facts)| {
                    facts.target() == target
                        && issue_range(reference, &demand).1 == reference.revision
                })
                .map(|(_, facts)| facts.clone())
        })
        .collect::<Option<Vec<_>>>()
        .unwrap_or_default();
    let (commitments, references) = issue_facts(store, view, demand, held, None)?;
    Ok(keelume_engine::planning::draft::IssueMutationFactsV1::new(
        commitments,
        references,
    ))
}

pub(crate) fn issue_gate(
    store: &Store,
    view: &mut crate::read_view::acquisition::CurrentReadV2,
    target: &keelume_engine::planning::draft::IssueGateTargetV1,
    commitments: Vec<keelume_engine::planning::draft::IssueCommitmentFactsV1>,
) -> Result<keelume_engine::planning::draft::IssueGateOutcomeV1, AppError> {
    let demand = view.initialized()?.planning.issue_gate_demand(target)?;
    let (commitments, references) = issue_facts(store, view, demand, commitments, None)?;
    let facts = keelume_engine::planning::draft::IssueGateFactsV1::new(commitments, references);
    Ok(view.initialized()?.planning.issue_gate(target, &facts)?)
}

pub(crate) fn prepared_plan_issue_gate(
    store: &Store,
    view: &mut crate::read_view::acquisition::CurrentReadV2,
    prepared: &keelume_engine::planning::draft::PreparedCurrentPlanDecisionV2,
) -> Result<Option<keelume_engine::planning::draft::IssueGateOutcomeV1>, AppError> {
    let keelume_engine::planning::draft::PlanDecisionRequestV1::Approval(request) =
        prepared.request()
    else {
        return Ok(None);
    };
    let frozen = request.frozen_ref();
    let planning = view.initialized()?.planning.clone();
    let target = keelume_engine::planning::draft::IssueGateTargetV1::PlanApprove {
        plan: PlanRef {
            plan_id: request.candidate().id.clone(),
            revision: request.candidate().revision,
        },
    };
    let demand = planning.issue_gate_demand(&target)?;
    let projection = view.acquire_issue_projection(store, &planning, frozen, &demand)?;
    let Some(facts) = prepared.issue_commitment_facts(&projection)? else {
        return Ok(None);
    };
    plan_issue_gate(store, view, &target, demand, facts, &projection).map(Some)
}

fn plan_issue_gate(
    store: &Store,
    view: &mut crate::read_view::acquisition::CurrentReadV2,
    target: &keelume_engine::planning::draft::IssueGateTargetV1,
    demand: IssueReadDemandV1,
    facts: keelume_engine::planning::draft::IssueCommitmentFactsV1,
    projection: &PlanningIssueProjectionV1<'_>,
) -> Result<keelume_engine::planning::draft::IssueGateOutcomeV1, AppError> {
    let (commitments, references) = issue_facts(
        store,
        view,
        demand,
        vec![facts],
        Some((&target.plan().plan_id, projection)),
    )?;
    let facts = keelume_engine::planning::draft::IssueGateFactsV1::new(commitments, references);
    Ok(view.initialized()?.planning.issue_gate(target, &facts)?)
}

pub(crate) fn plan_approval_issue_reading(
    store: &Store,
    view: &mut crate::read_view::acquisition::CurrentReadV2,
    reference: &PlanRef,
    baseline: Option<&keelume_engine::planning::draft::CurrentApprovedPlanV2>,
) -> Result<serde_json::Value, AppError> {
    let planning = view.initialized()?.planning.clone();
    if planning.head_reference(&reference.plan_id).as_ref() != Some(reference)
        || planning.record(reference).is_none_or(|record| {
            record.candidate().state != keelume_model::DeclarationState::Frozen
        })
    {
        return Ok(serde_json::json!({
            "status":"not_evaluated","reason":"candidate_not_current_frozen"
        }));
    }
    let target = keelume_engine::planning::draft::IssueGateTargetV1::PlanApprove {
        plan: reference.clone(),
    };
    let demand = planning.issue_gate_demand(&target)?;
    let projection = view.acquire_issue_projection(store, &planning, reference, &demand)?;
    let facts = projection.issue_approval_preparation_facts(reference, baseline)?;
    match facts {
        Some(facts) => {
            let IssueCommitmentTargetV1::Plan {
                reference: approved,
                ..
            } = facts.target()
            else {
                return Err(AppError::cli(
                    "invalid_request",
                    "Plan approval preview target differs",
                ));
            };
            let target = keelume_engine::planning::draft::IssueGateTargetV1::PlanApprove {
                plan: approved.clone(),
            };
            Ok(plan_issue_gate(store, view, &target, demand, facts, &projection)?.as_json())
        }
        None => Ok(serde_json::json!({
            "status":"not_evaluated","reason":"commitment_dispositions_required",
            "next":"Complete commitment_dispositions in the owner-produced plan approval-prepare request_template and submit it to approval-prepare."
        })),
    }
}

pub(crate) fn prepared_work_package_issue_gate(
    store: &Store,
    view: &mut crate::read_view::acquisition::CurrentReadV2,
    prepared: &keelume_engine::work_package_spec::live::PreparedWorkPackageCurrentV2,
) -> Result<keelume_engine::planning::draft::IssueGateOutcomeV1, AppError> {
    let facts = prepared.issue_commitment_facts(&view.initialized()?.planning)?;
    work_package_issue_gate(store, view, facts)
}

fn work_package_issue_gate(
    store: &Store,
    view: &mut crate::read_view::acquisition::CurrentReadV2,
    facts: keelume_engine::planning::draft::IssueCommitmentFactsV1,
) -> Result<keelume_engine::planning::draft::IssueGateOutcomeV1, AppError> {
    use keelume_engine::planning::draft::{IssueCommitmentTargetV1, IssueGateTargetV1};
    let IssueCommitmentTargetV1::WorkPackageSpec {
        plan, reference, ..
    } = facts.target()
    else {
        return Err(AppError::cli(
            "invalid_request",
            "prepared WorkPackage Issue target differs",
        ));
    };
    let target = IssueGateTargetV1::WorkPackageApprove {
        work_package: reference.clone(),
        plan: plan.clone(),
    };
    issue_gate(store, view, &target, vec![facts])
}

pub(crate) fn work_package_approval_issue_reading(
    store: &Store,
    view: &mut crate::read_view::acquisition::CurrentReadV2,
    reference: &keelume_model::WorkPackageSpecRef,
) -> Result<serde_json::Value, AppError> {
    let owners = view.initialized()?.clone();
    let readiness = owners
        .work_package
        .review_readiness(&owners.planning, reference)?;
    let candidate = owners.work_package.record(reference).ok_or_else(|| {
        AppError::cli(
            "unknown_work_package",
            "WorkPackage Issue reading requires its exact candidate",
        )
    })?;
    if candidate.candidate().state != keelume_model::DeclarationState::Frozen
        || !readiness.current_revision()
        || !readiness.current_selection()
    {
        return Ok(serde_json::json!({
            "status":"not_evaluated","reason":"candidate_not_current_frozen"
        }));
    }
    match owners
        .work_package
        .issue_approval_preparation_facts(&owners.planning, reference)?
    {
        Some(facts) => Ok(work_package_issue_gate(store, view, facts)?.as_json()),
        None => Ok(serde_json::json!({
            "status":"not_evaluated","reason":"commitment_dispositions_required",
            "next":"Complete commitment_dispositions in the owner-produced work_package approval-prepare request_template and submit it to approval-prepare."
        })),
    }
}

pub(crate) fn issue_summary_reading(
    owners: &crate::read_view::acquisition::CurrentOwnersV2,
) -> serde_json::Value {
    serde_json::json!({
        "summary":owners.planning.issue_summary(),
        "read_request":{
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"issue_read",
            "project_id":owners.bootstrap.project().id,
            "generation_id":owners.planning.generation_id(),
            "expected_planning_root":owners.planning.root(),
            "selection":{"mode":"list","limit":64,"after":null}
        }
    })
}

pub(crate) fn issue_read(
    roots: crate::OpenRequest,
    mode: &str,
    request: keelume_engine::planning::draft::IssueReadRequestV1,
) -> Result<crate::AppOutput, AppError> {
    if request.selection().mode() != mode {
        return Err(AppError::cli(
            "invalid_request",
            "Issue selector differs from command",
        ));
    }
    let (store, mut view) =
        crate::read_view::acquisition::open_current_source(&roots.canonical_root)?;
    let result = (|| {
        view.require_settled()?;
        let owners = view.initialized()?.clone();
        if request.project_id() != &owners.bootstrap.project().id
            || request.generation_id() != store.generation_id()
        {
            return Err(AppError::cli(
                "generation_mismatch",
                "Issue selector differs from source",
            ));
        }
        let demand = owners.planning.read_issue_demand(&request)?;
        let (_, references) = issue_facts(&store, &mut view, demand, Vec::new(), None)?;
        let facts = owners.planning.read_issue(&request, &references)?;
        Ok(crate::AppOutput::new(serde_json::json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"issue_read",
            "project_id":owners.bootstrap.project().id,"generation_id":store.generation_id(),
            "profile":view.source.profile(),"read_prefix":view.source.cut(),
            "planning_root":owners.planning.root(),"facts":facts,
            "write_authorized":false,
            "limitations":["Historical references do not establish current owner status.",
                "This canonical read grants no approval, Evidence or execution lease."]
        })))
    })();
    view.check(&store)?;
    result
}

// Opt-in App-call intervals, nested in transaction phases, not just Git startup.
#[cfg(test)]
thread_local! {
    static CURRENT_PLAN_SOURCE_CHECKS:
        std::cell::RefCell<Option<Vec<(&'static str, u128)>>> =
        const { std::cell::RefCell::new(None) };
}
#[cfg(test)]
pub(crate) fn enable_current_plan_source_checks(enabled: bool) {
    CURRENT_PLAN_SOURCE_CHECKS.with(|rows| *rows.borrow_mut() = enabled.then(Vec::new));
}
#[cfg(test)]
pub(crate) fn take_current_plan_source_checks() -> Vec<(&'static str, u128)> {
    CURRENT_PLAN_SOURCE_CHECKS.with(|rows| {
        rows.borrow_mut()
            .as_mut()
            .map(std::mem::take)
            .unwrap_or_default()
    })
}
#[cfg(test)]
struct CurrentPlanSourceCheckTiming(&'static str, std::time::Instant);
#[cfg(test)]
impl CurrentPlanSourceCheckTiming {
    fn start(call: &'static str) -> Option<Self> {
        CURRENT_PLAN_SOURCE_CHECKS.with(|rows| {
            rows.borrow()
                .is_some()
                .then(|| Self(call, std::time::Instant::now()))
        })
    }
}
#[cfg(test)]
impl Drop for CurrentPlanSourceCheckTiming {
    fn drop(&mut self) {
        let elapsed = self.1.elapsed().as_nanos();
        CURRENT_PLAN_SOURCE_CHECKS.with(|rows| {
            if let Some(rows) = rows.borrow_mut().as_mut() {
                rows.push((self.0, elapsed));
            }
        });
    }
}

impl CurrentPlanSourceV2 {
    /// Reservations with internal phase addresses still occupy the public key.
    pub(crate) fn has_phase_operation(
        &self,
        key: &keelume_model::event::OperationKey,
    ) -> Result<bool, AppError> {
        let owners = self.view.initialized()?;
        Ok(owners.evidence.run(key).is_some() || owners.attempt.has_pending_save(key)?)
    }

    pub(crate) fn has_public_or_phase_operation(
        &self,
        key: &keelume_model::event::OperationKey,
    ) -> Result<bool, AppError> {
        Ok(self.has_phase_operation(key)?
            || self
                .store
                .lookup_current_operation_v2(
                    &self.view.source,
                    &keelume_model::event::OperationAddress::Public(key.clone()),
                )?
                .is_some())
    }

    /// Use only a declaration from an already admitted reason. A single commission
    /// controls this opening when present; different persistent scopes cannot be merged.
    pub(crate) fn assessment_opening(
        &self,
        reasons: &serde_json::Value,
        initial: bool,
    ) -> Result<Option<serde_json::Value>, AppError> {
        use serde_json::{Value, json};

        let once = reasons.get("user_commission");
        let sources = if let Some(once) = once {
            vec![("user_commission", once)]
        } else {
            ["policy_nodes", "primary_initiated"]
                .into_iter()
                .filter_map(|mode| Some((mode, reasons[mode].get("permission")?.get("consent")?)))
                .collect()
        };
        let mut choices = sources
            .into_iter()
            .filter(|(_, consent)| consent.get("project_opening").is_some());
        let Some((origin, consent)) = choices.next() else {
            return Ok(None);
        };
        if choices.any(|(_, other)| other["project_opening"] != consent["project_opening"]) {
            return Err(AppError::cli(
                "assessment_opening_scope_ambiguous",
                "select the applicable declaration; different reading scopes cannot be combined",
            ));
        }
        let scope: keelume_model::AssessmentProjectOpening =
            serde_json::from_value(consent["project_opening"].clone())
                .map_err(|e| AppError::cli("invalid_request", e.to_string()))?;
        let owners = self.view.initialized()?;
        let id = &owners.bootstrap.project().id;
        let generation = self.store.generation_id();
        if scope.project_id != id.as_str() || scope.generation_id != generation.as_str() {
            return Err(AppError::cli(
                "assessment_opening_project_mismatch",
                "the reading consent names another Project or generation",
            ));
        }
        keelume_model::ValidatedText::new(&scope.investment_limit)?;
        let materials = scope
            .material_reads
            .iter()
            .map(|raw| {
                crate::materials::text::MaterialsReadRequestV1::opening_original(
                    raw,
                    self.authority.canonical_root(),
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        // A continuation stays in the original conversation with the exact WP
        // readers it already received. Do not select a newer package head here.
        if !initial {
            return Ok(Some(json!({"materials":materials})));
        }
        let package =
            |record: &keelume_engine::work_package_spec::live::CurrentWorkPackageRecordV2| {
                let current_attempt = owners.attempt.current_for_work_package(&record.reference().work_package_id)
                .map(|attempt| json!({"state":attempt.state(),"approved_ref":attempt.work_package_spec_ref()}));
                json!({"reference":record.reference(),"state":record.candidate().state,"goal":record.candidate().goal,"current_attempt":current_attempt,
                "original":{"entry":{"group":"work-package","action":"assessment-prepare","project_root":self.authority.canonical_root(),"implementation_root":self.authority.implementation_root()},
                    "request":{"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"project_candidate_read","project_id":id,"generation_id":generation,
                        "candidate_ref":record.reference(),"artifact":record.artifact().reference}}})
            };
        let packages: Vec<Value> = match scope.work_packages {
            keelume_model::AssessmentReadablePackages::AllCurrent => {
                owners.work_package.current_records().map(package).collect()
            }
            keelume_model::AssessmentReadablePackages::Selected(ids) => ids
                .iter()
                .map(|id| {
                    let parsed = keelume_model::WorkPackageId::new(id)?;
                    let row = match owners.work_package.latest(&parsed) {
                        Some(record) => package(record),
                        None => json!({"work_package_id":id,"status":"no_current_candidate"}),
                    };
                    Ok::<_, AppError>(row)
                })
                .collect::<Result<_, _>>()?,
        };
        Ok(Some(
            json!({"project_id":id,"generation_id":generation,"origin":origin,
            "consent":{"decided_by":consent["decided_by"],"source_locator":consent["source_locator"],"original_text":consent["original_text"]},
            "investment_limit":scope.investment_limit,"work_packages":packages,"materials":materials,
            "researcher_instruction":"Read the permitted project work and ask the main author about the problem and costs. Choose your own focus, explain why, and identify any suggestion as the main author's. You can finish at the original decision or Work without choosing a WorkPackage."}),
        ))
    }

    pub(crate) fn open(roots: &crate::OpenRequest) -> Result<Self, AppError> {
        let cut = Self::acquire_for_read(roots)?;
        cut.ensure_current()?;
        Ok(cut)
    }

    /// Acquire and bind a transient read source. Every acquired read result,
    /// including a refusal, must pass finish_read before it is returned.
    /// Existing mutation and hook consumers keep open's immediate guard.
    pub(crate) fn acquire_for_read(roots: &crate::OpenRequest) -> Result<Self, AppError> {
        Self::acquire(roots, false)
    }

    pub(crate) fn open_for_save(roots: &crate::OpenRequest) -> Result<Self, AppError> {
        let cut = Self::acquire(roots, true)?;
        cut.ensure_current()?;
        Ok(cut)
    }

    fn acquire(roots: &crate::OpenRequest, for_save: bool) -> Result<Self, AppError> {
        let (store, view) =
            crate::read_view::acquisition::open_current_source(&roots.canonical_root)?;
        #[cfg(test)]
        let bind_timing = CurrentPlanSourceCheckTiming::start("bind");
        let id = view.initialized()?.bootstrap.project().id.clone();
        let authority = if for_save {
            crate::binding::bind_for_save(id, roots)?
        } else {
            crate::binding::bind(id, roots)?
        };
        #[cfg(test)]
        drop(bind_timing);
        Ok(Self {
            store,
            view,
            authority,
        })
    }

    /// No result from an acquired read escapes a stale source. On a stable
    /// source preserve the projection's exact success or error unchanged.
    pub(crate) fn finish_read<T>(&self, result: Result<T, AppError>) -> Result<T, AppError> {
        self.ensure_current()?;
        result
    }

    pub(crate) fn ensure_current(&self) -> Result<(), AppError> {
        #[cfg(test)]
        let git_timing = CurrentPlanSourceCheckTiming::start("authority_revalidate");
        self.authority.revalidate(RevalidationMode::PinnedHead)?;
        #[cfg(test)]
        drop(git_timing);
        #[cfg(test)]
        let _source_timing = CurrentPlanSourceCheckTiming::start("view_check");
        self.view.check(&self.store)
    }
    pub(crate) fn check_identity(
        &self,
        generation: &keelume_model::GenerationId,
        project: &keelume_model::ProjectId,
    ) -> Result<(), AppError> {
        if generation != self.store.generation_id()
            || project != &self.authority.binding().project_id
        {
            return Err(AppError::cli(
                "generation_mismatch",
                "selector differs from current generation/Project",
            ));
        }
        Ok(())
    }

    pub(crate) fn check_operation_epoch(
        &self,
        epoch: keelume_model::OperationEpoch,
    ) -> Result<(), AppError> {
        self.view
            .initialized()?
            .bootstrap
            .require_current_operation_epoch(epoch)
            .map_err(Into::into)
    }
}

pub(crate) fn current_origin_value(
    origin: &keelume_engine::planning::draft::PlanningCurrentOriginV2,
) -> serde_json::Value {
    serde_json::json!({
        "candidate_ref":origin.reference(), "candidate_root":origin.candidate_root(),
        "participant_basis_root":origin.participant_basis().root(), "source_coordinate":origin.source_coordinate(),
        "author_reference":origin.author_reference(), "event_workspace_binding_digest":origin.event_binding(),
        "planning_root":origin.planning_root(), "workspace_binding_digest":origin.current_binding(),
    })
}

pub(crate) fn current_commitment_prepare(
    roots: crate::OpenRequest,
    input: crate::review::input::DeclaredPlanReadInput,
) -> Result<crate::AppOutput, AppError> {
    if input.packet_root.is_some() {
        return Err(AppError::cli(
            "invalid_request",
            "commitment preparation requires the complete candidate",
        ));
    }
    let mut cut = CurrentPlanSourceV2::open(&roots)?;
    cut.view.require_settled()?;
    cut.check_identity(&input.generation_id, &input.project_id)?;
    let owners = cut.view.initialized()?.clone();
    let sources = owners
        .planning
        .commitment_preparation_dependencies(&input.candidate_ref)?
        .into_iter()
        .map(|(reference, dependency)| {
            let artifact = cut.view.acquire_dependency(&cut.store, &dependency)?;
            owners
                .planning
                .resolve_approved(&reference, artifact)
                .map_err(AppError::from)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let preparation = owners
        .planning
        .commitment_source_preparation(&input.candidate_ref, &sources)?;
    let candidate = preparation.candidate_original();
    let candidate_artifact = declared_artifact_value(candidate)?;
    let qualification_preview = owners
        .work_package
        .preview_plan_qualification(&owners.planning, &preparation)?;
    let preparation = preparation.as_json()?;
    let baseline_artifacts = sources
        .iter()
        .map(|row| declared_artifact_value(row.artifact()?))
        .collect::<Result<Vec<_>, AppError>>()?;
    let workspace = declared_binding_digest(&cut.authority)?;
    cut.ensure_current()?;
    Ok(crate::AppOutput::new(
        serde_json::json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
        "generation_id":cut.store.generation_id(),"project_id":owners.bootstrap.project().id,
        "operation_epoch":owners.bootstrap.operation_epoch(),
        "profile":cut.view.source.profile(),"read_prefix":cut.view.source.cut(),"planning_root":owners.planning.root(),
        "workspace_binding_digest":workspace,"preparation":preparation,"qualification_preview":qualification_preview,"candidate_artifact":candidate_artifact,
        "baseline_artifacts":baseline_artifacts,"write_authorized":false,"status":"facts_only",
        "limitations":["source projection does not decide equivalence","only saved exact Frozen correspondence can be reviewed for Equivalent",
            "this read does not authorize revision or publication"]}),
    ))
}

pub(crate) fn current_plan_read(
    roots: crate::OpenRequest,
    input: crate::review::input::DeclaredPlanReadInput,
) -> Result<crate::AppOutput, AppError> {
    let mut cut = CurrentPlanSourceV2::open(&roots)?;
    cut.view.require_settled()?;
    cut.check_identity(&input.generation_id, &input.project_id)?;
    let owners = cut.view.initialized()?.clone();
    let workspace = declared_binding_digest(&cut.authority)?;
    let origin = owners
        .planning
        .review_origin(&input.candidate_ref, &workspace)?;
    let correspondence_sources = owners
        .planning
        .review_correspondence_dependencies(&origin)?
        .into_iter()
        .map(|(reference, dependency)| {
            let artifact = cut.view.acquire_dependency(&cut.store, &dependency)?;
            owners
                .planning
                .resolve_approved(&reference, artifact)
                .map_err(AppError::from)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let correspondence = owners
        .planning
        .review_correspondence_projection(&origin, &correspondence_sources)?;
    let baseline = owners
        .planning
        .latest_approved(&input.candidate_ref.plan_id)
        .map(|approved| {
            let artifact = cut
                .view
                .acquire_dependency(&cut.store, approved.artifact_reference())?;
            owners
                .planning
                .resolve_approved(&approved.reference(), artifact)
                .map_err(AppError::from)
        })
        .transpose()?;
    let issue_gate = plan_approval_issue_reading(
        &cut.store,
        &mut cut.view,
        &input.candidate_ref,
        baseline.as_ref(),
    )?;
    let roots = match input.packet_root {
        Some(root) => vec![root],
        None => owners
            .review
            .packets(&origin)?
            .iter()
            .map(|packet| packet.packet_root().clone())
            .collect(),
    };
    let packets = roots
        .iter()
        .map(|root| owners.review.packet_facts(&origin, root))
        .collect::<Result<Vec<_>, _>>()?;
    let mut coverage = keelume_model::canonical::parse_json_strict(
        owners.review.coverage_projection(&origin)?.as_bytes(),
    )?;
    let mut packets = serde_json::to_value(packets)
        .map_err(|error| AppError::cli("output_encoding", error.to_string()))?;
    let mut common_obligations = Vec::<serde_json::Value>::new();
    for facts in packets.as_array_mut().expect("typed packet list") {
        let obligations = facts["packet"]["obligations"]
            .as_array_mut()
            .expect("typed packet obligations");
        for obligation in obligations {
            let index = if let Some(index) = common_obligations
                .iter()
                .position(|saved| saved == obligation)
            {
                index
            } else {
                common_obligations.push(obligation.clone());
                common_obligations.len() - 1
            };
            *obligation = serde_json::json!({"$ref":format!("/common/packet_obligations/{index}")});
        }
    }
    // Coverage keeps every original packet, including packets not selected by
    // a packet-only request. References are used only for returned packets.
    for packet in coverage["packets"]
        .as_array_mut()
        .expect("typed coverage packets")
    {
        if let Some(index) = packets
            .as_array()
            .expect("typed packet list")
            .iter()
            .position(|facts| facts["packet"]["packet_root"] == packet["packet_root"])
        {
            *packet = serde_json::json!({"$ref":format!("/packets/{index}/packet")});
        }
    }
    let value = serde_json::json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
        "generation_id":cut.store.generation_id(),"project_id":cut.authority.binding().project_id,
        "operation_epoch":owners.bootstrap.operation_epoch(),
        "profile":cut.view.source.profile(),"read_prefix":cut.view.source.cut(),"write_authorized":false,
        "candidate":{"origin":current_origin_value(&origin),"artifact":declared_artifact_value(origin.record().artifact())?,
            "candidate_root":origin.candidate_root()},
        "participant_basis":origin.participant_basis(),"coverage":coverage,"packets":packets,
        "packet_encoding":"plan-packet-v1-with-response-json-pointers","reference_base":"this_response",
        "common":{"packet_obligations":common_obligations},
        "commitment_correspondence":correspondence,
        "planning_root":owners.planning.root(),"review_state_root":owners.review.root(),
        "workspace_binding_digest":workspace,"readiness":owners.review.readiness(&origin)?,
        "issue_gate":issue_gate,
        "limitations":["declared references are not authenticated identities","readiness is not Approved, selected or execution authority", "current reads do not re-admit historical requests"],
    });
    cut.ensure_current()?;
    Ok(crate::AppOutput::new(value))
}

/// Complete loaded values, not a newly serialized Store original. Preserve the
/// full model separately from its semantic projection and unchanged Markdown.
pub(crate) fn declared_artifact_value(
    artifact: &PublishedArtifact,
) -> Result<serde_json::Value, AppError> {
    use keelume_model::declaration::DeclarationPayload;
    let model = match &artifact.payload {
        DeclarationPayload::Project(value) => value.to_canonical_json_v1(),
        DeclarationPayload::Survey(value) => value.to_canonical_json_v1(),
        DeclarationPayload::Plan(value) => value.to_canonical_json_v1(),
        DeclarationPayload::WorkPackageSpec(value) => value.to_canonical_json_v1(),
    }?;
    Ok(serde_json::json!({
        "reference":artifact.reference,
        "plan_candidate_publication":artifact.plan_candidate_publication,
        "work_package_candidate_publication":artifact.work_package_candidate_publication,
        "project_init":artifact.project_init,
        "model_json":keelume_model::canonical::parse_json_strict(&model)?,
        "semantic_json":keelume_model::canonical::parse_json_strict(artifact.semantic_json.as_bytes())?,
        "markdown_body":artifact.markdown_body,
    }))
}

pub(crate) fn declared_binding_digest(
    authority: &WorkspaceAuthority,
) -> Result<Sha256Digest, AppError> {
    use sha2::{Digest, Sha256};
    let bytes = authority.binding().to_canonical_json_v1()?;
    Ok(Sha256Digest::new(format!(
        "sha256:{:x}",
        Sha256::digest(&bytes)
    ))?)
}

pub(crate) fn fill_decision_binding(
    supplied: &mut serde_json::Value,
    observed: &serde_json::Value,
    path: &str,
) -> Result<(), AppError> {
    if supplied.is_null() {
        *supplied = observed.clone();
        return Ok(());
    }
    if let (Some(supplied), Some(observed)) = (supplied.as_object_mut(), observed.as_object()) {
        if supplied.len() != observed.len()
            || !observed.keys().all(|key| supplied.contains_key(key))
        {
            return Err(AppError::cli(
                "prepare_binding_mismatch",
                format!("{path} must retain the complete binding fields"),
            ));
        }
        for (key, value) in observed {
            fill_decision_binding(
                supplied.get_mut(key).expect("checked key"),
                value,
                &format!("{path}/{key}"),
            )?;
        }
        return Ok(());
    }
    if supplied != observed {
        return Err(AppError::cli(
            "prepare_binding_mismatch",
            format!("{path} differs from this source cut"),
        ));
    }
    Ok(())
}

#[cfg(test)]
thread_local! { static REPLAY_PASSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
#[cfg(test)]
pub(crate) fn replay_passes() -> usize {
    REPLAY_PASSES.with(std::cell::Cell::get)
}

#[derive(Clone, Copy)]
enum ArtifactSource<'a> {
    Store(&'a Store),
    Acquired(&'a OwnedReadAcquisition),
}
impl<'a> ArtifactSource<'a> {
    fn read(
        &self,
        reference: &ArtifactRef,
    ) -> Result<Cow<'a, PublishedArtifact>, keelume_store::StoreError> {
        match *self {
            Self::Store(store) => store.read_artifact(reference).map(Cow::Owned),
            Self::Acquired(source) => source.artifact(reference).map(Cow::Borrowed),
        }
    }
}

#[cfg(test)]
impl PlanningService {
    pub fn load(store: &Store) -> Result<keelume_engine::PlanningState, AppError> {
        let snapshot = store.replay_authority().map_err(store_error)?;
        load_replay_snapshot(store, &snapshot).map(PlanningReplayV1::into_state)
    }
}

fn read_event_artifact_source<'a>(
    source: &ArtifactSource<'a>,
    event: &StoredEvent,
) -> Result<Option<Cow<'a, PublishedArtifact>>, AppError> {
    PlanningReplayV1::event_artifact_reference(event)?
        .map(|reference| source.read(reference))
        .transpose()
        .map_err(store_error)
}

pub(crate) fn load_replay_snapshot(
    store: &Store,
    snapshot: &AuthoritySnapshot,
) -> Result<PlanningReplayV1, AppError> {
    replay_source(&ArtifactSource::Store(store), snapshot)
}

pub(crate) fn load_owned_replay(
    source: &OwnedReadAcquisition,
) -> Result<PlanningReplayV1, AppError> {
    replay_source(&ArtifactSource::Acquired(source), source.snapshot())
}

fn replay_source(
    source: &ArtifactSource<'_>,
    snapshot: &AuthoritySnapshot,
) -> Result<PlanningReplayV1, AppError> {
    #[cfg(test)]
    REPLAY_PASSES.with(|count| count.set(count.get() + 1));
    let replay = initial_replay(source, snapshot)?;
    for event in &snapshot.events {
        if !event.action.as_str().starts_with("keelume.planning.") {
            continue;
        }
        let artifact = read_event_artifact_source(source, event)?;
        let previous = replay
            .preserved_plan_artifact_reference(event, artifact.as_deref())?
            .map(|reference| source.read(&reference))
            .transpose()
            .map_err(store_error)?;
        replay.append_event(event, artifact.as_deref(), previous.as_deref())?;
    }
    Ok(replay)
}

fn initial_replay(
    source: &ArtifactSource<'_>,
    snapshot: &AuthoritySnapshot,
) -> Result<PlanningReplayV1, AppError> {
    let mut project = None;
    for reference in snapshot.referenced_artifacts.values() {
        let artifact = source.read(reference).map_err(store_error)?;
        PlanningReplayV1::select_project_artifact(&mut project, &artifact)?;
    }
    PlanningReplayV1::from_referenced_project(project).map_err(AppError::from)
}

fn store_error(error: keelume_store::StoreError) -> AppError {
    AppError::from(PlanningError {
        code: PlanningErrorCode::Store,
        detail: format!("{}: {}", error.code, error.detail),
    })
    .with_cause(AppError::from(error))
    .with_stage("planning_store_acquisition")
}

pub(crate) fn current_candidate_prepare(
    roots: crate::OpenRequest,
    value: serde_json::Value,
) -> Result<crate::AppOutput, AppError> {
    if !matches!(value["schema_version"].as_u64(), Some(1 | 2)) {
        return Err(AppError::cli(
            "invalid_request",
            "select the ordinary Plan candidate intention",
        ));
    }
    let mut cut = CurrentPlanSourceV2::acquire_for_read(&roots)?;
    let result = (|| {
        let owners = cut.view.initialized()?.clone();
        let operation = keelume_model::event::OperationKey {
            generation_id: cut.store.generation_id().clone(),
            operation_epoch: owners.bootstrap.operation_epoch(),
            operation_id: keelume_model::Sha256Digest::new(
                value["operation_id"].as_str().ok_or_else(|| {
                    AppError::cli("invalid_request", "operation_id must be a digest")
                })?,
            )?,
        };
        let event = cut.store.lookup_current_operation_v2(
            &cut.view.source,
            &keelume_model::event::OperationAddress::Public(operation.clone()),
        )?;
        if cut.has_phase_operation(&operation)? || event.is_some() {
            return Err(AppError::cli(
                "prepare_operation_already_recorded",
                "operation is known or pending; recover with its complete original request",
            ));
        }
        cut.view.require_settled()?;
        let workspace = declared_binding_digest(&cut.authority)?;
        let request = owners.planning.candidate_intent_request(
            &value,
            owners.bootstrap.operation_epoch(),
            &workspace,
        )?;
        let sources = owners
            .planning
            .candidate_source_dependencies(&request)?
            .into_iter()
            .map(|(reference, dependency)| {
                let artifact = cut.view.acquire_dependency(&cut.store, &dependency)?;
                owners
                    .planning
                    .resolve_approved(&reference, artifact)
                    .map_err(AppError::from)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let authorization = if request.route()
            == keelume_engine::planning::draft::PlanCandidateRouteV1::ReviseFrozen
        {
            let previous = request.previous().ok_or_else(|| {
                AppError::cli("invalid_request", "revision predecessor is absent")
            })?;
            let origin = owners.planning.review_origin(previous, &workspace)?;
            Some(owners.review.authorize_revision(&origin, &request)?)
        } else {
            None
        };
        owners.planning.prepare_candidate_with_sources(
            &request,
            &workspace,
            cut.view.source.cut().last_sequence,
            authorization.as_ref(),
            &sources,
        )?;
        Ok(crate::AppOutput::new(serde_json::json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"kind":"plan_candidate_preparation",
            "generation_id":cut.store.generation_id(),"project_id":owners.bootstrap.project().id,
            "operation_epoch":owners.bootstrap.operation_epoch(),"profile":cut.view.source.profile(),
            "read_prefix":cut.view.source.cut(),"request":request,
            "write_authorized":false,"canonical_receipt":false,
            "limitations":["An unobserved operation is not proof of no in-flight work.",
                "Preserve this complete request; the writer freshly checks policy, source, workspace and operation conflicts.",
                "Preparation is optional and neither saves content nor issues a runtime lease."]
        })))
    })();
    cut.finish_read(result)
}
