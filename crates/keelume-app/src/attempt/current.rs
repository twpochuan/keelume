//! Current Attempt fact acquisition. The owner alone admits the transition;
//! this adapter neither writes canonical state nor publishes runtime authority.

use super::git_probe;
use crate::{error::AppError, read_view::acquisition::CurrentReadV2};
use keelume_engine::attempt::live::{
    AttemptContinueOwnerFactsV1, AttemptCurrentActionV1, AttemptCurrentCutV1,
    AttemptCurrentRequestV1, AttemptPostreviewWorkspaceFactsV1, AttemptProgressOwnerFactsV1,
    AttemptProgressWorkspaceFactsV1, AttemptReviewOwnerFactsV1, AttemptStartOwnerFactsV1,
    AttemptStartWorkspaceFactsV1, PreparedAttemptCurrentV1,
};
use keelume_git::{RevalidationMode, WorkspaceAuthority};
use keelume_store::Store;

pub(crate) struct QualifiedAttemptFacts {
    pub(crate) qualified: keelume_engine::work_package_spec::live::WorkPackageQualifiedApprovalV1,
    pub(crate) original:
        keelume_engine::work_package_spec::live::WorkPackageResolvedApprovalOriginalV1,
    pub(crate) dependencies:
        Vec<keelume_engine::work_package_spec::live::WorkPackageQualifiedApprovalV1>,
    pub(crate) findings: keelume_engine::attempt::live::AttemptFindingFactsV1,
}

/// Read-only current selection. Acquisition failures remain failures; only the
/// pure owner's eligibility decision is rendered as a refusal observation.
/// No serialized output is consumed by a writer or by runtime publication.
pub(crate) fn observe_active(
    store: &Store,
    view: &mut CurrentReadV2,
    authority: &WorkspaceAuthority,
) -> Result<serde_json::Value, AppError> {
    use serde_json::json;
    let owners = view.initialized()?.clone();
    let cut =
        AttemptCurrentCutV1::from_roots(
            view.source.profile(),
            view.source.cut().last_sequence,
            view.source.cut().last_digest.clone().ok_or_else(|| {
                AppError::cli("invalid_authority", "initialized cut lacks digest")
            })?,
            &owners.roots(),
        )?;
    let workspace = git_probe::workspace_facts(authority)?;
    let mut attempts = Vec::new();
    for record in owners.attempt.current_records() {
        // Terminal/now-unqualified work still names its exact original, not
        // latest_approved or a reconstructed display JSON approval.
        let original = record.effective_work_package_approval_original();
        view.acquire_historical_work_package_approval_original(
            store,
            original.provenance(),
            original.approval_coordinate(),
            original.source_cut(),
        )?;
        let qualified = owners
            .work_package
            .qualified_approval(&owners.planning, record.work_package_id())?;
        let mut row = json!({"record":record.as_json(),"eligibility":"not_in_progress",
            "qualification":null,"findings":null,"capsule":null,"refusal":null,
            "write_authorized":false});
        if let Some(qualified) = qualified {
            let original =
                view.acquire_qualified_work_package_approval_original(store, &qualified)?;
            let dependencies = qualified
                .required_upstream_work_package_ids()?
                .iter()
                .map(|id| owners.work_package.qualified_approval(&owners.planning, id))
                .collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .flatten()
                .collect::<Vec<_>>();
            let findings = owners.finding.attempt_facts(
                view.source.profile(),
                &owners.planning,
                &qualified,
                &original,
                &owners.attempt,
                Some(record.id()),
            )?;
            row["qualification"] = json!({"root":qualified.qualification_root(),
                "approved_ref":qualified.approved_ref(),"selected_plan":qualified.selected_plan_ref()});
            row["findings"] = json!(findings);
            if record.state() == keelume_model::AttemptState::InProgress {
                let eligible = owners.attempt.current_eligibility(
                    view.source.profile(),
                    record.id(),
                    &cut,
                    &qualified,
                    &dependencies,
                    &findings,
                );
                match eligible {
                    Ok(eligible) => match eligible.validate_workspace(&workspace) {
                        Ok(()) => {
                            for commit in record.required_ancestry_commits() {
                                git_probe::ensure_ancestor(
                                    authority.implementation_root(),
                                    &commit,
                                    &git_probe::head_commit(&workspace.binding.head),
                                    record.id(),
                                )?;
                            }
                            row["capsule"] = json!(keelume_engine::capsule::current::CurrentExecutionCapsuleV1::from_eligible(
                                &eligible, &workspace, record.implementer_reference())?);
                            row["eligibility"] = json!("eligible");
                        }
                        Err(error) => {
                            row["eligibility"] = json!("refused");
                            row["refusal"] = json!(error);
                        }
                    },
                    Err(error) => {
                        row["eligibility"] = json!("refused");
                        row["refusal"] = json!(error);
                    }
                }
            }
        } else if record.state() == keelume_model::AttemptState::InProgress {
            row["eligibility"] = json!("work_package_not_qualified");
        }
        attempts.push(row);
    }
    view.check(store)?;
    Ok(json!(attempts))
}

fn qualified_work_package_facts(
    store: &Store,
    view: &mut CurrentReadV2,
    owners: &crate::read_view::acquisition::CurrentOwnersV2,
    work_package: &keelume_model::WorkPackageId,
) -> Result<
    (
        keelume_engine::work_package_spec::live::WorkPackageQualifiedApprovalV1,
        keelume_engine::work_package_spec::live::WorkPackageResolvedApprovalOriginalV1,
        Vec<keelume_engine::work_package_spec::live::WorkPackageQualifiedApprovalV1>,
    ),
    AppError,
> {
    let qualified = owners
        .work_package
        .qualified_approval(&owners.planning, work_package)?
        .ok_or_else(|| {
            AppError::cli(
                "work_package_spec_not_current",
                "Attempt WorkPackage is not qualified",
            )
        })?;
    let original = view.acquire_qualified_work_package_approval_original(store, &qualified)?;
    let dependencies = qualified
        .required_upstream_work_package_ids()?
        .iter()
        .map(|work_package| {
            owners
                .work_package
                .qualified_approval(&owners.planning, work_package)?
                .ok_or_else(|| {
                    AppError::cli(
                        "dependency_not_accepted",
                        "required upstream WorkPackage is not qualified",
                    )
                })
        })
        .collect::<Result<Vec<_>, AppError>>()?;
    Ok((qualified, original, dependencies))
}

pub(crate) fn qualified_facts(
    store: &Store,
    view: &mut CurrentReadV2,
    owners: &crate::read_view::acquisition::CurrentOwnersV2,
    work_package: &keelume_model::WorkPackageId,
    attempt: Option<&keelume_model::AttemptId>,
) -> Result<QualifiedAttemptFacts, AppError> {
    let (qualified, original, dependencies) =
        qualified_work_package_facts(store, view, owners, work_package)?;
    let findings = owners.finding.attempt_facts(
        view.source.profile(),
        &owners.planning,
        &qualified,
        &original,
        &owners.attempt,
        attempt,
    )?;
    Ok(QualifiedAttemptFacts {
        qualified,
        original,
        dependencies,
        findings,
    })
}

/// One current owner qualification shared by runtime and writable context reads.
/// No worktree inventory, cumulative diff or lease is produced here.
pub(crate) fn active_capsule(
    store: &Store,
    view: &mut CurrentReadV2,
    authority: &WorkspaceAuthority,
    attempt_id: &keelume_model::AttemptId,
    actor: &keelume_model::DeclaredRef,
) -> Result<keelume_engine::capsule::current::CurrentExecutionCapsuleV1, AppError> {
    Ok(active_capsule_inputs(store, view, authority, attempt_id, actor)?.0)
}

pub(crate) fn active_context(
    store: &Store,
    view: &mut CurrentReadV2,
    authority: &WorkspaceAuthority,
    attempt_id: &keelume_model::AttemptId,
    actor: &keelume_model::DeclaredRef,
) -> Result<
    (
        keelume_engine::capsule::current::CurrentExecutionContextV1,
        keelume_engine::finding::live::FindingExecutionOriginalsV1,
    ),
    AppError,
> {
    let (capsule, facts) = active_capsule_inputs(store, view, authority, attempt_id, actor)?;
    let owners = view.initialized()?;
    let originals = owners.finding.execution_originals(&facts.findings)?;
    if originals.finding_root() != &capsule.cut().finding_root {
        return Err(AppError::cli(
            "invalid_authority",
            "Finding originals differ from the execution cut",
        ));
    }
    Ok((
        keelume_engine::capsule::current::CurrentExecutionContextV1::from_current(
            capsule,
            &owners.planning.selected_approved()?,
            &facts.qualified,
            &facts.original,
            owners
                .attempt
                .record(attempt_id)
                .expect("checked current Attempt"),
            &facts.findings,
        )?,
        originals,
    ))
}

fn active_capsule_inputs(
    store: &Store,
    view: &mut CurrentReadV2,
    authority: &WorkspaceAuthority,
    attempt_id: &keelume_model::AttemptId,
    actor: &keelume_model::DeclaredRef,
) -> Result<
    (
        keelume_engine::capsule::current::CurrentExecutionCapsuleV1,
        QualifiedAttemptFacts,
    ),
    AppError,
> {
    view.require_settled()?;
    let owners = view.initialized()?.clone();
    let record = owners
        .attempt
        .record(attempt_id)
        .ok_or_else(|| AppError::cli("unknown_attempt", "runtime Attempt is absent"))?;
    let cut =
        AttemptCurrentCutV1::from_roots(
            view.source.profile(),
            view.source.cut().last_sequence,
            view.source.cut().last_digest.clone().ok_or_else(|| {
                AppError::cli("invalid_authority", "initialized cut lacks digest")
            })?,
            &owners.roots(),
        )?;
    let facts = qualified_facts(
        store,
        view,
        &owners,
        record.work_package_id(),
        Some(attempt_id),
    )?;
    let eligible = owners.attempt.current_eligibility(
        view.source.profile(),
        attempt_id,
        &cut,
        &facts.qualified,
        &facts.dependencies,
        &facts.findings,
    )?;
    let workspace = git_probe::workspace_facts(authority)?;
    eligible.validate_workspace(&workspace)?;
    for commit in record.required_ancestry_commits() {
        git_probe::ensure_ancestor(
            authority.implementation_root(),
            &commit,
            &git_probe::head_commit(&workspace.binding.head),
            attempt_id,
        )?;
    }
    let capsule = keelume_engine::capsule::current::CurrentExecutionCapsuleV1::from_eligible(
        &eligible, &workspace, actor,
    )?;
    view.check(store)?;
    Ok((capsule, facts))
}

pub(crate) fn prepare(
    store: &Store,
    view: &mut CurrentReadV2,
    authority: &WorkspaceAuthority,
    request: &AttemptCurrentRequestV1,
) -> Result<PreparedAttemptCurrentV1, AppError> {
    view.require_settled()?;
    let owners = view.initialized()?.clone();
    let cut = AttemptCurrentCutV1::from_roots(
        view.source.profile(),
        view.source.cut().last_sequence,
        view.source.cut().last_digest.clone().ok_or_else(|| {
            AppError::cli("invalid_authority", "Attempt requires initialized source")
        })?,
        &owners.roots(),
    )?;
    if let AttemptCurrentRequestV1::Abort(abort) = request {
        // Canonical-only recovery has a separate explicit opener. Never turn
        // a failed workspace acquisition into a recovery authorization.
        return Ok(owners.attempt.prepare_abort(
            view.source.profile(),
            abort.clone(),
            &cut,
            Some(&git_probe::workspace_facts(authority)?),
        )?);
    }
    let work_package_id = match request {
        AttemptCurrentRequestV1::Start(start) => &start.work_package_spec_ref().work_package_id,
        AttemptCurrentRequestV1::Progress(_)
        | AttemptCurrentRequestV1::Save(_)
        | AttemptCurrentRequestV1::Review(_)
        | AttemptCurrentRequestV1::Resume(_) => owners
            .attempt
            .record(request.attempt_id())
            .ok_or_else(|| AppError::cli("unknown_attempt", "progress Attempt is absent"))?
            .work_package_id(),
        AttemptCurrentRequestV1::Abort(_) => unreachable!(),
    };
    let predecessor = match request {
        AttemptCurrentRequestV1::Start(start) => {
            start.predecessor().map(|row| row.predecessor_id())
        }
        AttemptCurrentRequestV1::Progress(_)
        | AttemptCurrentRequestV1::Save(_)
        | AttemptCurrentRequestV1::Review(_)
        | AttemptCurrentRequestV1::Resume(_) => Some(request.attempt_id()),
        AttemptCurrentRequestV1::Abort(_) => unreachable!(),
    };
    let (qualified, original, dependencies) =
        qualified_work_package_facts(store, view, &owners, work_package_id)?;
    let previous = if let AttemptCurrentRequestV1::Start(start) = request {
        start
            .predecessor()
            .map(|link| {
                owners
                    .attempt
                    .record(link.predecessor_id())
                    .ok_or_else(|| AppError::cli("continuation_mismatch", "predecessor is absent"))
            })
            .transpose()?
    } else {
        None
    };
    let predecessor_original = previous
        .map(|record| {
            let locator = record.effective_work_package_approval_original();
            view.acquire_historical_work_package_approval_original(
                store,
                locator.provenance(),
                locator.approval_coordinate(),
                locator.source_cut(),
            )
        })
        .transpose()?;
    let implementation_successor = matches!(request, AttemptCurrentRequestV1::Start(start)
        if start.implementation_successor_from().is_some());
    let ancestry = if implementation_successor {
        Some(
            owners
                .work_package
                .approved_ancestry_originals(
                    predecessor_original.as_ref().ok_or_else(|| {
                        AppError::cli(
                            "continuation_mismatch",
                            "Accepted predecessor original is absent",
                        )
                    })?,
                    &original,
                )?
                .ok_or_else(|| {
                    AppError::cli(
                        "continuation_mismatch",
                        "target is not an Approved descendant",
                    )
                })?,
        )
    } else {
        None
    };
    let accepted_successor = ancestry
        .as_ref()
        .map(|ancestry| {
            owners.finding.accepted_successor_start_facts(
                view.source.profile(),
                &cut,
                &owners.planning,
                &qualified,
                &original,
                &owners.attempt,
                previous.expect("D predecessor"),
                predecessor_original.as_ref().expect("D original"),
                ancestry,
            )
        })
        .transpose()?;
    let findings = if let Some(accepted) = &accepted_successor {
        accepted.findings().clone()
    } else {
        owners.finding.attempt_facts(
            view.source.profile(),
            &owners.planning,
            &qualified,
            &original,
            &owners.attempt,
            predecessor,
        )?
    };
    match request {
        AttemptCurrentRequestV1::Start(start) => {
            let candidate = original.record().candidate();
            let mut policies = Vec::new();
            for policy in [
                candidate.workset_policy.as_ref(),
                previous.and_then(|row| row.workset_policy()),
            ]
            .into_iter()
            .flatten()
            {
                if !policies.contains(&policy) {
                    policies.push(policy);
                }
            }
            let (workset, universe) = git_probe::observe_current_workset(
                store,
                &view.source,
                &owners,
                authority,
                request.attempt_id(),
                start.expected_delivery_base(),
                &policies,
            )?;
            let generation_baseline = if let Some(facts) = workset
                .canonical
                .as_ref()
                .filter(|facts| facts.base_commit == authority.binding().base_commit)
            {
                facts.clone()
            } else {
                git_probe::observe_current_canonical_content(
                    store,
                    &view.source,
                    &owners,
                    authority,
                    &universe,
                    &authority.binding().base_commit,
                    &[],
                )?
            };
            let continuation = previous
                .map(|record| {
                    git_probe::observe_live_start_continuation(
                        authority,
                        &universe,
                        request.attempt_id(),
                        record,
                        candidate.workset_policy.as_ref(),
                        &workset,
                        &candidate.allowed_paths,
                    )
                })
                .transpose()?;
            let facts = AttemptStartWorkspaceFactsV1 {
                workspace: git_probe::workspace_facts(authority)?,
                generation_baseline,
                workset,
                continuation,
            };
            Ok(owners.attempt.prepare_start(
                view.source.profile(),
                start.clone(),
                &cut,
                AttemptStartOwnerFactsV1 {
                    qualified: &qualified,
                    original: &original,
                    predecessor_original: predecessor_original.as_ref(),
                    ancestry: ancestry.as_ref(),
                    accepted_successor: accepted_successor.as_ref(),
                    dependencies: &dependencies,
                    findings: &findings,
                },
                &facts,
            )?)
        }
        AttemptCurrentRequestV1::Review(_) | AttemptCurrentRequestV1::Resume(_) => {
            let previous = owners
                .attempt
                .record(request.attempt_id())
                .expect("resolved postreview WorkPackage");
            let policies = previous.workset_policy().into_iter().collect::<Vec<_>>();
            let (workset, universe) = git_probe::observe_current_workset(
                store,
                &view.source,
                &owners,
                authority,
                request.attempt_id(),
                previous.original_delivery_base(),
                &policies,
            )?;
            authority.validate_universe(&universe)?;
            let workspace = AttemptPostreviewWorkspaceFactsV1 {
                workspace: git_probe::workspace_facts(authority)?,
                workset,
                final_head: authority.revalidate(RevalidationMode::PinnedHead)?,
            };
            let current = AttemptProgressOwnerFactsV1 {
                qualified: &qualified,
                original: &original,
                dependencies: &dependencies,
                findings: &findings,
            };
            match request {
                AttemptCurrentRequestV1::Resume(resume) => Ok(owners.attempt.prepare_resume(
                    view.source.profile(),
                    resume.clone(),
                    &cut,
                    current,
                    &workspace,
                )?),
                AttemptCurrentRequestV1::Review(review) => {
                    // CR makes no Evidence satisfaction claim.
                    if review.verdict() == keelume_model::ReviewVerdict::ChangesRequested {
                        let now = review_time_ms()?;
                        return Ok(owners.attempt.prepare_review(
                            view.source.profile(),
                            review.clone(),
                            &cut,
                            &owners.roots(),
                            AttemptReviewOwnerFactsV1 {
                                current,
                                evidence: None,
                            },
                            &workspace,
                            now,
                        )?);
                    }
                    // CR returned above. Only a new PASS consumes the Issue gate.
                    let issue_obligations = qualified.evidence_read_obligations(&original)?;
                    let work_package_facts = owners
                        .work_package
                        .issue_commitment_facts(&owners.planning, &issue_obligations)?;
                    let issue_target =
                        keelume_engine::planning::draft::IssueGateTargetV1::AttemptPass {
                            work_package: qualified.approved_ref().clone(),
                            plan: qualified.selected_plan_ref().clone(),
                        };
                    crate::planning::service::issue_gate(
                        store,
                        view,
                        &issue_target,
                        vec![work_package_facts],
                    )?
                    .require_clear()?;
                    let selector = review.evidence_selector().ok_or_else(|| {
                        AppError::cli("invalid_request", "PASS requires its Evidence selector")
                    })?;
                    let candidate = previous.fixed_candidate().ok_or_else(|| {
                        AppError::cli("invalid_request", "review requires a true Submit")
                    })?;
                    let manifest = crate::evidence::originals::acquire_fixed_manifest(
                        authority,
                        candidate.commit(),
                        selector.manifest_path(),
                        Some(selector.manifest_digest()),
                    )?;
                    let inputs =
                        crate::evidence::originals::observe_inputs(authority, manifest.read_set());
                    let obligations = qualified.evidence_obligations(&original)?;
                    // Observe time under the writer after acquiring actual inputs.
                    let now = review_time_ms()?;
                    let evaluation = owners.evidence.evaluate(
                        view.source.profile(),
                        &cut,
                        &obligations,
                        &owners.attempt,
                        request.attempt_id(),
                        &manifest,
                        &inputs,
                        now,
                    )?;
                    Ok(owners.attempt.prepare_review(
                        view.source.profile(),
                        review.clone(),
                        &cut,
                        &owners.roots(),
                        AttemptReviewOwnerFactsV1 {
                            current,
                            evidence: Some(evaluation.attempt_facts()),
                        },
                        &workspace,
                        now,
                    )?)
                }
                _ => unreachable!("postreview branch"),
            }
        }
        AttemptCurrentRequestV1::Save(_) => Err(AppError::cli(
            "not_yet_migrated",
            "controlled-save effects are not connected",
        )),
        AttemptCurrentRequestV1::Progress(progress) => {
            let previous = owners
                .attempt
                .record(request.attempt_id())
                .expect("resolved progress WorkPackage");
            let policies = previous.workset_policy().into_iter().collect::<Vec<_>>();
            let (workset, universe) = git_probe::observe_current_workset(
                store,
                &view.source,
                &owners,
                authority,
                request.attempt_id(),
                previous.original_delivery_base(),
                &policies,
            )?;
            let head = git_probe::head_commit(universe.accepted_head());
            let mut ancestry_commits = Vec::new();
            for commit in previous.required_ancestry_commits() {
                git_probe::ensure_ancestor(
                    authority.implementation_root(),
                    &commit,
                    &head,
                    request.attempt_id(),
                )?;
                ancestry_commits.push((
                    commit,
                    keelume_engine::attempt::workspace::AttemptAncestryObservationV1::Ancestor,
                ));
            }
            let cumulative_changed_paths = git_probe::fixed_changed_paths(
                authority.implementation_root(),
                previous.original_delivery_base(),
                &head,
            )?;
            let projection = workset.project_delivery_paths(
                request.attempt_id(),
                previous.workset_policy(),
                authority.binding(),
                previous.original_delivery_base(),
                &cumulative_changed_paths,
            )?;
            let mut projected = projection
                .as_ref()
                .map(|row| row.delivery_paths())
                .unwrap_or_else(|| cumulative_changed_paths.clone());
            let current_workset = workset.workset_with_policy(
                previous.id(),
                Some(previous.baseline()),
                previous.workset_policy(),
                authority.binding(),
            )?;
            projected.extend(keelume_engine::attempt::workspace::paths_for(
                &current_workset,
            ));
            projected.sort();
            projected.dedup();
            let paths = git_probe::observe_paths(
                authority,
                &universe,
                previous.allowed_paths(),
                &projected,
            )?;
            authority.validate_universe(&universe)?;
            let facts = AttemptProgressWorkspaceFactsV1 {
                workspace: git_probe::workspace_facts(authority)?,
                workset,
                ancestry_commits,
                cumulative_changed_paths,
                paths,
                final_head: authority.revalidate(RevalidationMode::PinnedHead)?,
            };
            let owner_facts = AttemptProgressOwnerFactsV1 {
                qualified: &qualified,
                original: &original,
                dependencies: &dependencies,
                findings: &findings,
            };
            if request.action() == AttemptCurrentActionV1::Continue {
                let locator = previous.effective_work_package_approval_original();
                let before = view.acquire_historical_work_package_approval_original(
                    store,
                    locator.provenance(),
                    locator.approval_coordinate(),
                    locator.source_cut(),
                )?;
                let successor =
                    view.acquire_approved_successor(store, &qualified, &before, &original)?;
                let authority_originals =
                    owners.work_package.capture_approved_successor_originals(
                        &owners.planning,
                        &qualified,
                        &before,
                        &original,
                        &successor,
                        cut.sequence,
                    )?;
                Ok(owners.attempt.prepare_continue(
                    view.source.profile(),
                    progress.clone(),
                    &cut,
                    AttemptContinueOwnerFactsV1 {
                        current: owner_facts,
                        before: &before,
                        successor: &successor,
                        authority_originals: &authority_originals,
                    },
                    &facts,
                )?)
            } else {
                Ok(owners.attempt.prepare_progress(
                    view.source.profile(),
                    progress.clone(),
                    &cut,
                    owner_facts,
                    &facts,
                )?)
            }
        }
        AttemptCurrentRequestV1::Abort(_) => unreachable!(),
    }
}

// The review owner receives an actual clock observation at its existing
// admission point; reading time does not depend on the process runner.
fn review_time_ms() -> Result<u64, AppError> {
    let milliseconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| AppError::cli("clock_unavailable", error.to_string()))?
        .as_millis();
    milliseconds
        .try_into()
        .map_err(|_| AppError::cli("clock_unavailable", "clock overflow"))
}
