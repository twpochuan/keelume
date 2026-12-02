//! Live WorkPackage entry: acquisition and transport only; one pure WorkPackage owner admits.
use crate::{AppOutput, OpenRequest, error::AppError};
use keelume_engine::work_package_spec::live::{
    WorkPackageCandidateRequestV1, WorkPackageCandidateRouteV1, WorkPackageReviewRequestV1,
    WorkPackageReviewRouteV1,
};
use keelume_git::WorkspaceAuthority;
use serde_json::{Value, json};

fn encode(value: &Value) -> Result<Vec<u8>, AppError> {
    keelume_model::canonicalize_json_value_v1(value).map_err(Into::into)
}
fn fill_binding(value: &mut Value, key: &str, observed: Value) -> Result<(), AppError> {
    let supplied = value
        .as_object_mut()
        .and_then(|map| map.get_mut(key))
        .ok_or_else(|| AppError::cli("invalid_request", format!("missing {key}")))?;
    if supplied.is_null() {
        *supplied = observed;
    } else if *supplied != observed {
        return Err(AppError::cli(
            "stale_binding",
            format!("{key} differs from the acquired owner result"),
        ));
    }
    Ok(())
}
fn check_generation(
    cut: &crate::planning::service::CurrentPlanSourceV2,
    value: &Value,
    schema_version: u64,
) -> Result<(), AppError> {
    if value["protocol"] != keelume_model::NG_PROTOCOL
        || value["schema_version"].as_u64() != Some(schema_version)
        || value["generation_id"] != json!(cut.store.generation_id())
        || value["project_id"] != json!(cut.authority.binding().project_id)
    {
        return Err(AppError::cli(
            "generation_mismatch",
            "WorkPackage request differs from keelume/1 generation/Project",
        ));
    }
    if schema_version == 2 {
        let epoch = keelume_model::OperationEpoch::new(
            value["operation_epoch"].as_u64().ok_or_else(|| {
                AppError::cli(
                    "invalid_request",
                    "operation_epoch must be a positive integer",
                )
            })?,
        )?;
        cut.check_operation_epoch(epoch)?;
    }
    Ok(())
}
fn response(
    cut: &crate::planning::service::CurrentPlanSourceV2,
    facts: Value,
) -> Result<AppOutput, AppError> {
    let workspace = crate::planning::service::declared_binding_digest(&cut.authority)?;
    let owners = cut.view.initialized()?;
    cut.ensure_current()?;
    let mut value = json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
        "generation_id":cut.store.generation_id(),"project_id":cut.authority.binding().project_id,
        "operation_epoch":owners.bootstrap.operation_epoch(),
        "profile":cut.view.source.profile(),"read_prefix":cut.view.source.cut(),
        "planning_root":owners.planning.root(),"work_package_root":owners.work_package.root(),
        "workspace_binding_digest":workspace,"facts":null,"write_authorized":false,
        "limitations":["declared references are not authenticated identities",
            "preparation/readiness/handoff do not grant write or execution authority",
            "current applicability and baseline-change preparation do not imply Attempt or lease eligibility"]
    });
    value["facts"] = facts;
    Ok(AppOutput::new(value))
}

// Acquisition only: the Attempt owner selects its effective binding and
// validates the original; WorkPackage owns every continuation comparison.
fn continuation_baseline(
    cut: &mut crate::planning::service::CurrentPlanSourceV2,
    work_package: &keelume_model::WorkPackageId,
) -> Result<
    (
        Value,
        Option<keelume_engine::work_package_spec::live::WorkPackageResolvedApprovalOriginalV1>,
    ),
    AppError,
> {
    let owners = cut.view.initialized()?;
    let record = owners.attempt.current_for_work_package(work_package);
    let observation = json!({"read_prefix":cut.view.source.cut(),"attempt_root":owners.attempt.root(),
        "current_attempt":record.map(|row| json!({"attempt_id":row.id(),"state":row.state(),
            "record_root":row.root(),"binding_root":row.binding_root(),"implementer_reference":row.implementer_reference()}))});
    let Some(record) = record.filter(|row| row.state() == keelume_model::AttemptState::InProgress)
    else {
        return Ok((observation, None));
    };
    let locator = record.effective_work_package_approval_original();
    let provenance = locator.provenance().clone();
    let coordinate = locator.approval_coordinate().clone();
    let source_cut = locator.source_cut();
    let original = cut.view.acquire_historical_work_package_approval_original(
        &cut.store,
        &provenance,
        &coordinate,
        source_cut,
    )?;
    cut.view
        .initialized()?
        .attempt
        .current_for_work_package(work_package)
        .expect("read-only acquisition preserves the selected Attempt")
        .effective_work_package_approval_original()
        .validate_original(&original)?;
    Ok((observation, Some(original)))
}

fn attach_continuation_requirements(
    output: &mut AppOutput,
    observation: Value,
    requirements: Option<Value>,
) {
    let mut requirements = requirements.unwrap_or_else(|| {
        json!({"schema_version":1,
        "authority":false,"write_authorized":false,"scope":"necessary_conditions_only",
        "comparison":"not_applicable","reason":"no current InProgress Attempt at this cut"})
    });
    requirements["observation"] = observation;
    output.value["continuation_requirements"] = requirements;
}

pub fn execute_json(roots: OpenRequest, action: &str, bytes: &[u8]) -> Result<AppOutput, AppError> {
    let route = match action {
        "save" => Some(WorkPackageCandidateRouteV1::SaveDraft),
        "freeze" => Some(WorkPackageCandidateRouteV1::Freeze),
        "revise" | "revise-frozen" => Some(WorkPackageCandidateRouteV1::ReviseFrozen),
        "approve" => Some(WorkPackageCandidateRouteV1::Approve),
        _ => None,
    };
    if let Some(route) = route {
        let request = WorkPackageCandidateRequestV1::from_json(bytes)?;
        if request.route() != route {
            return Err(AppError::cli(
                "invalid_request",
                "WorkPackage request route differs from command",
            ));
        }
        return crate::mutation::execute_current_plan(
            roots,
            crate::mutation::CurrentPlanMutationRequestV2::WorkPackageCandidate(request),
        );
    }
    if matches!(action, "review-record" | "review-correct") {
        let value = keelume_model::canonical::parse_json_strict(bytes)?;
        let originals = crate::review::input::original_bytes(&value)?;
        let request = WorkPackageReviewRequestV1::from_json(bytes, &originals)?;
        let route = if action == "review-record" {
            WorkPackageReviewRouteV1::Record
        } else {
            WorkPackageReviewRouteV1::Correct
        };
        if request.route() != route {
            return Err(AppError::cli(
                "invalid_request",
                "WorkPackage review route differs from command",
            ));
        }
        return crate::mutation::execute_current_plan(
            roots,
            crate::mutation::CurrentPlanMutationRequestV2::WorkPackageReview(request),
        );
    }
    if action == "candidate-prepare" {
        return candidate_prepare(roots, bytes);
    }
    if action == "rebase-prepare" {
        return baseline_change_prepare(roots, bytes);
    }
    if action == "commitment-prepare" {
        return commitment_prepare(roots, bytes);
    }
    if action == "submission-prepare" {
        return submission_prepare(roots, bytes);
    }
    if !matches!(
        action,
        "preparation-context" | "readiness" | "review-packet" | "approval-prepare"
    ) {
        return Err(AppError::not_yet_migrated(
            "NG-003",
            "WorkPackage lifecycle route",
        ));
    }
    let value = keelume_model::canonical::parse_json_strict(bytes)?;
    let input = value.as_object().ok_or_else(|| {
        AppError::cli("invalid_request", "WorkPackage selector must be an object")
    })?;
    let selector = if action == "preparation-context" {
        "work_package_id"
    } else {
        "work_package_spec_ref"
    };
    let mut keys = vec![
        "protocol",
        "schema_version",
        "generation_id",
        "project_id",
        selector,
    ];
    if action == "approval-prepare" {
        keys.push("request");
    }
    if input.len() != keys.len() || keys.iter().any(|key| !input.contains_key(*key)) {
        return Err(AppError::cli(
            "invalid_request",
            "WorkPackage selector requires its exact schema fields",
        ));
    }
    let mut cut = crate::planning::service::CurrentPlanSourceV2::open(&roots)?;
    cut.view.require_settled()?;
    check_generation(&cut, &value, 1)?;
    let owners = cut.view.initialized()?.clone();
    let mut continuation = None;
    let facts = if action == "preparation-context" {
        let work_package =
            keelume_model::WorkPackageId::new(input["work_package_id"].as_str().ok_or_else(
                || AppError::cli("invalid_request", "work_package_id must be text"),
            )?)?;
        let selected = owners.planning.selected_approved()?;
        owners.work_package.preparation_context(
            &owners.planning,
            selected.approval().artifact()?,
            cut.store.project_artifact(),
            &work_package,
        )?
    } else {
        let reference = keelume_model::WorkPackageSpecRef::from_json_v1(&encode(
            &input["work_package_spec_ref"],
        )?)?;
        match action {
            "review-packet" => {
                let mut facts = owners
                    .work_package
                    .review_packet_bundle_with_readiness(&owners.planning, &reference)?;
                if let Some(support) = owners
                    .work_package
                    .record(&reference)
                    .and_then(|r| r.candidate().behavior_contract.as_ref())
                    .and_then(|c| c.assessment_support.as_ref())
                {
                    facts["assessment_originals"] =
                        super::assessment::read_support(&cut.authority, support)?;
                }
                let (observation, original) =
                    continuation_baseline(&mut cut, &reference.work_package_id)?;
                let requirements = original
                    .as_ref()
                    .map(|before| {
                        owners.work_package.continuation_requirements_for_record(
                            &owners.planning,
                            &reference,
                            before,
                        )
                    })
                    .transpose()?;
                continuation = Some((observation, requirements));
                facts
            }
            "approval-prepare" => {
                let mut preparation = if input["request"].is_null() {
                    owners
                        .work_package
                        .approval_preparation(&owners.planning, &reference)?
                } else {
                    let request = input["request"].clone();
                    check_generation(&cut, &request, 2)?;
                    let typed =
                        WorkPackageCandidateRequestV1::prepare_approval_subjects_json(&request)?;
                    if typed.previous() != Some(&reference) {
                        return Err(AppError::cli(
                            "invalid_request",
                            "approval selector differs from the requested Frozen predecessor",
                        ));
                    }
                    let prepared = crate::mutation::prepare_current_work_package_candidate(
                        &cut.store,
                        &mut cut.view,
                        cut.authority.binding(),
                        &typed,
                        Some(crate::mutation::current_admission_time()?),
                    )?;
                    let gate = crate::planning::service::prepared_work_package_issue_gate(
                        &cut.store,
                        &mut cut.view,
                        &prepared,
                    )?;
                    let mut output = owners.work_package.approval_preparation_with_request(
                        &owners.planning,
                        &reference,
                        &typed,
                    )?;
                    output["issue_gate"] = gate.as_json();
                    output
                };
                let template = if input["request"].is_null() {
                    &mut preparation["request_template"]
                } else {
                    &mut preparation["preparation"]["request_template"]
                };
                fill_binding(
                    template,
                    "operation_epoch",
                    json!(owners.bootstrap.operation_epoch()),
                )?;
                if input["request"].is_null() {
                    preparation["issue_gate"] =
                        crate::planning::service::work_package_approval_issue_reading(
                            &cut.store,
                            &mut cut.view,
                            &reference,
                        )?;
                }
                preparation
            }
            _ => {
                let mut readiness = owners
                    .work_package
                    .readiness(&owners.planning, &reference)?;
                readiness["issue_gate"] =
                    crate::planning::service::work_package_approval_issue_reading(
                        &cut.store,
                        &mut cut.view,
                        &reference,
                    )?;
                readiness
            }
        }
    };
    let mut output = response(&cut, facts)?;
    if let Some((observation, requirements)) = continuation {
        attach_continuation_requirements(&mut output, observation, requirements);
    }
    Ok(output)
}

/// A full proposed review request with explicitly nullable binding fields.
/// Supplied non-null bindings are never refreshed over the reviewer's original.
fn submission_prepare(roots: OpenRequest, bytes: &[u8]) -> Result<AppOutput, AppError> {
    let mut value = keelume_model::canonical::parse_json_strict(bytes)?;
    let cut = crate::planning::service::CurrentPlanSourceV2::open(&roots)?;
    cut.view.require_settled()?;
    check_generation(&cut, &value, 2)?;
    let owners = cut.view.initialized()?;
    let reference =
        keelume_model::WorkPackageSpecRef::from_json_v1(&encode(&value["candidate_ref"])?)?;
    let row = owners.work_package.record(&reference).ok_or_else(|| {
        AppError::cli(
            "invalid_request",
            "necessary current WorkPackage candidate is absent",
        )
    })?;
    let slot = row
        .coverage()
        .required_slots()
        .iter()
        .copied()
        .find(|slot| json!(slot) == value["slot"])
        .ok_or_else(|| {
            AppError::cli(
                "invalid_request",
                "review slot is not assigned to this WorkPackage candidate",
            )
        })?;
    let facts = owners
        .work_package
        .review_admission_facts(&reference, slot)?;
    if value["packet_root"] != json!(facts.packet_root()) {
        return Err(AppError::cli(
            "stale_binding",
            "review must name the actual previously obtained packet root",
        ));
    }
    for (field, binding) in [
        ("candidate_root", facts.candidate_root()),
        ("participant_basis_root", facts.participant_basis_root()),
        ("coverage_root", facts.coverage_root()),
    ] {
        fill_binding(&mut value, field, json!(binding))?;
    }
    fill_binding(
        &mut value,
        "predecessor_batch_root",
        json!(facts.predecessor_batch_root()),
    )?;
    fill_binding(
        &mut value,
        "workspace_binding_digest",
        json!(crate::planning::service::declared_binding_digest(
            &cut.authority
        )?),
    )?;
    fill_binding(
        &mut value,
        "expected_planning_root",
        json!(owners.planning.root()),
    )?;
    fill_binding(
        &mut value,
        "expected_work_package_root",
        json!(owners.work_package.root()),
    )?;
    let originals = crate::review::input::original_bytes(&value)?;
    let request = WorkPackageReviewRequestV1::from_json(&encode(&value)?, &originals)?;
    let observation = crate::mutation::current_work_package_observation(
        &cut.view,
        cut.authority.binding(),
        None,
    )?;
    let prepared = owners.work_package.prepare_review_with_facts(
        &owners.planning,
        &request,
        observation,
        facts,
    )?;
    response(
        &cut,
        prepared.submission_preparation_bundle(&owners.planning)?,
    )
}

fn commitment_prepare(roots: OpenRequest, bytes: &[u8]) -> Result<AppOutput, AppError> {
    let request = WorkPackageCandidateRequestV1::from_json(bytes)?;
    if request.route() == WorkPackageCandidateRouteV1::Approve {
        return Err(AppError::cli(
            "invalid_request",
            "use approval-prepare for a decision proposal",
        ));
    }
    let mut cut = crate::planning::service::CurrentPlanSourceV2::open(&roots)?;
    cut.view.require_settled()?;
    check_generation(&cut, &json!(request), 2)?;
    let time = request
        .requires_decision_time()
        .then(crate::mutation::current_admission_time)
        .transpose()?;
    let prepared = crate::mutation::prepare_current_work_package_candidate(
        &cut.store,
        &mut cut.view,
        cut.authority.binding(),
        &request,
        time,
    )?;
    let (observation, original) =
        continuation_baseline(&mut cut, &request.candidate().work_package_id)?;
    let owners = cut.view.initialized()?;
    let requirements = original
        .as_ref()
        .map(|before| prepared.continuation_requirements(&owners.planning, before))
        .transpose()?;
    let facts = prepared.commitment_preparation_bundle_with_applicability(&owners.planning)?;
    let mut output = response(&cut, facts)?;
    attach_continuation_requirements(&mut output, observation, requirements);
    Ok(output)
}

fn baseline_change_prepare(roots: OpenRequest, bytes: &[u8]) -> Result<AppOutput, AppError> {
    let value = keelume_model::canonical::parse_json_strict(bytes)?;
    let mut cut = crate::planning::service::CurrentPlanSourceV2::open(&roots)?;
    cut.view.require_settled()?;
    check_generation(&cut, &value, 2)?;
    let owners = cut.view.initialized()?.clone();
    let selected = owners.planning.selected_approved()?;
    let preparation = owners.work_package.prepare_baseline_change_facts(
        &owners.planning,
        selected.approval().artifact()?,
        cut.store.project_artifact(),
        &value,
    )?;
    if value
        .pointer("/baseline_change/decision")
        .is_some_and(Value::is_null)
    {
        return response(&cut, preparation.bundle(&owners.planning)?);
    }
    let request = WorkPackageCandidateRequestV1::prepare_baseline_change_subjects_json(
        preparation.request(),
    )?;
    let prepared = crate::mutation::prepare_current_work_package_candidate(
        &cut.store,
        &mut cut.view,
        cut.authority.binding(),
        &request,
        Some(crate::mutation::current_admission_time()?),
    )?;
    response(
        &cut,
        preparation.complete_bundle(&owners.planning, &prepared)?,
    )
}

fn candidate_prepare(roots: OpenRequest, bytes: &[u8]) -> Result<AppOutput, AppError> {
    let value = keelume_model::canonical::parse_json_strict(bytes)?;
    for field in [
        "assessment_settings",
        "assessment_results",
        "assessment_method",
        "assessment_invocation",
    ] {
        if value.get(field).is_some() {
            return Err(AppError::cli(
                "invalid_request",
                "select the ordinary WorkPackage candidate intention",
            ));
        }
    }
    let mut cut = crate::planning::service::CurrentPlanSourceV2::acquire_for_read(&roots)?;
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
        require_unrecorded(&cut, operation)?;
        cut.view.require_settled()?;
        let selected = owners.planning.selected_approved()?;
        let workspace = crate::planning::service::declared_binding_digest(&cut.authority)?;
        let needs_default_workset = value["schema_version"] == 2
            && value["candidate"].get("workset_policy").is_none()
            && matches!(
                value["route"].as_str(),
                Some("work_package_save_draft" | "work_package_revise_frozen")
            );
        let (workset_source, default_workset) = if needs_default_workset {
            let (location, preferences) =
                crate::project_preferences::work_package_preferences(&cut.authority);
            let (source, policy) = crate::project_preferences::workset_defaults(
                &cut.authority,
                &preferences?,
                &location,
            )?;
            (Some(source), Some(policy))
        } else {
            (None, None)
        };
        let request = owners.work_package.candidate_intent_request(
            &owners.planning,
            selected.approval().artifact()?,
            cut.store.project_artifact(),
            &value,
            owners.bootstrap.operation_epoch(),
            &workspace,
            default_workset.as_ref(),
        )?;
        let time = request
            .requires_decision_time()
            .then(crate::mutation::current_admission_time)
            .transpose()?;
        let prepared = crate::mutation::prepare_current_work_package_candidate(
            &cut.store,
            &mut cut.view,
            cut.authority.binding(),
            &request,
            time,
        )?;
        let mut output = json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"kind":"work_package_candidate_preparation",
            "generation_id":cut.store.generation_id(),"project_id":owners.bootstrap.project().id,
            "operation_epoch":owners.bootstrap.operation_epoch(),"profile":cut.view.source.profile(),
            "read_prefix":cut.view.source.cut(),"request":prepared.request(),
            "proposal_comparison":prepared.proposal_comparison()?,
            "write_authorized":false,"canonical_receipt":false,
            "limitations":["An unobserved operation is not proof of no in-flight work.",
                "Preserve this complete request; the writer freshly checks policy, source, workspace and operation conflicts.",
                "Preparation is optional and neither saves content nor issues a runtime lease."]
        });
        if value["schema_version"] == 2 {
            let selection = if value["candidate"].get("workset_policy").is_some() {
                "explicit"
            } else if value["route"] == "work_package_freeze" {
                "saved_predecessor"
            } else {
                "project_defaults"
            };
            let before = match prepared.request().previous() {
                Some(reference) => owners
                    .work_package
                    .record(reference)
                    .ok_or_else(|| {
                        AppError::cli("invalid_request", "exact workset predecessor is absent")
                    })?
                    .candidate()
                    .workset_policy
                    .as_ref(),
                None => None,
            };
            let after = prepared.request().candidate().workset_policy.as_ref();
            let before_rules = before.map_or(&[][..], |policy| policy.effective_rules.as_slice());
            let after_rules = after.map_or(&[][..], |policy| policy.effective_rules.as_slice());
            output["workset_policy_preparation"] = json!({
                "selection":selection,"preferences":workset_source,"effective_policy":after,
                "delta":{
                    "previous":prepared.request().previous(),"before":before,"changed":before != after,
                    "added_rules":after_rules.iter().filter(|rule| !before_rules.contains(*rule)).collect::<Vec<_>>(),
                    "removed_rules":before_rules.iter().filter(|rule| !after_rules.contains(*rule)).collect::<Vec<_>>()
                }
            });
        }
        Ok(AppOutput::new(output))
    })();
    cut.finish_read(result)
}

fn require_unrecorded(
    cut: &crate::planning::service::CurrentPlanSourceV2,
    operation: keelume_model::event::OperationKey,
) -> Result<(), AppError> {
    if cut.has_public_or_phase_operation(&operation)? {
        return Err(AppError::cli(
            "prepare_operation_already_recorded",
            "operation is known or pending; recover with its complete original request",
        ));
    }
    Ok(())
}
