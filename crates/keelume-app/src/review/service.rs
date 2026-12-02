use crate::error::AppError;

pub(crate) fn submission_prepare(
    roots: crate::OpenRequest,
    input: super::input::PlanSubmissionPrepareInputV1,
) -> Result<crate::AppOutput, AppError> {
    use serde_json::json;
    let cut = crate::planning::service::CurrentPlanSourceV2::open(&roots)?;
    cut.view.require_settled()?;
    if let Some(identity) = &input.identity {
        cut.check_identity(&identity.generation_id, &identity.project_id)?;
        cut.check_operation_epoch(identity.operation_epoch)?;
    }
    let generation_id = cut.store.generation_id();
    let project_id = &cut.authority.binding().project_id;
    let operation_epoch = cut.view.initialized()?.bootstrap.operation_epoch();
    let address =
        keelume_model::event::OperationAddress::Public(keelume_model::event::OperationKey {
            generation_id: generation_id.clone(),
            operation_epoch,
            operation_id: input.operation_id.clone(),
        });
    if cut
        .store
        .lookup_current_operation_v2(&cut.view.source, &address)?
        .is_some()
    {
        cut.ensure_current()?;
        return Err(AppError::cli(
            "prepare_operation_already_recorded",
            "operation is already saved; query operation with the complete original request instead of preparing again",
        ));
    }
    let owners = cut.view.initialized()?;
    let workspace = crate::planning::service::declared_binding_digest(&cut.authority)?;
    let origin = owners
        .planning
        .review_origin(&input.candidate_ref, &workspace)?;
    let coverage = keelume_model::canonical::parse_json_strict(
        owners.review.coverage_projection(&origin)?.as_bytes(),
    )?;
    let packet = owners.review.packet_facts(&origin, &input.packet_root)?;
    let observed = json!({
        "workspace_binding_digest":workspace,
        "candidate_root":origin.candidate_root(),
        "participant_basis_root":origin.participant_basis().root(),
        "review_coverage_root":packet.review_coverage_root(),
        "expected_planning_root":origin.planning_root(),
        "expected_review_state_root":owners.review.root(),
        "predecessor_batch_root":packet.predecessor_batch_root(),
    });
    let mut mismatches = Vec::new();
    for field in super::input::SUBMISSION_BINDINGS {
        let supplied = &input.bindings[field];
        if !supplied.is_null() && supplied != &observed[field] {
            mismatches.push(json!({"path":format!("/bindings/{field}"), "supplied":supplied, "observed":observed[field]}));
        }
    }
    if input.request["route"] == "plan_review_correct" {
        let predecessor = packet
            .current_result()
            .map(|result| json!(result.result_root()))
            .unwrap_or(serde_json::Value::Null);
        if input.request["previous_result_root"] != predecessor {
            mismatches.push(json!({"path":"/request/previous_result_root",
                "supplied":input.request["previous_result_root"], "observed":predecessor}));
        }
    }
    if !mismatches.is_empty() {
        cut.ensure_current()?;
        return Err(AppError::new(
            crate::error::AppErrorSource::Cli,
            "prepare_binding_mismatch",
            json!({"binding_mismatches":mismatches}),
            "explicit prepare bindings differ from this source cut",
        ));
    }
    let mut request = input.request;
    request.insert("protocol".into(), json!(keelume_model::NG_PROTOCOL));
    request.insert("schema_version".into(), json!(3));
    request.insert("operation_epoch".into(), json!(operation_epoch));
    request.insert("generation_id".into(), json!(generation_id));
    request.insert("project_id".into(), json!(project_id));
    for field in super::input::SUBMISSION_BINDINGS {
        request.insert(
            field.into(),
            if input.bindings[field].is_null() {
                observed[field].clone()
            } else {
                input.bindings[field].clone()
            },
        );
    }
    let request_template = serde_json::Value::Object(request);
    let bytes = keelume_model::canonicalize_json_value_v1(&request_template)?;
    let request = super::input::current_review_request(&bytes)?;
    // Exactly the same strict decoder and pure Engine admission as mutation.
    let prepared =
        owners
            .review
            .prepare_review(&origin, &request, cut.view.source.cut().last_sequence)?;
    let request_digest = prepared.request().request_digest()?;
    let statement = keelume_model::canonical::parse_json_strict(
        prepared.request().semantic_projection()?.as_bytes(),
    )?;
    let artifact = crate::planning::service::declared_artifact_value(origin.record().artifact())?;
    let facts = json!({
        "candidate":{
            "origin":crate::planning::service::current_origin_value(&origin),
            "artifact":artifact,
            "candidate_root":origin.candidate_root()
        },
        "participant_basis":origin.participant_basis(),
        "packet":{"facts":packet,"coverage":coverage},
        "predecessor_findings":{"findings":packet.predecessor_findings(),"batch_root":packet.predecessor_batch_root()},
        "current_result":packet.current_result(),
    });
    cut.ensure_current()?;
    Ok(crate::AppOutput::new(json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":3,
        "operation_epoch":operation_epoch,
        "generation_id":cut.store.generation_id(),"project_id":cut.authority.binding().project_id,
        "status":"prepared","write_authorized":false,
        "profile":cut.view.source.profile(),"read_prefix":cut.view.source.cut(),
        "facts":facts,"request_template":request_template,"request_digest":request_digest,
        "confirmation_proposal":{"status":"proposed_input","request_digest":request_digest,"statement":statement},
    })))
}
