//! Application-owned query acquisition and rendering. Opening is short-lived
//! decode scratch; current/effective queries finalize their own immutable views.
use crate::read_view::acquisition::CurrentRouteV2;
use crate::{
    AppOutput, OpenRequest,
    error::{AppError, AppErrorSource},
    read_view::CurrentReadDemand,
};
use keelume_engine::ClaimKey;
use keelume_model::{
    AcceptanceId, MilestoneId, PlanRef, RequirementId, VerificationId, WorkPackageId,
    WorkPackageSpecRef, canonicalize_json_value_v1,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeclaredPlanHistoryRequest {
    protocol: String,
    schema_version: u64,
    generation_id: String,
    project_id: String,
    kind: String,
    limit: u64,
    continuation: Value,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DeclaredPlanHistoryCursor {
    protocol: String,
    schema_version: u64,
    kind: String,
    generation_id: String,
    version: Value,
    after: Value,
}

/// Enumerate canonical unresolved Saves or recover a complete original request.
/// A full key without its request cannot establish completed Exact or Conflict.
pub fn pending_json(roots: OpenRequest, bytes: &[u8]) -> Result<AppOutput, AppError> {
    let value = keelume_model::canonical::parse_json_strict(bytes)?;
    if value["schema_version"] == 2 || value["schema_version"] == 3 {
        return pending_current_v2(roots, value);
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        protocol: String,
        schema_version: u64,
        project_id: String,
        generation_id: String,
        selection: Selection,
    }
    #[derive(Deserialize)]
    #[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
    enum Selection {
        List {
            limit: usize,
            continuation: Option<Cursor>,
        },
        Request {
            operation: Value,
        },
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Cursor {
        read_prefix: Value,
        attempt_root: Value,
        after: Value,
    }
    let input: Input = serde_json::from_value(value)
        .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
    let (store, mut view) =
        crate::read_view::acquisition::open_current_source(&roots.canonical_root)?;
    if input.protocol != keelume_model::NG_PROTOCOL
        || input.schema_version != 1
        || input.project_id != view.initialized()?.bootstrap.project().id.as_str()
        || input.generation_id != store.generation_id().as_str()
    {
        return Err(AppError::cli(
            "invalid_request",
            "pending query identity/version differs",
        ));
    }
    let result = match input.selection {
        Selection::List {
            limit,
            continuation,
        } => {
            let owner = &view.initialized()?.attempt;
            let after = continuation
                .map(|cursor| {
                    if cursor.read_prefix != json!(view.source.cut())
                        || cursor.attempt_root != json!(owner.root())
                    {
                        return Err(AppError::cli(
                            "read_source_changed",
                            "pending cursor belongs to another cut",
                        ));
                    }
                    Ok(keelume_model::event::OperationKey::from_value(
                        cursor.after,
                    )?)
                })
                .transpose()?;
            let rows = owner.pending_saves_after(after.as_ref(), limit)?;
            let continuation = if rows.len() == limit {
                rows.last().map(|row| {
                    json!({"read_prefix":view.source.cut(),
                    "attempt_root":owner.root(),"after":row.operation})
                })
            } else {
                None
            };
            json!({"mode":"list","pending":rows,"continuation":continuation})
        }
        Selection::Request { operation } => {
            let key = keelume_model::event::OperationKey::from_value(operation)?;
            let pending = crate::attempt::save::resolve_pending(&store, &mut view, &key)?;
            match pending {
                Some(pending) => json!({"mode":"request","outcome":"pending_recovery",
                    "operation":key,"intent_receipt":pending.intent_receipt(),
                    "request":keelume_engine::attempt::live::AttemptCurrentRequestV1::Save(pending.request().clone()),
                    "saved_result":null}),
                None => json!({"mode":"request","outcome":"not_pending","operation":key,
                    "historical_outcome":"not_inferred"}),
            }
        }
    };
    view.check(&store)?;
    Ok(AppOutput::new(
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "project_id":input.project_id,"generation_id":store.generation_id(),
        "read_prefix":view.source.cut(),"result":result,"publication":"not_attempted",
        "write_authorized":false,"excludes_in_flight":false}),
    ))
}

/// Mixed pending observations retain each owner's complete operation identity.
/// This canonical-only query does not recover a process, infer Exact or issue rights.
fn pending_current_v2(roots: OpenRequest, value: Value) -> Result<AppOutput, AppError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        protocol: String,
        schema_version: u64,
        project_id: String,
        generation_id: String,
        selection: Selection,
    }
    #[derive(Deserialize)]
    #[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
    enum Selection {
        List { limit: usize, continuation: Value },
        Request { owner: Owner, operation: Value },
    }
    #[derive(Clone, Copy, Eq, PartialEq, Deserialize, Serialize)]
    #[serde(rename_all = "snake_case")]
    enum Owner {
        Attempt,
        Evidence,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Cursor {
        protocol: String,
        schema_version: u64,
        generation_id: String,
        project_id: String,
        read_prefix: Value,
        owner_roots: Value,
        after: After,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct After {
        owner: Owner,
        operation: Value,
    }
    let input: Input = serde_json::from_value(value)
        .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
    let (store, mut view) =
        crate::read_view::acquisition::open_current_source(&roots.canonical_root)?;
    let owners = view.initialized()?.clone();
    if input.protocol != keelume_model::NG_PROTOCOL
        || !matches!(input.schema_version, 2 | 3)
        || input.project_id != owners.bootstrap.project().id.as_str()
        || input.generation_id != store.generation_id().as_str()
    {
        return Err(AppError::cli(
            "generation_mismatch",
            "pending identity/version differs",
        ));
    }
    let key = |value: Value| -> Result<keelume_model::event::OperationKey, AppError> {
        let key = keelume_model::event::OperationKey::from_value(value)?;
        if &key.generation_id != store.generation_id() {
            return Err(AppError::cli(
                "generation_mismatch",
                "pending operation generation differs",
            ));
        }
        Ok(key)
    };
    let result = match input.selection {
        Selection::List {
            limit,
            continuation,
        } => {
            if limit == 0 || limit > 256 {
                return Err(AppError::cli(
                    "invalid_request",
                    "pending page limit must be 1..=256",
                ));
            }
            let after = if continuation.is_null() {
                None
            } else {
                let cursor: Cursor = serde_json::from_value(continuation)
                    .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
                if cursor.protocol != keelume_model::NG_PROTOCOL
                    || cursor.schema_version != input.schema_version
                    || cursor.generation_id != input.generation_id
                    || cursor.project_id != input.project_id
                    || cursor.read_prefix != json!(view.source.cut())
                    || cursor.owner_roots != json!(view.source.roots())
                {
                    return Err(AppError::cli(
                        "read_source_changed",
                        "pending cursor belongs to another cut",
                    ));
                }
                Some((cursor.after.owner, key(cursor.after.operation)?))
            };
            let mut rows = Vec::new();
            let mut last = None;
            if !matches!(after.as_ref(), Some((Owner::Evidence, _))) {
                for row in owners
                    .attempt
                    .pending_saves_after(after.as_ref().map(|(_, key)| key), limit)?
                {
                    last = Some((Owner::Attempt, row.operation.clone()));
                    rows.push(
                        json!({"schema_version":input.schema_version,"owner":"attempt","operation":row.operation,
                        "kind":"save","pending":true,"completion":"unknown","observation":row}),
                    );
                }
            }
            if rows.len() < limit {
                let evidence_after = after
                    .as_ref()
                    .and_then(|(owner, key)| (*owner == Owner::Evidence).then_some(key));
                for run in owners
                    .evidence
                    .pending_runs_after(evidence_after, limit - rows.len())?
                {
                    let operation = run.request().operation_key();
                    last = Some((Owner::Evidence, operation.clone()));
                    rows.push(
                        json!({"schema_version":input.schema_version,"owner":"evidence","operation":operation,
                        "kind":"evidence_run","attempt_id":run.request().attempt_id,"pending":true,
                        "phase":run.phase(),"phase_root":run.latest_phase_root(),
                        "native_claim_sequence":run.native_claim_sequence(),
                        "completion":if run.completion_known() { "known" } else { "unknown" }}),
                    );
                }
            }
            if input.schema_version == 3 {
                for row in &mut rows {
                    row["original_lookup_request"] = json!({
                        "protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
                        "project_id":input.project_id,"generation_id":store.generation_id(),
                        "selection":{"mode":"request","owner":row["owner"],"operation":row["operation"]}
                    });
                }
            }
            let continuation = if rows.len() == limit {
                last.map(|(owner, operation)| {
                    json!({
                        "protocol":keelume_model::NG_PROTOCOL,"schema_version":input.schema_version,
                        "generation_id":store.generation_id(),"project_id":input.project_id,
                        "read_prefix":view.source.cut(),"owner_roots":view.source.roots(),
                        "after":{"owner":owner,"operation":operation}
                    })
                })
            } else {
                None
            };
            json!({"schema_version":input.schema_version,"mode":"list","order":"owner_then_full_operation_key",
                "pending":rows,"continuation":continuation})
        }
        Selection::Request { owner, operation } => {
            let operation = key(operation)?;
            match owner {
                Owner::Attempt => {
                    let pending =
                        crate::attempt::save::resolve_pending(&store, &mut view, &operation)?;
                    match pending {
                        Some(pending) => {
                            json!({"schema_version":input.schema_version,"mode":"request","owner":owner,
                            "operation":operation,"outcome":"pending_recovery","completion":"unknown",
                            "request":keelume_engine::attempt::live::AttemptCurrentRequestV1::Save(pending.request().clone()),
                            "intent_receipt":pending.intent_receipt(),"saved_result":null})
                        }
                        None => {
                            json!({"schema_version":input.schema_version,"mode":"request","owner":owner,
                            "operation":operation,"outcome":"not_pending","historical_outcome":"not_inferred"})
                        }
                    }
                }
                Owner::Evidence => {
                    match owners.evidence.run(&operation).filter(|run| run.pending()) {
                        Some(run) => {
                            json!({"schema_version":input.schema_version,"mode":"request","owner":owner,
                        "operation":operation,"outcome":"pending_recovery","request":run.request(),
                        "manifest":keelume_model::canonical::parse_json_strict(run.manifest().source_bytes())?,
                        "observation":run.as_json()?,"receipt":null,
                        "receipt_status":"not_queried","spawn_authority":false})
                        }
                        None => {
                            json!({"schema_version":input.schema_version,"mode":"request","owner":owner,
                        "operation":operation,"outcome":"not_pending","historical_outcome":"not_inferred"})
                        }
                    }
                }
            }
        }
    };
    view.check(&store)?;
    Ok(AppOutput::new(
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":input.schema_version,
        "kind":"pending_operations","project_id":input.project_id,
        "generation_id":store.generation_id(),"profile":view.source.profile(),
        "read_prefix":view.source.cut(),"owner_roots":view.source.roots(),"result":result,
        "publication":"not_attempted","write_authorized":false,"excludes_in_flight":false,
        "limitations":["Pending is a retained canonical responsibility, not proof of OS process state.",
            "Use the complete unchanged original request for operation lookup; this page cannot establish historical Exact or Missing."]}),
    ))
}

/// Current owner state at one checked canonical cut. This presentation does not
/// grant execution eligibility or re-admit retained requests.
pub fn current_owner_json(
    roots: OpenRequest,
    kind: &str,
    bytes: &[u8],
) -> Result<AppOutput, AppError> {
    let value = keelume_model::canonical::parse_json_strict(bytes)?;
    let selector = match kind {
        "plan" => "plan_id",
        "work_package" => "work_package_id",
        "attempt" => "attempt_id",
        "finding" => "finding_id",
        _ => {
            return Err(AppError::not_yet_migrated(
                "NG-004/NG-006",
                "current query owner",
            ));
        }
    };
    let object = value
        .as_object()
        .ok_or_else(|| AppError::cli("invalid_request", "current selector must be an object"))?;
    let fields = [
        "protocol",
        "schema_version",
        "generation_id",
        "project_id",
        selector,
    ];
    if object.len() != fields.len()
        || fields.iter().any(|field| !object.contains_key(*field))
        || value["protocol"] != keelume_model::NG_PROTOCOL
        || value["schema_version"] != 1
    {
        return Err(AppError::cli(
            "invalid_request",
            "current selector requires exact keelume/1 schema 1 fields",
        ));
    }
    let (store, mut view) =
        crate::read_view::acquisition::open_current_source(&roots.canonical_root)?;
    view.require_settled()?;
    let owners = view.initialized()?.clone();
    if value["generation_id"] != json!(store.generation_id())
        || value["project_id"] != json!(owners.bootstrap.project().id)
    {
        return Err(AppError::cli(
            "generation_mismatch",
            "current selector differs from this generation/Project",
        ));
    }
    let id = value[selector]
        .as_str()
        .ok_or_else(|| AppError::cli("invalid_request", "current selector ID must be text"))?;
    let facts =
        if kind == "plan" {
            let id = keelume_model::PlanId::new(id)?;
            let head = owners
                .planning
                .head_reference(&id)
                .ok_or_else(|| AppError::cli("unknown_plan", "Plan has no current candidate"))?;
            let artifact = if let Some(approved) = owners.planning.approved(&head) {
                let artifact = view.acquire_dependency(&store, approved.artifact_reference())?;
                let approved = owners.planning.resolve_approved(&head, artifact)?;
                crate::planning::service::declared_artifact_value(approved.artifact()?)?
            } else {
                let candidate = owners.planning.record(&head).ok_or_else(|| {
                    AppError::cli("recovery_required", "current Plan head is absent")
                })?;
                crate::planning::service::declared_artifact_value(candidate.artifact())?
            };
            let mut facts =
                json!({"head":head,"artifact":null,"latest_approval":null,"selection":null});
            facts["artifact"] = artifact;
            facts["latest_approval"] = owners
                .planning
                .latest_approved(&id)
                .map(|row| row.as_json())
                .unwrap_or(Value::Null);
            facts["selection"] = owners
                .planning
                .selection()
                .map(|selection| {
                    json!({
            "selected_plan":selection.selected_plan(),"coordinate":selection.coordinate(),
            "occurrence_root":selection.occurrence_root()})
                })
                .unwrap_or(Value::Null);
            facts
        } else if kind == "work_package" {
            let id = keelume_model::WorkPackageId::new(id)?;
            owners.work_package.query_facts(&owners.planning, &id)?
        } else if kind == "attempt" {
            let id = keelume_model::AttemptId::new(id)?;
            let record = owners.attempt.record(&id).ok_or_else(|| {
                AppError::cli("unknown_attempt", "Attempt has no retained record")
            })?;
            json!({"record":record.as_json(),"authority":"retained_current_state",
            "eligibility":"not_evaluated"})
        } else {
            let id = keelume_model::FindingId::new(id)?;
            let finding = owners.finding.current_finding_json(&id).ok_or_else(|| {
                AppError::cli("unknown_finding", "Finding has no retained record")
            })?;
            json!({"finding":finding,"authority":"retained_current_state",
            "applicability":"not_evaluated"})
        };
    view.check(&store)?;
    let mut output = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"kind":kind,
        "generation_id":store.generation_id(),"project_id":owners.bootstrap.project().id,
        "operation_epoch":owners.bootstrap.operation_epoch(),
        "profile":view.source.profile(),"read_prefix":view.source.cut(),"owner_roots":view.source.roots(),
        "facts":null,"write_authorized":false,
        "limitations":["current owner facts are not Attempt eligibility or execution authority","historical bodies and review requests are not re-admitted",
            "canonical-only query does not observe or qualify implementation Git state"]});
    output["facts"] = facts;
    Ok(AppOutput::new(output))
}

pub fn plan_history_json(roots: OpenRequest, bytes: &[u8]) -> Result<AppOutput, AppError> {
    history_json(roots, bytes)
}

pub fn history_json(roots: OpenRequest, bytes: &[u8]) -> Result<AppOutput, AppError> {
    let value = keelume_model::canonical::parse_json_strict(bytes)?;
    let input: DeclaredPlanHistoryRequest = serde_json::from_value(value)
        .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
    current_history(roots, input)
}

/// Owner command aliases retain the same strict request and pagination contract,
/// but cannot be used to select a different owner's history.
pub fn owner_history_json(
    roots: OpenRequest,
    owner: &str,
    bytes: &[u8],
) -> Result<AppOutput, AppError> {
    let value = keelume_model::canonical::parse_json_strict(bytes)?;
    let input: DeclaredPlanHistoryRequest = serde_json::from_value(value)
        .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
    if input.kind != owner {
        return Err(AppError::cli(
            "invalid_request",
            "history selector differs from the command owner",
        ));
    }
    current_history(roots, input)
}

fn current_history(
    roots: OpenRequest,
    input: DeclaredPlanHistoryRequest,
) -> Result<AppOutput, AppError> {
    if input.protocol != keelume_model::NG_PROTOCOL
        || input.schema_version != 1
        || !matches!(
            input.kind.as_str(),
            "plan" | "work_package" | "attempt" | "finding" | "release" | "issue"
        )
    {
        return Err(AppError::cli(
            "invalid_request",
            "history requires an explicit keelume/1 delivered owner selector",
        ));
    }
    let generation_id = keelume_model::GenerationId::new(input.generation_id)?;
    let project_id = keelume_model::ProjectId::new(input.project_id)?;
    let limit = usize::try_from(input.limit)
        .ok()
        .filter(|value| *value > 0)
        .ok_or_else(|| {
            AppError::cli(
                "query_invalid_limit",
                "history limit must be a positive addressable count",
            )
        })?;
    let (store, mut view) =
        crate::read_view::acquisition::open_current_source(&roots.canonical_root)?;
    view.require_settled()?;
    if generation_id != *store.generation_id()
        || project_id != view.initialized()?.bootstrap.project().id
    {
        return Err(AppError::cli(
            "generation_mismatch",
            "history selector differs from this generation/Project",
        ));
    }
    let version = json!({
        "profile": view.source.profile(),
        "read_prefix": view.source.cut(),
    });
    let mut after = if input.continuation.is_null() {
        None
    } else {
        let original = input.continuation;
        let cursor: DeclaredPlanHistoryCursor = serde_json::from_value(original.clone())
            .map_err(|error| AppError::cli("query_cursor_mismatch", error.to_string()))?;
        let encoded = serde_json::to_value(&cursor)
            .map_err(|error| AppError::cli("output_encoding", error.to_string()))?;
        if encoded != original
            || cursor.protocol != keelume_model::NG_PROTOCOL
            || cursor.schema_version != 2
            || cursor.kind != input.kind
            || cursor.generation_id != generation_id.as_str()
            || cursor.version != version
        {
            return Err(AppError::cli(
                "query_cursor_mismatch",
                "history cursor belongs to another source cut",
            ));
        }
        let bytes = keelume_model::canonicalize_json_value_v1(&cursor.after)?;
        Some(keelume_store::current_state::CurrentHistoryCursorV2::from_json(&bytes)?)
    };
    let mut history = store.current_history_reader_v2(&view.source);
    let mut rows = Vec::new();
    let mut attempt_originals = crate::attempt::originals::AttemptOriginalsV1::default();
    loop {
        let remaining = limit - rows.len();
        if remaining == 0 {
            break;
        }
        // Store bounds physical events. The public limit counts selected
        // owner rows, so an unrelated-owner page must not look like EOF.
        let page = history.read_page(after.as_ref(), remaining)?;
        let (events, next) = page.into_parts();
        if next.is_some() && next == after {
            return Err(AppError::cli(
                "query_cursor_mismatch",
                "physical history continuation did not advance",
            ));
        }
        for resolved in &events {
            let event = resolved.event();
            let payload = resolved.payload();
            if payload.profile != *view.source.profile() {
                return Err(AppError::cli(
                    "recovery_required",
                    "history event profile differs from the acquired current profile",
                ));
            }
            if payload.route.as_str() == "project_init" {
                continue;
            }
            if payload.route.as_str() == keelume_model::current::CURRENT_RETIREMENT_ROUTE {
                // Retirement references all owners without being one of their
                // ordinary transitions. Keep its wire checks before omitting
                // it from an owner-specific history page.
                crate::read_view::acquisition::check_current_event_versions(event, payload)?;
                continue;
            }
            let route = CurrentRouteV2::from_wire(payload.route.as_str()).ok_or_else(|| {
                AppError::cli(
                    "recovery_required",
                    "history contains an undelivered complete owner route",
                )
            })?;
            let selected = match route {
                CurrentRouteV2::PlanCandidate(_) | CurrentRouteV2::PlanReview(_) => {
                    input.kind == "plan"
                }
                CurrentRouteV2::IssueRecord | CurrentRouteV2::IssueChange => input.kind == "issue",
                CurrentRouteV2::PlanDecision(
                    keelume_engine::planning::draft::PlanDecisionRouteV1::PlanApprove,
                ) => input.kind == "plan",
                CurrentRouteV2::PlanDecision(
                    keelume_engine::planning::draft::PlanDecisionRouteV1::PlanSelect,
                ) => matches!(input.kind.as_str(), "plan" | "work_package"),
                CurrentRouteV2::WorkPackageCandidate(_) | CurrentRouteV2::WorkPackageReview(_) => {
                    input.kind == "work_package"
                }
                CurrentRouteV2::AttemptStart
                | CurrentRouteV2::AttemptSaveIntent
                | CurrentRouteV2::AttemptSave
                | CurrentRouteV2::AttemptContinue
                | CurrentRouteV2::AttemptCheckpoint
                | CurrentRouteV2::AttemptSubmit
                | CurrentRouteV2::AttemptReview
                | CurrentRouteV2::AttemptResume
                | CurrentRouteV2::AttemptAbort => input.kind == "attempt",
                CurrentRouteV2::FindingRecord
                | CurrentRouteV2::FindingLinkCorrective
                | CurrentRouteV2::FindingResolve
                | CurrentRouteV2::FindingInvalidate
                | CurrentRouteV2::FindingCloseByHuman
                | CurrentRouteV2::FindingReopenByHuman => input.kind == "finding",
                CurrentRouteV2::ReleaseReconcile => input.kind == "release",
                CurrentRouteV2::EvidenceRun => false,
                CurrentRouteV2::HistoryRetire => false,
            };
            if !selected {
                continue;
            }
            let readable = match route {
                CurrentRouteV2::ReleaseReconcile => {
                    let read = keelume_engine::release::live::ReleaseEventReadV1::from_payload(
                        view.source.profile(),
                        payload,
                    )?;
                    let contents = view
                        .current_originals
                        .contents(&store, &read.content_references())?;
                    let resolved = read.resolve(&contents)?;
                    view.initialized()?.release.history_conclusion(
                        view.source.profile(),
                        event,
                        payload,
                        &resolved,
                    )?
                }
                CurrentRouteV2::EvidenceRun => unreachable!("Evidence uses its own current query"),
                CurrentRouteV2::HistoryRetire => {
                    unreachable!("retirement is excluded before owner history")
                }
                CurrentRouteV2::AttemptSaveIntent => {
                    keelume_engine::attempt::live::save::intent::AttemptSaveIntentReadV1::from_payload(
                        view.source.profile(),
                        payload,
                    )?;
                    json!({"intent":payload.first_result.as_value(),"saved_result":null})
                }
                CurrentRouteV2::PlanReview(_) => view
                    .initialized()?
                    .review
                    .history_conclusion(event, payload)?,
                CurrentRouteV2::IssueRecord | CurrentRouteV2::IssueChange => view
                    .initialized()?
                    .planning
                    .issue_history_conclusion(event, payload)?,
                CurrentRouteV2::PlanDecision(
                    keelume_engine::planning::draft::PlanDecisionRouteV1::PlanSelect,
                ) if input.kind == "work_package" => json!({
                    "selection_decision":view.initialized()?.planning.history_conclusion(event, payload)?,
                    "work_package_applicability":view.initialized()?.work_package.history_conclusion(event, payload)?,
                }),
                CurrentRouteV2::PlanCandidate(_) | CurrentRouteV2::PlanDecision(_) => view
                    .initialized()?
                    .planning
                    .history_conclusion(event, payload)?,
                CurrentRouteV2::WorkPackageCandidate(_) | CurrentRouteV2::WorkPackageReview(_) => {
                    view.initialized()?
                        .work_package
                        .history_conclusion(event, payload)?
                }
                CurrentRouteV2::AttemptStart
                | CurrentRouteV2::AttemptSave
                | CurrentRouteV2::AttemptContinue
                | CurrentRouteV2::AttemptCheckpoint
                | CurrentRouteV2::AttemptSubmit
                | CurrentRouteV2::AttemptReview
                | CurrentRouteV2::AttemptResume
                | CurrentRouteV2::AttemptAbort => {
                    let basis =
                        crate::read_view::acquisition::prepare_attempt_retirement_boundary_v1(
                            &store,
                            &view.source,
                            &view.initialized()?.attempt,
                            resolved,
                            &mut attempt_originals,
                        )?;
                    let (originals, historical) = attempt_originals.reconstruct(
                        &store,
                        &view.source,
                        &view.initialized()?.attempt,
                        resolved,
                        &basis,
                        &view.initialized()?.work_package,
                    )?;
                    view.initialized()?.attempt.history_conclusion(
                        view.source.profile(),
                        event,
                        payload,
                        &originals,
                        &historical,
                    )?
                }
                CurrentRouteV2::FindingRecord
                | CurrentRouteV2::FindingLinkCorrective
                | CurrentRouteV2::FindingResolve
                | CurrentRouteV2::FindingInvalidate
                | CurrentRouteV2::FindingCloseByHuman
                | CurrentRouteV2::FindingReopenByHuman => view
                    .initialized()?
                    .finding
                    .history_conclusion(view.source.profile(), event, payload)?,
            };
            let first_result =
                keelume_model::canonical::parse_json_strict(payload.first_result.as_bytes())?;
            let conclusion = first_result.as_object().ok_or_else(|| {
                AppError::cli(
                    "recovery_required",
                    "historical first result is not an object",
                )
            })?;
            if conclusion.contains_key("event") {
                return Err(AppError::cli(
                    "recovery_required",
                    "historical first result unexpectedly embeds an event receipt",
                ));
            }
            let receipt = keelume_model::event::EventReceipt::from(event);
            rows.try_reserve(1)
                .map_err(|_| AppError::cli("output_encoding", "history page allocation failed"))?;
            rows.push(json!({
                "event": receipt,
                "route": payload.route,
                "actor": event.actor,
                "subjects": event.subjects,
                "artifacts": event.artifacts,
                "conclusion": first_result,
                "judgment": readable,
                "support_outputs": "not_retained",
            }));
        }
        store.check_resolved_current_events_v1(&view.source, &events)?;
        after = next;
        if after.is_none() || rows.len() == limit {
            break;
        }
    }
    let continuation = match after {
        Some(after) => json!({
            "protocol": keelume_model::NG_PROTOCOL,
            "schema_version": 2,
            "kind": input.kind,
            "generation_id": generation_id,
            "version": version,
            "after": after,
        }),
        None => Value::Null,
    };
    attempt_originals.check(&store, &view.source)?;
    // Report the generation-wide retained range from Store's checked boundary,
    // independently of this owner's rows. Empty items do not establish that no
    // earlier owner events existed. This does not certify all historical bytes.
    let history_retention = match store.current_retained_history_seed_v1(&view.source)? {
        Some(seed) if seed.before().sequence > 0 => json!({
            "status":"history_retired",
            "before":seed.before(),
            "start":seed.position(),
        }),
        _ => json!({
            "status":"from_genesis",
            "before":null,
            "start":null,
        }),
    };
    view.check(&store)?;
    Ok(AppOutput::new(json!({
        "protocol":keelume_model::NG_PROTOCOL,
        "schema_version":if input.kind=="release" {1} else {2},
        "kind":if input.kind=="release" {"release_current_history"} else {input.kind.as_str()},
        "generation_id":generation_id,"project_id":project_id,"version":version,
        "profile":view.source.profile(),"read_prefix":view.source.cut(),
        "history_retention":history_retention,
        "items":rows,"continuation":continuation,"write_authorized":false,
        "limitations":[
            "immutable history is not current applicability or execution authority",
            "historical first results and actual event receipts are presented without historical owner re-admission",
            "readable decisions and judgments come from checked retained owner conclusions, not fresh historical admission",
            "page limit counts matching owner rows; Plan selection is also a WorkPackage applicability event",
            "artifact references identify originals but history does not reopen retired declaration bodies",
            "owner deltas and supporting raw outputs are not presentation copies",
            "canonical-only history does not observe or qualify implementation Git state"
        ],
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimRequest {
    schema_version: u64,
    claim: RawClaimKey,
    limit: Option<u64>,
    continuation: Option<PageContinuation>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HistoryRequest {
    schema_version: u64,
    limit: Option<u64>,
    continuation: Option<PageContinuation>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum PageKind {
    History,
    Why,
    Trace,
}

/// Wire identity only, never a trusted ReadVersion/ReadPrefix constructor.
/// Every field is compared with facts produced from the checked acquisition.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PageContinuation {
    schema_version: u64,
    algorithm_version: u32,
    kind: PageKind,
    subject: Value,
    version: Value,
    selection_digest: String,
    active_root: Value,
    next_work_offset: u64,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum RawClaimKey {
    ActiveRoot,
    Project,
    PlanRoot,
    PlanGoal,
    PlanBoundaries,
    MilestoneOrder,
    SelectedFrontier,
    Requirement {
        requirement_id: String,
    },
    Milestone {
        milestone_id: String,
    },
    WorkPackage {
        work_package_id: String,
    },
    Dependency {
        upstream_work_package_id: String,
        downstream_work_package_id: String,
    },
    WorkPackageDependencyContext {
        work_package_id: String,
    },
    WorkPackageSpecRoot {
        work_package_id: String,
    },
    WorkPackageOutcome {
        work_package_id: String,
    },
    WorkPackageInScope {
        work_package_id: String,
    },
    WorkPackageOutOfScope {
        work_package_id: String,
    },
    AllowedPaths {
        work_package_id: String,
    },
    IntegrationOutcome {
        work_package_id: String,
    },
    Acceptance {
        work_package_id: String,
        acceptance_id: String,
    },
    Verification {
        work_package_id: String,
        verification_id: String,
    },
    StopConditions {
        work_package_id: String,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImpactRequest {
    schema_version: u64,
    selected_plan: Option<Value>,
    work_package_specs: Vec<Value>,
}

#[derive(Clone, Copy, Debug)]
pub enum ReadQueryV1 {
    Active,
    Frontier,
    History,
    Ready,
    Blocked,
    Release,
}

enum PreparedQuery {
    Read(ReadQueryV1),
    Unavailable,
}

/// Validated request without exported domain types or I/O handles.
pub struct QueryRequestV1(PreparedQuery);
impl QueryRequestV1 {
    pub fn read(kind: ReadQueryV1) -> Self {
        Self(PreparedQuery::Read(kind))
    }
    pub fn why_json_v1(bytes: &[u8]) -> Result<Self, AppError> {
        parse_claim(bytes)
    }
    pub fn trace_json_v1(bytes: &[u8]) -> Result<Self, AppError> {
        parse_claim(bytes)
    }
    pub fn history_json_v1(bytes: &[u8]) -> Result<Self, AppError> {
        let raw: HistoryRequest = parse(bytes)?;
        crate::wire::require_schema_v1(raw.schema_version)?;
        Ok(Self(PreparedQuery::Unavailable))
    }
    pub fn change_impact_json_v1(bytes: &[u8]) -> Result<Self, AppError> {
        let raw: ImpactRequest = parse(bytes)?;
        crate::wire::require_schema_v1(raw.schema_version)?;
        if let Some(value) = raw.selected_plan {
            PlanRef::from_json_v1(&canonicalize_json_value_v1(&value)?)?;
        }
        for value in raw.work_package_specs {
            WorkPackageSpecRef::from_json_v1(&canonicalize_json_value_v1(&value)?)?;
        }
        Ok(Self(PreparedQuery::Unavailable))
    }
}
fn parse_claim(bytes: &[u8]) -> Result<QueryRequestV1, AppError> {
    let raw: ClaimRequest = parse(bytes)?;
    crate::wire::require_schema_v1(raw.schema_version)?;
    raw.claim.into_claim()?;
    Ok(QueryRequestV1(PreparedQuery::Unavailable))
}
fn parse<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, AppError> {
    serde_json::from_slice(bytes).map_err(|error| cli("invalid_request", error.to_string()))
}

/// A held read session over the current active observation.
pub struct QuerySessionV1 {
    view: crate::read_view::BatchReadView,
}

impl QuerySessionV1 {
    /// One finalized six-owner observation, shared with held Application views.
    pub fn open_active(roots: OpenRequest) -> Result<Self, AppError> {
        Ok(Self {
            view: crate::read_view::BatchReadView::acquire(
                roots,
                CurrentReadDemand::Active.into(),
            )?,
        })
    }

    pub fn open(_roots: OpenRequest) -> Result<Self, AppError> {
        Err(crate::compile::aggregate_profile_error())
    }
    pub fn open_current(_roots: OpenRequest) -> Result<Self, AppError> {
        Err(crate::compile::aggregate_profile_error())
    }

    pub fn open_pages(_roots: OpenRequest) -> Result<Self, AppError> {
        Err(crate::compile::aggregate_profile_error())
    }

    pub fn open_effective(_roots: OpenRequest) -> Result<Self, AppError> {
        Err(crate::compile::aggregate_profile_error())
    }

    pub fn open_release(_roots: OpenRequest) -> Result<Self, AppError> {
        Err(crate::compile::aggregate_profile_error())
    }

    pub fn execute(self, request: QueryRequestV1) -> Result<AppOutput, AppError> {
        execute_batch_view(&self.view, request)
    }
}
/// Read only the requested finalized value. No acquisition, freshness probe,
/// owner service or mutation is reachable from this materialized branch.
pub(crate) fn execute_current_view(
    view: &crate::read_view::ReadView,
    request: QueryRequestV1,
) -> Result<AppOutput, AppError> {
    let value = match request.0 {
        PreparedQuery::Read(ReadQueryV1::Active) => view.active(),
        PreparedQuery::Read(ReadQueryV1::Frontier) => Some(view.frontier()),
        _ => None,
    }
    .ok_or_else(query_not_materialized)?;
    Ok(AppOutput::new(value.clone()))
}

/// Presentation over an already finalized mixed view. No owner policy or I/O
/// is repeated here; history/impact require separate explicitly acquired facts.
pub(crate) fn execute_batch_view(
    view: &crate::read_view::BatchReadView,
    request: QueryRequestV1,
) -> Result<AppOutput, AppError> {
    match request.0 {
        PreparedQuery::Read(ReadQueryV1::Active | ReadQueryV1::Frontier) => execute_current_view(
            view.raw_current().ok_or_else(query_not_materialized)?,
            request,
        ),
        PreparedQuery::Read(kind @ (ReadQueryV1::Ready | ReadQueryV1::Blocked)) => {
            let effective = view.effective().ok_or_else(query_not_materialized)?;
            Ok(AppOutput::new(if matches!(kind, ReadQueryV1::Ready) {
                effective.ready().clone()
            } else {
                effective.blocked().clone()
            }))
        }
        PreparedQuery::Read(ReadQueryV1::Release) => Ok(AppOutput::new(output_value(
            &view.release().ok_or_else(query_not_materialized)?.snapshot,
        )?)),
        _ => Err(query_not_materialized()),
    }
}

fn query_not_materialized() -> AppError {
    cli(
        "query_not_materialized",
        "this snapshot does not contain the requested query family",
    )
    .with_stage("application_query")
}

fn output_value(input: impl Serialize) -> Result<Value, AppError> {
    serde_json::to_value(input).map_err(|error| cli("output_encoding", error.to_string()))
}
fn cli(code: &str, detail: impl Into<String>) -> AppError {
    AppError::new(AppErrorSource::Cli, code, Value::Null, detail)
}
impl RawClaimKey {
    fn into_claim(self) -> Result<ClaimKey, AppError> {
        Ok(match self {
            Self::ActiveRoot => ClaimKey::ActiveRoot,
            Self::Project => ClaimKey::Project,
            Self::PlanRoot => ClaimKey::PlanRoot,
            Self::PlanGoal => ClaimKey::PlanGoal,
            Self::PlanBoundaries => ClaimKey::PlanBoundaries,
            Self::MilestoneOrder => ClaimKey::MilestoneOrder,
            Self::SelectedFrontier => ClaimKey::SelectedFrontier,
            Self::Requirement { requirement_id } => ClaimKey::Requirement {
                requirement_id: RequirementId::new(requirement_id)?,
            },
            Self::Milestone { milestone_id } => ClaimKey::Milestone {
                milestone_id: MilestoneId::new(milestone_id)?,
            },
            Self::WorkPackage { work_package_id } => ClaimKey::WorkPackage {
                work_package_id: WorkPackageId::new(work_package_id)?,
            },
            Self::Dependency {
                upstream_work_package_id,
                downstream_work_package_id,
            } => ClaimKey::Dependency {
                upstream_work_package_id: WorkPackageId::new(upstream_work_package_id)?,
                downstream_work_package_id: WorkPackageId::new(downstream_work_package_id)?,
            },
            Self::WorkPackageDependencyContext { work_package_id } => {
                ClaimKey::WorkPackageDependencyContext {
                    work_package_id: WorkPackageId::new(work_package_id)?,
                }
            }
            Self::WorkPackageSpecRoot { work_package_id } => ClaimKey::WorkPackageSpecRoot {
                work_package_id: WorkPackageId::new(work_package_id)?,
            },
            Self::WorkPackageOutcome { work_package_id } => ClaimKey::WorkPackageOutcome {
                work_package_id: WorkPackageId::new(work_package_id)?,
            },
            Self::WorkPackageInScope { work_package_id } => ClaimKey::WorkPackageInScope {
                work_package_id: WorkPackageId::new(work_package_id)?,
            },
            Self::WorkPackageOutOfScope { work_package_id } => ClaimKey::WorkPackageOutOfScope {
                work_package_id: WorkPackageId::new(work_package_id)?,
            },
            Self::AllowedPaths { work_package_id } => ClaimKey::AllowedPaths {
                work_package_id: WorkPackageId::new(work_package_id)?,
            },
            Self::IntegrationOutcome { work_package_id } => ClaimKey::IntegrationOutcome {
                work_package_id: WorkPackageId::new(work_package_id)?,
            },
            Self::Acceptance {
                work_package_id,
                acceptance_id,
            } => ClaimKey::Acceptance {
                work_package_id: WorkPackageId::new(work_package_id)?,
                acceptance_id: AcceptanceId::new(acceptance_id)?,
            },
            Self::Verification {
                work_package_id,
                verification_id,
            } => ClaimKey::Verification {
                work_package_id: WorkPackageId::new(work_package_id)?,
                verification_id: VerificationId::new(verification_id)?,
            },
            Self::StopConditions { work_package_id } => ClaimKey::StopConditions {
                work_package_id: WorkPackageId::new(work_package_id)?,
            },
        })
    }
}
