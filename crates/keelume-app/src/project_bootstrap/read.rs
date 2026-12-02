//! Bootstrap reads over the necessary current base and bounded canonical tail.

use crate::read_view::acquisition::{
    self, CurrentReadV2, current_genesis_payload, current_profile,
};
use keelume_engine::project_bootstrap::PreparedProjectBootstrapV1;
use keelume_engine::{
    BootstrapInitRequest, ProjectBootstrapErrorCodeV1, ProjectBootstrapReceiptV1,
};
use keelume_model::{NG_PROTOCOL, declaration::DeclarationPayload};
use keelume_store::{Store, current_state::CurrentAcquisitionV2};
use serde_json::json;

use crate::{
    AppOutput, OpenRequest,
    error::{AppError, AppErrorSource, CommittedPublication, WriteObservation},
};

fn invalid(detail: &str) -> AppError {
    AppError::new(
        AppErrorSource::Engine,
        "replay_mismatch",
        json!(null),
        detail,
    )
}

pub(super) fn retain_known_receipt(
    error: AppError,
    receipt: Option<&ProjectBootstrapReceiptV1>,
) -> AppError {
    match receipt {
        Some(receipt) => error
            .with_write_observation(WriteObservation::HistoricalMatch)
            .with_committed_response(json!(receipt), CommittedPublication::RecoveryRequired),
        None => error,
    }
}

pub(crate) fn qualify(
    store: &Store,
    source: CurrentAcquisitionV2,
) -> Result<CurrentReadV2, AppError> {
    acquisition::qualify_current(store, source)
}

pub(crate) fn acquire(store: &Store) -> Result<CurrentReadV2, AppError> {
    acquisition::acquire_current(store)
}

pub(crate) fn inspect_recovery(store: &Store) -> Result<CurrentReadV2, AppError> {
    qualify(
        store,
        store.inspect_current_recovery_v2(&current_profile())?,
    )
}

pub(super) fn probe(
    store: &Store,
    view: &CurrentReadV2,
    prepared: &PreparedProjectBootstrapV1,
) -> Result<Option<ProjectBootstrapReceiptV1>, AppError> {
    prepared.require_init_operation_lookup(
        store.generation_id(),
        view.owners.as_ref().map(|owners| &owners.bootstrap),
        store.project_artifact(),
    )?;
    let located = store.lookup_current_operation_v2(
        &view.source,
        &keelume_model::event::OperationAddress::Public(prepared.operation_key()),
    )?;
    let result = prepared.probe_current_operation_with_payload(
        store.generation_id(),
        view.owners.as_ref().map(|owners| &owners.bootstrap),
        located
            .as_ref()
            .map(|event| (event.event(), event.payload())),
        store.project_artifact(),
        &current_genesis_payload(prepared)?,
    )?;
    if let Some(event) = &located {
        store
            .check_resolved_current_event_v1(&view.source, event)
            .map_err(|error| retain_known_receipt(error.into(), result.as_ref()))?;
    }
    view.check(store)
        .map_err(|error| retain_known_receipt(error, result.as_ref()))?;
    Ok(result)
}

fn open(roots: &OpenRequest) -> Result<(Store, CurrentReadV2), AppError> {
    acquisition::open_current_source(&roots.canonical_root)
}

pub(super) fn query_operation(
    roots: OpenRequest,
    request: BootstrapInitRequest,
) -> Result<AppOutput, AppError> {
    let prepared = request.prepare()?;
    let (store, view) = open(&roots)?;
    prepared.require_init_operation_lookup(
        store.generation_id(),
        view.owners.as_ref().map(|owners| &owners.bootstrap),
        store.project_artifact(),
    )?;
    let event = store.lookup_current_operation_v2(
        &view.source,
        &keelume_model::event::OperationAddress::Public(prepared.operation_key()),
    )?;
    let result = prepared.probe_current_operation_with_payload(
        store.generation_id(),
        view.owners.as_ref().map(|owners| &owners.bootstrap),
        event.as_ref().map(|event| (event.event(), event.payload())),
        store.project_artifact(),
        &current_genesis_payload(&prepared)?,
    );
    let (outcome, receipt) = match result {
        Ok(Some(receipt)) => ("exact", Some(receipt)),
        Ok(None) => ("missing", None),
        Err(error)
            if matches!(
                error.code,
                ProjectBootstrapErrorCodeV1::OperationConflict
                    | ProjectBootstrapErrorCodeV1::ProjectConflict
            ) =>
        {
            ("conflict", None)
        }
        Err(error) => return Err(error.into()),
    };
    if let Some(event) = &event {
        store
            .check_resolved_current_event_v1(&view.source, event)
            .map_err(|error| retain_known_receipt(error.into(), receipt.as_ref()))?;
    }
    view.check(&store)
        .map_err(|error| retain_known_receipt(error, receipt.as_ref()))?;
    Ok(AppOutput::new(json!({
        "schema_version": 2, "protocol": NG_PROTOCOL,
        "generation_id": store.generation_id(), "profile": view.source.profile(),
        "operation_epoch": request.operation_epoch(),
        "operation_id": request.operation_id(), "owner": "project_bootstrap",
        "outcome": outcome, "receipt": receipt,
        "audit_event": if outcome == "exact" { event.as_ref().map(|event| event.event()) } else { None },
        "source_observation": if !view.unsettled().is_empty() {
            "unsettled"
        } else if view.owners.is_some() {
            "settled"
        } else {
            "bootstrap_pending"
        },
        "publication": "not_attempted", "read_prefix": view.source.cut(),
        "write_authorized": false, "excludes_in_flight": false,
    })))
}

pub(super) fn status(roots: OpenRequest) -> Result<AppOutput, AppError> {
    let (store, view) = open(&roots)?;
    let DeclarationPayload::Project(project) = &store.project_artifact().payload else {
        return Err(invalid("generation authority is not a Project declaration"));
    };
    let prepared =
        BootstrapInitRequest::from_project_artifact(store.project_artifact())?.prepare()?;
    let bootstrap = view.owners.as_ref().map(|owners| &owners.bootstrap);
    let receipt = match prepared.require_init_operation_lookup(
        store.generation_id(),
        bootstrap,
        store.project_artifact(),
    ) {
        Ok(()) => probe(&store, &view, &prepared)?,
        Err(error) if error.code == ProjectBootstrapErrorCodeV1::OperationRetired => None,
        Err(error) => return Err(error.into()),
    };
    view.require_settled()
        .map_err(|error| retain_known_receipt(error, receipt.as_ref()))?;
    // Qualification checks the complete fixed owner pairing at B and throughout
    // the tail. Before B exists, genesis contains that same complete pairing.
    // Project the observed versions without reserializing owner state or
    // confusing retirement-reference delta versions with state versions.
    let current_owner_versions = if view.owners.is_some() {
        let versions = if view.source.owner_states().is_empty() {
            let (_, genesis) = view
                .source
                .checked_tail()
                .next()
                .ok_or_else(|| invalid("initialized generation lacks its checked genesis"))?;
            genesis
                .deltas
                .iter()
                .map(|delta| (delta.owner, delta.delta_version))
                .collect::<Vec<_>>()
        } else {
            view.source
                .owner_states()
                .iter()
                .map(|state| (state.owner, state.state_version))
                .collect::<Vec<_>>()
        };
        Some(
            versions
                .into_iter()
                .map(|(owner, state_version)| json!({"owner":owner,"state_version":state_version}))
                .collect::<Vec<_>>(),
        )
    } else {
        None
    };
    // Reuse the checked owner for a bounded display only. This is neither the
    // project universe nor Attempt V; the public query supplies complete pages.
    let finding_summary = view
        .owners
        .as_ref()
        .map(|owners| {
            let (rows, has_more) = owners.finding.reading_page(None, 32)?;
            Ok::<_, AppError>(json!({
                "kind":"bounded_preview","scope":"project_retained_findings",
                "complete_project_index":false,"finding_root":owners.finding.root(),
                "read_prefix":view.source.cut(),"limit":32,"has_more":has_more,
                "records":rows.into_iter().map(|(_, row)| row).collect::<Vec<_>>(),
                "proof_status":{"status":"not_evaluated",
                    "reason":"Status does not evaluate Resolve eligibility."}
            }))
        })
        .transpose()?;
    let output = AppOutput::new(json!({
        "schema_version": 2, "protocol": NG_PROTOCOL,
        "generation_id": store.generation_id(), "profile": view.source.profile(),
        "project": project,
        "operation_epoch": bootstrap.map(|state| state.operation_epoch()),
        "state": if view.owners.is_some() { "initialized" } else { "bootstrap_pending" },
        "receipt": receipt, "owner_roots": view.source.roots(),
        "current_owner_versions": current_owner_versions,
        "finding_summary": finding_summary,
        "finding_read_request": view.owners.as_ref().map(|owners| json!({
            "protocol":NG_PROTOCOL,"schema_version":1,"kind":"finding_read",
            "project_id":owners.finding.project().id,"generation_id":owners.finding.generation_id(),
            "selection":{"mode":"list","limit":64,"continuation":null}
        })),
        "read_prefix": view.source.cut(), "used_previous_base": view.source.used_previous_base(),
        "selected_plan":view.owners.as_ref().and_then(|owners| owners.planning.selection()).map(|row| row.selected_plan()),
        "current_work_package_applicability":view.owners.as_ref().map(|owners| owners.work_package.current_applicability(&owners.planning)).transpose()?,
        "issues":view.owners.as_ref().map(crate::planning::service::issue_summary_reading),
        "capabilities": {"project_bootstrap": "current_v2", "planning": "current_v2", "review": "current_v2", "plan_approval_selection": "current_v2", "planning_issues": "record_change_read_current_v1", "issue_gate": "approval_pass_release_current_v1", "work_package": "current_v2", "attempt": "review_resume_current_v3", "attempt_review": "current_v3", "attempt_resume": "current_v2", "evidence":"controlled_run_current_v1", "finding":"record_link_resolve_invalidate_current_v4","finding_read":"current_v1","finding_human_decisions":"current_v2", "postreview":"current_v2", "release":"current_v1"},
        "write_authorized": false,
        "limitations":["canonical-only status does not observe implementation Git or grant execution authority",
            "Finding summary limits only display; follow finding_read_request for the complete project inventory."],
    }));
    view.check(&store)
        .map_err(|error| retain_known_receipt(error, receipt.as_ref()))?;
    Ok(output)
}
