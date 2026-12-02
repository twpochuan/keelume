//! Read-only current recovery inspection; no historical owner replay.
use std::path::Path;
pub mod mutation;
use crate::{AppOutput, error::AppError};
use keelume_store::{Store, StoreRoot};
use serde_json::json;

pub fn runtime_binding(roots: crate::OpenRequest, request: &[u8]) -> Result<AppOutput, AppError> {
    crate::runtime::reopen_canonical_runtime(roots, request)
}

pub fn inspect(root: &Path) -> Result<AppOutput, AppError> {
    let profile = crate::read_view::acquisition::current_profile();
    let (store, source) =
        Store::open_current_recovery_v2(StoreRoot::new(root.to_path_buf()), &profile)?;
    let plan = store.current_tail_repair_plan_v2(&source)?;
    let locator = if plan.is_none() {
        let request =
            keelume_engine::BootstrapInitRequest::from_project_artifact(store.project_artifact())?;
        match store.lookup_current_operation_v2(
            &source,
            &keelume_model::event::OperationAddress::Public(keelume_model::event::OperationKey {
                generation_id: store.generation_id().clone(),
                operation_epoch: request.operation_epoch(),
                operation_id: request.operation_id().clone(),
            }),
        ) {
            Ok(Some(_)) => json!({"state":"available"}),
            Ok(None) => json!({"state":"bootstrap_pending"}),
            Err(error) if error.code == keelume_store::StoreErrorCode::ReadSourceChanged => {
                return Err(error.into());
            }
            Err(error) => {
                json!({"state":"recovery_required","code":error.code.as_str(),"detail":error.detail})
            }
        }
    } else {
        json!({"state":"unknown_partial_tail"})
    };

    // Qualification consumes its acquisition. Retain the original physical
    // observation so a failed owner decode cannot hide an intervening change.
    store.check_current_v2(&source)?;
    let qualification_source = store.inspect_current_recovery_v2(&profile)?;
    if qualification_source.cut() != source.cut()
        || qualification_source.partial_tail() != source.partial_tail()
        || qualification_source.profile() != source.profile()
    {
        return Err(AppError::cli(
            "read_source_changed",
            "recovery inspection changed before owner qualification",
        ));
    }
    store.check_current_v2(&source)?;
    let qualified = crate::read_view::acquisition::qualify_current(&store, qualification_source);
    // Classify the owned Result before borrowing it for presentation. Source
    // drift is a failed read, not an owner-unavailable diagnostic.
    let qualified = match qualified {
        Err(error) if error.code() == "read_source_changed" => return Err(error),
        other => other,
    };
    let owner_qualification = match &qualified {
        Ok(view) => {
            if view.source.cut() != source.cut()
                || view.source.partial_tail() != source.partial_tail()
            {
                return Err(AppError::cli(
                    "read_source_changed",
                    "qualified recovery view differs from the original physical cut",
                ));
            }
            view.check(&store)?;
            json!({
                "state": if view.owners.is_some() { "qualified" } else { "bootstrap_pending" },
                "source_observation": if view.unsettled().is_empty() {
                    "settled"
                } else {
                    "unsettled"
                },
                "unsettled": view.unsettled(),
                "owner_roots": view.source.roots(),
                "used_previous_base": view.source.used_previous_base(),
            })
        }
        Err(error) => json!({
            "state": "unavailable",
            "source": error.source_kind(),
            "code": error.code(),
            "detail": error.detail(),
        }),
    };
    let qualified_base_needs_repair = qualified
        .as_ref()
        .ok()
        .is_some_and(|view| view.source.used_previous_base() || view.source.rollover_due());
    let recovery = if plan.is_some() {
        Some("recover tail-apply")
    } else if locator["state"] == "recovery_required" || qualified_base_needs_repair {
        Some("recover cache-rebuild")
    } else {
        None
    };
    let cache_rebuild_proposal = if recovery == Some("recover cache-rebuild")
        && qualified
            .as_ref()
            .is_ok_and(|view| view.unsettled().is_empty())
    {
        Some(json!({
            "schema_version":1,"kind":"cache_rebuild_proposal",
            "request":{"protocol":keelume_model::NG_PROTOCOL,
                "generation_id":store.generation_id(),
                "expected_last_sequence":source.cut().last_sequence,
                "expected_last_digest":source.cut().last_digest,"confirmation":null},
            "required_confirmation":"rebuild_cache","authority":false,
            "write_authorized":false,"executed":false
        }))
    } else {
        None
    };
    store.check_current_v2(&source)?;
    Ok(AppOutput::new(json!({
        "protocol": keelume_model::NG_PROTOCOL, "generation_id": store.generation_id(),
        "profile": source.profile(), "authority": source.cut(),
        "owner_roots": source.roots(), "locator": locator,
        "used_previous_base": source.used_previous_base(),
        "owner_qualification": owner_qualification,
        "tail_repair_plan": plan, "recoverable_action": recovery,
        "cache_rebuild_proposal":cache_rebuild_proposal,
        "cache_rebuild_proposal_limitation":if cache_rebuild_proposal.is_some() { None } else {
            Some("No qualified settled cache-rebuild proposal at this cut; preserve diagnostics and unresolved originals.")
        },
        "write_authorized": false,
    })))
}
