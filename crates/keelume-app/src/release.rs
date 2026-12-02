//! Release read use cases, preserving the original load-before-snapshot order.
use crate::{AppOutput, OpenRequest, error::AppError};
pub mod mutation;
#[cfg(test)]
#[path = "release/tests/release_vector_contract.rs"]
mod release_vector_contract;
use serde::Deserialize;
use serde_json::json;

#[derive(Clone, Copy, Debug)]
pub enum ReleaseReadV1 {
    Snapshot,
    Current,
    History,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHistoryRequest {
    schema_version: u64,
    scope: String,
    limit: Option<u64>,
    continuation: Option<crate::read_view::history::RecordHistoryCursor>,
}

/// A read-only whole-project page request, never reconciliation authority.
#[derive(Default)]
pub struct ReleaseHistoryRequestV1(());
impl ReleaseHistoryRequestV1 {
    pub fn from_json_v1(bytes: &[u8]) -> Result<Self, AppError> {
        let raw: RawHistoryRequest = serde_json::from_slice(bytes)
            .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
        if raw.schema_version != 1 || raw.scope != "whole_project" {
            return Err(AppError::cli(
                "invalid_request",
                "schema_version must be 1 and scope must be whole_project",
            ));
        }
        Ok(Self(()))
    }
}

pub fn history(
    _roots: OpenRequest,
    _request: ReleaseHistoryRequestV1,
) -> Result<AppOutput, AppError> {
    Err(crate::compile::aggregate_profile_error())
}

pub fn read(roots: OpenRequest, kind: ReleaseReadV1) -> Result<AppOutput, AppError> {
    if !matches!(kind, ReleaseReadV1::History) {
        let demand = match kind {
            ReleaseReadV1::Snapshot => crate::read_view::ReleaseReadDemand::Snapshot,
            ReleaseReadV1::Current => crate::read_view::ReleaseReadDemand::Current,
            ReleaseReadV1::History => unreachable!("history remains caller-owned"),
        };
        let view = crate::read_view::BatchReadView::acquire(
            roots,
            crate::read_view::BatchReadDemand {
                release: Some(demand),
                ..Default::default()
            },
        )?;
        let value = view
            .current_release()
            .expect("current Release demanded")
            .clone();
        return Ok(AppOutput::new(value));
    }
    history(roots, ReleaseHistoryRequestV1::default())
}

/// Read-only proposal from a fresh current snapshot. Reconcile alone admits
/// and saves the review plus the separately supplied human approval.
pub fn review_confirmation_json(roots: OpenRequest, bytes: &[u8]) -> Result<AppOutput, AppError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        protocol: String,
        schema_version: u64,
        kind: String,
        generation_id: String,
        project_id: String,
        reviewer_reference: String,
        statement: String,
    }
    let input: Input = serde_json::from_value(keelume_model::canonical::parse_json_strict(bytes)?)
        .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
    if input.protocol != keelume_model::NG_PROTOCOL
        || input.schema_version != 1
        || input.kind != "release_review_confirmation_preparation"
    {
        return Err(AppError::cli(
            "invalid_request",
            "Release review preparation requires its current v1 kind",
        ));
    }
    let mut source = crate::planning::service::CurrentPlanSourceV2::open(&roots)?;
    source.view.require_settled()?;
    source.check_identity(
        &keelume_model::GenerationId::new(input.generation_id)?,
        &keelume_model::ProjectId::new(input.project_id)?,
    )?;
    let reading = crate::read_view::release::current_reading(
        &source.store,
        &mut source.view,
        &source.authority,
        None,
        None,
        crate::mutation::current_admission_time()?,
    )?;
    let review = source.view.initialized()?.release.review_confirmation(
        &reading.snapshot,
        keelume_model::DeclaredRef::new(input.reviewer_reference)?,
        keelume_model::ValidatedText::new(input.statement)?,
    )?;
    let root = review.root()?;
    let output = AppOutput::new(
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "kind":"release_review_confirmation_preparation","review":review,"review_confirmation_root":root,
        "snapshot":reading.snapshot.as_json(),"read_prefix":source.view.source.cut(),
        "write_authorized":false,"publication":"not_attempted",
        "limitations":["This is a proposal, not an admitted review, human approval or Release result."]}),
    );
    source.ensure_current()?;
    Ok(output)
}

pub fn current_history_json(roots: OpenRequest, bytes: &[u8]) -> Result<AppOutput, AppError> {
    crate::query::owner_history_json(roots, "release", bytes)
}

/// Read-only exact envelope; the original declarations and selected snapshots
/// are caller inputs. No standing grant or readiness can supply human approval.
pub fn reconcile_preparation_json(roots: OpenRequest, bytes: &[u8]) -> Result<AppOutput, AppError> {
    let input = keelume_model::canonical::parse_json_strict(bytes)?;
    let mut source = crate::planning::service::CurrentPlanSourceV2::acquire_for_read(&roots)?;
    let result = (|| {
        source.view.require_settled()?;
        let reading = crate::read_view::release::current_reading(
            &source.store,
            &mut source.view,
            &source.authority,
            None,
            None,
            crate::mutation::current_admission_time()?,
        )?;
        let owners = source.view.initialized()?;
        let request = owners.release.reconcile_preparation(
            source.view.source.profile(),
            &reading.snapshot,
            owners.bootstrap.operation_epoch(),
            &input,
        )?;
        let address = keelume_model::event::OperationAddress::Public(request.operation_key());
        if source
            .store
            .lookup_current_operation_v2(&source.view.source, &address)?
            .is_some()
        {
            return Err(AppError::cli(
                "operation_already_observed",
                "Use the complete original request for operation lookup; preparation cannot replace an observed operation",
            ));
        }
        Ok(AppOutput::new(json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "kind":"release_reconcile_preparation","request":request,
            "read_prefix":source.view.source.cut(),"snapshot":reading.snapshot.as_json(),
            "authority":false,"write_authorized":false,"publication":"not_attempted",
            "limitations":["The declarations remain cooperative claims, not authenticated actors or proof of reading.",
                "No observed operation does not exclude in-flight work; preserve unknown dispatch originals.",
                "The writer rechecks current basis, Evidence eligibility and all original decisions."]
        })))
    })();
    source.finish_read(result)
}
