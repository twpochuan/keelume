//! Read-only controlled Evidence preparation on the current owner cut.
use super::{EvidencePreparationSelectorV1, EvidenceRunPreparationV1};
use crate::error::AppError;
use crate::project_preferences::{privacy_error, private_directory_identity, protected_project};
use keelume_model::Sha256Digest;
use serde_json::json;

pub(crate) fn require_private_evidence_destination(
    canonical: &std::path::Path,
    generation_id: &keelume_model::GenerationId,
    path: &std::path::Path,
) -> Result<(), AppError> {
    use std::path::Component;
    let Some(private) = protected_project(canonical, generation_id)? else {
        return Ok(());
    };
    if !path.is_absolute()
        || path
            .components()
            .any(|part| matches!(part, Component::ParentDir))
    {
        return Err(privacy_error(
            "private Evidence requires an absolute qualifying destination",
        ));
    }
    let default = canonical.join(".keelume/materials/evidence/runs");
    if path != default && path.starts_with(&default) {
        return Ok(());
    }
    let parent = path
        .parent()
        .ok_or_else(|| privacy_error("a private Evidence run needs a destination parent"))?;
    let actual = std::fs::canonicalize(parent)
        .map_err(|e| AppError::io("private_evidence_parent", parent, e))?;
    let allowed = private.private_evidence_roots.iter().find(|choice| actual.starts_with(choice))
        .ok_or_else(||privacy_error("the Evidence destination falls outside this generation’s selected private directories"))?;
    // Retain the enrollment identity, including if a directory is later replaced
    // at the same name. Recheck its privacy before exposing command or output.
    let raw = keelume_store::text_publication::private_canonical_binding(canonical, None)?
        .ok_or_else(|| privacy_error("private binding changed during Evidence selection"))?;
    let record = keelume_model::canonical::parse_json_strict(&raw)?;
    let identity = private_directory_identity(allowed)?;
    if !record["private_evidence_roots"]
        .as_array()
        .is_some_and(|items| {
            items
                .iter()
                .any(|item| item["path"] == json!(allowed) && item["identity"] == json!(identity))
        })
    {
        return Err(privacy_error("private Evidence directory identity changed"));
    }
    // Reject aliases and ensure intermediate run parents remain physically private.
    if actual != parent {
        return Err(privacy_error(
            "select the physical private Evidence directory",
        ));
    }
    private_directory_identity(parent)?;
    Ok(())
}

pub(crate) fn prepare_from_source(
    source: &mut crate::planning::service::CurrentPlanSourceV2,
    input: &EvidenceRunPreparationV1,
    selection: &EvidencePreparationSelectorV1,
) -> Result<serde_json::Value, AppError> {
    let owners = source.view.initialized()?.clone();
    let (record, facts) = preparation_facts(&source.store, &mut source.view, &owners, selection)?;
    let candidate = record
        .fixed_candidate()
        .expect("preparation requires a Submit");
    let obligations = facts.qualified.evidence_obligations(&facts.original)?;
    let cut = current_cut(&source.view, &owners)?;
    let manifest = crate::evidence::originals::acquire_fixed_manifest(
        &source.authority,
        candidate.commit(),
        &selection.manifest_path,
        None,
    )?;
    let current_inputs =
        crate::evidence::originals::observe_inputs(&source.authority, manifest.read_set());
    let evaluation = owners.evidence.evaluate(
        source.view.source.profile(),
        &cut,
        &obligations,
        &owners.attempt,
        &selection.attempt_id,
        &manifest,
        &current_inputs,
        controlled_evidence_time_ms()?,
    )?;
    preparation_output(
        input,
        selection,
        source.authority.canonical_root(),
        &owners,
        record,
        &cut,
        &manifest,
        &obligations,
        &evaluation,
    )
}

pub(crate) fn preparation_facts<'a>(
    store: &keelume_store::Store,
    view: &mut crate::read_view::acquisition::CurrentReadV2,
    owners: &'a crate::read_view::acquisition::CurrentOwnersV2,
    selection: &EvidencePreparationSelectorV1,
) -> Result<
    (
        &'a keelume_engine::attempt::live::AttemptCurrentRecordV1,
        crate::attempt::current::QualifiedAttemptFacts,
    ),
    AppError,
> {
    let record = owners
        .attempt
        .record(&selection.attempt_id)
        .ok_or_else(|| controlled_evidence_error("Evidence preparation Attempt is absent"))?;
    record
        .fixed_candidate()
        .ok_or_else(|| controlled_evidence_error("Evidence requires a true Submit"))?;
    let facts = crate::attempt::current::qualified_facts(
        store,
        view,
        owners,
        record.work_package_id(),
        Some(&selection.attempt_id),
    )?;
    Ok((record, facts))
}

// Projection only. Callers supply the same WorkPackage-owned obligations and the one
// Evidence-owned evaluation for this exact Attempt/manifest at their safe cut.
pub(crate) fn preparation_output(
    input: &EvidenceRunPreparationV1,
    selection: &EvidencePreparationSelectorV1,
    canonical_root: &std::path::Path,
    owners: &crate::read_view::acquisition::CurrentOwnersV2,
    record: &keelume_engine::attempt::live::AttemptCurrentRecordV1,
    cut: &keelume_engine::attempt::live::AttemptCurrentCutV1,
    manifest: &keelume_engine::evidence::live_wire::VerificationManifestV1,
    obligations: &keelume_engine::work_package_spec::live::WorkPackageEvidenceObligationsV1<'_>,
    evaluation: &keelume_engine::evidence::live_policy::EvidenceEvaluationV1<'_>,
) -> Result<serde_json::Value, AppError> {
    let request = keelume_engine::evidence::live_wire::VerificationRunRequestV1 {
        protocol: keelume_model::NG_PROTOCOL.into(),
        schema_version: 1,
        kind: "evidence_run".into(),
        generation_id: owners.evidence.generation_id().clone(),
        project_id: owners.evidence.project().id.clone(),
        operation_epoch: owners.bootstrap.operation_epoch(),
        operation_id: Sha256Digest::new(&input.operation_id)?,
        actor_reference: selection.actor.clone(),
        attempt_id: selection.attempt_id.clone(),
        expected: cut.clone(),
        expected_evidence_root: owners.evidence.root().clone(),
        expected_record_root: record.root().clone(),
        expected_binding_root: record.binding_root().clone(),
        expected_fixed_candidate_root: record
            .fixed_candidate()
            .ok_or_else(|| controlled_evidence_error("Evidence requires a true Submit"))?
            .root()
            .clone(),
        manifest_path: selection.manifest_path.clone(),
        manifest_digest: manifest.digest().clone(),
        selected_verification_ids: input
            .selected_verification_ids
            .iter()
            .map(keelume_model::VerificationId::new)
            .collect::<Result<Vec<_>, _>>()?,
    };
    let mut request_template = serde_json::to_value(&request)
        .map_err(|error| controlled_evidence_error(error.to_string()))?;
    keelume_engine::evidence::live_wire::VerificationRunRequestV1::from_value(
        request_template.clone(),
    )?;
    if request.selected_verification_ids.iter().any(|id| {
        !obligations
            .definitions()
            .iter()
            .any(|definition| &definition.id == id)
            || !manifest
                .verifications()
                .iter()
                .any(|selection| &selection.verification_id == id)
    }) {
        return Err(controlled_evidence_error(
            "selection must name approved obligations mapped by the fixed manifest",
        ));
    }
    let (raw_output_directory, selection_source) = match &input.raw_output_directory {
        Some(path) => (path.clone(), "explicit"),
        None if input.schema_version == 2 => (
            canonical_root
                .join(".keelume/materials/evidence/runs")
                .join(format!(
                    "run-{}-{}-{}",
                    request.generation_id.as_str().trim_start_matches("sha256:"),
                    request.operation_epoch.get(),
                    request.operation_id.as_str().trim_start_matches("sha256:")
                )),
            "project_default",
        ),
        None => {
            return Err(controlled_evidence_error(
                "raw_output_directory is required",
            ));
        }
    };
    require_private_evidence_destination(
        canonical_root,
        owners.evidence.generation_id(),
        &raw_output_directory,
    )?;
    request_template["raw_output_directory"] = serde_json::json!(raw_output_directory);
    let mut output = serde_json::json!({"protocol":keelume_model::NG_PROTOCOL,
        "schema_version":input.schema_version,"kind":"evidence_run_preparation","request_template":request_template,
        "current_facts":evaluation.as_json()?,"write_authorized":false,
        "limitations":["Preparation is a current observation, not a spawn or write capability.",
            "Execution rechecks its exact candidate, source and operation admission."]});
    if input.schema_version == 2 {
        output["raw_output_location"] = serde_json::json!({
            "path":raw_output_directory,"selection":selection_source
        });
    }
    Ok(output)
}

pub(crate) fn current_cut(
    view: &crate::read_view::acquisition::CurrentReadV2,
    owners: &crate::read_view::acquisition::CurrentOwnersV2,
) -> Result<keelume_engine::attempt::live::AttemptCurrentCutV1, AppError> {
    Ok(
        keelume_engine::attempt::live::AttemptCurrentCutV1::from_roots(
            view.source.profile(),
            view.source.cut().last_sequence,
            view.source.cut().last_digest.clone().ok_or_else(|| {
                controlled_evidence_error("initialized Evidence reading lacks its source digest")
            })?,
            &owners.roots(),
        )?,
    )
}

pub(crate) fn current_output(
    view: &crate::read_view::acquisition::CurrentReadV2,
) -> Result<serde_json::Value, AppError> {
    let owners = view.initialized()?;
    let runs = owners
        .evidence
        .runs()
        .map(|run| run.as_json())
        .collect::<Result<Vec<_>, _>>()?;
    let output = serde_json::json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"evidence_current",
        "generation_id":owners.evidence.generation_id(),"project_id":owners.evidence.project().id,
        "source_cut":{"sequence":view.source.cut().last_sequence,
            "event_digest":view.source.cut().last_digest},
        "evidence_root":owners.evidence.root(),"runs":runs,"write_authorized":false,
        "limitations":["Run facts alone do not establish present applicability or obligation satisfaction.",
            "Unknown completion does not authorize another launch."]
    });
    Ok(output)
}

fn controlled_evidence_error(detail: impl Into<String>) -> AppError {
    AppError::cli("evidence_execution", detail)
}

fn controlled_evidence_time_ms() -> Result<u64, AppError> {
    let milliseconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| controlled_evidence_error(error.to_string()))?
        .as_millis();
    milliseconds
        .try_into()
        .map_err(|_| controlled_evidence_error("clock overflow"))
}
