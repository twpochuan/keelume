//! Evidence query acquisition, decoding and output owned by Application.
use crate::{
    AppOutput, OpenRequest,
    error::{AppError, AppErrorSource},
};
use keelume_engine::EvidenceInputDeclarationV1;
#[cfg(test)]
#[path = "evidence/tests/controlled_run_contract.rs"]
pub(crate) mod controlled_run_contract;
#[cfg(test)]
#[path = "evidence/tests/evidence_input_reuse_contract.rs"]
mod evidence_input_reuse_contract;
#[cfg(test)]
#[path = "evidence/tests/evidence_recovery_contract.rs"]
mod evidence_recovery_contract;
#[cfg(test)]
#[path = "evidence/tests/evidence_vector_contract.rs"]
mod evidence_vector_contract;
#[cfg(test)]
mod git_input;
pub mod mutation;
pub(crate) mod originals;
pub mod run;
#[cfg(all(test, not(debug_assertions)))]
pub(crate) mod service;
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Clone, Copy, Debug)]
pub enum EvidenceReadV1 {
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

/// A read-only whole-project page request, never Evidence capture authority.
#[derive(Default)]
pub struct EvidenceHistoryRequestV1(());
impl EvidenceHistoryRequestV1 {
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
    _request: EvidenceHistoryRequestV1,
) -> Result<AppOutput, AppError> {
    Err(crate::compile::aggregate_profile_error())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPlanRequest {
    schema_version: u64,
    work_package_id: String,
    attempt_id: String,
    inputs: Vec<EvidenceInputDeclarationV1>,
}
/// Decoded wire request; domain IDs are checked at their original post-open point.
pub struct VerificationPlanRequestV1(());
impl VerificationPlanRequestV1 {
    pub fn from_json_v1(bytes: &[u8]) -> Result<Self, AppError> {
        let raw: RawPlanRequest = serde_json::from_slice(bytes).map_err(|error| {
            AppError::new(
                AppErrorSource::Cli,
                "invalid_request",
                Value::Null,
                error.to_string(),
            )
        })?;
        if raw.schema_version != 1 {
            return Err(AppError::new(
                AppErrorSource::Cli,
                "invalid_request",
                Value::Null,
                "schema_version must be 1",
            ));
        }
        Ok(Self(()))
    }
}
pub fn read(roots: OpenRequest, kind: EvidenceReadV1) -> Result<AppOutput, AppError> {
    if matches!(kind, EvidenceReadV1::Current) {
        return run::current(roots);
    }
    history(roots, EvidenceHistoryRequestV1::default())
}
pub fn verification_plan(
    _roots: OpenRequest,
    _request: VerificationPlanRequestV1,
) -> Result<AppOutput, AppError> {
    Err(crate::compile::aggregate_profile_error())
}

/// Materialize only caller-selected sources using the original run observers.
/// No file is saved and no Submitted blob or process observation is manufactured.
pub fn materialize_manifest_json(roots: OpenRequest, bytes: &[u8]) -> Result<AppOutput, AppError> {
    use keelume_engine::evidence::live_wire::VerificationManifestSelectionV1;
    let selection = VerificationManifestSelectionV1::from_json(bytes)?;
    let source = crate::planning::service::CurrentPlanSourceV2::acquire_for_read(&roots)?;
    let result = (|| {
        source.view.require_settled()?;
        let inputs = selection
            .read_set
            .iter()
            .map(|selected| {
                let path = keelume_model::RepoRelativePath::new(&selected.path)?;
                if keelume_engine::evidence::live_policy::input_root(&path)?
                    == keelume_engine::evidence::live_policy::EvidenceInputRootV1::Implementation
                {
                    let actual = originals::relative_path(
                        source.authority.implementation_root(),
                        &selected.path,
                    )?;
                    if actual.starts_with(source.authority.implementation_git_dir())
                        || actual.starts_with(&source.authority.repository().common_dir)
                    {
                        return Err(AppError::cli(
                            "evidence_input_unavailable",
                            "selected source resolves into observed Git administrative storage",
                        ));
                    }
                }
                Ok(originals::observe_input(&source.authority, &selected.path))
            })
            .collect::<Result<Vec<_>, AppError>>()?;
        // A bounded acquisition-local map shares a repeated executable at this
        // safety point. It neither chooses PATH nor observes a declared version.
        let mut tools: std::collections::BTreeMap<std::path::PathBuf, keelume_model::Sha256Digest> =
            std::collections::BTreeMap::new();
        let mut executable_observations = Vec::new();
        let mut digests = Vec::new();
        for (role, command) in [
            ("native", &selection.native),
            ("adapter", &selection.adapter),
        ] {
            let requested = std::path::Path::new(&command.executable);
            let actual = std::fs::canonicalize(requested)
                .map_err(|error| AppError::io("evidence_executable", requested, error))?;
            let digest = match tools.get(&actual) {
                Some(digest) => digest.clone(),
                None => {
                    let digest = run::tool_digest(&actual)?;
                    tools.insert(actual.clone(), digest.clone());
                    digest
                }
            };
            executable_observations
                .push(json!({"role":role,"selected_executable":command.executable,
                "observed_executable":actual,"digest":digest,"declared_version_observed":false}));
            digests.push(digest);
        }
        let manifest = selection.materialize(&inputs, &digests[0], &digests[1])?;
        let text = std::str::from_utf8(manifest.source_bytes())
            .map_err(|error| AppError::cli("output_encoding", error.to_string()))?;
        Ok(AppOutput::new(json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "kind":"verification_manifest_proposal","stage":"pre_submit_observation",
            "project_id":source.authority.binding().project_id,"generation_id":source.store.generation_id(),
            "read_prefix":source.view.source.cut(),
            "manifest":keelume_model::canonical::parse_json_strict(manifest.source_bytes())?,
            "manifest_text":text,"manifest_digest":manifest.digest(),"manifest_byte_length":manifest.source_bytes().len(),
            "input_observations":inputs,"executable_observations":executable_observations,
            "input_roots":{"implementation":source.authority.implementation_root(),"canonical_materials":source.authority.canonical_root()},
            "authority":false,"write_authorized":false,"executed":false,"publication":"not_attempted",
            "limitations":["Save the exact manifest_text bytes normally, then fix and Submit the complete candidate.",
                "All declared inputs, including canonical materials, still require matching Submitted blobs.",
                "Observed digests do not prove declared versions or wrapper dependencies; no dependency or test selection was inferred.",
                "The original verification-plan and run recheck fixed originals, live inputs and executable safety points."]
        })))
    })();
    source.finish_read(result)
}
