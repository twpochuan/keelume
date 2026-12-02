//! Read the public projection of a previously saved Work. Durable material
//! request decoding also uses the original Project and physical root selectors.
pub(crate) mod rework;
use super::text::{MaterialsWriteRequestV1, invalid_shape, policy_error};
use crate::{error::AppError, installation::InstalledContext};
use keelume_engine::materials::material_read_kind;
use keelume_git::PhysicalRoots;
use keelume_model::{
    NG_PROTOCOL, RepoRelativePath, Sha256Digest, canonical::parse_json_strict,
    materials::MaterialKindV1,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::Path;
pub(super) const HEADER: &str = "<!-- keelume/project-work-v1 -->\n";
pub(crate) const VERSION_PREFIX: &str = "<!-- keelume/project-work-v";

pub(super) fn original_selection(
    project: Option<&Value>,
) -> (Option<&Path>, Option<&Path>, Option<(&str, &str)>) {
    let Some(project) = project else {
        return (None, None, None);
    };
    (
        project["canonical_root"].as_str().map(Path::new),
        project["implementation_root"].as_str().map(Path::new),
        project["project_id"]
            .as_str()
            .zip(project["generation_id"].as_str()),
    )
}

fn invalid(detail: &str) -> AppError {
    AppError::cli("project_work_source_mismatch", detail)
}

fn project_identity(
    roots: &PhysicalRoots,
    cut: &crate::planning::service::CurrentPlanSourceV2,
) -> Result<Value, AppError> {
    let scope = json!({"project_id":cut.view.initialized()?.bootstrap.project().id,
        "generation_id":cut.store.generation_id(),"canonical_root":roots.canonical_root(),
        "implementation_root":roots.implementation_root()});
    Ok(scope)
}
pub(super) fn scope(context: &InstalledContext) -> Result<Value, AppError> {
    let cut = crate::planning::service::CurrentPlanSourceV2::acquire_for_read(context.roots())?;
    cut.finish_read(project_identity(context.physical_roots(), &cut))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PublishedWork {
    project: Value,
    path: String,
    // Ordered local changes. Each digest selects one immutable private original.
    local_changes: Vec<String>,
    reports: Vec<Value>,
}

fn portable_project(project: &Value) -> Value {
    json!({"project_id":project["project_id"],"generation_id":project["generation_id"]})
}

fn public_work(
    text: &str,
    path: &RepoRelativePath,
    project: &Value,
) -> Result<PublishedWork, AppError> {
    let body = text
        .strip_prefix(HEADER)
        .ok_or_else(|| invalid("select the current version of the Project Work"))?;
    let work: PublishedWork =
        serde_json::from_value(parse_json_strict(body.as_bytes())?).map_err(invalid_shape)?;
    if work.path != path.as_str()
        || work.project != portable_project(project)
        || work.local_changes.is_empty()
    {
        return Err(invalid(
            "the selected Work does not belong to this path, Project and generation",
        ));
    }
    Ok(work)
}

pub(super) fn local_write_request(value: Value) -> Result<MaterialsWriteRequestV1, AppError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct WorkWrite {
        protocol: String,
        schema_version: u64,
        local_change: Value,
        original_request: Value,
    }
    let held: WorkWrite = serde_json::from_value(value).map_err(invalid_shape)?;
    let mut request = MaterialsWriteRequestV1::from_value_v1(held.original_request)?;
    if held.protocol != NG_PROTOCOL
        || held.schema_version != 4
        || material_read_kind(request.write.path()).map_err(policy_error)? != MaterialKindV1::Work
        || !request.write.text().starts_with(HEADER)
    {
        return Err(AppError::cli(
            "invalid_request",
            "local change selects a versioned Project Work writer",
        ));
    }
    // Only the exact inner public request is submitted to the materials publisher.
    request.project_work_scope = held.local_change.get("project").cloned();
    request.local_change = Some(held.local_change);
    Ok(request)
}

/// A previously saved Work indexes public Report originals by path and digest.
/// Opening the public header never reacquires a native session or private notes.
pub(crate) fn historical_work(
    path: &RepoRelativePath,
    text: &str,
    project: &Value,
    bound_read: &Value,
) -> Result<Value, AppError> {
    let public = public_work(text, path, project)?;
    let mut reports = Vec::with_capacity(public.reports.len());
    for original in &public.reports {
        let material = &original["material"];
        let digest = Sha256Digest::new(material["content_sha256"].as_str().unwrap_or_default())?;
        let report = RepoRelativePath::new(material["path"].as_str().unwrap_or_default())?;
        if material_read_kind(&report).map_err(policy_error)? != MaterialKindV1::Report {
            return Err(invalid(
                "the historical Work must reference Report materials",
            ));
        }
        let author = keelume_model::DeclaredRef::new(
            original["author_reference"].as_str().unwrap_or_default(),
        )?;
        let mut read = bound_read.clone();
        read["path"] = json!(report);
        read["expected_content_sha256"] = json!(digest);
        reports.push(
            json!({"author_reference":author,"material":material,"next_requests":{"read":read}}),
        );
    }
    // These are the identifiers contained in the public Work. They do not
    // authenticate its associated private operations or infer external effects.
    let changes = public
        .local_changes
        .into_iter()
        .map(Sha256Digest::new)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(
        json!({"kind":"historical_work","project":public.project,"report_originals":reports,
        "private_originals":changes,"custody":"The original owner retains the private operations and their observed effects.",
        "write_authorized":false,"executed":false}),
    )
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DecisionNotice {
    source_digest: String,
    record_digest: String,
    content_sha256: String,
}
