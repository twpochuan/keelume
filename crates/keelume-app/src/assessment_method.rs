//! Read the pinned originals for an explicitly identified assessment method.

use crate::error::AppError;
use keelume_model::AssessmentMethod;
use serde_json::{Value, json};

pub(crate) fn decode_original(view: Value) -> Result<AssessmentMethod, AppError> {
    let invalid = || {
        AppError::cli(
            "invalid_request",
            "config show requires a pinned method original",
        )
    };
    let object = view.as_object().ok_or_else(invalid)?;
    if view["protocol"] != "keelume/1"
        || view["schema_version"] != 2
        || view["view"] != "assessment_method_original"
        || object.keys().any(|key| {
            !matches!(
                key.as_str(),
                "protocol" | "schema_version" | "view" | "method"
            )
        })
    {
        return Err(invalid());
    }
    let method: AssessmentMethod =
        serde_json::from_value(object.get("method").ok_or_else(invalid)?.clone())
            .map_err(|_| invalid())?;
    crate::project_preferences::validate_assessment_method(&method)?;
    if matches!(method, AssessmentMethod::Disabled {}) {
        return Err(invalid());
    }
    Ok(method)
}

fn original_method_request(method: &AssessmentMethod) -> Value {
    json!({"protocol":"keelume/1","schema_version":2,"view":"assessment_method_original","method":method})
}

pub(crate) fn method_report(method: &AssessmentMethod, scope: &str) -> Value {
    if matches!(method, AssessmentMethod::Disabled {}) {
        return json!({"status":"disabled","scope":scope,"choice":method});
    }
    match read_originals(method) {
        Ok(docs) => original_report(method, scope, docs),
        Err(error) => {
            json!({"status":"unavailable","scope":scope,"choice":method,"diagnostic":error})
        }
    }
}

fn read_originals(method: &AssessmentMethod) -> Result<Vec<Value>, AppError> {
    match method {
        AssessmentMethod::Disabled {} => Ok(Vec::new()),
        AssessmentMethod::Installed {
            executable,
            binary_digest,
            method_digest,
            operations_digest,
        } => crate::installation::read_packaged_method(
            executable,
            Some((binary_digest, method_digest, operations_digest)),
        )
        .map(|package| package.documents),
        AssessmentMethod::Git {
            repository,
            commit,
            files,
            ..
        } => read_method_files(repository, commit, files),
    }
}

fn original_report(method: &AssessmentMethod, scope: &str, docs: Vec<Value>) -> Value {
    let version = match method {
        AssessmentMethod::Git { version, .. } => version.as_str(),
        AssessmentMethod::Installed { .. } => "MINIMAL_V1",
        AssessmentMethod::Disabled {} => unreachable!("disabled methods have no documents"),
    };
    json!({"status":"original","scope":scope, "choice":method,"version":version,"documents":docs,
        "authority":false,"next_requests":{"read_original":original_method_request(method)}})
}

fn read_method_files(
    repository: &std::path::Path,
    commit: &str,
    files: &[String],
) -> Result<Vec<Value>, AppError> {
    use keelume_model::{GitCommitId, RepoRelativePath};
    use sha2::{Digest, Sha256};
    let roots = keelume_git::PhysicalRoots::observe(repository, repository)?;
    if roots.canonical_root() != repository {
        return Err(AppError::cli(
            "method_repository_path",
            "select the physical absolute Git checkout root",
        ));
    }
    let paths = files
        .iter()
        .map(|f| RepoRelativePath::new(f.clone()))
        .collect::<Result<Vec<_>, _>>()?;
    let mut originals =
        roots.fixed_regular_files(&GitCommitId::new(commit)?, &paths.iter().cloned().collect())?;
    let mut docs = Vec::new();
    for path in paths {
        let item = originals
            .remove(&path)
            .expect("Git returned every requested regular file");
        let bytes = item.bytes.expect("regular file observation");
        let text = std::str::from_utf8(&bytes).map_err(|_| {
            AppError::cli(
                "method_text_invalid",
                format!("method file {} is not UTF-8", path.as_str()),
            )
        })?;
        if text.trim().is_empty() || text.contains('\0') {
            return Err(AppError::cli(
                "method_text_invalid",
                format!(
                    "method file {} requires nonempty NUL-free text",
                    path.as_str()
                ),
            ));
        }
        docs.push(json!({"path":path,"blob":item.object_id,"mode":item.mode,"text":text,"bytes":bytes.len(),"digest":format!("sha256:{:x}",Sha256::digest(&bytes))}));
    }
    Ok(docs)
}
