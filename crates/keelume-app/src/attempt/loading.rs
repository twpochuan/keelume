//! Attempt original acquisition and publication, independent of lifecycle coordination.
use crate::error::{AppError, AttemptAcquisitionError};
use keelume_engine::attempt::{AttemptErrorCodeV1, AttemptErrorV1, AttemptObjectKeyV1};
use keelume_git::{RevalidationMode, WorkspaceAuthority};
use keelume_model::AttemptId;

pub(super) fn validate_workspace_root(
    store_path: &std::path::Path,
    authority: &WorkspaceAuthority,
    attempt_id: Option<&AttemptId>,
) -> Result<(), AttemptAcquisitionError> {
    authority
        .revalidate(RevalidationMode::PinnedHead)
        .map_err(|error| {
            AttemptAcquisitionError::from(workspace_error(attempt_id))
                .with_cause(AppError::from(error).with_stage("attempt_workspace_revalidate"))
        })?;
    validate_source_root(store_path, authority.canonical_root(), attempt_id)
}

// Compare the physical root, not an OS path alias such as /var versus /private/var.
fn validate_source_root(
    store_path: &std::path::Path,
    canonical_root: &std::path::Path,
    attempt_id: Option<&AttemptId>,
) -> Result<(), AttemptAcquisitionError> {
    let store_root = std::fs::canonicalize(store_path).map_err(|error| {
        AttemptAcquisitionError::from(workspace_error(attempt_id)).with_cause(AppError::io(
            "attempt_root_canonicalize",
            store_path,
            error,
        ))
    })?;
    if store_root != canonical_root {
        return Err(workspace_error(attempt_id).into());
    }
    Ok(())
}

fn workspace_error(attempt_id: Option<&AttemptId>) -> AttemptErrorV1 {
    AttemptErrorV1::local(
        AttemptErrorCodeV1::StoreWorkspaceMismatch,
        Some(AttemptObjectKeyV1::Workspace(attempt_id.cloned())),
    )
}
