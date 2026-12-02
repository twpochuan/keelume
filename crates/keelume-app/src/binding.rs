use crate::{OpenRequest, error::AppError};
use keelume_git::{ProjectLocator, WorkspaceAuthority};
use keelume_model::ProjectId;

pub(crate) fn bind(
    project_id: ProjectId,
    roots: &OpenRequest,
) -> Result<WorkspaceAuthority, AppError> {
    WorkspaceAuthority::bind_current(
        ProjectLocator {
            project_id,
            canonical_root: roots.canonical_root.clone(),
        },
        roots.implementation_root.clone(),
    )
    .map_err(Into::into)
}

pub(crate) fn bind_for_save(
    project_id: ProjectId,
    roots: &OpenRequest,
) -> Result<WorkspaceAuthority, AppError> {
    use keelume_git::candidate_save::{error::SaveGitError, repository::SaveRepositoryV1};
    SaveRepositoryV1::bind_workspace(
        ProjectLocator {
            project_id,
            canonical_root: roots.canonical_root.clone(),
        },
        roots.implementation_root.clone(),
    )
    .map_err(|error| match error {
        SaveGitError::Workspace(authority) => authority.into(),
        other => AppError::cli("save_git_observation", other.to_string()),
    })
}
