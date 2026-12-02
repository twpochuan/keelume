use thiserror::Error;

/// Save-specific failures do not change the existing read-only Git runner's
/// error contract. An I/O error alone never proves that no effect occurred.
#[derive(Debug, Error)]
pub enum SaveGitError {
    #[error("invalid_save_objects: {0}")]
    InvalidObjects(String),
    #[error("save_durability_unknown at {path}: {detail}")]
    Durability { path: String, detail: String },
    #[error("save_lock_unavailable at {0}")]
    LockUnavailable(String),
    #[error("save_io at {path}: {detail}")]
    Io { path: String, detail: String },
    #[error("unsupported_save_environment: {0}")]
    UnsupportedEnvironment(String),
    #[error("save_environment_changed: {0}")]
    EnvironmentChanged(String),
    #[error("save_git_command_failed: {0}")]
    CommandFailed(String),
    #[error("save_workspace: {0}")]
    Workspace(#[from] crate::error::GitAuthorityError),
    #[error("invalid_save_index: {0}")]
    InvalidIndex(String),
    #[error("unsupported_save_index: {0}")]
    UnsupportedIndex(String),
    #[error("save_index_changed: {0}")]
    IndexChanged(String),
}

pub(crate) fn io(path: &std::path::Path, error: std::io::Error) -> SaveGitError {
    SaveGitError::Io {
        path: path.display().to_string(),
        detail: error.to_string(),
    }
}

pub(crate) fn invalid(detail: impl Into<String>) -> SaveGitError {
    SaveGitError::InvalidIndex(detail.into())
}

pub(crate) fn unsupported(detail: impl Into<String>) -> SaveGitError {
    SaveGitError::UnsupportedIndex(detail.into())
}
