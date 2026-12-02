use std::{fmt, path::PathBuf};

use thiserror::Error;

/// Stable machine-readable Git and path authority failures.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum GitAuthorityErrorCode {
    GitUnavailable,
    GitCommandFailed,
    InvalidRoot,
    NotWorktreeRoot,
    DifferentRepository,
    UnbornHead,
    StaleBase,
    HeadChanged,
    BranchChanged,
    RootIdentityChanged,
    CommonDirChanged,
    GitDirChanged,
    InvalidGitOutput,
    NonUtf8Path,
    PathUniverseStale,
    UnknownPath,
    OutsideAllowedScope,
    ProtectedPath,
    IgnoredPath,
    SymlinkBoundary,
    NestedRepositoryBoundary,
    GitlinkBoundary,
    CaseCollision,
    Io,
}

impl GitAuthorityErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GitUnavailable => "git_unavailable",
            Self::GitCommandFailed => "git_command_failed",
            Self::InvalidRoot => "invalid_root",
            Self::NotWorktreeRoot => "not_worktree_root",
            Self::DifferentRepository => "different_repository",
            Self::UnbornHead => "unborn_head",
            Self::StaleBase => "stale_base",
            Self::HeadChanged => "head_changed",
            Self::BranchChanged => "branch_changed",
            Self::RootIdentityChanged => "root_identity_changed",
            Self::CommonDirChanged => "common_dir_changed",
            Self::GitDirChanged => "git_dir_changed",
            Self::InvalidGitOutput => "invalid_git_output",
            Self::NonUtf8Path => "non_utf8_path",
            Self::PathUniverseStale => "path_universe_stale",
            Self::UnknownPath => "unknown_path",
            Self::OutsideAllowedScope => "outside_allowed_scope",
            Self::ProtectedPath => "protected_path",
            Self::IgnoredPath => "ignored_path",
            Self::SymlinkBoundary => "symlink_boundary",
            Self::NestedRepositoryBoundary => "nested_repository_boundary",
            Self::GitlinkBoundary => "gitlink_boundary",
            Self::CaseCollision => "case_collision",
            Self::Io => "io",
        }
    }
}

impl fmt::Display for GitAuthorityErrorCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Stable code/path plus a non-stable diagnostic detail.
#[derive(Debug, Error)]
#[error("{code}{location}: {detail}", location = display_path(.path.as_ref()))]
pub struct GitAuthorityError {
    pub code: GitAuthorityErrorCode,
    pub path: Option<PathBuf>,
    pub detail: String,
}

impl GitAuthorityError {
    pub(crate) fn new(code: GitAuthorityErrorCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            path: None,
            detail: detail.into(),
        }
    }

    pub(crate) fn at_path(
        code: GitAuthorityErrorCode,
        path: impl Into<PathBuf>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            code,
            path: Some(path.into()),
            detail: detail.into(),
        }
    }

    pub(crate) fn io(path: impl Into<PathBuf>, error: std::io::Error) -> Self {
        Self::at_path(GitAuthorityErrorCode::Io, path, error.to_string())
    }
}

fn display_path(path: Option<&PathBuf>) -> String {
    path.map_or_else(String::new, |path| format!(" at {}", path.display()))
}
