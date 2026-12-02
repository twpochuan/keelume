//! Git, worktree, and repository-path observations for Keelume.
//!
//! Workspace callers supply both roots and the expected base commit. Canonical
//! recovery callers acquire only explicit local canonical-directory facts. Installation
//! callers observe physical roots independently of Project, Attempt and HEAD. Discovery
//! never searches parent directories, mutates Git, or grants a capability that
//! remains valid after the returned check.

mod authority;
// Keep the standalone method witnesses in candidate_save.rs separate from the
// production provider. They require their own explicit diagnostic runner.
#[path = "candidate_save/provider.rs"]
pub mod candidate_save;
pub mod error;
mod git;
mod identity;
mod inventory;
mod path;
mod transport;

pub use authority::{
    CanonicalAuthority, DurableDirectoryBinding, DurableRootBinding, PhysicalRoots, ProjectLocator,
    RepositoryIdentity, RevalidationMode, WorkspaceAuthority, WorkspaceRequest,
};
pub use error::{GitAuthorityError, GitAuthorityErrorCode};
pub use inventory::{
    GitContentObservations, GitFileObject, GitFixedCandidateRead, GitObjectReadStats,
    GitPathVersions, PathUniverse,
};
pub use path::{
    MaterialGitReadObservationV1, ReservedNameCaseObservationV1, WorkspaceGitReadObservationV1,
    observe_keelume_namespace_case, observe_reserved_name_case,
};
