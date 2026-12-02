//! Root-bound handle and writer-capability validation.

use std::path::{Path, PathBuf};

use keelume_model::{GenerationId, NG_PROTOCOL, artifact::PublishedArtifact};

use crate::{
    error::{StoreError, StoreErrorCode},
    fsops::{FileOps, IoScope},
    identity::{RootLockIdentity, path_identity},
    lock::WriterLease,
    replay_candidate::ReplayCandidate,
};

/// Explicit caller-provided project root. The authority lives at `<root>/.cpb`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoreRoot(PathBuf);

impl StoreRoot {
    pub fn new(root: PathBuf) -> Self {
        Self(root)
    }

    pub fn as_path(&self) -> &Path {
        &self.0
    }

    pub fn authority_path(&self) -> PathBuf {
        self.0.join(".keelume")
    }
}

/// Root-bound durable store. Business policy remains outside this crate.
pub struct Store {
    pub(crate) root: StoreRoot,
    pub(crate) identity: RootLockIdentity,
    pub(crate) store_id: u64,
    pub(crate) ops: Box<dyn FileOps>,
    pub(crate) io_scope: IoScope,
    pub(crate) replay_candidate: Option<ReplayCandidate>,
    pub(crate) project: PublishedArtifact,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Store")
            .field("root", &self.root)
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

impl Store {
    pub fn root(&self) -> &StoreRoot {
        &self.root
    }

    pub fn identity(&self) -> RootLockIdentity {
        self.identity
    }

    pub fn generation_id(&self) -> &GenerationId {
        &self.project.reference.generation_id
    }

    pub fn project_artifact(&self) -> &PublishedArtifact {
        &self.project
    }

    pub(crate) fn validate_generation(
        &self,
        protocol: &str,
        generation_id: &GenerationId,
    ) -> Result<(), StoreError> {
        if protocol != NG_PROTOCOL || generation_id != self.generation_id() {
            return Err(StoreError::new(
                StoreErrorCode::InvalidEvent,
                "envelope does not match this Store governance generation",
            ));
        }
        Ok(())
    }

    /// Compare the complete originally decoded Project, not merely its generation.
    /// This is a read-only check; callers decide whether an owner permits mutation.
    pub(crate) fn validate_project_binding(&self) -> Result<(), StoreError> {
        let authority = self.root.authority_path();
        if path_identity(&authority)? != self.identity {
            return Err(StoreError::new(
                StoreErrorCode::ReadSourceChanged,
                "bound authority directory identity changed",
            ));
        }
        crate::identity::validate_authority_layout(&authority)?;
        let project_path = authority.join("project.md");
        if crate::digest::sha256(&self.ops.read(&self.io_scope, &project_path)?)
            != self.project.reference.raw_digest
        {
            return Err(StoreError::at_path(
                StoreErrorCode::ReadSourceChanged,
                project_path,
                "complete Project binding changed after Store acquisition",
            ));
        }
        Ok(())
    }

    pub(crate) fn validate_writer_lease(&self, lease: &WriterLease) -> Result<(), StoreError> {
        self.validate_writer_root(lease)?;
        if lease.project != self.project.reference {
            return Err(StoreError::new(
                StoreErrorCode::WriterLeaseMismatch,
                "writer lease is bound to another complete Project artifact",
            ));
        }
        self.validate_project_binding()
    }

    // Only new-root bootstrap may use this before project.md exists.
    pub(crate) fn validate_writer_root(&self, lease: &WriterLease) -> Result<(), StoreError> {
        let current = path_identity(&self.root.authority_path()).map_err(|_| {
            StoreError::new(
                StoreErrorCode::WriterLeaseMismatch,
                "authority path identity is no longer available",
            )
        })?;
        let locked = crate::identity::file_identity(&lease.directory).map_err(|_| {
            StoreError::new(
                StoreErrorCode::WriterLeaseMismatch,
                "locked descriptor identity is no longer available",
            )
        })?;
        if lease.store_id != self.store_id
            || lease.identity != self.identity
            || locked != self.identity
            || current != self.identity
        {
            return Err(StoreError::new(
                StoreErrorCode::WriterLeaseMismatch,
                "writer lease is not bound to this current Store root",
            ));
        }
        Ok(())
    }
}
