//! Crash-consistent repository-local storage for Keelume declarations and events.
//!
//! The store never discovers a repository root. Callers provide a [`StoreRoot`],
//! and canonical mutations use the root-bound [`lock::WriterLease`] returned by
//! [`Store::initialize`] or [`Store::acquire_writer`]. Named text publication uses
//! an Engine effect and a retained [`lock::CanonicalRootGuard`].
//!
//! ```
//! use keelume_store::{Store, StoreRoot, artifact::ArtifactDraft};
//! use keelume_model::{
//!     DeclaredRef, GenerationId, ModelSchemaVersion, NG_PROTOCOL, Project, ProjectId,
//!     Sha256Digest, ValidatedText, artifact::ProjectInitBinding,
//!     canonical::CanonicalJson, declaration::DeclarationPayload,
//! };
//!
//! let project = tempfile::tempdir()?;
//! let root = StoreRoot::new(project.path().canonicalize()?);
//! // Low-level fixture values; production supplies the Engine-prepared Project.
//! let initial_project = ArtifactDraft {
//!     protocol: NG_PROTOCOL.to_owned(),
//!     generation_id: GenerationId::new(format!("sha256:{}", "0".repeat(64)))?,
//!     work_package_candidate_publication: None,
//!     plan_candidate_publication: None,
//!     project_init: Some(ProjectInitBinding {
//!         operation_id: Sha256Digest::new(format!("sha256:{}", "1".repeat(64)))?,
//!         actor_reference: DeclaredRef::new("example/author")?,
//!         provenance: vec![],
//!     }),
//!     payload: DeclarationPayload::Project(Project {
//!         schema_version: ModelSchemaVersion::V1,
//!         id: ProjectId::new("EXAMPLE")?,
//!         name: ValidatedText::new("Example")?,
//!     }),
//!     semantic_json: CanonicalJson::new(b"{}".to_vec())?,
//!     markdown_body: "# Example\n".to_owned(),
//! };
//! let (store, mut lease) = Store::initialize(root.clone(), initial_project)?;
//! let initial = store.inspect()?;
//! store.rebuild_cache(&mut lease, &initial.authority)?;
//! drop(lease);
//!
//! let reopened = Store::open(root)?;
//! assert_eq!(reopened.inspect()?.authority, initial.authority);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

pub mod artifact;
pub mod checkpoint;
pub mod content;
pub mod current_state;
pub mod error;
pub mod fsops;
pub mod history_index;
pub mod ledger;
pub mod lock;
pub mod read;
pub mod recovery;
pub mod replay;
pub(crate) mod retention;
pub mod text_publication;

mod bootstrap;
mod digest;
mod event_codec;
mod identity;
mod opening;
mod replay_candidate;
mod store;

pub use error::{StoreError, StoreErrorCode};
pub use identity::{
    ManagedRootObservationV1, ManagedRootStateV1, observe_managed_root, read_preferences,
};
pub use store::{Store, StoreRoot};

mod segments;
