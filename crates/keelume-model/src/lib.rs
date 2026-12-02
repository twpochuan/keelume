//! Typed, validated domain values shared by every Keelume component.
//!
//! Values in this crate are constructed through validating primitives or through
//! each record's `from_json_v1` entry point. Public domain records deliberately do
//! not implement `serde::Deserialize`, so wire input cannot bypass validation.
//!
//! ```
//! use keelume_model::{ModelSchemaVersion, ModelValue, Project, ProjectId, ValidatedText};
//!
//! let project = Project {
//!     schema_version: ModelSchemaVersion::V1,
//!     id: ProjectId::new("CPBN")?,
//!     name: ValidatedText::new("Keelume")?,
//! };
//! assert_eq!(
//!     project.to_canonical_json_v1()?,
//!     br#"{"id":"CPBN","name":"Keelume","schema_version":1}"#,
//! );
//! # Ok::<(), keelume_model::ModelError>(())
//! ```
//!
//! Public records cannot use raw Serde deserialization to bypass validation:
//!
//! ```compile_fail
//! let _: keelume_model::Project = serde_json::from_str(
//!     r#"{"schema_version":1,"id":"invalid/id","name":"Keelume"}"#,
//! )?;
//! # Ok::<(), serde_json::Error>(())
//! ```
//!
//! Domain-specific IDs are not interchangeable:
//!
//! ```compile_fail
//! let _: keelume_model::WorkPackageId = keelume_model::ProjectId::new("CPBN").unwrap();
//! ```

/// The sole supported live protocol. Model schema versions remain encoding versions.
pub const NG_PROTOCOL: &str = "keelume/1";

pub mod artifact;
pub mod candidate_save;
pub mod canonical;
pub mod current;
pub mod declaration;
mod domain;
mod error;
pub mod event;
mod lifecycle;
pub mod materials;
pub mod path;
mod primitives;
pub mod work_package_contract;
pub mod workspace;

pub use canonical::{ModelValue, canonicalize_json_value_v1};
pub use domain::*;
pub use error::{ErrorCode, JsonPointer, ModelError};
pub use lifecycle::{
    validate_attempt_transition, validate_declaration_transition, validate_finding_transition,
};
pub use primitives::*;
pub use work_package_contract::*;
