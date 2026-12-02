//! Durable Attempt lifecycle and immutable fixed-diff authority.
//!
//! Authority-bearing records are read-only outside this module.
//!
//! ```compile_fail
//! let _ = keelume_engine::AttemptCapsuleAuthorizationV1 {
//!     start_quote_root: panic!(),
//!     capsule_digest: panic!(),
//!     authorization_root: panic!(),
//! };
//! ```
//! ```compile_fail
//! let _: keelume_engine::AttemptCapsuleAuthorizationV1 = serde_json::from_str("{}").unwrap();
//! ```
//! ```compile_fail
//! # fn inject_paths(mut readiness: keelume_engine::WorkPackageSpecReadinessV1) {
//! readiness.allowed_paths.clear();
//! # }
//! ```
//! ```compile_fail
//! # fn mutate(mut record: keelume_engine::AttemptRecordV1) {
//! record.record_root = panic!();
//! # }
//! ```
//! ```compile_fail
//! let _: keelume_engine::AttemptRecordV1 = serde_json::from_str("{}").unwrap();
//! ```
//! ```compile_fail
//! # fn mutate(mut fixed: keelume_engine::FixedDiffV1) {
//! fixed.root = panic!();
//! # }
//! ```
//! ```compile_fail
//! # fn mutate(mut checkpoint: keelume_engine::AttemptCheckpointReceiptV1) {
//! checkpoint.root = panic!();
//! # }
//! ```
//! ```compile_fail
//! let _: keelume_engine::AttemptCheckpointReceiptV1 = serde_json::from_str("{}").unwrap();
//! ```
//! ```compile_fail
//! let _: keelume_engine::AttemptReadinessV1 = serde_json::from_str("{}").unwrap();
//! ```
//! ```compile_fail
//! # fn mutate(mut readiness: keelume_engine::AttemptReadinessV1) {
//! readiness.readiness_root = panic!();
//! # }
//! ```
//! ```compile_fail
//! let _: keelume_engine::FixedDiffV1 = serde_json::from_str("{}").unwrap();
//! ```
//!
//! Local completions are not alternative public authority producers.
//! ```compile_fail
//! # fn bypass(
//! #     command: keelume_engine::attempt::command::PreparedAttemptCommandV1,
//! #     facts: &keelume_engine::attempt::workspace::AttemptActionFactsV1,
//! # ) {
//! command.prepare_workspace_action(facts);
//! # }
//! ```
//! ```compile_fail
//! # fn bypass(command: keelume_engine::attempt::command::PreparedAttemptCommandV1) {
//! command.prepare_start_event(panic!());
//! # }
//! ```

pub mod command;
mod error;
pub mod live;
mod live_wire;
mod model;
pub mod path_policy;
mod reducer;
pub mod replay;
mod roots;
pub mod start;
mod wire;
pub mod workspace;

pub use error::{AttemptErrorCodeV1, AttemptErrorV1, AttemptObjectKeyV1};
pub use model::*;
pub use replay::{AttemptAcceptedFact, AttemptSnapshot};
#[allow(unused_imports, reason = "crate-private CPBN-010 producer seam")]
pub(crate) use start::authorize_capsule_for_quote;
pub(crate) use start::{PreparedStartQuote, prepare_effective_start_quote};

#[cfg(test)]
#[path = "tests/pure_contract.rs"]
mod pure_contract;
#[cfg(test)]
mod tests;
