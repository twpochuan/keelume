//! Deterministic release aggregation and durable reconciliation authority.
//!
//! The public inputs are constructible and strictly deserializable. Published
//! matrix, state, and receipt values are service-sealed read-only authority.
//!
//! ```compile_fail
//! # fn mutate(value: &mut keelume_engine::ReleaseSnapshotV1) {
//! value.snapshot_root = panic!();
//! # }
//! ```
//! ```compile_fail
//! let _: keelume_engine::ReleaseRecordV1 = serde_json::from_str("{}").unwrap();
//! ```
//! ```compile_fail
//! # fn mutate(mut value: keelume_engine::ReleaseCapabilityRowV1) {
//! value.release_eligible = true;
//! # }
//! ```
//! ```compile_fail
//! let _: keelume_engine::ReleaseReconcileReceiptV1 = serde_json::from_str("{}").unwrap();
//! ```
//!
//! These external guards replace the vector test's manual rustc/rlib search.
//! Each protected type is checked independently with Cargo's actual dependencies.
//! ```compile_fail
//! # fn mutate(value: &mut keelume_engine::ReleaseSourceProofV1) {
//! value.source_root = panic!();
//! # }
//! ```
//! ```compile_fail
//! # fn mutate(value: &mut keelume_engine::ReleaseRecordV1) {
//! value.record_root = panic!();
//! # }
//! ```
//! ```compile_fail
//! # fn mutate(value: &mut keelume_engine::ReleaseStateV1) {
//! value.state_root = panic!();
//! # }
//! ```
//! ```compile_fail
//! # fn mutate(value: &mut keelume_engine::ReleaseHistoryV1) {
//! value.history_root = panic!();
//! # }
//! ```
//! ```compile_fail
//! # fn mutate(value: &mut keelume_engine::ReleaseCurrentV1) {
//! value.current_root = panic!();
//! # }
//! ```
//! ```compile_fail
//! # fn mutate(value: &mut keelume_engine::ReleaseReconcileReceiptV1) {
//! value.record_root = panic!();
//! # }
//! ```
//! ```compile_fail
//! let _: keelume_engine::ReleaseSnapshotV1 = serde_json::from_str("{}").unwrap();
//! ```
//! ```compile_fail
//! let _: keelume_engine::ReleaseSourceProofV1 = serde_json::from_str("{}").unwrap();
//! ```
//! ```compile_fail
//! let _: keelume_engine::ReleaseStateV1 = serde_json::from_str("{}").unwrap();
//! ```
//! ```compile_fail
//! let _: keelume_engine::ReleaseHistoryV1 = serde_json::from_str("{}").unwrap();
//! ```
//! ```compile_fail
//! let _: keelume_engine::ReleaseCurrentV1 = serde_json::from_str("{}").unwrap();
//! ```
//! ```compile_fail
//! # fn mutate(mut value: keelume_engine::release::ReleaseSnapshotContextV1) {
//! value.implementer_sessions = Default::default();
//! # }
//! ```
//! ```compile_fail
//! # fn mutate(mut value: keelume_engine::release::ReleaseSnapshotContextV1) {
//! value.pass_reviewer_sessions = Default::default();
//! # }
//! ```
//! ```compile_fail
//! let _: keelume_engine::release::PreparedReleaseEventV1 = serde_json::from_str("{}").unwrap();
//! ```

mod error;
pub mod live;
mod live_retirement;
mod live_wire;
mod model;
mod mutation;
mod policy;
mod replay;
mod roots;
mod snapshot;
mod wire;

pub use error::{ReleaseErrorCodeV1, ReleaseErrorObjectV1, ReleaseErrorV1};
pub use model::*;
pub use mutation::PreparedReleaseEventV1;
pub use replay::{
    ReleaseCurrentBasisV1, ReleaseHistoryBasisV1, ReleaseRecordSummaryV1, ReleaseReplayV1,
    ReleaseSourceCut, ReleaseSummaryInput,
};
pub use snapshot::{
    PreparedCurrentReleaseSnapshotV1, PreparedReleaseSnapshotV1, ReleaseEffectiveReadV1,
    ReleaseSnapshotContextV1, ReleaseSnapshotPreparationV1,
};
