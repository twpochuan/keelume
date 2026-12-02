//! Durable delivery Finding classification and exact-Plan eligibility.
//!
//! Authority-bearing records and quotes are constructed only by this module.
//!
//! External callers cannot construct durable Finding results or mutation authority.
//!
//! ```compile_fail
//! use keelume_engine::FindingRecordV1;
//!
//! let _forged = FindingRecordV1 {
//!     schema_version: 1,
//!     ..panic!("external Finding records are sealed")
//! };
//! ```
//!
//! ```compile_fail
//! use keelume_engine::FindingMutationQuoteV1;
//!
//! let _forged = FindingMutationQuoteV1 {
//!     schema_version: 1,
//!     ..panic!("external mutation quotes are sealed")
//! };
//! ```
//!
//! ```compile_fail
//! use keelume_engine::FindingGateV1;
//!
//! let _forged = FindingGateV1 {
//!     schema_version: 1,
//!     ..panic!("external Finding gates are sealed")
//! };
//! ```

mod compiler;
mod error;
pub mod live;
mod model;
mod mutation;
mod operation;
mod policy;
mod query;
mod read_selection;
mod reducer;
mod replay;
mod roots;
mod wire;

pub use compiler::{FindingCompiler, FindingQuoteObservationsV1};
pub use error::{FindingErrorCodeV1, FindingErrorV1, FindingObjectKeyV1};
pub use model::*;
pub use mutation::PreparedFindingMutationV1;
pub use operation::{
    FindingOperationPresenceV1, FindingRecordedIdentityV1, FindingRecordedOperationV1,
};
pub use policy::FindingGate;
pub use read_selection::FindingBasisReadV1;
pub use replay::{
    FindingCheckpointBasis, FindingCurrentRestore, FindingCurrentUpdate, FindingCurrentV1,
    FindingEventCoordinate, FindingHistoricalBasis, FindingHistoryBasis, FindingHistoryDescriptor,
    FindingHistoryRestore, FindingRecordWriteBasis, FindingReplayV1, FindingSourceCut,
    FindingSummaryInput, FindingSummaryRef,
};

#[cfg(test)]
mod tests;
