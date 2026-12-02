//! Durable WorkPackageSpec revision, review, and readiness authority.
//!
//! Authority-bearing outputs are deliberately opaque. Adapters may inspect
//! them through read-only getters, but only this module can construct them.
//!
//! State and record authority cannot be assembled or mutated externally.
//! ```compile_fail
//! let _ = keelume_engine::WorkPackageSpecRevisionRecordV1 { plan_ref: panic!() };
//! ```
//! ```compile_fail
//! # fn alter(mut state: keelume_engine::WorkPackageSpecStateV1) {
//! state.state_root = panic!();
//! # }
//! ```
//! ```compile_fail
//! let _: keelume_engine::WorkPackageSpecStateV1 = serde_json::from_str("{}").unwrap();
//! ```
//!
//! Persisted review authority is likewise construction-closed.
//! ```compile_fail
//! let _ = keelume_engine::WorkPackageSpecReviewResultV1 { result_root: panic!() };
//! ```
//! ```compile_fail
//! # fn alter(mut finding: keelume_engine::WorkPackageReviewFindingV1) {
//! finding.finding_root = panic!();
//! # }
//! ```
//! ```compile_fail
//! let _: keelume_engine::WorkPackageSpecReviewEvaluationV1 = serde_json::from_str("{}").unwrap();
//! ```
//!
//! Approval capabilities are not part of the public facade, and readiness is
//! read-only and cannot be deserialized into authority.
//! ```compile_fail
//! let _: keelume_engine::WorkPackageSpecApprovalAuthorizationV1 = panic!();
//! ```
//! ```compile_fail
//! # fn alter(mut readiness: keelume_engine::WorkPackageSpecReadinessV1) {
//! readiness.readiness_root = panic!();
//! # }
//! ```
//! ```compile_fail
//! let _: keelume_engine::WorkPackageSpecReadinessV1 = serde_json::from_str("{}").unwrap();
//! ```

mod compiler;
mod context;
mod correction;
mod error;
mod frontier;
mod gate;
mod indexed_review;
pub mod live;
mod live_applicability;
mod live_basis;
mod live_codec;
mod live_current_facts;
mod live_decision;
mod live_evolution;
mod live_plan_comparison;
mod live_plan_facts;
mod live_policy;
mod live_rebase;
mod live_replay;
mod live_review;
mod live_review_wire;
mod live_satisfaction;
mod live_wire;
mod model;
mod mutation;
mod quote;
mod replay;
mod retry;
mod roots;
mod snapshot;
pub(crate) use snapshot::WorkPackageSpecRevisionMetadataV1;
mod state;
mod wire;

pub use compiler::WorkPackageSpecCompiler;
pub use context::WorkPackageSpecPlanContextV1;
pub(crate) use context::approved_plan_provenance_root;
pub use error::{WorkPackageSpecErrorCodeV1, WorkPackageSpecErrorV1, WorkPackageSpecObjectKeyV1};
pub use frontier::{
    WorkPackageSpecCurrentFrontierProjectionV1, WorkPackageSpecFrontierProjectionV1,
};
pub use gate::WorkPackageSpecGate;
pub use indexed_review::{WorkPackageSpecIndexedFindingV1, WorkPackageSpecIndexedReviewV1};
pub use model::*;
pub use mutation::{
    PreparedWorkPackageSpecEventV1, PreparedWorkPackageSpecMutationV1,
    WorkPackageSpecMutationFactsV1, WorkPackageSpecMutationV1,
};
pub use quote::{WorkPackageSpecQuoteFactsV1, WorkPackageSpecQuoteV1};
pub use replay::{
    ReplayedWorkPackageSpecEventV1, WorkPackageSpecCurrentReadBasisV1,
    WorkPackageSpecCurrentRestoreV1, WorkPackageSpecEventCoordinateV1,
    WorkPackageSpecHistoryBasisV1, WorkPackageSpecPublicationBeforeV1,
    WorkPackageSpecPublicationSuccessorV1, WorkPackageSpecReadinessObservationV1,
    WorkPackageSpecReplayEventFactsV1, WorkPackageSpecReplayV1, WorkPackageSpecReviewPublicationV1,
    WorkPackageSpecReviewReadV1, WorkPackageSpecRootSummariesV1, WorkPackageSpecRootSummaryV1,
    WorkPackageSpecSourceCutV1,
};
pub use snapshot::{
    WorkPackageSpecApprovalFact, WorkPackageSpecApprovalHistoryV1,
    WorkPackageSpecApprovalProjectionV1, WorkPackageSpecCurrentApprovalProjectionV1,
    WorkPackageSpecCurrentSemanticProjectionV1, WorkPackageSpecSemanticRevisionV1,
    WorkPackageSpecSemanticRevisionsV1, WorkPackageSpecSemanticWitnessProjectionV1,
    WorkPackageSpecSemanticWitnessSnapshot, WorkPackageSpecSnapshot,
};

#[cfg(test)]
#[path = "tests/pure_support.rs"]
pub(crate) mod pure_test_support;
#[cfg(test)]
mod tests;
