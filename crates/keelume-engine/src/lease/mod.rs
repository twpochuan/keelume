//! Revocable execution-context publication and bounded write leases.
//!
//! Context and lease authority is sealed: external callers may inspect or
//! strictly reload published values, but cannot construct or mutate them.
//!
//! ```compile_fail
//! let _ = keelume_engine::HookContextReceiptV1 {
//!     schema_version: panic!(),
//!     project_id: panic!(),
//!     generation: 1,
//!     state: panic!(),
//!     attempt_id: None,
//!     active_root: None,
//!     attempt_state_root: None,
//!     attempt_record_root: None,
//!     action_context_digest: None,
//!     receipt_root: panic!(),
//! };
//! ```
//! ```compile_fail
//! let _: keelume_engine::HookContextReceiptV1 = serde_json::from_str("{}").unwrap();
//! ```

mod context;
pub mod draft;
mod guard;
mod model;
mod policy;
mod roots;
mod wire;

pub use context::{ContextPublicationTransitionV1, HookContextReceiptV1, HookContextStateV1};
pub use guard::{HookDecisionStatsV1, HookDecisionV1, HookGuard, HookPathRequestV1};
pub use model::ExecutionLeaseV1;
pub use policy::{
    LeaseService, RuntimeAttemptLeaseFactsV1, RuntimeContextFactsV1, RuntimeGenerationFactsV1,
};

#[cfg(test)]
#[path = "tests/pure_guard_contract.rs"]
mod pure_guard_contract;
