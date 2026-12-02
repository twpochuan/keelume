//! Bounded execution context and the execution-domain action preflight.
//!
//! Authority-bearing capsule fields are deliberately read-only outside this
//! module. Callers receive typed values and may inspect them through getters,
//! but cannot construct or deserialize a capsule that the command predicate
//! will accept.
//!
//! ```compile_fail
//! let _ = keelume_engine::ExecutionCapsuleV1 {
//!     schema_version: panic!(),
//!     project_id: panic!(),
//!     actor_context: panic!(),
//!     active_root: panic!(),
//!     plan_ref: panic!(),
//!     plan_semantic_digest: panic!(),
//!     plan_claim_root: None,
//!     work_package_spec_ref: panic!(),
//!     work_package_spec_semantic_digest: panic!(),
//!     work_package_claim_root: None,
//!     sections: panic!(),
//!     attempt_context: panic!(),
//!     freshness: panic!(),
//!     allowed_actions: panic!(),
//!     capsule_digest: panic!(),
//! };
//! ```
//! ```compile_fail
//! let _: keelume_engine::ExecutionCapsuleV1 = serde_json::from_str("{}").unwrap();
//! ```

pub mod current;
mod error;
mod generation;
mod model;
mod policy;
mod roots;
mod wire;

pub use crate::attempt::ExecutionCommandIntentV1;
pub use error::{CapsuleErrorCodeV1, CapsuleErrorV1, ExecutionObjectKeyV1};
pub use keelume_model::workspace::CapsuleWorkspaceFactsV1;
pub use model::{
    AttemptContextV1, CapsuleFreshnessV1, CapsuleSectionKeyV1, CapsuleSectionV1,
    CapsuleSectionValueV1, CapsuleSectionsV1, CapsuleWorksetPolicyV1, ExecutionActorContextV1,
    ExecutionCapsuleV1, ExecutionRoleV1, PendingStartCapsuleV1, SectionQueryV1,
};
pub use policy::CapsuleService;

#[cfg(test)]
mod tests;
