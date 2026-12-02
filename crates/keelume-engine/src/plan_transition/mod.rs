//! Effective Plan-transition readiness derived from one durable authority snapshot.
//!
//! Published values are read-only observations, never mutation authority.
//!
//! ```compile_fail
//! # fn mutate(mut value: keelume_engine::plan_transition::PlanTransitionCurrentV1) {
//! value.rows.clear();
//! # }
//! ```
//! ```compile_fail
//! let _: keelume_engine::plan_transition::PlanTransitionCurrentV1 = serde_json::from_str("{}").unwrap();
//! ```
//!
//! ```compile_fail
//! let _ = keelume_engine::SelectionOccurrenceV1 { sequence: 1, ..panic!() };
//! ```
//! ```compile_fail
//! let _ = keelume_engine::EffectiveWorkPackageSpecProofV1 { work_package_id: panic!(), ..panic!() };
//! ```
//! ```compile_fail
//! # fn mutate(mut value: keelume_engine::EffectiveAcceptedCapabilityV1) {
//! value.effective_accepted_root = panic!();
//! # }
//! ```
//! ```compile_fail
//! let _: keelume_engine::EffectiveAcceptedCapabilityV1 = serde_json::from_str("{}").unwrap();
//! ```
//! ```compile_fail
//! let _ = keelume_engine::PlanTransitionFoldV1 { selection_sequence: 1, ..panic!() };
//! ```
//! ```compile_fail
//! # fn mutate(mut value: keelume_engine::EffectiveWorkPackageRowV1) {
//! value.start_eligible = true;
//! # }
//! ```
//! ```compile_fail
//! let _: keelume_engine::PlanTransitionProjectionV1 = serde_json::from_str("{}").unwrap();
//! ```
//! ```compile_fail
//! let _ = keelume_engine::PlanTransitionPendingStartV1 { pending: panic!(), ..panic!() };
//! ```
//! ```compile_fail
//! # fn mutate(mut value: keelume_engine::PlanTransitionPendingDecisionReceiptV1) {
//! value.decision_receipt_root = panic!();
//! # }
//! ```
//! ```compile_fail
//! let _: keelume_engine::PlanTransitionPendingDecisionReceiptV1 =
//!     serde_json::from_str("{}").unwrap();
//! ```
//! ```compile_fail
//! # fn rejected(
//! #   replay: keelume_engine::attempt::replay::AttemptReplayV1<'_>,
//! #   receipt: keelume_engine::PlanTransitionPendingDecisionReceiptV1,
//! # ) {
//! replay.open_command(receipt);
//! # }
//! ```
//! ```compile_fail
//! # fn rejected(
//! #   capsule: &keelume_engine::ExecutionCapsuleV1,
//! #   quote: &keelume_engine::AttemptStartQuoteV1,
//! #   receipt: keelume_engine::PlanTransitionPendingDecisionReceiptV1,
//! # ) {
//! keelume_engine::CapsuleService::authorize_pending_start(capsule, &receipt);
//! keelume_engine::CapsuleService::authorize_pending_start(&receipt, quote);
//! # }
//! ```
//! ```compile_fail
//! # fn rejected(
//! #   action: keelume_model::AllowedAction,
//! #   intent: &keelume_engine::ExecutionCommandIntentV1,
//! #   receipt: &keelume_engine::PlanTransitionPendingDecisionReceiptV1,
//! # ) {
//! keelume_engine::FindingGate::authorize_attempt_command(action, intent, receipt);
//! # }
//! ```
//! ```compile_fail
//! # fn rejected(
//! #   evaluation: &keelume_engine::plan_transition::evaluation::PlanTransitionEvaluationV1,
//! #   actor: keelume_model::ActorRef,
//! #   attempt_id: keelume_model::AttemptId,
//! #   workspace: &keelume_engine::capsule::CapsuleWorkspaceFactsV1,
//! #   receipt: keelume_engine::PlanTransitionPendingDecisionReceiptV1,
//! # ) {
//! evaluation.authorize_attempt_action(
//!     actor, attempt_id, receipt, workspace,
//! );
//! # }
//! ```

mod error;
pub mod evaluation;
mod model;
mod policy;
mod roots;

pub use error::{PlanTransitionErrorCodeV1, PlanTransitionErrorV1, PlanTransitionObjectKeyV1};
pub use model::{
    EffectiveAcceptedCapabilityV1, EffectiveProofModeV1, EffectiveWorkPackageRowV1,
    EffectiveWorkPackageSpecProofV1, PlanTransitionCurrentV1, PlanTransitionFoldV1,
    PlanTransitionPendingDecisionReceiptV1, PlanTransitionPendingStartV1,
    PlanTransitionProjectionV1, PlanTransitionStatsV1, SelectionHistoryV1, SelectionOccurrenceV1,
};
pub use policy::PlanTransitionService;

#[cfg(test)]
mod tests;
