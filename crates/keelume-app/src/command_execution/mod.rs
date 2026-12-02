//! Legacy V1 request shapes and test-only historical seal vectors.

mod error;
mod model;
#[cfg(test)]
mod service;

#[cfg(test)]
pub use crate::review::input::{
    PlanIndexedFindingIntentV1, PlanPacketDispositionIntentV1, ReviewBasisIntentV1,
};
#[cfg(test)]
pub use error::{
    CommandExecutionFacadeErrorCodeV1, CommandExecutionFacadeErrorV1, CommandExecutionObjectKeyV1,
};
pub use model::{CanonicalCommandIntentV1, CanonicalCommandRouteV1};
#[cfg(test)]
pub use model::{
    CommandExecutionEnvelopeV1, PlanHumanApprovalIntentV1, WorkPackageReviewFindingIntentV1,
};
#[cfg(test)]
pub use service::CommandExecutionService;

#[cfg(test)]
mod tests;
