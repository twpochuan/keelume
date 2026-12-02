//! Review origin acquisition and publication orchestration.
pub(crate) mod input;
pub(crate) mod service;

#[cfg(test)]
#[path = "review/tests/review_contract.rs"]
mod review_contract;
#[cfg(test)]
#[path = "review/tests/review_publication_contract.rs"]
mod review_publication_contract;
