//! Finding application I/O orchestration.
pub mod api;

#[cfg(test)]
#[path = "finding/tests/finding_draft_vector_contract.rs"]
mod finding_draft_vector_contract;

#[cfg(test)]
#[path = "finding/tests/finding_resolution_contract.rs"]
mod finding_resolution_contract;
