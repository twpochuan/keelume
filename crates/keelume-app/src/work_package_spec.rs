//! WorkPackageSpec application I/O orchestration.
pub mod api;
pub(crate) mod assessment;
pub mod live;
#[cfg(all(test, not(debug_assertions)))]
pub(crate) mod service;

#[cfg(test)]
#[path = "work_package_spec/tests/live_candidate_contract.rs"]
pub(crate) mod live_candidate_contract;
