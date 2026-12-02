//! Planning use-case acquisition; domain rules remain in Engine.
pub mod api;
pub(crate) mod service;

#[cfg(test)]
#[path = "planning/tests/planning_engine_contract.rs"]
mod planning_engine_contract;
#[cfg(test)]
#[path = "planning/tests/planning_lifecycle_contract.rs"]
mod planning_lifecycle_contract;
#[cfg(test)]
#[path = "planning/tests/planning_state_contract.rs"]
mod planning_state_contract;
#[cfg(test)]
#[path = "planning/tests/planning_store_contract.rs"]
mod planning_store_contract;
#[cfg(test)]
#[path = "planning/tests/planning_workspace_contract.rs"]
mod planning_workspace_contract;
