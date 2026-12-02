//! Capsule acquisition, distinct from Engine capsule policy.
#[cfg(all(test, not(debug_assertions)))]
pub(crate) mod service;

#[cfg(test)]
#[path = "capsule/tests/capsule_overflow_contract.rs"]
mod capsule_overflow_contract;
