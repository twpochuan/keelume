//! Controlled-save facts and named effects. Governance admission belongs to
//! Attempt; this boundary does not grant ordinary workspace write authority.

mod batch;
mod durability;
pub mod effects;
pub mod error;
mod hash;
pub mod index;
pub mod objects;
pub mod originals;
mod ref_session;
pub mod repository;
pub mod transaction;
mod tree;
