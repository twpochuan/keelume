#![allow(dead_code)]

use keelume_engine::{CoverageInputV1, CoverageObligationKeyV1};
use keelume_model::DeclarationState;

#[path = "data.rs"]
pub mod data;

pub fn input(state: DeclarationState) -> CoverageInputV1 {
    CoverageInputV1 {
        project: data::project(),
        candidate: data::corpus(state),
    }
}

pub fn keys(proof: &keelume_engine::CoverageProofV1) -> Vec<CoverageObligationKeyV1> {
    proof
        .obligations
        .iter()
        .map(|obligation| obligation.key.clone())
        .collect()
}
