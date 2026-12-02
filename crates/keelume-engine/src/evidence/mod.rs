mod capture;
mod compiler;
mod error;
mod input_facts;
pub mod live;
pub mod live_policy;
pub mod live_run;
pub mod live_wire;
mod model;
mod policy;
mod query_core;
mod replay;
mod roots;
mod wire;

pub use capture::EvidenceCaptureObservationsV1;
pub use compiler::{EvidenceCompiler, PreparedEvidenceRecordV1};
pub use error::{EvidenceErrorCodeV1, EvidenceErrorObjectV1, EvidenceErrorV1};
pub use model::*;
pub use query_core::{
    EvidenceQueryBasisV1, EvidenceQueryObservationsV1, EvidenceRecordSetV1,
    EvidenceWorkPackageFactsV1,
};
pub use replay::{
    EvidenceCheckpointBasis, EvidenceCurrentRestore, EvidenceCurrentUpdate, EvidenceCurrentV1,
    EvidenceDependencyBasisV1, EvidenceDependencyObservation, EvidenceEventCoordinate,
    EvidenceHistoryBasisV1, EvidenceLedgerV1, EvidenceReplayV1, EvidenceSourceCut,
    EvidenceSummaryInput,
};

pub(crate) fn checked_inc(value: u64) -> Result<u64, EvidenceErrorV1> {
    checked_add(value, 1)
}

pub(crate) fn checked_add(value: u64, increment: u64) -> Result<u64, EvidenceErrorV1> {
    value
        .checked_add(increment)
        .ok_or_else(EvidenceErrorV1::stats_overflow)
}
