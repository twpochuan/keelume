//! The public comparison and evidence reports. Only declared identifiers are public.

use crate::records::{CaseId, Format, Outcome};
use serde::Serialize;

#[derive(Serialize)]
pub struct Comparison {
    pub base_sha: String,
    pub head_sha: String,
    pub base_configured: bool,
    pub head_configured: bool,
    pub project_id: Option<String>,
}

/// A named case or an explicit whole check (case = null), qualified by its commitment and intent.
#[derive(Clone, Debug, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Requirement {
    pub id: String,
    pub check_id: String,
    pub format: Format,
    pub case: Option<CaseId>,
}

#[derive(Serialize)]
pub struct Impact {
    pub needs_review: bool,
    pub added_invariants: Vec<String>,
    pub removed_invariants: Vec<String>,
    pub changed_statements: Vec<String>,
    pub added: Vec<Requirement>,
    pub removed: Vec<Requirement>,
}

#[derive(Serialize)]
pub struct ComparisonReport {
    pub schema_version: u8,
    pub comparison: Comparison,
    pub impact: Impact,
}

/// The derived order puts the worst evidence first when taking a maximum.
#[derive(Debug, Copy, Clone, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "UPPERCASE")]
pub enum Verdict {
    Pass,
    Violation,
    Incomplete,
    Conflict,
}

#[derive(Serialize, Default)]
pub struct Counts {
    pub passed: usize,
    pub failed: usize,
    pub skipped: usize,
    pub errors: usize,
}

#[derive(Serialize)]
pub struct ReportInput {
    pub check_id: String,
    pub raw_sha256: String,
    pub source: &'static str,
    pub counts: Counts,
}

#[derive(Clone, Serialize)]
pub struct Match {
    pub input_index: usize,
    pub outcome: Outcome,
}

#[derive(Serialize)]
pub struct ResultRow {
    #[serde(flatten)]
    pub requirement: Requirement,
    pub verdict: Verdict,
    pub matches: Vec<Match>,
    pub gaps: Vec<&'static str>,
}

#[derive(Serialize)]
pub struct Report {
    #[serde(flatten)]
    pub change: ComparisonReport,
    pub verdict: Verdict,
    pub evidence_verdict: Verdict,
    pub evidence_map_sha256: Option<String>,
    pub inputs: Vec<ReportInput>,
    pub requirements: Vec<ResultRow>,
    pub unlisted_failures: Vec<String>,
}
