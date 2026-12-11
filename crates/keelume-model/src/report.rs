//! The `keelume-report` v1 object (GEN-05). Fields serialize in report order.

use serde::Serialize;

/// An outcome. The derived order ranks outcomes so that the worst one is the greatest:
/// `CONFLICT` outranks `INCOMPLETE`, which shares its exit code.
#[derive(Serialize, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "UPPERCASE")]
pub enum Verdict {
    Observed,
    Pass,
    Violation,
    Incomplete,
    Conflict,
}

/// The report `check` prints.
#[derive(Serialize)]
pub struct Report {
    pub schema_version: u32,
    pub trust_tier: &'static str,
    pub governance_changes: Vec<Change>,
    pub policy_digest: Option<String>,
    /// Measured case counts; nothing is measured yet, so this is always `null`.
    pub counts: (),
    pub tree_sha: String,
    pub as_of: String,
    pub verdict: Verdict,
    pub obligations: Vec<Obligation>,
    pub findings: Vec<Finding>,
    pub notices: Vec<Notice>,
}

/// A record `added`, `modified` or `deleted` since the base side.
#[derive(Serialize)]
pub struct Change {
    pub id: String,
    pub change: &'static str,
}

/// The judgment of one `<INV>/<surface>`.
#[derive(Serialize)]
pub struct Obligation {
    pub id: String,
    pub verdict: Verdict,
    pub evidence_method: &'static str,
    pub evidence: Vec<String>,
    pub missing: Vec<Gap>,
    pub witnesses: Vec<String>,
    pub overlap: Vec<String>,
}

/// Why a check-list entry is not credited.
#[derive(Serialize)]
pub struct Gap {
    pub code: &'static str,
    pub id: String,
}

/// An outcome about a subject outside any single obligation.
#[derive(Serialize)]
pub struct Finding {
    pub verdict: Verdict,
    pub code: &'static str,
    pub subject: String,
}

/// Information that changes no verdict.
#[derive(Serialize)]
pub struct Notice {
    pub code: &'static str,
    pub subject: String,
}
