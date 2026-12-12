//! The `keelume-report` v1 object (GEN-05). Fields serialize in report order.

use crate::records::Counts;
use serde::Serialize;

/// An outcome. The derived order ranks outcomes so that the worst one is the greatest:
/// `CONFLICT` outranks `INCOMPLETE`, which shares its exit code.
#[derive(Serialize, Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "UPPERCASE")]
pub enum Verdict {
    #[default]
    Observed,
    Pass,
    Violation,
    Incomplete,
    Conflict,
}

/// The report `check` prints.
#[derive(Serialize, Default)]
pub struct Report {
    pub schema_version: u32,
    pub trust_tier: &'static str,
    pub governance_changes: Vec<Change>,
    pub policy_digest: Option<String>,
    /// The cases of every credited input, `null` without one.
    pub counts: Option<Counts>,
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

/// The judgment of one `<INV or REQ>/<surface>`.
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
    /// Keep the original judgment even when a worse gap determines the obligation verdict.
    #[serde(skip)]
    pub verdict: Verdict,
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

/// What `status` prints in full (STATUS-01). Fields serialize in output order.
#[derive(Serialize)]
pub struct StatusView {
    pub schema_version: u32,
    pub policy_digest: Option<String>,
    pub as_of: String,
    pub records: Vec<RecordDigest>,
    pub exceptions: Vec<ExceptionState>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub deferred: Vec<String>,
    pub pending: Vec<Pending>,
}

/// The digest of one record of the head side, `keelume.toml` under the project ID.
#[derive(Serialize)]
pub struct RecordDigest {
    pub id: String,
    pub digest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bound_digest: Option<String>,
}

/// An invariant's exception and its state at `as_of`: `upcoming`, `active` or `expired`.
#[derive(Serialize)]
pub struct ExceptionState {
    pub id: String,
    pub invariant: String,
    pub state: &'static str,
}

/// An obligation that is not `PASS`, with its first gap's code, or a finding by subject.
#[derive(Serialize)]
pub struct Pending {
    pub id: String,
    pub verdict: Verdict,
    pub code: Option<&'static str>,
}

/// What `status --compact` prints.
#[derive(Serialize)]
pub struct CompactStatus {
    pub policy_digest: Option<String>,
    pub pending_count: usize,
    /// The first ten distinct IDs of the pending items.
    pub blockers: Vec<String>,
    /// Whether the pending items hold more than ten distinct IDs.
    pub truncated: bool,
    pub next_permitted: Vec<&'static str>,
    pub next: &'static str,
}
