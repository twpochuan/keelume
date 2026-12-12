//! Governance records as a root stores them. Each type decodes the fields of one record kind,
//! a TOML record's `schema_version` aside, and serializes back to the content that its digest
//! covers.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// `keelume.toml`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Project {
    pub id: String,
    pub min_keelume_version: String,
    /// `default` and each risk tag, to the seats they need.
    pub review_seats: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub checks: BTreeMap<String, Check>,
}

/// One `[checks.<name>]` table.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Check {
    pub command: Vec<String>,
    pub format: Format,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required_ids: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<u32>,
}

/// The output format of a check.
#[derive(Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum Format {
    Junit,
    GoTest,
    CratelensV2,
}

/// `invariants/INV-*.toml`: a standing commitment and the checks that verify each surface.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invariant {
    pub id: String,
    pub revision: u32,
    pub title: String,
    pub status: Status,
    pub authority: String,
    pub beneficiaries: Vec<String>,
    pub statement: String,
    /// Each surface, to its check list of `<check>` or `<check>:<case>` entries.
    pub surface_checks: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exceptions: Vec<Exception>,
}

/// Whether an invariant is judged.
#[derive(Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Active,
    Withdrawn,
}

/// One `[[exceptions]]` entry of an invariant. Dates are `YYYY-MM-DD`, both days included.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exception {
    pub id: String,
    pub scope: String,
    pub decision: String,
    pub reason: String,
    pub valid_from: String,
    pub expires_on: String,
}

/// `decisions/DEC-NNNN.toml`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub id: String,
    pub action: Action,
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_revision: Option<u32>,
    pub target_digest: String,
    pub by: String,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_on: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rebinds: Option<Vec<Rebind>>,
}

/// What a decision does to its target.
#[derive(Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Amend,
    Withdraw,
    Exception,
    Approve,
    Rebind,
    Release,
}

/// `.keelume-local.toml` at the work tree top, which has no `schema_version`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Local {
    /// Paths under which untracked files stay out of a `WORKTREE` head.
    pub ignore: Vec<String>,
}

/// One `{from, to}` entry of a decision's `rebinds`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rebind {
    pub from: String,
    pub to: String,
}

/// `evidence/EV-<12 hex>.json`, a `keelume-receipt` v1: the cases one output of a check reported
/// for a tree on a host. Unlike a TOML record it keeps its `schema_version`.
#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub schema_version: u32,
    pub id: String,
    pub check_id: String,
    /// The digest of the `[checks.<name>]` table the output was produced under.
    pub check_digest: String,
    pub tree_sha: String,
    pub execution_env: ExecutionEnv,
    /// The lowercase hex SHA-256 of the output's bytes.
    pub raw_sha256: String,
    pub commit_sha: String,
    pub counts: Counts,
    pub results: Vec<CaseResult>,
}

/// A host by Rust's `target_os` and `target_arch` names, such as `linux` and `x86_64`.
#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ExecutionEnv {
    pub os: String,
    pub arch: String,
}

/// Cases by outcome: `skipped` holds every case that neither passed nor failed.
#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Counts {
    pub passed: usize,
    pub failed: usize,
    pub skipped: usize,
}

/// One case an output reported, under the ID its format gives it (EVID-03).
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct CaseResult {
    pub id: String,
    pub outcome: Outcome,
}

/// How a case ended. `skip` covers a skipped or cached case, `error` an errored or unfinished
/// one; neither passes.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Pass,
    Fail,
    Skip,
    Error,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub id: String,
    pub revision: u32,
    pub title: String,
    pub status: String,
    pub authors: Vec<String>,
    pub requirements: Vec<Requirement>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Requirement {
    pub id: String,
    pub revision: u32,
    pub summary: String,
    pub surfaces: Vec<String>,
    pub positive_checks: BTreeMap<String, Vec<String>>,
    pub negative_checks: BTreeMap<String, Vec<String>>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Package {
    pub id: String,
    pub revision: u32,
    pub plan: String,
    pub title: String,
    pub status: String,
    pub authors: Vec<String>,
    pub depends_on: Vec<String>,
    pub owns: Vec<String>,
    pub in_scope: Vec<String>,
    pub out_of_scope: Vec<String>,
    pub allowed_paths: Vec<String>,
    pub risk_tags: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Issue {
    pub id: String,
    pub revision: u32,
    pub title: String,
    pub status: String,
    pub origin_ref: String,
    pub user_origin: String,
    pub current_binding: String,
    pub reason: Option<String>,
    pub revisit_conditions: Option<String>,
}

#[derive(Deserialize, Serialize, PartialEq, Clone)]
#[serde(deny_unknown_fields)]
pub struct Digests {
    pub requirement: String,
    pub verification: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    pub target: String,
    pub target_revision: u32,
    pub target_digest: String,
    pub seat: String,
    pub reviewer: String,
    pub scope: String,
    pub notes: Option<String>,
    pub reviewed_tree_sha: Option<String>,
    pub reviewed_scope_digest: Option<String>,
    pub requirement_coverage: String,
    pub verification_sufficiency: String,
    pub obligation_digests: BTreeMap<String, Digests>,
    #[serde(default)]
    pub findings: Vec<ReviewFinding>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewFinding {
    pub id: String,
    pub severity: String,
    pub obligation: String,
    pub check: Option<String>,
    pub status: String,
    pub resolution_ref: Option<String>,
}
