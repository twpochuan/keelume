//! Commitments in Git and the results read from native reports.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Project {
    pub id: String,
    pub checks: BTreeMap<String, Format>,
}

#[derive(Debug, Copy, Clone, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum Format {
    Junit,
    GoTest,
    CratelensV2,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invariant {
    pub statement: String,
    pub verify: BTreeMap<String, Verification>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Verification {
    pub check: String,
    pub cases: Option<Vec<CaseId>>,
    pub all: Option<bool>,
}

/// JUnit (classname, name) or Go (Package, Test). Both parts may contain "::".
pub type CaseId = (String, String);

#[derive(Debug, Copy, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Pass,
    Fail,
    Skip,
    Error,
}

pub struct CaseResult {
    pub id: CaseId,
    pub outcome: Outcome,
}

pub struct Input {
    pub check_id: String,
    pub raw_sha256: String,
    pub results: Vec<CaseResult>,
}
