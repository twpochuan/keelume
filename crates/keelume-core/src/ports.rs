//! Adapter contracts. Implementations own their configuration and working directory.

use alloc::{boxed::Box, string::String, vec::Vec};
use keelume_model::wire::{CheckResult, EvidenceReceipt, Report};

pub struct Candidate {
    pub commit_sha: Option<String>,
    pub tree_sha: String,
}

pub trait VcsPort {
    fn probe(&self) -> Result<(), String>;
    fn candidate(&self, revision: &str) -> Result<Candidate, String>;
    fn changed_paths(&self, base: &str, head: &str) -> Result<Vec<String>, String>;
}

pub trait GovernanceStore {
    fn list(&self, collection: &str) -> Result<Vec<String>, String>;
    fn read(&self, key: &str) -> Result<Vec<u8>, String>;
    fn write(&self, key: &str, contents: &[u8]) -> Result<(), String>;
}

/// Identity for sources such as test output that do not name their check or surface.
pub struct EvidenceContext {
    pub check_id: String,
    pub surface: String,
}

/// Keep embedded provenance intact. The caller binds direct output to its observed tree.
pub enum ParsedEvidence {
    Observed {
        producer_candidate: Option<Candidate>,
        results: Vec<CheckResult>,
    },
    Receipt(Box<EvidenceReceipt>),
}

pub trait EvidenceParser {
    fn parse(&self, bytes: &[u8], context: &EvidenceContext) -> Result<ParsedEvidence, String>;
}

pub struct CommandOutput {
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

pub trait CommandRunner {
    fn run(&self, executable: &str, arguments: &[String]) -> Result<CommandOutput, String>;
}

pub trait SignatureVerifier {
    fn verify(&self, signer: &str, payload: &[u8], signature: &[u8]) -> Result<(), String>;
}

pub trait ReportRenderer {
    /// Governance-only formats may decline to format the CLI health diagnostic.
    fn render_doctor(&self, _target: &str) -> Result<String, String> {
        Err("doctor diagnostics are unavailable in this format".into())
    }

    fn render(&self, report: &Report) -> Result<String, String>;
}
