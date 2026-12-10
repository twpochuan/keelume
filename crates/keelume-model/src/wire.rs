//! Version 1 of the external evidence and report protocols.
pub mod decode;

use alloc::{collections::BTreeSet, string::String, vec::Vec};
use decode::DecodeError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub struct Version1;

impl Serialize for Version1 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(1)
    }
}

impl<'de> Deserialize<'de> for Version1 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match u64::deserialize(deserializer)? {
            1 => Ok(Self),
            _ => Err(serde::de::Error::custom("unsupported schema version")),
        }
    }
}

// Public envelopes deliberately have no Deserialize implementation. Only the raw-byte
// entry point can retain duplicate keys, enforce resource limits and select the schema.
macro_rules! envelope {
    ($name:ident { $($field:ident: $ty:ty),+ $(,)? }) => {
        pub struct $name { $(pub $field: $ty),+ }
        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                use serde::ser::SerializeStruct;
                self.validate().map_err(|e| serde::ser::Error::custom(e.code()))?;
                let count = [$(stringify!($field)),+].len();
                let mut fields = serializer.serialize_struct(stringify!($name), count)?;
                $(fields.serialize_field(stringify!($field), &self.$field)?;)+
                fields.end()
            }
        }
        impl $name {
            pub fn from_json(bytes: &[u8]) -> Result<Self, DecodeError> {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Fields { $($field: $ty),+ }
                let fields: Fields = decode::read(bytes)?;
                let record = Self { $($field: fields.$field),+ };
                record.validate()?;
                Ok(record)
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestCounts {
    pub passed: Option<u64>,
    pub failed: Option<u64>,
    pub skipped: Option<u64>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Pass,
    Fail,
    Skip,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionEnv {
    pub check_id: String,
    pub command_digest: String,
    pub os: String,
    pub arch: String,
    pub tool_version: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckResult {
    pub surface: String,
    pub locator: String,
    pub outcome: Outcome,
    pub counts: Option<TestCounts>,
}

envelope!(EvidenceReceipt {
    schema_version: Version1,
    policy_digest: String,
    tree_sha: String,
    commit_sha: String,
    execution_env: ExecutionEnv,
    raw_sha256: String,
    producer: String,
    run_id: String,
    results: Vec<CheckResult>,
});

fn hex_id(value: &str, lengths: &[usize]) -> bool {
    lengths.contains(&value.len()) && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn valid_candidate(commit: Option<&str>, tree: Option<&str>) -> bool {
    [commit, tree]
        .into_iter()
        .flatten()
        .all(|id| hex_id(id, &[40, 64]))
        && commit.zip(tree).is_none_or(|(c, t)| c.len() == t.len())
}

impl ExecutionEnv {
    fn valid(&self) -> bool {
        hex_id(&self.command_digest, &[64])
            && [&self.check_id, &self.os, &self.arch, &self.tool_version]
                .iter()
                .all(|v| !v.trim().is_empty())
    }
}

impl EvidenceReceipt {
    fn validate(&self) -> Result<(), DecodeError> {
        if !hex_id(&self.raw_sha256, &[64])
            || !hex_id(&self.policy_digest, &[64])
            || !self.execution_env.valid()
            || !valid_candidate(Some(&self.commit_sha), Some(&self.tree_sha))
            || self.producer.trim().is_empty()
            || self.run_id.trim().is_empty()
            || self.results.iter().any(|r| {
                r.locator.trim().is_empty()
                    || r.surface.trim().is_empty()
                    || (matches!(r.outcome, Outcome::Pass)
                        && r.counts
                            .as_ref()
                            .and_then(|c| c.failed)
                            .is_some_and(|n| n > 0))
            })
        {
            return Err(DecodeError::InvalidDocument);
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    Pass,
    Violation,
    Incomplete,
    Conflict,
    ConfigError,
    Observed,
}

impl Verdict {
    fn severity(&self) -> u8 {
        match self {
            Self::Pass | Self::Observed => 0,
            Self::Violation => 1,
            Self::Incomplete | Self::Conflict => 2,
            Self::ConfigError => 3,
        }
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Violation => "VIOLATION",
            Self::Incomplete => "INCOMPLETE",
            Self::Conflict => "CONFLICT",
            Self::ConfigError => "CONFIG_ERROR",
            Self::Observed => "OBSERVED",
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrustTier {
    AdvisoryInRepo,
    SignedDecisions,
    ExternalGovernanceDir,
}

impl TrustTier {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::AdvisoryInRepo => "advisory-in-repo",
            Self::SignedDecisions => "signed-decisions",
            Self::ExternalGovernanceDir => "external-governance-dir",
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReportCommand {
    Check,
    ReleaseCheck,
    Status,
    Impact,
    Diff,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EvidenceMethod {
    None,
    Direct,
    Reused,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GapCode {
    MissingRequiredId,
    MissingSurface,
    MissingEvidence,
    MissingDate,
    Skipped,
    ZeroCollected,
    Unmeasured,
    Cached,
    AmbiguousLocator,
    Truncated,
    Interrupted,
    TreeChanged,
    CandidateMismatch,
    EnvironmentMismatch,
    UnknownImpact,
    Orphan,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gap {
    pub code: GapCode,
    pub id: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Conflict {
    pub supporting_chain: Vec<String>,
    pub opposing_chain: Vec<String>,
    pub overlap: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRef {
    pub run_id: String,
    pub raw_sha256: String,
    pub commit_sha: Option<String>,
    pub tree_sha: String,
    pub execution_env: ExecutionEnv,
    pub observed_ids: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObligationResult {
    pub obligation_id: String,
    pub surface: String,
    pub required_ids: Vec<String>,
    pub verdict: Verdict,
    pub evidence_method: EvidenceMethod,
    pub evidence_refs: Vec<EvidenceRef>,
    pub missing: Vec<Gap>,
    pub conflict: Option<Conflict>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub code: String,
    pub message: String,
}

envelope!(Report {
    schema_version: Version1,
    trust_tier: TrustTier,
    governance_changes: Vec<String>,
    policy_digest: Option<String>,
    counts: Option<TestCounts>,
    tree_sha: Option<String>,
    commit_sha: Option<String>,
    base: Option<String>,
    head: Option<String>,
    command: ReportCommand,
    allow_unconfigured: bool,
    verdict: Verdict,
    obligations: Vec<ObligationResult>,
    findings: Vec<Finding>,
});

impl EvidenceRef {
    fn valid(&self) -> bool {
        !self.run_id.trim().is_empty()
            && hex_id(&self.raw_sha256, &[64])
            && self.execution_env.valid()
            && valid_candidate(self.commit_sha.as_deref(), Some(&self.tree_sha))
            && self.observed_ids.iter().all(|id| !id.trim().is_empty())
    }
}

impl ObligationResult {
    fn valid(&self, header: &Report) -> bool {
        if self.obligation_id.trim().is_empty()
            || self.surface.trim().is_empty()
            || self.required_ids.iter().any(|id| id.trim().is_empty())
            || self.missing.iter().any(|gap| gap.id.trim().is_empty())
            || matches!(self.verdict, Verdict::Observed)
            || self.verdict.severity() > header.verdict.severity()
            || (matches!(self.evidence_method, EvidenceMethod::None)
                != self.evidence_refs.is_empty())
            || self.evidence_refs.iter().any(|r| !r.valid())
            || (matches!(self.evidence_method, EvidenceMethod::Reused)
                && self.evidence_refs.iter().any(|r| r.commit_sha.is_none()))
            || matches!(self.verdict, Verdict::Conflict) != self.conflict.is_some()
            || self.conflict.as_ref().is_some_and(|c| {
                [&c.supporting_chain, &c.opposing_chain, &c.overlap]
                    .iter()
                    .any(|ids| ids.is_empty() || ids.iter().any(|id| id.trim().is_empty()))
            })
        {
            return false;
        }
        if matches!(self.verdict, Verdict::Pass) {
            let observed: BTreeSet<_> = self
                .evidence_refs
                .iter()
                .flat_map(|r| &r.observed_ids)
                .collect();
            return !self.required_ids.is_empty()
                && self.missing.is_empty()
                && self.required_ids.iter().all(|id| observed.contains(id))
                && self
                    .evidence_refs
                    .iter()
                    .all(|r| header.tree_sha.as_ref() == Some(&r.tree_sha));
        }
        true
    }
}

impl Report {
    fn explicit_observation(&self) -> bool {
        self.allow_unconfigured
            && matches!(self.command, ReportCommand::Check)
            && self.policy_digest.is_none()
            && self.obligations.is_empty()
    }

    pub fn exit_code(&self) -> u8 {
        if self.validate().is_err() {
            return 3;
        }
        self.verdict.severity()
    }

    fn validate(&self) -> Result<(), DecodeError> {
        if self
            .policy_digest
            .as_ref()
            .is_some_and(|id| !hex_id(id, &[64]))
            || !valid_candidate(self.commit_sha.as_deref(), self.tree_sha.as_deref())
            || (self.allow_unconfigured && !matches!(self.command, ReportCommand::Check))
            || (matches!(self.verdict, Verdict::Pass)
                && (self.policy_digest.is_none()
                    || self.tree_sha.is_none()
                    || (matches!(self.command, ReportCommand::ReleaseCheck)
                        && self.commit_sha.is_none())
                    || self.obligations.is_empty()))
            || (matches!(self.verdict, Verdict::Observed) && !self.explicit_observation())
            || (matches!(self.verdict, Verdict::Conflict)
                && !self
                    .obligations
                    .iter()
                    .any(|o| matches!(o.verdict, Verdict::Conflict)))
        {
            return Err(DecodeError::InvalidDocument);
        }
        if self.obligations.iter().any(|result| !result.valid(self)) {
            return Err(DecodeError::InvalidDocument);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
