//! Version 1 of the external evidence and report protocols.

use alloc::{string::String, vec::Vec};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The numeric wire version. Both protocols reject unrecognized versions.
pub struct Version1;

impl Serialize for Version1 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(1)
    }
}

impl<'de> Deserialize<'de> for Version1 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match u8::deserialize(deserializer)? {
            1 => Ok(Self),
            _ => Err(serde::de::Error::custom("unsupported schema_version")),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestCounts {
    pub passed: u64,
    pub failed: u64,
    pub skipped: u64,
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
pub struct CheckResult {
    pub check_id: String,
    pub surface: String,
    pub outcome: Outcome,
    pub counts: Option<TestCounts>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceReceipt {
    pub schema_version: Version1,
    pub policy_digest: String,
    pub tree_sha: String,
    pub commit_sha: String,
    pub producer: String,
    pub results: Vec<CheckResult>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    Pass,
    Observed,
    Violation,
    Incomplete,
    ConfigError,
}

impl Verdict {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Observed => "OBSERVED",
            Self::Violation => "VIOLATION",
            Self::Incomplete => "INCOMPLETE",
            Self::ConfigError => "CONFIG_ERROR",
        }
    }

    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::Pass | Self::Observed => 0,
            Self::Violation => 1,
            Self::Incomplete => 2,
            Self::ConfigError => 3,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub code: String,
    pub message: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub schema_version: Version1,
    pub policy_digest: Option<String>,
    pub tree_sha: Option<String>,
    pub counts: Option<TestCounts>,
    pub commit_sha: Option<String>,
    pub base: Option<String>,
    pub head: Option<String>,
    pub verdict: Verdict,
    pub findings: Vec<Finding>,
}

#[cfg(test)]
mod tests {
    use super::{EvidenceReceipt, Report};
    use serde_json::{Value, from_value, json, to_value};

    #[test]
    fn receipt_round_trips_and_rejects_incompatible_inputs() {
        let receipt = json!({
            "schema_version": 1, "policy_digest": "policy", "tree_sha": "tree",
            "commit_sha": "commit", "producer": "sample",
            "results": [{"check_id": "booking", "surface": "web", "outcome": "pass",
                "counts": {"passed": 1, "failed": 0, "skipped": 0}}]
        });
        let decoded: EvidenceReceipt = from_value(receipt.clone()).unwrap();
        assert_eq!(to_value(decoded).unwrap(), receipt);
        for (path, value) in [
            ("/schema_version", json!(2)),
            ("/results/0/outcome", json!("unknown")),
            ("/results/0/counts/failed", json!(-1)),
        ] {
            let mut invalid = receipt.clone();
            *invalid.pointer_mut(path).unwrap() = value;
            assert!(from_value::<EvidenceReceipt>(invalid).is_err());
        }
        let mut extra = receipt;
        extra["results"][0]["typo"] = Value::Null;
        assert!(from_value::<EvidenceReceipt>(extra).is_err());
    }

    #[test]
    fn report_round_trips_and_verdict_controls_exit_status() {
        for (verdict, code) in [
            ("PASS", 0),
            ("OBSERVED", 0),
            ("VIOLATION", 1),
            ("INCOMPLETE", 2),
            ("CONFIG_ERROR", 3),
        ] {
            let wire = json!({
                "schema_version": 1, "policy_digest": null, "tree_sha": null,
                "counts": null, "commit_sha": null, "base": null, "head": null,
                "verdict": verdict, "findings": []
            });
            let report: Report = from_value(wire.clone()).unwrap();
            assert_eq!(report.verdict.exit_code(), code);
            assert_eq!(to_value(report).unwrap(), wire);
            let mut invalid = wire;
            invalid["schema_version"] = json!("1");
            assert!(from_value::<Report>(invalid).is_err());
        }
    }
}
