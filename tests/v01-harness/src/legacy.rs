use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

pub const LEGACY_SOURCE: &str = "synthetic-review-examples";
pub const LEGACY_COMMIT: &str = "afb303af84ccb6d5bbc83b045d69c41bec78f9cd";

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyManifest {
    pub source: LegacySource,
    pub artifacts: Vec<LegacyArtifact>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LegacySource {
    pub repository: String,
    pub commit: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyArtifact {
    pub path: String,
    pub sha256: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LegacyCaseCount {
    pub review_obligations: usize,
    pub expensive_reverification: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LegacyCounts {
    pub cases: BTreeMap<String, LegacyCaseCount>,
}

impl LegacyCounts {
    pub fn total_review_obligations(&self) -> usize {
        self.cases
            .values()
            .map(|case| case.review_obligations)
            .sum()
    }

    pub fn total_expensive_reverification(&self) -> usize {
        self.cases
            .values()
            .map(|case| case.expensive_reverification)
            .sum()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LegacyError {
    Manifest(String),
    Source,
    ArtifactSet,
    Missing(String),
    Digest(String),
    Report(String),
}

impl fmt::Display for LegacyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Manifest(detail) => write!(formatter, "legacy manifest: {detail}"),
            Self::Source => formatter.write_str("legacy source mismatch"),
            Self::ArtifactSet => formatter.write_str("legacy artifact set mismatch"),
            Self::Missing(path) => write!(formatter, "legacy artifact missing: {path}"),
            Self::Digest(path) => write!(formatter, "legacy artifact digest mismatch: {path}"),
            Self::Report(path) => write!(formatter, "legacy report is invalid: {path}"),
        }
    }
}

impl std::error::Error for LegacyError {}

pub fn manifest_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/cpb-v01/legacy-manifest.json")
}

pub fn fixture_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/cpb-v01/legacy")
}

pub fn load_manifest(path: &Path) -> Result<LegacyManifest, LegacyError> {
    let bytes = fs::read(path).map_err(|error| LegacyError::Manifest(error.to_string()))?;
    serde_json::from_slice(&bytes).map_err(|error| LegacyError::Manifest(error.to_string()))
}

pub fn validate_legacy_collection(
    root: &Path,
    manifest: &LegacyManifest,
    expected: &[(&str, &str)],
) -> Result<LegacyCounts, LegacyError> {
    if manifest.source.repository != LEGACY_SOURCE || manifest.source.commit != LEGACY_COMMIT {
        return Err(LegacyError::Source);
    }

    let expected_pairs = expected
        .iter()
        .map(|(path, digest)| ((*path).to_owned(), (*digest).to_owned()))
        .collect::<BTreeSet<_>>();
    let actual_pairs = manifest
        .artifacts
        .iter()
        .map(|artifact| (artifact.path.clone(), artifact.sha256.clone()))
        .collect::<BTreeSet<_>>();
    let actual_paths = manifest
        .artifacts
        .iter()
        .map(|artifact| artifact.path.as_str())
        .collect::<BTreeSet<_>>();
    if actual_pairs != expected_pairs
        || actual_paths.len() != manifest.artifacts.len()
        || manifest.artifacts.len() != expected.len()
        || !manifest
            .artifacts
            .windows(2)
            .all(|pair| pair[0].path < pair[1].path)
    {
        return Err(LegacyError::ArtifactSet);
    }

    let mut cases = BTreeMap::<String, LegacyCaseCount>::new();
    for artifact in &manifest.artifacts {
        let path = root.join(&artifact.path);
        let bytes = fs::read(&path).map_err(|_| LegacyError::Missing(artifact.path.clone()))?;
        if hex_digest(&bytes) != artifact.sha256 {
            return Err(LegacyError::Digest(artifact.path.clone()));
        }
        let case_id = artifact
            .path
            .split('/')
            .nth(2)
            .ok_or_else(|| LegacyError::Report(artifact.path.clone()))?;
        let case = cases.entry(case_id.to_owned()).or_insert(LegacyCaseCount {
            review_obligations: 0,
            expensive_reverification: 0,
        });
        case.review_obligations += 1;
        if artifact.path.contains("/reviews/") {
            case.expensive_reverification += count_expensive(&bytes, &artifact.path)?;
        }
    }
    Ok(LegacyCounts { cases })
}

fn hex_digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn count_expensive(bytes: &[u8], path: &str) -> Result<usize, LegacyError> {
    let text = std::str::from_utf8(bytes).map_err(|_| LegacyError::Report(path.to_owned()))?;
    let mut delimiters = text.match_indices("---");
    let first = delimiters
        .next()
        .ok_or_else(|| LegacyError::Report(path.to_owned()))?;
    let second = delimiters
        .next()
        .ok_or_else(|| LegacyError::Report(path.to_owned()))?;
    if first.0 != 0 {
        return Err(LegacyError::Report(path.to_owned()));
    }
    let frontmatter = &text[first.0 + first.1.len()..second.0];
    let value: Value =
        serde_json::from_str(frontmatter).map_err(|_| LegacyError::Report(path.to_owned()))?;
    let verification = value
        .get("verification")
        .and_then(Value::as_array)
        .ok_or_else(|| LegacyError::Report(path.to_owned()))?;
    Ok(verification
        .iter()
        .filter(|entry| {
            matches!(
                entry.get("tier").and_then(Value::as_str),
                Some("regression" | "runtime")
            ) && entry.get("exit_code").is_some_and(Value::is_number)
        })
        .count())
}
