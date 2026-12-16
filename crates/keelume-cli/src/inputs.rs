//! Only explicitly supplied native reports participate in this invocation.

use super::adapters::{evidence::formats, store::files};
use keelume_core::{digest::sha256_hex, root::Policy};
use keelume_model::records::Input;
use std::path::PathBuf;

pub(crate) fn read(
    given: &[(String, PathBuf)],
    head: Option<&Policy>,
) -> Result<Vec<Input>, String> {
    let mut inputs = Vec::new();
    for (id, path) in given {
        let Some(format) = head.and_then(|p| p.project.checks.get(id)) else {
            return Err("an evidence input names an undeclared check".into());
        };
        let bytes = files::evidence(path)?;
        let results =
            formats::cases(format, &bytes).ok_or_else(|| format!("{id}: invalid native report"))?;
        inputs.push(Input {
            check_id: id.clone(),
            raw_sha256: sha256_hex(&bytes),
            results,
        });
    }
    Ok(inputs)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct EvidenceMap {
    // The version was checked before the v1 shape. Still reject duplicate keys here.
    #[serde(rename = "schema_version")]
    _version: u8,
    commit_sha: String,
    inputs: Vec<Assignment>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Assignment {
    check_id: String,
    raw_sha256: String,
}

/// Check every native argument before the judge deduplicates inputs. The producer
/// supplies the expected assignments independently of the files being imported.
pub(super) fn verify_map(bytes: &[u8], commit: &str, inputs: &[Input]) -> Result<String, String> {
    let malformed = "invalid evidence map";
    // Structs also accept positional arrays. Check object shapes separately, then
    // decode the original bytes so duplicate fields cannot be lost.
    let shape: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| malformed)?;
    match shape["schema_version"].as_u64() {
        Some(1) => {}
        Some(_) => return Err("unsupported evidence map version".into()),
        None => return Err(malformed.into()),
    }
    if !shape["inputs"]
        .as_array()
        .is_some_and(|a| !a.is_empty() && a.iter().all(|i| i.is_object()))
    {
        return Err(malformed.into());
    }
    let map: EvidenceMap = serde_json::from_slice(bytes).map_err(|_| malformed)?;
    if map.commit_sha != commit {
        return Err("evidence map does not match the candidate commit".into());
    }
    let mut expected: Vec<_> = map
        .inputs
        .iter()
        .map(|i| (&i.check_id, &i.raw_sha256))
        .collect();
    let mut supplied: Vec<_> = inputs
        .iter()
        .map(|i| (&i.check_id, &i.raw_sha256))
        .collect();
    expected.sort_unstable();
    supplied.sort_unstable();
    if expected != supplied {
        return Err("evidence map does not match the supplied reports".into());
    }
    Ok(sha256_hex(bytes))
}
