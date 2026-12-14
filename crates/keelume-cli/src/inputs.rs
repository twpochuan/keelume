//! Evidence from explicit files, automatic receipts and check execution.

use super::adapters::{
    evidence::formats,
    exec::child,
    store::{decode, files},
};
use keelume_core::{
    evidence::{Input, Source},
    root::Root,
};
use keelume_model::records::{Check, Outcome, Receipt};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

pub(super) struct Explicit {
    pub native: Vec<Input>,
    pub receipts: Vec<(usize, Receipt)>,
}

/// The `--evidence` inputs in order (EVID-01): the output of a declared check, decoded in its
/// format, or a receipt. Neither a path nor a name is ever echoed.
pub(super) fn explicit(
    given: &[(String, PathBuf)],
    head: Option<&Root>,
) -> Result<Explicit, String> {
    let (mut inputs, mut receipts) = (Vec::new(), Vec::new());
    for (i, (name, path)) in given.iter().enumerate() {
        let check = head.and_then(|root| root.project.record.checks.get(name));
        if check.is_none() && name != "receipt" {
            return Err("an evidence input names an undeclared check".to_owned());
        }
        let bytes = files::evidence(path)?;
        let malformed = || "an evidence input is malformed".to_owned();
        let Some(check) = check else {
            receipts.push((i + 1, decode::receipt(&bytes).map_err(|_| malformed())?));
            continue;
        };
        inputs.push(Input {
            check: name.clone(),
            results: formats::cases(&check.format, &bytes).ok_or_else(malformed)?,
            raw_sha256: decode::sha256_hex(&bytes),
            source: Source::Native,
        });
    }
    Ok(Explicit {
        native: inputs,
        receipts,
    })
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct EvidenceMap {
    schema_version: u8,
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
pub(super) fn verify_map(
    bytes: &[u8],
    commit: Option<&str>,
    inputs: &[Input],
) -> Result<String, String> {
    let malformed = "invalid evidence map";
    // Structs also accept positional arrays. Check object shapes separately, then
    // decode the original bytes so duplicate fields cannot be lost.
    let shape: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| malformed)?;
    if !shape["inputs"]
        .as_array()
        .is_some_and(|a| !a.is_empty() && a.iter().all(|i| i.is_object()))
    {
        return Err(malformed.into());
    }
    let map: EvidenceMap = serde_json::from_slice(bytes).map_err(|_| malformed)?;
    if map.schema_version != 1 {
        return Err("unsupported evidence map version".into());
    }
    if Some(map.commit_sha.as_str()) != commit {
        return Err("evidence map does not match the candidate commit".into());
    }
    let mut expected: Vec<_> = map
        .inputs
        .iter()
        .map(|i| (&i.check_id, &i.raw_sha256))
        .collect();
    let mut supplied: Vec<_> = inputs.iter().map(|i| (&i.check, &i.raw_sha256)).collect();
    expected.sort_unstable();
    supplied.sort_unstable();
    if expected != supplied {
        return Err("evidence map does not match the supplied reports".into());
    }
    Ok(decode::sha256_hex(bytes))
}

/// A fresh run replaces automatic history. Otherwise WORKTREE uses the local selection
/// when present. An empty marker matches no ID. Explicit receipts bypass this filter.
pub(super) fn history<'a>(
    head: &'a Root,
    runs: &BTreeSet<&str>,
    marker: Option<impl Fn(&str) -> PathBuf>,
) -> Result<impl Iterator<Item = &'a Receipt>, String> {
    let mut selected = BTreeMap::new();
    for name in head.check_digests.keys() {
        if let Some(path) = &marker
            && !runs.contains(name.as_str())
            && let Some(id) = files::selected(&path(name))?
        {
            selected.insert(name, id);
        }
    }
    Ok(head.receipts.iter().map(|e| &e.record).filter(move |r| {
        !runs.contains(r.check_id.as_str())
            && selected.get(&r.check_id).is_none_or(|id| *id == r.id)
    }))
}

/// Runs a check at the work tree `top` (RUN-01): its input, else its RUN-02 code. A nonzero
/// exit is `command_failed` unless the evidence holds a failed case, and an exit 0 without
/// evidence in the check's format `not_run`.
pub(super) fn run_check(top: &Path, name: &str, check: &Check) -> Result<Input, &'static str> {
    let (success, evidence) = child::run(top, check)?;
    // Empty evidence is none, though a `go-test` output without a line decodes.
    let results = formats::cases(&check.format, &evidence).filter(|_| !evidence.is_empty());
    let failed = results.iter().flatten().any(|r| r.outcome == Outcome::Fail);
    match results {
        _ if !success && !failed => Err("command_failed"),
        Some(results) => Ok(Input {
            check: name.to_owned(),
            raw_sha256: decode::sha256_hex(&evidence),
            results,
            source: Source::Run,
        }),
        None => Err("not_run"),
    }
}
