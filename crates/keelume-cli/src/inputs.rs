//! Explicit evidence files and automatic receipt selection for the CLI.

use super::adapters::{
    evidence::formats,
    store::{decode, files},
};
use keelume_core::{
    evidence::{Input, Source},
    root::Root,
};
use keelume_model::records::Receipt;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

/// The `--evidence` inputs in order (EVID-01): the output of a declared check, decoded in its
/// format, or a receipt. Neither a path nor a name is ever echoed.
pub(super) fn explicit(
    given: &[(String, PathBuf)],
    head: Option<&Root>,
) -> Result<(Vec<Input>, Vec<Receipt>), String> {
    let (mut inputs, mut receipts) = (Vec::new(), Vec::new());
    for (name, path) in given {
        let check = head.and_then(|root| root.project.record.checks.get(name));
        if check.is_none() && name != "receipt" {
            return Err("an evidence input names an undeclared check".to_owned());
        }
        let bytes = files::evidence(path)?;
        let malformed = || "an evidence input is malformed".to_owned();
        let Some(check) = check else {
            receipts.push(decode::receipt(&bytes).map_err(|_| malformed())?);
            continue;
        };
        inputs.push(Input {
            check: name.clone(),
            results: formats::cases(&check.format, &bytes).ok_or_else(malformed)?,
            raw_sha256: decode::sha256_hex(&bytes),
            source: Source::Native,
        });
    }
    Ok((inputs, receipts))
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
