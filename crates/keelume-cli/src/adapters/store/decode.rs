//! Record bytes to typed records and their digests (STORE-01, STORE-03), and the receipts that
//! runs leave, named by their digest (STORE-04). No I/O.

use keelume_core::evidence::{Input, tally};
use keelume_core::root::{Entry, Root, governance_paths};
use keelume_model::records::{ExecutionEnv, Invariant, Local, Project, Receipt};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{collections::BTreeMap, mem};
use toml::de::{DeTable, Deserializer, Error};

const PROJECT: &str = "keelume.toml";
/// The local file at the work tree top.
pub(crate) const LOCAL: &str = ".keelume-local.toml";
/// The most bytes a record or the local file may hold (STORE-01).
pub(crate) const MAX_BYTES: usize = 4 * 1024 * 1024;

/// Commit and disk readers recognize the same layouts.
pub(crate) fn is_record(path: &str) -> bool {
    let (dir, name) = path.split_once('/').unwrap_or(("", path));
    match dir {
        "reviews" => name.ends_with(".toml") && name.matches('/').count() == 1,
        "evidence" => name.ends_with(".json") && !name.contains('/'),
        "invariants" | "decisions" | "plans" | "work" | "issues" => {
            name.ends_with(".toml") && !name.contains('/')
        }
        _ => path == PROJECT,
    }
}

/// Decodes one side's record files, or returns `None` when it has no `keelume.toml`.
pub(crate) fn root(files: &[(String, Vec<u8>)]) -> Result<Option<Root>, String> {
    let Some((path, bytes)) = files.iter().find(|(path, _)| path == PROJECT) else {
        return Ok(None);
    };
    let project: Entry<Project> = entry(path, decode(path, bytes, true)?);
    let (mut invariants, mut decisions, mut receipts) = (Vec::new(), Vec::new(), Vec::new());
    let (mut plans, mut packages, mut reviews, mut issues) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let mut bound_digests = BTreeMap::new();
    for (path, bytes) in files {
        if path.starts_with("invariants/") {
            let mut invariant: Entry<Invariant> = entry(path, decode(path, bytes, true)?);
            // A decision binds the digest of the record without its `[[exceptions]]`.
            let record = &mut invariant.record;
            let exceptions = mem::take(&mut record.exceptions);
            bound_digests.insert(record.id.clone(), digest(record));
            record.exceptions = exceptions;
            invariants.push(invariant);
        } else if path.starts_with("evidence/") {
            let record = receipt(bytes).map_err(|what| format!("{path}: {what}"))?;
            receipts.push(entry(path, record));
        } else {
            match path.split('/').next().unwrap() {
                "plans" => plans.push(entry(path, decode(path, bytes, true)?)),
                "work" => packages.push(entry(path, decode(path, bytes, true)?)),
                "issues" => issues.push(entry(path, decode(path, bytes, true)?)),
                "reviews" => reviews.push(entry(path, decode(path, bytes, true)?)),
                "decisions" => decisions.push(entry(path, decode(path, bytes, true)?)),
                _ => (),
            }
        }
    }
    let checks = project.record.checks.iter();
    let check_digests = checks.map(|(name, check)| (name.clone(), digest(check)));
    let root = Root {
        check_digests: check_digests.collect(),
        bound_digests,
        project,
        plans,
        packages,
        reviews,
        issues,
        invariants,
        decisions,
        receipts,
    };
    root.validate(env!("CARGO_PKG_VERSION"))?;
    root.validate_reviews()?;
    Ok(Some(root))
}

/// Decodes a `keelume-receipt` v1 as STORE-01 orders the faults of a record: its size, its
/// JSON, its `schema_version`, then every field. A fault is returned without a file name.
pub(crate) fn receipt(bytes: &[u8]) -> Result<Receipt, String> {
    if bytes.len() > MAX_BYTES {
        return Err("the file is over 4 MiB".to_owned());
    }
    let invalid = "invalid receipt";
    let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| invalid)?;
    if value.get("schema_version") != Some(&1.into()) {
        return Err("unsupported_schema_version".to_owned());
    }
    // The bytes again, not the value, whose maps keep only the last of two equal keys.
    let receipt: Receipt = serde_json::from_slice(bytes).map_err(|_| invalid)?;
    let object = |id: &str| hex(id, 40) || hex(id, 64);
    if !value["execution_env"].is_object()
        || !value["counts"].is_object()
        || !value["results"]
            .as_array()
            .is_some_and(|rows| rows.iter().all(|row| row["outcome"].is_string()))
        || !receipt.id.strip_prefix("EV-").is_some_and(|id| hex(id, 12))
        || !hex(&receipt.raw_sha256, 64)
        || !hex(&receipt.check_digest, 64)
        || !object(&receipt.commit_sha)
        || !object(&receipt.tree_sha)
        || receipt.counts != tally(receipt.results.iter())
    {
        return Err(invalid.to_owned());
    }
    Ok(receipt)
}

pub(crate) use keelume_core::evidence::{case_ids, hex};

/// The receipt of a run's `input` on the host `env` (RUN-02), for the tree `tree_sha` of the
/// checked-out `commit` and the check of `check_digest`. Its ID is `EV-` and the first 12 hex
/// digits of the digest of its `check_id`, `check_digest`, `tree_sha`, `execution_env` and
/// `raw_sha256`, as a JSON array (STORE-04).
pub(crate) fn receipt_of(
    input: Input,
    check_digest: &str,
    tree_sha: &str,
    env: &ExecutionEnv,
    commit: &str,
) -> Receipt {
    let named = (&input.check, check_digest, tree_sha, env, &input.raw_sha256);
    let id = format!("EV-{}", &digest(&named)[..12]);
    Receipt {
        schema_version: 1,
        id,
        counts: tally(input.results.iter()),
        check_id: input.check,
        check_digest: check_digest.to_owned(),
        tree_sha: tree_sha.to_owned(),
        execution_env: env.clone(),
        raw_sha256: input.raw_sha256,
        commit_sha: commit.to_owned(),
        results: input.results,
    }
}

/// The entry of a record read from `path`, with its digest.
fn entry<T: Serialize>(path: &str, record: T) -> Entry<T> {
    Entry {
        path: path.to_owned(),
        digest: digest(&record),
        record,
    }
}

/// The `ignore` paths of `.keelume-local.toml`, which has no `schema_version` (STORE-02).
pub(crate) fn ignore(bytes: &[u8]) -> Result<Vec<String>, String> {
    let local: Local = decode(LOCAL, bytes, false)?;
    governance_paths(LOCAL, local.ignore.iter())?;
    Ok(local.ignore)
}

/// Decodes the file at `path`. A `versioned` record's `schema_version` must be 1 before
/// anything else is judged; the decoder then reports unknown, missing, duplicate and mistyped
/// fields.
fn decode<T: DeserializeOwned>(path: &str, bytes: &[u8], versioned: bool) -> Result<T, String> {
    let fault = |what: &str| format!("{path}: {what}");
    if bytes.len() > MAX_BYTES {
        return Err(fault("the file is over 4 MiB"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| fault("the file is not UTF-8"))?;
    // A multi-line string would keep CRLF line endings, which a checkout may introduce.
    let text = text.replace("\r\n", "\n");
    let invalid = |syntax| {
        if path == PROJECT
            && let Some(line) = project_line(&text, syntax)
        {
            return fault(&format!("invalid TOML record near line {line}"));
        }
        fault("invalid TOML record")
    };
    let mut table: toml::Table = text.parse().map_err(|e| invalid(Some(e)))?;
    if versioned && table.remove("schema_version") != Some(toml::Value::Integer(1)) {
        return Err(fault("unsupported_schema_version"));
    }
    // Serde also accepts positional structs and tables in place of enum strings.
    use toml::Value;
    let check = |v: &Value| v.get("format").is_some_and(Value::is_str);
    let valid = table
        .iter()
        .all(|(key, value)| match (key.as_str(), value) {
            ("checks", Value::Table(items)) => items.values().all(check),
            ("exceptions" | "rebinds" | "requirements" | "findings", Value::Array(rows)) => {
                rows.iter().all(Value::is_table)
            }
            ("obligation_digests", Value::Table(rows)) => rows.values().all(Value::is_table),
            ("status" | "action", _) => value.is_str(),
            _ => true,
        });
    if !valid {
        return Err(fault("invalid TOML record"));
    }
    table.try_into().map_err(|_| invalid(None))
}

/// A syntax error already has a cursor. Table conversion loses spans, so only after a
/// failed conversion read the same Project with spans to recover its location.
fn project_line(text: &str, syntax: Option<Error>) -> Option<usize> {
    let span = if let Some(error) = syntax {
        error.span()?
    } else {
        let mut table = DeTable::parse(text).ok()?;
        table.get_mut().remove("schema_version");
        let error = Project::deserialize(Deserializer::from(table)).err()?;
        let span = error.span()?;
        if span.is_empty() {
            return None; // Missing root fields point to the start of the file.
        }
        span
    };
    let start = span.start;
    if text.get(span)?.contains('\n') {
        return None;
    }
    let index = text[..start].matches('\n').count();
    let line = text.lines().nth(index)?;
    (!line.trim().is_empty()).then_some(index + 1)
}

pub(crate) use keelume_core::digest::{digest, sha256_hex};

#[cfg(test)]
mod tests {
    use super::{PROJECT, Project, decode, digest, is_record, sha256_hex as hex};

    #[test]
    fn project_id_errors_distinguish_syntax_and_type_faults_from_absence() {
        let reason = |field: &str| {
            let text = format!(
                "schema_version = 1\nmin_keelume_version = '3.0.0'\n\
                 review_seats.default = ['review']\n{field}"
            );
            decode::<Project>(PROJECT, text.as_bytes(), true)
                .err()
                .expect("the project needs a string ID")
        };
        for field in ["id = 42", "id = ]"] {
            assert_eq!(
                reason(field),
                "keelume.toml: invalid TOML record near line 4"
            );
        }
        assert_eq!(reason(""), "keelume.toml: invalid TOML record");
    }

    #[test]
    fn sha256_matches_the_fips_180_4_examples() {
        let cases = [
            (
                &b""[..],
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
        ];
        for (data, expected) in cases {
            assert_eq!(hex(data), expected);
        }
        let million = vec![b'a'; 1_000_000];
        let expected = "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0";
        assert_eq!(hex(&million), expected);
    }

    #[test]
    fn sha256_pads_every_length_around_a_block_boundary() {
        // Lengths 55 and 56 put the length field in the first and second block.
        let cases = [
            (
                55,
                "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318",
            ),
            (
                56,
                "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a",
            ),
            (
                64,
                "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb",
            ),
        ];
        for (length, expected) in cases {
            assert_eq!(hex(&vec![b'a'; length]), expected, "{length}");
        }
    }

    #[test]
    fn digests_hash_compact_json() {
        assert_eq!(digest(&"abc"), hex(b"\"abc\""));
    }

    #[test]
    fn only_records_directly_in_their_directories_are_read() {
        for path in [
            "keelume.toml",
            "invariants/INV-001.toml",
            "plans/PLAN-001.toml",
            "reviews/PLAN-001/seat.toml",
            "decisions/DEC-0001.toml",
            "evidence/EV-0123456789ab.json",
        ] {
            assert!(is_record(path), "{path}");
        }
        for path in [
            "README.md",
            "reviews/seat.toml",
            "reviews/PLAN-001/sub/seat.toml",
            "invariants/a/INV-001.toml",
            "invariants/x.md",
            "invariants/INV-001.json",
            "evidence/EV-0123456789ab.json.tmp",
            "evidence/EV-0123456789ab.toml",
            "evidence/a/EV-0123456789ab.json",
            "decisions/DEC-0001.json",
        ] {
            assert!(!is_record(path), "{path}");
        }
    }
}
