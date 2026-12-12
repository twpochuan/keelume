//! Record bytes to typed records and their digests (STORE-01, STORE-03), and the receipts that
//! runs leave, named by their digest (STORE-04). No I/O.

use keelume_core::evidence::{Input, tally};
use keelume_core::root::{Entry, Root, governance_paths};
use keelume_model::records::{CaseResult, ExecutionEnv, Invariant, Local, Project, Receipt};
use serde::{Serialize, de::DeserializeOwned};
use std::{collections::BTreeMap, mem};

const PROJECT: &str = "keelume.toml";
/// The local file at the work tree top.
pub(crate) const LOCAL: &str = ".keelume-local.toml";
/// The most bytes a record or the local file may hold (STORE-01).
pub(crate) const MAX_BYTES: usize = 4 * 1024 * 1024;

/// Whether a root-relative path is a record Keelume reads: `keelume.toml`, a `.toml` file
/// directly in `invariants/` or `decisions/`, or a `.json` file directly in `evidence/`.
/// Nothing else in a root is read.
pub(crate) fn is_record(path: &str) -> bool {
    let (dir, name) = path.split_once('/').unwrap_or(("", path));
    let toml = name.ends_with(".toml") && (dir == "invariants" || dir == "decisions");
    let json = name.ends_with(".json") && dir == "evidence";
    path == PROJECT || (!name.contains('/') && (toml || json))
}

/// Decodes one side's record files, or returns `None` when it has no `keelume.toml`.
pub(crate) fn root(files: &[(String, Vec<u8>)]) -> Result<Option<Root>, String> {
    let Some((path, bytes)) = files.iter().find(|(path, _)| path == PROJECT) else {
        return Ok(None);
    };
    let project: Entry<Project> = entry(path, decode(path, bytes, true)?);
    let (mut invariants, mut decisions, mut receipts) = (Vec::new(), Vec::new(), Vec::new());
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
        } else if path.starts_with("decisions/") {
            decisions.push(entry(path, decode(path, bytes, true)?));
        } else if path.starts_with("evidence/") {
            let record = receipt(bytes).map_err(|what| format!("{path}: {what}"))?;
            receipts.push(entry(path, record));
        }
    }
    let checks = project.record.checks.iter();
    let check_digests = checks.map(|(name, check)| (name.clone(), digest(check)));
    let root = Root {
        check_digests: check_digests.collect(),
        bound_digests,
        project,
        invariants,
        decisions,
        receipts,
    };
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

fn hex(text: &str, width: usize) -> bool {
    text.len() == width
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Only policy-declared case components are public. Represent everything else by stable
/// digests, keeping the separators used by suffix locators. An old receipt becomes readable
/// when a previously opaque component is later declared.
pub(crate) fn case_ids(head: &Root) -> impl Fn(&str, &mut [CaseResult], bool) {
    let opaque = |part: &str| format!("#{}", sha256_hex(part.as_bytes()));
    let mut public = BTreeMap::new();
    let lists = head
        .invariants
        .iter()
        .flat_map(|i| i.record.surface_checks.values());
    let named = lists.flatten().filter_map(|s| s.split_once(':'));
    let required = head.project.record.checks.iter().flat_map(|(name, check)| {
        check
            .required_ids
            .iter()
            .flatten()
            .map(|id| (name.as_str(), id.as_str()))
    });
    for (name, id) in named.chain(required) {
        let table = public.entry(name).or_insert_with(BTreeMap::new);
        for part in id.split("::") {
            table.insert(opaque(part), part);
        }
    }
    move |check, cases, stored| {
        let table = public.get(check);
        for case in cases {
            let encode = |part: &str| {
                if part.is_empty() {
                    return String::new();
                }
                let known = stored && part.strip_prefix('#').is_some_and(|h| hex(h, 64));
                let key = if known { part.to_owned() } else { opaque(part) };
                table
                    .and_then(|parts| parts.get(&key))
                    .map_or(key, |id| id.to_string())
            };
            case.id = case
                .id
                .split("::")
                .map(encode)
                .collect::<Vec<_>>()
                .join("::");
        }
    }
}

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
    let message = |_: toml::de::Error| fault("invalid TOML record");
    if bytes.len() > MAX_BYTES {
        return Err(fault("the file is over 4 MiB"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| fault("the file is not UTF-8"))?;
    // A multi-line string would keep CRLF line endings, which a checkout may introduce.
    let text = text.replace("\r\n", "\n");
    let mut table: toml::Table = text.parse().map_err(message)?;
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
            ("exceptions" | "rebinds", Value::Array(rows)) => rows.iter().all(Value::is_table),
            ("status" | "action", _) => value.is_str(),
            _ => true,
        });
    if !valid {
        return Err(fault("invalid TOML record"));
    }
    table.try_into().map_err(message)
}

/// The lowercase hex SHA-256 of a value's JSON. Struct fields keep their declared order and
/// maps are sorted, so comments, key order, layout and line endings never change it.
pub(crate) fn digest(value: &impl Serialize) -> String {
    let json = serde_json::to_vec(value).expect("records and digests serialize to JSON");
    sha256_hex(&json)
}

/// The lowercase hex SHA-256 of bytes, such as an evidence input's `raw_sha256` (EVID-01).
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    sha256(data)
        .iter()
        .map(|word| format!("{word:08x}"))
        .collect()
}

/// SHA-256 as FIPS 180-4 defines it. The `sha2` crate would bring `libc` into `Cargo.lock`.
fn sha256(data: &[u8]) -> [u32; 8] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    // Pad with one bit, zeros and the message length in bits to a multiple of 64 bytes.
    let mut message = data.to_vec();
    message.push(0x80);
    let length = (data.len() + 9).next_multiple_of(64);
    message.resize(length, 0);
    message[length - 8..].copy_from_slice(&(data.len() as u64 * 8).to_be_bytes());
    for block in message.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut v = state;
        for (k, w) in K.iter().zip(w) {
            let [a, b, c, _, e, f, g, h] = v;
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let choice = (e & f) ^ (!e & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(choice)
                .wrapping_add(*k)
                .wrapping_add(w);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let t2 = s0.wrapping_add((a & b) ^ (a & c) ^ (b & c));
            // The working variables shift by one; `a` and `e` take the new values.
            v.rotate_right(1);
            v[0] = t1.wrapping_add(t2);
            v[4] = v[4].wrapping_add(t1);
        }
        for (word, add) in state.iter_mut().zip(v) {
            *word = word.wrapping_add(add);
        }
    }
    state
}

#[cfg(test)]
mod tests {
    use super::{digest, is_record, sha256_hex as hex};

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
            "decisions/DEC-0001.toml",
            "evidence/EV-0123456789ab.json",
        ] {
            assert!(is_record(path), "{path}");
        }
        for path in [
            "README.md",
            "plans/PLAN-001.toml",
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
