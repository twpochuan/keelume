//! Pure nextest 0.9.140/libtest-json-plus 0.1 decoding and reference adaptation.
//! No filesystem, subprocess, repository, coverage or authority policy lives here.
use serde::{
    Deserialize, Serialize,
    de::{self, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

pub type Result<T> = std::result::Result<T, String>;
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
fn need(ok: bool, message: &str) -> Result<()> {
    if ok { Ok(()) } else { Err(message.into()) }
}
pub fn digest(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}
fn text(value: &Value) -> Result<&str> {
    value
        .as_str()
        .filter(|s| !s.is_empty() && !s.contains('\0'))
        .ok_or_else(|| "missing nonempty text".into())
}
fn number(value: &Value) -> Result<u64> {
    value
        .as_u64()
        .ok_or_else(|| "missing unsigned integer".into())
}
fn strings(value: &Value) -> Result<Vec<String>> {
    value
        .as_array()
        .ok_or("missing string array")?
        .iter()
        .map(|v| text(v).map(str::to_owned))
        .collect()
}
fn exact_keys(value: &Value, keys: &[&str]) -> Result<()> {
    let object = value.as_object().ok_or("expected object")?;
    need(
        object.len() == keys.len() && keys.iter().all(|key| object.contains_key(*key)),
        "missing or unknown fields",
    )
}

// serde_json::Value normally collapses duplicate object keys. Native observations
// must not acquire a successful interpretation by silently discarding one value.
struct Unique(Value);
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Unique;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("JSON without duplicate object keys")
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> std::result::Result<Unique, E> {
                serde_json::Number::from_f64(v)
                    .map(|n| Unique(Value::Number(n)))
                    .ok_or_else(|| E::custom("nonfinite JSON number"))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_string<E: de::Error>(self, v: String) -> std::result::Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_none<E: de::Error>(self) -> std::result::Result<Unique, E> {
                Ok(Unique(Value::Null))
            }
            fn visit_unit<E: de::Error>(self) -> std::result::Result<Unique, E> {
                Ok(Unique(Value::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Unique, A::Error> {
                let mut out = Vec::new();
                while let Some(Unique(v)) = seq.next_element()? {
                    out.push(v);
                }
                Ok(Unique(out.into()))
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Unique, A::Error> {
                let mut out = Map::new();
                while let Some((k, Unique(v))) = map.next_entry::<String, Unique>()? {
                    if out.insert(k, v).is_some() {
                        return Err(de::Error::custom("duplicate JSON key"));
                    }
                }
                Ok(Unique(Value::Object(out)))
            }
        }
        deserializer.deserialize_any(V)
    }
}
pub fn parse_json(bytes: &[u8]) -> Result<Value> {
    std::str::from_utf8(bytes).map_err(|e| e.to_string())?;
    serde_json::from_slice::<Unique>(bytes)
        .map(|v| v.0)
        .map_err(|e| e.to_string())
}

pub struct Packet {
    pub header: Value,
    pub chunks: BTreeMap<String, Vec<u8>>,
}
pub fn encode_packet(mut header: Value, chunks: Vec<(String, Vec<u8>)>) -> Result<Vec<u8>> {
    let mut seen = BTreeSet::new();
    for (role, _) in &chunks {
        need(
            !role.is_empty() && seen.insert(role),
            "duplicate/empty chunk role",
        )?;
    }
    header.as_object_mut().ok_or("packet header must be object")?.insert("chunks".into(),
        Value::Array(chunks.iter().map(|(role,bytes)| json!({"role":role,"byte_length":bytes.len(),"digest":digest(bytes)})).collect()));
    let mut output = serde_json::to_vec(&header).map_err(|e| e.to_string())?;
    output.push(b'\n');
    for (_, bytes) in chunks {
        output.extend(bytes);
    }
    Ok(output)
}
pub fn decode_packet(bytes: &[u8]) -> Result<Packet> {
    let newline = bytes
        .iter()
        .position(|b| *b == b'\n')
        .ok_or("missing packet header newline")?;
    let header = parse_json(&bytes[..newline])?;
    need(header["schema_version"] == 1, "unsupported packet schema")?;
    let mut offset = newline + 1;
    let mut chunks = BTreeMap::new();
    for spec in header["chunks"].as_array().ok_or("missing chunks")? {
        exact_keys(spec, &["role", "byte_length", "digest"])?;
        let role = text(&spec["role"])?;
        let length = usize::try_from(number(&spec["byte_length"])?).map_err(|e| e.to_string())?;
        let end = offset.checked_add(length).ok_or("chunk length overflow")?;
        let chunk = bytes.get(offset..end).ok_or("truncated chunk")?;
        need(spec["digest"] == digest(chunk), "chunk digest mismatch")?;
        need(
            chunks.insert(role.to_owned(), chunk.to_vec()).is_none(),
            "duplicate chunk role",
        )?;
        offset = end;
    }
    need(offset == bytes.len(), "trailing packet bytes")?;
    Ok(Packet { header, chunks })
}
fn roles(packet: &Packet, expected: &[&str]) -> Result<()> {
    need(
        packet.chunks.len() == expected.len()
            && expected.iter().all(|k| packet.chunks.contains_key(*k)),
        "missing or unexpected chunks",
    )
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Selected {
    pub binary_id: String,
    pub name: String,
}
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct TestRow {
    pub target: String,
    pub configuration: String,
    pub name: String,
    pub ignored: bool,
    pub binary_id: String,
    pub binary_path: String,
    pub output_name: String,
}
#[derive(Debug, Serialize)]
pub struct Inventory {
    pub tests: Vec<TestRow>,
    pub targets: Vec<String>,
}
struct Suite {
    key: String,
    kind: String,
    binary_id: String,
    ignored: usize,
    total: usize,
}
fn list_rows(bytes: &[u8]) -> Result<(Inventory, Vec<Suite>)> {
    let value = parse_json(bytes)?;
    let total = number(&value["test-count"])?;
    let suites = value["rust-suites"]
        .as_object()
        .ok_or("missing nextest inventory")?;
    let mut targets = BTreeSet::new();
    let mut outputs = BTreeSet::new();
    let mut tests = Vec::new();
    let mut meta = Vec::new();
    for (id, suite) in suites {
        need(!id.is_empty(), "empty binary identity")?;
        let package = text(&suite["package-name"])?;
        let kind = text(&suite["kind"])?;
        let binary_name = text(&suite["binary-name"])?;
        let binary_path = text(&suite["binary-path"])?;
        let target = format!("{package}/{kind}/{binary_name}");
        need(
            suite["status"] == "listed" && suite["binary-id"] == *id,
            "unlisted or mismatched nextest suite",
        )?;
        need(targets.insert(target.clone()), "duplicate nextest target")?;
        let cases = suite["testcases"].as_object().ok_or("missing testcases")?;
        let mut ignored = 0;
        for (name, row) in cases {
            need(
                !name.is_empty()
                    && !name.contains('\0')
                    && row["kind"] == "test"
                    && row["filter-match"]["status"] == "matches",
                "incomplete or filtered nextest list",
            )?;
            let is_ignored = row["ignored"]
                .as_bool()
                .ok_or("missing ignored attribute")?;
            ignored += usize::from(is_ignored);
            let output_name = format!("{package}::{binary_name}${name}");
            need(
                outputs.insert(output_name.clone()),
                "ambiguous nextest output identity",
            )?;
            tests.push(TestRow {
                target: target.clone(),
                configuration: format!("{target}/test/debug"),
                name: name.clone(),
                ignored: is_ignored,
                binary_id: id.clone(),
                binary_path: binary_path.into(),
                output_name,
            });
        }
        meta.push(Suite {
            key: format!("{package}::{binary_name}"),
            kind: kind.into(),
            binary_id: id.clone(),
            ignored,
            total: cases.len(),
        });
    }
    need(
        tests.len() as u64 == total,
        "nextest inventory count mismatch",
    )?;
    Ok((
        Inventory {
            tests,
            targets: targets.into_iter().collect(),
        },
        meta,
    ))
}
pub fn inventory(bytes: &[u8]) -> Result<Inventory> {
    list_rows(bytes).map(|v| v.0)
}

fn selection_valid(selected: &[Selected]) -> Result<()> {
    need(!selected.is_empty(), "zero nextest selection")?;
    let mut seen = BTreeSet::new();
    for s in selected {
        need(
            !s.binary_id.is_empty()
                && !s.name.is_empty()
                && !s.binary_id.contains('\0')
                && !s.name.contains('\0'),
            "empty/invalid selected identity",
        )?;
        need(
            seen.insert((&s.binary_id, &s.name)),
            "duplicate selected nextest identity",
        )?;
    }
    Ok(())
}
// Pinned upstream a9fef2964e34f64ed4fceeee7c0c3559ce560920,
// nextest-filtering/src/parsing/unicode_string.rs. Escape the exact matcher,
// never interpolate a name as expression syntax. Quotes and '(' are literals.
fn matcher(value: &str) -> String {
    let mut out = String::new();
    for c in value.chars() {
        match c {
            '\\' | ')' | ',' => {
                out.push('\\');
                out.push(c);
            }
            c if c.is_control() => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out
}
pub fn selection_filter(selected: &[Selected]) -> Result<String> {
    selection_valid(selected)?;
    Ok(selected
        .iter()
        .map(|s| {
            format!(
                "(binary_id(={}) & test(={}))",
                matcher(&s.binary_id),
                matcher(&s.name)
            )
        })
        .collect::<Vec<_>>()
        .join(" | "))
}
fn cargo_arguments(args: &[String]) -> Result<()> {
    let mut i = 0;
    let mut seen = BTreeSet::new();
    let mut metadata = BTreeSet::new();
    while i < args.len() {
        let flag = args[i].as_str();
        let takes_value = matches!(
            flag,
            "--binaries-metadata"
                | "--cargo-metadata"
                | "--target"
                | "--manifest-path"
                | "-p"
                | "--package"
                | "--test"
                | "--bin"
                | "--features"
        );
        need(
            takes_value
                || matches!(
                    flag,
                    "--offline"
                        | "--locked"
                        | "--workspace"
                        | "--all-targets"
                        | "--lib"
                        | "--bins"
                        | "--tests"
                        | "--all-features"
                        | "--no-default-features"
                ),
            "unsupported/selection-conflicting cargo argument",
        )?;
        if !matches!(flag, "-p" | "--package" | "--test" | "--bin") {
            need(seen.insert(flag), "duplicate cargo argument")?;
        }
        if takes_value {
            i += 1;
            need(
                args.get(i)
                    .is_some_and(|v| !v.is_empty() && !v.starts_with('-') && !v.contains('\0')),
                "missing cargo argument value",
            )?;
            if flag.ends_with("-metadata") {
                metadata.insert(flag);
            }
        }
        i += 1;
    }
    need(
        metadata.is_empty() || metadata.len() == 2,
        "metadata arguments must be paired",
    )
}
pub fn run_plan(cargo_args: &[String], selected: &[Selected]) -> Result<Vec<String>> {
    cargo_arguments(cargo_args)?;
    let filter = selection_filter(selected)?;
    let mut args = vec!["nextest".into(), "run".into()];
    args.extend_from_slice(cargo_args);
    args.extend(
        [
            "--user-config-file",
            "none",
            "--profile",
            "default",
            "--ignore-default-filter",
            "--run-ignored",
            "all",
            "--no-tests",
            "fail",
            "--no-fail-fast",
            "--retries",
            "0",
            "-E",
        ]
        .map(str::to_owned),
    );
    args.push(filter);
    args.extend(
        [
            "--success-output",
            "final",
            "--no-output-indent",
            "--message-format",
            "libtest-json-plus",
            "--message-format-version",
            "0.1",
        ]
        .map(str::to_owned),
    );
    Ok(args)
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Termination {
    pub exit_code: Option<i32>,
    pub signal: Option<String>,
    pub error: Option<String>,
}
impl Termination {
    pub fn successful(&self) -> bool {
        self.exit_code == Some(0) && self.signal.is_none() && self.error.is_none()
    }
}
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct TestResult {
    pub binary_id: String,
    pub name: String,
    pub status: String,
}
pub fn results(
    list: &[u8],
    selected: &[Selected],
    argv: &[String],
    termination: &Termination,
    stdout: &[u8],
    _stderr: &[u8],
) -> Result<Vec<TestResult>> {
    selection_valid(selected)?;
    need(
        termination.exit_code.is_some_and(|code| code >= 0)
            && termination.signal.is_none()
            && termination.error.is_none(),
        "unknown/incomplete native termination",
    )?;
    let option_at = argv
        .iter()
        .position(|s| s == "--user-config-file")
        .ok_or("missing nextest execution protocol")?;
    need(
        option_at >= 2 && argv[0] == "nextest" && argv[1] == "run",
        "wrong nextest command",
    )?;
    need(
        run_plan(&argv[2..option_at], selected)? == argv,
        "nextest execution differs from exact-selection protocol",
    )?;
    let (inventory, suites) = list_rows(list)?;
    let listed: BTreeMap<(&str, &str), &TestRow> = inventory
        .tests
        .iter()
        .map(|row| ((row.binary_id.as_str(), row.name.as_str()), row))
        .collect();
    let suite_by_id: BTreeMap<&str, &Suite> = suites
        .iter()
        .map(|suite| (suite.binary_id.as_str(), suite))
        .collect();
    let mut by_output = BTreeMap::new();
    let mut expected: BTreeMap<String, (&Suite, Vec<&TestRow>)> = BTreeMap::new();
    for s in selected {
        let row = *listed
            .get(&(s.binary_id.as_str(), s.name.as_str()))
            .ok_or("unknown selected nextest test")?;
        need(!row.ignored, "ignored selected nextest test")?;
        by_output.insert(row.output_name.clone(), row);
        let meta = *suite_by_id
            .get(row.binary_id.as_str())
            .ok_or("missing suite metadata")?;
        let own = expected
            .entry(meta.key.clone())
            .or_insert((meta, Vec::new()));
        need(
            own.0.binary_id == meta.binary_id,
            "ambiguous nextest suite identity",
        )?;
        own.1.push(row);
    }
    let raw = std::str::from_utf8(stdout).map_err(|e| e.to_string())?;
    need(raw.ends_with('\n'), "truncated nextest JSON line")?;
    let mut active = BTreeMap::new();
    let mut started = BTreeSet::new();
    let mut finished: BTreeMap<String, String> = BTreeMap::new();
    for line in raw.lines().filter(|s| !s.trim().is_empty()) {
        let event = parse_json(line.as_bytes())?;
        if event["type"] == "suite" {
            let key = format!(
                "{}::{}",
                text(&event["nextest"]["crate"])?,
                text(&event["nextest"]["test_binary"])?
            );
            let (suite, own) = expected.get(&key).ok_or("unknown nextest suite identity")?;
            need(
                event["nextest"]["kind"] == suite.kind,
                "wrong nextest suite kind",
            )?;
            if event["event"] == "started" {
                need(
                    !active.contains_key(&key)
                        && number(&event["test_count"])? == (own.len() + suite.ignored) as u64,
                    "duplicate/incorrect nextest suite start",
                )?;
                active.insert(key, false);
            } else {
                need(
                    active.get(&key) == Some(&false),
                    "incomplete/duplicate suite result",
                )?;
                let passed = number(&event["passed"])?;
                let failed = number(&event["failed"])?;
                need(
                    passed.checked_add(failed) == Some(own.len() as u64)
                        && number(&event["ignored"])? == suite.ignored as u64
                        && number(&event["measured"])? == 0
                        && number(&event["filtered_out"])?
                            == (suite.total - own.len() - suite.ignored) as u64,
                    "nextest suite result count mismatch",
                )?;
                let statuses = own
                    .iter()
                    .map(|r| finished.get(&r.output_name))
                    .collect::<Vec<_>>();
                need(
                    statuses.iter().all(|s| s.is_some())
                        && statuses
                            .iter()
                            .filter(|s| s.is_some_and(|v| v == "passed"))
                            .count() as u64
                            == passed
                        && statuses
                            .iter()
                            .filter(|s| s.is_some_and(|v| v == "failed"))
                            .count() as u64
                            == failed,
                    "suite totals do not match individual results",
                )?;
                need(
                    event["event"] == if failed == 0 { "ok" } else { "failed" },
                    "nextest suite status mismatch",
                )?;
                active.insert(key, true);
            }
        } else {
            need(event["type"] == "test", "unknown nextest event type")?;
            let name = text(&event["name"])?;
            let test = by_output.get(name).ok_or("unexpected test result")?;
            let suite = *suite_by_id
                .get(test.binary_id.as_str())
                .ok_or("missing suite")?;
            need(
                active.get(&suite.key) == Some(&false),
                "test outside active suite",
            )?;
            if event["event"] == "started" {
                need(started.insert(name.to_owned()), "duplicate test start")?;
            } else {
                need(
                    started.contains(name) && !finished.contains_key(name),
                    "missing start/duplicate test result",
                )?;
                let status = match text(&event["event"])? {
                    "ok" => "passed",
                    "failed" => "failed",
                    _ => return Err("unknown test terminal event".into()),
                };
                finished.insert(name.into(), status.into());
            }
        }
    }
    need(
        finished.len() == selected.len()
            && active.len() == expected.len()
            && active.values().all(|v| *v),
        "missing/incomplete selected nextest execution",
    )?;
    let has_failure = finished.values().any(|s| s == "failed");
    need(
        (termination.exit_code == Some(0)) != has_failure,
        "native exit and test results disagree",
    )?;
    selected
        .iter()
        .map(|s| {
            let row = *listed
                .get(&(s.binary_id.as_str(), s.name.as_str()))
                .ok_or("missing selected identity")?;
            Ok(TestResult {
                binary_id: s.binary_id.clone(),
                name: s.name.clone(),
                status: finished[&row.output_name].clone(),
            })
        })
        .collect()
}

pub fn parse_request(bytes: &[u8]) -> Result<Value> {
    let packet = decode_packet(bytes)?;
    let h = &packet.header;
    need(
        h["kind"] == "nextest_parser_request",
        "wrong parser request kind",
    )?;
    let operation = text(&h["operation"])?;
    let mut response =
        json!({"schema_version":1,"kind":"nextest_parser_response","operation":operation});
    match operation {
        "inventory" => {
            exact_keys(h, &["schema_version", "kind", "operation", "chunks"])?;
            roles(&packet, &["list"])?;
            let value = inventory(&packet.chunks["list"])?;
            response["tests"] = serde_json::to_value(value.tests).map_err(|e| e.to_string())?;
            response["targets"] = json!(value.targets);
        }
        "run_plan" => {
            exact_keys(
                h,
                &[
                    "schema_version",
                    "kind",
                    "operation",
                    "chunks",
                    "cargo_args",
                    "selected",
                ],
            )?;
            roles(&packet, &[])?;
            let selected: Vec<Selected> =
                serde_json::from_value(h["selected"].clone()).map_err(|e| e.to_string())?;
            response["argv"] = json!(run_plan(&strings(&h["cargo_args"])?, &selected)?);
        }
        "results" => {
            exact_keys(
                h,
                &[
                    "schema_version",
                    "kind",
                    "operation",
                    "chunks",
                    "selected",
                    "argv",
                    "termination",
                ],
            )?;
            roles(&packet, &["list", "stdout", "stderr"])?;
            let selected: Vec<Selected> =
                serde_json::from_value(h["selected"].clone()).map_err(|e| e.to_string())?;
            let termination: Termination =
                serde_json::from_value(h["termination"].clone()).map_err(|e| e.to_string())?;
            response["results"] = json!(results(
                &packet.chunks["list"],
                &selected,
                &strings(&h["argv"])?,
                &termination,
                &packet.chunks["stdout"],
                &packet.chunks["stderr"]
            )?);
            response["termination"] = h["termination"].clone();
        }
        _ => return Err("unknown parser operation".into()),
    }
    Ok(response)
}

pub fn qualification_rust(qualification: &Value) -> Result<&Value> {
    need(
        qualification["schema_version"] == 1
            && qualification["kind"] == "reference_evidence_qualification",
        "unsupported qualification",
    )?;
    let rust = &qualification["languages"]["rust"];
    need(
        rust["profile"] == "reference"
            && rust["pins"]["rustc"] == "1.97.1"
            && rust["pins"]["nextest"] == "0.9.140"
            && rust["pins"]["format"] == "libtest-json-plus"
            && rust["pins"]["format_version"] == "0.1",
        "unsupported Rust qualification pins/profile",
    )?;
    need(
        rust["sources"].as_array().is_some_and(|v| !v.is_empty())
            && rust["tests"].as_array().is_some_and(|v| !v.is_empty()),
        "empty qualification source/test mapping",
    )?;
    Ok(rust)
}

/// Bind Cargo's actual package and target source to the reviewed standalone
/// fixture. This pure check consumes same-run metadata; it never finds a
/// project by package/test name or substitutes another directory's sources.
pub fn reference_metadata(bytes: &[u8], root: &str, cwd: &str) -> Result<()> {
    let root = std::path::Path::new(root);
    let fixture = root.join("rust-fixture");
    need(
        root.is_absolute() && std::path::Path::new(cwd) == fixture,
        "reference cwd must be the reviewed rust-fixture directory",
    )?;
    let metadata = parse_json(bytes)?;
    need(
        metadata["version"] == 1 && metadata["workspace_root"] == cwd,
        "Cargo workspace differs from reviewed fixture",
    )?;
    let packages = metadata["packages"]
        .as_array()
        .ok_or("missing Cargo packages")?;
    need(
        packages.len() == 1,
        "reference requires exactly one Cargo package",
    )?;
    let package = &packages[0];
    let id = text(&package["id"])?;
    need(
        package["name"] == "keelume-reference-fixture"
            && package["version"] == "0.1.0"
            && package["source"].is_null()
            && package["manifest_path"] == fixture.join("Cargo.toml").to_string_lossy().as_ref()
            && package["dependencies"] == json!([]),
        "Cargo package/manifest differs from reviewed fixture",
    )?;
    need(
        metadata["workspace_members"] == json!([id])
            && metadata["workspace_default_members"] == json!([id])
            && metadata["resolve"]["root"] == id,
        "Cargo selection differs from reviewed fixture package",
    )?;
    let targets = package["targets"]
        .as_array()
        .ok_or("missing Cargo targets")?;
    need(
        targets.len() == 1,
        "reference requires exactly one Cargo target",
    )?;
    let target = &targets[0];
    need(
        target["name"] == "keelume_reference_fixture"
            && target["kind"] == json!(["lib"])
            && target["crate_types"] == json!(["lib"])
            && target["test"] == true
            && target["src_path"] == fixture.join("src/lib.rs").to_string_lossy().as_ref(),
        "Cargo target source differs from reviewed fixture",
    )
}

/// The outer framing belongs to NG-006. Root is transported unchanged; no root
/// reconstruction or Evidence satisfaction decision is made by this adapter.
pub fn adapt_nextest(bytes: &[u8], qualification_bytes: &[u8]) -> Result<Value> {
    let qualification = parse_json(qualification_bytes)?;
    let cut = bytes
        .iter()
        .position(|b| *b == b'\n')
        .ok_or("missing evidence header")?;
    let h = parse_json(&bytes[..cut])?;
    need(
        h["schema_version"] == 1 && h["kind"] == "evidence_adapter_input",
        "wrong evidence adapter input",
    )?;
    exact_keys(
        &h,
        &[
            "schema_version",
            "kind",
            "native",
            "run_binding_root",
            "stdout_length",
            "stderr_length",
        ],
    )?;
    let native = &h["native"];
    exact_keys(
        native,
        &[
            "schema_version",
            "kind",
            "role",
            "launch",
            "started_unix_ms",
            "ended_unix_ms",
            "elapsed_ms",
            "termination",
            "exit_code",
            "signal",
            "child_reaped",
            "termination_error",
            "stdin_complete",
            "stdout",
            "stderr",
        ],
    )?;
    let launch = &native["launch"];
    exact_keys(
        launch,
        &[
            "executable",
            "argv",
            "cwd",
            "environment",
            "executable_digest",
            "pid",
            "spawn_error",
        ],
    )?;
    text(&launch["executable"])?;
    text(&launch["cwd"])?;
    text(&launch["executable_digest"])?;
    strings(&launch["argv"])?;
    need(
        launch["environment"]
            .as_object()
            .is_some_and(|env| env.values().all(Value::is_string)),
        "invalid native environment observation",
    )?;
    for field in ["started_unix_ms", "ended_unix_ms", "elapsed_ms"] {
        number(&native[field])?;
    }

    need(
        native["schema_version"] == 1
            && native["kind"] == "evidence_process_observation"
            && native["role"] == "native"
            && native["termination"] == "exited"
            && native["child_reaped"] == true
            && native["stdin_complete"] == true
            && native["termination_error"].is_null()
            && native["signal"].is_null()
            && native["exit_code"].as_i64().is_some()
            && native["launch"]["pid"].as_u64().is_some()
            && native["launch"]["spawn_error"].is_null(),
        "unknown/incomplete outer native process",
    )?;
    for role in ["stdout", "stderr"] {
        let stream = &native[role];
        exact_keys(
            stream,
            &[
                "bytes_observed",
                "bytes_retained",
                "eof",
                "capture_error",
                "limit_exceeded",
                "digest",
                "digest_scope",
            ],
        )?;

        need(
            stream["eof"] == true
                && stream["capture_error"].is_null()
                && stream["limit_exceeded"] == false
                && stream["digest_scope"] == "complete"
                && stream["bytes_observed"] == stream["bytes_retained"]
                && stream["bytes_retained"] == h[format!("{role}_length")],
            "incomplete outer native stream",
        )?;
    }
    let stdout_len = usize::try_from(number(&h["stdout_length"])?).map_err(|e| e.to_string())?;
    let stderr_len = usize::try_from(number(&h["stderr_length"])?).map_err(|e| e.to_string())?;
    let start = cut + 1;
    let middle = start
        .checked_add(stdout_len)
        .ok_or("evidence length overflow")?;
    let end = middle
        .checked_add(stderr_len)
        .ok_or("evidence length overflow")?;
    need(end == bytes.len(), "incomplete/trailing evidence bytes")?;
    let stdout = bytes
        .get(start..middle)
        .ok_or("truncated evidence stdout")?;
    let stderr = bytes.get(middle..end).ok_or("truncated evidence stderr")?;
    need(
        h["native"]["stdout"]["digest"] == digest(stdout)
            && h["native"]["stderr"]["digest"] == digest(stderr),
        "evidence raw digest mismatch",
    )?;
    let root = text(&h["run_binding_root"])?;
    need(
        root.len() == 71
            && root.starts_with("sha256:")
            && root[7..]
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
        "invalid run binding root",
    )?;
    let rust = qualification_rust(&qualification)?;
    let packet = decode_packet(stdout)?;
    let capture = &packet.header;
    need(
        capture["kind"] == "nextest_capture" && capture["wrapper_version"] == VERSION,
        "unsupported native wrapper",
    )?;
    let mut tests = Vec::new();
    let mut limitations = vec!["Exact assertions are inferred only from the fixed reviewed fixture, matching source/profile and this complete successful run; not a runtime counter or lower bound.".to_owned(),"Child self-report and reference qualification are not authentication of arbitrary adapters.".into()];
    let qualified = (|| -> Result<()> {
        need(
            capture["profile"] == rust["profile"]
                && capture["source_digests"] == rust["sources"]
                && capture["final_source_digests"] == rust["sources"],
            "source/profile mismatch or drift",
        )?;
        need(
            capture["qualification_digest"] == digest(qualification_bytes),
            "qualification mismatch",
        )?;
        need(
            native["exit_code"] == 0,
            "outer native failed; assertion count unobserved",
        )?;
        need(
            capture["environment"]["KEELUME_REFERENCE_CASE"] == "success",
            "unqualified fixture environment",
        )?;
        for (name, prefix) in [
            ("cargo", "cargo 1.97.1 "),
            ("rustc", "rustc 1.97.1 "),
            ("nextest", "cargo-nextest 0.9.140 "),
        ] {
            let tool = &capture["tool_observations"][name];
            need(
                tool["version"]
                    .as_str()
                    .is_some_and(|s| s == prefix.trim_end() || s.starts_with(prefix))
                    && tool["digest"] == tool["final_digest"]
                    && text(&tool["digest"])?.starts_with("sha256:"),
                "unsupported/changed child tool",
            )?;
        }
        let stages = capture["stages"]
            .as_array()
            .ok_or("missing capture stages")?;
        need(stages.len() == 7, "incomplete native stages")?;
        for (stage, role) in stages.iter().zip([
            "cargo_version",
            "rustc_version",
            "nextest_version",
            "metadata",
            "binaries",
            "list",
            "run",
        ]) {
            need(stage["role"] == role, "wrong native stage order")?;
            let term: Termination =
                serde_json::from_value(stage["termination"].clone()).map_err(|e| e.to_string())?;
            need(
                term.successful(),
                "native child did not complete successfully; assertion count unobserved",
            )?;
            need(
                packet.chunks.contains_key(&format!("{role}.stdout"))
                    && packet.chunks.contains_key(&format!("{role}.stderr")),
                "missing native stage raw",
            )?;
        }
        need(packet.chunks.len() == 14, "extra native chunks")?;
        reference_metadata(
            &packet.chunks["metadata.stdout"],
            text(&capture["qualification_root"])?,
            text(&capture["cwd"])?,
        )?;
        let manifest = std::path::Path::new(text(&capture["cwd"])?).join("Cargo.toml");
        for (index, tool) in [(3, "cargo"), (4, "nextest")] {
            let argv = strings(&stages[index]["argv"])?;
            let manifests = argv
                .windows(2)
                .filter(|pair| pair[0] == "--manifest-path")
                .map(|pair| pair[1].as_str())
                .collect::<Vec<_>>();
            need(
                stages[index]["executable"] == capture["tool_observations"][tool]["path"]
                    && manifests == vec![manifest.to_string_lossy().as_ref()],
                "native build did not select the reviewed fixture manifest",
            )?;
        }
        for (index, name) in [(0, "cargo"), (1, "rustc"), (2, "nextest")] {
            let raw_version =
                std::str::from_utf8(&packet.chunks[&format!("{name}_version.stdout")])
                    .map_err(|e| e.to_string())?
                    .trim();
            need(
                capture["tool_observations"][name]["version"] == raw_version
                    && stages[index]["executable"] == capture["tool_observations"][name]["path"],
                "tool version/executable differs from same-run original",
            )?;
        }

        let selected: Vec<Selected> =
            serde_json::from_value(capture["selected"].clone()).map_err(|e| e.to_string())?;
        let run = &stages[6];
        let termination =
            serde_json::from_value(run["termination"].clone()).map_err(|e| e.to_string())?;
        let listed = inventory(&packet.chunks["list.stdout"])?;
        let binaries = capture["binaries"]
            .as_array()
            .ok_or("missing binary observations")?;
        let mut seen_binaries = BTreeSet::new();
        for binary in binaries {
            let id = text(&binary["binary_id"])?;
            need(
                seen_binaries.insert(id)
                    && binary["digest"] == binary["final_digest"]
                    && text(&binary["digest"])?.starts_with("sha256:"),
                "duplicate/changed native binary",
            )?;
            need(
                listed
                    .tests
                    .iter()
                    .any(|test| test.binary_id == id && binary["path"] == test.binary_path),
                "unbound native binary",
            )?;
        }
        need(
            listed.tests.iter().all(|test| {
                binaries
                    .iter()
                    .any(|b| b["binary_id"] == test.binary_id && b["path"] == test.binary_path)
            }),
            "missing native binary",
        )?;
        let parsed = results(
            &packet.chunks["list.stdout"],
            &selected,
            &strings(&run["argv"])?,
            &termination,
            &packet.chunks["run.stdout"],
            &packet.chunks["run.stderr"],
        )?;
        let mut mappings = BTreeMap::new();
        let mut test_ids = BTreeSet::new();
        for mapping in rust["tests"].as_array().ok_or("missing mappings")? {
            exact_keys(
                mapping,
                &["verification_id", "binary_id", "name", "assertions"],
            )?;
            let id = (
                text(&mapping["binary_id"])?.to_owned(),
                text(&mapping["name"])?.to_owned(),
            );
            need(
                number(&mapping["assertions"])? > 0
                    && test_ids.insert((text(&mapping["verification_id"])?.to_owned(), id.clone()))
                    && mappings.insert(id, mapping).is_none(),
                "duplicate/zero assertion mapping",
            )?;
        }
        for result in parsed {
            let mapping = mappings
                .get(&(result.binary_id.clone(), result.name.clone()))
                .ok_or("unknown reference test; assertion count unobserved")?;
            need(
                result.status == "passed",
                "native test failed; assertion count unobserved",
            )?;
            tests.push(json!({"verification_id":mapping["verification_id"],"test_id":format!("{}${}",result.binary_id,result.name),"termination":"passed","assertions":mapping["assertions"]}));
        }
        Ok(())
    })();
    if let Err(error) = qualified {
        tests.clear();
        limitations.push(format!("No assertion rows emitted: {error}. Original native packet retains the observed result."));
    }
    Ok(
        json!({"protocol":"keelume/1","schema_version":1,"kind":"neutral_evidence_observation","run_binding_root":root,
        "native_stdout_digest":digest(stdout),"native_stderr_digest":digest(stderr),
        "native_version":{"status":"observed","value":capture["wrapper_version"],"source":"native_self_report"},
        "adapter_version":{"status":"observed","value":VERSION,"source":"adapter_self_report"},"tests":tests,"limitations":limitations}),
    )
}
