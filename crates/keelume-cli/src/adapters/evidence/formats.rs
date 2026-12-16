//! Decode native reports without merging repeated cases or joining their ID fields.

use keelume_model::records::{CaseResult, Format, Outcome};
use serde::Deserialize;
use std::collections::BTreeMap;

/// The cases of an output in `format`, or `None` when it does not decode.
pub(crate) fn cases(format: &Format, bytes: &[u8]) -> Option<Vec<CaseResult>> {
    // Validate even fields that a reader ignores.
    let text = std::str::from_utf8(bytes).ok()?;
    match format {
        Format::Junit => junit(text),
        Format::GoTest => go_test(text),
        Format::CratelensV2 => cratelens(text),
    }
}

/// Parse XML without a DOCTYPE or an alternate character encoding.
fn utf8_xml(text: &str) -> Option<roxmltree::Document<'_>> {
    let document = roxmltree::Document::parse(text).ok()?;
    // roxmltree consumes text and ignores the declared byte encoding. A different
    // encoding can give a different case name even when the bytes are valid UTF-8.
    let start = text.strip_prefix('\u{feff}').unwrap_or(text);
    if let Some(rest) = start.strip_prefix("<?xml")
        && rest.starts_with([' ', '\t', '\n', '\r'])
        && let Some((_, attr)) = rest.split_once("?>")?.0.split_once("encoding")
    {
        let value = attr
            .trim_ascii_start()
            .strip_prefix('=')?
            .split_ascii_whitespace()
            .next()?;
        if attr.contains("encoding")
            || !(value.eq_ignore_ascii_case("'UTF-8'") || value.eq_ignore_ascii_case("\"UTF-8\""))
        {
            return None;
        }
    }
    Some(document)
}

/// In JUnit XML from cargo-nextest, pytest or Vitest, either field can contain `::`.
fn junit(text: &str) -> Option<Vec<CaseResult>> {
    let document = utf8_xml(text)?;
    let root = document.root_element();
    if !root.has_tag_name("testsuite") && !root.has_tag_name("testsuites") {
        return None;
    }
    let mut cases = Vec::new();
    for case in document
        .descendants()
        .filter(|n| n.has_tag_name("testcase"))
    {
        // A lookup by local name alone can select a prefixed extension first.
        let plain = |key: &str| {
            case.attributes()
                .find(|attr| attr.namespace().is_none() && attr.name() == key)
                .map(|attr| attr.value())
        };
        let name = plain("name").filter(|name| !name.is_empty())?;
        let id = (
            plain("classname").unwrap_or_default().to_owned(),
            name.to_owned(),
        );
        let has = |tag: &str| case.children().any(|child| child.has_tag_name(tag));
        // A reporter can list an unexecuted case without a skipped child.
        let status = plain("status");
        let disabled = status == Some("disabled")
            || (status == Some("notrun") && plain("result") == Some("suppressed"));
        let outcome = match () {
            _ if has("failure") => Outcome::Fail,
            _ if has("error") => Outcome::Error,
            _ if has("skipped") || disabled => Outcome::Skip,
            _ => Outcome::Pass,
        };
        cases.push(CaseResult { id, outcome });
    }
    Some(cases)
}

/// One line of `go test -json` (`go doc test2json`). The reader needs these four fields and
/// ignores the others, those that later Go releases add included.
#[derive(Deserialize, Default)]
#[serde(default, rename_all = "PascalCase")]
struct Event {
    action: String,
    package: String,
    test: String,
    output: String,
}

/// Go can interleave packages and replay test passes before reporting a cache hit.
/// Leave each pass unfinished until its own package ends.
#[derive(Default)]
struct Package {
    running: BTreeMap<String, usize>,
    passes: Vec<usize>,
    failed_test: bool,
    cached: bool,
}

fn go_test(text: &str) -> Option<Vec<CaseResult>> {
    let mut cases: Vec<CaseResult> = Vec::new();
    let mut packages = BTreeMap::<String, Package>::new();
    let mut errors = Vec::new();
    for line in text.lines().filter(|line| !line.trim_ascii().is_empty()) {
        // serde would read a struct from an array of its fields too, which no event is.
        line.trim_ascii_start().starts_with('{').then_some(())?;
        let event: Event = serde_json::from_str(line).ok()?;
        let name = event.package;
        let action = event.action.as_str();
        if event.test.is_empty() && action.starts_with("build-") {
            continue;
        }
        // Missing fields default to empty strings. Only build events may omit the package.
        if action.trim().is_empty() || name.is_empty() {
            return None;
        }
        let state = packages.entry(name.clone()).or_default();
        if event.test.is_empty() {
            if action == "start" {
                // A new run cannot finish an earlier one. Pending cases stay errors.
                *state = Package::default();
            } else if action == "output"
                && let Some(time) = event.output.strip_prefix(&format!("ok  \t{name}\t"))
            {
                state.cached = time.split_ascii_whitespace().next() == Some("(cached)");
            } else if matches!(action, "pass" | "fail" | "skip") {
                let done = std::mem::take(state);
                let skip = done.cached || action == "skip";
                for index in done.passes {
                    cases[index].outcome = if skip { Outcome::Skip } else { Outcome::Pass };
                }
                if action == "fail" && !done.failed_test {
                    errors.push(CaseResult {
                        id: (name, String::new()),
                        outcome: Outcome::Error,
                    });
                }
            }
            continue;
        }
        let index = match action {
            "run" => {
                state.running.insert(event.test.clone(), cases.len());
                cases.len()
            }
            "pass" | "fail" | "skip" => state.running.remove(&event.test).unwrap_or(cases.len()),
            _ => continue,
        };
        if index == cases.len() {
            cases.push(CaseResult {
                id: (name, event.test),
                outcome: Outcome::Error,
            });
        }
        match action {
            "pass" => state.passes.push(index),
            "fail" => {
                state.failed_test = true;
                cases[index].outcome = Outcome::Fail;
            }
            "skip" => cases[index].outcome = Outcome::Skip,
            _ => {}
        }
    }
    cases.extend(errors);
    Some(cases)
}

/// The top-level fields of `cratelens check --format json` that its verdict needs.
#[derive(Deserialize)]
struct Lens {
    schema_version: u64,
    gating: bool,
    verdict: String,
}

/// A CrateLens report, a JSON object, as one case with an empty ID: passed on a gating schema 2
/// `PASS`, failed on a schema 2 `VIOLATION` whether it gates or not, else errored.
fn cratelens(text: &str) -> Option<Vec<CaseResult>> {
    text.trim_ascii_start().starts_with('{').then_some(())?;
    let lens: Lens = serde_json::from_str(text).ok()?;
    let outcome = match (lens.schema_version, lens.gating, lens.verdict.as_str()) {
        (2, true, "PASS") => Outcome::Pass,
        (2, _, "VIOLATION") => Outcome::Fail,
        _ => Outcome::Error,
    };
    Some(vec![CaseResult {
        id: (String::new(), String::new()),
        outcome,
    }])
}

mod tests;
