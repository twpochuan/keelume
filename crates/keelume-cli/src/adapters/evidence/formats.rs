//! The outputs of checks to their cases (EVID-03), from bytes that the caller read. Each reader
//! keeps the cases in the order the output reports them, a repeated ID too, and returns `None`
//! for an output that is malformed in its format. No I/O.

use keelume_model::records::{CaseResult, Format, Outcome};
use serde::Deserialize;
use std::collections::BTreeMap;

/// The cases of an output in `format`, or `None` when it does not decode.
pub(crate) fn cases(format: &Format, bytes: &[u8]) -> Option<Vec<CaseResult>> {
    match format {
        Format::Junit => junit(bytes),
        Format::GoTest => go_test(bytes),
        Format::CratelensV2 => cratelens(bytes),
    }
}

/// JUnit XML of cargo-nextest, pytest or vitest: each `<testcase>`, named
/// `<classname>::<name>`, or `name` without a classname. A `<failure>` fails it; else an
/// `<error>` errs and a `<skipped>`, pytest's xfail too, skips it. roxmltree refuses a DOCTYPE,
/// so no entity is ever declared or expanded.
fn junit(bytes: &[u8]) -> Option<Vec<CaseResult>> {
    let document = roxmltree::Document::parse(std::str::from_utf8(bytes).ok()?).ok()?;
    let root = document.root_element();
    if !root.has_tag_name("testsuite") && !root.has_tag_name("testsuites") {
        return None;
    }
    let mut cases = Vec::new();
    for case in document
        .descendants()
        .filter(|n| n.has_tag_name("testcase"))
    {
        let name = case.attribute("name").filter(|name| !name.is_empty())?;
        let id = match case.attribute("classname") {
            Some(classname) if !classname.is_empty() => format!("{classname}::{name}"),
            _ => name.to_owned(),
        };
        let has = |tag: &str| case.children().any(|child| child.has_tag_name(tag));
        let outcome = match () {
            _ if has("failure") => Outcome::Fail,
            _ if has("error") => Outcome::Error,
            _ if has("skipped") => Outcome::Skip,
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

/// The cases of `go test -json` output, each line that is not blank a JSON object: each test,
/// `<Package>::<Test>`, by its final `pass`, `fail` or `skip`, and erring until then. Every
/// test of a package whose result line says `(cached)` skips, as it did not run now. A package
/// that failed with no failed test, as on a build failure, adds an errored case `<Package>`.
fn go_test(bytes: &[u8]) -> Option<Vec<CaseResult>> {
    let mut cases: Vec<CaseResult> = Vec::new();
    // Each test that runs, by ID, to the index of its case until its final action.
    let mut running = BTreeMap::new();
    let (mut cached, mut failed) = (Vec::new(), Vec::new());
    let lines = bytes.split(|byte| *byte == b'\n');
    for line in lines.filter(|line| !line.trim_ascii().is_empty()) {
        // serde would read a struct from an array of its fields too, which no event is.
        line.trim_ascii_start().starts_with(b"{").then_some(())?;
        let event: Event = serde_json::from_slice(line).ok()?;
        if event.package.is_empty()
            && (!event.test.is_empty() || !event.action.starts_with("build-"))
        {
            return None;
        }
        if event.test.is_empty() {
            // A package's own events: its result line, then its final action.
            if event.output.contains("\t(cached)") {
                cached.push(format!("{}::", event.package));
            } else if event.action == "fail" {
                failed.push(event.package);
            }
            continue;
        }
        let id = format!("{}::{}", event.package, event.test);
        let outcome = match event.action.as_str() {
            "run" => {
                running.insert(id.clone(), cases.len());
                let outcome = Outcome::Error;
                cases.push(CaseResult { id, outcome });
                continue;
            }
            "pass" => Outcome::Pass,
            "fail" => Outcome::Fail,
            "skip" => Outcome::Skip,
            _ => continue,
        };
        match running.remove(&id) {
            Some(index) => cases[index].outcome = outcome,
            None => cases.push(CaseResult { id, outcome }),
        }
    }
    for package in failed {
        let prefix = format!("{package}::");
        let mut tests = cases.iter().filter(|case| case.id.starts_with(&prefix));
        if !tests.any(|case| case.outcome == Outcome::Fail) {
            let outcome = Outcome::Error;
            cases.push(CaseResult {
                id: package,
                outcome,
            });
        }
    }
    for case in &mut cases {
        if cached
            .iter()
            .any(|prefix| case.id.starts_with(prefix.as_str()))
        {
            case.outcome = Outcome::Skip;
        }
    }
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
fn cratelens(bytes: &[u8]) -> Option<Vec<CaseResult>> {
    bytes.trim_ascii_start().starts_with(b"{").then_some(())?;
    let lens: Lens = serde_json::from_slice(bytes).ok()?;
    let outcome = match (lens.schema_version, lens.gating, lens.verdict.as_str()) {
        (2, true, "PASS") => Outcome::Pass,
        (2, _, "VIOLATION") => Outcome::Fail,
        _ => Outcome::Error,
    };
    Some(vec![CaseResult {
        id: String::new(),
        outcome,
    }])
}

mod tests;
