//! Both commands take a pair of commits. Only check accepts evidence.

use keelume_core::root::is_name;
use std::collections::BTreeSet;
use std::path::PathBuf;

pub(crate) enum Command {
    Help(String),
    Version,
    Compare(Options),
}

pub(crate) struct Options {
    pub check: bool,
    pub base: String,
    pub head: String,
    pub json: bool,
    pub evidence: Vec<(String, PathBuf)>,
    pub evidence_map: Option<PathBuf>,
}

// Flag, usage, and description come from the same list used to parse the command.
const COMMON: &[(&str, &str, &str)] = &[
    (
        "--base",
        "--base REF",
        "Required. Use the commit with the last accepted safeguards.",
    ),
    (
        "--head",
        "[--head REF]",
        "Candidate commit. Defaults to HEAD, excluding local edits.",
    ),
    (
        "--format",
        "[--format text|json]",
        "Print a text summary (default) or the full JSON report.",
    ),
];
const EVIDENCE: &[(&str, &str, &str)] = &[
    (
        "--evidence",
        "[--evidence CHECK=PATH]...",
        "Supply a native report. Repeat for more checks or shards.",
    ),
    (
        "--evidence-map",
        "[--evidence-map FILE]",
        "Match the commit, checks, report hashes and multiplicities.",
    ),
];

fn options(check: bool) -> &'static [(&'static str, &'static str, &'static str)] {
    if check { EVIDENCE } else { &[] }
}

fn help(check: bool) -> String {
    let name = if check { "check" } else { "impact" };
    let mut usage = format!("Usage: keelume {name}");
    let mut details = String::new();
    for (flag, spec, description) in COMMON.iter().chain(options(check)) {
        usage.push(' ');
        usage.push_str(spec);
        details.push_str(&format!("\n  {flag:<16} {description}"));
    }
    let comparison = "Use local commits, branches or tags. WORKTREE and path selectors are unsupported.\n\
        Replace accepted and candidate with the agreed base and the commit under review.\n\
        A base that predates a requirement cannot show its removal.\n\
        Comparing a commit with itself checks only its current policy.\n";
    let purpose = if check {
        "Read JUnit, go test -json or CrateLens reports for the candidate's commitments.\n\
         For supplied reports, verify that the job tested the exact commit under review.\n\
         Supply execution reports only. A test listing can also pass.\n\
         Keelume runs no tests and saves no results.\n\
         Without a map, imports are unbound. Verify the producer and final job separately.\n\
         JSON includes impact and the inputs for each requirement. Check failures on exit 2.\n\
         Exit 0: pass. 1: required failure. 2: missing, conflicting or review needed.\n\
         Exit 3: no usable report. Discard old results. Try impact for policy changes.\n\n\
         Example: keelume check --base accepted --head candidate --evidence unit=tests.xml --format json"
    } else {
        "List changes to commitments and required tests. Review removals and rewrites\n\
         against the original Git diff. Exit 0 means the comparison completed.\n\
         Exit 3 means the comparison was unavailable.\n\n\
         Example: keelume impact --base accepted --head candidate"
    };
    format!("{usage}\n{details}\n\n{comparison}\n{purpose}")
}

const HELP: &str = "Keep track of what your software is supposed to do.\n\n\
    Usage: keelume <command> [options]\n\n  \
    impact    Compare commitments and required tests in two Git commits.\n  \
    check     Show the same changes and check the supplied native reports.\n\n\
    Use keelume <command> --help for options or --version for the version and target.\n\
    To protect a behavior, commit .keelume/keelume.toml and\n\
    .keelume/invariants/INV-*.toml. See the Keelume README for an example.";

pub(crate) fn parse(args: &[&str]) -> Option<Command> {
    let (check, rest) = match args {
        ["-h" | "--help"] => return Some(Command::Help(HELP.to_owned())),
        ["-V" | "--version"] => return Some(Command::Version),
        ["impact", rest @ ..] => (false, rest),
        ["check", rest @ ..] => (true, rest),
        _ => return None,
    };
    if matches!(rest, ["--help" | "-h"]) {
        return Some(Command::Help(help(check)));
    }
    let (mut base, mut head, mut json) = (None, "HEAD", false);
    let mut evidence = Vec::new();
    let mut evidence_map = None;
    let mut seen = BTreeSet::new();
    let (pairs, extra) = rest.as_chunks::<2>();
    if !extra.is_empty() {
        return None;
    }
    for &[flag, value] in pairs {
        if value.is_empty()
            || (flag != "--evidence" && value.starts_with('-'))
            || !COMMON.iter().chain(options(check)).any(|s| s.0 == flag)
            || (flag != "--evidence" && !seen.insert(flag))
        {
            return None;
        }
        match flag {
            "--base" => base = Some(value),
            "--head" => head = value,
            "--format" if matches!(value, "text" | "json") => json = value == "json",
            "--evidence" => {
                let (id, path) = value.split_once('=')?;
                if id == "receipt" || !is_name(id) || path.is_empty() {
                    return None;
                }
                evidence.push((id.to_owned(), PathBuf::from(path)));
            }
            "--evidence-map" => evidence_map = Some(PathBuf::from(value)),
            _ => return None,
        }
    }
    if evidence_map.is_some() && evidence.is_empty() {
        return None;
    }
    Some(Command::Compare(Options {
        check,
        base: base?.to_owned(),
        head: head.to_owned(),
        json,
        evidence,
        evidence_map,
    }))
}
