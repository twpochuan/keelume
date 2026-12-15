//! The same option groups admit arguments and describe them in both help views.

use Count::{Optional, Repeated, Required};
use std::collections::BTreeSet;

pub(super) const BASE: &str = "HEAD";
pub(super) const WORKTREE: &str = "WORKTREE";
pub(super) const ACTIONS: &[&str] = &[
    "amend",
    "withdraw",
    "exception",
    "approve",
    "rebind",
    "release",
];

enum Count {
    Required,
    Optional,
    Repeated,
}

// Alternatives in the same group are mutually exclusive.
struct Group(Count, &'static [(&'static str, &'static str)]);

const ROOT: Group = Group(Optional, &[("--governance-dir", "DIR")]);
const FORMAT: Group = Group(Optional, &[("--format", "text|json|markdown")]);
const COVERAGE: Group = Group(Optional, &[("--coverage", "")]);
const DATE: Group = Group(Optional, &[("--as-of", "DATE")]);
const BY: Group = Group(Required, &[("--by", "ACTOR")]);

pub(super) struct Page {
    pub name: &'static str,
    summary: &'static str,
    options: &'static [Group],
    details: &'static str,
}

pub(super) const COMMANDS: &[Page] = &[
    Page {
        name: "init",
        summary: "Create a policy in a Git work tree.",
        options: &[Group(
            Optional,
            &[("--in-repo", ""), ("--governance-dir", "DIR")],
        )],
        details: INIT,
    },
    Page {
        name: "status",
        summary: "Inspect records, exceptions, deferred issues and pending work.",
        options: &[
            Group(Optional, &[("--compact", "")]),
            COVERAGE,
            Group(Optional, &[("--role", "maker|verifier|owner")]),
            DATE,
            FORMAT,
            ROOT,
        ],
        details: STATUS,
    },
    Page {
        name: "check",
        summary: "Check the selected commitments against the available evidence.",
        options: &[
            Group(Optional, &[("--base", "REF")]),
            Group(Optional, &[("--head", "REF|WORKTREE")]),
            Group(Repeated, &[("--wp", "ID")]),
            Group(Optional, &[("--plan", "ID"), ("--all-plans", "")]),
            Group(Optional, &[("--run", "")]),
            Group(Repeated, &[("--evidence", "CHECK=PATH|receipt=PATH")]),
            Group(Optional, &[("--evidence-map", "FILE")]),
            Group(Optional, &[("--explain-receipt", "PATH")]),
            Group(Optional, &[("--no-auto-receipts", "")]),
            COVERAGE,
            Group(Optional, &[("--allow-unconfigured", "")]),
            DATE,
            Group(Optional, &[("--report-dir", "DIR")]),
            FORMAT,
            ROOT,
        ],
        details: CHECK,
    },
    Page {
        name: "impact",
        summary: "Compare requirements and verification definitions at two commits.",
        options: &[FORMAT, ROOT],
        details: IMPACT,
    },
    Page {
        name: "decide",
        summary: "Write a numbered decision for a target and print its ID.",
        options: &[
            Group(Required, &[("--target", "ID")]),
            BY,
            Group(Required, &[("--reason", "TEXT")]),
            Group(Optional, &[("--scope", "TEXT")]),
            Group(Optional, &[("--valid-from", "DATE")]),
            Group(Optional, &[("--expires", "DATE")]),
            Group(Repeated, &[("--rebind", "FROM=TO")]),
            ROOT,
        ],
        details: DECIDE,
    },
    Page {
        name: "review",
        summary: "Write or replace one review seat for a Plan or work package.",
        options: &[
            Group(Required, &[("--plan", "ID"), ("--wp", "ID")]),
            Group(Required, &[("--seat", "SEAT")]),
            BY,
            Group(Required, &[("--requirement-coverage", "pass|fail")]),
            Group(Required, &[("--verification-sufficiency", "pass|fail")]),
            Group(Optional, &[("--spec-only", ""), ("--candidate", "REF")]),
            Group(Repeated, &[("--finding", "JSON")]),
            Group(Optional, &[("--notes", "TEXT")]),
            ROOT,
        ],
        details: REVIEW,
    },
    Page {
        name: "doctor",
        summary: "Show the Keelume version, native target and Git version.",
        options: &[],
        details: DOCTOR,
    },
];

pub(super) fn is_value(value: &str) -> bool {
    !value.is_empty() && !value.starts_with('-')
}

impl Page {
    pub(super) fn options<'a>(&self, args: &[&'a str]) -> Option<Vec<(&'a str, &'a str)>> {
        let mut args = args.iter().copied();
        let mut seen = BTreeSet::new();
        let mut values = Vec::new();
        while let Some(key) = args.next() {
            let (index, group, form) = self.options.iter().enumerate().find_map(|(i, group)| {
                let (_, form) = group.1.iter().find(|(name, _)| *name == key)?;
                Some((i, group, *form))
            })?;
            if !matches!(group.0, Repeated) && !seen.insert(index) {
                return None;
            }
            let value = if form.is_empty() {
                ""
            } else {
                // A check name in an evidence assignment may start with a dash.
                let value = args.next()?;
                if key != "--evidence" && !is_value(value) {
                    return None;
                }
                if matches!(
                    key,
                    "--role" | "--format" | "--requirement-coverage" | "--verification-sufficiency"
                ) && !form.split('|').any(|choice| choice == value)
                {
                    return None;
                }
                value
            };
            values.push((key, value));
        }
        self.options
            .iter()
            .enumerate()
            .all(|(i, g)| !matches!(g.0, Required) || seen.contains(&i))
            .then_some(values)
    }

    fn synopsis(&self, mut text: String) -> String {
        match self.name {
            "impact" => text.push_str(" <BASE> <HEAD>"),
            "decide" => text.push_str(&format!(" <{}>", ACTIONS.join("|"))),
            _ => (),
        }
        for Group(count, forms) in self.options {
            let choices = forms
                .iter()
                .map(|(key, value)| {
                    if value.is_empty() {
                        key.to_string()
                    } else {
                        format!("{key} {value}")
                    }
                })
                .collect::<Vec<_>>()
                .join(" | ");
            let group = match count {
                Required if forms.len() > 1 => format!("({choices})"),
                Required => choices,
                Optional => format!("[{choices}]"),
                Repeated => format!("[{choices}]..."),
            };
            let width = text.lines().next_back().unwrap().len();
            text.push_str(if width + group.len() >= 92 {
                "\n                 "
            } else {
                " "
            });
            text.push_str(&group);
        }
        text
    }

    pub(super) fn help(&self) -> String {
        let usage = self.synopsis(format!("Usage: keelume {}", self.name));
        let notes = self
            .details
            .replace("{base}", BASE)
            .replace("{worktree}", WORKTREE);
        format!("{}\n\n{usage}\n\n{notes}", self.summary)
    }
}

pub(super) fn overview() -> String {
    let mut text = String::from(
        "Keelume checks project commitments, change scope and verification evidence.\n\nUsage: keelume <COMMAND>\n\nCommands:\n",
    );
    for page in COMMANDS {
        text.push_str(&format!("  {:<15}{}\n", page.name, page.summary));
        if !page.options.is_empty() {
            text.push_str(&page.synopsis("                ".into()));
            text.push('\n');
        }
    }
    text.push_str(
        "\nOptions:\n  -h, --help     Print help\n  -V, --version  Print version\n\n\
keelume <COMMAND> --help lists that command's options.\n\
keelume init --help shows a minimal configuration.\n\
keelume check --help explains comparisons and evidence.",
    );
    text
}

const INIT: &str = r#"  --in-repo             Use .keelume/ even if KEELUME_DIR is set, for init only.
  --governance-dir DIR  Use a directory in a separate Git work tree.

An existing policy is preserved. The default is KEELUME_DIR if set,
otherwise .keelume/. A new policy contains no checks or commitments.

Example for an existing Git project with Python 3, pytest and a test
named test_case_insensitive. Here KEELUME_DIR is unset and the policy
was created by keelume init --in-repo.

Append to .keelume/keelume.toml

[checks.unit]
command = ["python3", "-m", "pytest", "--junitxml=reports/tests.xml"]
format = "junit"
output = "reports/tests.xml"

Create .keelume/invariants/INV-search.toml

schema_version = 1
id = "INV-search"
revision = 1
title = "Search"
status = "active"
authority = "Maintainers"
beneficiaries = ["Readers"]
statement = "Search finds titles regardless of case."

[surface_checks]
search = ["unit:test_case_insensitive"]

Example .gitignore entries

/reports/tests.xml
__pycache__/
.pytest_cache/
/.keelume-local.toml
/.keelume/evidence/
/.keelume/.keelume.lock

The filename matches the invariant ID. In unit:test_case_insensitive,
unit names the check. The case must match one reported name or :: suffix.
init leaves .gitignore to you. Keep .keelume-local.toml untracked.
Use disposable check output. Keelume removes a previous output only
if Git ignores it and neither HEAD nor the index tracks it.

With HEAD available, keelume check --run runs the configured command.
If this run omits the required case, it gives INCOMPLETE (exit 2)."#;

const CHECK: &str = r#"Comparison
  --base REF               Baseline commit. Default {base}.
  --head REF|WORKTREE      Candidate. Default {worktree}.
  --plan ID                Select the Plan, its requirements and active WPs.
  --wp ID                  Select a work package and its requirements. Repeatable.
  --all-plans              Requires a policy and at least one --wp. Excludes --plan.
  --governance-dir DIR     External records use their own HEAD and working files.

WORKTREE includes staged, unstaged and visible untracked files. For changes
already committed, an earlier trusted base exposes changes since that commit.
The default selection includes active Plans and WPs. Explicit selections
replace that set. A WP alone omits its Plan. Active invariants still apply.
With WPs selected, changes must fit their combined allowed_paths.
For out_of_scope, compare the path in findings with the WPs in selection.targets.
An in-scope edit can still require a new review (stale_review).

Selection uses the Plans and WPs loaded for this check.
Keelume does not search other branches.
Use the agreed base to include committed changes.

With --all-plans, check every active Plan and each named WP's parent.
Withdrawn WPs and parents cannot be named. Keep all active WPs' requirements.
Only named WPs grant paths and need implementation reviews. See omitted_active_wp.
A changed path shared by a named WP and an omitted active WP
gives unselected_overlap (exit 2). This alone allows checks to run.
A change outside all named WPs gives out_of_scope and blocks --run.

Evidence
  --run                    Request execution of the selected, unwaived checks.
  --evidence CHECK=PATH    Import a native report. Repeatable.
  --evidence receipt=PATH  Supply a receipt explicitly. Repeatable.
  --no-auto-receipts       Exclude automatic receipts from obligation evidence.
                           Explicit receipts and closure checks still apply.
  --evidence-map FILE      Match check IDs and report hashes to a commit.
  --explain-receipt PATH   Compare one receipt without adding evidence.

Receipt comparison needs a policy and excludes --run and --report-dir.
Use an existing receipt or a copy outside the checkout. An empty list of
identity_mismatches proves neither credit nor success. Receipts are unsigned.
Path counts require the product tree at --base to match the receipt.
A null changes field means unknown counts. The .md suffix is case-sensitive.
A suffix says nothing about impact.
Keep the agreed base and head for acceptance.
A different base can hide changes.
Use any alternate comparison for diagnosis only.

When --head names a commit, in-repo policy and automatic receipts come
from that commit. External governance reads both from disk, even with
--head HEAD. The --no-auto-receipts flag leaves governance changes visible.
A pinned lookup can reuse an earlier receipt after a local failure.
Check the final status of the latest applicable native job.

Without --run, eligible receipts can fill gaps in imports. A check run now
cannot borrow missing cases from imports or saved results. Runs can write receipts.
Execution needs WORKTREE or a clean checkout of the selected commit.
A blocked run starts no checks. See execution.run, findings and obligations.
Ignore only disposable outputs. Tests can read ignored inputs even at HEAD.
Linked worktrees share Git's info/exclude. Keep private scratch outside them.
A visible file written by a check can void the run (tree_changed).

A native import alone has no binding to the candidate. A map requires
--head REF and native reports, implies --no-auto-receipts and rejects
--run and explicit receipts. Trust depends on the map producer.

Output and policy
  --format FORMAT          Default text. JSON uses check schema 2.
  --coverage               Show each required case, verdict and matching input
                           indices. A null outcome means an ambiguous match.
  --report-dir DIR         Write keelume-report.json and keelume-report.md.
                           Even a blocked run or a check without --run
                           can replace both. Keep native outputs, evidence,
                           receipts and maps separate.
                           Use a fresh directory outside the worktree and
                           policy tree for each attempt. Visible reports
                           affect later checks.
                           Exit 3 on overlap with supplied evidence, a map
                           or a declared check output.
  --as-of DATE             YYYY-MM-DD. Default today in UTC.
  --allow-unconfigured     Allow OBSERVED when no root is configured.

Exit codes
  0  PASS for the selected obligations, or OBSERVED without a policy.
  1  VIOLATION
  2  INCOMPLETE or CONFLICT. Known violations may also be present.
  3  Invalid arguments, configuration, input or I/O error.

Read the current exit first. On exit 3, an earlier PASS may still be on disk.

Examples
  keelume check --base main --head HEAD --run
  keelume check --base main --head HEAD --all-plans --wp WP-001 --run
  keelume check --explain-receipt ../receipt.json --no-auto-receipts
  keelume check --no-auto-receipts --evidence unit=reports/tests.xml"#;

const STATUS: &str = r#"  --compact             Summarize pending work and up to ten blocker IDs.
  --coverage            Requires --compact. Count total, verified, waived and
                        unresolved obligations. Findings stay in pending_count.
  --role ROLE           Select the actions shown by compact status.
  --as-of DATE          YYYY-MM-DD. Default today in UTC.
  --format FORMAT       Default text.
  --governance-dir DIR  Use records in a separate Git work tree.

Status runs no project checks. Exit 0 can include pending items.
Zero pending can mean no obligations or only waived ones.
See keelume check --format json for obligations and their evidence.
The role changes the displayed options and grants no authority."#;

const IMPACT: &str = r#"  --format FORMAT       Default text.
  --governance-dir DIR  Resolve both refs in the external records repo.

An unchanged definition can still have missing or failing evidence.
Exit 0 means the comparison completed, even when definitions changed.
An unknown side gives exit 2. Invalid refs or no root on either side give 3."#;

const DECIDE: &str = r#"Actions
  amend     Record a change to a commitment or policy.
  withdraw  Record a withdrawal.
  exception Record a time-limited exception for an invariant.
  approve   Record approval for the target.
  rebind    Record a change to an issue binding.
  release   Record a release decision for the project. Publishes nothing.

  --scope TEXT           Required for exception and release.
  --valid-from DATE      First day of an exception, YYYY-MM-DD.
  --expires DATE         Last day, later than the first. An exception needs both dates.
  --rebind FROM=TO       Required for rebind only. Repeatable.
  --governance-dir DIR   Use records in a separate Git work tree.

Actor names are declarations. This command does not authenticate authority."#;

const REVIEW: &str = r#"  --spec-only            Review the specification. Default for a Plan.
  --candidate REF        Review an implementation. Default HEAD for a WP.
  --finding JSON         One finding object. Repeatable.
  --notes TEXT           Record review notes.
  --governance-dir DIR   Use records in a separate Git work tree.

Each write replaces the entire seat, including its findings.
Reconcile open blockers before writing. Reread the seat afterward.
A successful write can record a failing review. The command prints the path.
A target author or a reviewer holding another seat on it cannot take this seat."#;

const DOCTOR: &str = r#"Works outside a Git repository. Running doctor needs Git on PATH.
It does not execute project checks or issue a verdict."#;
