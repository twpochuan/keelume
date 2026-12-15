//! The `keelume` command line: argument dispatch and the composition root for adapters.

mod adapters;
mod args;
mod commands;
mod inputs;
mod roots;

use adapters::{
    render::report::{self, CheckReport},
    store::{decode, files},
    vcs::git,
};
use args::{Command, Format};
use keelume_core::{
    check,
    evidence::{Evidence, Source, add_receipts, compare_receipt},
    root::{Root, civil_date},
};
use keelume_model::records::{CaseResult, ExecutionEnv, Receipt};
use keelume_model::report::{
    Attempt, Comparison, Execution, Notice, Report, SelectedWork, Verdict,
};
use std::{
    env,
    io::{self, Write},
    path::{Path, PathBuf},
    process::ExitCode,
    time::SystemTime,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Why `--run` does not run the checks of a head (RUN-01).
const UNCLEAN: &str = "--run needs the work tree or a clean checked-out HEAD";

/// The exit status of `CONFIG_ERROR`: invalid arguments, an unusable host or root, or output
/// that cannot be written.
const CONFIG_ERROR: u8 = 3;

/// Runs the command line and returns the process exit status.
pub fn run() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let args: Option<Vec<&str>> = args.iter().map(|arg| arg.to_str()).collect();
    let result = match args.as_deref().and_then(args::parse) {
        Some(Command::Help(text)) => Ok((text, 0)),
        Some(Command::Version) => Ok((format!("keelume {VERSION}"), 0)),
        Some(Command::Doctor) => doctor().map(|text| (text, 0)),
        Some(Command::Init(in_repo, governance_dir)) => roots::init(in_repo, governance_dir),
        Some(Command::Check(args)) => check(args),
        Some(Command::Impact(a, b, flags)) => commands::impact(a, b, flags),
        Some(Command::Write(record, dir)) => commands::write(*record, dir, &environment()),
        Some(Command::Status(args, compact)) => status(args, compact),
        None => Err("invalid arguments; see 'keelume --help'".to_owned()),
    };
    let written = result.and_then(|(text, code)| match writeln!(io::stdout(), "{text}") {
        Ok(()) => Ok(code),
        Err(_) => Err("cannot write output".to_owned()),
    });
    match written {
        Ok(code) => ExitCode::from(code),
        Err(message) => {
            // One line, though a record key or file name in the reason holds a line break.
            let message = message.replace(char::is_control, " ");
            let _ = writeln!(io::stderr(), "keelume: {message}");
            ExitCode::from(CONFIG_ERROR)
        }
    }
}

fn environment() -> ExecutionEnv {
    ExecutionEnv {
        os: env::consts::OS.into(),
        arch: env::consts::ARCH.into(),
    }
}

fn doctor() -> Result<String, String> {
    let target_env = if cfg!(target_env = "gnu") {
        "gnu"
    } else if cfg!(target_env = "msvc") {
        "msvc"
    } else {
        ""
    };
    let target = keelume_model::triple(env::consts::OS, env::consts::ARCH, target_env)
        .ok_or("this platform has no native Keelume release")?;
    let git = git::version().ok_or("Git is unavailable")?;
    Ok(format!("Version: {VERSION}\nTarget: {target}\nGit: {git}"))
}

fn check(args: args::Check) -> Result<(String, u8), String> {
    let (report, _) = judgment(&args, args.coverage)?;
    let code = match report.data.verdict {
        Verdict::Observed | Verdict::Pass => 0,
        Verdict::Violation => 1,
        Verdict::Incomplete | Verdict::Conflict => 2,
    };
    let text = match args.format {
        Format::Json => report::json(&report.data),
        Format::Text => report::text(&report, false),
        Format::Markdown => report::text(&report, true),
    };
    Ok((text, code))
}

/// `status`: the judgment of `check` with its defaults, viewed whole or compact; it exits 0
/// whatever the verdict (STATUS-01).
fn status(args: args::Check, compact: bool) -> Result<(String, u8), String> {
    let (report, head) = judgment(&args, false)?;
    let head = head.expect("a judgment that allows no unconfigured checkout has a root");
    let text = if compact {
        let brief = keelume_core::status::compact(&report.data, &args.role, args.coverage);
        match args.format {
            Format::Json => report::json(&brief),
            _ => report::compact(&brief),
        }
    } else {
        let view = keelume_core::status::full(&head, &report.data);
        match args.format {
            Format::Json => report::json(&view),
            Format::Text => report::status(&view, false),
            Format::Markdown => report::status(&view, true),
        }
    };
    Ok((text, 0))
}

/// Read the same facts for check and status. A run holds the work tree lock from validation
/// through publication. Independent work trees take the root lock only to publish receipts.
fn judgment(args: &args::Check, coverage: bool) -> Result<(CheckReport, Option<Root>), String> {
    let repo = git::worktree(Path::new("."))?;
    let top = &repo.top;
    let index = repo.index_paths();
    let _run = args
        .run
        .then(|| files::run_lock(&repo.private, index))
        .transpose()?;
    let named = roots::named(args.governance_dir.clone());
    let root = roots::locate(top, named.as_deref(), false)?;
    let run_dir = args.report_dir.as_deref().filter(|_| args.run);
    let preflight = run_dir
        .map(|dir| files::Reports::preflight(dir, &root, index))
        .transpose()?;
    let resolve = |name: &str| git::commit(top, name);
    let base = resolve(&args.base)?;
    let commit = args.head.as_deref().map(resolve).transpose()?;
    let checked_out = match args.base.as_str() {
        "HEAD" => Some(base.clone()),
        _ => resolve("HEAD").ok(),
    };
    let worktree = commit.is_none();
    let at_commit = args.run && !worktree;
    let roots = roots::load(top, named.as_deref(), &base, commit.as_deref(), args)?;
    let head = roots.as_ref().map(|r| &r.head);
    let mut selected = head
        .map(|h| h.select(args.plan.as_deref(), &args.wps, args.all_plans))
        .transpose()?
        .unwrap_or_default();
    // Check the map against every explicit native report before identical inputs are merged.
    let inputs::Explicit {
        native: mut inputs,
        receipts,
    } = inputs::explicit(&args.evidence, head)?;
    let evidence_map_sha256 = args
        .evidence_map
        .as_deref()
        .map(|path| inputs::verify_map(&files::evidence(path)?, commit.as_deref(), &inputs))
        .transpose()?;
    let reports = roots::reports(top, args, head, preflight)?;
    let has_head = checked_out.is_some();
    // A pinned lookup skips the workspace snapshot. A pinned run needs a clean, matching checkout.
    let snapshot = if worktree || args.run {
        roots::workspace(top, has_head)?
    } else {
        Default::default()
    };
    let (ignore, hidden, dirty) = &snapshot;
    let clean = hidden.is_empty() && dirty.is_empty();
    let visible = &selected.visible;
    let (tree_sha, changed, scopes) = repo.tree(
        commit.as_deref(),
        ignore,
        visible,
        Some(&base),
        &selected.packages,
    )?;
    selected.scopes = scopes;
    let same_tree = |head, expected: &str| {
        repo.tree(head, ignore, visible, None, &[])
            .map(|(sha, _, _)| sha == expected)
    };
    if at_commit && (commit != checked_out || !clean || !same_tree(None, &tree_sha)?) {
        return Err(UNCLEAN.to_owned());
    }
    let data = Report {
        schema_version: 2,
        comparison: Comparison {
            receipt_reference_sha: commit.as_ref().or(checked_out.as_ref()).cloned(),
            base_sha: base,
            head_sha: commit,
            base_explicit: args.base_explicit,
            head_explicit: args.head_explicit,
            external_base_sha: roots.as_ref().and_then(|r| r.external_base_sha.clone()),
            base_policy_present: roots.as_ref().is_some_and(|r| r.base.is_some()),
        },
        execution: Execution {
            run: if args.run {
                "unconfigured"
            } else {
                "not_requested"
            },
            auto_receipts_enabled: !args.no_auto_receipts,
            checks: Vec::new(),
        },
        evidence_map_sha256,
        trust_tier: if named.is_some() {
            "external-governance-dir"
        } else {
            "advisory-in-repo"
        },
        policy_digest: head.map(|h| decode::digest(&h.digests())),
        tree_sha: tree_sha.clone(),
        as_of: args.as_of.clone().unwrap_or_else(today),
        ..Report::default()
    };
    let mut report = CheckReport {
        data,
        from_head: args.base == "HEAD",
        show_selection: head.is_some_and(|h| !h.plans.is_empty() || !h.packages.is_empty()),
    };
    let Some(roots::Loaded { base, head, .. }) = &roots else {
        write_report(&root, index, reports, &report, Vec::new())?;
        return Ok((report, None));
    };

    let old = base.as_ref();
    let data = &mut report.data;
    let outcomes = check::preflight(old, head, &changed.paths, hidden, dirty, &selected);
    let (state, runs) = check::runs(head, &data.as_of, &outcomes, args.run, &selected);
    data.execution.run = state;
    let env = environment();
    // The worktree's private Git directory moves with it. Only external roots need a path key.
    let identity = named.as_deref().map(files::identity);
    let marker = |name: &str| {
        let key = (&identity, &tree_sha, name, &head.check_digests[name], &env);
        repo.private.join("keelume").join(decode::digest(&key))
    };
    // Scheduled checks cannot fall back to automatic history if a command fails.
    // Explicit receipts still go through the usual eligibility checks.
    let stored = data
        .execution
        .auto_receipts_enabled
        .then(|| inputs::history(head, &runs, worktree.then_some(marker)))
        .transpose()?;
    let automatic = stored.into_iter().flatten();
    add_receipts(&mut inputs, head, data, &env, automatic, receipts);
    let mut evidence = Evidence {
        inputs,
        runs,
        coverage,
    };

    // Recheck each boundary before another check could undo a change.
    let stable = || {
        let tree = roots::workspace(top, has_head).is_ok_and(|state| state == snapshot)
            && same_tree(None, &tree_sha).unwrap_or(false);
        let on_disk = worktree || named.is_some();
        let policy = !on_disk || roots::stable(top, named.as_deref(), head);
        (tree, policy)
    };
    let (outcomes, attempts) = execute(
        &repo,
        head,
        has_head,
        marker,
        stable,
        &mut evidence,
        outcomes,
    )?;
    data.execution.checks = attempts;
    let normalize = decode::case_ids(head);
    for input in &mut evidence.inputs {
        let stored = matches!(input.source, Source::Receipt(_) | Source::Reused(_));
        normalize(&input.check, &mut input.results, stored);
    }
    check::judge(old, head, data, &mut evidence, outcomes, &selected, &env);
    if let Some(path) = &args.explain_receipt {
        let receipt = decode::receipt(&files::evidence(path)?)?;
        let counts = changed.counts.filter(|_| {
            clean && same_tree(Some(&data.comparison.base_sha), &receipt.tree_sha).unwrap_or(false)
        });
        data.receipt_comparison = Some(compare_receipt(receipt, head, &tree_sha, &env, counts));
    }

    data.selection = Some(SelectedWork {
        mode: if args.plan.is_some() || !args.wps.is_empty() {
            "explicit"
        } else {
            "default"
        },
        targets: selected.targets.into_iter().map(str::to_owned).collect(),
    });
    // Retained failures can also produce receipts when the product tree matches a clean HEAD.
    let mut ran = evidence
        .inputs
        .into_iter()
        .filter(|i| i.source == Source::Run)
        .peekable();
    if let Some(commit) = checked_out.as_deref()
        && clean
        && ran.peek().is_some()
        && (at_commit || same_tree(Some(commit), &tree_sha)?)
    {
        let receipts = ran.map(|input| {
            let digest = &head.check_digests[&input.check];
            let path = marker(&input.check);
            let receipt = decode::receipt_of(input, digest, &tree_sha, &env, commit);
            (path, receipt)
        });
        publish(&root, index, reports, &mut report, receipts, normalize)?;
    } else {
        write_report(&root, index, reports, &report, Vec::new())?;
        drop(normalize);
    }
    Ok((report, roots.map(|r| r.head)))
}

/// Hold the root lock from the first bounded receipt until all files are published.
/// A second worktree may have written the same receipt since we loaded the root.
fn publish(
    root: &Path,
    index: [&Path; 2],
    reports: Option<files::Reports>,
    report: &mut CheckReport,
    receipts: impl Iterator<Item = (PathBuf, Receipt)>,
    normalize: impl Fn(&str, &mut [CaseResult], bool),
) -> Result<(), String> {
    let mut written = Vec::new();
    let mut writer = None;
    for (marker, receipt) in receipts {
        let name = &receipt.check_id;
        let text = report::compact_json(&receipt);
        let notice = |code| Notice {
            code,
            subject: name.clone(),
        };
        if text.len() >= decode::MAX_BYTES {
            report.data.notices.push(notice("receipt_too_large"));
            continue;
        }
        if writer.is_none() {
            writer = Some(files::receipt_lock(root, index)?);
        }
        let path = root.join("evidence").join(format!("{}.json", receipt.id));
        if files::present(&path) {
            let mut old = decode::receipt(&files::evidence(&path)?)?;
            normalize(name, &mut old.results, true);
            // A matching tree can belong to a different commit.
            old.commit_sha.clone_from(&receipt.commit_sha);
            if old != receipt {
                report.data.notices.push(notice("receipt_mismatch"));
                continue;
            }
        } else {
            written.push((path, text));
        }
        written.push((marker, receipt.id));
    }
    write_report(root, index, reports, report, written)
}

fn write_report(
    root: &Path,
    index: [&Path; 2],
    reports: Option<files::Reports>,
    report: &CheckReport,
    mut written: Vec<(PathBuf, String)>,
) -> Result<(), String> {
    // A child can change the report directory after preflight.
    if let Some(reports) = reports {
        let [json, md] = reports.destinations(root)?;
        written.insert(0, (md, report::text(report, true)));
        written.insert(0, (json, report::json(&report.data)));
    }
    if !written.is_empty() {
        let protected = files::IndexLocations::read(index)?;
        for (path, _) in &written {
            protected.check_replacement(path)?;
        }
    }
    files::write(&written)
}

/// Preflight every output before launching anything, then recheck paths between commands.
fn execute(
    repo: &git::Worktree,
    head: &Root,
    has_head: bool,
    marker: impl Fn(&str) -> PathBuf,
    stable: impl Fn() -> (bool, bool),
    evidence: &mut Evidence,
    mut outcomes: check::Outcomes,
) -> Result<(check::Outcomes, Vec<Attempt>), String> {
    let top = &repo.top;
    let checks = &head.project.record.checks;
    let validate = |name: &str| {
        let index = files::IndexLocations::read(repo.index_paths())?;
        if let Some(path) = &checks[name].output
            && let Some(actual) = files::existing_output(top, path, &index)?
            && (!git::ignored(top, &actual)
                || files::tracked_output(top, &actual, &git::tracked(top, has_head, ".")?))
        {
            return Err("an existing output must be ignored and untracked".to_owned());
        }
        let attempt = marker(name);
        index.check_replacement(&attempt)?;
        Ok(attempt)
    };
    // The first command is validated by the execution loop before it starts.
    for name in evidence.runs.iter().skip(1) {
        validate(name)?;
    }
    let mut attempts: Vec<_> = evidence
        .runs
        .iter()
        .map(|name| Attempt {
            check_id: (*name).to_owned(),
            outcome: "not_attempted",
        })
        .collect();
    for attempt in &mut attempts {
        let name = attempt.check_id.as_str();
        files::write(&[(validate(name)?, String::new())])?;
        let mut incomplete = |code| {
            outcomes.insert((name.to_owned(), code, Some(Verdict::Incomplete)));
        };
        attempt.outcome = match inputs::run_check(top, name, &checks[name]) {
            Ok(input) => {
                evidence.inputs.push(input);
                "retained"
            }
            Err(code) => {
                incomplete(code);
                code
            }
        };
        let (tree, policy) = stable();
        if !tree {
            incomplete("tree_changed");
        }
        if !policy {
            incomplete("policy_changed");
        }
        if !tree || !policy {
            evidence.inputs.retain(|input| input.source != Source::Run);
            for a in &mut attempts {
                if a.outcome == "retained" {
                    a.outcome = "voided";
                }
            }
            break;
        }
    }
    Ok((outcomes, attempts))
}

/// Today in UTC, the default `--as-of`.
fn today() -> String {
    let elapsed = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    civil_date(elapsed.map_or(0, |time| time.as_secs()) / 86_400)
}
