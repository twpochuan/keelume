//! The `keelume` command line: argument dispatch and the composition root for adapters.

mod adapters;
mod args;
mod commands;
mod roots;

use adapters::{
    evidence::formats,
    exec::child,
    render::report::{self, CheckReport},
    store::{decode, files},
    vcs::git,
};
use args::{Command, Format};
use keelume_core::{
    check,
    evidence::{Evidence, Input, Source, credited},
    root::{Root, civil_date},
};
use keelume_model::records::{CaseResult, Check, ExecutionEnv, Outcome, Receipt};
use keelume_model::report::{Notice, Report, Verdict};
use std::{
    collections::{BTreeMap, BTreeSet},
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
        Some(Command::Help) => Ok((args::HELP.to_owned(), 0)),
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
    let (report, _) = judgment(&args)?;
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
    let (report, head) = judgment(&args)?;
    let head = head.expect("a judgment that allows no unconfigured checkout has a root");
    let view = check::status(&head, &report.data);
    let text = match (compact, args.format) {
        (true, Format::Json) => report::json(&check::compact(&view, &args.role)),
        (true, Format::Text | Format::Markdown) => {
            report::compact(&check::compact(&view, &args.role))
        }
        (false, Format::Json) => report::json(&view),
        (false, Format::Text) => report::status(&view, false),
        (false, Format::Markdown) => report::status(&view, true),
    };
    Ok((text, 0))
}

/// A fresh run replaces automatic history. Otherwise WORKTREE uses the local selection
/// when present. An empty marker matches no ID. Explicit receipts bypass this filter.
fn history<'a>(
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

/// Read the same facts for check and status. A run holds the work tree lock from validation
/// through publication. Independent work trees take the root lock only to publish receipts.
fn judgment(args: &args::Check) -> Result<(CheckReport, Option<Root>), String> {
    let repo = git::worktree(Path::new("."))?;
    let top = &repo.top;
    let _run = args
        .run
        .then(|| files::lock(&repo.private, false))
        .transpose()?;
    let named = roots::named(args.governance_dir.clone());
    let root = roots::locate(top, named.as_deref(), false)?;
    let dir = args.report_dir.as_deref();
    if let Some(dir) = dir.filter(|_| args.run) {
        files::reports(dir, &root)?;
    }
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
    let head = roots.as_ref().map(|(_, head)| head);
    let mut selected = head
        .map(|h| h.select(args.plan.as_deref(), &args.wps))
        .transpose()?
        .unwrap_or_default();
    let (inputs, receipts) = evidence(&args.evidence, head)?;
    let has_head = checked_out.is_some();
    let snapshot = if worktree || args.run {
        roots::workspace(top, has_head)?
    } else {
        Default::default()
    };
    let (ignore, hidden, dirty) = &snapshot;
    let clean = hidden.is_empty() && dirty.is_empty();
    let packages = &selected.packages;
    let (tree_sha, changed, scopes) =
        repo.tree(commit.as_deref(), ignore, Some(&base), packages, true)?;
    selected.scopes = scopes;
    let same_tree = |head| {
        repo.tree(head, ignore, None, packages, false)
            .map(|(sha, _, _)| sha == tree_sha)
    };
    if at_commit && (commit != checked_out || !clean || !same_tree(None)?) {
        return Err(UNCLEAN.to_owned());
    }
    let data = Report {
        schema_version: 1,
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
        base,
        from_head: args.base == "HEAD",
        candidate: commit,
        inputs: Default::default(),
        external_base: named.as_ref().map(|_| matches!(roots, Some((Some(_), _)))),
    };
    let Some((old, head)) = &roots else {
        write_report(&root, dir, &report, Vec::new())?;
        return Ok((report, None));
    };

    let old = old.as_ref();
    let data = &mut report.data;
    let outcomes = check::preflight(old, head, &changed, hidden, dirty, &selected);
    let runs = check::runs(head, &data.as_of, &outcomes, args.run, &selected);
    let mut evidence = Evidence { inputs, runs };
    let env = environment();
    // The worktree's private Git directory moves with it. Only external roots need a path key.
    let identity = named.as_deref().map(files::identity);
    let marker = |name: &str| {
        let key = (&identity, &tree_sha, name, &head.check_digests[name], &env);
        repo.private.join("keelume").join(decode::digest(&key))
    };
    let stored = history(head, &evidence.runs, worktree.then_some(marker))?;
    let current = report.candidate.as_deref().or(checked_out.as_deref());
    evidence.inputs.extend(
        stored
            .chain(&receipts)
            .filter_map(|r| credited(r, head, &tree_sha, &env, current)),
    );

    // Recheck each boundary before another check could undo a change.
    let stable = || {
        let tree = roots::workspace(top, has_head).is_ok_and(|state| state == snapshot)
            && same_tree(None).unwrap_or(false);
        let on_disk = worktree || named.is_some();
        let policy = !on_disk || roots::stable(top, named.as_deref(), head);
        (tree, policy)
    };
    let outcomes = execute(top, head, has_head, marker, stable, &mut evidence, outcomes)?;
    let normalize = decode::case_ids(head);
    for input in &mut evidence.inputs {
        let stored = matches!(input.source, Source::Receipt | Source::Reused);
        normalize(&input.check, &mut input.results, stored);
    }
    check::judge(old, head, data, &mut evidence, outcomes, &selected, &env);

    for input in &evidence.inputs {
        match input.source {
            Source::Run => report.inputs.run += 1,
            Source::Native => report.inputs.native += 1,
            Source::Receipt => report.inputs.receipt += 1,
            Source::Reused => report.inputs.reused += 1,
        }
    }
    let mut ran = evidence
        .inputs
        .into_iter()
        .filter(|i| i.source == Source::Run)
        .peekable();
    if let Some(commit) = checked_out.as_deref()
        && clean
        && ran.peek().is_some()
        && (at_commit || same_tree(Some(commit))?)
    {
        let receipts = ran.map(|input| {
            let digest = &head.check_digests[&input.check];
            let path = marker(&input.check);
            let receipt = decode::receipt_of(input, digest, &tree_sha, &env, commit);
            (path, receipt)
        });
        publish(&root, dir, &mut report, receipts, normalize)?;
    } else {
        write_report(&root, dir, &report, Vec::new())?;
        drop(normalize);
    }
    Ok((report, roots.map(|(_, head)| head)))
}

/// Hold the root lock from the first bounded receipt until all files are published.
/// A second worktree may have written the same receipt since we loaded the root.
fn publish(
    root: &Path,
    dir: Option<&Path>,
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
            writer = Some(files::lock(root, true)?);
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
    write_report(root, dir, report, written)
}

fn write_report(
    root: &Path,
    dir: Option<&Path>,
    report: &CheckReport,
    mut written: Vec<(PathBuf, String)>,
) -> Result<(), String> {
    // A child can change the report directory after preflight.
    if let Some(dir) = dir {
        let [json, md] = files::reports(dir, root)?;
        written.insert(0, (md, report::text(report, true)));
        written.insert(0, (json, report::json(&report.data)));
    }
    files::write(&written)
}

/// Preflight every output before launching anything, then recheck paths between commands.
fn execute(
    top: &Path,
    head: &Root,
    has_head: bool,
    marker: impl Fn(&str) -> PathBuf,
    stable: impl Fn() -> (bool, bool),
    evidence: &mut Evidence,
    mut outcomes: check::Outcomes,
) -> Result<check::Outcomes, String> {
    let checks = &head.project.record.checks;
    let validate = |name: &str| {
        if let Some(path) = &checks[name].output
            && let Some(actual) = files::existing_output(top, path)?
            && (!git::ignored(top, &actual)
                || files::tracked_output(top, &actual, &git::tracked(top, has_head, ".")?))
        {
            return Err("an existing output must be ignored and untracked".to_owned());
        }
        Ok(())
    };
    // The first command is validated by the execution loop before it starts.
    for name in evidence.runs.iter().skip(1) {
        validate(name)?;
    }
    for &name in &evidence.runs {
        validate(name)?;
        files::write(&[(marker(name), String::new())])?;
        let mut incomplete = |code| {
            outcomes.insert((name.to_owned(), code, Some(Verdict::Incomplete)));
        };
        match run_check(top, name, &checks[name]) {
            Ok(input) => evidence.inputs.push(input),
            Err(code) => incomplete(code),
        }
        let (tree, policy) = stable();
        if !tree {
            incomplete("tree_changed");
        }
        if !policy {
            incomplete("policy_changed");
        }
        if !tree || !policy {
            evidence.inputs.retain(|input| input.source != Source::Run);
            break;
        }
    }
    Ok(outcomes)
}

/// Runs a check at the work tree `top` (RUN-01): its input, else its RUN-02 code. A nonzero
/// exit is `command_failed` unless the evidence holds a failed case, and an exit 0 without
/// evidence in the check's format `not_run`.
fn run_check(top: &Path, name: &str, check: &Check) -> Result<Input, &'static str> {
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

/// The `--evidence` inputs in order (EVID-01): the output of a declared check, decoded in its
/// format, or a receipt. Neither a path nor a name is ever echoed.
fn evidence(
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

/// Today in UTC, the default `--as-of`.
fn today() -> String {
    let elapsed = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    civil_date(elapsed.map_or(0, |time| time.as_secs()) / 86_400)
}
