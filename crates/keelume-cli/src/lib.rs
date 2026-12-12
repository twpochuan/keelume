//! The `keelume` command line: argument dispatch and the composition root for adapters.

mod adapters;
mod args;
mod roots;

use adapters::{
    evidence::formats,
    exec::child,
    render::report,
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
    collections::BTreeMap,
    env,
    io::{self, Write},
    path::{Path, PathBuf},
    process::ExitCode,
    time::SystemTime,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");

const HELP: &str = "\
Keelume checks project commitments, change scope and verification evidence.

Usage: keelume <COMMAND>

Commands:
  init           Create the governance root with only keelume.toml
                 [--in-repo | --governance-dir DIR]
  status         List record digests, exception states and pending items of the root
                 [--compact] [--role maker|verifier|owner] [--as-of DATE]
                 [--format text|json|markdown] [--governance-dir DIR]
  check          Judge a change against the active commitments of the root
                 [--base REF] [--head REF|WORKTREE] [--run] [--allow-unconfigured]
                 [--as-of DATE] [--evidence CHECK=PATH|receipt=PATH]... [--report-dir DIR]
                 [--format text|json|markdown] [--governance-dir DIR]
                 Use an ignored or external report directory to keep the tree unchanged.
  doctor         Report the Keelume version, the native target and the Git version

Options:
  -h, --help     Print help
  -V, --version  Print version";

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
        Some(Command::Help) => Ok((HELP.to_owned(), 0)),
        Some(Command::Version) => Ok((format!("keelume {VERSION}"), 0)),
        Some(Command::Doctor) => doctor().map(|text| (text, 0)),
        Some(Command::Init(in_repo, governance_dir)) => roots::init(in_repo, governance_dir),
        Some(Command::Check(args)) => check(args),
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
    let code = match report.verdict {
        Verdict::Observed | Verdict::Pass => 0,
        Verdict::Violation => 1,
        Verdict::Incomplete | Verdict::Conflict => 2,
    };
    let text = match args.format {
        Format::Json => report::json(&report),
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
    let view = check::status(&head, &report);
    let text = match (compact, args.format) {
        (true, Format::Json) => report::json(&check::compact(&view)),
        (true, Format::Text | Format::Markdown) => report::compact(&check::compact(&view)),
        (false, Format::Json) => report::json(&view),
        (false, Format::Text) => report::status(&view, false),
        (false, Format::Markdown) => report::status(&view, true),
    };
    Ok((text, 0))
}

/// Read the same facts for check and status. A run holds the work tree lock from validation
/// through publication. Independent work trees take the root lock only to publish receipts.
fn judgment(args: &args::Check) -> Result<(Report, Option<Root>), String> {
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
    let at_commit = args.run && commit.is_some();
    let roots = roots::load(top, named.as_deref(), &base, commit.as_deref(), args)?;
    let head = roots.as_ref().map(|(_, head)| head);
    let (inputs, receipts) = evidence(&args.evidence, head)?;
    let worktree = || {
        if git::tracked(top, decode::LOCAL, checked_out.is_some())? {
            return Err("the local settings file must be untracked".to_owned());
        }
        Ok((
            files::ignore(top)?,
            git::hidden(top)?,
            git::dirty_submodules(top)?,
        ))
    };
    let snapshot = if commit.is_none() || args.run {
        worktree()?
    } else {
        Default::default()
    };
    let (ignore, hidden, dirty) = &snapshot;
    let clean = hidden.is_empty() && dirty.is_empty();
    let (tree_sha, changed) = repo.tree(commit.as_deref(), ignore, Some(&base))?;
    let same_tree = |head| {
        repo.tree(head, ignore, None)
            .map(|(sha, _)| sha == tree_sha)
    };
    if at_commit && (commit != checked_out || !clean || !same_tree(None)?) {
        return Err(UNCLEAN.to_owned());
    }
    let mut report = Report {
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
    let Some((old, head)) = roots else {
        write_report(&root, dir, &report, Vec::new())?;
        return Ok((report, None));
    };

    let mut outcomes = check::preflight(old.as_ref(), &head, &changed, hidden, dirty);
    let runs = check::runs(&head, &report.as_of, &outcomes, args.run);
    let mut evidence = Evidence { inputs, runs };
    let env = ExecutionEnv {
        os: env::consts::OS.to_owned(),
        arch: env::consts::ARCH.to_owned(),
    };
    // The worktree's private Git directory moves with it. Only external roots need a path key.
    let identity = named.as_deref().map(files::identity);
    let marker = |name: &str| {
        let key = (&identity, &tree_sha, name, &head.check_digests[name], &env);
        repo.private.join("keelume").join(decode::digest(&key))
    };
    // Only checks without a fresh run can use stored inputs. Absence of a marker
    // allows all matching receipts. An empty marker matches none of their IDs.
    let mut selected = BTreeMap::new();
    if commit.is_none() {
        for name in head.check_digests.keys() {
            if !evidence.runs.contains(name.as_str())
                && let Some(id) = files::selected(&marker(name))?
            {
                selected.insert(name, id);
            }
        }
    }
    let stored = head.receipts.iter().map(|e| &e.record).filter(|r| {
        !evidence.runs.contains(r.check_id.as_str())
            && selected.get(&r.check_id).is_none_or(|id| *id == r.id)
    });
    let current = commit.as_deref().or(checked_out.as_deref());
    evidence.inputs.extend(
        stored
            .chain(&receipts)
            .filter_map(|r| credited(r, &head, &tree_sha, &env, current)),
    );

    // Recheck each boundary before another check could undo a change.
    let stable = || {
        let tree =
            worktree().is_ok_and(|state| state == snapshot) && same_tree(None).unwrap_or(false);
        let on_disk = commit.is_none() || named.is_some();
        let policy = !on_disk || roots::policy(top, named.as_deref()) == report.policy_digest;
        (tree, policy)
    };
    execute(
        top,
        &head,
        checked_out.is_some(),
        marker,
        stable,
        &mut evidence,
        &mut outcomes,
    )?;
    let normalize = decode::case_ids(&head);
    for input in &mut evidence.inputs {
        let stored = matches!(input.source, Source::Receipt | Source::Reused);
        normalize(&input.check, &mut input.results, stored);
    }
    check::judge(old.as_ref(), &head, &mut report, &mut evidence, outcomes);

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
    Ok((report, Some(head)))
}

/// Hold the root lock from the first bounded receipt until all files are published.
/// A second worktree may have written the same receipt since we loaded the root.
fn publish(
    root: &Path,
    dir: Option<&Path>,
    report: &mut Report,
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
            report.notices.push(notice("receipt_too_large"));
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
                report.notices.push(notice("receipt_mismatch"));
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
    report: &Report,
    mut written: Vec<(PathBuf, String)>,
) -> Result<(), String> {
    // A child can change the report directory after preflight.
    if let Some(dir) = dir {
        let [json, md] = files::reports(dir, root)?;
        written.insert(0, (md, report::text(report, true)));
        written.insert(0, (json, report::json(report)));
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
    outcomes: &mut check::Outcomes,
) -> Result<(), String> {
    let checks = &head.project.record.checks;
    let validate = |name: &str| {
        if let Some(path) = &checks[name].output
            && files::existing_output(top, path)?
            && !git::disposable(top, path, has_head)?
        {
            return Err("an existing output must be ignored and untracked".to_owned());
        }
        Ok(())
    };
    for name in &evidence.runs {
        validate(name)?;
    }
    for (index, &name) in evidence.runs.iter().enumerate() {
        if index > 0 {
            validate(name)?;
        }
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
    Ok(())
}

/// Runs a check at the work tree `top` (RUN-01): its input, else its RUN-02 code. A nonzero
/// exit is `command_failed` unless the evidence holds a failed case, and an exit 0 without
/// evidence in the check's format `not_run`.
fn run_check(top: &Path, name: &str, check: &Check) -> Result<Input, &'static str> {
    let output = check.output.as_ref().map(|path| top.join(path));
    let timeout = check.timeout_seconds.map_or(300, u64::from);
    let ran = child::run(top, &check.command, output.as_deref(), timeout)?;
    // Empty evidence is none, though a `go-test` output without a line decodes.
    let evidence = &ran.evidence;
    let results = formats::cases(&check.format, evidence).filter(|_| !evidence.is_empty());
    let failed = results.iter().flatten().any(|r| r.outcome == Outcome::Fail);
    match results {
        _ if !ran.success && !failed => Err("command_failed"),
        Some(results) => Ok(Input {
            check: name.to_owned(),
            raw_sha256: decode::sha256_hex(evidence),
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
