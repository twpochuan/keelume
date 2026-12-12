//! The `keelume` command line: argument dispatch and the composition root for adapters.

mod adapters;
mod args;

use adapters::{
    evidence::formats,
    exec::child,
    render::{report, text},
    store::{decode, files},
    vcs::git::{self, Git},
};
use args::{Command, Format};
use keelume_core::{
    check::{self, Facts},
    evidence::{Evidence, Input},
    root::{Root, civil_date},
};
use keelume_model::records::{Check, ExecutionEnv, Outcome, Receipt};
use keelume_model::report::{Report, Verdict};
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
  doctor         Report the Keelume version, the native target and the Git version

Options:
  -h, --help     Print help
  -V, --version  Print version";

/// The `keelume.toml` that `init` writes (INIT-01).
const INIT: &str = concat!(
    "schema_version = 1\nid = \"project\"\nmin_keelume_version = \"",
    env!("CARGO_PKG_VERSION"),
    "\"\n\n[review_seats]\ndefault = [\"review\"]\n",
);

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
        Some(Command::Init(in_repo, governance_dir)) => init(in_repo, governance_dir),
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
    keelume_core::doctor(env::consts::OS, env::consts::ARCH, target_env, &Git)
        .map(|host| text::doctor(VERSION, &host))
        .map_err(|error| error.to_string())
}

/// The root a command names (GEN-04): `--governance-dir`, else `KEELUME_DIR`.
fn named(governance_dir: Option<PathBuf>) -> Option<PathBuf> {
    governance_dir.or_else(|| env::var_os("KEELUME_DIR").map(PathBuf::from))
}

/// Checks that a named root lies outside the product work tree at `top`, in a Git work tree.
fn locate(root: &Path, top: &Path, init: bool) -> Result<(), String> {
    let dir = files::probe(root, init).ok_or("the named governance root does not exist")?;
    if files::within(root, top).is_some() {
        return Err("the named governance root is inside the product work tree".to_owned());
    }
    match git::top(&dir) {
        Ok(_) => Ok(()),
        Err(_) => Err("the named governance root is not in a Git work tree".to_owned()),
    }
}

fn init(in_repo: bool, governance_dir: Option<PathBuf>) -> Result<(String, u8), String> {
    let top = git::top(Path::new("."))?;
    let root = match named(governance_dir).filter(|_| !in_repo) {
        Some(root) => locate(&root, &top, true).map(|()| root)?,
        // A file system that ignores letter case answers for a `.Keelume/` too, which no
        // command reads as the root.
        None if files::probe(&top.join(".keelume"), false) != files::in_repo(&top) => {
            return Err("the governance root cannot be created".to_owned());
        }
        None => top.join(".keelume"),
    };
    match files::init(&root, INIT)? {
        true => Ok(("Created keelume.toml".to_owned(), 0)),
        false => Ok(("Kept the existing keelume.toml".to_owned(), 0)),
    }
}

fn check(args: args::Check) -> Result<(String, u8), String> {
    let (report, _, due) = judgment(&args)?;
    // Once receipts are due, the root's lock covers every write (STORE-04).
    let lock = due
        .as_ref()
        .map(|(root, _)| files::lock(root))
        .transpose()?;
    let mut written = Vec::new();
    if let Some(dir) = &args.report_dir {
        // Both texts as `--format json` and `--format markdown` print them (RUN-02).
        let (json, markdown) = (report::json(&report), report::text(&report, true));
        written.push((dir.join("keelume-report.json"), json));
        written.push((dir.join("keelume-report.md"), markdown));
    }
    if let Some((root, receipts)) = &due {
        // A receipt that exists stays as it is (STORE-04), and one that no reader would take,
        // over 4 MiB with its line break, is not written (RUN-02).
        let file = |r: &Receipt| Some((files::receipt(root, &r.id)?, report::json(r)));
        let readable = |(_, text): &(PathBuf, String)| text.len() < decode::MAX_BYTES;
        written.extend(receipts.iter().filter_map(file).filter(readable));
    }
    files::write(&written)?;
    drop(lock);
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
    let (report, head, _) = judgment(&args)?;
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

/// The receipts that a judgment leaves to write, with the root on disk that takes them.
type Due = Option<(PathBuf, Vec<Receipt>)>;

/// The judgment `check` and `status` share, with the head side's root, `None` when the
/// checkout is unconfigured (CHECK-02). Every record and evidence input is decoded and
/// validated, and the local file read, before Git builds the head tree, which writes no Git
/// object either (GEN-02). Under `--run` it is judged again once the checks it names have run,
/// and their receipts may be due.
fn judgment(args: &args::Check) -> Result<(Report, Option<Root>, Due), String> {
    let top = git::top(Path::new("."))?;
    let named = named(args.governance_dir.clone());
    if let Some(root) = &named {
        locate(root, &top, false)?;
    }
    let base = git::commit(&top, &args.base)?;
    let commit = args
        .head
        .as_ref()
        .map(|head| git::commit(&top, head))
        .transpose()?;
    let checked_out = git::commit(&top, "HEAD").ok();
    // Checks run in the work tree, so a commit head must be the checked-out one (RUN-01).
    let at_commit = args.run && commit.is_some();
    if at_commit && commit != checked_out {
        return Err(UNCLEAN.to_owned());
    }
    let (base_files, head_files) = sides(&top, named.as_deref(), &base, commit.as_deref())?;
    if head_files.is_none() && base_files.is_some() {
        return Err("the head side has no governance root".to_owned());
    } else if head_files.is_none() && !args.allow_unconfigured {
        return Err("there is no governance root; run 'keelume init'".to_owned());
    }
    let mut roots = None;
    if let Some(head_files) = head_files {
        let base = decode::root(&base_files.unwrap_or_default())?;
        let head = decode::root(&head_files)?.ok_or("the governance root has no keelume.toml")?;
        for side in base.iter().chain([&head]) {
            side.validate(VERSION)?;
        }
        // Outputs follow the head's own symbolic links: for `WORKTREE` those on disk, for a
        // head commit those of its tree, never the disk's, read only when it has an output.
        let linked = head.outputs().next().and(commit.as_deref());
        let links = linked.map(|c| git::links(&top, c)).transpose()?;
        files::followed(&top, links.as_ref(), &head.project.path, head.outputs())?;
        if args.run {
            // A run deletes its output on disk, through the disk's links whatever the head.
            files::followed(&top, None, &head.project.path, head.outputs())?;
        }
        roots = Some((base, head));
    }
    // An unconfigured checkout declares no check.
    let none = BTreeMap::new();
    let checks = roots
        .as_ref()
        .map_or(&none, |(_, head)| &head.project.record.checks);
    let (inputs, receipts) = evidence(&args.evidence, checks)?;
    // The local file and the index's hidden entries matter only for the work tree: that of a
    // `WORKTREE` head, or the one where checks run.
    let (ignore, hidden) = match commit.is_none() || args.run {
        true => (files::ignore(&top)?, git::hidden(&top)?),
        false => (Vec::new(), Vec::new()),
    };
    let (tree_sha, changed) = git::tree(&top, &base, commit.as_deref(), &ignore)?;
    // A commit head runs checks only on a clean work tree: no index entry hidden, and the
    // head's product tree (RUN-01).
    if at_commit && (!hidden.is_empty() || git::tree(&top, &base, None, &ignore)?.0 != tree_sha) {
        return Err(UNCLEAN.to_owned());
    }
    // Runs may change the root of a `WORKTREE` head, or an external one, read from disk.
    let on_disk = commit.is_none() || named.is_some();
    let facts = Facts {
        trust_tier: match named {
            Some(_) => "external-governance-dir",
            None => "advisory-in-repo",
        },
        policy_digest: roots
            .as_ref()
            .map(|(_, head)| decode::digest(&head.digests())),
        changed,
        hidden,
        tree_sha,
        as_of: args.as_of.clone().unwrap_or_else(today),
    };
    let Some((old, head)) = roots else {
        return Ok((check::observe(facts), None, None));
    };
    let env = ExecutionEnv {
        os: env::consts::OS.to_owned(),
        arch: env::consts::ARCH.to_owned(),
    };
    let mut evidence = Evidence {
        inputs,
        receipts,
        env: env.clone(),
        // For `WORKTREE`, the receipts of `HEAD`'s commit are the head's own.
        commit: commit.or(checked_out.clone()),
        run_codes: Vec::new(),
    };
    let report = check::judge(old.as_ref(), &head, facts.clone(), evidence.clone());
    if !args.run {
        return Ok((report, Some(head), None));
    }
    let mut ran = Vec::new();
    for name in check::runs(&head, &report) {
        let check = &head.project.record.checks[name];
        ran.push((name, run_check(&top, name, check)));
    }
    // No run credits anything once the work tree's product tree has changed, or the policy of
    // a root read from disk, which changes too when the root no longer decodes (RUN-02).
    let mut changes = Vec::new();
    if !git::tree(&top, &base, None, &ignore).is_ok_and(|(tree, _)| tree == facts.tree_sha) {
        changes.push("tree_changed");
    }
    if on_disk && policy(&top, named.as_deref()) != facts.policy_digest {
        changes.push("policy_changed");
    }
    let mut credited = Vec::new();
    for (name, input) in ran {
        match input {
            Ok(input) if changes.is_empty() => credited.push(input),
            Ok(_) => {}
            Err(code) => evidence.run_codes.push((name.to_owned(), code)),
        }
        let changed = changes.iter().map(|code| (name.to_owned(), *code));
        evidence.run_codes.extend(changed);
    }
    evidence.inputs.extend(credited.iter().cloned());
    let hidden = !facts.hidden.is_empty();
    let report = check::judge(old.as_ref(), &head, facts, evidence);
    // Each run that holds no code leaves a receipt of a clean checkout: no index entry hidden,
    // and the product tree of the checked-out `HEAD`, its commit (RUN-02).
    let mut due = Vec::new();
    if let Some(commit) = checked_out.filter(|_| !hidden && !credited.is_empty())
        && git::tree(&top, &base, Some(commit.as_str()), &[])?.0 == report.tree_sha
    {
        for input in credited {
            let digest = &head.check_digests[&input.check];
            let tree = &report.tree_sha;
            due.push(decode::receipt_of(input, digest, tree, &env, &commit));
        }
    }
    let root = named.unwrap_or_else(|| top.join(".keelume"));
    let due = (!due.is_empty()).then_some((root, due));
    Ok((report, Some(head), due))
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
            reused: false,
        }),
        None => Err("not_run"),
    }
}

/// The policy digest of the root on disk, `None` once it no longer decodes.
fn policy(top: &Path, named: Option<&Path>) -> Option<String> {
    let files = on_disk(top, named).ok().flatten()?;
    let root = decode::root(&files).ok().flatten()?;
    Some(decode::digest(&root.digests()))
}

/// The `--evidence` inputs in order (EVID-01): the output of a declared check, decoded in its
/// format, or a receipt. Neither a path nor a name is ever echoed.
fn evidence(
    given: &[(String, PathBuf)],
    checks: &BTreeMap<String, Check>,
) -> Result<(Vec<Input>, Vec<Receipt>), String> {
    let (mut inputs, mut receipts) = (Vec::new(), Vec::new());
    for (name, path) in given {
        let check = checks.get(name);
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
            reused: false,
        });
    }
    Ok((inputs, receipts))
}

/// The record files of the root's base and head sides, `None` for a side without a root: a
/// checkout is unconfigured when neither side has one (CHECK-02).
fn sides(
    top: &Path,
    named: Option<&Path>,
    base: &str,
    head: Option<&str>,
) -> Result<(Option<git::Files>, Option<git::Files>), String> {
    // An external root's base side is its own repository's `HEAD`, absent before its first
    // commit, and its head side is on disk. The in-repo root is read at both commits, or on
    // disk for `WORKTREE` under its exact name, as Git reads it.
    let (dir, prefix, base, head) = match named {
        Some(root) => (root, "", git::commit(root, "HEAD").ok(), None),
        None => (top, ".keelume/", Some(base.to_owned()), head),
    };
    let at = |commit: &str| git::files(dir, commit, prefix, |_, path| decode::is_record(path));
    let base = base.map(|commit| at(&commit)).transpose()?.flatten();
    let head = match head {
        Some(commit) => at(commit)?,
        None => on_disk(top, named)?,
    };
    Ok((base, head))
}

/// The record files of the root on disk: the named one, else `.keelume/` at the top under its
/// exact name. `None` without a root.
fn on_disk(top: &Path, named: Option<&Path>) -> Result<Option<git::Files>, String> {
    let root = named.map_or_else(|| files::in_repo(top), |root| files::probe(root, false));
    root.map(|root| files::records(&root)).transpose()
}

/// Today in UTC, the default `--as-of`.
fn today() -> String {
    let elapsed = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    civil_date(elapsed.map_or(0, |time| time.as_secs()) / 86_400)
}
