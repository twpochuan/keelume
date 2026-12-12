//! The `keelume` command line: argument dispatch and the composition root for adapters.

mod adapters;
mod args;
mod roots;

use adapters::{
    evidence::formats,
    exec::child,
    render::{report, text},
    store::{decode, files},
    vcs::git,
};
use args::{Command, Format};
use keelume_core::{
    check::{self, Facts},
    evidence::{Evidence, Input, Source, credited},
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
    keelume_core::doctor(
        env::consts::OS,
        env::consts::ARCH,
        target_env,
        git::version(),
    )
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
    let top = git::top(Path::new("."))?;
    let private = git::private_dir(&top)?;
    let _run = args.run.then(|| files::lock(&private, false)).transpose()?;
    let named = named(args.governance_dir.clone());
    if let Some(root) = &named {
        locate(root, &top, false)?;
    }
    let root = named.clone().unwrap_or_else(|| top.join(".keelume"));
    let paths = args
        .report_dir
        .as_ref()
        .map(|d| files::reports(d, &root))
        .transpose()?;
    let publish = |report: &Report, mut written: Vec<(PathBuf, String)>| {
        if let Some([json, md]) = paths {
            written.insert(0, (md, report::text(report, true)));
            written.insert(0, (json, report::json(report)));
        }
        files::write(&written)
    };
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
    let roots = roots::load(&top, named.as_deref(), &base, commit.as_deref(), args)?;
    let head = roots.as_ref().map(|(_, head)| head);
    let (inputs, receipts) = evidence(&args.evidence, head)?;
    // The local file and the index's hidden entries matter only for the work tree: that of a
    // `WORKTREE` head, or the one where checks run.
    let worktree = || {
        if git::listed(&top, decode::LOCAL, checked_out.is_some(), false)? {
            return Err("the local settings file must be untracked".to_owned());
        }
        Ok((
            files::ignore(&top)?,
            git::hidden(&top)?,
            git::dirty_submodules(&top)?,
        ))
    };
    let (ignore, hidden, dirty) = if commit.is_none() || args.run {
        worktree()?
    } else {
        Default::default()
    };
    let clean = hidden.is_empty() && dirty.is_empty();
    let (tree_sha, changed) = git::tree(&top, &base, commit.as_deref(), &ignore)?;
    // A commit head runs checks only on a clean work tree: no index entry hidden, and the
    // head's product tree (RUN-01).
    if at_commit && (!clean || git::tree(&top, &base, None, &ignore)?.0 != tree_sha) {
        return Err(UNCLEAN.to_owned());
    }
    // Runs may change the root of a `WORKTREE` head, or an external one, read from disk.
    let on_disk = commit.is_none() || named.is_some();
    let mut facts = Facts {
        trust_tier: match named {
            Some(_) => "external-governance-dir",
            None => "advisory-in-repo",
        },
        policy_digest: head.map(|h| decode::digest(&h.digests())),
        changed,
        dirty,
        run_codes: Vec::new(),
        hidden,
        tree_sha,
        as_of: args.as_of.clone().unwrap_or_else(today),
    };
    let Some((old, head)) = roots else {
        let report = check::observe(facts);
        publish(&report, Vec::new())?;
        return Ok((report, None));
    };
    let env = ExecutionEnv {
        os: env::consts::OS.to_owned(),
        arch: env::consts::ARCH.to_owned(),
    };
    let mut evidence = Evidence {
        inputs,
        receipts,
        env: env.clone(),
        selected: BTreeMap::new(),
        commit: commit.or(checked_out.clone()),
    };
    let violations = check::governance(old.as_ref(), &head, &facts);
    // Markers are local, never governance records. A commit-only judgment cannot see them.
    let identity = files::identity(&root);
    let tree = &facts.tree_sha;
    let marker = |name: &str| {
        let key = (&identity, tree, name, &head.check_digests[name], &env);
        private.join("keelume").join(decode::digest(&key))
    };
    if args.head.is_none() {
        for name in head.check_digests.keys() {
            if let Some(id) = files::selected(&marker(name))? {
                evidence.selected.insert(name.clone(), id);
            }
        }
    }
    let mut ran = Vec::new();
    if args.run {
        let runs = check::runs(&head, &facts.as_of, &violations);
        let checks = &head.project.record.checks;
        let validate = |name: &str| {
            let output = checks[name].output.iter();
            for path in files::followed(&top, None, &head.project.path, output)? {
                if path.eq_ignore_ascii_case(decode::LOCAL) {
                    return Err("a check cannot replace local settings".to_owned());
                }
                if files::present(&top.join(&path))
                    && !git::listed(&top, &path, checked_out.is_some(), true)?
                {
                    return Err("an existing output must be ignored and untracked".to_owned());
                }
            }
            Ok(())
        };
        for name in &runs {
            validate(name)?;
        }
        for (index, name) in runs.into_iter().enumerate() {
            if index > 0 {
                validate(name)?;
            }
            files::write(&[(marker(name), String::new())])?;
            evidence.selected.insert(name.to_owned(), String::new());
            match run_check(&top, name, &checks[name]) {
                Ok(input) => ran.push(input),
                Err(code) => facts.run_codes.push((name.to_owned(), code)),
            }
            // Recheck every boundary, before another check could restore the original tree.
            let stable = worktree().is_ok_and(|(paths, hidden, dirty)| {
                paths == ignore && hidden == facts.hidden && dirty == facts.dirty
            }) && git::tree(&top, &base, None, &ignore)
                .is_ok_and(|(tree, _)| tree == facts.tree_sha);
            let changed = on_disk && roots::policy(&top, named.as_deref()) != facts.policy_digest;
            if !stable {
                facts.run_codes.push((name.to_owned(), "tree_changed"));
            }
            if changed {
                facts.run_codes.push((name.to_owned(), "policy_changed"));
            }
            if !stable || changed {
                ran.clear();
                break;
            }
        }
    }
    let mut due = Vec::new();
    let commit = checked_out.as_deref().filter(|_| clean && !ran.is_empty());
    let mut inputs = credited(&head, tree, evidence);
    inputs.extend(ran);
    for input in &mut inputs {
        let stored = matches!(input.source, Source::Receipt | Source::Reused);
        decode::case_ids(&head, &input.check, &mut input.results, stored);
    }
    if let Some(commit) = commit
        && (at_commit || git::tree(&top, &base, Some(commit), &[])?.0 == *tree)
    {
        for input in inputs.iter().filter(|i| i.source == Source::Run) {
            let digest = &head.check_digests[&input.check];
            let receipt = decode::receipt_of(input, digest, tree, &env, commit);
            let text = report::json(&receipt);
            if text.len() < decode::MAX_BYTES {
                due.push((marker(&input.check), receipt.id, text));
            }
        }
    }
    let report = check::judge(old.as_ref(), &head, facts, inputs, violations);
    let mut written = Vec::new();
    let _writer = (!due.is_empty())
        .then(|| files::lock(&root, true))
        .transpose()?;
    for (path, id, text) in due {
        if let Some(file) = files::receipt(&root, &id) {
            written.push((file, text));
        }
        written.push((path, id));
    }
    publish(&report, written)?;
    Ok((report, Some(head)))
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
