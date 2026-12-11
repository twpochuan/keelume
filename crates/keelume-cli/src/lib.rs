//! The `keelume` command line: argument dispatch and the composition root for adapters.

mod adapters;
mod args;

use adapters::{
    render::{report, text},
    store::{decode, files},
    vcs::git::{self, Git},
};
use args::{Command, Format};
use keelume_core::{
    check::{self, Facts},
    root::civil_date,
};
use keelume_model::report::Verdict;
use std::{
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
  check          Judge a change against the active commitments of the root
                 [--base REF] [--head REF|WORKTREE] [--allow-unconfigured] [--as-of DATE]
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
        None => Err("invalid arguments; see 'keelume --help'".to_owned()),
    };
    let written = result.and_then(|(text, code)| match writeln!(io::stdout(), "{text}") {
        Ok(()) => Ok(code),
        Err(_) => Err("cannot write output".to_owned()),
    });
    match written {
        Ok(code) => ExitCode::from(code),
        Err(message) => {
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

/// Checks that a named root lies in a Git work tree other than the product's, at `top`.
fn locate(root: &Path, top: &Path, init: bool) -> Result<(), String> {
    let dir = files::probe(root, init).ok_or("the named governance root does not exist")?;
    match git::top(&dir) {
        Ok(other) if other != top => Ok(()),
        Ok(_) => Err("the named governance root is inside the product work tree".to_owned()),
        Err(_) => Err("the named governance root is not in a Git work tree".to_owned()),
    }
}

fn init(in_repo: bool, governance_dir: Option<PathBuf>) -> Result<(String, u8), String> {
    let top = git::top(Path::new("."))?;
    let root = match named(governance_dir).filter(|_| !in_repo) {
        Some(root) => locate(&root, &top, true).map(|()| root)?,
        None => top.join(".keelume"),
    };
    match files::init(&root, INIT)? {
        true => Ok(("Created keelume.toml".to_owned(), 0)),
        false => Ok(("Kept the existing keelume.toml".to_owned(), 0)),
    }
}

fn check(args: args::Check) -> Result<(String, u8), String> {
    let top = git::top(Path::new("."))?;
    let named = named(args.governance_dir);
    let external = named.is_some();
    let root = match named {
        Some(root) => locate(&root, &top, false).map(|()| Some(root))?,
        None => files::probe(&top.join(".keelume"), false),
    };
    if root.is_none() && !args.allow_unconfigured {
        return Err("there is no governance root; run 'keelume init'".to_owned());
    }
    let base = git::commit(&top, &args.base)?;
    let head = args.head.map(|head| git::commit(&top, &head)).transpose()?;
    let mut facts = Facts {
        trust_tier: match external {
            true => "external-governance-dir",
            false => "advisory-in-repo",
        },
        policy_digest: None,
        tree_sha: git::tree(&top, head.as_deref())?,
        as_of: args.as_of.unwrap_or_else(today),
    };
    let report = match root {
        None => check::observe(facts),
        Some(root) => {
            // The in-repo root is read at both commits, or on disk for `WORKTREE`. An external
            // root's base side is its own repository's `HEAD`, absent before its first commit,
            // and its head side is on disk.
            let (base, head) = match external {
                true => (git::commit(&root, "HEAD").ok(), None),
                false => (Some(base), head),
            };
            let at = |commit: String| git::files(&root, &commit, decode::is_record);
            let base = decode::root(&base.map_or(Ok(Vec::new()), at)?)?;
            let head = head.map_or_else(|| files::records(&root), at)?;
            let head = decode::root(&head)?.ok_or("the governance root has no keelume.toml")?;
            for side in base.iter().chain([&head]) {
                side.validate(VERSION)?;
            }
            facts.policy_digest = Some(decode::digest(&head.digests()));
            check::judge(base.as_ref(), &head, facts)
        }
    };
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

/// Today in UTC, the default `--as-of`.
fn today() -> String {
    let elapsed = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    civil_date(elapsed.map_or(0, |time| time.as_secs()) / 86_400)
}
