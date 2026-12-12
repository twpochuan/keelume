//! Hand-written argument parsing (GEN-01). Anything that does not parse is `None`.

use keelume_core::root::is_date;
use std::{collections::BTreeSet, path::PathBuf};

pub(crate) enum Command {
    Help,
    Version,
    Doctor,
    /// `init`: whether `--in-repo` is given, and the `--governance-dir`.
    Init(bool, Option<PathBuf>),
    Check(Check),
    /// `status`: the judgment it shares with `check`, and whether `--compact` is given.
    Status(Check, bool),
}

/// The flags of `check`. `status` takes the defaults of those it lacks.
#[derive(Default)]
pub(crate) struct Check {
    pub(crate) base: String,
    /// The head ref, or `None` for `WORKTREE`.
    pub(crate) head: Option<String>,
    pub(crate) allow_unconfigured: bool,
    pub(crate) as_of: Option<String>,
    pub(crate) format: Format,
    pub(crate) governance_dir: Option<PathBuf>,
    /// Each `--evidence CHECK=PATH` in order, `receipt` naming a receipt (EVID-01).
    pub(crate) evidence: Vec<(String, PathBuf)>,
    /// Whether `--run` runs the checks that the judgment names (RUN-01).
    pub(crate) run: bool,
    /// The `--report-dir`, which receives the report too (RUN-02).
    pub(crate) report_dir: Option<PathBuf>,
}

#[derive(Default)]
pub(crate) enum Format {
    #[default]
    Text,
    Json,
    Markdown,
}

pub(crate) fn parse(args: &[&str]) -> Option<Command> {
    match args {
        ["-h" | "--help"] => Some(Command::Help),
        ["-V" | "--version"] => Some(Command::Version),
        ["doctor"] => Some(Command::Doctor),
        ["init"] => Some(Command::Init(false, None)),
        ["init", "--in-repo"] => Some(Command::Init(true, None)),
        ["init", "--governance-dir", dir] if is_value(dir) => {
            Some(Command::Init(false, Some(PathBuf::from(dir))))
        }
        ["status", rest @ ..] => judgment(rest, true),
        ["check", rest @ ..] => judgment(rest, false),
        _ => None,
    }
}

fn is_value(value: &str) -> bool {
    !value.is_empty() && !value.starts_with('-')
}

/// Parse once into the shared judgment, keeping the defaults for flags absent from `status`.
fn judgment(args: &[&str], status: bool) -> Option<Command> {
    let mut check = Check {
        base: "HEAD".to_owned(),
        ..Check::default()
    };
    let mut compact = false;
    let mut seen = BTreeSet::new();
    let mut args = args.iter().copied();
    while let Some(flag) = args.next() {
        let mut value = || args.next().filter(|v| is_value(v));
        match flag {
            // Only evidence can repeat. Preserve its order.
            "--evidence" if !status => {
                // A check name may start with a dash.
                let (name, path) = args.next()?.split_once('=')?;
                if name.is_empty() || path.is_empty() {
                    return None;
                }
                check.evidence.push((name.to_owned(), PathBuf::from(path)));
            }
            _ if !seen.insert(flag) => return None,
            "--governance-dir" => check.governance_dir = Some(value()?.into()),
            "--as-of" => check.as_of = Some(value().filter(|d| is_date(d))?.to_owned()),
            "--format" => {
                check.format = match value()? {
                    "text" => Format::Text,
                    "json" => Format::Json,
                    "markdown" => Format::Markdown,
                    _ => return None,
                };
            }
            "--compact" if status => compact = true,
            // All roles currently permit only `check`.
            "--role" if status => match value()? {
                "maker" | "verifier" | "owner" => {}
                _ => return None,
            },
            "--base" if !status => check.base = value()?.to_owned(),
            "--head" if !status => {
                let head = value()?;
                check.head = (head != "WORKTREE").then(|| head.to_owned());
            }
            "--allow-unconfigured" if !status => check.allow_unconfigured = true,
            "--run" if !status => check.run = true,
            "--report-dir" if !status => check.report_dir = Some(value()?.into()),
            _ => return None,
        }
    }
    Some(if status {
        Command::Status(check, compact)
    } else {
        Command::Check(check)
    })
}
