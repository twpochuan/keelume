//! Hand-written argument parsing (GEN-01). Anything that does not parse is `None`.

use keelume_core::root::is_date;
use std::{collections::BTreeMap, path::PathBuf};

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
pub(crate) struct Check {
    pub(crate) base: String,
    /// The head ref, or `None` for `WORKTREE`.
    pub(crate) head: Option<String>,
    pub(crate) allow_unconfigured: bool,
    pub(crate) as_of: Option<String>,
    pub(crate) format: Format,
    pub(crate) governance_dir: Option<PathBuf>,
}

pub(crate) enum Format {
    Text,
    Json,
    Markdown,
}

pub(crate) fn parse(args: &[&str]) -> Option<Command> {
    match args {
        ["-h" | "--help"] => Some(Command::Help),
        ["-V" | "--version"] => Some(Command::Version),
        ["doctor"] => Some(Command::Doctor),
        ["init", rest @ ..] => {
            let flags = flags(rest, &["--governance-dir"], &["--in-repo"])?;
            let in_repo = flags.contains_key("--in-repo");
            let governance_dir = flags.get("--governance-dir").map(PathBuf::from);
            let both = in_repo && governance_dir.is_some();
            (!both).then_some(Command::Init(in_repo, governance_dir))
        }
        ["status", rest @ ..] => {
            let valued = ["--role", "--as-of", "--format", "--governance-dir"];
            let flags = flags(rest, &valued, &["--compact"])?;
            // A role changes nothing while `check` is the only shipped command it permits.
            let role = flags.get("--role").copied().unwrap_or("maker");
            if !["maker", "verifier", "owner"].contains(&role) {
                return None;
            }
            let compact = flags.contains_key("--compact");
            judgment(&flags).map(|check| Command::Status(check, compact))
        }
        ["check", rest @ ..] => {
            let valued = [
                "--base",
                "--head",
                "--as-of",
                "--format",
                "--governance-dir",
            ];
            let flags = flags(rest, &valued, &["--allow-unconfigured"])?;
            judgment(&flags).map(Command::Check)
        }
        _ => None,
    }
}

/// The flags that `check` and `status` share, with the defaults of those absent.
fn judgment(flags: &BTreeMap<&str, &str>) -> Option<Check> {
    let format = match flags.get("--format").copied().unwrap_or("text") {
        "text" => Format::Text,
        "json" => Format::Json,
        "markdown" => Format::Markdown,
        _ => return None,
    };
    let as_of = flags.get("--as-of").copied();
    if as_of.is_some_and(|date| !is_date(date)) {
        return None;
    }
    let head = flags.get("--head").copied().filter(|r| *r != "WORKTREE");
    Some(Check {
        base: flags.get("--base").unwrap_or(&"HEAD").to_string(),
        head: head.map(String::from),
        allow_unconfigured: flags.contains_key("--allow-unconfigured"),
        as_of: as_of.map(String::from),
        format,
        governance_dir: flags.get("--governance-dir").map(PathBuf::from),
    })
}

/// Reads `--flag VALUE` pairs and bare switches, refusing unknown, repeated and valueless flags.
/// A value that is empty or starts with `-` is missing.
fn flags<'a>(
    args: &[&'a str],
    valued: &[&str],
    switches: &[&str],
) -> Option<BTreeMap<&'a str, &'a str>> {
    let mut found = BTreeMap::new();
    let mut args = args.iter();
    while let Some(&flag) = args.next() {
        let value = match flag {
            _ if switches.contains(&flag) => "",
            _ if valued.contains(&flag) => args
                .next()
                .filter(|v| !v.is_empty() && !v.starts_with('-'))?,
            _ => return None,
        };
        if found.insert(flag, value).is_some() {
            return None;
        }
    }
    Some(found)
}
