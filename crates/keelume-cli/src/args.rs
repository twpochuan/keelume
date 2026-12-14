//! Hand-written argument parsing (GEN-01). Anything that does not parse is `None`.

use keelume_core::root::{is_date, is_name};
use keelume_model::records::{Action, Decision, Rebind, Review};
use std::{collections::BTreeSet, path::PathBuf};

pub(crate) const HELP: &str = "\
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
                 [--plan ID] [--wp ID]... [--no-auto-receipts] [--evidence-map FILE]
                 Use --no-auto-receipts to count only this run and explicit evidence.
                 Use --evidence-map with --head REF and only native reports to verify
                 their check IDs and SHA-256 digests against a trusted producer map.
                 Use an ignored or external report directory to keep the tree unchanged.
  impact         Compare requirement and verification digests at BASE HEAD [--format text|json|markdown]
  decide         amend|withdraw|exception|approve|rebind|release --target ID --by ACTOR --reason TEXT
                 [--scope TEXT] [--valid-from DATE] [--expires DATE] [--rebind FROM=TO]...
  review         Review --plan ID or --wp ID with --seat SEAT --by ACTOR
                 --requirement-coverage pass|fail --verification-sufficiency pass|fail
                 [--spec-only | --candidate REF] [--finding JSON]... [--notes TEXT]
  doctor         Report the Keelume version, the native target and the Git version

Options:
  --governance-dir DIR   Select an external root for init, check, status, impact, decide or review
  -h, --help     Print help
  -V, --version  Print version";

pub(crate) enum Command {
    Help,
    Version,
    Doctor,
    /// `init`: whether `--in-repo` is given, and the `--governance-dir`.
    Init(bool, Option<PathBuf>),
    Check(Check),
    /// `status`: the judgment it shares with `check`, and whether `--compact` is given.
    Status(Check, bool),
    Impact(String, String, Check),
    Write(Box<Record>, Option<PathBuf>),
}

pub(crate) enum Record {
    Decision(Decision),
    Review(Review, Option<String>),
}

/// The flags of `check`. `status` takes the defaults of those it lacks.
#[derive(Default)]
pub(crate) struct Check {
    pub role: String,
    pub plan: Option<String>,
    pub wps: Vec<String>,
    pub(crate) base: String,
    pub(crate) base_explicit: bool,
    pub(crate) head_explicit: bool,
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
    pub(crate) no_auto_receipts: bool,
    pub(crate) evidence_map: Option<PathBuf>,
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
        ["status", rest @ ..] => judgment(rest, "status"),
        ["check", rest @ ..] => judgment(rest, "check"),
        ["impact", a, b, rest @ ..] if is_value(a) && is_value(b) => {
            let Command::Check(flags) = judgment(rest, "impact")? else {
                return None;
            };
            Some(Command::Impact(a.to_string(), b.to_string(), flags))
        }
        ["review", rest @ ..] => writer(None, rest),
        ["decide", action, rest @ ..] => writer(Some(action), rest),
        _ => None,
    }
}

fn is_value(value: &str) -> bool {
    !value.is_empty() && !value.starts_with('-')
}

/// Parse once into the shared judgment, keeping the defaults for flags absent from `status`.
fn judgment(args: &[&str], kind: &str) -> Option<Command> {
    let status = kind == "status";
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
            "--wp" if kind == "check" => check.wps.push(value()?.into()),
            "--evidence" if kind == "check" => {
                // A check name may start with a dash.
                let (name, path) = args.next()?.split_once('=')?;
                if name.is_empty() || path.is_empty() {
                    return None;
                }
                check.evidence.push((name.to_owned(), PathBuf::from(path)));
            }
            _ if !seen.insert(flag) => return None,
            "--governance-dir" => check.governance_dir = Some(value()?.into()),
            "--plan" if kind == "check" => check.plan = Some(value()?.into()),
            "--as-of" if kind != "impact" => {
                check.as_of = Some(value().filter(|d| is_date(d))?.to_owned())
            }
            "--format" => {
                check.format = match value()? {
                    "text" => Format::Text,
                    "json" => Format::Json,
                    "markdown" => Format::Markdown,
                    _ => return None,
                };
            }
            "--compact" if status => compact = true,
            "--role" if status => match value()? {
                role @ ("maker" | "verifier" | "owner") => check.role = role.into(),
                _ => return None,
            },
            "--base" if kind == "check" => check.base = value()?.to_owned(),
            "--head" if kind == "check" => {
                let head = value()?;
                check.head = (head != "WORKTREE").then(|| head.to_owned());
            }
            "--allow-unconfigured" if kind == "check" => check.allow_unconfigured = true,
            "--run" if kind == "check" => check.run = true,
            "--no-auto-receipts" if kind == "check" => check.no_auto_receipts = true,
            "--evidence-map" if kind == "check" => check.evidence_map = Some(value()?.into()),
            "--report-dir" if kind == "check" => check.report_dir = Some(value()?.into()),
            _ => return None,
        }
    }
    check.base_explicit = seen.contains("--base");
    check.head_explicit = seen.contains("--head");
    if check.evidence_map.is_some() {
        if check.head.is_none()
            || check.run
            || check.evidence.is_empty()
            || check.evidence.iter().any(|(id, _)| id == "receipt")
        {
            return None;
        }
        check.no_auto_receipts = true;
    }
    Some(if status {
        Command::Status(check, compact)
    } else {
        Command::Check(check)
    })
}

fn writer(action: Option<&str>, args: &[&str]) -> Option<Command> {
    let mut args = args.iter().copied();
    let mut fields = std::collections::BTreeMap::new();
    let mut findings = Vec::new();
    let mut moves = Vec::new();
    while let Some(key) = args.next() {
        let v = if key == "--spec-only" {
            "spec"
        } else {
            args.next().filter(|v| is_value(v))?
        };
        match key {
            "--finding" if action.is_none() && v.trim_start().starts_with('{') => {
                findings.push(serde_json::from_str(v).ok()?)
            }
            "--rebind" if action.is_some() => {
                let (from, to) = v.split_once('=')?;
                if !is_name(from) || !is_name(to) {
                    return None;
                }
                moves.push(Rebind {
                    from: from.into(),
                    to: to.into(),
                });
            }
            _ if fields.insert(key, v.to_string()).is_some() => return None,
            _ => (),
        }
    }
    let dir = fields.remove("--governance-dir").map(Into::into);
    let by = fields.remove("--by")?;
    let record = if let Some(action) = action {
        let action = serde_json::from_value::<Action>(action.into()).ok()?;
        let valid_from = fields.remove("--valid-from");
        let expires_on = fields.remove("--expires");
        if ![&valid_from, &expires_on]
            .into_iter()
            .flatten()
            .all(|d| is_date(d))
        {
            return None;
        }
        Record::Decision(Decision {
            id: String::new(),
            target_digest: String::new(),
            target_revision: None,
            by,
            action,
            valid_from,
            expires_on,
            target: fields.remove("--target")?,
            reason: fields.remove("--reason")?,
            scope: fields.remove("--scope"),
            rebinds: (!moves.is_empty()).then_some(moves),
        })
    } else {
        let wp = fields.contains_key("--wp");
        let target = fields.remove("--wp").or_else(|| fields.remove("--plan"))?;
        if !target.starts_with(if wp { "WP-" } else { "PLAN-" }) {
            return None;
        }
        let candidate = fields.remove("--candidate");
        let spec = fields.remove("--spec-only").is_some();
        if spec && candidate.is_some() {
            return None;
        }
        let implementation = !spec && (wp || candidate.is_some());
        let mut conclusion = |key| {
            fields
                .remove(key)
                .filter(|s| matches!(s.as_str(), "pass" | "fail"))
        };
        let r = Review {
            target,
            target_revision: 0,
            target_digest: String::new(),
            reviewer: by,
            findings,
            requirement_coverage: conclusion("--requirement-coverage")?,
            verification_sufficiency: conclusion("--verification-sufficiency")?,
            seat: fields.remove("--seat")?,
            notes: fields.remove("--notes"),
            scope: if implementation {
                "implementation"
            } else {
                "spec"
            }
            .into(),
            reviewed_tree_sha: None,
            reviewed_scope_digest: None,
            obligation_digests: Default::default(),
        };
        Record::Review(r, candidate)
    };
    fields
        .is_empty()
        .then(|| Command::Write(Box::new(record), dir))
}
