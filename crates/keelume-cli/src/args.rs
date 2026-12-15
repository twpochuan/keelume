//! Hand-written argument parsing (GEN-01). Anything that does not parse is `None`.

use keelume_core::root::{is_date, is_name};
use keelume_model::records::{Action, Decision, Rebind, Review};
use std::path::PathBuf;
use usage::is_value;

mod usage;

pub(crate) enum Command {
    Help(String),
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
    pub coverage: bool,
    pub plan: Option<String>,
    pub all_plans: bool,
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
    pub(crate) explain_receipt: Option<PathBuf>,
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
    let (&name, rest) = args.split_first()?;
    match args {
        ["-h" | "--help"] => return Some(Command::Help(usage::overview())),
        ["-V" | "--version"] => return Some(Command::Version),
        _ => (),
    }
    let page = usage::COMMANDS.iter().find(|p| p.name == name)?;
    if matches!(rest, ["-h" | "--help"]) {
        return Some(Command::Help(page.help()));
    }
    match (name, rest) {
        ("doctor", []) => Some(Command::Doctor),
        ("init", _) => match page.options(rest)?.as_slice() {
            [] => Some(Command::Init(false, None)),
            [("--in-repo", _)] => Some(Command::Init(true, None)),
            [("--governance-dir", dir)] => Some(Command::Init(false, Some(PathBuf::from(dir)))),
            _ => None,
        },
        ("status" | "check", _) => judgment(page.options(rest)?, name == "status"),
        ("impact", [a, b, rest @ ..]) if is_value(a) && is_value(b) => {
            let Command::Check(flags) = judgment(page.options(rest)?, false)? else {
                return None;
            };
            Some(Command::Impact(a.to_string(), b.to_string(), flags))
        }
        ("review", _) => writer(None, page.options(rest)?),
        ("decide", [action, rest @ ..]) if usage::ACTIONS.contains(action) => {
            writer(Some(action), page.options(rest)?)
        }
        _ => None,
    }
}

/// Parse once into the shared judgment, keeping the defaults for flags absent from `status`.
fn judgment(options: Vec<(&str, &str)>, status: bool) -> Option<Command> {
    let mut check = Check {
        base: usage::BASE.to_owned(),
        ..Check::default()
    };
    let mut compact = false;
    for (flag, value) in options {
        match flag {
            "--wp" => check.wps.push(value.into()),
            "--evidence" => {
                let (name, path) = value.split_once('=')?;
                if name.is_empty() || path.is_empty() {
                    return None;
                }
                check.evidence.push((name.to_owned(), PathBuf::from(path)));
            }
            "--governance-dir" => check.governance_dir = Some(value.into()),
            "--plan" => check.plan = Some(value.into()),
            "--all-plans" => check.all_plans = true,
            "--as-of" if is_date(value) => check.as_of = Some(value.into()),
            "--format" => {
                check.format = match value {
                    "text" => Format::Text,
                    "json" => Format::Json,
                    "markdown" => Format::Markdown,
                    _ => return None,
                };
            }
            "--compact" => compact = true,
            "--coverage" => check.coverage = true,
            "--role" => check.role = value.into(),
            "--base" => {
                check.base_explicit = true;
                check.base = value.to_owned();
            }
            "--head" => {
                check.head_explicit = true;
                check.head = (value != usage::WORKTREE).then(|| value.to_owned());
            }
            "--allow-unconfigured" => check.allow_unconfigured = true,
            "--run" => check.run = true,
            "--no-auto-receipts" => check.no_auto_receipts = true,
            "--evidence-map" => check.evidence_map = Some(value.into()),
            "--explain-receipt" => check.explain_receipt = Some(value.into()),
            "--report-dir" => check.report_dir = Some(value.into()),
            _ => return None,
        }
    }
    if status && check.coverage && !compact {
        return None;
    }
    if check.all_plans && check.wps.is_empty() {
        return None;
    }
    if check.explain_receipt.is_some() && (check.run || check.report_dir.is_some()) {
        return None;
    }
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

fn writer(action: Option<&str>, options: Vec<(&str, &str)>) -> Option<Command> {
    let mut fields = std::collections::BTreeMap::new();
    let mut findings = Vec::new();
    let mut moves = Vec::new();
    for (key, v) in options {
        match key {
            "--finding" if v.trim_start().starts_with('{') => {
                findings.push(serde_json::from_str(v).ok()?)
            }
            "--rebind" => {
                let (from, to) = v.split_once('=')?;
                if !is_name(from) || !is_name(to) {
                    return None;
                }
                moves.push(Rebind {
                    from: from.into(),
                    to: to.into(),
                });
            }
            _ => {
                fields.insert(key, v.to_string());
            }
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
        let implementation = !spec && (wp || candidate.is_some());
        let r = Review {
            target,
            target_revision: 0,
            target_digest: String::new(),
            reviewer: by,
            findings,
            requirement_coverage: fields.remove("--requirement-coverage")?,
            verification_sufficiency: fields.remove("--verification-sufficiency")?,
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
