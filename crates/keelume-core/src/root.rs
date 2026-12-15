//! One side of a governance root, decoded by the caller, and the rules it must obey (STORE-01).

use keelume_model::records::*;
use std::collections::{BTreeMap, BTreeSet};
use unicode_normalization::UnicodeNormalization;

/// A record decoded from its root-relative `path`, with the digest of its content (STORE-03).
pub struct Entry<T> {
    pub path: String,
    pub digest: String,
    pub record: T,
}

/// The records of one side of a change.
pub struct Root {
    pub project: Entry<Project>,
    pub invariants: Vec<Entry<Invariant>>,
    pub plans: Vec<Entry<Plan>>,
    pub packages: Vec<Entry<Package>>,
    pub reviews: Vec<Entry<Review>>,
    pub issues: Vec<Entry<Issue>>,
    pub decisions: Vec<Entry<Decision>>,
    /// The receipts in `evidence/`, which no policy digest covers.
    pub receipts: Vec<Entry<Receipt>>,
    /// The digest of each `[checks.<name>]` table, by name, which a receipt binds (EVID-01).
    pub check_digests: BTreeMap<String, String>,
    /// The digest of each invariant without its `[[exceptions]]`, by ID, which a decision
    /// binds (STORE-03).
    pub bound_digests: BTreeMap<String, String>,
}

impl Root {
    pub fn requirements(&self) -> impl Iterator<Item = &Requirement> {
        self.plans.iter().flat_map(|p| &p.record.requirements)
    }

    /// Each policy record's digest by ID, `keelume.toml` under the project ID.
    pub fn digests(&self) -> BTreeMap<&str, &str> {
        let project = &self.project;
        let mut digests = BTreeMap::from([(project.record.id.as_str(), project.digest.as_str())]);
        for entry in &self.invariants {
            digests.insert(&entry.record.id, &entry.digest);
        }
        for entry in &self.decisions {
            digests.insert(&entry.record.id, &entry.digest);
        }
        for entry in &self.plans {
            digests.insert(&entry.record.id, &entry.digest);
        }
        for entry in &self.packages {
            digests.insert(&entry.record.id, &entry.digest);
        }
        digests
    }

    /// Changes during a run include reviews and issues, even though the published policy
    /// digest excludes them. Concurrent receipt publication is expected.
    pub fn governance(&self) -> BTreeMap<&str, &str> {
        let mut all = self.digests();
        for i in &self.issues {
            all.insert(&i.record.id, &i.digest);
        }
        for review in &self.reviews {
            all.insert(&review.path, &review.digest);
        }
        all
    }

    /// The `output` path of each check that has one.
    pub fn outputs(&self) -> impl Iterator<Item = &String> {
        let checks = self.project.record.checks.values();
        checks.filter_map(|check| check.output.as_ref())
    }

    pub fn decision(&self, id: &str) -> Option<&Decision> {
        let mut decisions = self.decisions.iter().map(|e| &e.record);
        decisions.find(|d| d.id == id)
    }

    /// Checks the rules beyond the decoder's for a binary of `version`. The first fault is
    /// returned as `<root-relative file>: <what is wrong>`.
    pub fn validate(&self, version: &str) -> Result<(), String> {
        let (path, project) = (&self.project.path, &self.project.record);
        ensure(is_name(&project.id), path, NAME)?;
        for (tag, seats) in &project.review_seats {
            let valid = is_name(tag) && seats.iter().all(|seat| is_name(seat));
            ensure(valid, path, NAME)?;
        }
        let seats = project.review_seats.get("default");
        let seated = seats.is_some_and(|seats| !seats.is_empty());
        let missing = "the default review seats are missing or empty";
        ensure(seated, path, missing)?;
        for (name, check) in &project.checks {
            ensure(is_name(name), path, NAME)?;
            ensure(name != "receipt", path, "a check is named receipt")?;
            let command = check.command.first().is_some_and(|p| !p.is_empty());
            ensure(command, path, "a check has an empty command")?;
            let within = check
                .timeout_seconds
                .is_none_or(|t| (1..=3600).contains(&t));
            ensure(within, path, "timeout_seconds is outside 1 to 3600")?;
            let lens = check.format == Format::CratelensV2 && check.required_ids.is_some();
            ensure(!lens, path, "a cratelens-v2 check has required_ids")?;
        }
        let minimum = precedence(&project.min_keelume_version);
        ensure(minimum.is_some(), path, "min_keelume_version is not SemVer")?;
        let supported = minimum <= precedence(version);
        ensure(supported, path, "min_keelume_version is above this binary")?;
        governance_paths(path, self.outputs())?;
        let mut ids = BTreeSet::from([project.id.as_str()]);
        let mut register = |path: &str, id| {
            ensure(is_name(id), path, NAME)?;
            if !ids.insert(id) {
                return Err(format!("{path}: the ID {id} is used twice"));
            }
            Ok(())
        };
        // Each decision's id is judged against its path before an exception names it.
        for Entry { path, record, .. } in &self.decisions {
            let number = record.id.strip_prefix("DEC-").filter(|n| n.len() == 4);
            let numbered = number.is_some_and(digits);
            let named = numbered && stem(path) == Some(record.id.as_str());
            ensure(named, path, "the id does not match the file name")?;
            decision_fields(record).map_err(|why| format!("{path}: {why}"))?;
            register(path, &record.id)?;
        }
        let check_entry = |path: &str, entry: &String| {
            let (name, case) = entry.split_once(':').unzip();
            let check = project.checks.get(name.unwrap_or(entry));
            let unknown = "a check-list entry names no declared check";
            ensure(check.is_some() && case != Some(""), path, unknown)?;
            let lens = check.is_some_and(|c| c.format == Format::CratelensV2);
            ensure(
                !lens || case.is_none(),
                path,
                "a check-list entry names a case of a cratelens-v2 check",
            )
        };
        for Entry { path, record, .. } in &self.invariants {
            let named = stem(path) == Some(record.id.as_str()) && record.id.starts_with("INV-");
            ensure(named, path, "the id does not match the file name")?;
            register(path, &record.id)?;
            let mut surfaces = record.surface_checks.keys();
            ensure(surfaces.all(|s| is_name(s)), path, NAME)?;
            let lists = record.surface_checks.values();
            let filled = lists.len() > 0 && lists.clone().all(|list| !list.is_empty());
            ensure(filled, path, "a surface or a check list is missing")?;
            for entry in lists.flatten() {
                check_entry(path, entry)?;
            }
            for exception in &record.exceptions {
                register(path, &exception.id)?;
                let dated = is_date(&exception.valid_from) && is_date(&exception.expires_on);
                ensure(dated, path, DATE)?;
                let decided = self.decision(&exception.decision).is_some();
                ensure(decided, path, "an exception names no decision")?;
            }
        }
        let named = |path: &str, id: &String, prefix: &str, status: &str| {
            ensure(
                id.starts_with(prefix) && stem(path) == Some(id),
                path,
                "invalid record ID",
            )?;
            let valid = if prefix == "ISS-" {
                matches!(status, "open" | "deferred" | "resolved" | "withdrawn")
            } else {
                matches!(status, "active" | "done" | "withdrawn")
            };
            ensure(valid, path, "invalid status")
        };
        for entry in &self.plans {
            let (path, p) = (&entry.path, &entry.record);
            named(path, &p.id, "PLAN-", &p.status)?;
            register(path, &p.id)?;
            ensure(p.authors.iter().all(|a| is_name(a)), path, NAME)?;
            for r in &p.requirements {
                register(path, &r.id)?;
                let lists = r.positive_checks.iter().chain(&r.negative_checks);
                let valid = r.id.starts_with("REQ-")
                    && r.surfaces.iter().all(|s| is_name(s))
                    && r.surfaces.iter().collect::<BTreeSet<_>>().len() == r.surfaces.len()
                    && lists.clone().next().is_some();
                ensure(valid, path, "invalid requirement")?;
                for (surface, list) in lists {
                    ensure(
                        r.surfaces.contains(surface) && !list.is_empty(),
                        path,
                        "invalid check list",
                    )?;
                    for entry in list {
                        check_entry(path, entry)?;
                    }
                }
            }
        }
        let mut owners = BTreeSet::new();
        let mut dependencies = BTreeMap::new();
        for entry in &self.packages {
            let (path, w) = (&entry.path, &entry.record);
            named(path, &w.id, "WP-", &w.status)?;
            register(path, &w.id)?;
            governance_paths(path, w.allowed_paths.iter())?;
            let valid = w.authors.iter().all(|a| is_name(a))
                && w.risk_tags
                    .iter()
                    .all(|tag| project.review_seats.get(tag).is_some_and(|v| !v.is_empty()))
                && !w.in_scope.iter().any(|s| w.out_of_scope.contains(s));
            ensure(valid, path, "invalid scope, author or risk tag")?;
            let plan = self
                .plans
                .iter()
                .find(|p| p.record.id == w.plan)
                .ok_or_else(|| format!("{path}: unknown plan"))?;
            for id in &w.owns {
                let owns = plan.record.requirements.iter().any(|r| r.id == *id);
                ensure(
                    owns && (w.status == "withdrawn" || owners.insert(id)),
                    path,
                    "invalid ownership",
                )?;
            }
            dependencies.insert(&w.id, (path, &w.depends_on));
        }
        // Each pass removes the packages whose dependencies have already been checked.
        let mut done = BTreeSet::new();
        while let Some((_, (path, _))) = dependencies.first_key_value() {
            let ready: Vec<_> = dependencies
                .iter()
                .filter(|(_, (_, deps))| deps.iter().all(|d| done.contains(d)))
                .map(|(id, _)| *id)
                .collect();
            if ready.is_empty() {
                return Err(format!("{path}: invalid dependency graph"));
            }
            for id in ready {
                dependencies.remove(id);
                done.insert(id);
            }
        }
        for entry in &self.issues {
            let (path, i) = (&entry.path, &entry.record);
            named(path, &i.id, "ISS-", &i.status)?;
            register(path, &i.id)?;
            let valid = i.status != "deferred"
                || [&i.reason, &i.revisit_conditions]
                    .iter()
                    .all(|v| v.as_ref().is_some_and(|s| !s.trim().is_empty()));
            ensure(valid, path, "incomplete deferral")?;
        }
        for Entry { path, record, .. } in &self.receipts {
            let named = stem(path) == Some(record.id.as_str());
            ensure(named, path, "the id does not match the file name")?;
            register(path, &record.id)?;
        }
        for entry in &self.issues {
            let id = &entry.record.current_binding;
            let known = self.invariants.iter().any(|e| e.record.id == *id)
                || self.plans.iter().any(|e| e.record.id == *id)
                || self.packages.iter().any(|e| e.record.id == *id)
                || self.requirements().any(|r| r.id == *id);
            ensure(known, &entry.path, "unknown binding")?;
        }
        Ok(())
    }
}

const NAME: &str = "a name is not 1 to 64 of A-Za-z0-9_-";
const DATE: &str = "a date is not a calendar date YYYY-MM-DD";
const PATH: &str = "a governance path is not forward-slash and workspace-relative, or has a \
    ':' or an empty, '.', '..', '.git' or '.keelume' part";

/// The same fields are required on read and write. A historical target may no longer exist.
pub(crate) fn decision_fields(d: &Decision) -> Result<(), &'static str> {
    let dates = [&d.valid_from, &d.expires_on];
    if !dates.into_iter().flatten().all(|date| is_date(date)) {
        return Err(DATE);
    }
    let rebind = d.action == Action::Rebind;
    let valid_moves = match &d.rebinds {
        None => !rebind,
        Some(pairs) => {
            rebind && !pairs.is_empty() && pairs.iter().all(|p| is_name(&p.from) && is_name(&p.to))
        }
    };
    if !is_name(&d.by)
        || !is_name(&d.target)
        || d.reason.trim().is_empty()
        || d.scope.as_ref().is_some_and(|s| s.trim().is_empty())
        || !valid_moves
    {
        return Err("invalid decision");
    }
    Ok(())
}

/// `Ok` when a rule holds, else the fault `<path>: <what>`.
fn ensure(holds: bool, path: &str, what: &str) -> Result<(), String> {
    holds.then_some(()).ok_or_else(|| format!("{path}: {what}"))
}

/// The file name of a record path without its extension, `.toml` or `.json`.
fn stem(path: &str) -> Option<&str> {
    let name = path.rsplit('/').next()?;
    name.rsplit_once('.').map(|(stem, _)| stem)
}

pub fn is_name(name: &str) -> bool {
    let allowed = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    (1..=64).contains(&name.len()) && name.bytes().all(allowed)
}

/// A path as STORE-02 compares names: after NFC, with ASCII letters in lower case.
pub fn folded(path: &str) -> String {
    path.nfc().collect::<String>().to_ascii_lowercase()
}

/// Reserve missing index names even when changing case expands a letter or moves an accent.
pub fn index_comparison_key(path: &str) -> String {
    path.nfd()
        .collect::<String>()
        .to_lowercase()
        .to_uppercase()
        .nfc()
        .collect()
}

/// Whether a forward-slash path has an empty, `.`, `..`, `.git` or `.keelume` component,
/// compared ASCII case-insensitively after NFC (STORE-02).
pub fn protected(path: &str) -> bool {
    let names = ["", ".", "..", ".git", ".keelume"];
    folded(path).split('/').any(|part| names.contains(&part))
}

/// Whether a path is forward-slash, relative and free of protected components. A colon would
/// name a drive on Windows.
pub fn lexical(path: &str) -> bool {
    !path.contains(['\\', ':']) && !protected(path)
}

/// Checks that the governance paths of the file at `path` obey the lexical rule (STORE-02).
pub fn governance_paths<'a>(
    path: &str,
    mut paths: impl Iterator<Item = &'a String>,
) -> Result<(), String> {
    ensure(paths.all(|p| lexical(p)), path, PATH)
}

/// A prerelease identifier. Numeric identifiers rank below alphanumeric ones.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Identifier {
    Number(u64),
    Text(String),
}

/// The SemVer 2.0.0 precedence of `version`, comparable with `<`: its three numbers, whether
/// it is a release, then its prerelease identifiers. `None` when it is not SemVer.
fn precedence(version: &str) -> Option<(Vec<u64>, bool, Vec<Identifier>)> {
    let mut parts = version.splitn(2, '+');
    let (version, build) = (parts.next()?, parts.next());
    let mut parts = version.splitn(2, '-');
    let (core, prerelease) = (parts.next()?, parts.next());
    let numbers: Vec<u64> = core.split('.').map(number).collect::<Option<_>>()?;
    let mut identifiers = Vec::new();
    for part in prerelease.into_iter().flat_map(|p| p.split('.')) {
        let identifier = match number(part) {
            Some(value) => Identifier::Number(value),
            None if alphanumeric(part) && !digits(part) => Identifier::Text(part.to_owned()),
            None => return None,
        };
        identifiers.push(identifier);
    }
    let build = build.is_none_or(|b| b.split('.').all(alphanumeric));
    (numbers.len() == 3 && build).then_some((numbers, prerelease.is_none(), identifiers))
}

/// A SemVer numeric identifier: digits without a leading zero.
fn number(text: &str) -> Option<u64> {
    let canonical = digits(text) && (text == "0" || !text.starts_with('0'));
    canonical.then(|| text.parse().ok()).flatten()
}

fn digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
}

fn alphanumeric(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Whether `text` is a calendar date `YYYY-MM-DD`.
pub fn is_date(text: &str) -> bool {
    let parts: Vec<&str> = text.split('-').collect();
    let widths: Vec<usize> = parts.iter().map(|part| part.len()).collect();
    if widths != [4, 2, 2] || !text.bytes().all(|b| b.is_ascii_digit() || b == b'-') {
        return false;
    }
    let [year, month, day] = [0, 1, 2].map(|i| parts[i].parse::<usize>().unwrap_or(0));
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        2 => 28 + usize::from(leap),
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    (1..=12).contains(&month) && (1..=days).contains(&day)
}

/// The calendar date `days` after 1970-01-01, by Howard Hinnant's `civil_from_days`.
pub fn civil_date(days: u64) -> String {
    let shifted = days + 719_468;
    let (era, day_of_era) = (shifted / 146_097, shifted % 146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    // The shifted calendar starts in March.
    let month = (shifted_month + 2) % 12 + 1;
    let year = era * 400 + year_of_era + u64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

mod tests;
