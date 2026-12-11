//! One side of a governance root, decoded by the caller, and the rules it must obey (STORE-01).

use keelume_model::records::{Check, Decision, Format, Invariant, Project, Receipt};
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
    /// Each record's digest by ID, `keelume.toml` under the project ID.
    pub fn digests(&self) -> BTreeMap<&str, &str> {
        let project = &self.project;
        let mut digests = BTreeMap::from([(project.record.id.as_str(), project.digest.as_str())]);
        for entry in &self.invariants {
            digests.insert(&entry.record.id, &entry.digest);
        }
        for entry in &self.decisions {
            digests.insert(&entry.record.id, &entry.digest);
        }
        digests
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
        let mut names = vec![&project.id];
        names.extend(project.checks.keys());
        for (tag, seats) in &project.review_seats {
            names.push(tag);
            names.extend(seats);
        }
        ensure(names.iter().all(|n| is_name(n)), path, NAME)?;
        let seats = project.review_seats.get("default");
        let seated = seats.is_some_and(|seats| !seats.is_empty());
        ensure(
            seated,
            path,
            "the default review seats are missing or empty",
        )?;
        let commands = project
            .checks
            .values()
            .all(|check| !check.command.is_empty());
        ensure(commands, path, "a check has an empty command")?;
        let minimum = precedence(&project.min_keelume_version);
        ensure(minimum.is_some(), path, "min_keelume_version is not SemVer")?;
        let supported = minimum <= precedence(version);
        ensure(supported, path, "min_keelume_version is above this binary")?;
        let mut timeouts = project.checks.values().filter_map(|c| c.timeout_seconds);
        let within = timeouts.all(|t| (1..=3600).contains(&t));
        ensure(within, path, "timeout_seconds is outside 1 to 3600")?;
        // `--evidence receipt=PATH` names a receipt, never a check (EVID-01).
        let receipt = project.checks.contains_key("receipt");
        ensure(!receipt, path, "a check is named receipt")?;
        // A `cratelens-v2` output is one case, which no ID names (EVID-03).
        let lens = |check: &Check| check.format == Format::CratelensV2;
        let mut checks = project.checks.values();
        let required = checks.any(|check| lens(check) && check.required_ids.is_some());
        ensure(!required, path, "a cratelens-v2 check has required_ids")?;
        governance_paths(path, self.outputs())?;
        let declared = |entry: &String| match entry.split_once(':') {
            Some((check, case)) => !case.is_empty() && project.checks.contains_key(check),
            None => project.checks.contains_key(entry),
        };
        let cased = |entry: &String| {
            let check = entry.split_once(':').map(|(check, _)| check);
            check
                .and_then(|check| project.checks.get(check))
                .is_some_and(lens)
        };
        let mut ids = BTreeSet::from([project.id.as_str()]);
        // Each decision's id is judged against its path before an exception names it.
        for Entry { path, record, .. } in &self.decisions {
            let number = record.id.strip_prefix("DEC-").filter(|n| n.len() == 4);
            let numbered = number.is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()));
            let named = numbered && stem(path) == Some(record.id.as_str());
            ensure(named, path, "the id does not match the file name")?;
            let dates = [&record.valid_from, &record.expires_on];
            let dated = dates.into_iter().flatten().all(|date| is_date(date));
            ensure(dated, path, DATE)?;
            let id = &record.id;
            ensure(ids.insert(id), path, &format!("the ID {id} is used twice"))?;
        }
        for Entry { path, record, .. } in &self.invariants {
            let named = stem(path) == Some(record.id.as_str()) && record.id.starts_with("INV-");
            ensure(named, path, "the id does not match the file name")?;
            let mut record_ids = vec![&record.id];
            record_ids.extend(record.exceptions.iter().map(|e| &e.id));
            let surfaces = record.surface_checks.keys();
            let mut names = surfaces.chain(record_ids.iter().copied());
            ensure(names.all(|n| is_name(n)), path, NAME)?;
            for id in record_ids {
                ensure(ids.insert(id), path, &format!("the ID {id} is used twice"))?;
            }
            let lists = record.surface_checks.values();
            let filled = lists.len() > 0 && lists.clone().all(|list| !list.is_empty());
            ensure(filled, path, "a surface or a check list is missing")?;
            let declared = lists.clone().flatten().all(&declared);
            ensure(declared, path, "a check-list entry names no declared check")?;
            let cased = lists.flatten().any(&cased);
            let what = "a check-list entry names a case of a cratelens-v2 check";
            ensure(!cased, path, what)?;
            for exception in &record.exceptions {
                let dated = is_date(&exception.valid_from) && is_date(&exception.expires_on);
                ensure(dated, path, DATE)?;
                let decided = self.decision(&exception.decision).is_some();
                ensure(decided, path, "an exception names no decision")?;
            }
        }
        for Entry { path, record, .. } in &self.receipts {
            let hex = record.id.strip_prefix("EV-").filter(|hex| hex.len() == 12);
            let lowercase = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
            let hex = hex.is_some_and(|hex| hex.bytes().all(lowercase));
            let named = hex && stem(path) == Some(record.id.as_str());
            ensure(named, path, "the id does not match the file name")?;
            let id = &record.id;
            ensure(ids.insert(id), path, &format!("the ID {id} is used twice"))?;
        }
        Ok(())
    }
}

const NAME: &str = "a name is not 1 to 64 of A-Za-z0-9_-";
const DATE: &str = "a date is not a calendar date YYYY-MM-DD";
const PATH: &str = "a governance path is not forward-slash and workspace-relative, or has a \
    ':' or an empty, '.', '..', '.git' or '.keelume' part";

/// `Ok` when a rule holds, else the fault `<path>: <what>`.
fn ensure(holds: bool, path: &str, what: &str) -> Result<(), String> {
    holds.then_some(()).ok_or_else(|| format!("{path}: {what}"))
}

/// The file name of a record path without its extension, `.toml` or `.json`.
fn stem(path: &str) -> Option<&str> {
    let name = path.rsplit('/').next()?;
    name.rsplit_once('.').map(|(stem, _)| stem)
}

fn is_name(name: &str) -> bool {
    let allowed = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    (1..=64).contains(&name.len()) && name.bytes().all(allowed)
}

/// A path as STORE-02 compares names: after NFC, with ASCII letters in lower case.
fn folded(path: &str) -> String {
    path.nfc().collect::<String>().to_ascii_lowercase()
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

/// Where `path` leads in a tree whose symbolic links map their paths, as Git lists them, to
/// their target text, resolved one component at a time as a host does, so that `..` leaves the
/// real directory: each link met gives way to its target, read from the link's directory.
/// `None` when a link is another spelling of the path so far, in ASCII letter case or in
/// normalization, since hosts differ on whether such a link is met; when a target is absolute
/// or holds a backslash or a colon, which Windows reads as a separator and a drive; when a path
/// climbs above the top; or after 40 links, as in a cycle (STORE-02).
pub fn resolve(path: &str, links: &BTreeMap<String, String>) -> Option<String> {
    let (mut real, mut rest) = (Vec::new(), Vec::from_iter(path.split('/').rev()));
    let mut followed = 0;
    while let Some(part) = rest.pop() {
        if part == ".." {
            real.pop()?;
        } else if !part.is_empty() && part != "." {
            real.push(part);
            let at = real.join("/");
            let same = folded(&at);
            if links.keys().any(|key| *key != at && folded(key) == same) {
                return None;
            }
            if let Some(target) = links.get(&at) {
                followed += 1;
                if followed > 40 || target.starts_with('/') || target.contains(['\\', ':']) {
                    return None;
                }
                real.pop();
                rest.extend(target.split('/').rev());
            }
        }
    }
    Some(real.join("/"))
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
