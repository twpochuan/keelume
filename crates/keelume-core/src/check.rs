//! The judgment `check` reports: the changed paths and index (STORE-02, CHECK-01), governance
//! changes and revisions (STORE-05), then each active invariant's surfaces and exceptions
//! (CHECK-02, CHECK-03). `status` views the same judgment (STATUS-01).

use crate::root::{Root, protected};
use keelume_model::records::{Action, Exception, Invariant, Status};
use keelume_model::report::{
    Change, CompactStatus, ExceptionState, Finding, Gap, Notice, Obligation, Pending, RecordDigest,
    Report, StatusView, Verdict,
};
use std::collections::{BTreeMap, BTreeSet};

/// What the caller established about the change before any judgment.
pub struct Facts {
    pub trust_tier: &'static str,
    pub policy_digest: Option<String>,
    pub tree_sha: String,
    pub as_of: String,
    /// The product paths that differ between the base commit and the head.
    pub changed: Vec<String>,
    /// The paths of assume-unchanged, skip-worktree or unmerged index entries.
    pub hidden: Vec<String>,
}

/// Findings, with their verdict, and notices, without one, by subject and code: the order in
/// which a report lists them.
type Outcomes = BTreeSet<(String, &'static str, Option<Verdict>)>;

/// A report that judges nothing: `OBSERVED`, for a checkout without a root (CHECK-02).
pub fn observe(facts: Facts) -> Report {
    Report {
        schema_version: 1,
        trust_tier: facts.trust_tier,
        governance_changes: Vec::new(),
        policy_digest: facts.policy_digest,
        counts: (),
        tree_sha: facts.tree_sha,
        as_of: facts.as_of,
        verdict: Verdict::Observed,
        obligations: Vec::new(),
        findings: Vec::new(),
        notices: Vec::new(),
    }
}

/// Judges the head side of a change against its base side, `None` when the root is new.
pub fn judge(base: Option<&Root>, head: &Root, facts: Facts) -> Report {
    let mut outcomes = Outcomes::new();
    for path in facts.changed.iter().filter(|path| protected(path)) {
        outcomes.insert((path.clone(), "protected_path", Some(Verdict::Violation)));
    }
    for path in &facts.hidden {
        let incomplete = Some(Verdict::Incomplete);
        outcomes.insert((path.clone(), "hidden_index_entry", incomplete));
    }
    let mut report = observe(facts);
    report.governance_changes = changes(base, head);
    let before = base.iter().flat_map(|base| &base.invariants);
    for old in before.map(|e| &e.record) {
        let mut after = head.invariants.iter().map(|e| &e.record);
        if let Some(new) = after.find(|new| new.id == old.id)
            && !revised(old, new)
        {
            let violation = Some(Verdict::Violation);
            outcomes.insert((old.id.clone(), "revision_not_raised", violation));
        }
    }
    let invariants = head.invariants.iter().map(|e| &e.record);
    let active: Vec<&Invariant> = invariants.filter(|i| i.status == Status::Active).collect();
    for invariant in &active {
        judge_invariant(head, invariant, &mut report, &mut outcomes);
    }
    if active.is_empty() {
        let subject = head.project.record.id.clone();
        outcomes.insert((subject, "no_active_commitments", Some(Verdict::Incomplete)));
    }
    for (subject, code, verdict) in outcomes {
        match verdict {
            Some(verdict) => report.findings.push(Finding {
                verdict,
                code,
                subject,
            }),
            None => report.notices.push(Notice { code, subject }),
        }
    }
    report.obligations.sort_by(|a, b| a.id.cmp(&b.id));
    let verdicts = report.obligations.iter().map(|o| o.verdict.clone());
    let verdicts = verdicts.chain(report.findings.iter().map(|f| f.verdict.clone()));
    report.verdict = verdicts.fold(Verdict::Pass, Verdict::max);
    report
}

/// Records added, modified or deleted between the sides, compared by digest.
fn changes(base: Option<&Root>, head: &Root) -> Vec<Change> {
    let (before, after) = (base.map(Root::digests).unwrap_or_default(), head.digests());
    let ids: BTreeSet<&str> = before.keys().chain(after.keys()).copied().collect();
    let mut changes = Vec::new();
    for id in ids {
        let change = match (before.get(id), after.get(id)) {
            (None, _) => "added",
            (_, None) => "deleted",
            (old, new) if old != new => "modified",
            _ => continue,
        };
        changes.push(Change {
            id: id.to_owned(),
            change,
        });
    }
    changes
}

/// Whether an invariant's head revision is not below its base one, and above it when anything
/// changed but the check lists and the exceptions (STORE-05). The set of surfaces counts.
fn revised(base: &Invariant, head: &Invariant) -> bool {
    let unchanged = base.title == head.title
        && base.status == head.status
        && base.authority == head.authority
        && base.beneficiaries == head.beneficiaries
        && base.statement == head.statement
        && base.surface_checks.keys().eq(head.surface_checks.keys());
    head.revision > base.revision || (head.revision == base.revision && unchanged)
}

/// Adds an active invariant's exception outcomes and one obligation per surface. Its active,
/// authorized exceptions waive every surface; two of them on one scope conflict.
fn judge_invariant(
    head: &Root,
    invariant: &Invariant,
    report: &mut Report,
    outcomes: &mut Outcomes,
) {
    let mut waivers = Vec::new();
    for exception in &invariant.exceptions {
        let subject = exception.id.clone();
        let authorized = authorized(head, invariant, exception);
        if !authorized {
            let violation = Some(Verdict::Violation);
            outcomes.insert((subject.clone(), "unauthorized_exception", violation));
        }
        // An upcoming or expired exception is a notice under the name of its state.
        let state = state(exception, &report.as_of);
        if state != "active" {
            outcomes.insert((subject, state, None));
        } else if authorized {
            waivers.push(exception);
        }
    }
    // The conflict comes from the first scope, in scope order, that two of them share.
    let mut scopes: BTreeMap<&str, Vec<&Exception>> = BTreeMap::new();
    for waiver in &waivers {
        scopes.entry(&waiver.scope).or_default().push(waiver);
    }
    let shared = scopes.into_values().find(|group| group.len() > 1);
    let overlapping = shared.unwrap_or_default();
    let mut witnesses = Vec::new();
    for exception in &overlapping {
        witnesses.push(format!("{}/{}", exception.id, exception.decision));
    }
    witnesses.sort();
    let from = overlapping.iter().map(|w| &w.valid_from).max();
    let to = overlapping.iter().map(|w| &w.expires_on).min();
    let overlap: Vec<String> = from.into_iter().chain(to).cloned().collect();
    if !overlapping.is_empty() {
        let conflict = Some(Verdict::Conflict);
        outcomes.insert((invariant.id.clone(), "overlapping_exceptions", conflict));
    }
    for (surface, entries) in &invariant.surface_checks {
        let mut missing = Vec::new();
        let verdict = if !overlapping.is_empty() {
            Verdict::Conflict
        } else if !waivers.is_empty() {
            Verdict::Pass
        } else {
            for id in entries {
                missing.push(Gap {
                    code: "no_evidence",
                    id: id.clone(),
                });
            }
            Verdict::Incomplete
        };
        report.obligations.push(Obligation {
            id: format!("{}/{surface}", invariant.id),
            verdict,
            evidence_method: "none",
            evidence: Vec::new(),
            missing,
            witnesses: witnesses.clone(),
            overlap: overlap.clone(),
        });
    }
}

/// Whether the exception's decision is a live `exception` on this invariant with the same
/// scope and dates. A decision is live unless a `withdraw` decision targets it.
fn authorized(head: &Root, invariant: &Invariant, exception: &Exception) -> bool {
    let mut decisions = head.decisions.iter().map(|e| &e.record);
    let withdrawn =
        decisions.any(|d| d.action == Action::Withdraw && d.target == exception.decision);
    let matches = head.decision(&exception.decision).is_some_and(|d| {
        d.action == Action::Exception
            && d.target == invariant.id
            && d.scope.as_ref() == Some(&exception.scope)
            && d.valid_from.as_ref() == Some(&exception.valid_from)
            && d.expires_on.as_ref() == Some(&exception.expires_on)
    });
    matches && !withdrawn
}

/// An exception's state at `as_of`: `upcoming` before `valid_from`, `expired` after
/// `expires_on`, else `active`.
fn state(exception: &Exception, as_of: &str) -> &'static str {
    if as_of < exception.valid_from.as_str() {
        "upcoming"
    } else if as_of > exception.expires_on.as_str() {
        "expired"
    } else {
        "active"
    }
}

/// The view `status` prints (STATUS-01): the head side's record digests and the state of each
/// of its exceptions, by ID, then every obligation of the report that is not `PASS` and every
/// finding, by ID and code.
pub fn status(head: &Root, report: &Report) -> StatusView {
    let mut records = Vec::new();
    for (id, digest) in head.digests() {
        records.push(RecordDigest {
            id: id.to_owned(),
            digest: digest.to_owned(),
        });
    }
    let mut exceptions = Vec::new();
    for invariant in head.invariants.iter().map(|e| &e.record) {
        for exception in &invariant.exceptions {
            exceptions.push(ExceptionState {
                id: exception.id.clone(),
                invariant: invariant.id.clone(),
                state: state(exception, &report.as_of),
            });
        }
    }
    exceptions.sort_by(|a, b| a.id.cmp(&b.id));
    let mut pending = Vec::new();
    for obligation in &report.obligations {
        if obligation.verdict != Verdict::Pass {
            pending.push(Pending {
                id: obligation.id.clone(),
                verdict: obligation.verdict.clone(),
                code: obligation.missing.first().map(|gap| gap.code),
            });
        }
    }
    for finding in &report.findings {
        pending.push(Pending {
            id: finding.subject.clone(),
            verdict: finding.verdict.clone(),
            code: Some(finding.code),
        });
    }
    pending.sort_by(|a, b| (&a.id, a.code).cmp(&(&b.id, b.code)));
    StatusView {
        schema_version: 1,
        policy_digest: report.policy_digest.clone(),
        as_of: report.as_of.clone(),
        records,
        exceptions,
        pending,
    }
}

/// The six keys of `status --compact`. `check` is the only shipped command that they may
/// name, for every role.
pub fn compact(view: &StatusView) -> CompactStatus {
    // The pending items are sorted by ID, so a subject with several findings blocks once.
    let mut ids: Vec<&String> = view.pending.iter().map(|item| &item.id).collect();
    ids.dedup();
    CompactStatus {
        policy_digest: view.policy_digest.clone(),
        pending_count: view.pending.len(),
        blockers: ids.iter().take(10).map(|id| id.to_string()).collect(),
        truncated: ids.len() > 10,
        next_permitted: vec!["check"],
        next: "check",
    }
}

#[cfg(test)]
mod tests {
    use super::{Facts, judge, revised};
    use crate::root::{Entry, Root};
    use keelume_model::records::{Action, Decision, Exception, Invariant, Project, Status};
    use keelume_model::report::Verdict;
    use std::collections::BTreeMap;

    fn entry<T>(record: T) -> Entry<T> {
        Entry {
            path: String::new(),
            digest: String::new(),
            record,
        }
    }

    fn invariant() -> Invariant {
        Invariant {
            id: "INV-001".to_owned(),
            revision: 1,
            title: "Requests are authorized".to_owned(),
            status: Status::Active,
            authority: "owners".to_owned(),
            beneficiaries: vec!["users".to_owned()],
            statement: "Every request is authorized.".to_owned(),
            surface_checks: BTreeMap::from([("api".to_owned(), vec!["unit".to_owned()])]),
            exceptions: Vec::new(),
        }
    }

    /// Exception `EXC-00<n>` on INV-001, backed by decision `DEC-000<n>` with `scope`.
    fn waiver(n: u32, scope: &str, decided: &str, from: &str, to: &str) -> (Exception, Decision) {
        let decision = format!("DEC-000{n}");
        let exception = Exception {
            id: format!("EXC-00{n}"),
            scope: scope.to_owned(),
            decision: decision.clone(),
            reason: "maintenance".to_owned(),
            valid_from: from.to_owned(),
            expires_on: to.to_owned(),
        };
        let decision = Decision {
            id: decision,
            action: Action::Exception,
            target: "INV-001".to_owned(),
            target_revision: Some(1),
            target_digest: "0".repeat(64),
            by: "alice".to_owned(),
            reason: "maintenance".to_owned(),
            scope: Some(decided.to_owned()),
            valid_from: Some(from.to_owned()),
            expires_on: Some(to.to_owned()),
            rebinds: None,
        };
        (exception, decision)
    }

    /// A root whose only invariant, INV-001, has the given exceptions and their decisions.
    fn root(waivers: Vec<(Exception, Decision)>) -> Root {
        let mut invariant = invariant();
        let mut decisions = Vec::new();
        for (exception, decision) in waivers {
            invariant.exceptions.push(exception);
            decisions.push(entry(decision));
        }
        let project = Project {
            id: "demo".to_owned(),
            min_keelume_version: "2.0.0".to_owned(),
            review_seats: BTreeMap::new(),
            checks: BTreeMap::new(),
        };
        Root {
            project: entry(project),
            invariants: vec![entry(invariant)],
            decisions,
        }
    }

    fn facts() -> Facts {
        Facts {
            trust_tier: "advisory-in-repo",
            policy_digest: None,
            tree_sha: String::new(),
            as_of: "2027-01-15".to_owned(),
            changed: Vec::new(),
            hidden: Vec::new(),
        }
    }

    #[test]
    fn a_revision_rises_with_any_change_but_to_check_lists_and_exceptions() {
        let base = invariant();
        let revised_by = |change: fn(&mut Invariant), revision: u32| {
            let mut head = invariant();
            change(&mut head);
            head.revision = revision;
            revised(&base, &head)
        };
        let free: [fn(&mut Invariant); 3] = [
            |_| {},
            |i| {
                i.surface_checks
                    .insert("api".to_owned(), vec!["lint".to_owned()]);
            },
            |i| {
                i.exceptions
                    .push(waiver(1, "window", "window", "2027-01-01", "2027-01-31").0)
            },
        ];
        for change in free {
            assert!(revised_by(change, 1) && revised_by(change, 2));
            assert!(!revised_by(change, 0), "a revision never falls");
        }
        let raising: [fn(&mut Invariant); 6] = [
            |i| i.title.push('!'),
            |i| i.status = Status::Withdrawn,
            |i| i.authority.push('!'),
            |i| i.beneficiaries.clear(),
            |i| i.statement.push('!'),
            |i| {
                i.surface_checks
                    .insert("worker".to_owned(), vec!["unit".to_owned()]);
            },
        ];
        for change in raising {
            assert!(!revised_by(change, 1) && revised_by(change, 2));
        }
    }

    #[test]
    fn overlapping_exceptions_are_reported_from_the_first_conflicting_scope() {
        let root = root(vec![
            waiver(1, "beta", "beta", "2027-01-01", "2027-01-20"),
            waiver(2, "alpha", "alpha", "2027-01-10", "2027-01-31"),
            waiver(3, "beta", "beta", "2027-01-05", "2027-01-25"),
            waiver(4, "alpha", "alpha", "2027-01-02", "2027-01-16"),
            waiver(5, "gamma", "gamma", "2027-01-01", "2027-12-31"),
            // Unauthorized: its decision has another scope, so it waives nothing.
            waiver(6, "alpha", "other", "2027-01-01", "2027-12-31"),
        ]);
        let report = judge(None, &root, facts());
        assert!(report.verdict == Verdict::Conflict);
        let findings: Vec<(&str, &str)> = report
            .findings
            .iter()
            .map(|finding| (finding.code, finding.subject.as_str()))
            .collect();
        let expected = [
            ("unauthorized_exception", "EXC-006"),
            ("overlapping_exceptions", "INV-001"),
        ];
        assert_eq!(findings, expected);
        let obligation = &report.obligations[0];
        assert!(obligation.verdict == Verdict::Conflict);
        assert_eq!(
            obligation.witnesses,
            ["EXC-002/DEC-0002", "EXC-004/DEC-0004"]
        );
        assert_eq!(obligation.overlap, ["2027-01-10", "2027-01-16"]);
    }
}
