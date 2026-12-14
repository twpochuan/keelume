#![cfg(test)]

use super::{Report, judge};
use crate::guard::revised;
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
        plans: vec![],
        packages: vec![],
        issues: vec![],
        reviews: vec![],
        invariants: vec![entry(invariant)],
        decisions,
        receipts: Vec::new(),
        check_digests: BTreeMap::new(),
        bound_digests: BTreeMap::from([("INV-001".to_owned(), "0".repeat(64))]),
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
fn an_overlap_allows_execution_unless_a_violation_also_blocks_it() {
    let head = root(vec![]);
    let selected = Default::default();
    let schedule =
        |outcomes: &super::Outcomes| super::runs(&head, "2027-01-15", outcomes, true, &selected);
    let mut outcomes = super::Outcomes::new();
    outcomes.insert((
        "WP-B".into(),
        "unselected_overlap",
        Some(Verdict::Incomplete),
    ));
    let (state, checks) = schedule(&outcomes);
    assert_eq!(state, "attempted");
    assert!(checks.contains("unit"));
    outcomes.insert(("docs/only".into(), "out_of_scope", Some(Verdict::Violation)));
    let (state, checks) = schedule(&outcomes);
    assert_eq!(state, "blocked");
    assert!(checks.is_empty());
}

#[test]
fn overlapping_exceptions_are_reported_from_every_conflicting_scope() {
    let root = root(vec![
        waiver(1, "beta", "beta", "2027-01-01", "2027-01-20"),
        waiver(2, "alpha", "alpha", "2027-01-10", "2027-01-31"),
        waiver(3, "beta", "beta", "2027-01-05", "2027-01-25"),
        waiver(4, "alpha", "alpha", "2027-01-02", "2027-01-16"),
        waiver(5, "gamma", "gamma", "2027-01-01", "2027-12-31"),
        // Unauthorized: its decision has another scope, so it waives nothing.
        waiver(6, "alpha", "other", "2027-01-01", "2027-12-31"),
        waiver(7, "beta", "beta", "2027-01-03", "2027-01-18"),
    ]);
    let violations = super::preflight(None, &root, &[], &[], &[], &Default::default());
    let mut report = Report {
        as_of: "2027-01-15".to_owned(),
        ..Report::default()
    };
    judge(
        None,
        &root,
        &mut report,
        &mut Default::default(),
        violations,
        &Default::default(),
        &keelume_model::records::ExecutionEnv {
            os: String::new(),
            arch: String::new(),
        },
    );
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
    // The chains of both scopes, sorted, and the shared dates of `alpha`, then of `beta`.
    let witnesses = [
        "EXC-001/DEC-0001",
        "EXC-002/DEC-0002",
        "EXC-003/DEC-0003",
        "EXC-004/DEC-0004",
        "EXC-007/DEC-0007",
    ];
    assert_eq!(obligation.witnesses, witnesses);
    let overlap = ["2027-01-10", "2027-01-16", "2027-01-05", "2027-01-18"];
    assert_eq!(obligation.overlap, overlap);
}
