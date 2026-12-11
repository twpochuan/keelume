//! The judgment `check` reports: governance changes, then each active invariant's surfaces and
//! exceptions (CHECK-02, CHECK-03).

use crate::root::Root;
use keelume_model::records::{Action, Exception, Invariant, Status};
use keelume_model::report::{Change, Finding, Gap, Notice, Obligation, Report, Verdict};
use std::collections::BTreeSet;

/// What the caller established about the change before any judgment.
pub struct Facts {
    pub trust_tier: &'static str,
    pub policy_digest: Option<String>,
    pub tree_sha: String,
    pub as_of: String,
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
    let mut report = observe(facts);
    report.governance_changes = changes(base, head);
    let mut outcomes = Outcomes::new();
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
        if report.as_of < exception.valid_from {
            outcomes.insert((subject, "upcoming", None));
        } else if report.as_of > exception.expires_on {
            outcomes.insert((subject, "expired", None));
        } else if authorized {
            waivers.push(exception);
        }
    }
    let shared = |w: &Exception| waivers.iter().filter(|o| o.scope == w.scope).count() > 1;
    let overlapping: Vec<&Exception> = waivers.iter().copied().filter(|w| shared(w)).collect();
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
