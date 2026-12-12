//! The judgment `check` reports: the changed paths and index (STORE-02, CHECK-01), governance
//! changes, their decisions and revisions (GUARD-01, STORE-05), then each active invariant's
//! surfaces and exceptions (CHECK-02, CHECK-03) over the evidence that counts (EVID-01,
//! EVID-02), and the checks that `--run` runs (RUN-01). `status` views the same judgment
//! (STATUS-01).

use crate::evidence::{self, Input};
use crate::guard;
use crate::root::{Root, protected};
use keelume_model::records::{Action, Exception, Invariant, Status};
use keelume_model::report::{
    Change, CompactStatus, ExceptionState, Finding, Notice, Obligation, Pending, RecordDigest,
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
    pub dirty: Vec<String>,
    pub run_codes: Vec<(String, &'static str)>,
}

/// Findings, with their verdict, and notices, without one, by subject and code: the order in
/// which a report lists them.
pub type Outcomes = BTreeSet<(String, &'static str, Option<Verdict>)>;

/// A report that judges nothing: `OBSERVED`, for a checkout without a root (CHECK-02).
pub fn observe(facts: Facts) -> Report {
    Report {
        schema_version: 1,
        trust_tier: facts.trust_tier,
        governance_changes: Vec::new(),
        policy_digest: facts.policy_digest,
        counts: None,
        tree_sha: facts.tree_sha,
        as_of: facts.as_of,
        verdict: Verdict::Observed,
        obligations: Vec::new(),
        findings: Vec::new(),
        notices: Vec::new(),
    }
}

/// Governance violations block execution. Compute them once, before collecting run evidence.
pub fn governance(base: Option<&Root>, head: &Root, facts: &Facts) -> Outcomes {
    let mut outcomes = Outcomes::new();
    let violation = Some(Verdict::Violation);
    for path in facts.changed.iter().filter(|path| protected(path)) {
        outcomes.insert((path.clone(), "protected_path", violation.clone()));
    }
    for (subject, code) in base.iter().flat_map(|base| guard::guard(base, head)) {
        outcomes.insert((subject, code, violation.clone()));
    }
    for invariant in active(head) {
        for ex in &invariant.exceptions {
            if !authorized(head, invariant, ex) {
                outcomes.insert((ex.id.clone(), "unauthorized_exception", violation.clone()));
            }
        }
    }
    outcomes
}

fn active(head: &Root) -> impl Iterator<Item = &Invariant> {
    head.invariants
        .iter()
        .map(|e| &e.record)
        .filter(|i| i.status == Status::Active)
}

/// Judge the obligations once all requested evidence is available.
pub fn judge(
    base: Option<&Root>,
    head: &Root,
    facts: Facts,
    mut inputs: Vec<Input>,
    mut outcomes: Outcomes,
) -> Report {
    for (check, code) in &facts.run_codes {
        outcomes.insert((check.clone(), *code, Some(Verdict::Incomplete)));
    }
    evidence::deduplicate(&mut inputs);
    for path in &facts.hidden {
        let incomplete = Some(Verdict::Incomplete);
        outcomes.insert((path.clone(), "hidden_index_entry", incomplete));
    }
    for path in &facts.dirty {
        outcomes.insert((path.clone(), "dirty_submodule", Some(Verdict::Incomplete)));
    }
    let mut report = observe(facts);
    report.governance_changes = changes(base, head);
    report.counts = evidence::counts(&inputs);
    for invariant in active(head) {
        judge_invariant(head, invariant, &inputs, &mut report, &mut outcomes);
    }
    if report.obligations.is_empty() {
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

/// Records added, modified or deleted between the sides, receipts included, compared by digest.
fn changes(base: Option<&Root>, head: &Root) -> Vec<Change> {
    fn digests(root: &Root) -> BTreeMap<&str, &str> {
        let receipts = root.receipts.iter();
        let receipts = receipts.map(|e| (e.record.id.as_str(), e.digest.as_str()));
        root.digests().into_iter().chain(receipts).collect()
    }
    let (before, after) = (base.map(digests).unwrap_or_default(), digests(head));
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
/// authorized exceptions waive every surface; two of them on one scope conflict. Without them,
/// each surface is judged over the `inputs`.
fn judge_invariant(
    head: &Root,
    invariant: &Invariant,
    inputs: &[Input],
    report: &mut Report,
    outcomes: &mut Outcomes,
) {
    for exception in &invariant.exceptions {
        // An upcoming or expired exception is a notice under the name of its state.
        let state = state(exception, &report.as_of);
        if state != "active" {
            outcomes.insert((exception.id.clone(), state, None));
        }
    }
    let waivers = waivers(head, invariant, &report.as_of);
    // Every scope that two of them share conflicts: its chains join the witnesses, and its
    // shared dates the overlap, in scope order.
    let mut scopes: BTreeMap<&str, Vec<&Exception>> = BTreeMap::new();
    for waiver in &waivers {
        scopes.entry(&waiver.scope).or_default().push(waiver);
    }
    let (mut witnesses, mut overlap) = (Vec::new(), Vec::new());
    for group in scopes.values().filter(|group| group.len() > 1) {
        witnesses.extend(group.iter().map(|w| format!("{}/{}", w.id, w.decision)));
        overlap.extend(group.iter().map(|w| &w.valid_from).max().cloned());
        overlap.extend(group.iter().map(|w| &w.expires_on).min().cloned());
    }
    witnesses.sort();
    let overlapping = !witnesses.is_empty();
    if overlapping {
        let conflict = Some(Verdict::Conflict);
        outcomes.insert((invariant.id.clone(), "overlapping_exceptions", conflict));
    }
    for (surface, entries) in &invariant.surface_checks {
        let id = format!("{}/{surface}", invariant.id);
        if waivers.is_empty() {
            let project = &head.project.record;
            let obligation = evidence::obligation(id, project, entries, inputs);
            report.obligations.push(obligation);
            continue;
        }
        report.obligations.push(Obligation {
            id,
            verdict: match overlapping {
                true => Verdict::Conflict,
                false => Verdict::Pass,
            },
            evidence_method: "none",
            evidence: Vec::new(),
            missing: Vec::new(),
            witnesses: witnesses.clone(),
            overlap: overlap.clone(),
        });
    }
}

/// The exceptions of an invariant that are active at `as_of` and authorized: those that waive
/// its surfaces (CHECK-03).
fn waivers<'a>(head: &Root, invariant: &'a Invariant, as_of: &str) -> Vec<&'a Exception> {
    let waives = |e: &&Exception| state(e, as_of) == "active" && authorized(head, invariant, e);
    invariant.exceptions.iter().filter(waives).collect()
}

/// Checks of unwaived obligations in byte order, once each (RUN-01).
pub fn runs<'a>(head: &'a Root, as_of: &str, violations: &Outcomes) -> BTreeSet<&'a str> {
    let mut checks = BTreeSet::new();
    if !violations.is_empty() {
        return checks;
    }
    for invariant in active(head) {
        if waivers(head, invariant, as_of).is_empty() {
            // An entry is `<check>:<case>`, or a bare `<check>`.
            for entry in invariant.surface_checks.values().flatten() {
                let (check, _) = entry.split_once(':').unwrap_or((entry, ""));
                checks.insert(check);
            }
        }
    }
    checks
}

/// Whether the exception's decision is a live `exception` on this invariant with the same
/// scope and dates.
fn authorized(head: &Root, invariant: &Invariant, exception: &Exception) -> bool {
    let matches = head.decision(&exception.decision).is_some_and(|d| {
        d.action == Action::Exception
            && d.target == invariant.id
            && d.target_revision == Some(invariant.revision)
            && d.target_digest == head.bound_digests[&invariant.id]
            && d.scope.as_ref() == Some(&exception.scope)
            && d.valid_from.as_ref() == Some(&exception.valid_from)
            && d.expires_on.as_ref() == Some(&exception.expires_on)
    });
    matches && guard::live(head, &exception.decision)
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
            bound_digest: head
                .bound_digests
                .get(id)
                .filter(|bound| *bound != digest)
                .cloned(),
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

mod tests;
