//! The judgment `check` reports: the changed paths and index (STORE-02, CHECK-01), governance
//! changes, their decisions and revisions (GUARD-01, STORE-05), then each active invariant's
//! surfaces and exceptions (CHECK-02, CHECK-03) over the evidence that counts (EVID-01,
//! EVID-02), and the checks that `--run` runs (RUN-01). `status` views the same judgment
//! (STATUS-01).

use crate::evidence::{self, Evidence};
use crate::root::{Root, protected};
use crate::{
    guard,
    work::{self, Selection},
};
use keelume_model::records::{Action, Exception, ExecutionEnv, Invariant, Outcome, Status};
use keelume_model::report::{
    Change, CompactStatus, ExceptionState, Finding, Gap, Notice, Obligation, Pending, RecordDigest,
    Report, StatusView, Verdict,
};
use std::collections::{BTreeMap, BTreeSet};

/// Findings, with their verdict, and notices, without one, by subject and code: the order in
/// which a report lists them.
pub type Outcomes = BTreeSet<(String, &'static str, Option<Verdict>)>;

/// Judge the checkout before execution. Only governance violations block a run.
pub fn preflight(
    base: Option<&Root>,
    head: &Root,
    changed: &[String],
    hidden: &[String],
    dirty: &[String],
    selected: &Selection,
) -> Outcomes {
    let mut outcomes = Outcomes::new();
    let violation = Some(Verdict::Violation);
    for path in changed.iter().filter(|path| protected(path)) {
        outcomes.insert((path.clone(), "protected_path", violation.clone()));
    }
    for (subject, code) in base.iter().flat_map(|base| guard::guard(base, head)) {
        outcomes.insert((subject, code, violation.clone()));
    }
    for (subject, code) in guard::work_changes(base, head) {
        outcomes.insert((subject, code, violation.clone()));
    }
    if !selected.packages.is_empty() {
        for path in changed {
            match selected
                .packages
                .iter()
                .filter(|w| work::covers(w, path))
                .count()
            {
                0 => {
                    outcomes.insert((path.clone(), "out_of_scope", violation.clone()));
                }
                1 => (),
                _ => {
                    outcomes.insert((path.clone(), "collision", None));
                }
            }
        }
    }
    for invariant in active(head) {
        for ex in &invariant.exceptions {
            if !authorized(head, invariant, ex) {
                outcomes.insert((ex.id.clone(), "unauthorized_exception", violation.clone()));
            }
        }
    }
    for (paths, code) in [(hidden, "hidden_index_entry"), (dirty, "dirty_submodule")] {
        for path in paths {
            outcomes.insert((path.clone(), code, Some(Verdict::Incomplete)));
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

/// Only selected packages can violate WORK-02. Follow completed work without selecting it.
fn judge_dependencies(head: &Root, selected: &Selection, outcomes: &mut Outcomes) {
    let requirements: BTreeSet<_> = selected.requirements.iter().map(|r| &r.id).collect();
    let mut pending = selected.packages.clone();
    let mut packages = BTreeMap::new();
    for w in head.packages.iter().map(|e| &e.record) {
        packages.insert(&w.id, w);
        if w.status == "done" && w.owns.iter().any(|id| requirements.contains(id)) {
            pending.push(w);
        }
    }
    let mut seen = BTreeSet::new();
    while let Some(w) = pending.pop() {
        if !seen.insert(&w.id) {
            continue;
        }
        for id in &w.depends_on {
            let dependency = packages[id];
            if dependency.status == "done" {
                pending.push(dependency);
            } else if selected.targets.contains(w.id.as_str()) {
                outcomes.insert((w.id.clone(), "unmet_dependency", Some(Verdict::Violation)));
            } else {
                outcomes.insert((format!("{} -> {id}", w.id), "unfinished_prerequisite", None));
            }
        }
    }
}

/// Judge the obligations once all requested evidence is available.
pub fn judge(
    base: Option<&Root>,
    head: &Root,
    report: &mut Report,
    evidence: &mut Evidence,
    mut outcomes: Outcomes,
    selected: &Selection,
    env: &ExecutionEnv,
) {
    evidence::deduplicate(&mut evidence.inputs);
    report.governance_changes = changes(base, head);
    report.counts = evidence::counts(&evidence.inputs);
    for invariant in active(head) {
        judge_invariant(head, invariant, evidence, report, &mut outcomes);
    }
    judge_dependencies(head, selected, &mut outcomes);
    let mut add = |id: &str, code, verdict| {
        outcomes.insert((id.to_owned(), code, Some(verdict)));
    };
    for r in &selected.requirements {
        if !head
            .packages
            .iter()
            .any(|e| e.record.status != "withdrawn" && e.record.owns.contains(&r.id))
        {
            add(&r.id, "unowned_requirement", Verdict::Incomplete)
        }
        for surface in &r.surfaces {
            let id = format!("{}/{surface}", r.id);
            let (list, paired) = work::entries(r, surface);
            let mut item = evidence::obligation(id, &head.project.record, &list, evidence);
            if !paired {
                item.verdict = item.verdict.max(Verdict::Incomplete);
                item.missing.push(Gap {
                    verdict: Verdict::Incomplete,
                    id: item.id.clone(),
                    code: "unpaired_requirement",
                });
            }
            report.obligations.push(item);
        }
    }
    head.reviews(&selected.targets, &selected.scopes, &mut add);
    for key in head.blockers(base, &report.tree_sha, env) {
        add(&key, "open_finding", Verdict::Violation);
    }
    for i in head.issues.iter().map(|e| &e.record) {
        let id = &i.current_binding;
        if i.status == "open"
            && (selected.targets.contains(id.as_str())
                || selected.requirements.iter().any(|r| r.id == *id)
                || active(head).any(|inv| inv.id == *id))
        {
            add(&i.id, "open_issue", Verdict::Violation)
        }
    }
    if report.obligations.is_empty() {
        let subject = head.project.record.id.clone();
        if head.plans.iter().any(|e| e.record.status == "active") {
            outcomes.insert((subject, "empty_selection", None));
        } else {
            outcomes.insert((subject, "no_active_commitments", Some(Verdict::Incomplete)));
        }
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
    if report.verdict == Verdict::Pass && report.counts.as_ref().is_some_and(|c| c.failed > 0) {
        let failed = evidence
            .inputs
            .iter()
            .filter(|i| i.results.iter().any(|r| r.outcome == Outcome::Fail));
        for check in failed.map(|i| &i.check).collect::<BTreeSet<_>>() {
            report.notices.push(Notice {
                code: "unlisted_failed_case",
                subject: check.clone(),
            });
        }
    }
}

/// Records added, modified or deleted between the sides, receipts included, compared by digest.
fn changes(base: Option<&Root>, head: &Root) -> Vec<Change> {
    fn digests(root: &Root) -> BTreeMap<&str, &str> {
        let mut all = root.governance();
        for e in &root.receipts {
            all.insert(&e.record.id, &e.digest);
        }
        all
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
/// each surface is judged over the evidence.
fn judge_invariant(
    head: &Root,
    invariant: &Invariant,
    evidence: &Evidence,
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
    let verdict = if witnesses.is_empty() {
        Verdict::Pass
    } else {
        let conflict = Some(Verdict::Conflict);
        outcomes.insert((invariant.id.clone(), "overlapping_exceptions", conflict));
        Verdict::Conflict
    };
    for (surface, entries) in &invariant.surface_checks {
        let id = format!("{}/{surface}", invariant.id);
        if waivers.is_empty() {
            let project = &head.project.record;
            let obligation = evidence::obligation(id, project, entries, evidence);
            report.obligations.push(obligation);
            continue;
        }
        report.obligations.push(Obligation {
            id,
            verdict: verdict.clone(),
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
pub fn runs<'a>(
    head: &'a Root,
    as_of: &str,
    outcomes: &Outcomes,
    run: bool,
    selected: &Selection<'a>,
) -> BTreeSet<&'a str> {
    let blocked = outcomes.iter().any(|o| o.2 == Some(Verdict::Violation));
    if !run || blocked {
        return BTreeSet::new();
    }
    active(head)
        .filter(|inv| waivers(head, inv, as_of).is_empty())
        .flat_map(|inv| inv.surface_checks.values().flatten())
        .chain(
            selected
                .requirements
                .iter()
                .flat_map(|r| r.positive_checks.values().chain(r.negative_checks.values()))
                .flatten(),
        )
        .filter_map(|entry| entry.split(':').next())
        .collect()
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
    for (id, digest) in head.governance() {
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
        deferred: head
            .issues
            .iter()
            .filter(|e| e.record.status == "deferred")
            .map(|e| e.record.id.clone())
            .collect(),
        pending,
    }
}

/// The next action concerns the project, independent of the caller's role.
pub fn compact(view: &StatusView, role: &str) -> CompactStatus {
    let codes = view.pending.iter().map(|p| p.code.unwrap_or_default());
    let next = if codes.clone().any(|s| s.starts_with("unauthorized_")) {
        "decide"
    } else if !view.pending.is_empty()
        && codes
            .clone()
            .all(|s| matches!(s, "missing_seat" | "stale_review"))
    {
        "review"
    } else {
        "check"
    };
    // The pending items are sorted by ID, so a subject with several findings blocks once.
    let mut ids: Vec<&String> = view.pending.iter().map(|item| &item.id).collect();
    ids.dedup();
    CompactStatus {
        policy_digest: view.policy_digest.clone(),
        pending_count: view.pending.len(),
        blockers: ids.iter().take(10).map(|id| id.to_string()).collect(),
        truncated: ids.len() > 10,
        next_permitted: match role {
            "owner" => vec!["check", "decide"],
            "verifier" => vec!["check", "review"],
            _ => vec!["check"],
        },
        next,
    }
}

mod tests;
