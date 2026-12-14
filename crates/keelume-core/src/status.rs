//! Full and compact views of the default judgment (STATUS-01).
use crate::{check::state, root::Root};
use keelume_model::report::{
    CompactStatus, Coverage, ExceptionState, Pending, RecordDigest, Report, StatusView, Verdict,
};

/// The view `status` prints (STATUS-01): the head side's record digests and the state of each
/// of its exceptions, by ID, then every obligation of the report that is not `PASS` and every
/// finding, by ID and code.
pub fn full(head: &Root, report: &Report) -> StatusView {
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
        pending: pending(report),
    }
}

fn pending(report: &Report) -> Vec<Pending> {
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
    pending
}

/// The next action concerns the project, independent of the caller's role.
pub fn compact(report: &Report, role: &str, coverage: bool) -> CompactStatus {
    let pending = pending(report);
    let codes = pending.iter().map(|p| p.code.unwrap_or_default());
    let next = if codes.clone().any(|s| s.starts_with("unauthorized_")) {
        "decide"
    } else if !pending.is_empty()
        && codes
            .clone()
            .all(|s| matches!(s, "missing_seat" | "stale_review"))
    {
        "review"
    } else {
        "check"
    };
    // The pending items are sorted by ID, so a subject with several findings blocks once.
    let mut ids: Vec<&String> = pending.iter().map(|item| &item.id).collect();
    ids.dedup();
    CompactStatus {
        policy_digest: report.policy_digest.clone(),
        pending_count: pending.len(),
        blockers: ids.iter().take(10).map(|id| id.to_string()).collect(),
        truncated: ids.len() > 10,
        next_permitted: match role {
            "owner" => vec!["check", "decide"],
            "verifier" => vec!["check", "review"],
            _ => vec!["check"],
        },
        next,
        coverage: coverage.then(|| {
            let mut counts = Coverage::default();
            for o in &report.obligations {
                counts.total += 1;
                match (&o.verdict, o.input_indices.is_empty()) {
                    (Verdict::Pass, true) => counts.waived += 1,
                    (Verdict::Pass, false) => counts.verified += 1,
                    _ => counts.unresolved += 1,
                }
            }
            counts
        }),
    }
}
