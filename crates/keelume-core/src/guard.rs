//! Changes to governance records that only a live decision of the head side authorizes, and
//! records that no decision may alter (GUARD-01).

use crate::root::{Entry, Root};
use keelume_model::records::{Action, Decision, Invariant, Status};
use std::collections::BTreeSet;

/// An amend binds the new project or invariant. A withdrawal binds the invariant being
/// removed. In either case the authorizing decision must still be live at the head.
/// Decisions and receipts already present at the base must stay unchanged.
pub(crate) fn guard(base: &Root, head: &Root) -> Vec<(String, &'static str)> {
    let mut findings = Vec::new();
    let (project, id) = (&head.project, &head.project.record.id);
    let amended = |d: &Decision| d.target_digest == project.digest;
    if base.project.digest != project.digest && !decided(head, Action::Amend, id, amended) {
        findings.push((id.clone(), "unauthorized_change"));
    }
    for old in base.invariants.iter().map(|entry| &entry.record) {
        let mut after = head.invariants.iter().map(|entry| &entry.record);
        let current = after.find(|new| new.id == old.id);
        if current.is_some_and(|new| !revised(old, new)) {
            findings.push((old.id.clone(), "revision_not_raised"));
        }
        let withdrawal = (Action::Withdraw, old, base);
        let (action, target, side) = match current {
            None => withdrawal,
            Some(new) if old.status == Status::Active && new.status == Status::Withdrawn => {
                withdrawal
            }
            Some(new) if base.bound_digests[&old.id] != head.bound_digests[&new.id] => {
                (Action::Amend, new, head)
            }
            Some(_) => continue,
        };
        let binds = |d: &Decision| {
            d.target_revision == Some(target.revision)
                && d.target_digest == side.bound_digests[&target.id]
        };
        if !decided(head, action, &target.id, binds) {
            findings.push((old.id.clone(), "unauthorized_change"));
        }
    }
    for old in altered(&base.decisions, &head.decisions) {
        findings.push((old.record.id.clone(), "decision_changed"));
    }
    for old in altered(&base.receipts, &head.receipts) {
        findings.push((old.record.id.clone(), "evidence_changed"));
    }
    findings
}

/// Whether a live decision of the head side takes `action` on `target` and `binds` it.
fn decided(head: &Root, action: Action, target: &str, binds: impl Fn(&Decision) -> bool) -> bool {
    let mut decisions = head.decisions.iter().map(|entry| &entry.record);
    decisions.any(|d| d.action == action && d.target == target && binds(d) && live(head, &d.id))
}

/// Whether the decision `id` is live: no `withdraw` decision of the side targets it (CHECK-03).
pub(crate) fn live(side: &Root, id: &str) -> bool {
    let mut decisions = side.decisions.iter().map(|entry| &entry.record);
    !decisions.any(|d| d.action == Action::Withdraw && d.target == id)
}

/// The records of `base` that `head` lacks or holds with another digest: none of `head` has
/// its digest, which covers its ID.
fn altered<'a, T>(base: &'a [Entry<T>], head: &[Entry<T>]) -> impl Iterator<Item = &'a Entry<T>> {
    let present: BTreeSet<_> = head.iter().map(|entry| &entry.digest).collect();
    base.iter()
        .filter(move |old| !present.contains(&old.digest))
}

/// Whether an invariant's head revision is not below its base one, and above it when anything
/// changed but the check lists and the exceptions (STORE-05). The set of surfaces counts.
pub(crate) fn revised(base: &Invariant, head: &Invariant) -> bool {
    let unchanged = base.title == head.title
        && base.status == head.status
        && base.authority == head.authority
        && base.beneficiaries == head.beneficiaries
        && base.statement == head.statement
        && base.surface_checks.keys().eq(head.surface_checks.keys());
    head.revision > base.revision || (head.revision == base.revision && unchanged)
}
