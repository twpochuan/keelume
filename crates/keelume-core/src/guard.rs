//! Changes to governance records that only a live decision of the head side authorizes, and
//! records that no decision may alter (GUARD-01).

use crate::root::{Entry, Root, decision_fields};
use keelume_model::records::{Action, Decision, Invariant, Status};
use std::collections::{BTreeMap, BTreeSet};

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
    findings.extend(withdrawal_mismatches(base, head));
    for old in altered(&base.receipts, &head.receipts) {
        findings.push((old.record.id.clone(), "evidence_changed"));
    }
    findings
}

/// A merge can leave a new withdrawal pointing at a different decision with the same ID.
/// Report the mismatch without changing which decisions remain live under CHECK-03.
fn withdrawal_mismatches(base: &Root, head: &Root) -> Vec<(String, &'static str)> {
    let mut withdrawals: BTreeMap<_, _> = head
        .decisions
        .iter()
        .map(|entry| &entry.record)
        .filter(|d| d.action == Action::Withdraw)
        .map(|d| (&d.id, d))
        .collect();
    for old in &base.decisions {
        withdrawals.remove(&old.record.id);
    }
    let mut findings = Vec::new();
    if withdrawals.is_empty() {
        return findings;
    }
    let targets: BTreeMap<_, _> = head
        .decisions
        .iter()
        .map(|entry| (&entry.record.id, &entry.digest))
        .collect();
    for d in withdrawals.values() {
        if let Some(&digest) = targets.get(&d.target)
            && digest != &d.target_digest
        {
            findings.push((d.id.clone(), "withdrawal_mismatch"));
        }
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

/// Plan and WP guards compare versions across the whole root, regardless of selection.
struct Version<'a> {
    revision: u32,
    digest: &'a str,
    withdrawn: bool,
    content: String,
}

impl Root {
    fn versions(&self) -> BTreeMap<&str, Version<'_>> {
        let mut versions = BTreeMap::new();
        for entry in &self.plans {
            let p = &entry.record;
            let reqs: Vec<_> = p
                .requirements
                .iter()
                .map(|r| (&r.id, r.revision, &r.summary, &r.surfaces))
                .collect();
            versions.insert(
                p.id.as_str(),
                Version {
                    revision: p.revision,
                    digest: &entry.digest,
                    withdrawn: p.status == "withdrawn",
                    content: crate::digest::digest(&(&p.title, &p.authors, &p.status, reqs)),
                },
            );
        }
        for entry in &self.packages {
            let w = &entry.record;
            versions.insert(
                &w.id,
                Version {
                    revision: w.revision,
                    digest: &entry.digest,
                    withdrawn: w.status == "withdrawn",
                    content: entry.digest.clone(),
                },
            );
        }
        versions
    }

    pub fn authorize(&self, mut d: Decision) -> Result<Decision, String> {
        decision_fields(&d)?;
        let id = &d.target;
        let issue = self.issues.iter().find(|e| e.record.id == *id);
        let inv = self.invariants.iter().find(|e| e.record.id == *id);
        let project = *id == self.project.record.id;
        let valid = match d.action {
            Action::Exception => {
                inv.is_some()
                    && d.scope.is_some()
                    && d.valid_from.is_some()
                    && d.valid_from < d.expires_on
            }
            Action::Release => project && d.scope.is_some(),
            Action::Rebind => issue.is_some(),
            _ => true,
        };
        if !valid {
            return Err("invalid decision".into());
        }
        let mut used = self.digests();
        for ex in self.invariants.iter().flat_map(|e| &e.record.exceptions) {
            used.insert(&ex.id, "");
        }
        d.id = (1..=9999)
            .map(|n| format!("DEC-{n:04}"))
            .find(|key| !used.contains_key(key.as_str()))
            .ok_or("no free decision ID")?;
        let (revision, digest) = if let Some(e) = inv {
            (Some(e.record.revision), self.bound_digests[id].as_str())
        } else if let Some(e) = issue {
            (Some(e.record.revision), e.digest.as_str())
        } else if let Some(e) = self.plans.iter().find(|e| e.record.id == *id) {
            (Some(e.record.revision), e.digest.as_str())
        } else if let Some(e) = self.packages.iter().find(|e| e.record.id == *id) {
            (Some(e.record.revision), e.digest.as_str())
        } else if project || self.decision(id).is_some() {
            (None, used[id.as_str()])
        } else {
            return Err("unknown target".into());
        };
        d.target_revision = revision;
        d.target_digest = digest.into();
        Ok(d)
    }
}

pub(crate) fn work_changes(base: Option<&Root>, head: &Root) -> Vec<(String, &'static str)> {
    let mut problems = Vec::new();
    let before = base.map(Root::versions).unwrap_or_default();
    let after = head.versions();
    for id in before
        .keys()
        .chain(after.keys())
        .copied()
        .collect::<BTreeSet<_>>()
    {
        let (action, v) = match (before.get(id), after.get(id)) {
            (None, Some(v)) => (Action::Approve, v),
            (Some(old), Some(v)) => {
                if old.digest == v.digest {
                    continue;
                }
                if old.revision > v.revision
                    || old.revision == v.revision && old.content != v.content
                {
                    problems.push((id.to_owned(), "revision_not_raised"));
                }
                if !old.withdrawn && v.withdrawn {
                    (Action::Withdraw, old)
                } else {
                    (Action::Amend, v)
                }
            }
            (Some(old), None) => (Action::Withdraw, old),
            _ => unreachable!(),
        };
        let approval = action == Action::Approve;
        if !decided(head, action, id, |d| {
            d.target_digest == v.digest
                && d.target_revision == Some(v.revision)
                && (!approval || d.scope.is_none())
        }) {
            problems.push((id.to_owned(), "unauthorized_change"));
        }
    }
    for old in base.into_iter().flat_map(|r| &r.issues) {
        let i = &old.record;
        let changed = (i.id.clone(), "issue_changed");
        let Some(new) = head.issues.iter().find(|e| e.record.id == i.id) else {
            problems.push(changed);
            continue;
        };
        let j = &new.record;
        if old.digest != new.digest && j.revision <= i.revision {
            problems.push((i.id.clone(), "revision_not_raised"));
        }
        let moved = i.current_binding != j.current_binding
            && !decided(head, Action::Rebind, &i.id, |d| {
                d.target_digest == new.digest
                    && d.target_revision == Some(j.revision)
                    && d.rebinds
                        .iter()
                        .flatten()
                        .any(|m| m.from == i.current_binding && m.to == j.current_binding)
            });
        let withdrawn = i.status != "withdrawn"
            && j.status == "withdrawn"
            && !decided(head, Action::Withdraw, &i.id, |d| {
                d.target_revision == Some(i.revision) && d.target_digest == old.digest
            });
        if moved || withdrawn || i.origin_ref != j.origin_ref || i.user_origin != j.user_origin {
            problems.push(changed);
        }
    }
    problems
}
