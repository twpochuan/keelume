//! Compare the actual verification duties, including where each one belongs.

use crate::root::Policy;
use keelume_model::report::{Comparison, ComparisonReport, Impact, Requirement};
use std::collections::BTreeSet;

fn requirements(policy: Option<&Policy>) -> BTreeSet<Requirement> {
    let mut rows = BTreeSet::new();
    let Some(policy) = policy else { return rows };
    for (id, inv) in &policy.invariants {
        for (intent, verification) in &inv.verify {
            let row = |case| Requirement {
                id: format!("{id}/{intent}"),
                check_id: verification.check.clone(),
                format: policy.project.checks[&verification.check],
                case,
            };
            match &verification.cases {
                Some(cases) => rows.extend(cases.iter().map(|case| row(Some(case.clone())))),
                None => {
                    rows.insert(row(None));
                }
            }
        }
    }
    rows
}

/// The candidate checklist used for this comparison is also the one handed to the evidence reader.
pub fn compare(
    base_sha: String,
    head_sha: String,
    base: Option<&Policy>,
    head: Option<&Policy>,
) -> Result<(ComparisonReport, BTreeSet<Requirement>), String> {
    if let (Some(b), Some(h)) = (base, head)
        && b.project.id != h.project.id
    {
        return Err("the two commits name different projects".into());
    }
    let project_id = head.or(base).map(|policy| policy.project.id.clone());
    let comparison = Comparison {
        base_sha,
        head_sha,
        base_configured: base.is_some(),
        head_configured: head.is_some(),
        project_id,
    };
    let empty = Default::default();
    let before = base.map_or(&empty, |p| &p.invariants);
    let after = head.map_or(&empty, |p| &p.invariants);
    let mut changed_statements = Vec::new();
    let mut removed_invariants = Vec::new();
    for (id, inv) in before {
        match after.get(id) {
            None => removed_invariants.push(id.clone()),
            Some(new) if new.statement != inv.statement => changed_statements.push(id.clone()),
            Some(_) => {}
        }
    }
    let added_invariants = after
        .keys()
        .filter(|id| !before.contains_key(*id))
        .cloned()
        .collect();
    let old = requirements(base);
    let current = requirements(head);
    let removed: Vec<_> = old.difference(&current).cloned().collect();
    let impact = Impact {
        needs_review: !changed_statements.is_empty() || !removed.is_empty(),
        added_invariants,
        removed_invariants,
        changed_statements,
        added: current.difference(&old).cloned().collect(),
        removed,
    };
    Ok((
        ComparisonReport {
            schema_version: 3,
            comparison,
            impact,
        },
        current,
    ))
}
