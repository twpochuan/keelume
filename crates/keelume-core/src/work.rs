//! WORKTREE visibility and selected work for the run list and judgment.
use crate::root::Root;
use keelume_model::records::{Package, Requirement};
use std::collections::BTreeSet;

#[derive(Default)]
pub struct Selection<'a> {
    pub(crate) all_plans: bool,
    pub scopes: std::collections::BTreeMap<String, String>,
    pub targets: BTreeSet<&'a str>,
    /// Local ignores cannot hide an active or explicitly named WP's paths (WORK-03).
    pub visible: Vec<&'a Package>,
    pub packages: Vec<&'a Package>,
    pub requirements: Vec<&'a Requirement>,
}

pub fn covers(wp: &Package, path: &str) -> bool {
    wp.allowed_paths.iter().any(|p| {
        path.strip_prefix(p)
            .is_some_and(|tail| tail.is_empty() || tail.starts_with('/'))
    })
}

pub(crate) fn entries(r: &Requirement, surface: &str) -> (Vec<String>, bool) {
    let positive = r.positive_checks.get(surface);
    let negative = r.negative_checks.get(surface);
    let list = positive
        .into_iter()
        .chain(negative)
        .flatten()
        .cloned()
        .collect();
    (list, positive.is_some() && negative.is_some())
}

impl Root {
    pub fn package(&self, id: &str) -> Option<&Package> {
        self.packages.iter().map(|e| &e.record).find(|w| w.id == id)
    }

    pub fn select(
        &self,
        plan: Option<&str>,
        wps: &[String],
        all_plans: bool,
    ) -> Result<Selection<'_>, String> {
        let default = plan.is_none() && wps.is_empty();
        let mut selected = Selection {
            all_plans,
            ..Selection::default()
        };
        for p in self.plans.iter().map(|e| &e.record) {
            if plan == Some(&p.id) || ((default || all_plans) && p.status == "active") {
                selected.targets.insert(&p.id);
            }
        }
        for w in self.packages.iter().map(|e| &e.record) {
            let named = wps.contains(&w.id);
            let active = w.status == "active";
            if active || named {
                selected.visible.push(w);
            }
            if all_plans && named {
                if w.status == "withdrawn" {
                    return Err("cannot select a withdrawn work package with --all-plans".into());
                }
                selected.targets.insert(&w.plan);
            }
            if named || (active && (default || plan == Some(&w.plan))) {
                selected.targets.insert(&w.id);
                selected.packages.push(w);
            }
        }
        if plan.is_some_and(|id| !id.starts_with("PLAN-") || !selected.targets.contains(id))
            || wps.iter().any(|id| self.package(id).is_none())
        {
            return Err("unknown plan or work package".into());
        }
        // An active WP can own a requirement even if its parent is no longer active.
        let owners = if all_plans {
            &selected.visible
        } else {
            &selected.packages
        };
        for p in self.plans.iter().map(|e| &e.record) {
            let included = selected.targets.contains(p.id.as_str());
            if all_plans && included && p.status == "withdrawn" {
                return Err("cannot select a withdrawn parent with --all-plans".into());
            }
            for r in &p.requirements {
                if included || owners.iter().any(|w| w.owns.contains(&r.id)) {
                    selected.requirements.push(r);
                }
            }
        }
        Ok(selected)
    }
}
