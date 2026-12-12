//! Impact and review use the same projection of a commitment and its verification.
use crate::{digest::digest, root::Root};
use keelume_model::records::{Digests, Requirement, Status};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

type Lists = BTreeMap<String, Vec<String>>;

impl Root {
    fn verification(&self, lists: &[&Lists]) -> String {
        let checks: BTreeMap<_, _> = lists
            .iter()
            .flat_map(|l| l.values().flatten())
            .map(|entry| {
                let name = entry.split(':').next().unwrap();
                (name, &self.check_digests[name])
            })
            .collect();
        digest(&(lists, checks))
    }
    pub(crate) fn pair(&self, r: &Requirement) -> Digests {
        Digests {
            requirement: digest(&(&r.id, r.revision, &r.summary, &r.surfaces)),
            verification: self.verification(&[&r.positive_checks, &r.negative_checks]),
        }
    }
    fn commitments(&self) -> BTreeMap<&str, (Digests, bool)> {
        let mut map = BTreeMap::new();
        for i in self.invariants.iter().map(|e| &e.record) {
            let surfaces: Vec<_> = i.surface_checks.keys().collect();
            let requirement = digest(&(
                &i.id,
                i.revision,
                &i.statement,
                &i.beneficiaries,
                surfaces,
                &i.exceptions,
            ));
            let verification = self.verification(&[&i.surface_checks]);
            let pair = Digests {
                requirement,
                verification,
            };
            map.insert(i.id.as_str(), (pair, i.status == Status::Active));
        }
        for plan in self.plans.iter().map(|e| &e.record) {
            for r in &plan.requirements {
                map.insert(&r.id, (self.pair(r), plan.status != "withdrawn"));
            }
        }
        map
    }
}

#[derive(Serialize)]
pub struct Impact {
    pub entries: Vec<serde_json::Value>,
    pub unknown_sides: Vec<&'static str>,
}
pub fn compare<'a>(base: Option<&'a Root>, head: Option<&'a Root>) -> Impact {
    let mut unknown_sides = Vec::new();
    let mut read = |side: Option<&'a Root>, name| match side {
        Some(r) => r.commitments(),
        None => {
            unknown_sides.push(name);
            BTreeMap::new()
        }
    };
    let before = read(base, "base");
    let after = read(head, "head");
    let ids: BTreeSet<_> = before.keys().chain(after.keys()).copied().collect();
    let side = |(d, _): &(Digests, bool)| {
        serde_json::json!({
            "requirement_digest": d.requirement, "verification_digest": d.verification
        })
    };
    let mut entries = Vec::new();
    for id in ids {
        let (a, b) = (before.get(id), after.get(id));
        let class = match (a, b) {
            _ if !unknown_sides.is_empty() => "unknown",
            (_, None | Some((_, false))) => "removed",
            (Some((x, true)), Some((y, _))) if x == y => "unchanged",
            (Some((x, true)), Some((y, _))) if x.requirement == y.requirement => {
                "verification_only_changed"
            }
            _ => "requirement_changed",
        };
        entries.push(serde_json::json!({
            "id": id, "base": a.map(side), "head": b.map(side), "class": class
        }));
    }
    Impact {
        entries,
        unknown_sides,
    }
}
