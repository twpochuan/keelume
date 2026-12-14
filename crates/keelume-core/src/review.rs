//! A seat binds one target and the requirements it carries. A finding follows the target
//! across seat replacements and needs its own grounds for closure.
use crate::{
    evidence::{Evidence, Origin, case_ids, credited, hex, obligation},
    guard,
    root::{Root, is_name},
    work::entries,
};
use keelume_model::records::{Action, Digests, ExecutionEnv, Requirement, Review, ReviewFinding};
use keelume_model::report::Verdict;
use std::collections::{BTreeMap, BTreeSet};

struct Target<'a> {
    authors: &'a [String],
    revision: u32,
    digest: &'a str,
    seats: BTreeSet<&'a String>,
    requirements: Vec<&'a Requirement>,
}

impl Target<'_> {
    fn entries(&self, f: &ReviewFinding) -> Option<(Vec<String>, bool)> {
        let (id, surface) = f.obligation.split_once('/')?;
        let req = self
            .requirements
            .iter()
            .find(|r| r.id == id && r.surfaces.iter().any(|s| s == surface))?;
        Some(entries(req, surface))
    }

    fn valid(&self, f: &ReviewFinding) -> bool {
        if !is_name(&f.id)
            || !matches!(f.severity.as_str(), "blocking" | "major" | "minor")
            || !matches!(f.status.as_str(), "open" | "resolved" | "invalidated")
        {
            return false;
        }
        // One receipt can prove several cases of the same check, never two checks.
        if f.severity == "blocking"
            && f.check.is_none()
            && let Some((list, _)) = self.entries(f)
        {
            let checks: BTreeSet<_> = list.iter().map(|e| e.split(':').next().unwrap()).collect();
            return checks.len() <= 1;
        }
        true
    }
}

impl Root {
    fn target(&self, id: &str) -> Option<Target<'_>> {
        let seats = &self.project.record.review_seats;
        let mut required = seats["default"].iter().collect();
        if let Some(e) = self.plans.iter().find(|e| e.record.id == id) {
            let p = &e.record;
            return Some(Target {
                authors: &p.authors,
                revision: p.revision,
                digest: &e.digest,
                seats: required,
                requirements: p.requirements.iter().collect(),
            });
        }
        let e = self.packages.iter().find(|e| e.record.id == id)?;
        let w = &e.record;
        if !w.risk_tags.is_empty() {
            required = w.risk_tags.iter().flat_map(|tag| &seats[tag]).collect();
        }
        let requirements = self
            .requirements()
            .filter(|r| w.owns.contains(&r.id))
            .collect();
        Some(Target {
            authors: &w.authors,
            revision: w.revision,
            digest: &e.digest,
            seats: required,
            requirements,
        })
    }

    fn pairs(&self, t: &Target) -> BTreeMap<String, Digests> {
        t.requirements
            .iter()
            .map(|r| (r.id.clone(), self.pair(r)))
            .collect()
    }

    fn conflicts(&self, t: &Target, r: &Review) -> impl Iterator<Item = &'static str> {
        let author = t.authors.contains(&r.reviewer);
        let reused = self
            .reviews
            .iter()
            .map(|e| &e.record)
            .any(|o| o.target == r.target && o.seat != r.seat && o.reviewer == r.reviewer);
        author
            .then_some("self_review")
            .into_iter()
            .chain(reused.then_some("reviewer_reused"))
    }

    pub fn validate_reviews(&self) -> Result<(), String> {
        let mut ids = BTreeSet::new();
        for e in &self.reviews {
            let r = &e.record;
            let implementation = r.scope == "implementation";
            if e.path != format!("reviews/{}/{}.toml", r.target, r.seat)
                || !self
                    .project
                    .record
                    .review_seats
                    .values()
                    .any(|list| list.contains(&r.seat))
                || !is_name(&r.reviewer)
                || !(implementation || r.scope == "spec")
                || implementation != r.reviewed_tree_sha.is_some()
                || r.reviewed_tree_sha
                    .as_ref()
                    .is_some_and(|s| !hex(s, 40) && !hex(s, 64))
                || (implementation && self.package(&r.target).is_some())
                    != r.reviewed_scope_digest.is_some()
                || ![&r.requirement_coverage, &r.verification_sufficiency]
                    .iter()
                    .all(|s| matches!(s.as_str(), "pass" | "fail"))
                || !self.target(&r.target).is_some_and(|t| {
                    r.findings
                        .iter()
                        .all(|f| t.valid(f) && ids.insert((&r.target, &f.id)))
                })
            {
                return Err(format!("{}: invalid review", e.path));
            }
        }
        Ok(())
    }

    pub fn prepare_review(
        &self,
        base: Option<&Root>,
        mut r: Review,
        tree: &str,
        env: &ExecutionEnv,
    ) -> Result<Option<Review>, String> {
        let t = self.target(&r.target).ok_or("unknown review target")?;
        if !t.seats.contains(&r.seat) || !is_name(&r.reviewer) {
            return Err("invalid seat or actor".into());
        }
        r.target_revision = t.revision;
        r.target_digest = t.digest.into();
        r.obligation_digests = self.pairs(&t);
        let mut ids: BTreeSet<_> = self
            .reviews
            .iter()
            .map(|e| &e.record)
            .filter(|other| other.target == r.target && other.seat != r.seat)
            .flat_map(|other| other.findings.iter().map(|f| &f.id))
            .collect();
        for f in &r.findings {
            let prior = base.and_then(|b| b.finding(&r.target, &f.id));
            let previous = prior.or_else(|| self.finding(&r.target, &f.id));
            if !t.valid(f)
                || !ids.insert(&f.id)
                || previous.is_some_and(|old| !same(old, f))
                || !self.supports(&r.target, f, tree, env, prior.is_some())
            {
                return Err("invalid or unsupported finding".into());
            }
        }
        let independent = self.conflicts(&t, &r).next().is_none();
        Ok(independent.then_some(r))
    }

    fn finding(&self, id: &str, key: &str) -> Option<&ReviewFinding> {
        self.reviews
            .iter()
            .filter(|r| r.record.target == id)
            .flat_map(|e| &e.record.findings)
            .find(|f| f.id == key)
    }

    fn supports(
        &self,
        id: &str,
        f: &ReviewFinding,
        tree: &str,
        env: &ExecutionEnv,
        known: bool,
    ) -> bool {
        let Some(t) = self.target(id) else {
            return false;
        };
        let reference = f.resolution_ref.as_deref().unwrap_or("");
        let invalidated = f.status == "invalidated";
        let entry = t.entries(f).and_then(|(list, paired)| match &f.check {
            Some(check) => list.contains(check).then(|| vec![check.clone()]),
            None if !paired && f.status == "resolved" => None,
            None => Some(list),
        });
        if invalidated && (known || entry.is_some()) {
            return self.decision(reference).is_some_and(|d| {
                d.action == Action::Approve
                    && d.target == id
                    && d.target_revision == Some(t.revision)
                    && d.target_digest == t.digest
                    && d.scope.as_ref() == Some(&f.id)
                    && guard::live(self, reference)
            });
        }
        let Some(entries) = entry else { return false };
        if f.status == "open" {
            return true;
        }
        let input = self
            .receipts
            .iter()
            .find(|e| e.record.id == reference)
            .and_then(|e| credited(&e.record, self, tree, env, None, Origin::Automatic).ok());
        let Some(mut input) = input else { return false };
        case_ids(self)(&input.check, &mut input.results, true);
        let evidence = Evidence {
            inputs: vec![input],
            ..Default::default()
        };
        let covered = obligation(
            f.obligation.clone(),
            &self.project.record,
            &entries,
            &evidence,
        );
        !entries.is_empty() && covered.verdict == Verdict::Pass
    }

    pub(crate) fn reviews(
        &self,
        targets: &BTreeSet<&str>,
        scopes: &BTreeMap<String, String>,
        mut add: impl FnMut(&str, &'static str, Verdict),
    ) {
        for &id in targets {
            let t = self.target(id).unwrap();
            let digests = self.pairs(&t);
            for seat in &t.seats {
                let key = format!("{id}/{seat}");
                let Some(r) = self
                    .reviews
                    .iter()
                    .map(|e| &e.record)
                    .find(|r| r.target == id && r.seat == **seat)
                else {
                    add(&key, "missing_seat", Verdict::Incomplete);
                    continue;
                };
                for code in self.conflicts(&t, r) {
                    add(&key, code, Verdict::Violation)
                }
                if r.target_revision != t.revision
                    || r.target_digest != t.digest
                    || r.obligation_digests != digests
                    || scopes.get(id).is_some_and(|s| {
                        r.scope != "implementation" || r.reviewed_scope_digest.as_ref() != Some(s)
                    })
                {
                    add(&key, "stale_review", Verdict::Incomplete)
                } else if r.requirement_coverage == "fail" || r.verification_sufficiency == "fail" {
                    add(&key, "review_failed", Verdict::Violation)
                }
            }
        }
    }

    pub(crate) fn blockers(
        &self,
        base: Option<&Root>,
        tree: &str,
        env: &ExecutionEnv,
    ) -> BTreeSet<String> {
        let mut open = BTreeSet::new();
        // Deleting a record or lowering its severity cannot erase a base blocker.
        for e in base.into_iter().flat_map(|b| &b.reviews) {
            for f in &e.record.findings {
                if f.severity == "blocking" && f.status == "open" {
                    open.insert(format!("{}/{}", e.record.target, f.id));
                }
            }
        }
        for r in self.reviews.iter().map(|e| &e.record) {
            for f in &r.findings {
                let key = format!("{}/{}", r.target, f.id);
                if f.severity != "blocking" && !open.contains(&key) {
                    continue;
                }
                let prior = base.and_then(|b| b.finding(&r.target, &f.id));
                let unchanged = prior.is_some_and(|old| {
                    old.severity == "blocking"
                        && old.status == f.status
                        && old.resolution_ref == f.resolution_ref
                });
                if f.status != "open"
                    && prior.is_none_or(|old| same(old, f))
                    && (unchanged || self.supports(&r.target, f, tree, env, prior.is_some()))
                {
                    open.remove(&key);
                } else {
                    open.insert(key);
                }
            }
        }
        open
    }
}

fn same(a: &ReviewFinding, b: &ReviewFinding) -> bool {
    a.obligation == b.obligation && a.check == b.check
}
