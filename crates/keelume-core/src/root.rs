//! Validate a project's public identifiers and the tests required by each invariant.

use keelume_model::records::{Format, Invariant, Project};
use std::collections::{BTreeMap, BTreeSet};

pub struct Policy {
    pub project: Project,
    pub invariants: BTreeMap<String, Invariant>,
}

pub fn is_name(name: &str) -> bool {
    let allowed = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    (1..=64).contains(&name.len()) && name.bytes().all(allowed)
}

impl Policy {
    pub fn validate(&self) -> Result<(), String> {
        let project = &self.project;
        if !is_name(&project.id) || !project.checks.keys().all(|k| is_name(k) && k != "receipt") {
            return Err("keelume.toml: invalid project or check ID".into());
        }
        for (id, inv) in &self.invariants {
            if inv.statement.trim().is_empty() || inv.verify.is_empty() {
                return Err(format!(
                    "{id}: provide a statement and at least one verification"
                ));
            }
            for (intent, verify) in &inv.verify {
                if !is_name(intent) {
                    return Err(format!("{id}: invalid verification name"));
                }
                let Some(format) = project.checks.get(&verify.check) else {
                    return Err(format!("{id}/{intent}: undeclared check"));
                };
                let cases = match (&verify.cases, verify.all) {
                    (None, Some(true)) => continue,
                    (Some(cases), None) if !cases.is_empty() => cases,
                    _ => return Err(format!("{id}/{intent}: use cases or all = true")),
                };
                if *format == Format::CratelensV2 {
                    return Err(format!("{id}/{intent}: CrateLens requires all = true"));
                }
                let mut seen = BTreeSet::new();
                for case @ (group, name) in cases {
                    if name.is_empty()
                        || (*format == Format::GoTest && group.is_empty())
                        || group.contains(char::is_control)
                        || name.contains(char::is_control)
                    {
                        return Err(format!("{id}/{intent}: invalid case identity"));
                    }
                    if !seen.insert(case) {
                        return Err(format!("{id}/{intent}: duplicate case"));
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::is_name;

    #[test]
    fn public_names_are_bounded_ascii_identifiers() {
        for id in ["INV-save", "check_1", &"A".repeat(64)] {
            assert!(is_name(id));
        }
        for id in ["", "a/b", "user:name", "a\n", &"A".repeat(65)] {
            assert!(!is_name(id));
        }
    }
}
