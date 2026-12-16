//! Match native results once by check and the two original identity fields.

use keelume_model::records::{CaseId, Input, Outcome};
use keelume_model::report::{
    ComparisonReport, Counts, Match, Report, ReportInput, Requirement, ResultRow, Verdict,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
struct Check<'a> {
    cases: BTreeMap<&'a CaseId, Vec<Match>>,
    files: Vec<usize>,
}

/// Compare the distinct inputs that reported one identity. Duplicate rows within a single
/// file are ambiguous and cannot establish or erase a conflict between other files.
fn problems(found: &[Match], gaps: &mut BTreeSet<&'static str>) -> Verdict {
    let mut first = None;
    let mut worst = Verdict::Pass;
    for group in found.chunk_by(|a, b| a.input_index == b.input_index) {
        if group.len() > 1 {
            gaps.insert("ambiguous_case");
            worst = worst.max(Verdict::Incomplete);
            continue;
        }
        let verdict = match group[0].outcome {
            Outcome::Pass => Verdict::Pass,
            Outcome::Fail => {
                gaps.insert("failed_case");
                Verdict::Violation
            }
            Outcome::Error | Outcome::Skip => {
                gaps.insert("not_executed");
                Verdict::Incomplete
            }
        };
        if *first.get_or_insert(verdict) != verdict {
            gaps.insert("contradictory_evidence");
            worst = Verdict::Conflict;
        }
        worst = worst.max(verdict);
    }
    worst
}

fn judge(requirement: Requirement, check: Option<&Check>, inputs: &[ReportInput]) -> ResultRow {
    let mut gaps = BTreeSet::new();
    let mut matches = Vec::new();
    let verdict = match (check, &requirement.case) {
        (None, _) => {
            gaps.insert("no_evidence");
            Verdict::Incomplete
        }
        (Some(check), Some(id)) => match check.cases.get(id) {
            None => {
                gaps.insert("missing_required_id");
                Verdict::Incomplete
            }
            Some(found) => {
                matches.clone_from(found);
                problems(found, &mut gaps)
            }
        },
        (Some(check), None) => {
            // Whole-report checks cite each file without disclosing undeclared case names.
            let mut worst = Verdict::Pass;
            for &input_index in &check.files {
                let counts = &inputs[input_index].counts;
                let outcome = if counts.errors > 0 {
                    Outcome::Error
                } else if counts.skipped > 0 {
                    Outcome::Skip
                } else if counts.failed > 0 {
                    Outcome::Fail
                } else if counts.passed > 0 {
                    Outcome::Pass
                } else {
                    gaps.insert("no_cases");
                    worst = Verdict::Incomplete;
                    continue;
                };
                matches.push(Match {
                    input_index,
                    outcome,
                });
            }
            for found in check.cases.values() {
                worst = worst.max(problems(found, &mut gaps));
            }
            worst
        }
    };
    ResultRow {
        requirement,
        verdict,
        matches,
        gaps: gaps.into_iter().collect(),
    }
}

/// The producer map has already checked the original multiplicities. A second copy of the
/// same bytes under the same check adds neither a witness nor another set of results.
pub fn evaluate(
    change: ComparisonReport,
    required: BTreeSet<Requirement>,
    mut inputs: Vec<Input>,
    evidence_map_sha256: Option<String>,
) -> Report {
    inputs.sort_by(|a, b| (&a.check_id, &a.raw_sha256).cmp(&(&b.check_id, &b.raw_sha256)));
    inputs.dedup_by(|a, b| a.check_id == b.check_id && a.raw_sha256 == b.raw_sha256);
    let source = if evidence_map_sha256.is_some() {
        "mapped_import"
    } else {
        "unbound_import"
    };
    let mut checks = BTreeMap::<&str, Check>::new();
    let mut original = Vec::new();
    for (input_index, input) in inputs.iter().enumerate() {
        let check = checks.entry(&input.check_id).or_default();
        check.files.push(input_index);
        let mut counts = Counts::default();
        for r in &input.results {
            match r.outcome {
                Outcome::Pass => counts.passed += 1,
                Outcome::Fail => counts.failed += 1,
                Outcome::Skip => counts.skipped += 1,
                Outcome::Error => counts.errors += 1,
            }
            check.cases.entry(&r.id).or_default().push(Match {
                input_index,
                outcome: r.outcome,
            });
        }
        original.push(ReportInput {
            check_id: input.check_id.clone(),
            raw_sha256: input.raw_sha256.clone(),
            source,
            counts,
        });
    }

    let listed: BTreeSet<_> = required
        .iter()
        .map(|row| (row.check_id.as_str(), row.case.as_ref()))
        .collect();
    let mut unlisted = BTreeSet::new();
    for input in &inputs {
        let name = input.check_id.as_str();
        if !listed.contains(&(name, None))
            && input.results.iter().any(|row| {
                matches!(row.outcome, Outcome::Fail | Outcome::Error)
                    && !listed.contains(&(name, Some(&row.id)))
            })
        {
            unlisted.insert(input.check_id.clone());
        }
    }

    let requirements: Vec<_> = required
        .into_iter()
        .map(|row| {
            let check = checks.get(row.check_id.as_str());
            judge(row, check, &original)
        })
        .collect();
    let evidence_verdict = requirements
        .iter()
        .map(|r| r.verdict)
        .max()
        .unwrap_or(Verdict::Incomplete);
    let verdict = if change.impact.needs_review {
        evidence_verdict.max(Verdict::Incomplete)
    } else {
        evidence_verdict
    };
    Report {
        change,
        verdict,
        evidence_verdict,
        evidence_map_sha256,
        inputs: original,
        requirements,
        unlisted_failures: unlisted.into_iter().collect(),
    }
}
