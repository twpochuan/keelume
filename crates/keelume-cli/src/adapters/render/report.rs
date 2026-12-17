//! The default view leads with gaps and losses. JSON carries every requirement and match.

use keelume_model::records::Format;
use keelume_model::report::{ComparisonReport, Report, Requirement, Verdict};
use std::collections::BTreeMap;
use std::fmt::Write;

fn label(row: &Requirement) -> String {
    let case = match &row.case {
        None => "whole report".to_owned(),
        Some((group, name)) => format!("[{group:?}, {name:?}]"),
    };
    let format = match row.format {
        Format::Junit => "junit",
        Format::GoTest => "go-test",
        Format::CratelensV2 => "cratelens-v2",
    };
    format!("{} {} ({format}) {case}", row.id, row.check_id)
}

fn header(text: &mut String, change: &ComparisonReport) {
    let c = &change.comparison;
    writeln!(text, "Commits only: {} -> {}", c.base_sha, c.head_sha).unwrap();
    if c.base_sha == c.head_sha {
        text.push_str("Same commit. Current policy only. Earlier removals cannot be detected.\n");
    } else if !c.base_configured && c.head_configured {
        text.push_str("No policy at the selected base. Review the full candidate policy.\n");
    }
    if !c.head_configured {
        text.push_str("No candidate policy.\n");
    }
    let changes = &change.impact;
    if changes.needs_review {
        text.push_str("Review required: an existing promise or verification changed.\n");
    }
    for id in &changes.removed_invariants {
        writeln!(text, "Removed invariant: {id}").unwrap();
    }
    for id in &changes.changed_statements {
        writeln!(text, "Statement changed: {id}").unwrap();
    }
    for row in &changes.removed {
        writeln!(text, "- {}", label(row)).unwrap();
    }
}

fn additions(text: &mut String, report: &ComparisonReport) {
    for id in &report.impact.added_invariants {
        writeln!(text, "Added invariant: {id}").unwrap();
    }
    for row in &report.impact.added {
        writeln!(text, "+ {}", label(row)).unwrap();
    }
    let c = &report.comparison;
    if c.base_sha != c.head_sha
        && c.base_configured
        && c.head_configured
        && !report.impact.needs_review
        && report.impact.added.is_empty()
    {
        text.push_str("No changes to declared commitments.\n");
    }
}

pub(crate) fn impact(change: &ComparisonReport, json: bool) -> String {
    if json {
        return serde_json::to_string(change).expect("comparison serializes");
    }
    let mut text = String::new();
    header(&mut text, change);
    additions(&mut text, change);
    text.trim_end().to_owned()
}

fn name(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Pass => "PASS",
        Verdict::Violation => "VIOLATION",
        Verdict::Incomplete => "INCOMPLETE",
        Verdict::Conflict => "CONFLICT",
    }
}

fn requirement_label(count: usize) -> &'static str {
    if count == 1 {
        "requirement"
    } else {
        "requirements"
    }
}

pub(crate) fn check(report: &Report, json: bool) -> String {
    if json {
        return serde_json::to_string(report).expect("report serializes");
    }
    let passed = report
        .requirements
        .iter()
        .filter(|r| r.verdict == Verdict::Pass)
        .count();
    let total = report.requirements.len();
    let noun = requirement_label(total);
    let mut text = format!(
        "{} | Candidate evidence: {} ({passed}/{total} {noun} passed)\n",
        name(report.verdict),
        name(report.evidence_verdict)
    );
    let failed = report
        .requirements
        .iter()
        .filter(|r| r.gaps.contains(&"failed_case"))
        .count();
    if failed > 0 {
        writeln!(text, "Requirements with failures: {failed}").unwrap();
    }
    for check in &report.unlisted_failures {
        writeln!(text, "Unlisted failure or error in {check}.").unwrap();
    }
    if !report.inputs.is_empty() {
        let binding = if report.evidence_map_sha256.is_some() {
            "Mapped"
        } else {
            "Unbound"
        };
        writeln!(
            text,
            "{binding} reports: {}. Verify native job outcomes separately.",
            report.inputs.len()
        )
        .unwrap();
    }
    header(&mut text, &report.change);
    if report.requirements.is_empty() {
        text.push_str("No active requirements to verify.\n");
    }
    let mut absent = BTreeMap::new();
    for row in &report.requirements {
        if row.gaps == ["no_evidence"] {
            *absent.entry(&row.requirement.check_id).or_insert(0) += 1;
        } else if !row.gaps.is_empty() {
            writeln!(text, "{}: {}", row.gaps.join(", "), label(&row.requirement)).unwrap();
        }
    }
    for (check, count) in absent {
        let noun = requirement_label(count);
        writeln!(text, "Missing report: {check} ({count} {noun})").unwrap();
    }
    additions(&mut text, &report.change);
    text.trim_end().to_owned()
}
