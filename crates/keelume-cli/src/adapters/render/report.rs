//! `check` reports and `status` views as JSON, text or markdown (GEN-05, STATUS-01). Formats
//! change no verdict.

use keelume_model::report::{CompactStatus, Report, StatusView, Verdict};
use serde::Serialize;

/// One JSON object: a `keelume-report` v2 or a `status` view.
pub(crate) fn json(value: &impl Serialize) -> String {
    serde_json::to_string_pretty(value).expect("a report serializes to JSON")
}

/// Keep human display preferences separate from the machine-readable selection.
pub(crate) struct CheckReport {
    pub data: Report,
    pub from_head: bool,
    pub show_selection: bool,
}

fn sources(report: &Report) -> String {
    let (mut run, mut native, mut same, mut other, mut unknown) = (0, 0, 0, 0, 0);
    for row in &report.inputs {
        match row.receipt_relation {
            Some("same_commit") => same += 1,
            Some("other_commit") => other += 1,
            Some(_) => unknown += 1,
            None if row.source == "current_run" => run += 1,
            None => native += 1,
        }
    }
    let mut line = format!(
        "evidence_inputs: current_run={run} imported_report={native} \
        same_commit_receipt={same} other_commit_receipt={other}"
    );
    if unknown != 0 {
        line.push_str(&format!(" unknown_commit_receipt={unknown}"));
    }
    line
}

pub(crate) fn text(view: &CheckReport, markdown: bool) -> String {
    let report = &view.data;
    let findings = report
        .findings
        .iter()
        .filter(|f| f.verdict == Verdict::Violation)
        .map(|f| (f.code, &f.subject));
    let failed = report.obligations.iter().filter_map(|o| {
        let gap = o.missing.iter().find(|g| g.verdict == Verdict::Violation)?;
        Some((gap.code, &o.id))
    });
    let violations: Vec<_> = findings.chain(failed).collect();
    let incomplete = report
        .obligations
        .iter()
        .filter(|o| o.verdict == Verdict::Incomplete)
        .count();

    let bullet = if markdown { "- " } else { "" };
    let endpoints = &report.comparison;
    let base = &endpoints.base_sha;
    let candidate = endpoints.head_sha.as_deref().unwrap_or("WORKTREE");
    let comparison = if view.from_head {
        format!("HEAD ({base}) -> {candidate}")
    } else {
        format!("{base} -> {candidate}")
    };
    let mut lines = vec![format!("{bullet}comparison: {comparison}")];
    let external = report.trust_tier == "external-governance-dir";
    if external {
        let policy = if endpoints.base_policy_present {
            "external HEAD"
        } else {
            "no external base"
        };
        lines.push(format!("{bullet}governance: {policy} -> WORKTREE"));
    }
    lines.push(format!("{bullet}{}", field("verdict", &report.verdict)));
    lines.push(format!("{bullet}violations: {}", violations.len()));
    for (code, subject) in violations {
        lines.push(format!("  {bullet}{code}: {}", literal(subject, markdown)));
    }
    lines.push(format!("{bullet}incomplete_obligations: {incomplete}"));
    lines.push(format!("{bullet}{}", sources(report)));
    if let Some(digest) = &report.evidence_map_sha256 {
        lines.push(format!("{bullet}evidence_map_sha256: {digest}"));
    }
    if view.show_selection
        && let Some(work) = &report.selection
    {
        lines.push(format!(
            "{bullet}selection: {} {}",
            work.mode,
            literal(&work.targets, markdown)
        ));
        if report.notices.iter().any(|n| n.code == "all_plans") {
            let omitted: Vec<_> = report
                .notices
                .iter()
                .filter(|n| n.code == "omitted_active_wp")
                .map(|n| &n.subject)
                .collect();
            let overlaps: Vec<_> = report
                .findings
                .iter()
                .filter(|f| f.code == "unselected_overlap")
                .map(|f| &f.subject)
                .collect();
            for (code, ids) in [
                ("omitted_active_wp", omitted),
                ("unselected_overlap", overlaps),
            ] {
                lines.push(format!("{bullet}{code}: {}", literal(&ids, markdown)));
            }
        }
    }
    lines.push(String::new());
    lines.extend([
        field("schema_version", &report.schema_version),
        field("trust_tier", &report.trust_tier),
        field("base_explicit", &endpoints.base_explicit),
        field("head_explicit", &endpoints.head_explicit),
        field("base_policy_present", &endpoints.base_policy_present),
    ]);
    if external {
        lines.push(field("external_base_sha", &endpoints.external_base_sha));
    }
    if endpoints.head_sha.is_none() {
        lines.push(field(
            "receipt_reference_sha",
            &endpoints.receipt_reference_sha,
        ));
    }
    lines.extend([
        field("governance_changes", &report.governance_changes),
        field("policy_digest", &report.policy_digest),
        field("counts", &report.counts),
        field("tree_sha", &report.tree_sha),
        field("as_of", &report.as_of),
        section(
            "execution",
            std::slice::from_ref(&report.execution),
            markdown,
        ),
        section("inputs", &report.inputs, markdown),
        section("rejected_receipts", &report.rejected_receipts, markdown),
        section("obligations", &report.obligations, markdown),
        section("findings", &report.findings, markdown),
        section("notices", &report.notices, markdown),
    ]);
    if let Some(comparison) = &report.receipt_comparison {
        lines.push(section(
            "receipt_comparison",
            std::slice::from_ref(comparison),
            markdown,
        ));
    }
    lines.join("\n")
}

/// The scalar fields of a `status` view as `key: value` lines, then its records, exceptions
/// and pending items as the sections of `text`.
pub(crate) fn status(view: &StatusView, markdown: bool) -> String {
    let lines = [
        field("schema_version", &view.schema_version),
        field("policy_digest", &view.policy_digest),
        field("as_of", &view.as_of),
        section("records", &view.records, markdown),
        section("exceptions", &view.exceptions, markdown),
        section("deferred", &view.deferred, markdown),
        section("pending", &view.pending, markdown),
    ];
    lines.join("\n")
}

/// Compact fields as `key: value` lines, alike in text and markdown.
pub(crate) fn compact(view: &CompactStatus) -> String {
    let mut lines = vec![
        field("policy_digest", &view.policy_digest),
        field("pending_count", &view.pending_count),
        field("blockers", &view.blockers),
        field("truncated", &view.truncated),
        field("next_permitted", &view.next_permitted),
        field("next", &view.next),
    ];
    if let Some(counts) = &view.coverage {
        lines.push(field("coverage", counts));
    }
    lines.join("\n")
}

fn field(key: &str, value: &impl Serialize) -> String {
    let json = compact_json(value);
    format!("{key}: {}", json.trim_matches('"'))
}

pub(crate) fn section(key: &str, items: &[impl Serialize], markdown: bool) -> String {
    let (heading, colon, bullet) = match markdown {
        true => ("\n## ", "\n", "- "),
        false => ("", ":", "  "),
    };
    let mut lines = vec![format!("{heading}{key}{colon}")];
    for (i, item) in items.iter().enumerate() {
        let value = if key == "inputs" {
            quote(format!("[{i}] {}", compact_json(item)), markdown)
        } else {
            literal(item, markdown)
        };
        lines.push(format!("{bullet}{value}"));
    }
    lines.join("\n")
}

/// A Markdown code span needs a delimiter longer than any backtick run inside the JSON.
fn literal(value: &impl Serialize, markdown: bool) -> String {
    quote(compact_json(value), markdown)
}

fn quote(json: String, markdown: bool) -> String {
    if !markdown {
        return json;
    }
    let longest = json.split(|c| c != '`').map(str::len).max().unwrap_or(0);
    let ticks = "`".repeat(longest + 1);
    format!("{ticks}{json}{ticks}")
}

/// Compact JSON for receipt files, fields and section entries.
pub(crate) fn compact_json(value: &impl Serialize) -> String {
    serde_json::to_string(value).expect("reports and receipts serialize to JSON")
}
