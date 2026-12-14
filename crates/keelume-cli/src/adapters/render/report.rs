//! `check` reports and `status` views as JSON, text or markdown (GEN-05, STATUS-01). Formats
//! change no verdict.

use keelume_model::report::{CompactStatus, Report, StatusView, Verdict};
use serde::Serialize;

/// One JSON object: a `keelume-report` v1 or a `status` view.
pub(crate) fn json(value: &impl Serialize) -> String {
    serde_json::to_string_pretty(value).expect("a report serializes to JSON")
}

/// Comparison details belong to the human-readable view, outside the JSON v1 contract.
pub(crate) struct CheckReport {
    pub data: Report,
    pub base: String,
    pub from_head: bool,
    pub candidate: Option<String>,
    /// For an external root, whether its HEAD supplied a policy.
    pub external_base: Option<bool>,
    pub inputs: InputCounts,
    pub evidence_map_sha256: Option<String>,
    /// Selection mode and judged IDs, including an empty list when all work is done.
    pub selection: Option<(&'static str, Vec<String>)>,
}

/// Distinct inputs behind the case totals, including failures.
#[derive(Default)]
pub(crate) struct InputCounts {
    pub run: usize,
    pub native: usize,
    pub receipt: usize,
    pub reused: usize,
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
    let base = &view.base;
    let candidate = view.candidate.as_deref().unwrap_or("WORKTREE");
    let comparison = if view.from_head {
        format!("HEAD ({base}) -> {candidate}")
    } else {
        format!("{base} -> {candidate}")
    };
    let mut lines = vec![format!("{bullet}comparison: {comparison}")];
    if let Some(present) = view.external_base {
        let policy = if present {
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
    let inputs = &view.inputs;
    lines.push(format!(
        "{bullet}evidence_inputs: current_run={} imported_report={} \
         same_commit_receipt={} other_commit_receipt={}",
        inputs.run, inputs.native, inputs.receipt, inputs.reused
    ));
    if let Some(digest) = &view.evidence_map_sha256 {
        lines.push(format!("{bullet}evidence_map_sha256: {digest}"));
    }
    if let Some((mode, ids)) = &view.selection {
        lines.push(format!(
            "{bullet}selection: {mode} {}",
            literal(ids, markdown)
        ));
    }
    lines.push(String::new());
    lines.extend([
        field("schema_version", &report.schema_version),
        field("trust_tier", &report.trust_tier),
        field("governance_changes", &report.governance_changes),
        field("policy_digest", &report.policy_digest),
        field("counts", &report.counts),
        field("tree_sha", &report.tree_sha),
        field("as_of", &report.as_of),
        section("obligations", &report.obligations, markdown),
        section("findings", &report.findings, markdown),
        section("notices", &report.notices, markdown),
    ]);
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

/// The six keys of `status --compact` as `key: value` lines, alike in text and markdown.
pub(crate) fn compact(view: &CompactStatus) -> String {
    let lines = [
        field("policy_digest", &view.policy_digest),
        field("pending_count", &view.pending_count),
        field("blockers", &view.blockers),
        field("truncated", &view.truncated),
        field("next_permitted", &view.next_permitted),
        field("next", &view.next),
    ];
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
    for item in items {
        lines.push(format!("{bullet}{}", literal(item, markdown)));
    }
    lines.join("\n")
}

/// A Markdown code span needs a delimiter longer than any backtick run inside the JSON.
fn literal(value: &impl Serialize, markdown: bool) -> String {
    let json = compact_json(value);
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
