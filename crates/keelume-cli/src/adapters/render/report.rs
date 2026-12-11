//! `check` reports and `status` views as JSON, text or markdown (GEN-05, STATUS-01). Formats
//! change no verdict.

use keelume_model::report::{CompactStatus, Report, StatusView};
use serde::Serialize;

/// One JSON object: a `keelume-report` v1 or a `status` view.
pub(crate) fn json(value: &impl Serialize) -> String {
    serde_json::to_string_pretty(value).expect("a report serializes to JSON")
}

/// The fields before `obligations` as `key: value` lines, then each obligation, finding and
/// notice on its own line. Markdown adds `## ` headings and `- ` bullets.
pub(crate) fn text(report: &Report, markdown: bool) -> String {
    let lines = [
        field("schema_version", &report.schema_version),
        field("trust_tier", &report.trust_tier),
        field("governance_changes", &report.governance_changes),
        field("policy_digest", &report.policy_digest),
        field("counts", &report.counts),
        field("tree_sha", &report.tree_sha),
        field("as_of", &report.as_of),
        field("verdict", &report.verdict),
        section("obligations", &report.obligations, markdown),
        section("findings", &report.findings, markdown),
        section("notices", &report.notices, markdown),
    ];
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
    format!("{key}: {}", compact_json(value))
}

fn section(key: &str, items: &[impl Serialize], markdown: bool) -> String {
    let (heading, colon, bullet) = match markdown {
        true => ("\n## ", "\n", "- "),
        false => ("", ":", "  "),
    };
    let mut lines = vec![format!("{heading}{key}{colon}")];
    for item in items {
        lines.push(format!("{bullet}{}", compact_json(item)));
    }
    lines.join("\n")
}

/// A value as compact JSON, but a string bare.
fn compact_json(value: &impl Serialize) -> String {
    let json = serde_json::to_string(value).expect("a report serializes to JSON");
    let bare = json
        .strip_prefix('"')
        .and_then(|text| text.strip_suffix('"'));
    bare.map_or(json.clone(), str::to_owned)
}
