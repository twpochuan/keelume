//! `check` reports as JSON, text or markdown (GEN-05). Formats change no verdict.

use keelume_model::report::Report;
use serde::Serialize;

/// One `keelume-report` v1 JSON object.
pub(crate) fn json(report: &Report) -> String {
    serde_json::to_string_pretty(report).expect("a report serializes to JSON")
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

fn field(key: &str, value: &impl Serialize) -> String {
    format!("{key}: {}", compact(value))
}

fn section(key: &str, items: &[impl Serialize], markdown: bool) -> String {
    let (heading, colon, bullet) = match markdown {
        true => ("\n## ", "\n", "- "),
        false => ("", ":", "  "),
    };
    let mut lines = vec![format!("{heading}{key}{colon}")];
    for item in items {
        lines.push(format!("{bullet}{}", compact(item)));
    }
    lines.join("\n")
}

/// A value as compact JSON, but a string bare.
fn compact(value: &impl Serialize) -> String {
    let json = serde_json::to_string(value).expect("a report serializes to JSON");
    let bare = json
        .strip_prefix('"')
        .and_then(|text| text.strip_suffix('"'));
    bare.map_or(json.clone(), str::to_owned)
}
