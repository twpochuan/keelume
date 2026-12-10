use keelume_core::ports::ReportRenderer;
use keelume_model::wire::Report;

pub(super) const ADAPTER: &dyn ReportRenderer = &Text;

struct Text;

impl ReportRenderer for Text {
    fn render(&self, report: &Report) -> Result<String, String> {
        let counts = report.counts.as_ref().map_or_else(
            || "unavailable".into(),
            |c| {
                format!(
                    "{} passed, {} failed, {} skipped",
                    c.passed, c.failed, c.skipped
                )
            },
        );
        let mut output = format!(
            "Policy: {}\nTree: {}\nTests: {}\n{}",
            report.policy_digest.as_deref().unwrap_or("unavailable"),
            report.tree_sha.as_deref().unwrap_or("unavailable"),
            counts,
            report.verdict.as_str()
        );
        for finding in &report.findings {
            output.push('\n');
            output.push_str(&finding.message);
        }
        Ok(output)
    }
}
