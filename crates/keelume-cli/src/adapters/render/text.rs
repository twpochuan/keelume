use keelume_core::ports::ReportRenderer;
use keelume_model::wire::Report;

pub(super) const ADAPTER: &dyn ReportRenderer = &Text;

struct Text;

fn measured(count: Option<u64>) -> String {
    count.map_or_else(|| "unavailable".into(), |n| n.to_string())
}

impl ReportRenderer for Text {
    fn render_doctor(&self, target: &str) -> Result<String, String> {
        Ok(format!(
            "Target: {target}\nExecutable: located\nGit: available"
        ))
    }

    fn render(&self, report: &Report) -> Result<String, String> {
        let counts = report.counts.as_ref().map_or_else(
            || "unavailable".into(),
            |c| {
                format!(
                    "{} passed, {} failed, {} skipped",
                    measured(c.passed),
                    measured(c.failed),
                    measured(c.skipped)
                )
            },
        );
        let mut output = format!(
            "Trust: {}\nGovernance changes: {}\nPolicy: {}\nTree: {}\nTests: {}\n{}",
            report.trust_tier.as_str(),
            report.governance_changes.join(", "),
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
