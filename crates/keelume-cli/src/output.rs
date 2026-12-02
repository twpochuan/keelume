use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::{Value, json};

use crate::{CliError, error::CliErrorSource};

const HUMAN_LIMIT: usize = 8 * 1024;

pub(crate) const GLOBAL_OPTIONS: &[&str] = &[
    "--json                     Emit JSON for programmatic use.",
    "--project-root DIR         Absolute path to the canonical Project directory.",
    "--implementation-root DIR  Absolute implementation checkout, defaults to the Project root.",
];

#[derive(Default, Serialize)]
pub(crate) struct HelpPage {
    pub usage: String,
    pub global_options: &'static [&'static str],
    pub summary: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub groups: BTreeMap<&'static str, &'static str>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub actions: BTreeMap<&'static str, &'static str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub examples: Vec<&'static str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<&'static str>,
}

impl HelpPage {
    pub(crate) fn render(&self, json_mode: bool, level: &str) -> Result<String, CliError> {
        if json_mode {
            return render_success(true, "help", level, value(self)?);
        }

        let mut text = format!("{}\n\nUsage\n  {}\n", self.summary, self.usage);
        for (label, entries) in [("Groups", &self.groups), ("Actions", &self.actions)] {
            if !entries.is_empty() {
                text.push_str(&format!("\n{label}\n"));
                for (name, summary) in entries {
                    text.push_str(&format!("  {name:24} {summary}\n"));
                }
            }
        }
        for (label, lines) in [
            ("Global options (before GROUP)", self.global_options),
            ("Usage notes", self.notes.as_slice()),
            ("Examples", self.examples.as_slice()),
        ] {
            if !lines.is_empty() {
                text.push_str(&format!("\n{label}\n"));
                for line in lines {
                    text.push_str(&format!("  {line}\n"));
                }
            }
        }
        Ok(text)
    }
}

pub fn render_success(
    json_mode: bool,
    group: &str,
    action: &str,
    data: Value,
) -> Result<String, CliError> {
    let envelope = json!({
        "schema_version": 1,
        "ok": true,
        "command": {"group": group, "action": action},
        "data": data,
    });
    if json_mode {
        if group == "config" {
            // Keep the established JSON representation for saved configuration originals.
            serde_json::to_string(&envelope)
                .map(|mut text| {
                    text.push('\n');
                    text
                })
                .map_err(|error| CliError::cli("output_encoding", error.to_string()))
        } else {
            canonical_line(&envelope)
        }
    } else {
        bounded_human(group, action, &data)
    }
}

pub fn render_failure(
    json_mode: bool,
    command: Option<&(String, String)>,
    error: &CliError,
) -> String {
    let (group, action) = command
        .map(|(group, action)| (Value::String(group.clone()), Value::String(action.clone())))
        .unwrap_or((Value::Null, Value::Null));
    if json_mode {
        let diagnostic = error.application.as_deref().map_or_else(
            || {
                json!({
                    "source": error.source.as_str(),
                    "code": error.code,
                    "object": error.object,
                    "detail": error.detail,
                })
            },
            |application| json!(application),
        );
        canonical_line(&json!({
            "schema_version": 1,
            "ok": false,
            "command": {"group": group, "action": action},
            "error": diagnostic,
        }))
        .unwrap_or_else(|_| "{\"schema_version\":1,\"ok\":false}\n".to_owned())
    } else {
        let state = if error
            .application
            .as_deref()
            .is_some_and(|error| error.committed_response().is_some())
        {
            "committed; runtime publication needs attention"
        } else {
            "error"
        };
        let mut rendered = format!(
            "{state} {} {}:{}: {}\n",
            error.exit_code(),
            error.source.as_str(),
            error.code,
            error.detail
        );
        if error.code.as_ref() == "missing_command" {
            rendered.push_str("Run keelume --help to list commands.\n");
        }
        if let Some(application) = &error.application {
            // Keep boundary and causal diagnostics visible in human mode too.
            // This is diagnostic data, not a reconstructed receipt or policy.
            if application.stage().is_some()
                || application.operation().is_some()
                || application.cause().is_some()
                || !application.object().is_null()
            {
                rendered.push_str(&format!("diagnostic {}\n", json!(application)));
            }
        }
        rendered
    }
}

pub fn value<T: Serialize>(value: T) -> Result<Value, CliError> {
    serde_json::to_value(value).map_err(|error| {
        CliError::new(
            CliErrorSource::Cli,
            "output_encoding",
            Value::Null,
            error.to_string(),
        )
    })
}

fn canonical_line(value: &Value) -> Result<String, CliError> {
    keelume_app::output::response_line_v1(value).map_err(Into::into)
}

#[cfg(test)]
mod config_presentation_tests {
    use super::*;

    #[test]
    fn config_preserves_unknown_fractional_values_without_changing_governance_output() {
        let document = json!({
            "schema_version":1,
            "hosts":{"codex":{"data_root":"/actual","unknown":{"delay":0.5,"order":[3,2,1]}}},
            "future":{"ratio":1.25},
        });
        for action in ["show", "update"] {
            let data = json!({"document":document,"changed":false,"authority":false});
            let line = render_success(true, "config", action, data.clone()).unwrap();
            assert!(line.ends_with('\n'));
            let encoded: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(encoded["data"], data);
            assert_eq!(
                encoded["command"],
                json!({"group":"config","action":action})
            );
            assert_eq!(encoded["ok"], true);
        }
        assert!(render_success(true, "status", "project", json!({"number":0.5})).is_err());
    }
}

fn bounded_human(group: &str, action: &str, data: &Value) -> Result<String, CliError> {
    let mut body = serde_json::to_string_pretty(data)
        .map_err(|error| CliError::cli("output_encoding", error.to_string()))?;
    let prefix = format!("{group} {action}\n");
    if prefix.len() + body.len() + 1 > HUMAN_LIMIT {
        let budget = HUMAN_LIMIT.saturating_sub(prefix.len() + 96);
        let mut end = budget.min(body.len());
        while !body.is_char_boundary(end) {
            end = end.saturating_sub(1);
        }
        body.truncate(end);
        body.push_str("\n… truncated; use --json or a narrower follow-up query");
    }
    Ok(format!("{prefix}{body}\n"))
}
