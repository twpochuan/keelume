//! Wire shape retained by the typed Evidence and Release history request decoders.

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecordHistoryCursor {
    #[serde(rename = "schema_version")]
    _schema_version: u64,
    #[serde(rename = "fragment_schema_version")]
    _fragment_schema_version: u64,
    #[serde(rename = "family")]
    _family: String,
    #[serde(rename = "scope")]
    _scope: String,
    #[serde(rename = "project_id")]
    _project_id: String,
    #[serde(rename = "version")]
    _version: serde_json::Value,
    #[serde(rename = "state_root")]
    _state_root: String,
    #[serde(rename = "history_root")]
    _history_root: String,
    #[serde(rename = "next_offset")]
    _next_offset: u64,
}
