//! Application-owned use cases and consumer projections.
//!
//! Storage and workspace handles stay behind this boundary. Special entry paths
//! such as recovery inspection do not require a successfully opened project.

pub mod application;
mod assessment_method;
pub mod attempt;
mod binding;
#[cfg(test)]
pub(crate) mod capsule;
#[cfg(test)]
pub(crate) mod command_execution;
mod compile;
pub mod context;
pub mod error;
pub mod evidence;
pub mod finding;
mod host_config;
#[cfg(all(test, not(debug_assertions)))]
mod incremental;
mod installation;
pub(crate) mod lease;
pub mod materials;
mod mutation;
pub mod output;
pub mod planning;
pub mod project;
pub mod project_bootstrap;
pub mod project_preferences;
pub mod query;
pub mod read_view;
pub mod recovery;
pub mod release;
pub mod retention;
pub(crate) mod review;
mod review_source;
mod runtime;
mod wire;
pub mod work_package_spec;
pub mod workspace_edit;

#[cfg(test)]
mod test_support;

use serde::Serialize;
use serde_json::Value;

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OpenRequest {
    pub canonical_root: std::path::PathBuf,
    pub implementation_root: std::path::PathBuf,
}

/// Existing response projection, not a mutation request or authority proof.
#[derive(Clone, Debug, Serialize)]
#[serde(transparent)]
pub struct AppOutput {
    value: Value,
}

impl AppOutput {
    pub fn as_json(&self) -> &Value {
        &self.value
    }

    pub(crate) fn new(value: Value) -> Self {
        Self { value }
    }
}
