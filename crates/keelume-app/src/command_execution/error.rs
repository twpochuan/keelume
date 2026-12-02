use std::fmt;

use keelume_model::{ActorRef, ProjectId, Sha256Digest};
use serde::Serialize;

use super::CanonicalCommandRouteV1;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandExecutionFacadeErrorCodeV1 {
    UnsupportedSchema,
    CanonicalizationFailure,
    ProjectMismatch,
    WorkspaceMismatch,
    ActorMismatch,
    RouteMismatch,
    RequestDigestMismatch,
    OperationConflict,
}

impl CommandExecutionFacadeErrorCodeV1 {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedSchema => "unsupported_schema",
            Self::CanonicalizationFailure => "canonicalization_failure",
            Self::ProjectMismatch => "project_mismatch",
            Self::WorkspaceMismatch => "workspace_mismatch",
            Self::ActorMismatch => "actor_mismatch",
            Self::RouteMismatch => "route_mismatch",
            Self::RequestDigestMismatch => "request_digest_mismatch",
            Self::OperationConflict => "operation_conflict",
        }
    }
}

impl fmt::Display for CommandExecutionFacadeErrorCodeV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CommandExecutionObjectKeyV1 {
    Project {
        project_id: Option<ProjectId>,
    },
    Workspace {
        workspace_binding_digest: Option<Sha256Digest>,
    },
    Actor {
        actor: Option<ActorRef>,
    },
    Route {
        route: Option<CanonicalCommandRouteV1>,
    },
    Request {
        request_digest: Option<Sha256Digest>,
    },
    Operation {
        operation_id: Option<Sha256Digest>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CommandExecutionFacadeErrorV1 {
    pub schema_version: u64,
    pub code: CommandExecutionFacadeErrorCodeV1,
    pub object: Option<CommandExecutionObjectKeyV1>,
    pub detail: String,
}

impl CommandExecutionFacadeErrorV1 {
    pub(crate) fn new(
        code: CommandExecutionFacadeErrorCodeV1,
        object: Option<CommandExecutionObjectKeyV1>,
    ) -> Self {
        Self {
            schema_version: 1,
            code,
            object,
            detail: code.as_str().to_owned(),
        }
    }
}

impl fmt::Display for CommandExecutionFacadeErrorV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.detail)
    }
}

impl std::error::Error for CommandExecutionFacadeErrorV1 {}

// The facade owns translation of its diagnostic into the lower application
// error type. The shared diagnostic layer must not depend on this coordinator.
impl From<CommandExecutionFacadeErrorV1> for crate::error::AppError {
    fn from(error: CommandExecutionFacadeErrorV1) -> Self {
        Self::new(
            crate::error::AppErrorSource::Engine,
            error.code.as_str(),
            serde_json::to_value(&error.object).unwrap_or(serde_json::Value::Null),
            &error.detail,
        )
        .with_original(error)
    }
}
