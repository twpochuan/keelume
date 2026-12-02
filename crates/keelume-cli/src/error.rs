use std::{fmt, io};

use serde::Serialize;
use serde_json::Value;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CliErrorSource {
    Cli,
    Model,
    Store,
    Git,
    Engine,
    Codex,
    Host,
}

impl CliErrorSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::Model => "model",
            Self::Store => "store",
            Self::Git => "git",
            Self::Engine => "engine",
            Self::Codex => "codex",
            Self::Host => "host",
        }
    }
}

#[derive(Debug)]
pub struct CliError {
    pub source: CliErrorSource,
    pub code: Box<str>,
    pub object: Box<Value>,
    pub detail: Box<str>,
    pub application: Option<Box<keelume_app::error::AppError>>,
}

impl CliError {
    pub fn new(
        source: CliErrorSource,
        code: impl Into<String>,
        object: Value,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            source,
            code: code.into().into_boxed_str(),
            object: Box::new(object),
            detail: detail.into().into_boxed_str(),
            application: None,
        }
    }

    pub fn cli(code: impl Into<String>, detail: impl Into<String>) -> Self {
        Self::new(CliErrorSource::Cli, code, Value::Null, detail)
    }

    pub fn io(error: io::Error, context: &str) -> Self {
        Self::new(
            CliErrorSource::Cli,
            "io",
            Value::Null,
            format!("{context}: {error}"),
        )
    }

    pub fn exit_code(&self) -> u8 {
        if self
            .application
            .as_deref()
            .is_some_and(|error| error.committed_response().is_some())
        {
            // The mutation committed; this is not a rejected or unexecuted call.
            return 8;
        }
        match self.source {
            CliErrorSource::Cli => 2,
            CliErrorSource::Model => 3,
            CliErrorSource::Store => 4,
            CliErrorSource::Git => 5,
            CliErrorSource::Engine => 6,
            CliErrorSource::Codex | CliErrorSource::Host => 7,
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}:{}: {}",
            self.source.as_str(),
            self.code,
            self.detail
        )
    }
}

impl std::error::Error for CliError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.application
            .as_deref()
            .map(|error| error as &(dyn std::error::Error + 'static))
    }
}

impl From<keelume_app::error::AppError> for CliError {
    fn from(error: keelume_app::error::AppError) -> Self {
        use keelume_app::error::AppErrorSource;
        let source = match error.source_kind() {
            AppErrorSource::Cli => CliErrorSource::Cli,
            AppErrorSource::Model => CliErrorSource::Model,
            AppErrorSource::Store => CliErrorSource::Store,
            AppErrorSource::Git => CliErrorSource::Git,
            AppErrorSource::Engine => CliErrorSource::Engine,
            AppErrorSource::Codex => CliErrorSource::Codex,
            AppErrorSource::Host => CliErrorSource::Host,
        };
        let mut result = Self::new(source, error.code(), error.object().clone(), error.detail());
        result.application = Some(Box::new(error));
        result
    }
}
