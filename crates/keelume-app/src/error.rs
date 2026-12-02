use std::fmt;

use serde::Serialize;
use serde_json::Value;

/// Preserved source classification at the application/consumer boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AppErrorSource {
    Cli,
    Model,
    Store,
    Git,
    Engine,
    Codex,
    Host,
}

impl AppErrorSource {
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

/// Application-owned diagnostic; consumers need no domain or I/O error types.
#[derive(Debug, Serialize)]
pub struct AppError {
    source: AppErrorSource,
    code: String,
    object: Value,
    detail: String,
    stage: Option<String>,
    operation: Option<String>,
    cause: Option<Box<AppError>>,
    write_observation: Option<WriteObservation>,
    committed: Option<CommittedResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rework: Option<Value>,
    #[serde(skip)]
    original: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl AppError {
    /// Presentation only: each owner decides where its retired live adapter stops.
    pub(crate) fn not_yet_migrated(owner: &str, entry: &str) -> Self {
        Self::cli(
            "not_yet_migrated",
            format!("{entry} is unavailable in keelume/1; delivery belongs to {owner}"),
        )
        .with_stage("contract_admission")
        .with_write_observation(WriteObservation::NotStarted)
    }

    pub(crate) fn cli(code: impl Into<String>, detail: impl Into<String>) -> Self {
        Self::new(AppErrorSource::Cli, code, Value::Null, detail)
    }

    pub(crate) fn new(
        source: AppErrorSource,
        code: impl Into<String>,
        object: Value,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            source,
            code: code.into(),
            object,
            detail: detail.into(),
            stage: None,
            operation: None,
            cause: None,
            write_observation: None,
            committed: None,
            rework: None,
            original: None,
        }
    }

    /// Add a boundary without erasing an earlier, more specific failure stage.
    pub(crate) fn with_stage(mut self, stage: impl Into<String>) -> Self {
        let stage = stage.into();
        if self.stage.as_deref().is_some_and(|old| old != stage) {
            let mut outer = Self::new(self.source, &self.code, self.object.clone(), &self.detail);
            outer.operation = self.operation.clone();
            outer.write_observation = self.write_observation;
            outer.committed = self.committed.take();
            outer.cause = Some(Box::new(self));
            self = outer;
        }
        self.stage = Some(stage);
        self
    }

    pub(crate) fn with_operation(mut self, operation: impl Into<String>) -> Self {
        self.operation = Some(operation.into());
        self
    }

    pub(crate) fn with_cause(mut self, cause: AppError) -> Self {
        self.cause = Some(Box::new(match self.cause.take() {
            Some(previous) => previous.with_cause(cause),
            None => cause,
        }));
        self
    }

    pub(crate) fn with_committed_response(
        mut self,
        receipt: Value,
        publication: CommittedPublication,
    ) -> Self {
        self.committed = Some(CommittedResponse {
            receipt,
            publication,
        });
        self
    }

    pub fn committed_response(&self) -> Option<&CommittedResponse> {
        self.committed.as_ref()
    }

    pub(crate) fn io(stage: &str, path: &std::path::Path, error: std::io::Error) -> Self {
        let mut result = Self::new(
            AppErrorSource::Store,
            "io",
            serde_json::json!({"path": path, "io_kind": format!("{:?}", error.kind()),
                "raw_os_error": error.raw_os_error()}),
            error.to_string(),
        )
        .with_stage(stage);
        result.original = Some(Box::new(error));
        result
    }

    pub fn stage(&self) -> Option<&str> {
        self.stage.as_deref()
    }

    pub(crate) fn git_io(stage: &str, path: &std::path::Path, error: std::io::Error) -> Self {
        let mut result = Self::io(stage, path, error);
        result.source = AppErrorSource::Git;
        result
    }
    pub fn operation(&self) -> Option<&str> {
        self.operation.as_deref()
    }
    pub(crate) fn with_rework(mut self, observation: Value) -> Self {
        self.rework = Some(observation);
        self
    }

    pub fn cause(&self) -> Option<&AppError> {
        self.cause.as_deref()
    }
    /// Raw source for this diagnostic node. `Error::source` follows the
    /// structured cause first; adding a recovery cause does not erase this source.
    pub fn original_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)> {
        self.original.as_deref()
    }
    pub(crate) fn with_original(
        mut self,
        error: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        self.original = Some(Box::new(error));
        self
    }
    pub fn write_observation(&self) -> Option<WriteObservation> {
        self.write_observation
    }
    pub(crate) fn with_write_observation(mut self, observation: WriteObservation) -> Self {
        self.write_observation = Some(observation);
        self
    }

    pub fn source_kind(&self) -> AppErrorSource {
        self.source
    }
    pub fn code(&self) -> &str {
        &self.code
    }
    pub fn object(&self) -> &Value {
        &self.object
    }
    pub(crate) fn object_mut(&mut self) -> &mut Value {
        &mut self.object
    }
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

impl fmt::Display for AppError {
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

impl std::error::Error for AppError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        if let Some(cause) = &self.cause {
            Some(cause.as_ref())
        } else {
            self.original
                .as_deref()
                .map(|error| error as &(dyn std::error::Error + 'static))
        }
    }
}

impl From<keelume_store::StoreError> for AppError {
    fn from(error: keelume_store::StoreError) -> Self {
        let mut result = Self::new(
            AppErrorSource::Store,
            error.code.as_str(),
            serde_json::json!({"path": error.path, "offset": error.offset}),
            &error.detail,
        );
        result.original = Some(Box::new(error));
        result
    }
}

impl From<keelume_model::ModelError> for AppError {
    fn from(error: keelume_model::ModelError) -> Self {
        let mut result = Self::new(
            AppErrorSource::Model,
            error.code.as_str(),
            serde_json::json!({"pointer": error.path.as_str()}),
            &error.detail,
        );
        result.original = Some(Box::new(error));
        result
    }
}

impl From<keelume_git::GitAuthorityError> for AppError {
    fn from(error: keelume_git::GitAuthorityError) -> Self {
        let mut result = Self::new(
            AppErrorSource::Git,
            error.code.as_str(),
            serde_json::json!({"path": error.path}),
            &error.detail,
        );
        result.original = Some(Box::new(error));
        result
    }
}

impl From<keelume_engine::EngineError> for AppError {
    fn from(error: keelume_engine::EngineError) -> Self {
        let mut result = Self::new(
            AppErrorSource::Engine,
            error.code.as_str(),
            Value::Null,
            &error.detail,
        );
        result.original = Some(Box::new(error));
        result
    }
}

/// Observation returned by the seven concrete owner acquisition services.
/// No variant manufactures a domain receipt from an append acknowledgment.
#[derive(Debug)]
pub(crate) enum OwnerMutationError<E> {
    Rejected(E),
    Observed(AppError),
    Append(keelume_store::error::AppendError),
}

/// What the failed call actually observed, not an inferred domain receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WriteObservation {
    NotStarted,
    MayHaveWritten,
    DataSyncConfirmed,
    AppendConfirmed,
    HistoricalMatch,
}

/// A consumer projection of an already checked receipt, never an input proof.
#[derive(Debug, Serialize)]
pub struct CommittedResponse {
    receipt: Value,
    publication: CommittedPublication,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CommittedPublication {
    RecoveryRequired,
    VisibilityUnknown,
}

impl<E: Into<AppError>> OwnerMutationError<E> {
    pub(crate) fn into_app(self) -> AppError {
        match self {
            Self::Rejected(error) => error.into(),
            Self::Observed(error) => error,
            Self::Append(error) => {
                use keelume_store::error::{AppendObservation as O, AppendStage as S};
                let observation = match error.observation() {
                    O::NotStarted => WriteObservation::NotStarted,
                    O::MayHaveWritten => WriteObservation::MayHaveWritten,
                    O::DataSyncConfirmed => WriteObservation::DataSyncConfirmed,
                };
                let stage = match error.stage() {
                    S::ValidateWriter => "validate_writer",
                    S::Replay => "append_replay",
                    S::DraftIdentity => "draft_identity",
                    S::VerifyArtifacts => "verify_artifacts",
                    S::SyncArtifacts => "sync_artifacts",
                    S::EncodeEvent => "encode_event",
                    S::PublishArtifact => "publish_artifact",
                    S::BeforeAppend => "before_append",
                    S::OpenLedger => "open_ledger",
                    S::WriteLedger => "write_ledger",
                    S::SyncLedgerData => "sync_ledger_data",
                    S::AfterLedgerDataSync => "after_ledger_data_sync",
                    S::SyncAuthorityDirectory => "sync_authority_directory",
                };
                let mut result = AppError::from(error.into_store_error()).with_stage(stage);
                result.write_observation = Some(observation);
                result
            }
        }
    }
}

impl<E> From<E> for OwnerMutationError<E> {
    fn from(error: E) -> Self {
        Self::Rejected(error)
    }
}

impl<E: fmt::Display> fmt::Display for OwnerMutationError<E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(error) => error.fmt(formatter),
            Self::Observed(error) => error.fmt(formatter),
            Self::Append(error) => error.fmt(formatter),
        }
    }
}

macro_rules! domain_error {
    ($type:ty, $object:ident => $value:expr) => {
        impl From<$type> for AppError {
            fn from($object: $type) -> Self {
                let mut result = Self::new(
                    AppErrorSource::Engine,
                    $object.code.as_str(),
                    $value,
                    &$object.detail,
                );
                result.original = Some(Box::new($object));
                result
            }
        }
    };
}

domain_error!(keelume_engine::PlanningError, error => Value::Null);
domain_error!(keelume_engine::ProjectBootstrapErrorV1, error => Value::Null);
domain_error!(keelume_engine::WorkPackageSpecErrorV1, error => serde_json::json!(error.object));
domain_error!(keelume_engine::AttemptErrorV1, error => serde_json::json!(error.object));
domain_error!(keelume_engine::FindingErrorV1, error => serde_json::json!(error.object));
domain_error!(keelume_engine::EvidenceErrorV1, error => serde_json::json!(error.object));
domain_error!(keelume_engine::ReleaseErrorV1, error => serde_json::json!(error.object));
domain_error!(keelume_engine::ReviewErrorV1, error => serde_json::json!(error.object));

/// Application acquisition context; the typed domain remains available to existing policy.
#[derive(Debug)]
pub(crate) struct AttemptAcquisitionError {
    pub(crate) domain: keelume_engine::AttemptErrorV1,
    pub(crate) cause: Option<AppError>,
}

impl AttemptAcquisitionError {
    pub(crate) fn with_cause(mut self, cause: AppError) -> Self {
        self.cause = Some(cause);
        self
    }

    pub(crate) fn into_app(self) -> AppError {
        let error = AppError::from(self.domain);
        match self.cause {
            Some(cause) => error.with_cause(cause),
            None => error,
        }
    }
}

impl From<keelume_engine::AttemptErrorV1> for AttemptAcquisitionError {
    fn from(domain: keelume_engine::AttemptErrorV1) -> Self {
        Self {
            domain,
            cause: None,
        }
    }
}

impl From<AttemptAcquisitionError> for AppError {
    fn from(error: AttemptAcquisitionError) -> Self {
        error.into_app()
    }
}

impl fmt::Display for AttemptAcquisitionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.domain.fmt(formatter)
    }
}

/// Application acquisition context; the typed domain remains available to existing policy.
#[derive(Debug)]
pub(crate) struct PlanTransitionAcquisitionError {
    pub(crate) domain: keelume_engine::PlanTransitionErrorV1,
    pub(crate) cause: Option<AppError>,
}

impl PlanTransitionAcquisitionError {
    pub(crate) fn with_cause(mut self, cause: AppError) -> Self {
        self.cause = Some(cause);
        self
    }

    pub(crate) fn into_app(self) -> AppError {
        let error = AppError::from(self.domain);
        match self.cause {
            Some(cause) => error.with_cause(cause),
            None => error,
        }
    }
}

impl From<keelume_engine::PlanTransitionErrorV1> for PlanTransitionAcquisitionError {
    fn from(domain: keelume_engine::PlanTransitionErrorV1) -> Self {
        Self {
            domain,
            cause: None,
        }
    }
}

impl From<PlanTransitionAcquisitionError> for AppError {
    fn from(error: PlanTransitionAcquisitionError) -> Self {
        error.into_app()
    }
}

impl fmt::Display for PlanTransitionAcquisitionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.domain.fmt(formatter)
    }
}

/// Application acquisition context; the typed domain remains available to existing policy.
#[derive(Debug)]
pub(crate) struct EvidenceAcquisitionError {
    pub(crate) domain: keelume_engine::EvidenceErrorV1,
    pub(crate) cause: Option<AppError>,
}

impl EvidenceAcquisitionError {
    pub(crate) fn with_cause(mut self, cause: AppError) -> Self {
        self.cause = Some(cause);
        self
    }

    pub(crate) fn into_app(self) -> AppError {
        let error = AppError::from(self.domain);
        match self.cause {
            Some(cause) => error.with_cause(cause),
            None => error,
        }
    }
}

impl From<keelume_engine::EvidenceErrorV1> for EvidenceAcquisitionError {
    fn from(domain: keelume_engine::EvidenceErrorV1) -> Self {
        Self {
            domain,
            cause: None,
        }
    }
}

impl From<EvidenceAcquisitionError> for AppError {
    fn from(error: EvidenceAcquisitionError) -> Self {
        error.into_app()
    }
}

impl fmt::Display for EvidenceAcquisitionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.domain.fmt(formatter)
    }
}

macro_rules! observed_owner_errors {
    ($($owner:ty),+ $(,)?) => {
        $(impl From<AppError> for OwnerMutationError<$owner> {
            fn from(error: AppError) -> Self {
                Self::Observed(error)
            }
        })+
    };
}

observed_owner_errors!(
    keelume_engine::PlanningError,
    keelume_engine::ProjectBootstrapErrorV1,
    keelume_engine::WorkPackageSpecErrorV1,
    keelume_engine::AttemptErrorV1,
    keelume_engine::FindingErrorV1,
    keelume_engine::EvidenceErrorV1,
    keelume_engine::ReleaseErrorV1,
);

impl From<AttemptAcquisitionError> for OwnerMutationError<keelume_engine::AttemptErrorV1> {
    fn from(error: AttemptAcquisitionError) -> Self {
        match error.cause {
            None => Self::Rejected(error.domain),
            Some(cause) => Self::Observed(AppError::from(error.domain).with_cause(cause)),
        }
    }
}

impl From<EvidenceAcquisitionError> for OwnerMutationError<keelume_engine::EvidenceErrorV1> {
    fn from(error: EvidenceAcquisitionError) -> Self {
        match error.cause {
            None => Self::Rejected(error.domain),
            Some(cause) => Self::Observed(AppError::from(error.domain).with_cause(cause)),
        }
    }
}

impl From<keelume_engine::PlanTransitionErrorV1> for AppError {
    fn from(error: keelume_engine::PlanTransitionErrorV1) -> Self {
        let mut result = Self::new(
            AppErrorSource::Engine,
            error.code().as_str(),
            serde_json::json!(error.object()),
            error.detail(),
        );
        if let Some(cause) = error.attempt_cause() {
            result = result
                .with_cause(Self::from(cause.clone()).with_stage("plan_transition_start_quote"));
        }
        result.original = Some(Box::new(error));
        result
    }
}
impl From<keelume_engine::CapsuleErrorV1> for AppError {
    fn from(error: keelume_engine::CapsuleErrorV1) -> Self {
        let mut result = Self::new(
            AppErrorSource::Codex,
            error.code().as_str(),
            serde_json::json!(error.object()),
            error.detail(),
        );
        result.original = Some(Box::new(error));
        result
    }
}

#[cfg(test)]
#[test]
fn diagnostic_context_preserves_source_and_location() {
    use std::error::Error;

    let error = AppError::from(keelume_store::StoreError {
        code: keelume_store::StoreErrorCode::CorruptLedger,
        path: Some("fixture/.keelume/events.jsonl".into()),
        offset: Some(42),
        detail: "invalid event digest".into(),
    })
    .with_stage("owner_reload")
    .with_operation("operation-reference")
    .with_stage("execute");
    let wire = serde_json::to_value(&error).unwrap();
    assert_eq!(wire["stage"], "execute");
    assert_eq!(wire["operation"], "operation-reference");
    assert_eq!(wire["cause"]["stage"], "owner_reload");
    assert_eq!(wire["cause"]["source"], "store");
    assert_eq!(wire["cause"]["code"], "corrupt_ledger");
    assert_eq!(wire["cause"]["object"]["offset"], 42);
    assert_eq!(
        wire["cause"]["object"]["path"],
        "fixture/.keelume/events.jsonl"
    );
    assert!(
        error
            .source()
            .unwrap()
            .source()
            .unwrap()
            .is::<keelume_store::StoreError>()
    );
    let io = AppError::io(
        "runtime_sync",
        std::path::Path::new("bundle"),
        std::io::Error::other("injected sync failure"),
    );
    assert!(io.source().unwrap().is::<std::io::Error>());
    let error = error.with_cause(io);
    let original_node = error.cause().unwrap();
    let original = original_node
        .original_source()
        .unwrap()
        .downcast_ref::<keelume_store::StoreError>()
        .unwrap();
    assert_eq!(original.code, keelume_store::StoreErrorCode::CorruptLedger);
    assert_eq!(
        original.path.as_deref(),
        Some(std::path::Path::new("fixture/.keelume/events.jsonl"))
    );
    assert_eq!(original.offset, Some(42));
    let recovery = original_node.cause().unwrap();
    assert_eq!(recovery.stage(), Some("runtime_sync"));
    assert_eq!(
        recovery
            .original_source()
            .unwrap()
            .downcast_ref::<std::io::Error>()
            .unwrap()
            .kind(),
        std::io::ErrorKind::Other
    );
    assert!(original_node.source().unwrap().is::<AppError>());
}

impl From<keelume_store::text_publication::TextPublicationError> for AppError {
    fn from(error: keelume_store::text_publication::TextPublicationError) -> Self {
        use keelume_store::text_publication::{
            TextPublicationStageV1 as Stage, TextPublicationStateV1 as State,
        };
        let observation = match (error.stage, error.state) {
            (Stage::Observe | Stage::ValidateEffect, _)
            | (Stage::CreateDirectories | Stage::CreateReservation, State::Before) => {
                WriteObservation::NotStarted
            }
            _ => WriteObservation::MayHaveWritten,
        };
        let detail = error.to_string();
        Self::new(
            AppErrorSource::Store,
            error.source.code.as_str(),
            serde_json::json!({"publication_stage":error.stage,"publication_state":error.state}),
            detail,
        )
        .with_stage("text_publication")
        .with_write_observation(observation)
        .with_cause(Self::from(error.source))
    }
}
