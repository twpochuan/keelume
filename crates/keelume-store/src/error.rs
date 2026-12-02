use std::{fmt, path::PathBuf};

use thiserror::Error;

/// Stable machine-readable failures emitted by the durable store.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum StoreErrorCode {
    NotInitialized,
    AlreadyInitializedDifferently,
    WriterBusy,
    WriterLeaseMismatch,
    InvalidCanonicalPayload,
    InvalidMarkdownBody,
    ArtifactConflict,
    ArtifactCorrupt,
    OperationConflict,
    InvalidEvent,
    CorruptLedger,
    MissingOrCorruptArtifact,
    RecoveryRequired,
    StaleRecoveryPlan,
    ReadSourceChanged,
    Io,
}

impl StoreErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotInitialized => "not_initialized",
            Self::AlreadyInitializedDifferently => "already_initialized_differently",
            Self::WriterBusy => "writer_busy",
            Self::WriterLeaseMismatch => "writer_lease_mismatch",
            Self::InvalidCanonicalPayload => "invalid_canonical_payload",
            Self::InvalidMarkdownBody => "invalid_markdown_body",
            Self::ArtifactConflict => "artifact_conflict",
            Self::ArtifactCorrupt => "artifact_corrupt",
            Self::OperationConflict => "operation_conflict",
            Self::InvalidEvent => "invalid_event",
            Self::CorruptLedger => "corrupt_ledger",
            Self::MissingOrCorruptArtifact => "missing_or_corrupt_artifact",
            Self::RecoveryRequired => "recovery_required",
            Self::StaleRecoveryPlan => "stale_recovery_plan",
            Self::ReadSourceChanged => "read_source_changed",
            Self::Io => "io",
        }
    }
}

impl fmt::Display for StoreErrorCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Stable code/path/offset plus non-stable human-readable detail.
#[derive(Debug, Error)]
#[error("{code}{location}: {detail}", location = display_location(.path.as_ref(), *.offset))]
pub struct StoreError {
    pub code: StoreErrorCode,
    pub path: Option<PathBuf>,
    pub offset: Option<u64>,
    pub detail: String,
}

impl StoreError {
    pub(crate) fn new(code: StoreErrorCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            path: None,
            offset: None,
            detail: detail.into(),
        }
    }

    pub(crate) fn at_path(
        code: StoreErrorCode,
        path: impl Into<PathBuf>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            code,
            path: Some(path.into()),
            offset: None,
            detail: detail.into(),
        }
    }

    pub(crate) fn at_offset(
        code: StoreErrorCode,
        path: impl Into<PathBuf>,
        offset: u64,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            code,
            path: Some(path.into()),
            offset: Some(offset),
            detail: detail.into(),
        }
    }

    pub(crate) fn io(path: impl Into<PathBuf>, error: std::io::Error) -> Self {
        Self::at_path(StoreErrorCode::Io, path, error.to_string())
    }
}

/// Furthest confirmed I/O boundary of this append call, not owner authorization.
/// `NotStarted` does not assert that the operation was absent in earlier calls.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AppendObservation {
    NotStarted,
    MayHaveWritten,
    DataSyncConfirmed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AppendStage {
    ValidateWriter,
    Replay,
    DraftIdentity,
    VerifyArtifacts,
    SyncArtifacts,
    EncodeEvent,
    PublishArtifact,
    BeforeAppend,
    OpenLedger,
    WriteLedger,
    SyncLedgerData,
    AfterLedgerDataSync,
    SyncAuthorityDirectory,
}

/// Append-local observation with the original Store failure intact.
#[derive(Debug, Error)]
#[error("append {stage:?} ({observation:?}): {source}")]
pub struct AppendError {
    observation: AppendObservation,
    stage: AppendStage,
    #[source]
    source: StoreError,
}

impl AppendError {
    pub(crate) fn new(
        observation: AppendObservation,
        stage: AppendStage,
        source: StoreError,
    ) -> Self {
        Self {
            observation,
            stage,
            source,
        }
    }

    pub fn observation(&self) -> AppendObservation {
        self.observation
    }
    pub fn stage(&self) -> AppendStage {
        self.stage
    }
    pub fn store_error(&self) -> &StoreError {
        &self.source
    }
    pub fn into_store_error(self) -> StoreError {
        self.source
    }
}

fn display_location(path: Option<&PathBuf>, offset: Option<u64>) -> String {
    match (path, offset) {
        (Some(path), Some(offset)) => format!(" at {} byte {offset}", path.display()),
        (Some(path), None) => format!(" at {}", path.display()),
        (None, Some(offset)) => format!(" at byte {offset}"),
        (None, None) => String::new(),
    }
}
