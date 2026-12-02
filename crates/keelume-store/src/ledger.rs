//! Hash-chained canonical JSONL ledger.

use keelume_model::canonical::CanonicalPayload;
use keelume_model::event::{EventReceipt, StoredEvent};
use keelume_model::{
    DeclaredRef, GenerationId, NG_PROTOCOL, ObjectRef, Sha256Digest, ValidatedText,
};

use crate::{
    artifact::{ArtifactDraft, PublishOutcome},
    digest::sha256,
    error::{AppendError, AppendObservation, AppendStage, StoreError, StoreErrorCode},
    event_codec::{canonical_value, draft_preimage, stored_preimage},
    history_index::HistoryKey,
    lock::WriterLease,
    read::{CurrentGenerationAppend, CurrentGenerationCandidate},
    store::Store,
};
use keelume_model::artifact::ArtifactRef;

/// Candidate event before sequence and chain fields are assigned.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EventDraft {
    pub protocol: String,
    pub generation_id: GenerationId,
    pub operation_id: Sha256Digest,
    pub actor: DeclaredRef,
    pub action: ValidatedText,
    pub subjects: Vec<ObjectRef>,
    pub artifacts: Vec<ArtifactRef>,
    pub payload: CanonicalPayload,
}

impl EventDraft {
    /// Compare observed envelopes only. Empty scaffolds do not establish
    /// generation authority; acquisition and the writer lease must do that.
    fn validate_snapshot_generation(
        &self,
        snapshot: &crate::replay::AuthoritySnapshot,
    ) -> Result<(), StoreError> {
        if snapshot
            .events
            .first()
            .is_some_and(|event| event.generation_id != self.generation_id)
            || snapshot
                .orphan_artifacts
                .iter()
                .any(|reference| reference.generation_id != self.generation_id)
        {
            return Err(StoreError::new(
                StoreErrorCode::InvalidEvent,
                "event generation differs from the observed authority",
            ));
        }
        Ok(())
    }

    pub fn draft_digest(&self) -> Result<Sha256Digest, StoreError> {
        Ok(sha256(&draft_preimage(
            &self.protocol,
            &self.generation_id,
            &self.actor,
            &self.action,
            &self.subjects,
            &self.artifacts,
            &self.payload,
        )?))
    }

    /// Encode the canonical JSONL bytes for caller-anticipated chain coordinates.
    /// This performs no I/O, acquisition, admission, publication or append. The
    /// coordinates are not checked against a ledger, and the result is not a
    /// committed event or receipt. The draft digest is always computed here.
    ///
    /// A caller cannot supply a replacement draft digest:
    /// ```compile_fail
    /// use keelume_model::Sha256Digest;
    /// use keelume_store::ledger::EventDraft;
    /// fn substituted(draft: EventDraft, digest: Sha256Digest) {
    ///     let _ = draft.canonical_bytes_preview(1, None, digest);
    /// }
    /// ```
    pub fn canonical_bytes_preview(
        self,
        anticipated_sequence: u64,
        anticipated_previous_digest: Option<Sha256Digest>,
    ) -> Result<UncommittedEventPreview, StoreError> {
        let draft_digest = self.draft_digest()?;
        let (event, bytes) = encode_event(
            self,
            draft_digest,
            anticipated_sequence,
            anticipated_previous_digest,
        )?;
        Ok(UncommittedEventPreview {
            bytes,
            anticipated_event_digest: event.event_digest,
        })
    }
}

/// In-memory encoding only; no durable event or Store capability is exposed.
/// Its private fields prevent callers from constructing a purported preview.
///
/// ```compile_fail
/// use keelume_model::Sha256Digest;
/// use keelume_store::ledger::UncommittedEventPreview;
/// fn fabricated(digest: Sha256Digest) {
///     let _ = UncommittedEventPreview {
///         bytes: Vec::new(),
///         anticipated_event_digest: digest,
///     };
/// }
/// ```
///
/// ```compile_fail
/// use keelume_model::event::StoredEvent;
/// use keelume_store::ledger::UncommittedEventPreview;
/// fn committed(preview: UncommittedEventPreview) -> StoredEvent { preview.into() }
/// ```
///
/// ```compile_fail
/// use keelume_model::event::EventReceipt;
/// use keelume_store::ledger::UncommittedEventPreview;
/// fn receipt(preview: UncommittedEventPreview) -> EventReceipt { preview.into() }
/// ```
///
/// ```compile_fail
/// use keelume_store::ledger::{AppendEventOutcome, UncommittedEventPreview};
/// fn appended(preview: UncommittedEventPreview) -> AppendEventOutcome { preview.into() }
/// ```
///
/// ```compile_fail
/// use keelume_store::{current_state::CurrentAppendOutcomeV2, ledger::UncommittedEventPreview};
/// fn appended(preview: UncommittedEventPreview) -> CurrentAppendOutcomeV2 { preview.into() }
/// ```
///
/// ```compile_fail
/// use keelume_store::{ledger::UncommittedEventPreview, lock::WriterLease};
/// fn writer(preview: UncommittedEventPreview) -> WriterLease { preview.into() }
/// ```
///
/// ```compile_fail
/// use keelume_store::{current_state::CurrentAcquisitionV2, ledger::UncommittedEventPreview};
/// fn acquired(preview: UncommittedEventPreview) -> CurrentAcquisitionV2 { preview.into() }
/// ```
#[derive(Debug)]
pub struct UncommittedEventPreview {
    bytes: Vec<u8>,
    anticipated_event_digest: Sha256Digest,
}

impl UncommittedEventPreview {
    /// Exact canonical event line, including its terminating LF.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Digest anticipated at the supplied, unobserved chain coordinates.
    pub fn anticipated_event_digest(&self) -> &Sha256Digest {
        &self.anticipated_event_digest
    }
}

/// A new append or a verified historical match, with the original event receipt.
/// Only a new append confirms this call's ledger data and authority-directory sync.
/// Neither case certifies owner receipt validation or a historical sync operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppendEventOutcome {
    receipt: EventReceipt,
    is_new: bool,
}

impl AppendEventOutcome {
    pub fn receipt(&self) -> &EventReceipt {
        &self.receipt
    }
    pub fn into_receipt(self) -> EventReceipt {
        self.receipt
    }
    pub fn is_new(&self) -> bool {
        self.is_new
    }
}

/// The canonical result is independent of the cache continuation. In
/// particular, a failed source reconciliation AFTER durable append still
/// carries the real receipt; callers must not retry it as an absent operation.
#[derive(Debug)]
#[must_use]
pub struct CurrentAppendOutcome {
    append: AppendEventOutcome,
    generation_update: Result<Option<CurrentGenerationAppend>, StoreError>,
}

impl CurrentAppendOutcome {
    pub fn append(&self) -> &AppendEventOutcome {
        &self.append
    }
    pub fn into_parts(
        self,
    ) -> (
        AppendEventOutcome,
        Result<Option<CurrentGenerationAppend>, StoreError>,
    ) {
        (self.append, self.generation_update)
    }
}

impl Store {
    /// Incremental canonical writer. The source and operation index must be a
    /// complete matching generation; cache miss/corruption is never Missing.
    /// The caller retains owner authorization and later publishes the reduced
    /// current/delta using the returned Store-sealed continuation.
    pub fn append_current_event(
        &self,
        lease: &mut WriterLease,
        previous: &CurrentGenerationCandidate,
        mut draft: EventDraft,
        artifact: Option<ArtifactDraft>,
    ) -> Result<CurrentAppendOutcome, AppendError> {
        let rejected = |stage, error| AppendError::new(AppendObservation::NotStarted, stage, error);
        self.validate_writer_lease(lease)
            .map_err(|error| rejected(AppendStage::ValidateWriter, error))?;
        self.validate_generation(&draft.protocol, &draft.generation_id)
            .map_err(|error| rejected(AppendStage::DraftIdentity, error))?;
        let mut source = self
            .current_write_source(previous)
            .map_err(|error| rejected(AppendStage::BeforeAppend, error))?;
        let artifact_ref = artifact
            .as_ref()
            .map(ArtifactDraft::reference)
            .transpose()
            .map_err(|error| rejected(AppendStage::DraftIdentity, error))?;
        if let Some(reference) = &artifact_ref
            && !draft.artifacts.contains(reference)
        {
            draft.artifacts.push(reference.clone());
        }
        let draft_digest = draft
            .draft_digest()
            .map_err(|error| rejected(AppendStage::DraftIdentity, error))?;
        let events = self
            .generation_history_events(previous, HistoryKey::Operation(&draft.operation_id), 0, 1)
            .map_err(|error| rejected(AppendStage::BeforeAppend, error))?;
        if let Some(event) = events.first() {
            if event.draft_digest != draft_digest {
                return Err(rejected(
                    AppendStage::DraftIdentity,
                    StoreError::new(
                        StoreErrorCode::OperationConflict,
                        "operation_id is already bound to a different draft digest",
                    ),
                ));
            }
            return Ok(CurrentAppendOutcome {
                append: AppendEventOutcome {
                    receipt: EventReceipt::from(event),
                    is_new: false,
                },
                generation_update: Ok(None),
            });
        }
        if let Some(artifact) = artifact {
            self.publish_artifact(lease, artifact)
                .map_err(|error| rejected(AppendStage::PublishArtifact, error))?;
            source = self
                .current_source_after_artifact(
                    &source,
                    artifact_ref.as_ref().expect("encoded artifact"),
                )
                .map_err(|error| rejected(AppendStage::VerifyArtifacts, error))?;
        }
        for reference in &draft.artifacts {
            self.read_artifact(reference)
                .map_err(|error| rejected(AppendStage::VerifyArtifacts, error))?;
            self.sync_artifact(reference)
                .map_err(|error| rejected(AppendStage::SyncArtifacts, error))?;
        }
        let sequence = previous.head().sequence().checked_add(1).ok_or_else(|| {
            rejected(
                AppendStage::EncodeEvent,
                StoreError::new(StoreErrorCode::InvalidEvent, "event sequence overflow"),
            )
        })?;
        let (event, line) = encode_event(
            draft,
            draft_digest,
            sequence,
            previous.head().event_digest().cloned(),
        )
        .map_err(|error| rejected(AppendStage::EncodeEvent, error))?;
        self.validate_writer_lease(lease)
            .map_err(|error| rejected(AppendStage::ValidateWriter, error))?;
        self.check_current_write_source(&source)
            .map_err(|error| rejected(AppendStage::BeforeAppend, error))?;
        let ledger = source
            .iter()
            .find(|row| row.relative_path == ".keelume/events.jsonl")
            .filter(|row| row.length == previous.head().byte_boundary())
            .ok_or_else(|| {
                rejected(
                    AppendStage::BeforeAppend,
                    StoreError::new(
                        StoreErrorCode::ReadSourceChanged,
                        "missing complete ledger append boundary",
                    ),
                )
            })?;
        self.ops.append_checked(
            &self.io_scope,
            &self.root.authority_path().join("events.jsonl"),
            &line,
            ledger,
        )?;
        self.ops
            .sync_dir(&self.io_scope, &self.root.authority_path())
            .map_err(|error| {
                AppendError::new(
                    AppendObservation::DataSyncConfirmed,
                    AppendStage::SyncAuthorityDirectory,
                    error,
                )
            })?;
        let append = AppendEventOutcome {
            receipt: EventReceipt::from(&event),
            is_new: true,
        };
        let generation_update = self
            .current_source_after_append(previous, &source, event, line)
            .map(Some);
        Ok(CurrentAppendOutcome {
            append,
            generation_update,
        })
    }

    /// Appends exactly one fully validated event, or returns its prior receipt.
    pub fn append_event(
        &self,
        lease: &mut WriterLease,
        draft: EventDraft,
    ) -> Result<AppendEventOutcome, AppendError> {
        self.validate_writer_lease(lease).map_err(|error| {
            AppendError::new(
                AppendObservation::NotStarted,
                AppendStage::ValidateWriter,
                error,
            )
        })?;
        self.validate_generation(&draft.protocol, &draft.generation_id)
            .map_err(|error| {
                AppendError::new(
                    AppendObservation::NotStarted,
                    AppendStage::DraftIdentity,
                    error,
                )
            })?;
        let snapshot = self.replay_authority().map_err(|error| {
            AppendError::new(AppendObservation::NotStarted, AppendStage::Replay, error)
        })?;
        draft
            .validate_snapshot_generation(&snapshot)
            .map_err(|error| {
                AppendError::new(
                    AppendObservation::NotStarted,
                    AppendStage::DraftIdentity,
                    error,
                )
            })?;
        let draft_digest = draft.draft_digest().map_err(|error| {
            AppendError::new(
                AppendObservation::NotStarted,
                AppendStage::DraftIdentity,
                error,
            )
        })?;
        if let Some(receipt) = snapshot.operations.get(&draft.operation_id) {
            if receipt.draft_digest == draft_digest {
                return Ok(AppendEventOutcome {
                    receipt: receipt.clone(),
                    is_new: false,
                });
            }
            return Err(AppendError::new(
                AppendObservation::NotStarted,
                AppendStage::DraftIdentity,
                StoreError::new(
                    StoreErrorCode::OperationConflict,
                    "operation_id is already bound to a different draft digest",
                ),
            ));
        }
        for reference in &draft.artifacts {
            self.read_artifact(reference).map_err(|error| {
                AppendError::new(
                    AppendObservation::NotStarted,
                    AppendStage::VerifyArtifacts,
                    error,
                )
            })?;
            // A prior publish may have returned after making a file visible but
            // before syncing a parent. Do not promote that visibility to a commit.
            self.sync_artifact(reference).map_err(|error| {
                AppendError::new(
                    AppendObservation::NotStarted,
                    AppendStage::SyncArtifacts,
                    error,
                )
            })?;
        }
        let (event, line) = encode_event(
            draft,
            draft_digest,
            snapshot.last_sequence + 1,
            snapshot.last_digest.clone(),
        )
        .map_err(|error| {
            AppendError::new(
                AppendObservation::NotStarted,
                AppendStage::EncodeEvent,
                error,
            )
        })?;
        let events_path = self.root.authority_path().join("events.jsonl");
        self.ops.append(&self.io_scope, &events_path, &line)?;
        self.ops
            .sync_dir(&self.io_scope, &self.root.authority_path())
            .map_err(|error| {
                AppendError::new(
                    AppendObservation::DataSyncConfirmed,
                    AppendStage::SyncAuthorityDirectory,
                    error,
                )
            })?;
        Ok(AppendEventOutcome {
            receipt: EventReceipt::from(&event),
            is_new: true,
        })
    }

    /// Publishes one artifact before appending the event that references it.
    pub fn publish_and_append(
        &self,
        lease: &mut WriterLease,
        artifact: ArtifactDraft,
        mut event: EventDraft,
    ) -> Result<(PublishOutcome, AppendEventOutcome), AppendError> {
        self.validate_writer_lease(lease).map_err(|error| {
            AppendError::new(
                AppendObservation::NotStarted,
                AppendStage::ValidateWriter,
                error,
            )
        })?;
        self.validate_generation(&event.protocol, &event.generation_id)
            .map_err(|error| {
                AppendError::new(
                    AppendObservation::NotStarted,
                    AppendStage::DraftIdentity,
                    error,
                )
            })?;
        // All proposed references must agree before even an immutable file is
        // published. This is format integrity, not bootstrap/owner authority.
        let reference = artifact.reference().map_err(|error| {
            AppendError::new(
                AppendObservation::NotStarted,
                AppendStage::DraftIdentity,
                error,
            )
        })?;
        if !event.artifacts.contains(&reference) {
            event.artifacts.push(reference);
        }
        let draft_digest = event.draft_digest().map_err(|error| {
            AppendError::new(
                AppendObservation::NotStarted,
                AppendStage::DraftIdentity,
                error,
            )
        })?;
        let snapshot = self.replay_authority().map_err(|error| {
            AppendError::new(AppendObservation::NotStarted, AppendStage::Replay, error)
        })?;
        event
            .validate_snapshot_generation(&snapshot)
            .map_err(|error| {
                AppendError::new(
                    AppendObservation::NotStarted,
                    AppendStage::DraftIdentity,
                    error,
                )
            })?;
        if snapshot
            .operations
            .get(&event.operation_id)
            .is_some_and(|receipt| receipt.draft_digest != draft_digest)
        {
            return Err(AppendError::new(
                AppendObservation::NotStarted,
                AppendStage::DraftIdentity,
                StoreError::new(
                    StoreErrorCode::OperationConflict,
                    "operation_id is already bound to a different draft digest",
                ),
            ));
        }
        let outcome = self.publish_artifact(lease, artifact).map_err(|error| {
            AppendError::new(
                AppendObservation::NotStarted,
                AppendStage::PublishArtifact,
                error,
            )
        })?;
        let receipt = self.append_event(lease, event)?;
        Ok((outcome, receipt))
    }

    /// Explicit recovery confirmation, not a new append or a domain receipt.
    /// The caller must first validate the historical request with its owner.
    /// Only the selected event's direct artifacts are synced, never all history.
    pub fn confirm_existing_event(
        &self,
        lease: &WriterLease,
        expected: &EventReceipt,
    ) -> Result<(), StoreError> {
        self.validate_writer_lease(lease)?;
        let snapshot = self.replay_authority()?;
        if snapshot.operations.get(&expected.operation_id) != Some(expected) {
            return Err(StoreError::new(
                StoreErrorCode::OperationConflict,
                "historical event does not match the expected receipt",
            ));
        }
        let event = snapshot
            .events
            .iter()
            .find(|event| event.operation_id == expected.operation_id)
            .ok_or_else(|| {
                StoreError::new(
                    StoreErrorCode::CorruptLedger,
                    "verified receipt has no canonical event",
                )
            })?;
        for reference in &event.artifacts {
            self.read_artifact(reference)?;
            self.sync_artifact(reference)?;
        }
        self.ops.sync_file(
            &self.io_scope,
            &self.root.authority_path().join("events.jsonl"),
        )?;
        self.ops
            .sync_dir(&self.io_scope, &self.root.authority_path())?;
        self.ops.sync_dir(&self.io_scope, self.root.as_path())
    }
}

pub(crate) fn encode_event(
    draft: EventDraft,
    draft_digest: Sha256Digest,
    sequence: u64,
    previous_digest: Option<Sha256Digest>,
) -> Result<(StoredEvent, Vec<u8>), StoreError> {
    let mut event = StoredEvent {
        schema_version: 1,
        protocol: draft.protocol,
        generation_id: draft.generation_id,
        sequence,
        previous_digest,
        operation_id: draft.operation_id,
        draft_digest,
        actor: draft.actor,
        action: draft.action,
        subjects: draft.subjects,
        artifacts: draft.artifacts,
        payload: draft.payload,
        event_digest: sha256(b"placeholder"),
    };
    event.event_digest = sha256(&stored_preimage(&event)?);
    let mut line = canonical_value(&event)?;
    line.push(b'\n');
    Ok((event, line))
}

#[cfg(test)]
mod tests {
    use std::{
        fs::{self, OpenOptions},
        io::Write,
        path::Path,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
    };

    use keelume_model::{ModelSchemaVersion, Project, ProjectId, Sha256Digest, ValidatedText};

    use super::*;
    use crate::{
        StoreRoot,
        artifact::ArtifactDraft,
        fsops::{FaultPoint, FileOps, NoClobber, StdFileOps},
    };
    use keelume_model::canonical::CanonicalJson;
    use keelume_model::declaration::DeclarationPayload;

    struct CutAppendOps {
        inner: StdFileOps,
        cut: Arc<AtomicUsize>,
        observed: Arc<Mutex<Vec<FaultPoint>>>,
        target: Option<FaultPoint>,
        armed: Arc<AtomicBool>,
        hit: Arc<AtomicBool>,
        sync_failure: Arc<AtomicBool>,
        sync_trace: Arc<Mutex<Vec<(&'static str, std::path::PathBuf)>>>,
    }

    impl FileOps for CutAppendOps {
        fn sync_file(&self, scope: &crate::fsops::IoScope, path: &Path) -> Result<(), StoreError> {
            self.sync_trace
                .lock()
                .unwrap()
                .push(("file", path.to_owned()));
            self.inner.sync_file(scope, path)
        }
        fn fault(&self, point: FaultPoint) -> Result<(), StoreError> {
            self.observed.lock().unwrap().push(point);
            if self.armed.load(Ordering::SeqCst)
                && self.target == Some(point)
                && !self.hit.swap(true, Ordering::SeqCst)
            {
                return Err(StoreError::new(
                    StoreErrorCode::Io,
                    "injected event-boundary interruption",
                ));
            }
            Ok(())
        }

        fn create_dir(&self, scope: &crate::fsops::IoScope, path: &Path) -> Result<(), StoreError> {
            self.inner.create_dir(scope, path)
        }

        fn sync_dir(&self, scope: &crate::fsops::IoScope, path: &Path) -> Result<(), StoreError> {
            self.sync_trace
                .lock()
                .unwrap()
                .push(("dir", path.to_owned()));
            if self.sync_failure.swap(false, Ordering::SeqCst) {
                return Err(StoreError::at_path(
                    StoreErrorCode::Io,
                    path,
                    "injected directory sync failure",
                ));
            }
            self.inner.sync_dir(scope, path)
        }

        fn read(&self, scope: &crate::fsops::IoScope, path: &Path) -> Result<Vec<u8>, StoreError> {
            self.inner.read(scope, path)
        }

        fn write_no_clobber(
            &self,
            scope: &crate::fsops::IoScope,
            publish_dir: &Path,
            final_path: &Path,
            bytes: &[u8],
            bootstrap: bool,
        ) -> Result<NoClobber, StoreError> {
            self.inner
                .write_no_clobber(scope, publish_dir, final_path, bytes, bootstrap)
        }

        fn atomic_replace(
            &self,
            scope: &crate::fsops::IoScope,
            publish_dir: &Path,
            final_path: &Path,
            bytes: &[u8],
        ) -> Result<(), StoreError> {
            self.inner
                .atomic_replace(scope, publish_dir, final_path, bytes)
        }

        fn append(
            &self,
            scope: &crate::fsops::IoScope,
            path: &Path,
            bytes: &[u8],
        ) -> Result<(), AppendError> {
            self.sync_trace
                .lock()
                .unwrap()
                .push(("append", path.to_owned()));
            self.fault(FaultPoint::BeforeEventAppend).map_err(|error| {
                AppendError::new(
                    AppendObservation::NotStarted,
                    AppendStage::BeforeAppend,
                    error,
                )
            })?;
            let cut = self.cut.load(Ordering::SeqCst);
            let mut file = scope
                .open_file(path, libc::O_WRONLY | libc::O_APPEND)
                .map_err(|error| {
                    AppendError::new(
                        AppendObservation::NotStarted,
                        AppendStage::OpenLedger,
                        error,
                    )
                })?;
            if cut == usize::MAX {
                file.write_all(bytes).map_err(|error| {
                    AppendError::new(
                        AppendObservation::MayHaveWritten,
                        AppendStage::WriteLedger,
                        StoreError::io(path, error),
                    )
                })?;
                self.fault(FaultPoint::AfterEventPartialWrite(bytes.len()))
                    .map_err(|error| {
                        AppendError::new(
                            AppendObservation::MayHaveWritten,
                            AppendStage::WriteLedger,
                            error,
                        )
                    })?;
                file.sync_data().map_err(|error| {
                    AppendError::new(
                        AppendObservation::MayHaveWritten,
                        AppendStage::SyncLedgerData,
                        StoreError::io(path, error),
                    )
                })?;
                self.fault(FaultPoint::AfterEventSync).map_err(|error| {
                    AppendError::new(
                        AppendObservation::DataSyncConfirmed,
                        AppendStage::AfterLedgerDataSync,
                        error,
                    )
                })?;
                return Ok(());
            }
            file.write_all(&bytes[..cut]).map_err(|error| {
                AppendError::new(
                    AppendObservation::MayHaveWritten,
                    AppendStage::WriteLedger,
                    StoreError::io(path, error),
                )
            })?;
            self.fault(FaultPoint::AfterEventPartialWrite(cut))
                .map_err(|error| {
                    AppendError::new(
                        AppendObservation::MayHaveWritten,
                        AppendStage::WriteLedger,
                        error,
                    )
                })?;
            Err(AppendError::new(
                AppendObservation::MayHaveWritten,
                AppendStage::WriteLedger,
                StoreError::new(StoreErrorCode::Io, "injected append interruption"),
            ))
        }

        fn truncate(
            &self,
            scope: &crate::fsops::IoScope,
            path: &Path,
            length: u64,
        ) -> Result<(), StoreError> {
            self.inner.truncate(scope, path, length)
        }
    }

    fn fixed_generation() -> GenerationId {
        GenerationId::new(format!("sha256:{}", "0".repeat(64))).unwrap()
    }

    fn fixed_draft() -> EventDraft {
        EventDraft {
            protocol: NG_PROTOCOL.to_owned(),
            generation_id: fixed_generation(),
            operation_id: Sha256Digest::new(format!("sha256:{}", "0".repeat(64))).unwrap(),
            actor: DeclaredRef::new("actor-1").unwrap(),
            action: ValidatedText::new("publish_plan").unwrap(),
            subjects: vec![],
            artifacts: vec![],
            payload: CanonicalPayload::new(br#"{"plan_id":"P1"}"#.to_vec()).unwrap(),
        }
    }

    fn fixed_artifact() -> ArtifactDraft {
        ArtifactDraft {
            protocol: NG_PROTOCOL.to_owned(),
            generation_id: fixed_generation(),
            work_package_candidate_publication: None,
            plan_candidate_publication: None,
            project_init: Some(keelume_model::artifact::ProjectInitBinding {
                operation_id: keelume_model::Sha256Digest::new(format!(
                    "sha256:{}",
                    "1".repeat(64)
                ))
                .unwrap(),
                actor_reference: keelume_model::DeclaredRef::new("fixture/author").unwrap(),
                provenance: vec![],
            }),
            payload: DeclarationPayload::Project(Project {
                schema_version: ModelSchemaVersion::V1,
                id: ProjectId::new("CPBN").unwrap(),
                name: ValidatedText::new("CPB Next").unwrap(),
            }),
            semantic_json: CanonicalJson::new(br#"{"id":"CPBN"}"#.to_vec()).unwrap(),
            markdown_body: "# Project\n".to_owned(),
        }
    }

    #[test]
    fn bound_plan_partial_tail_repair_preserves_orphan_until_original_append() {
        let temp = tempfile::tempdir().unwrap();
        let root = StoreRoot::new(temp.path().to_owned());
        let cut = Arc::new(AtomicUsize::new(usize::MAX));
        let observed = Arc::new(Mutex::new(Vec::new()));
        let (store, mut lease) = Store::initialize_with_ops(
            root.clone(),
            fixed_artifact(),
            Box::new(CutAppendOps {
                inner: StdFileOps,
                cut: cut.clone(),
                observed: observed.clone(),
                target: None,
                armed: Arc::new(AtomicBool::new(false)),
                hit: Arc::new(AtomicBool::new(false)),
                sync_failure: Arc::new(AtomicBool::new(false)),
                sync_trace: Arc::default(),
            }),
        )
        .unwrap();
        // Both events below are synthetic Store envelopes, not owner receipts.
        let mut seed = fixed_draft();
        seed.operation_id = sha256(b"synthetic prefix operation");
        seed.action = ValidatedText::new("fixture.prefix").unwrap();
        let (_, prefix) = store
            .publish_and_append(&mut lease, fixed_artifact(), seed)
            .unwrap();
        let ledger = temp.path().join(".keelume/events.jsonl");
        let prefix_bytes = fs::read(&ledger).unwrap();

        let mut bound = fixed_artifact();
        bound.project_init = None;
        bound.plan_candidate_publication =
            Some(keelume_model::artifact::PlanCandidatePublicationBindingV1 {
                operation_epoch: keelume_model::OperationEpoch::INITIAL,
                operation_id: sha256(b"synthetic interrupted Plan operation"),
                request_digest: sha256(b"opaque synthetic request observation"),
            });
        bound.payload = DeclarationPayload::Plan(keelume_model::PlanRevision {
            schema_version: ModelSchemaVersion::V1,
            id: keelume_model::PlanId::new("P1").unwrap(),
            project_id: ProjectId::new("CPBN").unwrap(),
            revision: keelume_model::Revision::new(1).unwrap(),
            state: keelume_model::DeclarationState::Draft,
            goal: ValidatedText::new("deliver").unwrap(),
            observable_success: vec![],
            non_goals: vec![],
            constraints: vec![],
            assumptions: vec![],
            unacceptable_failures: vec![],
            requirements: vec![],
            milestones: vec![],
            execution_dependencies: vec![],
            responsibility_contract: None,
            selected_frontier: vec![],
            sources: vec![],
        });
        bound.semantic_json = CanonicalJson::new(br#"{"id":"P1"}"#.to_vec()).unwrap();
        bound.markdown_body = "# Original Plan\r\n".to_owned();
        let reference = bound.reference().unwrap();
        let mut event = fixed_draft();
        event.operation_id = bound
            .plan_candidate_publication
            .as_ref()
            .unwrap()
            .operation_id
            .clone();
        event.action = ValidatedText::new("fixture.bound_plan").unwrap();
        event.payload = CanonicalPayload::new(br#"{"synthetic":true}"#.to_vec()).unwrap();
        cut.store(7, Ordering::SeqCst);
        observed.lock().unwrap().clear();
        let error = store
            .publish_and_append(&mut lease, bound.clone(), event.clone())
            .unwrap_err();
        assert_eq!(error.observation(), AppendObservation::MayHaveWritten);
        assert_eq!(error.stage(), AppendStage::WriteLedger);
        assert_eq!(error.store_error().code, StoreErrorCode::Io);
        assert!(
            observed
                .lock()
                .unwrap()
                .contains(&FaultPoint::AfterEventPartialWrite(7))
        );
        let interrupted_bytes = fs::read(&ledger).unwrap();
        assert!(interrupted_bytes.starts_with(&prefix_bytes));
        assert_eq!(interrupted_bytes.len(), prefix_bytes.len() + 7);
        let artifact_path = temp.path().join(&reference.path);
        let artifact_bytes = fs::read(&artifact_path).unwrap();
        drop(lease);
        drop(store);

        let reopened = Store::open(root).unwrap();
        assert_eq!(
            reopened.replay_authority().unwrap_err().code,
            StoreErrorCode::RecoveryRequired
        );
        let inspection = reopened.inspect_recovery().unwrap();
        assert_eq!(inspection.authority.events.len(), 1);
        assert_eq!(
            inspection.authority.orphan_artifacts,
            vec![reference.clone()]
        );
        assert!(
            !inspection
                .authority
                .operations
                .contains_key(&event.operation_id)
        );
        assert!(
            !inspection
                .authority
                .referenced_artifacts
                .contains_key(&reference.path)
        );
        let plan = inspection.tail_repair_plan.unwrap();
        assert_eq!(plan, reopened.plan_tail_repair().unwrap());
        assert_eq!(plan.truncate_to, prefix_bytes.len() as u64);
        assert_eq!(
            plan.prefix_last_digest,
            Some(prefix.receipt().event_digest.clone())
        );
        assert_eq!(fs::read(&ledger).unwrap(), interrupted_bytes);
        assert_eq!(fs::read(&artifact_path).unwrap(), artifact_bytes);
        assert_eq!(
            reopened
                .read_artifact(&reference)
                .unwrap()
                .plan_candidate_publication,
            bound.plan_candidate_publication
        );

        let mut retry_lease = reopened.acquire_writer().unwrap();
        assert_eq!(
            reopened.apply_tail_repair(&mut retry_lease, &plan).unwrap(),
            crate::recovery::TailRepairOutcome::Applied
        );
        assert_eq!(
            reopened.apply_tail_repair(&mut retry_lease, &plan).unwrap(),
            crate::recovery::TailRepairOutcome::AlreadyApplied
        );
        assert_eq!(fs::read(&ledger).unwrap(), prefix_bytes);
        assert_eq!(fs::read(&artifact_path).unwrap(), artifact_bytes);
        let repaired = reopened.replay_authority().unwrap();
        assert_eq!(repaired.events.len(), 1);
        assert_eq!(repaired.orphan_artifacts, vec![reference.clone()]);
        assert!(!repaired.operations.contains_key(&event.operation_id));
        assert!(!repaired.referenced_artifacts.contains_key(&reference.path));

        let (publication, first) = reopened
            .publish_and_append(&mut retry_lease, bound.clone(), event.clone())
            .unwrap();
        assert!(matches!(publication, PublishOutcome::AlreadyPresent(_)));
        assert!(first.is_new());
        assert_eq!(first.receipt().sequence, 2);
        let committed = fs::read(&ledger).unwrap();
        let (_, exact) = reopened
            .publish_and_append(&mut retry_lease, bound.clone(), event)
            .unwrap();
        assert!(!exact.is_new());
        assert_eq!(first.receipt(), exact.receipt());
        assert_eq!(fs::read(&ledger).unwrap(), committed);
        assert_eq!(fs::read(&artifact_path).unwrap(), artifact_bytes);
        let complete = reopened.replay_authority().unwrap();
        assert_eq!(complete.events.len(), 2);
        assert!(complete.orphan_artifacts.is_empty());
        assert_eq!(
            complete.referenced_artifacts.get(&reference.path),
            Some(&reference)
        );
        assert_eq!(
            reopened
                .read_artifact(&reference)
                .unwrap()
                .plan_candidate_publication,
            bound.plan_candidate_publication
        );
    }

    #[test]
    fn event_envelope_is_strict_and_generation_is_in_both_digest_preimages() {
        let draft = fixed_draft();
        let draft_digest = draft.draft_digest().unwrap();
        let (event, line) = encode_event(draft.clone(), draft_digest.clone(), 1, None).unwrap();
        let body = &line[..line.len() - 1];
        assert_eq!(
            crate::event_codec::decode_stored_event(body).unwrap(),
            event
        );
        let mut foreign = draft.clone();
        foreign.generation_id = GenerationId::new(sha256(b"other-generation").as_str()).unwrap();
        assert_ne!(foreign.draft_digest().unwrap(), draft_digest);
        let (foreign_event, _) =
            encode_event(foreign.clone(), foreign.draft_digest().unwrap(), 1, None).unwrap();
        assert_ne!(foreign_event.event_digest, event.event_digest);
        let value: serde_json::Value = serde_json::from_slice(body).unwrap();
        for key in ["protocol", "generation_id", "previous_digest"] {
            let mut changed = value.clone();
            changed.as_object_mut().unwrap().remove(key);
            assert!(
                crate::event_codec::decode_stored_event(
                    &keelume_model::canonicalize_json_value_v1(&changed).unwrap()
                )
                .is_err()
            );
        }
        for (key, changed) in [
            ("protocol", serde_json::json!("keelume-ng/2")),
            ("generation_id", serde_json::Value::Null),
            (
                "actor",
                serde_json::json!({"session_id":"actor-1","agent_id":null}),
            ),
            ("source", serde_json::Value::Null),
        ] {
            let mut changed_value = value.clone();
            changed_value[key] = changed;
            assert!(
                crate::event_codec::decode_stored_event(
                    &keelume_model::canonicalize_json_value_v1(&changed_value).unwrap()
                )
                .is_err()
            );
        }
        let text = std::str::from_utf8(body).unwrap();
        for (needle, replacement) in [
            ("\"protocol\":", "\"protocol\":\"keelume/1\",\"protocol\":"),
            (
                "\"plan_id\":\"P1\"",
                "\"plan_id\":\"P1\",\"plan_id\":\"P1\"",
            ),
            (
                "\"plan_id\":\"P1\"",
                "\"plan_id\":\"P1\",\"\\u0070lan_id\":\"P1\"",
            ),
        ] {
            let duplicate = text.replacen(needle, replacement, 1);
            assert_ne!(duplicate, text);
            let error = crate::event_codec::decode_stored_event(duplicate.as_bytes()).unwrap_err();
            assert_eq!(error.code, StoreErrorCode::CorruptLedger);
            assert!(error.detail.contains("duplicate JSON object key"));
        }
    }

    #[test]
    fn mismatched_event_artifact_envelope_fails_before_publication_or_sync() {
        let temp = tempfile::tempdir().unwrap();
        let trace = Arc::new(Mutex::new(Vec::new()));
        let observed = Arc::new(Mutex::new(Vec::new()));
        let (store, mut lease) = Store::initialize_with_ops(
            StoreRoot::new(temp.path().to_owned()),
            fixed_artifact(),
            Box::new(CutAppendOps {
                inner: StdFileOps,
                cut: Arc::new(AtomicUsize::new(usize::MAX)),
                observed: observed.clone(),
                target: None,
                armed: Arc::new(AtomicBool::new(false)),
                hit: Arc::new(AtomicBool::new(false)),
                sync_failure: Arc::new(AtomicBool::new(false)),
                sync_trace: trace.clone(),
            }),
        )
        .unwrap();
        trace.lock().unwrap().clear();
        observed.lock().unwrap().clear();
        let ledger = temp.path().join(".keelume/events.jsonl");
        let before = fs::read(&ledger).unwrap();
        let project_before = fs::read(temp.path().join(".keelume/project.md")).unwrap();
        let mut foreign = fixed_artifact();
        foreign.generation_id = GenerationId::new(sha256(b"foreign").as_str()).unwrap();
        let error = store
            .publish_and_append(&mut lease, foreign, fixed_draft())
            .unwrap_err();
        assert_eq!(error.observation(), AppendObservation::NotStarted);
        assert_eq!(error.store_error().code, StoreErrorCode::InvalidEvent);
        assert_eq!(
            fs::read(temp.path().join(".keelume/project.md")).unwrap(),
            project_before
        );
        assert_eq!(fs::read(&ledger).unwrap(), before);
        assert!(trace.lock().unwrap().is_empty());
        assert!(observed.lock().unwrap().is_empty());

        let reference = store
            .publish_artifact(&mut lease, fixed_artifact())
            .unwrap();
        trace.lock().unwrap().clear();
        observed.lock().unwrap().clear();
        let mut foreign = fixed_draft();
        foreign.generation_id = GenerationId::new(sha256(b"foreign").as_str()).unwrap();
        foreign.artifacts.push(reference.artifact_ref().clone());
        let error = store.append_event(&mut lease, foreign).unwrap_err();
        assert_eq!(error.observation(), AppendObservation::NotStarted);
        assert_eq!(error.store_error().code, StoreErrorCode::InvalidEvent);
        assert_eq!(fs::read(&ledger).unwrap(), before);
        assert!(trace.lock().unwrap().is_empty());
        assert!(observed.lock().unwrap().is_empty());
    }

    #[test]
    fn short_write_schedule_is_exact() {
        let draft = fixed_draft();
        let preimage = draft_preimage(
            &draft.protocol,
            &draft.generation_id,
            &draft.actor,
            &draft.action,
            &draft.subjects,
            &draft.artifacts,
            &draft.payload,
        )
        .unwrap();
        const EXPECTED: &[u8] = br#"{"action":"publish_plan","actor":"actor-1","artifacts":[],"digest_kind":"keelume_event_draft_v1","generation_id":"sha256:0000000000000000000000000000000000000000000000000000000000000000","payload":{"plan_id":"P1"},"protocol":"keelume/1","schema_version":1,"subjects":[]}"#;
        assert_eq!(preimage, EXPECTED);
        assert_eq!(
            draft.draft_digest().unwrap().as_str(),
            "sha256:35f93c974d4db36dd21749ef260988ebf131b49a924e5c9fcab0d09b5572fb77"
        );

        let mut event = StoredEvent {
            schema_version: 1,
            protocol: draft.protocol.clone(),
            generation_id: draft.generation_id.clone(),
            sequence: 1,
            previous_digest: None,
            operation_id: draft.operation_id.clone(),
            draft_digest: draft.draft_digest().unwrap(),
            actor: draft.actor.clone(),
            action: draft.action.clone(),
            subjects: vec![],
            artifacts: vec![],
            payload: draft.payload.clone(),
            event_digest: Sha256Digest::new(format!("sha256:{}", "0".repeat(64))).unwrap(),
        };
        const STORED_PREIMAGE: &[u8] = br#"{"action":"publish_plan","actor":"actor-1","artifacts":[],"digest_kind":"keelume_stored_event_v1","draft_digest":"sha256:35f93c974d4db36dd21749ef260988ebf131b49a924e5c9fcab0d09b5572fb77","generation_id":"sha256:0000000000000000000000000000000000000000000000000000000000000000","operation_id":"sha256:0000000000000000000000000000000000000000000000000000000000000000","payload":{"plan_id":"P1"},"previous_digest":null,"protocol":"keelume/1","schema_version":1,"sequence":1,"subjects":[]}"#;
        assert_eq!(stored_preimage(&event).unwrap(), STORED_PREIMAGE);
        event.event_digest = sha256(STORED_PREIMAGE);
        assert_eq!(
            event.event_digest.as_str(),
            "sha256:a1537b986c2d9103cc7598473313261672e9d44ab207ca3e474e5f5050272fa4"
        );
        let line_len = canonical_value(&event).unwrap().len() + 1;

        for cut in 1..=line_len {
            let temp = tempfile::tempdir().unwrap();
            let cut_control = Arc::new(AtomicUsize::new(0));
            let observed = Arc::new(Mutex::new(Vec::new()));
            let (store, mut lease) = Store::initialize_with_ops(
                StoreRoot::new(temp.path().to_owned()),
                fixed_artifact(),
                Box::new(CutAppendOps {
                    inner: StdFileOps,
                    cut: Arc::clone(&cut_control),
                    observed: Arc::clone(&observed),
                    target: None,
                    armed: Arc::new(AtomicBool::new(false)),
                    hit: Arc::new(AtomicBool::new(false)),
                    sync_failure: Arc::new(AtomicBool::new(false)),
                    sync_trace: Arc::default(),
                }),
            )
            .unwrap();
            observed.lock().unwrap().clear();
            cut_control.store(cut, Ordering::SeqCst);
            let error = store.append_event(&mut lease, fixed_draft()).unwrap_err();
            assert_eq!(error.store_error().code, StoreErrorCode::Io);
            assert_eq!(error.observation(), AppendObservation::MayHaveWritten);
            assert_eq!(error.stage(), AppendStage::WriteLedger);
            assert_eq!(
                *observed.lock().unwrap(),
                vec![
                    FaultPoint::BeforeEventAppend,
                    FaultPoint::AfterEventPartialWrite(cut)
                ]
            );
            if cut == line_len {
                let before = fs::read(temp.path().join(".keelume/events.jsonl")).unwrap();
                observed.lock().unwrap().clear();
                let existing = store.append_event(&mut lease, fixed_draft()).unwrap();
                assert!(!existing.is_new());
                assert_eq!(existing.receipt().sequence, 1);
                assert!(observed.lock().unwrap().is_empty());
                assert_eq!(
                    fs::read(temp.path().join(".keelume/events.jsonl")).unwrap(),
                    before
                );
            }
            drop(lease);
            drop(store);
            let reopened = Store::open(StoreRoot::new(temp.path().to_owned())).unwrap();
            if cut < line_len {
                assert_eq!(
                    reopened.replay_authority().unwrap_err().code,
                    StoreErrorCode::RecoveryRequired
                );
                let ledger = fs::read(temp.path().join(".keelume/events.jsonl")).unwrap();
                assert!(!ledger.ends_with(b"\n"));
                assert_eq!(ledger.len(), cut);
            } else {
                assert_eq!(reopened.replay_authority().unwrap().events.len(), 1);
            }
        }

        let temp = tempfile::tempdir().unwrap();
        let cut_control = Arc::new(AtomicUsize::new(usize::MAX));
        let observed = Arc::new(Mutex::new(Vec::new()));
        let (store, mut lease) = Store::initialize_with_ops(
            StoreRoot::new(temp.path().to_owned()),
            fixed_artifact(),
            Box::new(CutAppendOps {
                inner: StdFileOps,
                cut: cut_control,
                observed: Arc::clone(&observed),
                target: None,
                armed: Arc::new(AtomicBool::new(false)),
                hit: Arc::new(AtomicBool::new(false)),
                sync_failure: Arc::new(AtomicBool::new(false)),
                sync_trace: Arc::default(),
            }),
        )
        .unwrap();
        observed.lock().unwrap().clear();
        assert!(
            store
                .append_event(&mut lease, fixed_draft())
                .unwrap()
                .is_new()
        );
        assert_eq!(
            *observed.lock().unwrap(),
            vec![
                FaultPoint::BeforeEventAppend,
                FaultPoint::AfterEventPartialWrite(line_len),
                FaultPoint::AfterEventSync,
            ]
        );

        for boundary in [FaultPoint::BeforeEventAppend, FaultPoint::AfterEventSync] {
            let temp = tempfile::tempdir().unwrap();
            let root = StoreRoot::new(temp.path().to_owned());
            let observed = Arc::new(Mutex::new(Vec::new()));
            let armed = Arc::new(AtomicBool::new(false));
            let hit = Arc::new(AtomicBool::new(false));
            let (store, mut lease) = Store::initialize_with_ops(
                root.clone(),
                fixed_artifact(),
                Box::new(CutAppendOps {
                    inner: StdFileOps,
                    cut: Arc::new(AtomicUsize::new(usize::MAX)),
                    observed,
                    target: Some(boundary),
                    armed: Arc::clone(&armed),
                    hit: Arc::clone(&hit),
                    sync_failure: Arc::new(AtomicBool::new(false)),
                    sync_trace: Arc::default(),
                }),
            )
            .unwrap();

            armed.store(true, Ordering::SeqCst);
            let error = store
                .publish_and_append(&mut lease, fixed_artifact(), fixed_draft())
                .unwrap_err();
            assert_eq!(error.store_error().code, StoreErrorCode::Io);
            let (observation, stage) = match boundary {
                FaultPoint::BeforeEventAppend => {
                    (AppendObservation::NotStarted, AppendStage::BeforeAppend)
                }
                FaultPoint::AfterEventSync => (
                    AppendObservation::DataSyncConfirmed,
                    AppendStage::AfterLedgerDataSync,
                ),
                _ => unreachable!(),
            };
            assert_eq!(error.observation(), observation);
            assert_eq!(error.stage(), stage);
            assert!(hit.load(Ordering::SeqCst));
            drop(lease);
            drop(store);

            let reopened = Store::open(root).unwrap();
            let interrupted = reopened.replay_authority().unwrap();
            match boundary {
                FaultPoint::BeforeEventAppend => {
                    assert!(interrupted.events.is_empty());
                    assert_eq!(interrupted.orphan_artifacts.len(), 1);
                }
                FaultPoint::AfterEventSync => {
                    assert_eq!(interrupted.events.len(), 1);
                    assert_eq!(interrupted.operations.len(), 1);
                    assert!(interrupted.orphan_artifacts.is_empty());
                }
                _ => unreachable!(),
            }

            let mut retry_lease = reopened.acquire_writer().unwrap();
            let (_, first_receipt) = reopened
                .publish_and_append(&mut retry_lease, fixed_artifact(), fixed_draft())
                .unwrap();
            let (_, retry_receipt) = reopened
                .publish_and_append(&mut retry_lease, fixed_artifact(), fixed_draft())
                .unwrap();
            assert_eq!(retry_receipt.receipt(), first_receipt.receipt());
            assert!(!retry_receipt.is_new());
            assert_eq!(
                first_receipt.is_new(),
                boundary == FaultPoint::BeforeEventAppend
            );
            let recovered = reopened.replay_authority().unwrap();
            assert_eq!(recovered.events.len(), 1);
            assert_eq!(recovered.operations.len(), 1);
            assert_eq!(recovered.referenced_artifacts.len(), 1);
            assert!(recovered.orphan_artifacts.is_empty());
        }
    }

    #[test]
    fn direct_artifact_sync_precedes_append_and_exact_confirmation_is_bounded() {
        let temp = tempfile::tempdir().unwrap();
        let trace = Arc::new(Mutex::new(Vec::new()));
        let failure = Arc::new(AtomicBool::new(false));
        let (store, mut lease) = Store::initialize_with_ops(
            StoreRoot::new(temp.path().to_owned()),
            fixed_artifact(),
            Box::new(CutAppendOps {
                inner: StdFileOps,
                cut: Arc::new(AtomicUsize::new(usize::MAX)),
                observed: Arc::default(),
                target: None,
                armed: Arc::new(AtomicBool::new(false)),
                hit: Arc::new(AtomicBool::new(false)),
                sync_failure: failure.clone(),
                sync_trace: trace.clone(),
            }),
        )
        .unwrap();
        // One unrelated historical declaration must never be synced by the
        // following event's direct-artifact confirmation.
        store
            .publish_and_append(&mut lease, fixed_artifact(), fixed_draft())
            .unwrap();
        let survey = ArtifactDraft {
            protocol: NG_PROTOCOL.to_owned(),
            generation_id: fixed_generation(),
            work_package_candidate_publication: None,
            plan_candidate_publication: None,
            project_init: None,
            payload: DeclarationPayload::Survey(keelume_model::SurveyDraftRevision {
                schema_version: ModelSchemaVersion::V1,
                id: keelume_model::SurveyId::new("S1").unwrap(),
                project_id: ProjectId::new("CPBN").unwrap(),
                revision: keelume_model::Revision::new(1).unwrap(),
                state: keelume_model::DeclarationState::Draft,
                body: ValidatedText::new("sync witness").unwrap(),
                sources: vec![],
            }),
            semantic_json: CanonicalJson::new(br#"{"id":"S1"}"#.to_vec()).unwrap(),
            markdown_body: "# Survey\n".to_owned(),
        };
        let published = store.publish_artifact(&mut lease, survey.clone()).unwrap();
        assert!(matches!(
            store.publish_artifact(&mut lease, survey).unwrap(),
            PublishOutcome::AlreadyPresent(_)
        ));
        let mut draft = fixed_draft();
        draft.operation_id = sha256(b"direct-artifact");
        draft.artifacts.push(published.artifact_ref().clone());
        let ledger = temp.path().join(".keelume/events.jsonl");
        let before = fs::read(&ledger).unwrap();
        trace.lock().unwrap().clear();
        failure.store(true, Ordering::SeqCst);
        let error = store.append_event(&mut lease, draft.clone()).unwrap_err();
        assert_eq!(error.observation(), AppendObservation::NotStarted);
        assert_eq!(error.stage(), AppendStage::SyncArtifacts);
        assert_eq!(fs::read(&ledger).unwrap(), before);
        assert!(
            !trace
                .lock()
                .unwrap()
                .iter()
                .any(|(kind, _)| *kind == "append")
        );
        trace.lock().unwrap().clear();
        let receipt = store.append_event(&mut lease, draft.clone()).unwrap();
        let direct = vec![
            (
                "file",
                temp.path().join(".keelume/surveys/S1/revisions/1.md"),
            ),
            ("dir", temp.path().join(".keelume/surveys/S1/revisions")),
            ("dir", temp.path().join(".keelume/surveys/S1")),
            ("dir", temp.path().join(".keelume/surveys")),
            ("dir", temp.path().join(".keelume")),
            ("dir", temp.path().to_owned()),
        ];
        let mut expected = direct.clone();
        expected.extend([
            ("append", ledger.clone()),
            ("dir", temp.path().join(".keelume")),
        ]);
        assert_eq!(*trace.lock().unwrap(), expected);
        trace.lock().unwrap().clear();
        let exact = store.append_event(&mut lease, draft).unwrap();
        assert!(!exact.is_new());
        assert_eq!(exact.receipt(), receipt.receipt());
        assert!(trace.lock().unwrap().is_empty());
        let committed = fs::read(&ledger).unwrap();
        store
            .confirm_existing_event(&lease, receipt.receipt())
            .unwrap();
        let mut expected = direct;
        expected.extend([
            ("file", ledger.clone()),
            ("dir", temp.path().join(".keelume")),
            ("dir", temp.path().to_owned()),
        ]);
        assert_eq!(*trace.lock().unwrap(), expected);
        assert_eq!(fs::read(&ledger).unwrap(), committed);
    }

    #[test]
    fn directory_sync_failure_preserves_synced_append_and_original_cause() {
        let temp = tempfile::tempdir().unwrap();
        let sync_failure = Arc::new(AtomicBool::new(false));
        let observed = Arc::new(Mutex::new(Vec::new()));
        let (store, mut lease) = Store::initialize_with_ops(
            StoreRoot::new(temp.path().to_owned()),
            fixed_artifact(),
            Box::new(CutAppendOps {
                inner: StdFileOps,
                cut: Arc::new(AtomicUsize::new(usize::MAX)),
                observed: Arc::clone(&observed),
                target: None,
                armed: Arc::new(AtomicBool::new(false)),
                hit: Arc::new(AtomicBool::new(false)),
                sync_failure: Arc::clone(&sync_failure),
                sync_trace: Arc::default(),
            }),
        )
        .unwrap();
        sync_failure.store(true, Ordering::SeqCst);
        let error = store.append_event(&mut lease, fixed_draft()).unwrap_err();
        assert_eq!(error.observation(), AppendObservation::DataSyncConfirmed);
        assert_eq!(error.stage(), AppendStage::SyncAuthorityDirectory);
        assert_eq!(error.store_error().code, StoreErrorCode::Io);
        assert_eq!(
            error.store_error().path.as_deref(),
            Some(temp.path().join(".keelume").as_path())
        );
        assert_eq!(
            error.store_error().detail,
            "injected directory sync failure"
        );
        assert!(std::error::Error::source(&error).is_some());
        assert_eq!(
            error.into_store_error().detail,
            "injected directory sync failure"
        );
        observed.lock().unwrap().clear();
        // Re-arm the sync fault: Exact performs neither append nor sync.
        sync_failure.store(true, Ordering::SeqCst);
        let existing = store.append_event(&mut lease, fixed_draft()).unwrap();
        assert!(!existing.is_new());
        assert!(sync_failure.load(Ordering::SeqCst));
        assert!(observed.lock().unwrap().is_empty());
        assert_eq!(store.replay_authority().unwrap().events.len(), 1);
        // Explicit confirmation, unlike Exact lookup, really reaches sync and
        // preserves its failure. Retrying confirmation never appends an event.
        let bytes = std::fs::read(temp.path().join(".keelume/events.jsonl")).unwrap();
        let error = store
            .confirm_existing_event(&lease, existing.receipt())
            .unwrap_err();
        assert_eq!(error.code, StoreErrorCode::Io);
        assert_eq!(error.detail, "injected directory sync failure");
        assert!(!sync_failure.load(Ordering::SeqCst));
        store
            .confirm_existing_event(&lease, existing.receipt())
            .unwrap();
        for field in 0..6 {
            let mut wrong = existing.receipt().clone();
            match field {
                0 => wrong.operation_id = sha256(b"other-operation"),
                1 => wrong.sequence += 1,
                2 => wrong.draft_digest = sha256(b"other-draft"),
                3 => wrong.event_digest = sha256(b"other-event"),
                4 => wrong.protocol = "keelume-ng/2".to_owned(),
                _ => {
                    wrong.generation_id =
                        GenerationId::new(sha256(b"other-generation").as_str()).unwrap()
                }
            }
            assert_eq!(
                store
                    .confirm_existing_event(&lease, &wrong)
                    .unwrap_err()
                    .code,
                StoreErrorCode::OperationConflict
            );
        }
        assert_eq!(
            std::fs::read(temp.path().join(".keelume/events.jsonl")).unwrap(),
            bytes
        );
    }
}
