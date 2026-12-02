//! Pure replay and deterministic runtime diagnostics.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use keelume_model::{GenerationId, NG_PROTOCOL, Sha256Digest};
use serde::{Deserialize, Serialize};

use crate::{
    digest::sha256,
    error::{StoreError, StoreErrorCode},
    event_codec::{canonical_value, decode_stored_event, draft_preimage, stored_preimage},
    replay_candidate::{AuthorityFileKindV1, AuthorityFileStampV1, ReplayCandidate},
    store::Store,
};
use keelume_model::artifact::{ArtifactRef, PublishedArtifact};
use keelume_model::event::{EventReceipt, StoredEvent};

/// Actual Store scan/validation attempts on the calling thread. These are not
/// Engine reducer counts, physical I/O, or a claim that a failed scan completed.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct ReplayWork {
    pub cache_candidate_decodes: usize,
    pub authority_stamp_set_observations: usize,
    pub ledger_raw_hashes: usize,
    pub full_authority_scans: usize,
    /// Decodes attempted by the full-authority scanner only. Journal and
    /// history-locator decodes are outside this counter's observation scope.
    pub event_decodes: usize,
}

thread_local! {
    static PHASE_WORK: std::cell::Cell<Option<ReplayWork>> = const { std::cell::Cell::new(None) };
}

/// Opt-in and nonpersistent, like the Store transfer and artifact probes.
/// No cross-thread transfer or nested reset of the caller's observations.
pub struct ReplayCostProbe(std::marker::PhantomData<std::rc::Rc<()>>);

impl ReplayCostProbe {
    pub fn start() -> Option<Self> {
        PHASE_WORK.with(|slot| {
            if slot.get().is_some() {
                return None;
            }
            slot.set(Some(ReplayWork::default()));
            Some(Self(std::marker::PhantomData))
        })
    }

    pub fn snapshot(&self) -> ReplayWork {
        PHASE_WORK.with(|slot| slot.get().expect("probe owns this thread"))
    }
}

impl Drop for ReplayCostProbe {
    fn drop(&mut self) {
        PHASE_WORK.with(|slot| slot.set(None));
    }
}

fn record_full_authority_scan() {
    PHASE_WORK.with(|slot| {
        if let Some(mut work) = slot.get() {
            work.full_authority_scans += 1;
            slot.set(Some(work));
        }
    });
}

fn record_event_decode() {
    PHASE_WORK.with(|slot| {
        if let Some(mut work) = slot.get() {
            work.event_decodes += 1;
            slot.set(Some(work));
        }
    });
}

fn record_authority_stamp_set_observation() {
    PHASE_WORK.with(|slot| {
        if let Some(mut work) = slot.get() {
            work.authority_stamp_set_observations += 1;
            slot.set(Some(work));
        }
    });
}

fn record_cache_candidate_decode() {
    PHASE_WORK.with(|slot| {
        if let Some(mut work) = slot.get() {
            work.cache_candidate_decodes += 1;
            slot.set(Some(work));
        }
    });
}

fn record_ledger_raw_hash() {
    PHASE_WORK.with(|slot| {
        if let Some(mut work) = slot.get() {
            work.ledger_raw_hashes += 1;
            slot.set(Some(work));
        }
    });
}

/// Durable ledger facts reconstructed without consulting runtime cache state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthoritySnapshot {
    pub events: Vec<StoredEvent>,
    pub last_sequence: u64,
    pub last_digest: Option<Sha256Digest>,
    pub operations: BTreeMap<Sha256Digest, EventReceipt>,
    pub referenced_artifacts: BTreeMap<String, ArtifactRef>,
    pub orphan_artifacts: Vec<ArtifactRef>,
}

/// Store-produced declaration set after one consumption-time currentness check.
///
/// Its fields are private, it has no deserializer, and no mutation API accepts it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedReplayView {
    referenced_artifacts: BTreeMap<String, ArtifactRef>,
}

impl VerifiedReplayView {
    pub fn referenced_artifacts(&self) -> &BTreeMap<String, ArtifactRef> {
        &self.referenced_artifacts
    }
}

/// Stable runtime-only diagnostic categories and their ordering rank.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeDiagnosticCategory {
    CacheMissing,
    CacheCorrupt,
    CacheStale,
    PublishTemp,
    OrphanArtifact,
}

impl RuntimeDiagnosticCategory {
    pub const fn rank(self) -> u8 {
        match self {
            Self::CacheMissing => 1,
            Self::CacheCorrupt => 2,
            Self::CacheStale => 3,
            Self::PublishTemp => 4,
            Self::OrphanArtifact => 5,
        }
    }
}

/// Deterministically sortable, machine-stable runtime observation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RuntimeDiagnostic {
    pub category: RuntimeDiagnosticCategory,
    pub relative_path: String,
    pub stable_detail_key: String,
}

/// Pure inspection result: authority truth plus non-authoritative diagnostics.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Inspection {
    pub authority: AuthoritySnapshot,
    pub runtime_diagnostics: Vec<RuntimeDiagnostic>,
}

pub(crate) struct ReplayScan {
    pub snapshot: AuthoritySnapshot,
    pub ledger_bytes: Vec<u8>,
    pub tail: Option<TruncatedTail>,
    pub artifacts: BTreeMap<String, PublishedArtifact>,
}

pub(crate) type ReadScanSeed = Option<(ReplayScan, Option<ReplayCandidate>)>;

pub(crate) struct TruncatedTail {
    pub original_len: u64,
    pub truncate_to: u64,
    pub prefix_last_digest: Option<Sha256Digest>,
    pub suffix: Vec<u8>,
}

impl Store {
    pub(crate) fn collect_authority_file_stamps(
        &self,
    ) -> Result<Option<Vec<AuthorityFileStampV1>>, StoreError> {
        record_authority_stamp_set_observation();
        let authority = self.root.authority_path();
        let events = authority.join("events.jsonl");
        let artifacts = authority.join("artifacts");
        let mut paths = vec![events, artifacts.clone()];
        if !artifacts.is_dir() {
            return Ok(None);
        }
        if collect_stamp_paths(&artifacts, &mut paths).is_none() {
            return Ok(None);
        }
        let project = authority.join("project.md");
        if project.symlink_metadata().is_ok() {
            paths.push(project);
        }
        for namespace in ["surveys", "plans", "work_packages"] {
            let root = authority.join(namespace);
            match root.symlink_metadata() {
                Ok(_) => {
                    paths.push(root.clone());
                    if collect_stamp_paths(&root, &mut paths).is_none() {
                        return Ok(None);
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Ok(None),
            }
        }
        paths.sort_by(|left, right| {
            left.as_os_str()
                .as_encoded_bytes()
                .cmp(right.as_os_str().as_encoded_bytes())
        });
        paths.dedup();
        let mut stamps = Vec::with_capacity(paths.len());
        for path in paths {
            let metadata = match path.symlink_metadata() {
                Ok(metadata) => metadata,
                Err(_) => return Ok(None),
            };
            let file_kind = if metadata.file_type().is_file() {
                AuthorityFileKindV1::File
            } else if metadata.file_type().is_dir() {
                AuthorityFileKindV1::Directory
            } else {
                return Ok(None);
            };
            let Some(relative_path) = strict_relative_path(self.root.as_path(), &path) else {
                return Ok(None);
            };
            let Some(modified_ns) = timestamp_ns(metadata.mtime(), metadata.mtime_nsec()) else {
                return Ok(None);
            };
            let Some(changed_ns) = timestamp_ns(metadata.ctime(), metadata.ctime_nsec()) else {
                return Ok(None);
            };
            stamps.push(AuthorityFileStampV1 {
                changed_ns,
                device_id: metadata.dev(),
                file_kind,
                inode: metadata.ino(),
                length: metadata.size(),
                modified_ns,
                relative_path,
            });
        }
        stamps.sort_by(|left, right| {
            left.relative_path
                .as_bytes()
                .cmp(right.relative_path.as_bytes())
        });
        if stamps
            .windows(2)
            .any(|pair| pair[0].relative_path == pair[1].relative_path)
        {
            return Ok(None);
        }
        Ok(Some(stamps))
    }

    /// Returns declarations verified against portable authority at this call.
    pub fn verified_replay_view(&self) -> Result<VerifiedReplayView, StoreError> {
        if let Some(candidate) = &self.replay_candidate
            && self.candidate_is_current(candidate)?
        {
            return Ok(VerifiedReplayView {
                referenced_artifacts: candidate.referenced_artifacts.clone(),
            });
        }
        let snapshot = self.replay_authority()?;
        Ok(VerifiedReplayView {
            referenced_artifacts: snapshot.referenced_artifacts,
        })
    }

    pub(crate) fn read_current_cache_candidate(
        &self,
    ) -> Result<Option<ReplayCandidate>, StoreError> {
        let cache_path = self.root.authority_path().join(".runtime/index.json");
        let bytes = match self.ops.read(&self.io_scope, &cache_path) {
            Ok(bytes) => bytes,
            Err(_) if !cache_path.exists() => return Ok(None),
            Err(_) => return Ok(None),
        };
        let Some(index) = decode_cache_v3(&bytes) else {
            return Ok(None);
        };
        if index.generation_id != self.generation_id().as_str() {
            return Ok(None);
        }
        record_cache_candidate_decode();
        let Some(candidate) = index.into_candidate() else {
            return Ok(None);
        };
        self.candidate_is_current(&candidate)
            .map(|current| current.then_some(candidate))
    }

    fn candidate_is_current(&self, candidate: &ReplayCandidate) -> Result<bool, StoreError> {
        let Some(observed) = self.collect_authority_file_stamps()? else {
            return Ok(false);
        };
        Ok(candidate.generation_id == *self.generation_id()
            && observed == candidate.authority_file_stamps)
    }

    pub(crate) fn scan_authority_with_stable_candidate(
        &self,
    ) -> Result<(ReplayScan, Option<ReplayCandidate>), StoreError> {
        self.scan_with_stable_candidate(false)
    }

    pub(crate) fn scan_read_with_stable_candidate(
        &self,
    ) -> Result<(ReplayScan, Option<ReplayCandidate>), StoreError> {
        self.scan_with_stable_candidate(true)
    }

    fn scan_with_stable_candidate(
        &self,
        retain_artifacts: bool,
    ) -> Result<(ReplayScan, Option<ReplayCandidate>), StoreError> {
        let before = self.collect_authority_file_stamps()?;
        let scan = self.scan_authority_impl(retain_artifacts)?;
        if retain_artifacts {
            self.ops.fault(crate::fsops::FaultPoint::AfterReadScan)?;
        }
        let after = self.collect_authority_file_stamps()?;
        let candidate = match (before, after) {
            (Some(before), Some(after)) if before == after && scan.tail.is_none() => {
                Some(ReplayCandidate {
                    generation_id: self.generation_id().clone(),
                    authority_file_stamps: after,
                    referenced_artifacts: scan.snapshot.referenced_artifacts.clone(),
                })
            }
            _ => None,
        };
        Ok((scan, candidate))
    }

    /// Replays only portable authority bytes; runtime cache cannot affect success.
    pub fn replay_authority(&self) -> Result<AuthoritySnapshot, StoreError> {
        let scan = self.scan_authority()?;
        if scan.tail.is_some() {
            return Err(StoreError::at_path(
                StoreErrorCode::RecoveryRequired,
                self.root.authority_path().join("events.jsonl"),
                "ledger ends with a non-newline partial suffix",
            ));
        }
        Ok(scan.snapshot)
    }

    /// Performs a pure read-only replay and deterministic runtime diagnosis.
    pub fn inspect(&self) -> Result<Inspection, StoreError> {
        let scan = self.scan_authority()?;
        if scan.tail.is_some() {
            return Err(StoreError::at_path(
                StoreErrorCode::RecoveryRequired,
                self.root.authority_path().join("events.jsonl"),
                "ledger ends with a non-newline partial suffix",
            ));
        }
        let stamps = self.collect_authority_file_stamps()?;
        let expected_cache = stamps
            .as_deref()
            .map(|stamps| {
                encode_cache(
                    self.generation_id(),
                    &scan.snapshot,
                    &scan.ledger_bytes,
                    stamps,
                )
            })
            .transpose()?;
        let cache_path = self.root.authority_path().join(".runtime/index.json");
        let mut diagnostics = Vec::new();
        match self.ops.read(&self.io_scope, &cache_path) {
            Ok(bytes) => {
                let canonical = serde_json::from_slice::<serde_json::Value>(&bytes)
                    .ok()
                    .and_then(|value| keelume_model::canonicalize_json_value_v1(&value).ok())
                    .is_some_and(|canonical| canonical == bytes);
                if !canonical {
                    diagnostics.push(cache_diagnostic(
                        RuntimeDiagnosticCategory::CacheCorrupt,
                        "invalid_canonical_cache",
                    ));
                } else if expected_cache.as_deref() != Some(bytes.as_slice()) {
                    diagnostics.push(cache_diagnostic(
                        RuntimeDiagnosticCategory::CacheStale,
                        "authority_mismatch",
                    ));
                }
            }
            Err(_) if !cache_path.exists() => diagnostics.push(cache_diagnostic(
                RuntimeDiagnosticCategory::CacheMissing,
                "missing",
            )),
            Err(error) => {
                return Err(StoreError::at_path(
                    StoreErrorCode::Io,
                    cache_path,
                    error.detail,
                ));
            }
        }

        let publish = self.root.authority_path().join(".runtime/publish");
        if publish.is_dir() {
            for path in list_files(&publish)? {
                diagnostics.push(RuntimeDiagnostic {
                    category: RuntimeDiagnosticCategory::PublishTemp,
                    relative_path: self.relative_display(&path)?,
                    stable_detail_key: "uncommitted_temp".to_owned(),
                });
            }
        }
        for orphan in &scan.snapshot.orphan_artifacts {
            diagnostics.push(RuntimeDiagnostic {
                category: RuntimeDiagnosticCategory::OrphanArtifact,
                relative_path: orphan.path.clone(),
                stable_detail_key: "unreferenced_declaration".to_owned(),
            });
        }
        diagnostics.sort_by(|left, right| {
            (
                left.category.rank(),
                left.relative_path.as_bytes(),
                left.stable_detail_key.as_bytes(),
            )
                .cmp(&(
                    right.category.rank(),
                    right.relative_path.as_bytes(),
                    right.stable_detail_key.as_bytes(),
                ))
        });
        Ok(Inspection {
            authority: scan.snapshot,
            runtime_diagnostics: diagnostics,
        })
    }

    pub(crate) fn scan_authority(&self) -> Result<ReplayScan, StoreError> {
        self.scan_authority_impl(false)
    }

    fn scan_authority_impl(&self, retain_artifacts: bool) -> Result<ReplayScan, StoreError> {
        self.validate_project_binding()?;
        record_full_authority_scan();
        let events_path = self.root.authority_path().join("events.jsonl");
        let bytes = self
            .ops
            .read(&self.io_scope, &events_path)
            .map_err(|error| {
                StoreError::at_path(
                    StoreErrorCode::NotInitialized,
                    events_path.clone(),
                    error.detail,
                )
            })?;
        let truncate_to = bytes
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(0, |index| index + 1);
        let suffix = &bytes[truncate_to..];
        let prefix = &bytes[..truncate_to];
        let mut events = Vec::new();
        let mut operations = BTreeMap::new();
        let mut referenced = BTreeMap::new();
        let mut artifacts: BTreeMap<String, PublishedArtifact> = BTreeMap::new();
        let mut previous: Option<Sha256Digest> = None;
        let mut generation_id: Option<GenerationId> = Some(self.generation_id().clone());
        let mut offset = 0_u64;

        for line_with_newline in prefix.split_inclusive(|byte| *byte == b'\n') {
            let line = &line_with_newline[..line_with_newline.len() - 1];
            if line.is_empty() {
                return Err(StoreError::at_offset(
                    StoreErrorCode::CorruptLedger,
                    &events_path,
                    offset,
                    "blank ledger line",
                ));
            }
            record_event_decode();
            let event = decode_stored_event(line).map_err(|error| {
                StoreError::at_offset(
                    StoreErrorCode::CorruptLedger,
                    &events_path,
                    offset,
                    error.detail,
                )
            })?;
            if generation_id
                .as_ref()
                .is_some_and(|expected| expected != &event.generation_id)
            {
                return Err(StoreError::at_offset(
                    StoreErrorCode::CorruptLedger,
                    &events_path,
                    offset,
                    "ledger mixes governance generations",
                ));
            }
            generation_id.get_or_insert_with(|| event.generation_id.clone());
            let expected_sequence = events.len() as u64 + 1;
            if event.sequence != expected_sequence || event.previous_digest != previous {
                return Err(StoreError::at_offset(
                    StoreErrorCode::CorruptLedger,
                    &events_path,
                    offset,
                    "sequence or previous digest breaks the chain",
                ));
            }
            let derived_draft = sha256(&draft_preimage(
                &event.protocol,
                &event.generation_id,
                &event.actor,
                &event.action,
                &event.subjects,
                &event.artifacts,
                &event.payload,
            )?);
            if event.draft_digest != derived_draft {
                return Err(StoreError::at_offset(
                    StoreErrorCode::CorruptLedger,
                    &events_path,
                    offset,
                    "stored draft digest does not match event fields",
                ));
            }
            if sha256(&stored_preimage(&event)?) != event.event_digest {
                return Err(StoreError::at_offset(
                    StoreErrorCode::CorruptLedger,
                    &events_path,
                    offset,
                    "event digest does not match its canonical preimage",
                ));
            }
            if operations.contains_key(&event.operation_id) {
                return Err(StoreError::at_offset(
                    StoreErrorCode::CorruptLedger,
                    &events_path,
                    offset,
                    "operation_id is duplicated",
                ));
            }
            for reference in &event.artifacts {
                // Reuse only the complete reference. A different reference must
                // still take the original read-before-conflict diagnostic path.
                if !artifacts
                    .get(&reference.path)
                    .is_some_and(|owned| &owned.reference == reference)
                {
                    let artifact = self.read_artifact(reference).map_err(|error| {
                        StoreError::at_offset(
                            StoreErrorCode::MissingOrCorruptArtifact,
                            &events_path,
                            offset,
                            error.detail,
                        )
                    })?;
                    if retain_artifacts {
                        artifacts.insert(reference.path.clone(), artifact);
                    }
                }
                if let Some(existing) = referenced.insert(reference.path.clone(), reference.clone())
                    && existing != *reference
                {
                    return Err(StoreError::at_offset(
                        StoreErrorCode::CorruptLedger,
                        &events_path,
                        offset,
                        "one artifact path is referenced with different digests",
                    ));
                }
            }
            let receipt = EventReceipt::from(&event);
            previous = Some(event.event_digest.clone());
            operations.insert(event.operation_id.clone(), receipt);
            events.push(event);
            offset += line_with_newline.len() as u64;
        }

        let all_artifacts = self.scan_declarations(&artifacts)?;
        for reference in &all_artifacts {
            if generation_id
                .as_ref()
                .is_some_and(|expected| expected != &reference.generation_id)
            {
                return Err(StoreError::at_path(
                    StoreErrorCode::ArtifactCorrupt,
                    self.path_from_relative(&reference.path)?,
                    "declarations and ledger mix governance generations",
                ));
            }
            generation_id.get_or_insert_with(|| reference.generation_id.clone());
        }
        let referenced_paths = referenced.keys().cloned().collect::<BTreeSet<_>>();
        let orphan_artifacts = all_artifacts
            .into_iter()
            .filter(|reference| !referenced_paths.contains(&reference.path))
            .collect::<Vec<_>>();
        let snapshot = AuthoritySnapshot {
            last_sequence: events.len() as u64,
            last_digest: previous.clone(),
            events,
            operations,
            referenced_artifacts: referenced,
            orphan_artifacts,
        };
        let tail = (!suffix.is_empty()).then(|| TruncatedTail {
            original_len: bytes.len() as u64,
            truncate_to: truncate_to as u64,
            prefix_last_digest: previous,
            suffix: suffix.to_vec(),
        });
        self.validate_project_binding()?;
        Ok(ReplayScan {
            snapshot,
            ledger_bytes: bytes,
            tail,
            artifacts,
        })
    }

    pub(crate) fn scan_declarations(
        &self,
        owned: &BTreeMap<String, PublishedArtifact>,
    ) -> Result<Vec<ArtifactRef>, StoreError> {
        let authority = self.root.authority_path();
        let mut paths = Vec::new();
        let project = authority.join("project.md");
        if project.is_file() {
            paths.push(project);
        }
        for namespace in ["surveys", "plans", "work_packages"] {
            let root = authority.join(namespace);
            if root.is_dir() {
                paths.extend(
                    list_files(&root)?
                        .into_iter()
                        .filter(|path| path.extension().is_some_and(|extension| extension == "md")),
                );
            }
        }
        paths.sort_by(|left, right| {
            left.as_os_str()
                .as_encoded_bytes()
                .cmp(right.as_os_str().as_encoded_bytes())
        });
        paths
            .into_iter()
            .map(|path| {
                let relative = self.relative_display(&path)?;
                if let Some(artifact) = owned.get(&relative) {
                    return Ok(artifact.reference.clone());
                }
                self.read_artifact_at(&relative)
                    .map(|artifact| artifact.reference)
            })
            .collect()
    }

    pub(crate) fn relative_display(&self, path: &Path) -> Result<String, StoreError> {
        let relative = path
            .strip_prefix(self.root.as_path())
            .map_err(|_| StoreError::at_path(StoreErrorCode::Io, path, "path escaped StoreRoot"))?;
        Ok(relative
            .components()
            .map(|component| component.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/"))
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CacheArtifactRef {
    protocol: String,
    generation_id: String,
    path: String,
    raw_digest: String,
    content_digest: String,
    semantic_digest: String,
}

impl From<&ArtifactRef> for CacheArtifactRef {
    fn from(reference: &ArtifactRef) -> Self {
        Self {
            protocol: reference.protocol.clone(),
            generation_id: reference.generation_id.as_str().to_owned(),
            path: reference.path.clone(),
            raw_digest: reference.raw_digest.as_str().to_owned(),
            content_digest: reference.content_digest.as_str().to_owned(),
            semantic_digest: reference.semantic_digest.as_str().to_owned(),
        }
    }
}

impl CacheArtifactRef {
    fn into_artifact_ref(self) -> Option<ArtifactRef> {
        if self.protocol != NG_PROTOCOL {
            return None;
        }
        Some(ArtifactRef {
            protocol: self.protocol,
            generation_id: GenerationId::new(self.generation_id).ok()?,
            path: self.path,
            raw_digest: Sha256Digest::new(self.raw_digest).ok()?,
            content_digest: Sha256Digest::new(self.content_digest).ok()?,
            semantic_digest: Sha256Digest::new(self.semantic_digest).ok()?,
        })
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CacheIndexV3 {
    protocol: String,
    generation_id: String,
    artifact_digests: BTreeMap<String, CacheArtifactRef>,
    authority_file_stamps: Vec<AuthorityFileStampV1>,
    authority_prefix_digest: String,
    cache_version: u64,
    index_digest: String,
    last_digest: Option<String>,
    last_sequence: u64,
    ledger_len: u64,
    referenced_artifacts: BTreeMap<String, CacheArtifactRef>,
}

#[derive(Serialize)]
struct CacheIndexPreimageV3<'a> {
    protocol: &'a str,
    generation_id: &'a str,
    artifact_digests: &'a BTreeMap<String, CacheArtifactRef>,
    authority_file_stamps: &'a [AuthorityFileStampV1],
    authority_prefix_digest: &'a str,
    cache_version: u64,
    digest_kind: &'static str,
    last_digest: &'a Option<String>,
    last_sequence: u64,
    ledger_len: u64,
    referenced_artifacts: &'a BTreeMap<String, CacheArtifactRef>,
}

impl CacheIndexV3 {
    fn preimage(&self) -> Result<Vec<u8>, StoreError> {
        canonical_value(&CacheIndexPreimageV3 {
            protocol: &self.protocol,
            generation_id: &self.generation_id,
            artifact_digests: &self.artifact_digests,
            authority_file_stamps: &self.authority_file_stamps,
            authority_prefix_digest: &self.authority_prefix_digest,
            cache_version: self.cache_version,
            digest_kind: "keelume_verified_replay_index_v3",
            last_digest: &self.last_digest,
            last_sequence: self.last_sequence,
            ledger_len: self.ledger_len,
            referenced_artifacts: &self.referenced_artifacts,
        })
    }

    fn into_candidate(self) -> Option<ReplayCandidate> {
        if self.protocol != NG_PROTOCOL || !valid_stamp_set(&self.authority_file_stamps) {
            return None;
        }
        let generation_id = GenerationId::new(self.generation_id).ok()?;
        let artifact_digests = self
            .artifact_digests
            .into_iter()
            .map(|(path, reference)| Some((path, reference.into_artifact_ref()?)))
            .collect::<Option<BTreeMap<_, _>>>()?;
        let referenced_artifacts = self
            .referenced_artifacts
            .into_iter()
            .map(|(path, reference)| Some((path, reference.into_artifact_ref()?)))
            .collect::<Option<BTreeMap<_, _>>>()?;
        if artifact_digests.iter().any(|(path, reference)| {
            path != &reference.path || reference.generation_id != generation_id
        }) || referenced_artifacts.iter().any(|(path, reference)| {
            path != &reference.path || artifact_digests.get(path) != Some(reference)
        }) || artifact_digests.keys().any(|path| {
            !self.authority_file_stamps.iter().any(|stamp| {
                stamp.file_kind == AuthorityFileKindV1::File && stamp.relative_path == *path
            })
        }) {
            return None;
        }
        Sha256Digest::new(self.authority_prefix_digest).ok()?;
        self.last_digest.map(Sha256Digest::new).transpose().ok()?;
        Some(ReplayCandidate {
            generation_id,
            authority_file_stamps: self.authority_file_stamps,
            referenced_artifacts,
        })
    }
}

pub(crate) fn encode_cache(
    generation_id: &GenerationId,
    snapshot: &AuthoritySnapshot,
    ledger_bytes: &[u8],
    authority_file_stamps: &[AuthorityFileStampV1],
) -> Result<Vec<u8>, StoreError> {
    let mut artifact_digests = snapshot.referenced_artifacts.clone();
    for reference in &snapshot.orphan_artifacts {
        artifact_digests.insert(reference.path.clone(), reference.clone());
    }
    if artifact_digests.values().any(|reference| {
        reference.protocol != NG_PROTOCOL || &reference.generation_id != generation_id
    }) || snapshot
        .events
        .iter()
        .any(|event| event.protocol != NG_PROTOCOL || &event.generation_id != generation_id)
    {
        return Err(StoreError::new(
            StoreErrorCode::ReadSourceChanged,
            "cache source crosses governance generations",
        ));
    }
    let artifact_digests: BTreeMap<String, CacheArtifactRef> = artifact_digests
        .iter()
        .map(|(path, reference)| (path.clone(), CacheArtifactRef::from(reference)))
        .collect();
    let referenced_artifacts: BTreeMap<String, CacheArtifactRef> = snapshot
        .referenced_artifacts
        .iter()
        .map(|(path, reference)| (path.clone(), CacheArtifactRef::from(reference)))
        .collect();
    if !valid_stamp_set(authority_file_stamps)
        || artifact_digests.keys().any(|path| {
            !authority_file_stamps.iter().any(|stamp| {
                stamp.file_kind == AuthorityFileKindV1::File && stamp.relative_path == *path
            })
        })
    {
        return Err(StoreError::new(
            StoreErrorCode::Io,
            "authority stamp set does not cover the replayed declaration set",
        ));
    }
    record_ledger_raw_hash();
    let mut index = CacheIndexV3 {
        protocol: NG_PROTOCOL.to_owned(),
        generation_id: generation_id.as_str().to_owned(),
        artifact_digests,
        authority_file_stamps: authority_file_stamps.to_vec(),
        authority_prefix_digest: sha256(ledger_bytes).as_str().to_owned(),
        cache_version: 3,
        index_digest: String::new(),
        last_digest: snapshot
            .last_digest
            .as_ref()
            .map(|digest| digest.as_str().to_owned()),
        last_sequence: snapshot.last_sequence,
        ledger_len: ledger_bytes.len() as u64,
        referenced_artifacts,
    };
    index.index_digest = sha256(&index.preimage()?).as_str().to_owned();
    canonical_value(&index)
}

fn decode_cache_v3(bytes: &[u8]) -> Option<CacheIndexV3> {
    let value = keelume_model::canonical::parse_json_strict(bytes).ok()?;
    let canonical = keelume_model::canonicalize_json_value_v1(&value).ok()?;
    if canonical != bytes {
        return None;
    }
    let index = serde_json::from_value::<CacheIndexV3>(value).ok()?;
    if index.protocol != NG_PROTOCOL
        || GenerationId::new(index.generation_id.clone()).is_err()
        || index.cache_version != 3
        || sha256(&index.preimage().ok()?).as_str() != index.index_digest
    {
        return None;
    }
    Some(index)
}

fn valid_stamp_set(stamps: &[AuthorityFileStampV1]) -> bool {
    let mut previous: Option<&[u8]> = None;
    let mut has_events = false;
    let mut has_artifacts = false;
    for stamp in stamps {
        let path = stamp.relative_path.as_bytes();
        if previous.is_some_and(|value| value >= path)
            || !stamp.relative_path.starts_with(".keelume/")
            || stamp.relative_path.contains('\\')
            || stamp
                .relative_path
                .split('/')
                .any(|part| part.is_empty() || part == "." || part == "..")
        {
            return false;
        }
        has_events |= stamp.relative_path == ".keelume/events.jsonl"
            && stamp.file_kind == AuthorityFileKindV1::File;
        has_artifacts |= stamp.relative_path == ".keelume/artifacts"
            && stamp.file_kind == AuthorityFileKindV1::Directory;
        previous = Some(path);
    }
    has_events && has_artifacts
}

fn cache_diagnostic(category: RuntimeDiagnosticCategory, key: &str) -> RuntimeDiagnostic {
    RuntimeDiagnostic {
        category,
        relative_path: ".keelume/.runtime/index.json".to_owned(),
        stable_detail_key: key.to_owned(),
    }
}

fn timestamp_ns(seconds: i64, nanoseconds: i64) -> Option<u64> {
    if seconds < 0 || !(0..1_000_000_000).contains(&nanoseconds) {
        return None;
    }
    (seconds as u64)
        .checked_mul(1_000_000_000)?
        .checked_add(nanoseconds as u64)
}

fn strict_relative_path(root: &Path, path: &Path) -> Option<String> {
    let relative = path.strip_prefix(root).ok()?;
    let mut components = Vec::new();
    for component in relative.components() {
        let value = component.as_os_str().to_str()?;
        if value.is_empty() || value == "." || value == ".." || value.contains('\\') {
            return None;
        }
        components.push(value);
    }
    (!components.is_empty()).then(|| components.join("/"))
}

fn collect_stamp_paths(root: &Path, paths: &mut Vec<PathBuf>) -> Option<()> {
    let mut pending = vec![root.to_owned()];
    while let Some(directory) = pending.pop() {
        let mut entries = fs::read_dir(&directory)
            .ok()?
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        entries.sort_by(|left, right| {
            left.path()
                .as_os_str()
                .as_encoded_bytes()
                .cmp(right.path().as_os_str().as_encoded_bytes())
        });
        for entry in entries {
            let path = entry.path();
            let kind = entry.file_type().ok()?;
            if kind.is_symlink() || (!kind.is_file() && !kind.is_dir()) {
                return None;
            }
            paths.push(path.clone());
            if kind.is_dir() {
                pending.push(path);
            }
        }
    }
    Some(())
}

fn list_files(root: &Path) -> Result<Vec<PathBuf>, StoreError> {
    let mut files = Vec::new();
    let mut pending = vec![root.to_owned()];
    while let Some(directory) = pending.pop() {
        let entries = fs::read_dir(&directory)
            .map_err(|error| StoreError::io(&directory, error))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| StoreError::io(&directory, error))?;
        for entry in entries {
            let path = entry.path();
            let kind = entry
                .file_type()
                .map_err(|error| StoreError::io(&path, error))?;
            if kind.is_dir() {
                pending.push(path);
            } else if kind.is_file() {
                files.push(path);
            }
        }
    }
    files.sort_by(|left, right| {
        left.as_os_str()
            .as_encoded_bytes()
            .cmp(right.as_os_str().as_encoded_bytes())
    });
    Ok(files)
}

#[cfg(test)]
mod tests {
    fn initial_project() -> crate::artifact::ArtifactDraft {
        crate::artifact::ArtifactDraft {
            protocol: keelume_model::NG_PROTOCOL.to_owned(),
            generation_id: keelume_model::GenerationId::new(format!("sha256:{}", "0".repeat(64)))
                .unwrap(),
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
            payload: keelume_model::declaration::DeclarationPayload::Project(
                keelume_model::Project {
                    schema_version: keelume_model::ModelSchemaVersion::V1,
                    id: keelume_model::ProjectId::new("CPBN").unwrap(),
                    name: keelume_model::ValidatedText::new("Store fixture").unwrap(),
                },
            ),
            semantic_json: keelume_model::canonical::CanonicalJson::new(b"{}".to_vec()).unwrap(),
            markdown_body: "# Project\n".to_owned(),
        }
    }

    fn fixture_generation() -> keelume_model::GenerationId {
        keelume_model::GenerationId::new(format!("sha256:{}", "0".repeat(64))).unwrap()
    }

    use std::{
        fs::{self, OpenOptions},
        io::{BufWriter, Write},
        time::Instant,
    };

    use keelume_model::{DeclaredRef, Sha256Digest, ValidatedText};
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use tempfile::TempDir;

    use crate::{Store, StoreRoot, ledger::EventDraft};
    use keelume_model::canonical::CanonicalPayload;

    use super::{PHASE_WORK, ReplayWork as StorePhaseWorkV1};

    const SCALE_EVENTS: usize = 100_000;

    #[test]
    fn raw_cache_generation_is_explicit_and_never_repairs_on_read() {
        let temp = tempfile::tempdir().unwrap();
        let root = StoreRoot::new(temp.path().to_owned());
        let (store, lease) = Store::initialize(root.clone(), initial_project()).unwrap();
        drop(lease);
        let path = root.authority_path().join(".runtime/index.json");
        let saved = fs::read(&path).unwrap();
        let ledger = fs::read(root.authority_path().join("events.jsonl")).unwrap();
        let original: Value = serde_json::from_slice(&saved).unwrap();
        assert_eq!(original["generation_id"], fixture_generation().as_str());
        assert!(store.read_current_cache_candidate().unwrap().is_some());
        for mode in ["foreign", "missing", "old-protocol"] {
            let mut value = original.clone();
            match mode {
                "foreign" => {
                    let foreign = format!("sha256:{}", "2".repeat(64));
                    value["generation_id"] = json!(foreign);
                    for map in ["artifact_digests", "referenced_artifacts"] {
                        for reference in value[map].as_object_mut().unwrap().values_mut() {
                            reference["generation_id"] = json!(foreign);
                        }
                    }
                }
                "missing" => {
                    value.as_object_mut().unwrap().remove("generation_id");
                }
                _ => value["protocol"] = json!("keelume-old/1"),
            }
            let mut preimage = value.clone();
            preimage.as_object_mut().unwrap().remove("index_digest");
            preimage["digest_kind"] = json!("keelume_verified_replay_index_v3");
            value["index_digest"] =
                json!(super::sha256(&super::canonical_value(&preimage).unwrap()).as_str());
            let changed = super::canonical_value(&value).unwrap();
            fs::write(&path, &changed).unwrap();
            assert!(
                store.read_current_cache_candidate().unwrap().is_none(),
                "{mode}"
            );
            assert_eq!(fs::read(&path).unwrap(), changed, "no read-side repair");
            assert_eq!(
                fs::read(root.authority_path().join("events.jsonl")).unwrap(),
                ledger
            );
        }
        fs::write(&path, &saved).unwrap();
        assert!(store.read_current_cache_candidate().unwrap().is_some());
        let mut snapshot = store.replay_authority().unwrap();
        snapshot.orphan_artifacts[0].generation_id =
            keelume_model::GenerationId::new(format!("sha256:{}", "2".repeat(64))).unwrap();
        let stamps = store.collect_authority_file_stamps().unwrap().unwrap();
        assert!(
            super::encode_cache(store.generation_id(), &snapshot, &ledger, &stamps).is_err(),
            "producer refuses mixed-generation source before publication"
        );
        assert_eq!(fs::read(&path).unwrap(), saved);
    }

    #[test]
    fn store_cold_path_work_contract() {
        let fixture = scale_store();
        let root = StoreRoot::new(fixture.path().to_owned());
        let _probe = super::ReplayCostProbe::start().expect("independent observation");

        let mut open_samples = Vec::new();
        let mut replay_samples = Vec::new();
        for _ in 0..5 {
            reset_work();
            let started = Instant::now();
            let store = Store::open(root.clone()).expect("open scale Store");
            open_samples.push(started.elapsed().as_nanos());
            let open_phase = take_work();
            assert_eq!(
                open_phase,
                StorePhaseWorkV1 {
                    authority_stamp_set_observations: 2,
                    full_authority_scans: 1,
                    event_decodes: SCALE_EVENTS,
                    ..StorePhaseWorkV1::default()
                },
                "new-generation admission checks authority even with a current cache"
            );

            reset_work();
            let started = Instant::now();
            store
                .verified_replay_view()
                .expect("verify scale authority at consumption");
            replay_samples.push(started.elapsed().as_nanos());
            let consumption_phase = take_work();
            assert_eq!(
                consumption_phase,
                StorePhaseWorkV1 {
                    authority_stamp_set_observations: 1,
                    ..StorePhaseWorkV1::default()
                },
                "same-binding consumption reuses the admitted candidate"
            );
        }

        let cache = fixture.path().join(".keelume/.runtime/index.json");
        fs::remove_file(&cache).expect("remove scale cache");
        reset_work();
        let fallback = Store::open(root.clone()).expect("cache-missing full replay fallback");
        assert_eq!(
            take_work(),
            StorePhaseWorkV1 {
                authority_stamp_set_observations: 2,
                full_authority_scans: 1,
                event_decodes: SCALE_EVENTS,
                ..StorePhaseWorkV1::default()
            },
            "cache-missing open must directly traverse portable authority"
        );
        assert!(!cache.exists(), "read fallback must not rebuild the cache");

        let snapshot = fallback
            .replay_authority()
            .expect("expected snapshot for explicit rebuild");
        let mut lease = fallback.acquire_writer().expect("cache rebuild lease");
        reset_work();
        fallback
            .rebuild_cache(&mut lease, &snapshot)
            .expect("explicit cache rebuild");
        assert_eq!(
            take_work(),
            StorePhaseWorkV1 {
                authority_stamp_set_observations: 2,
                ledger_raw_hashes: 1,
                full_authority_scans: 1,
                event_decodes: SCALE_EVENTS,
                ..StorePhaseWorkV1::default()
            },
            "explicit rebuild must hash and replay portable authority once"
        );
        assert!(cache.is_file(), "explicit rebuild must publish the cache");
        eprintln!(
            "NG_STORE_PHASES={{\"events\":{SCALE_EVENTS},\"os_filesystem_page_cache_controlled\":false,\"store_open_ns\":{open_samples:?},\"consumption_ns\":{replay_samples:?}}}"
        );
    }

    fn reset_work() {
        PHASE_WORK.with(|work| work.set(Some(StorePhaseWorkV1::default())));
    }

    fn take_work() -> StorePhaseWorkV1 {
        PHASE_WORK.with(|work| work.get().expect("test started observation"))
    }

    fn scale_store() -> TempDir {
        let fixture = tempfile::tempdir().expect("scale Store root");
        let (store, mut lease) =
            Store::initialize(StoreRoot::new(fixture.path().to_owned()), initial_project())
                .expect("initialize");
        store
            .append_event(&mut lease, event(1))
            .expect("append first event");
        drop(lease);
        append_inert_events(fixture.path(), SCALE_EVENTS);

        let reopened = Store::open(StoreRoot::new(fixture.path().to_owned())).expect("strict open");
        let snapshot = reopened.replay_authority().expect("strict full replay");
        assert_eq!(snapshot.events.len(), SCALE_EVENTS);
        let mut lease = reopened.acquire_writer().expect("cache rebuild lease");
        reopened
            .rebuild_cache(&mut lease, &snapshot)
            .expect("current cache rebuild");
        drop(lease);
        fixture
    }

    fn event(operation: u64) -> EventDraft {
        EventDraft {
            protocol: keelume_model::NG_PROTOCOL.to_owned(),
            generation_id: fixture_generation(),
            operation_id: digest(operation),
            actor: actor(),
            action: ValidatedText::new("scale.noop.v1").expect("action"),
            subjects: Vec::new(),
            artifacts: Vec::new(),
            payload: CanonicalPayload::new(b"{\"index\":1,\"schema_version\":1}".to_vec())
                .expect("payload"),
        }
    }

    fn append_inert_events(root: &std::path::Path, total: usize) {
        let ledger = root.join(".keelume/events.jsonl");
        let bytes = fs::read(&ledger).expect("read ledger prefix");
        let lines = bytes
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .collect::<Vec<_>>();
        let last: Value = serde_json::from_slice(lines.last().expect("prefix event"))
            .expect("decode prefix event");
        let actor = last["actor"].clone();
        let mut previous = last["event_digest"].clone();
        let output = OpenOptions::new()
            .append(true)
            .open(&ledger)
            .expect("open ledger append");
        let mut writer = BufWriter::new(output);
        for sequence in (lines.len() + 1)..=total {
            let payload = json!({"index":sequence,"schema_version":1});
            let draft = json!({
                "action":"scale.noop.v1",
                "actor":actor,
                "artifacts":[],
                "digest_kind":"keelume_event_draft_v1",
                "protocol":keelume_model::NG_PROTOCOL,
                "generation_id":fixture_generation(),
                "payload":payload,
                "schema_version":1,
                "subjects":[]
            });
            let draft_digest = independent_root(&draft);
            let mut stored = json!({
                "schema_version":1,
                "sequence":sequence,
                "previous_digest":previous,
                "operation_id":digest(40_000_000 + sequence as u64),
                "draft_digest":draft_digest,
                "actor":actor,
                "action":"scale.noop.v1",
                "subjects":[],
                "artifacts":[],
                "payload":payload,
                "digest_kind":"keelume_stored_event_v1",
                "protocol":keelume_model::NG_PROTOCOL,
                "generation_id":fixture_generation()
            });
            let event_digest = independent_root(&stored);
            stored
                .as_object_mut()
                .expect("stored event object")
                .remove("digest_kind");
            stored["event_digest"] = json!(event_digest);
            previous = stored["event_digest"].clone();
            writer
                .write_all(
                    &keelume_model::canonicalize_json_value_v1(&stored).expect("canonical event"),
                )
                .expect("write event");
            writer.write_all(b"\n").expect("terminate event");
        }
        writer.flush().expect("flush ledger");
    }

    fn actor() -> DeclaredRef {
        DeclaredRef::new("store-scale").expect("actor")
    }

    fn digest(value: u64) -> Sha256Digest {
        Sha256Digest::new(format!("sha256:{value:064x}")).expect("digest")
    }

    fn independent_root(value: &Value) -> String {
        let bytes =
            keelume_model::canonicalize_json_value_v1(value).expect("canonical root preimage");
        format!("sha256:{:x}", Sha256::digest(bytes))
    }
}
