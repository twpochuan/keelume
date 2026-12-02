//! Explicit, transient owned reads. None of these facts grants write authority.

use std::{collections::BTreeMap, path::PathBuf};

use keelume_model::{
    GenerationId, Sha256Digest,
    artifact::{ArtifactRef, PublishedArtifact},
    canonical::CanonicalPayload,
};
use serde::Serialize;

use crate::{
    Store, StoreError, StoreErrorCode, StoreRoot,
    checkpoint::{
        ChainHead, CurrentCheckpointCandidate, GenerationManifest, JournalDeltaCandidate,
        JournalPosition, decode_journal,
    },
    digest::sha256,
    event_codec::{canonical_value, decode_stored_event, draft_preimage, stored_preimage},
    fsops::{FaultPoint, StdFileOps},
    history_index::{
        self, AttemptSummaryDelta, AttemptSummarySeedEntry, AttemptSummaryTip, CurrentSummaryDelta,
        CurrentSummarySeed, HistoryAnchor, HistoryKey, HistoryManifest, PlanningSummaryRows,
        SummaryCut, WorkPackageSpecSummaryRows,
    },
    identity::path_identity,
    lock::WriterLease,
    replay::{AuthoritySnapshot, ReadScanSeed},
    replay_candidate::{AuthorityFileKindV1, AuthorityFileStampV1},
};

/// Small identity of a fully checked ledger prefix, never an execution seal.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReadPrefix {
    generation_id: GenerationId,
    canonical_root: PathBuf,
    authority_device: u64,
    authority_inode: u64,
    last_sequence: u64,
    last_digest: Option<Sha256Digest>,
    byte_boundary: u64,
    bytes_digest: Sha256Digest,
}

impl ReadPrefix {
    pub fn generation_id(&self) -> &GenerationId {
        &self.generation_id
    }

    pub fn canonical_root(&self) -> &std::path::Path {
        &self.canonical_root
    }
    pub fn last_sequence(&self) -> u64 {
        self.last_sequence
    }
    pub fn last_digest(&self) -> Option<&Sha256Digest> {
        self.last_digest.as_ref()
    }
    pub fn byte_boundary(&self) -> u64 {
        self.byte_boundary
    }
    pub fn bytes_digest(&self) -> &Sha256Digest {
        &self.bytes_digest
    }

    /// Present only the chain coordinate of this already verified prefix.
    /// This is an evidence projection, not a cache hit or a freshness seal.
    pub fn indexed_coordinate(&self) -> IndexedReadPrefix {
        IndexedReadPrefix {
            generation_id: self.generation_id.clone(),
            validation: "indexed_chain",
            canonical_root: self.canonical_root.clone(),
            authority_device: self.authority_device,
            authority_inode: self.authority_inode,
            last_sequence: self.last_sequence,
            last_digest: self.last_digest.clone(),
            byte_boundary: self.byte_boundary,
        }
    }

    fn history_anchor(&self, source_inputs: &Sha256Digest) -> HistoryAnchor {
        HistoryAnchor {
            generation_id: self.generation_id.as_str().to_owned(),
            last_sequence: self.last_sequence,
            last_digest: self.last_digest.as_ref().map(|id| id.as_str().to_owned()),
            byte_boundary: self.byte_boundary,
            source_inputs_digest: source_inputs.as_str().to_owned(),
        }
    }
}

/// Store-produced prefix and locator heads, without historical event bodies.
/// This handle proves no domain approval and cannot be deserialized by callers.
#[derive(Clone, Debug)]
pub struct IndexedHistory {
    prefix: ReadPrefix,
    manifest: HistoryManifest,
    stamps: Vec<AuthorityFileStampV1>,
}

/// Chain-coordinate evidence from a checked generation or a verified Full
/// prefix projection. It carries no raw-byte fingerprint and does not identify
/// the executed read path, cache hit, freshness or mutation authority. Cache
/// publication identity is absent: rebuilding the same source does not change
/// the version. No construction from caller data or deserialization.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IndexedReadPrefix {
    generation_id: GenerationId,
    validation: &'static str,
    canonical_root: PathBuf,
    authority_device: u64,
    authority_inode: u64,
    last_sequence: u64,
    last_digest: Option<Sha256Digest>,
    byte_boundary: u64,
}

impl IndexedReadPrefix {
    pub fn generation_id(&self) -> &GenerationId {
        &self.generation_id
    }

    pub fn canonical_root(&self) -> &std::path::Path {
        &self.canonical_root
    }
    pub fn last_sequence(&self) -> u64 {
        self.last_sequence
    }
    pub fn last_digest(&self) -> Option<&Sha256Digest> {
        self.last_digest.as_ref()
    }
    pub fn byte_boundary(&self) -> u64 {
        self.byte_boundary
    }
    pub fn same_coordinate(&self, full: &ReadPrefix) -> bool {
        self.generation_id == full.generation_id
            && self.canonical_root == full.canonical_root
            && self.authority_device == full.authority_device
            && self.authority_inode == full.authority_inode
            && self.last_sequence == full.last_sequence
            && self.last_digest == full.last_digest
            && self.byte_boundary == full.byte_boundary
    }
}

/// Owned, same-generation declaration observations, including the original
/// orphan-byte validation. No events, operation map, or fake AuthoritySnapshot.
#[derive(Debug)]
pub struct GenerationDeclarations {
    basis: DeclarationReadBasis,
    artifacts: BTreeMap<String, PublishedArtifact>,
    orphan_count: usize,
}

impl GenerationDeclarations {
    pub fn prefix(&self) -> &IndexedReadPrefix {
        &self.basis.prefix
    }
    pub fn reuse_basis(&self) -> &DeclarationReadBasis {
        &self.basis
    }
    pub fn artifacts(&self) -> &BTreeMap<String, PublishedArtifact> {
        &self.artifacts
    }
    pub fn orphan_count(&self) -> usize {
        self.orphan_count
    }
    pub fn artifact(&self, reference: &ArtifactRef) -> Result<&PublishedArtifact, StoreError> {
        self.artifacts
            .get(&reference.path)
            .filter(|artifact| artifact.reference == *reference)
            .ok_or_else(|| {
                StoreError::at_path(
                    StoreErrorCode::MissingOrCorruptArtifact,
                    self.basis.prefix.canonical_root.join(&reference.path),
                    "artifact reference is not part of this acquired generation",
                )
            })
    }
}

/// Compact identity of completely read/validated declaration inputs, including
/// orphans. Retains no artifacts or metadata catalog. Only Store creates it;
/// this is not compiler validation, whole-history audit or write authority.
#[derive(Clone, Debug)]
pub struct DeclarationReadBasis {
    prefix: IndexedReadPrefix,
    membership_digest: Sha256Digest,
    metadata_digest: Sha256Digest,
}

impl DeclarationReadBasis {
    pub fn prefix(&self) -> &IndexedReadPrefix {
        &self.prefix
    }
}

/// Transient exact membership acquired during reuse qualification. Dropped
/// with the read frame; only the compact basis belongs in a finalized view.
#[derive(Debug)]
pub struct GenerationDeclarationReuse {
    basis: DeclarationReadBasis,
    references: BTreeMap<String, ArtifactRef>,
}

impl GenerationDeclarationReuse {
    pub fn reuse_basis(&self) -> &DeclarationReadBasis {
        &self.basis
    }
}

impl IndexedHistory {
    pub fn prefix(&self) -> &ReadPrefix {
        &self.prefix
    }
}

/// One source-bound cache generation. Opaque owner payloads still require
/// Engine validation; this handle never supplies approval or a write lease.
/// Only bounded journal events are retained, not the preceding ledger history.
#[derive(Debug)]
pub struct CurrentGenerationCandidate {
    checkpoint: CurrentCheckpointCandidate,
    deltas: Vec<JournalDeltaCandidate>,
    manifest: GenerationManifest,
    history: HistoryManifest,
    stamps: Vec<AuthorityFileStampV1>,
    checked_content: GenerationContentDigests,
}

/// Transient fingerprints of bytes already decoded and checked against the
/// canonical suffix. Reuse still reads/hashes those exact ranges; metadata
/// alone cannot bless changed cache bytes. Never persisted or caller supplied.
#[derive(Debug)]
struct GenerationContentDigests {
    journal: Sha256Digest,
    canonical_suffix: Sha256Digest,
}

#[cfg(test)]
thread_local! {
    static GENERATION_DECODES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl CurrentGenerationCandidate {
    pub fn checkpoint(&self) -> &CurrentCheckpointCandidate {
        &self.checkpoint
    }
    pub fn deltas(&self) -> &[JournalDeltaCandidate] {
        &self.deltas
    }
    pub fn head(&self) -> &ChainHead {
        self.manifest.journal.head()
    }
}

/// Same-generation cache rows at an explicit historical cut. Owner validation
/// is still required; callers cannot construct a handle from arbitrary rows.
#[derive(Debug)]
pub struct AttemptSummaryCandidate {
    head: ChainHead,
    as_of_sequence: u64,
    source_inputs_digest: Sha256Digest,
    tips: Vec<AttemptSummaryTip>,
}

impl AttemptSummaryCandidate {
    pub fn head(&self) -> &ChainHead {
        &self.head
    }
    pub fn as_of_sequence(&self) -> u64 {
        self.as_of_sequence
    }
    pub fn source_inputs_digest(&self) -> &Sha256Digest {
        &self.source_inputs_digest
    }
    pub fn tips(&self) -> &[AttemptSummaryTip] {
        &self.tips
    }
}

#[derive(Debug)]
pub struct PlanningSummaryCandidate {
    head: ChainHead,
    as_of_sequence: u64,
    source_inputs_digest: Sha256Digest,
    rows: PlanningSummaryRows,
}

impl PlanningSummaryCandidate {
    pub fn head(&self) -> &ChainHead {
        &self.head
    }
    pub fn as_of_sequence(&self) -> u64 {
        self.as_of_sequence
    }
    pub fn source_inputs_digest(&self) -> &Sha256Digest {
        &self.source_inputs_digest
    }
    pub fn rows(&self) -> &PlanningSummaryRows {
        &self.rows
    }
}

#[derive(Debug)]
pub struct WorkPackageSpecSummaryCandidate {
    head: ChainHead,
    as_of_sequence: u64,
    source_inputs_digest: Sha256Digest,
    rows: WorkPackageSpecSummaryRows,
}

/// All three observed owners at this generation's latest cut, obtained with
/// one bucket traversal and one pair of source checks. Missing coverage is an
/// error, never an empty owner. Engine still validates each owner's roots.
#[derive(Debug)]
pub struct CurrentSummaryCandidates {
    pub planning: PlanningSummaryCandidate,
    pub work_package_spec: WorkPackageSpecSummaryCandidate,
    pub attempt: AttemptSummaryCandidate,
}

/// Observed co-owners in one traversal. Callers separately require the owners
/// their operation needs; malformed covered data is still an error.
pub struct PublicationSummaryCandidates {
    pub planning: Option<PlanningSummaryCandidate>,
    pub work_package_spec: Option<WorkPackageSpecSummaryCandidate>,
    pub attempt: Option<AttemptSummaryCandidate>,
    pub finding: Option<FindingSummaryCandidate>,
    pub evidence: Option<EvidenceSummaryCandidate>,
    pub release: Option<ReleaseSummaryCandidate>,
}

#[derive(Debug)]
pub struct ReleaseSummaryCandidate {
    head: ChainHead,
    as_of_sequence: u64,
    source_inputs_digest: Sha256Digest,
    rows: Vec<history_index::ReleaseSummaryRow>,
}
impl ReleaseSummaryCandidate {
    pub fn rows(&self) -> &[history_index::ReleaseSummaryRow] {
        &self.rows
    }
}

#[derive(Debug)]
pub struct EvidenceSummaryCandidate {
    head: ChainHead,
    as_of_sequence: u64,
    source_inputs_digest: Sha256Digest,
    rows: Vec<history_index::EvidenceSummaryRow>,
}
impl EvidenceSummaryCandidate {
    pub fn head(&self) -> &ChainHead {
        &self.head
    }
    pub fn as_of_sequence(&self) -> u64 {
        self.as_of_sequence
    }
    pub fn source_inputs_digest(&self) -> &Sha256Digest {
        &self.source_inputs_digest
    }
    pub fn rows(&self) -> &[history_index::EvidenceSummaryRow] {
        &self.rows
    }
}

#[derive(Debug)]
pub struct FindingSummaryCandidate {
    head: ChainHead,
    as_of_sequence: u64,
    source_inputs_digest: Sha256Digest,
    tips: Vec<history_index::FindingSummaryTip>,
}

impl FindingSummaryCandidate {
    pub fn head(&self) -> &ChainHead {
        &self.head
    }
    pub fn as_of_sequence(&self) -> u64 {
        self.as_of_sequence
    }
    pub fn source_inputs_digest(&self) -> &Sha256Digest {
        &self.source_inputs_digest
    }
    pub fn tips(&self) -> &[history_index::FindingSummaryTip] {
        &self.tips
    }
}

impl WorkPackageSpecSummaryCandidate {
    pub fn head(&self) -> &ChainHead {
        &self.head
    }
    pub fn as_of_sequence(&self) -> u64 {
        self.as_of_sequence
    }
    pub fn source_inputs_digest(&self) -> &Sha256Digest {
        &self.source_inputs_digest
    }
    pub fn rows(&self) -> &WorkPackageSpecSummaryRows {
        &self.rows
    }
}

/// One Store-checked durable successor, never caller-deserializable authority.
/// The event is available for the Application's pure owner reduction before
/// publishing its current/delta payload. No complete history is retained.
#[derive(Debug)]
pub struct CurrentGenerationAppend {
    previous_manifest_digest: Sha256Digest,
    event: keelume_model::event::StoredEvent,
    line: Vec<u8>,
    stamps: Vec<AuthorityFileStampV1>,
}

impl CurrentGenerationAppend {
    pub fn event(&self) -> &keelume_model::event::StoredEvent {
        &self.event
    }
}

/// Full scratch for one acquisition. Owners must project then drop this value;
/// a finalized current view must not retain it or its historical payloads.
#[derive(Debug)]
pub struct OwnedReadAcquisition {
    prefix: ReadPrefix,
    snapshot: AuthoritySnapshot,
    artifacts: BTreeMap<String, PublishedArtifact>,
    ledger_bytes: Vec<u8>,
    stamps: Vec<AuthorityFileStampV1>,
}

/// Producer phase of an owned open failure. Consumers may preserve their
/// existing open/acquisition wrappers without another read or code guessing.
#[derive(Debug, thiserror::Error)]
pub enum ReadOpenError {
    #[error(transparent)]
    Open(StoreError),
    #[error(transparent)]
    Acquisition(StoreError),
}

impl OwnedReadAcquisition {
    pub fn prefix(&self) -> &ReadPrefix {
        &self.prefix
    }
    pub fn snapshot(&self) -> &AuthoritySnapshot {
        &self.snapshot
    }

    /// Share the already checked source; no replay, filesystem read or delivery policy.
    pub fn canonical_source(
        &self,
    ) -> Result<keelume_model::CanonicalAuthoritySourceV1, StoreError> {
        let canonical_root = self.prefix.canonical_root.to_str().ok_or_else(|| {
            StoreError::new(
                StoreErrorCode::ReadSourceChanged,
                "canonical root is not UTF-8",
            )
        })?;
        Ok(keelume_model::CanonicalAuthoritySourceV1 {
            generation_id: self.prefix.generation_id.clone(),
            canonical_root: keelume_model::OpaqueLocator::new(canonical_root).map_err(|error| {
                StoreError::new(StoreErrorCode::ReadSourceChanged, error.to_string())
            })?,
            head: keelume_model::CanonicalLedgerPrefixV1 {
                sequence: self.prefix.last_sequence,
                event_digest: self.prefix.last_digest.clone(),
                byte_length: self.prefix.byte_boundary,
                bytes_digest: self.prefix.bytes_digest.clone(),
            },
        })
    }

    /// Verify Git-observed bytes against this acquisition, not against a path name.
    /// A valid earlier prefix is a content fact; Engine decides its permitted order.
    /// Nonmembers, partial events and changed immutable bytes are never promoted.
    pub fn canonical_content(
        &self,
        path: &keelume_model::RepoRelativePath,
        bytes: &[u8],
    ) -> Option<keelume_model::CanonicalAuthorityContentV1> {
        if path.as_str() == ".keelume/events.jsonl" {
            if !self.ledger_bytes.starts_with(bytes)
                || (!bytes.is_empty() && bytes.last() != Some(&b'\n'))
            {
                return None;
            }
            let sequence = bytes.iter().filter(|byte| **byte == b'\n').count();
            let event_digest = sequence
                .checked_sub(1)
                .map(|index| self.snapshot.events[index].event_digest.clone());
            return Some(keelume_model::CanonicalAuthorityContentV1::LedgerPrefix {
                prefix: keelume_model::CanonicalLedgerPrefixV1 {
                    sequence: sequence as u64,
                    event_digest,
                    byte_length: bytes.len() as u64,
                    bytes_digest: sha256(bytes),
                },
            });
        }
        let reference = self.snapshot.referenced_artifacts.get(path.as_str())?;
        self.artifact(reference).ok()?;
        (sha256(bytes) == reference.raw_digest).then(|| {
            keelume_model::CanonicalAuthorityContentV1::ImmutableArtifact {
                raw_digest: reference.raw_digest.clone(),
            }
        })
    }

    /// Exact live membership supplied by the same checked acquisition. Callers
    /// still revalidate the read source and observe Git mode/physical boundaries.
    pub fn canonical_live_content(
        &self,
        path: &keelume_model::RepoRelativePath,
    ) -> Option<keelume_model::CanonicalAuthorityContentV1> {
        if path.as_str() == ".keelume/events.jsonl" {
            return Some(keelume_model::CanonicalAuthorityContentV1::LedgerPrefix {
                prefix: self.canonical_source().ok()?.head,
            });
        }
        let reference = self.snapshot.referenced_artifacts.get(path.as_str())?;
        self.artifact(reference).ok()?;
        Some(
            keelume_model::CanonicalAuthorityContentV1::ImmutableArtifact {
                raw_digest: reference.raw_digest.clone(),
            },
        )
    }

    /// Restrict checked durable facts to an earlier event boundary. This does
    /// not read again or manufacture a prefix from caller-provided digests.
    /// The original full acquisition stamps remain the live publication guard.
    /// Orphans are filesystem observations, not reconstructible past facts;
    /// scoped acquisitions intentionally expose none of those diagnostics.
    pub fn into_prefix_at(mut self, last_sequence: u64) -> Result<Self, StoreError> {
        let count = usize::try_from(last_sequence)
            .ok()
            .filter(|count| {
                *count <= self.snapshot.events.len() && last_sequence <= self.prefix.last_sequence
            })
            .ok_or_else(|| {
                StoreError::at_path(
                    StoreErrorCode::ReadSourceChanged,
                    self.prefix.canonical_root.join(".keelume/events.jsonl"),
                    "requested event boundary is outside the acquired prefix",
                )
            })?;
        let boundary = if count == 0 {
            0
        } else {
            self.ledger_bytes
                .iter()
                .enumerate()
                .filter(|(_, byte)| **byte == b'\n')
                .nth(count - 1)
                .map(|(index, _)| index + 1)
                .expect("checked event has a newline boundary")
        };
        self.snapshot.events.truncate(count);
        self.snapshot.last_sequence = last_sequence;
        self.snapshot.last_digest = self
            .snapshot
            .events
            .last()
            .map(|event| event.event_digest.clone());
        self.snapshot
            .operations
            .retain(|_, receipt| receipt.sequence <= last_sequence);
        self.snapshot.referenced_artifacts = self
            .snapshot
            .events
            .iter()
            .flat_map(|event| &event.artifacts)
            .map(|reference| (reference.path.clone(), reference.clone()))
            .collect();
        self.snapshot.orphan_artifacts.clear();
        self.artifacts
            .retain(|path, _| self.snapshot.referenced_artifacts.contains_key(path));
        self.ledger_bytes.truncate(boundary);
        self.prefix.last_sequence = last_sequence;
        self.prefix.last_digest = self.snapshot.last_digest.clone();
        self.prefix.byte_boundary = boundary as u64;
        self.prefix.bytes_digest = sha256(&self.ledger_bytes);
        Ok(self)
    }

    /// Only already checked, fully matching references can be consumed.
    pub fn artifact(&self, reference: &ArtifactRef) -> Result<&PublishedArtifact, StoreError> {
        self.artifacts
            .get(&reference.path)
            .filter(|artifact| artifact.reference == *reference)
            .ok_or_else(|| {
                StoreError::at_path(
                    StoreErrorCode::MissingOrCorruptArtifact,
                    self.prefix.canonical_root.join(&reference.path),
                    "artifact reference is not part of this acquired prefix",
                )
            })
    }

    /// A valid suffix may extend this frame; a rewritten prefix cannot.
    pub fn contains_prefix(&self, earlier: &ReadPrefix) -> bool {
        self.prefix.generation_id == earlier.generation_id
            && self.prefix.canonical_root == earlier.canonical_root
            && self.prefix.authority_device == earlier.authority_device
            && self.prefix.authority_inode == earlier.authority_inode
            && earlier.last_sequence <= self.prefix.last_sequence
            && usize::try_from(earlier.byte_boundary)
                .ok()
                .and_then(|boundary| self.ledger_bytes.get(..boundary))
                .is_some_and(|bytes| sha256(bytes) == earlier.bytes_digest)
            && (if earlier.last_sequence == 0 {
                earlier.last_digest.is_none()
            } else {
                usize::try_from(earlier.last_sequence - 1)
                    .ok()
                    .and_then(|index| self.snapshot.events.get(index))
                    .is_some_and(|event| Some(&event.event_digest) == earlier.last_digest.as_ref())
            })
    }

    /// Full read-only verification of a formerly indexed chain coordinate.
    /// It establishes actual event/boundary membership, not a raw SHA that the
    /// original indexed acquisition never computed.
    pub fn contains_indexed_prefix(&self, earlier: &IndexedReadPrefix) -> bool {
        self.prefix.generation_id == earlier.generation_id
            && self.prefix.canonical_root == earlier.canonical_root
            && self.prefix.authority_device == earlier.authority_device
            && self.prefix.authority_inode == earlier.authority_inode
            && earlier.last_sequence <= self.prefix.last_sequence
            && usize::try_from(earlier.byte_boundary)
                .ok()
                .and_then(|boundary| self.ledger_bytes.get(..boundary))
                .is_some_and(|bytes| {
                    if earlier.last_sequence == 0 {
                        bytes.is_empty() && earlier.last_digest.is_none()
                    } else {
                        bytes.last() == Some(&b'\n')
                            && bytes.iter().filter(|byte| **byte == b'\n').count() as u64
                                == earlier.last_sequence
                            && usize::try_from(earlier.last_sequence - 1)
                                .ok()
                                .and_then(|index| self.snapshot.events.get(index))
                                .is_some_and(|event| {
                                    Some(&event.event_digest) == earlier.last_digest.as_ref()
                                })
                    }
                })
    }
}

impl Store {
    /// Identify exact rebuildable layout slots in the caller's observed paths.
    /// This reads directory identity only, not cache contents or history. The
    /// caller must still observe no-follow physical/Git facts; only Engine may
    /// decide whether a member is excluded from an Attempt's workset.
    pub fn owned_cache_observations<'a>(
        &self,
        canonical_root: &std::path::Path,
        implementation_root: &std::path::Path,
        paths: impl IntoIterator<Item = &'a keelume_model::RepoRelativePath>,
    ) -> Result<
        BTreeMap<keelume_model::RepoRelativePath, keelume_model::OwnedDerivedCacheObservationV1>,
        StoreError,
    > {
        let check_root = || {
            self.check_read_identity()?;
            if path_identity(&canonical_root.join(".keelume")).ok() != Some(self.identity) {
                return Err(self.read_changed("cache facts use a different authority root"));
            }
            Ok(())
        };
        check_root()?;
        let mut observations = BTreeMap::new();
        for path in paths {
            let absolute = implementation_root.join(path.as_str());
            let Some(member) = absolute
                .strip_prefix(canonical_root)
                .ok()
                .and_then(|relative| relative.to_str())
                .and_then(owned_cache_member)
            else {
                continue;
            };
            let locator = keelume_model::OpaqueLocator::new(
                absolute
                    .to_str()
                    .ok_or_else(|| self.read_changed("cache locator is not UTF-8"))?
                    .to_owned(),
            )
            .map_err(|_| self.read_changed("cache locator is invalid"))?;
            observations.insert(
                path.clone(),
                keelume_model::OwnedDerivedCacheObservationV1 { member, locator },
            );
        }
        check_root()?;
        Ok(observations)
    }

    pub(crate) fn current_write_source(
        &self,
        previous: &CurrentGenerationCandidate,
    ) -> Result<Vec<AuthorityFileStampV1>, StoreError> {
        self.check_generation_source(previous)?;
        let directory = self.root.authority_path().join(".runtime/current-v1");
        if self.read_generation_file(&directory, "manifest.json")? != previous.manifest.encode()? {
            return Err(self.read_changed("current generation changed before append"));
        }
        self.revalidate_generation_content(previous)?;
        self.check_generation_source(previous)?;
        Ok(previous.stamps.clone())
    }

    pub(crate) fn check_current_write_source(
        &self,
        stamps: &[AuthorityFileStampV1],
    ) -> Result<(), StoreError> {
        self.check_read_identity()?;
        if self.collect_authority_file_stamps()?.as_deref() != Some(stamps) {
            return Err(self.read_changed("source changed before canonical append"));
        }
        Ok(())
    }

    /// G -> A: only one newly published immutable file and its missing parent
    /// directories may be added. Existing files NEVER get an allowance, even
    /// if explicitly referenced by this request. Existing directories retain
    /// identity; only a direct new child permits their metadata to change.
    pub(crate) fn current_source_after_artifact(
        &self,
        before: &[AuthorityFileStampV1],
        reference: &ArtifactRef,
    ) -> Result<Vec<AuthorityFileStampV1>, StoreError> {
        let after = self
            .collect_authority_file_stamps()?
            .ok_or_else(|| self.read_changed("artifact publication source is incomplete"))?;
        let old: BTreeMap<_, _> = before
            .iter()
            .map(|row| (row.relative_path.as_str(), row))
            .collect();
        let new: BTreeMap<_, _> = after
            .iter()
            .map(|row| (row.relative_path.as_str(), row))
            .collect();
        let path = self.path_from_relative(&reference.path)?;
        let mut additions = BTreeMap::new();
        for entry in path
            .ancestors()
            .take_while(|entry| *entry != self.root.authority_path())
        {
            let relative = entry
                .strip_prefix(self.root.as_path())
                .map_err(|_| self.read_changed("published artifact escaped the bound root"))?
                .to_str()
                .ok_or_else(|| self.read_changed("artifact path is not UTF-8"))?;
            if !old.contains_key(relative) {
                additions.insert(
                    relative.to_owned(),
                    if entry == path {
                        AuthorityFileKindV1::File
                    } else {
                        AuthorityFileKindV1::Directory
                    },
                );
            }
        }
        let changed_parents: std::collections::BTreeSet<_> = additions
            .keys()
            .filter_map(|path| path.rsplit_once('/').map(|(parent, _)| parent))
            .collect();
        for (path, row) in &old {
            let Some(actual) = new.get(path) else {
                return Err(self.read_changed("artifact publication removed an existing source"));
            };
            let parent_change = changed_parents.contains(path)
                && row.file_kind == AuthorityFileKindV1::Directory
                && actual.file_kind == row.file_kind
                && actual.device_id == row.device_id
                && actual.inode == row.inode;
            if *actual != *row && !parent_change {
                return Err(self.read_changed("artifact publication changed an unrelated source"));
            }
        }
        for (path, row) in &new {
            if !old.contains_key(path) && additions.get(*path) != Some(&row.file_kind) {
                return Err(self.read_changed("artifact publication added an unrelated source"));
            }
        }
        if additions.iter().any(|(path, kind)| {
            new.get(path.as_str())
                .is_none_or(|row| row.file_kind != *kind)
        }) {
            return Err(self.read_changed("artifact publication is missing an expected source"));
        }
        // Freeze A before checking bytes. Later append reconciliation cannot
        // reuse the artifact/ancestor allowance to bless a concurrent edit.
        self.read_artifact(reference)?;
        self.check_current_write_source(&after)?;
        Ok(after)
    }

    /// A -> B: after canonical data and directory sync, only the original
    /// ledger inode may grow by this exact event. All other rows/path sets stay
    /// byte-for-byte equal. Read the real suffix then recheck its source.
    pub(crate) fn current_source_after_append(
        &self,
        previous: &CurrentGenerationCandidate,
        before: &[AuthorityFileStampV1],
        event: keelume_model::event::StoredEvent,
        line: Vec<u8>,
    ) -> Result<CurrentGenerationAppend, StoreError> {
        self.check_read_identity()?;
        let after = self
            .collect_authority_file_stamps()?
            .ok_or_else(|| self.read_changed("appended source metadata is incomplete"))?;
        if before.len() != after.len()
            || before.iter().zip(&after).any(|(old, new)| {
                if old.relative_path != ".keelume/events.jsonl" {
                    return old != new;
                }
                new.relative_path != old.relative_path
                    || old.file_kind != AuthorityFileKindV1::File
                    || new.file_kind != old.file_kind
                    || new.device_id != old.device_id
                    || new.inode != old.inode
                    || old.length != previous.head().byte_boundary()
                    || old.length.checked_add(line.len() as u64) != Some(new.length)
            })
        {
            return Err(self.read_changed("append changed more than its checked ledger suffix"));
        }
        if previous.head().sequence().checked_add(1) != Some(event.sequence)
            || event.previous_digest.as_ref() != previous.head().event_digest()
            || self.ops.read_range(
                &self.io_scope,
                &self.root.authority_path().join("events.jsonl"),
                previous.head().byte_boundary(),
                line.len() as u64,
            )? != line
        {
            return Err(self.read_changed("durable event does not match the checked successor"));
        }
        self.check_current_write_source(&after)?;
        Ok(CurrentGenerationAppend {
            previous_manifest_digest: sha256(&previous.manifest.encode()?),
            event,
            line,
            stamps: after,
        })
    }

    /// Complete cache publication after Application has reduced this event
    /// with the pure owners. Failure never erases the caller's durable receipt.
    pub fn publish_current_append(
        &self,
        lease: &mut WriterLease,
        previous: &CurrentGenerationCandidate,
        appended: &CurrentGenerationAppend,
        delta: &CanonicalPayload,
        current: &CanonicalPayload,
    ) -> Result<CurrentGenerationCandidate, StoreError> {
        self.publish_current_append_with_attempt_summary(
            lease, previous, appended, delta, current, None,
        )
    }

    pub fn publish_current_append_with_attempt_summary(
        &self,
        lease: &mut WriterLease,
        previous: &CurrentGenerationCandidate,
        appended: &CurrentGenerationAppend,
        delta: &CanonicalPayload,
        current: &CanonicalPayload,
        summary: Option<&AttemptSummaryDelta>,
    ) -> Result<CurrentGenerationCandidate, StoreError> {
        self.publish_current_append_with_summaries(
            lease,
            previous,
            appended,
            delta,
            current,
            &CurrentSummaryDelta {
                effective_fold: None,
                work_package_spec: None,
                attempt: summary,
                planning: None,
                finding: None,
                evidence: None,
                release: None,
            },
        )
    }

    pub fn publish_current_append_with_summaries(
        &self,
        lease: &mut WriterLease,
        previous: &CurrentGenerationCandidate,
        appended: &CurrentGenerationAppend,
        delta: &CanonicalPayload,
        current: &CanonicalPayload,
        summaries: &CurrentSummaryDelta<'_>,
    ) -> Result<CurrentGenerationCandidate, StoreError> {
        self.validate_writer_lease(lease)?;
        if appended.previous_manifest_digest != sha256(&previous.manifest.encode()?) {
            return Err(self.read_changed("append belongs to a different current generation"));
        }
        self.check_current_write_source(&appended.stamps)?;
        self.persist_current_delta(
            previous,
            &appended.event,
            &appended.line,
            &appended.stamps,
            delta,
            current,
            summaries,
        )
    }

    /// Explicit full rebuild under the existing canonical writer lock. The
    /// current manifest is published only after all dependencies are durable.
    pub fn rebuild_current_generation(
        &self,
        lease: &mut WriterLease,
        acquisition: &OwnedReadAcquisition,
        producer: &Sha256Digest,
        current: &CanonicalPayload,
    ) -> Result<CurrentGenerationCandidate, StoreError> {
        self.rebuild_current_generation_with_attempt_summaries(
            lease,
            acquisition,
            producer,
            current,
            None,
        )
    }

    pub fn rebuild_current_generation_with_attempt_summaries(
        &self,
        lease: &mut WriterLease,
        acquisition: &OwnedReadAcquisition,
        producer: &Sha256Digest,
        current: &CanonicalPayload,
        summaries: Option<&[AttemptSummarySeedEntry]>,
    ) -> Result<CurrentGenerationCandidate, StoreError> {
        self.rebuild_current_generation_with_summaries(
            lease,
            acquisition,
            producer,
            current,
            &CurrentSummarySeed {
                effective_folds: None,
                work_package_spec: None,
                attempts: summaries,
                planning: None,
                findings: None,
                evidence: None,
                release: None,
            },
        )
    }

    pub fn rebuild_current_generation_with_summaries(
        &self,
        lease: &mut WriterLease,
        acquisition: &OwnedReadAcquisition,
        producer: &Sha256Digest,
        current: &CanonicalPayload,
        summaries: &CurrentSummarySeed<'_>,
    ) -> Result<CurrentGenerationCandidate, StoreError> {
        let checkpoint = self.rebuild_current_checkpoint(lease, acquisition, producer, current)?;
        let history = self.rebuild_history_with_summaries(lease, acquisition, summaries)?;
        let bytes = CurrentCheckpointCandidate::encode(
            producer,
            checkpoint.source_inputs_digest(),
            checkpoint.head(),
            current,
        )?;
        let directory = self.root.authority_path().join(".runtime/current-v1");
        self.ops.atomic_replace(
            &self.io_scope,
            &directory,
            &directory.join("delta.jsonl"),
            b"",
        )?;
        self.ops.sync_dir(&self.io_scope, &directory)?;
        let manifest = GenerationManifest {
            producer: producer.clone(),
            source_inputs_digest: checkpoint.source_inputs_digest().clone(),
            checkpoint_inputs_digest: checkpoint.source_inputs_digest().clone(),
            checkpoint_digest: sha256(&bytes),
            checkpoint_head: checkpoint.head().clone(),
            journal: JournalPosition::at_checkpoint(checkpoint.head().clone()),
            history_digest: history.manifest.encoded_digest()?,
        };
        self.publish_generation_manifest(&manifest, &acquisition.stamps)?;
        Ok(CurrentGenerationCandidate {
            checkpoint,
            deltas: vec![],
            manifest,
            history: history.manifest,
            stamps: acquisition.stamps.clone(),
            checked_content: GenerationContentDigests {
                journal: sha256(b""),
                canonical_suffix: sha256(b""),
            },
        })
    }

    /// Fresh binding and one indexed acquisition: no full replay, retry or
    /// disk repair. Application owns fallback and domain-owner restoration.
    pub fn open_current_generation(
        root: StoreRoot,
        producer: &Sha256Digest,
    ) -> Result<(Self, CurrentGenerationCandidate), ReadOpenError> {
        let store =
            Self::bind_existing(root, Box::<StdFileOps>::default()).map_err(ReadOpenError::Open)?;
        let generation = store
            .acquire_current_generation(producer)
            .map_err(ReadOpenError::Acquisition)?;
        Ok((store, generation))
    }

    pub fn acquire_current_generation(
        &self,
        producer: &Sha256Digest,
    ) -> Result<CurrentGenerationCandidate, StoreError> {
        self.check_read_identity()?;
        let stamps = self
            .collect_authority_file_stamps()?
            .ok_or_else(|| self.read_changed("current generation source metadata is incomplete"))?;
        let directory = self.root.authority_path().join(".runtime/current-v1");
        let bytes = self.read_generation_file(&directory, "manifest.json")?;
        let manifest = GenerationManifest::decode(&bytes, self.generation_id())?;
        if manifest.producer != *producer
            || manifest.source_inputs_digest != self.source_inputs_digest(&stamps)?
        {
            return Err(self.read_changed("current generation producer or source inputs differ"));
        }
        self.check_checkpoint_boundary(manifest.journal.head(), &stamps)?;
        let (checkpoint, deltas, history, checked_content) =
            self.read_generation_parts(&manifest)?;
        self.ops.fault(FaultPoint::AfterReadScan)?;
        self.check_read_identity()?;
        if self.collect_authority_file_stamps()?.as_ref() != Some(&stamps)
            || self.read_generation_file(&directory, "manifest.json")? != bytes
        {
            return Err(self.read_changed("current generation changed during acquisition"));
        }
        Ok(CurrentGenerationCandidate {
            checkpoint,
            deltas,
            manifest,
            history,
            stamps,
            checked_content,
        })
    }

    /// Cache advance from one fully checked successor, not yet the incremental
    /// canonical writer. This transitional full oracle is shared by the caller;
    /// cache publication itself never appends an event or manufactures a receipt.
    pub fn advance_current_generation(
        &self,
        lease: &mut WriterLease,
        previous: &CurrentGenerationCandidate,
        acquisition: &OwnedReadAcquisition,
        delta: &CanonicalPayload,
        current: &CanonicalPayload,
    ) -> Result<CurrentGenerationCandidate, StoreError> {
        self.advance_current_generation_with_attempt_summary(
            lease,
            previous,
            acquisition,
            delta,
            current,
            None,
        )
    }

    pub fn advance_current_generation_with_attempt_summary(
        &self,
        lease: &mut WriterLease,
        previous: &CurrentGenerationCandidate,
        acquisition: &OwnedReadAcquisition,
        delta: &CanonicalPayload,
        current: &CanonicalPayload,
        summary: Option<&AttemptSummaryDelta>,
    ) -> Result<CurrentGenerationCandidate, StoreError> {
        self.validate_writer_lease(lease)?;
        let head = previous.head();
        if !self.read_is_current(acquisition)?
            || self.source_inputs_digest(&previous.stamps)?
                != previous.manifest.source_inputs_digest
            || head.sequence().checked_add(1) != Some(acquisition.prefix.last_sequence)
            || (head.sequence() != 0
                && acquisition
                    .snapshot
                    .events
                    .get((head.sequence() - 1) as usize)
                    .is_none_or(|event| Some(&event.event_digest) != head.event_digest()))
        {
            return Err(self.read_changed("current delta does not extend the checked source"));
        }
        let event = acquisition
            .snapshot
            .events
            .last()
            .ok_or_else(|| self.read_changed("current delta has no checked event"))?;
        self.persist_current_delta(
            previous,
            event,
            &acquisition.ledger_bytes[head.byte_boundary() as usize..],
            &acquisition.stamps,
            delta,
            current,
            &CurrentSummaryDelta {
                effective_fold: None,
                work_package_spec: None,
                attempt: summary,
                planning: None,
                finding: None,
                evidence: None,
                release: None,
            },
        )
    }

    fn persist_current_delta(
        &self,
        previous: &CurrentGenerationCandidate,
        event: &keelume_model::event::StoredEvent,
        suffix: &[u8],
        stamps: &[AuthorityFileStampV1],
        delta: &CanonicalPayload,
        current: &CanonicalPayload,
        summaries: &CurrentSummaryDelta<'_>,
    ) -> Result<CurrentGenerationCandidate, StoreError> {
        if self.source_inputs_digest(&previous.stamps)? != previous.manifest.source_inputs_digest {
            return Err(self.read_changed("current generation belongs to a different bound root"));
        }
        let directory = self.root.authority_path().join(".runtime/current-v1");
        if self.read_generation_file(&directory, "manifest.json")? != previous.manifest.encode()? {
            return Err(self.read_changed("current generation changed before publication"));
        }
        self.revalidate_generation_content(previous)?;
        let encoded =
            previous
                .manifest
                .journal
                .encode_next(&previous.manifest.producer, event, delta)?;
        self.check_checkpoint_boundary(encoded.next().head(), stamps)?;
        let inputs = self.source_inputs_digest(stamps)?;
        let anchor = HistoryAnchor {
            generation_id: self.generation_id().as_str().to_owned(),
            last_sequence: event.sequence,
            last_digest: Some(event.event_digest.as_str().to_owned()),
            byte_boundary: encoded.next().head().byte_boundary(),
            source_inputs_digest: inputs.as_str().to_owned(),
        };
        let history = history_index::extend_with_summaries(
            self.ops.as_ref(),
            &self.io_scope,
            &self.root.authority_path().join(".runtime/history-v1"),
            &previous.history,
            anchor,
            std::slice::from_ref(event),
            suffix,
            summaries,
        )?;
        let mut manifest = previous.manifest.clone();
        manifest.source_inputs_digest = inputs.clone();
        manifest.history_digest = history.encoded_digest()?;
        if encoded.checkpoint_due() {
            let bytes = CurrentCheckpointCandidate::encode(
                &manifest.producer,
                &inputs,
                encoded.next().head(),
                current,
            )?;
            self.ops.atomic_replace(
                &self.io_scope,
                &directory,
                &directory.join("checkpoint.json"),
                &bytes,
            )?;
            self.ops.atomic_replace(
                &self.io_scope,
                &directory,
                &directory.join("delta.jsonl"),
                b"",
            )?;
            manifest.checkpoint_inputs_digest = inputs;
            manifest.checkpoint_digest = sha256(&bytes);
            manifest.checkpoint_head = encoded.next().head().clone();
            manifest.journal = JournalPosition::at_checkpoint(manifest.checkpoint_head.clone());
        } else {
            self.ops
                .append(
                    &self.io_scope,
                    &directory.join("delta.jsonl"),
                    encoded.bytes(),
                )
                .map_err(|error| error.into_store_error())?;
            manifest.journal = encoded.next().clone();
        }
        self.ops.sync_dir(&self.io_scope, &directory)?;
        self.publish_generation_manifest(&manifest, stamps)?;
        self.acquire_current_generation(&manifest.producer)
    }

    /// Complete referenced membership, loaded only on demand. Every canonical
    /// event contributes, regardless of its domain owner. This is not compiler
    /// validation; consumers still read and validate the actual declarations.
    pub fn generation_artifact_references(
        &self,
        generation: &CurrentGenerationCandidate,
    ) -> Result<BTreeMap<String, ArtifactRef>, StoreError> {
        self.generation_membership(generation, None, generation.head().sequence())
    }

    /// Complete membership at a checked original cut, across every event owner.
    /// First publication coordinates are rebuilt from canonical events, not
    /// inferred from declaration kind, current selection or revision numbers.
    pub fn generation_artifact_references_at(
        &self,
        generation: &CurrentGenerationCandidate,
        prefix: &IndexedReadPrefix,
    ) -> Result<BTreeMap<String, ArtifactRef>, StoreError> {
        self.ensure_generation_contains_prefix(generation, prefix)?;
        self.generation_membership(generation, None, prefix.last_sequence())
    }

    /// Exact membership lookup, not complete declaration/universe validation.
    /// Missing is certified only by the checked owning bucket and generation.
    pub fn generation_artifact_reference(
        &self,
        generation: &CurrentGenerationCandidate,
        path: &str,
    ) -> Result<Option<ArtifactRef>, StoreError> {
        self.path_from_relative(path)?;
        Ok(self
            .generation_membership(generation, Some(path), generation.head().sequence())?
            .remove(path))
    }

    fn generation_membership(
        &self,
        generation: &CurrentGenerationCandidate,
        selected_path: Option<&str>,
        as_of_sequence: u64,
    ) -> Result<BTreeMap<String, ArtifactRef>, StoreError> {
        self.check_generation_source(generation)?;
        let directory = self.root.authority_path().join(".runtime/current-v1");
        if self.read_generation_file(&directory, "manifest.json")?
            != generation.manifest.encode()?
        {
            return Err(self.read_changed("membership belongs to a different generation"));
        }
        let references = history_index::artifact_references(
            self.ops.as_ref(),
            &self.io_scope,
            &self.root.authority_path().join(".runtime/history-v1"),
            &generation.history,
            selected_path,
            as_of_sequence,
        )?;
        for path in references.keys() {
            self.path_from_relative(path)?;
        }
        self.check_generation_source(generation)?;
        if self.read_generation_file(&directory, "manifest.json")?
            != generation.manifest.encode()?
        {
            return Err(self.read_changed("current generation changed during membership read"));
        }
        Ok(references)
    }

    /// Read every referenced artifact and validate every orphan declaration
    /// before callers start semantic compilation. Preserve the full scanner's
    /// declaration rules without scanning historical ledger bodies.
    pub fn generation_declarations(
        &self,
        generation: &CurrentGenerationCandidate,
    ) -> Result<GenerationDeclarations, StoreError> {
        let references = self.generation_artifact_references(generation)?;
        self.read_declarations(generation, &references)
    }

    fn read_declarations(
        &self,
        generation: &CurrentGenerationCandidate,
        references: &BTreeMap<String, ArtifactRef>,
    ) -> Result<GenerationDeclarations, StoreError> {
        let artifacts = references
            .iter()
            .map(|(path, reference)| {
                self.read_artifact(reference)
                    .map(|artifact| (path.clone(), artifact))
            })
            .collect::<Result<BTreeMap<_, _>, _>>()?;
        let orphan_count = self
            .scan_declarations(&artifacts)?
            .into_iter()
            .filter(|reference| !references.contains_key(&reference.path))
            .count();
        self.check_generation_source(generation)?;
        Ok(GenerationDeclarations {
            basis: self.declaration_read_basis(generation, references)?,
            artifacts,
            orphan_count,
        })
    }

    /// Reuse byte validation only when the complete referenced membership and
    /// all non-ledger authority metadata are unchanged. The exact events path
    /// alone is excluded; directories, orphans, and non-Markdown files remain.
    /// This follows the existing local source-binding threat model, not defense
    /// against simultaneous malicious history/cache/metadata forgery.
    pub fn reuse_generation_declarations(
        &self,
        generation: &CurrentGenerationCandidate,
        previous: &DeclarationReadBasis,
    ) -> Result<Option<GenerationDeclarationReuse>, StoreError> {
        let references = self.generation_artifact_references(generation)?;
        let next = self.declaration_read_basis(generation, &references)?;
        self.check_generation_source(generation)?;
        Ok((previous.prefix.generation_id == next.prefix.generation_id
            && previous.prefix.canonical_root == next.prefix.canonical_root
            && previous.prefix.authority_device == next.prefix.authority_device
            && previous.prefix.authority_inode == next.prefix.authority_inode
            && previous.membership_digest == next.membership_digest
            && previous.metadata_digest == next.metadata_digest)
            .then_some(GenerationDeclarationReuse {
                basis: next,
                references,
            }))
    }

    /// Move previously validated declarations to a checked successor cut.
    /// Only Store can replace their basis: continuity, complete membership and
    /// non-ledger metadata must all agree. Changed inputs use the ordinary
    /// complete reader, including orphan validation; no domain proof is reused.
    pub fn refresh_generation_declarations(
        &self,
        generation: &CurrentGenerationCandidate,
        previous: GenerationDeclarations,
    ) -> Result<GenerationDeclarations, StoreError> {
        self.ensure_generation_contains_prefix(generation, previous.prefix())?;
        match self.reuse_generation_declarations(generation, previous.reuse_basis())? {
            Some(reuse) => Ok(GenerationDeclarations {
                basis: reuse.basis,
                artifacts: previous.artifacts,
                orphan_count: previous.orphan_count,
            }),
            None => self.generation_declarations(generation),
        }
    }

    fn declaration_read_basis(
        &self,
        generation: &CurrentGenerationCandidate,
        references: &BTreeMap<String, ArtifactRef>,
    ) -> Result<DeclarationReadBasis, StoreError> {
        let head = generation.head();
        let stamps: Vec<_> = generation
            .stamps
            .iter()
            .filter(|stamp| stamp.relative_path != ".keelume/events.jsonl")
            .collect();
        Ok(DeclarationReadBasis {
            prefix: IndexedReadPrefix {
                generation_id: self.generation_id().clone(),
                validation: "indexed_chain",
                canonical_root: self.root.as_path().to_owned(),
                authority_device: self.identity.st_dev,
                authority_inode: self.identity.st_ino,
                last_sequence: head.sequence(),
                last_digest: head.event_digest().cloned(),
                byte_boundary: head.byte_boundary(),
            },
            membership_digest: sha256(&canonical_value(references)?),
            metadata_digest: sha256(&canonical_value(&stamps)?),
        })
    }

    /// Read one exact member from the same generation, not merely a matching
    /// Plan ID/revision. Used when a current compilation reuses its catalog.
    pub fn read_generation_artifact(
        &self,
        generation: &CurrentGenerationCandidate,
        reuse: &GenerationDeclarationReuse,
        reference: &ArtifactRef,
    ) -> Result<PublishedArtifact, StoreError> {
        self.check_declaration_reuse(generation, reuse)?;
        if reuse.references.get(&reference.path) != Some(reference) {
            return Err(StoreError::at_path(
                StoreErrorCode::MissingOrCorruptArtifact,
                self.root.as_path().join(&reference.path),
                "artifact reference is not part of this acquired generation",
            ));
        }
        let artifact = self.read_artifact(reference)?;
        self.check_generation_source(generation)?;
        Ok(artifact)
    }

    /// Selection drift needs the complete catalog, but not a second lookup of
    /// cache membership already acquired and checked by this same read frame.
    pub fn load_reused_declarations(
        &self,
        generation: &CurrentGenerationCandidate,
        reuse: &GenerationDeclarationReuse,
    ) -> Result<GenerationDeclarations, StoreError> {
        self.check_declaration_reuse(generation, reuse)?;
        self.read_declarations(generation, &reuse.references)
    }

    fn check_declaration_reuse(
        &self,
        generation: &CurrentGenerationCandidate,
        reuse: &GenerationDeclarationReuse,
    ) -> Result<(), StoreError> {
        self.check_generation_source(generation)?;
        let prefix = reuse.basis.prefix();
        if &prefix.generation_id != self.generation_id()
            || prefix.canonical_root != self.root.as_path()
            || prefix.authority_device != self.identity.st_dev
            || prefix.authority_inode != self.identity.st_ino
            || prefix.last_sequence != generation.head().sequence()
            || prefix.last_digest.as_ref() != generation.head().event_digest()
            || prefix.byte_boundary != generation.head().byte_boundary()
        {
            return Err(self.read_changed("declaration membership belongs to another source cut"));
        }
        Ok(())
    }

    /// Check continuity of a previously acquired indexed prefix against this
    /// same qualified generation. This is not a fresh hash of all history:
    /// source binding follows the current generation's local integrity model.
    /// Full ReadPrefix callers must retain their raw-byte verification instead.
    pub fn ensure_generation_contains_prefix(
        &self,
        generation: &CurrentGenerationCandidate,
        earlier: &IndexedReadPrefix,
    ) -> Result<(), StoreError> {
        if &earlier.generation_id != self.generation_id()
            || earlier.canonical_root != self.root.as_path()
            || earlier.authority_device != self.identity.st_dev
            || earlier.authority_inode != self.identity.st_ino
        {
            return Err(self.read_changed("indexed prefix is not from this authority history"));
        }
        let checked =
            self.generation_prefix_at(generation, earlier.last_sequence, earlier.byte_boundary)?;
        if checked != *earlier {
            return Err(self.read_changed("indexed prefix event was replaced"));
        }
        Ok(())
    }

    /// Resolve untrusted cut selectors into Store-produced coordinate evidence.
    /// Identity and digest come from this qualified source, never from a cursor.
    /// Owner summary coverage is a separate, mandatory qualification at the cut.
    /// This does not verify or replace a Full cursor's raw-prefix hash.
    pub fn generation_prefix_at(
        &self,
        generation: &CurrentGenerationCandidate,
        last_sequence: u64,
        byte_boundary: u64,
    ) -> Result<IndexedReadPrefix, StoreError> {
        self.check_generation_source(generation)?;
        let head = generation.head();
        if last_sequence > head.sequence() || byte_boundary > head.byte_boundary() {
            return Err(self.read_changed("indexed cut is outside this authority history"));
        }
        let last_digest = if last_sequence == 0 {
            if byte_boundary != 0 {
                return Err(self.read_changed("empty indexed prefix has nonempty coordinates"));
            }
            None
        } else if last_sequence == head.sequence() {
            if byte_boundary != head.byte_boundary() {
                return Err(self.read_changed("indexed prefix differs from the current head"));
            }
            head.event_digest().cloned()
        } else {
            if byte_boundary == 0 || byte_boundary >= head.byte_boundary() {
                return Err(self.read_changed("indexed prefix has no preceding event boundary"));
            }
            let event = self.read_event_ending_at(byte_boundary)?;
            if event.sequence != last_sequence {
                return Err(self.read_changed("indexed prefix event was replaced"));
            }
            Some(event.event_digest)
        };
        self.check_generation_source(generation)?;
        Ok(IndexedReadPrefix {
            generation_id: self.generation_id().clone(),
            validation: "indexed_chain",
            canonical_root: self.root.as_path().to_owned(),
            authority_device: self.identity.st_dev,
            authority_inode: self.identity.st_ino,
            last_sequence,
            last_digest,
            byte_boundary,
        })
    }

    /// Locate only the event ending at an already acquired byte boundary. The
    /// old tip can precede the bounded journal after checkpoint rollover. Read
    /// backwards in chunks, then assemble once: O(event size), not O(history)
    /// or quadratic front insertion. There is no arbitrary event-size limit.
    fn read_event_ending_at(
        &self,
        boundary: u64,
    ) -> Result<keelume_model::event::StoredEvent, StoreError> {
        let path = self.root.authority_path().join("events.jsonl");
        let mut end = boundary;
        let mut chunks = Vec::new();
        let start = loop {
            if end == 0 {
                return Err(self.read_changed("indexed event boundary is empty"));
            }
            let offset = end.saturating_sub(4096);
            let mut bytes = self
                .ops
                .read_range(&self.io_scope, &path, offset, end - offset)?;
            history_index::record_canonical_range(bytes.len() as u64);
            if bytes.len() as u64 != end - offset {
                return Err(self.read_changed("indexed event range was shortened"));
            }
            if chunks.is_empty() && bytes.pop() != Some(b'\n') {
                return Err(self.read_changed("indexed event boundary is not a newline"));
            }
            if let Some(index) = bytes.iter().rposition(|byte| *byte == b'\n') {
                chunks.push(bytes.split_off(index + 1));
                break offset + index as u64 + 1;
            }
            chunks.push(bytes);
            if offset == 0 {
                break 0;
            }
            end = offset;
        };
        let bytes: Vec<u8> = chunks.into_iter().rev().flatten().collect();
        let event = decode_stored_event(&bytes)
            .map_err(|error| StoreError::at_offset(error.code, &path, start, error.detail))?;
        if sha256(&stored_preimage(&event)?) != event.event_digest
            || sha256(&draft_preimage(
                &event.protocol,
                &event.generation_id,
                &event.actor,
                &event.action,
                &event.subjects,
                &event.artifacts,
                &event.payload,
            )?) != event.draft_digest
        {
            return Err(StoreError::at_offset(
                StoreErrorCode::CorruptLedger,
                path,
                start,
                "indexed prefix event has invalid canonical digests",
            ));
        }
        Ok(event)
    }

    /// Exact history lookup through this generation's bound manifest. It does
    /// not substitute a newer index or interpret opaque owner policy.
    pub fn generation_history_events(
        &self,
        generation: &CurrentGenerationCandidate,
        key: HistoryKey<'_>,
        after_sequence: u64,
        limit: usize,
    ) -> Result<Vec<keelume_model::event::StoredEvent>, StoreError> {
        self.check_generation_source(generation)?;
        let events = history_index::lookup_current(
            self.ops.as_ref(),
            &self.io_scope,
            &self.root.authority_path().join(".runtime/history-v1"),
            &self.root.authority_path().join("events.jsonl"),
            &generation.history,
            key,
            after_sequence,
            limit,
        )?;
        self.check_generation_source(generation)?;
        Ok(events)
    }

    /// An exact operation plus its checked predecessor cut. The offset comes
    /// from the same validated locator as the event, never from request data.
    /// This proves canonical coordinates, not the owner's historical receipt.
    pub fn generation_operation_before(
        &self,
        generation: &CurrentGenerationCandidate,
        operation: &Sha256Digest,
    ) -> Result<Option<(keelume_model::event::StoredEvent, IndexedReadPrefix)>, StoreError> {
        self.check_generation_source(generation)?;
        let located = history_index::lookup_current_operation(
            self.ops.as_ref(),
            &self.io_scope,
            &self.root.authority_path().join(".runtime/history-v1"),
            &self.root.authority_path().join("events.jsonl"),
            &generation.history,
            operation,
        )?;
        let result = located
            .map(|(event, offset)| {
                let sequence = event
                    .sequence
                    .checked_sub(1)
                    .ok_or_else(|| self.read_changed("operation has no valid sequence"))?;
                let before = self.generation_prefix_at(generation, sequence, offset)?;
                if before.last_digest() != event.previous_digest.as_ref() {
                    return Err(
                        self.read_changed("operation predecessor differs from its canonical cut")
                    );
                }
                Ok((event, before))
            })
            .transpose()?;
        self.check_generation_source(generation)?;
        Ok(result)
    }

    /// Bounded reverse subject/operation page at this generation. This is an
    /// index selection, not an owner tip: consumers still interpret actions.
    pub fn generation_history_events_before(
        &self,
        generation: &CurrentGenerationCandidate,
        key: HistoryKey<'_>,
        before_sequence: u64,
        limit: usize,
    ) -> Result<Vec<keelume_model::event::StoredEvent>, StoreError> {
        self.check_generation_source(generation)?;
        let events = history_index::lookup_current_before(
            self.ops.as_ref(),
            &self.io_scope,
            &self.root.authority_path().join(".runtime/history-v1"),
            &self.root.authority_path().join("events.jsonl"),
            &generation.history,
            key,
            before_sequence,
            limit,
        )?;
        self.check_generation_source(generation)?;
        Ok(events)
    }

    /// Read exact sequences for one key with one complete bucket check.
    pub fn generation_history_events_at(
        &self,
        generation: &CurrentGenerationCandidate,
        key: HistoryKey<'_>,
        sequences: &[u64],
    ) -> Result<Vec<keelume_model::event::StoredEvent>, StoreError> {
        self.check_generation_source(generation)?;
        let events = history_index::lookup_current_at(
            self.ops.as_ref(),
            &self.io_scope,
            &self.root.authority_path().join(".runtime/history-v1"),
            &self.root.authority_path().join("events.jsonl"),
            &generation.history,
            key,
            sequences,
        )?;
        self.check_generation_source(generation)?;
        Ok(events)
    }

    pub fn generation_current_summaries(
        &self,
        generation: &CurrentGenerationCandidate,
    ) -> Result<CurrentSummaryCandidates, StoreError> {
        let rows = self.generation_owner_inputs(generation, true, false)?;
        Ok(CurrentSummaryCandidates {
            planning: rows.planning.expect("requested Planning rows"),
            work_package_spec: rows
                .work_package_spec
                .expect("requested WorkPackageSpec rows"),
            attempt: rows.attempt.expect("requested Attempt rows"),
        })
    }

    /// Readiness has no Attempt-summary completeness requirement. It still
    /// shares the same traversal and source guards as mutation preparation.
    pub fn generation_readiness_summaries(
        &self,
        generation: &CurrentGenerationCandidate,
    ) -> Result<(PlanningSummaryCandidate, WorkPackageSpecSummaryCandidate), StoreError> {
        let rows = self.generation_owner_inputs(generation, false, false)?;
        Ok((
            rows.planning.expect("requested Planning rows"),
            rows.work_package_spec
                .expect("requested WorkPackageSpec rows"),
        ))
    }

    /// Finding consumers need all four checked owners at one cut. This shares
    /// the existing compact traversal, not another pass over history buckets.
    pub fn generation_finding_summaries(
        &self,
        generation: &CurrentGenerationCandidate,
    ) -> Result<(CurrentSummaryCandidates, FindingSummaryCandidate), StoreError> {
        let rows = self.generation_owner_inputs(generation, true, true)?;
        Ok((
            CurrentSummaryCandidates {
                planning: rows.planning.expect("requested Planning rows"),
                work_package_spec: rows
                    .work_package_spec
                    .expect("requested WorkPackageSpec rows"),
                attempt: rows.attempt.expect("requested Attempt rows"),
            },
            rows.finding.expect("requested Finding rows"),
        ))
    }

    fn generation_owner_inputs(
        &self,
        generation: &CurrentGenerationCandidate,
        include_attempt: bool,
        include_finding: bool,
    ) -> Result<PublicationSummaryCandidates, StoreError> {
        let cut = generation.head().sequence();
        self.generation_summary_inputs(
            generation,
            history_index::SummaryCuts {
                planning: Some(cut),
                work_package_spec: Some(cut),
                attempt: include_attempt.then_some(cut),
                finding: include_finding.then_some(cut),
                evidence: None,
                release: None,
            },
        )
    }

    pub fn generation_publication_summaries(
        &self,
        generation: &CurrentGenerationCandidate,
    ) -> Result<PublicationSummaryCandidates, StoreError> {
        self.generation_summary_inputs(generation, generation.history.observed_summary_cuts())
    }

    fn generation_summary_inputs(
        &self,
        generation: &CurrentGenerationCandidate,
        cuts: history_index::SummaryCuts,
    ) -> Result<PublicationSummaryCandidates, StoreError> {
        self.check_generation_source(generation)?;
        let release_cut = cuts.release;
        let evidence_cut = cuts.evidence;
        let planning_cut = cuts.planning;
        let work_package_spec_cut = cuts.work_package_spec;
        let attempt_cut = cuts.attempt;
        let finding_cut = cuts.finding;
        let rows = history_index::summary_rows(
            self.ops.as_ref(),
            &self.io_scope,
            &self.root.authority_path().join(".runtime/history-v1"),
            &generation.history,
            cuts,
        )?;
        self.check_generation_source(generation)?;
        Ok(PublicationSummaryCandidates {
            planning: rows.planning.map(|rows| PlanningSummaryCandidate {
                head: generation.head().clone(),
                as_of_sequence: planning_cut.expect("requested Planning cut"),
                source_inputs_digest: generation.manifest.source_inputs_digest.clone(),
                rows,
            }),
            work_package_spec: rows
                .work_package_spec
                .map(|rows| WorkPackageSpecSummaryCandidate {
                    head: generation.head().clone(),
                    as_of_sequence: work_package_spec_cut.expect("requested WorkPackageSpec cut"),
                    source_inputs_digest: generation.manifest.source_inputs_digest.clone(),
                    rows,
                }),
            attempt: rows.attempt.map(|tips| AttemptSummaryCandidate {
                head: generation.head().clone(),
                as_of_sequence: attempt_cut.expect("requested Attempt cut"),
                source_inputs_digest: generation.manifest.source_inputs_digest.clone(),
                tips,
            }),
            finding: rows.finding.map(|tips| FindingSummaryCandidate {
                head: generation.head().clone(),
                as_of_sequence: finding_cut.expect("requested Finding cut"),
                source_inputs_digest: generation.manifest.source_inputs_digest.clone(),
                tips,
            }),
            evidence: rows.evidence.map(|rows| EvidenceSummaryCandidate {
                head: generation.head().clone(),
                as_of_sequence: evidence_cut.expect("requested Evidence cut"),
                source_inputs_digest: generation.manifest.source_inputs_digest.clone(),
                rows,
            }),
            release: rows.release.map(|rows| ReleaseSummaryCandidate {
                head: generation.head().clone(),
                as_of_sequence: release_cut.expect("requested Release cut"),
                source_inputs_digest: generation.manifest.source_inputs_digest.clone(),
                rows,
            }),
        })
    }

    pub fn generation_release_summaries(
        &self,
        generation: &CurrentGenerationCandidate,
    ) -> Result<ReleaseSummaryCandidate, StoreError> {
        let rows = self.generation_summary_inputs(
            generation,
            history_index::SummaryCuts {
                release: Some(generation.head().sequence()),
                ..Default::default()
            },
        )?;
        Ok(rows.release.expect("requested Release rows"))
    }

    pub fn generation_latest_release_event(
        &self,
        generation: &CurrentGenerationCandidate,
        summary: &ReleaseSummaryCandidate,
    ) -> Result<Option<keelume_model::event::StoredEvent>, StoreError> {
        self.check_generation_source(generation)?;
        if summary.head != *generation.head()
            || summary.source_inputs_digest != generation.manifest.source_inputs_digest
        {
            return Err(StoreError::at_path(
                StoreErrorCode::RecoveryRequired,
                self.root.as_path(),
                "Release summaries do not match generation",
            ));
        }
        let event = history_index::latest_release_event(
            self.ops.as_ref(),
            &self.io_scope,
            &self.root.authority_path().join("events.jsonl"),
            &summary.rows,
        )?;
        self.check_generation_source(generation)?;
        Ok(event)
    }

    pub fn generation_release_summaries_at(
        &self,
        generation: &CurrentGenerationCandidate,
        prefix: &IndexedReadPrefix,
    ) -> Result<ReleaseSummaryCandidate, StoreError> {
        self.ensure_generation_contains_prefix(generation, prefix)?;
        let rows = self.generation_summary_inputs(
            generation,
            history_index::SummaryCuts {
                release: Some(prefix.last_sequence()),
                ..Default::default()
            },
        )?;
        Ok(rows.release.expect("requested Release rows"))
    }

    pub fn generation_release_events(
        &self,
        generation: &CurrentGenerationCandidate,
        summary: &ReleaseSummaryCandidate,
        sequences: &[u64],
    ) -> Result<Vec<keelume_model::event::StoredEvent>, StoreError> {
        self.check_generation_source(generation)?;
        if summary.head != *generation.head()
            || summary.source_inputs_digest != generation.manifest.source_inputs_digest
            || sequences
                .iter()
                .any(|sequence| *sequence > summary.as_of_sequence)
        {
            return Err(self.read_changed("Release history differs from qualified cut"));
        }
        let events = history_index::release_events(
            self.ops.as_ref(),
            &self.io_scope,
            &self.root.authority_path().join("events.jsonl"),
            &summary.rows,
            sequences,
        )?;
        self.check_generation_source(generation)?;
        Ok(events)
    }

    pub fn generation_evidence_summaries(
        &self,
        generation: &CurrentGenerationCandidate,
    ) -> Result<EvidenceSummaryCandidate, StoreError> {
        let rows = self.generation_summary_inputs(
            generation,
            history_index::SummaryCuts {
                evidence: Some(generation.head().sequence()),
                ..Default::default()
            },
        )?;
        Ok(rows.evidence.expect("requested Evidence rows"))
    }

    /// Complete dependency summaries at the same checked history cut. Neither
    /// owner may silently use head when the requested prefix is older.
    pub fn generation_history_dependencies_at(
        &self,
        generation: &CurrentGenerationCandidate,
        prefix: &IndexedReadPrefix,
    ) -> Result<(PlanningSummaryCandidate, WorkPackageSpecSummaryCandidate), StoreError> {
        self.ensure_generation_contains_prefix(generation, prefix)?;
        let rows = self.generation_summary_inputs(
            generation,
            history_index::SummaryCuts {
                planning: Some(prefix.last_sequence()),
                work_package_spec: Some(prefix.last_sequence()),
                ..Default::default()
            },
        )?;
        Ok((
            rows.planning.expect("requested Planning rows"),
            rows.work_package_spec
                .expect("requested WorkPackageSpec rows"),
        ))
    }

    pub fn generation_attempt_history_summaries_at(
        &self,
        generation: &CurrentGenerationCandidate,
        prefix: &IndexedReadPrefix,
    ) -> Result<(PlanningSummaryCandidate, AttemptSummaryCandidate), StoreError> {
        self.ensure_generation_contains_prefix(generation, prefix)?;
        let rows = self.generation_summary_inputs(
            generation,
            history_index::SummaryCuts {
                planning: Some(prefix.last_sequence()),
                attempt: Some(prefix.last_sequence()),
                ..Default::default()
            },
        )?;
        Ok((
            rows.planning.expect("requested Planning"),
            rows.attempt.expect("requested Attempt"),
        ))
    }

    pub fn generation_finding_summaries_at(
        &self,
        generation: &CurrentGenerationCandidate,
        prefix: &IndexedReadPrefix,
    ) -> Result<FindingSummaryCandidate, StoreError> {
        self.ensure_generation_contains_prefix(generation, prefix)?;
        let rows = self.generation_summary_inputs(
            generation,
            history_index::SummaryCuts {
                finding: Some(prefix.last_sequence()),
                ..Default::default()
            },
        )?;
        Ok(rows.finding.expect("requested Finding rows"))
    }

    pub fn generation_evidence_summaries_at(
        &self,
        generation: &CurrentGenerationCandidate,
        prefix: &IndexedReadPrefix,
    ) -> Result<EvidenceSummaryCandidate, StoreError> {
        self.ensure_generation_contains_prefix(generation, prefix)?;
        let rows = self.generation_summary_inputs(
            generation,
            history_index::SummaryCuts {
                evidence: Some(prefix.last_sequence()),
                ..Default::default()
            },
        )?;
        Ok(rows.evidence.expect("requested Evidence rows"))
    }

    pub fn generation_evidence_events(
        &self,
        generation: &CurrentGenerationCandidate,
        summary: &EvidenceSummaryCandidate,
        sequences: &[u64],
    ) -> Result<Vec<keelume_model::event::StoredEvent>, StoreError> {
        self.check_generation_source(generation)?;
        if summary.head != *generation.head()
            || summary.source_inputs_digest != generation.manifest.source_inputs_digest
            || sequences
                .iter()
                .any(|sequence| *sequence > summary.as_of_sequence)
        {
            return Err(StoreError::at_path(
                StoreErrorCode::RecoveryRequired,
                self.root.as_path(),
                "Evidence summaries do not match the qualified cut",
            ));
        }
        let events = history_index::evidence_events(
            self.ops.as_ref(),
            &self.io_scope,
            &self.root.authority_path().join("events.jsonl"),
            &summary.rows,
            sequences,
        )?;
        self.check_generation_source(generation)?;
        Ok(events)
    }

    pub fn generation_finding_event_digests(
        &self,
        generation: &CurrentGenerationCandidate,
        summary: &FindingSummaryCandidate,
        ids: &[keelume_model::FindingId],
    ) -> Result<Vec<Sha256Digest>, StoreError> {
        self.check_generation_source(generation)?;
        if summary.head != *generation.head()
            || summary.source_inputs_digest != generation.manifest.source_inputs_digest
            || summary.as_of_sequence > generation.head().sequence()
        {
            return Err(self.read_changed("Finding timeline differs from qualified cut"));
        }
        let digests = history_index::finding_event_digests(
            self.ops.as_ref(),
            &self.io_scope,
            &self.root.authority_path().join(".runtime/history-v1"),
            &generation.history,
            &summary.tips,
            ids,
            summary.as_of_sequence,
        )?;
        self.check_generation_source(generation)?;
        Ok(digests)
    }

    /// Exact current Finding events selected by the owner (active tips plus
    /// its last-mutation anchor). Closed bodies are not loaded speculatively.
    pub fn generation_finding_events(
        &self,
        generation: &CurrentGenerationCandidate,
        summary: &FindingSummaryCandidate,
        ids: &[keelume_model::FindingId],
    ) -> Result<Vec<keelume_model::event::StoredEvent>, StoreError> {
        self.check_generation_source(generation)?;
        if summary.head != *generation.head()
            || summary.source_inputs_digest != generation.manifest.source_inputs_digest
            || summary.as_of_sequence > generation.head().sequence()
        {
            return Err(StoreError::at_path(
                StoreErrorCode::RecoveryRequired,
                self.root.as_path(),
                "Finding summaries do not match the qualified generation",
            ));
        }
        let events = history_index::finding_events(
            self.ops.as_ref(),
            &self.io_scope,
            &self.root.authority_path().join("events.jsonl"),
            &summary.tips,
            ids,
        )?;
        self.check_generation_source(generation)?;
        Ok(events)
    }

    pub fn generation_attempt_summary_tips(
        &self,
        generation: &CurrentGenerationCandidate,
        cut: SummaryCut,
    ) -> Result<AttemptSummaryCandidate, StoreError> {
        self.check_generation_source(generation)?;
        let as_of_sequence = match cut {
            SummaryCut::Checkpoint => generation.checkpoint.head().sequence(),
            SummaryCut::Latest => generation.head().sequence(),
        };
        let tips = history_index::attempt_summary_tips(
            self.ops.as_ref(),
            &self.io_scope,
            &self.root.authority_path().join(".runtime/history-v1"),
            &generation.history,
            as_of_sequence,
        )?;
        self.check_generation_source(generation)?;
        Ok(AttemptSummaryCandidate {
            head: generation.head().clone(),
            as_of_sequence,
            source_inputs_digest: generation.manifest.source_inputs_digest.clone(),
            tips,
        })
    }

    pub fn generation_planning_summary_rows(
        &self,
        generation: &CurrentGenerationCandidate,
        cut: SummaryCut,
    ) -> Result<PlanningSummaryCandidate, StoreError> {
        self.check_generation_source(generation)?;
        let as_of_sequence = match cut {
            SummaryCut::Checkpoint => generation.checkpoint.head().sequence(),
            SummaryCut::Latest => generation.head().sequence(),
        };
        let rows = history_index::planning_summary_rows(
            self.ops.as_ref(),
            &self.io_scope,
            &self.root.authority_path().join(".runtime/history-v1"),
            &generation.history,
            as_of_sequence,
        )?;
        self.check_generation_source(generation)?;
        Ok(PlanningSummaryCandidate {
            head: generation.head().clone(),
            as_of_sequence,
            source_inputs_digest: generation.manifest.source_inputs_digest.clone(),
            rows,
        })
    }

    /// Complete canonical Planning selections plus the owner anchor, using
    /// hidden locators from exactly this latest-generation summary acquisition.
    pub fn generation_planning_events(
        &self,
        generation: &CurrentGenerationCandidate,
        summary: &PlanningSummaryCandidate,
    ) -> Result<
        (
            Vec<keelume_model::event::StoredEvent>,
            Option<keelume_model::event::StoredEvent>,
        ),
        StoreError,
    > {
        self.generation_planning_observation(generation, summary, true)
    }

    pub fn generation_planning_anchor(
        &self,
        generation: &CurrentGenerationCandidate,
        summary: &PlanningSummaryCandidate,
    ) -> Result<Option<keelume_model::event::StoredEvent>, StoreError> {
        self.generation_planning_observation(generation, summary, false)
            .map(|(_, anchor)| anchor)
    }

    fn generation_planning_observation(
        &self,
        generation: &CurrentGenerationCandidate,
        summary: &PlanningSummaryCandidate,
        selections: bool,
    ) -> Result<
        (
            Vec<keelume_model::event::StoredEvent>,
            Option<keelume_model::event::StoredEvent>,
        ),
        StoreError,
    > {
        self.check_generation_source(generation)?;
        if summary.head != *generation.head()
            || summary.source_inputs_digest != generation.manifest.source_inputs_digest
            || summary.as_of_sequence > generation.head().sequence()
            || (selections && summary.as_of_sequence != generation.head().sequence())
        {
            return Err(StoreError::at_path(
                StoreErrorCode::RecoveryRequired,
                self.root.as_path(),
                "Planning summaries do not match the latest generation",
            ));
        }
        let ledger = self.root.authority_path().join("events.jsonl");
        let events = if selections {
            history_index::planning_events(
                self.ops.as_ref(),
                &self.io_scope,
                &ledger,
                &summary.rows,
            )?
        } else {
            (
                Vec::new(),
                history_index::planning_anchor_event(
                    self.ops.as_ref(),
                    &self.io_scope,
                    &ledger,
                    &summary.rows,
                )?,
            )
        };
        self.check_generation_source(generation)?;
        Ok(events)
    }

    pub fn generation_work_package_spec_summary_rows(
        &self,
        generation: &CurrentGenerationCandidate,
        cut: SummaryCut,
    ) -> Result<WorkPackageSpecSummaryCandidate, StoreError> {
        self.check_generation_source(generation)?;
        let as_of_sequence = match cut {
            SummaryCut::Checkpoint => generation.checkpoint.head().sequence(),
            SummaryCut::Latest => generation.head().sequence(),
        };
        let rows = history_index::work_package_spec_summary_rows(
            self.ops.as_ref(),
            &self.io_scope,
            &self.root.authority_path().join(".runtime/history-v1"),
            &generation.history,
            as_of_sequence,
        )?;
        self.check_generation_source(generation)?;
        Ok(WorkPackageSpecSummaryCandidate {
            head: generation.head().clone(),
            as_of_sequence,
            source_inputs_digest: generation.manifest.source_inputs_digest.clone(),
            rows,
        })
    }

    /// Read a canonical revision/tip (Some key) or owner anchor (None) from
    /// this source-bound summary's private locators, retaining the exact cut.
    pub fn generation_work_package_spec_event(
        &self,
        generation: &CurrentGenerationCandidate,
        summary: &WorkPackageSpecSummaryCandidate,
        key: Option<&history_index::WorkPackageSpecSummaryKey>,
    ) -> Result<Option<keelume_model::event::StoredEvent>, StoreError> {
        self.check_generation_source(generation)?;
        if summary.head != *generation.head()
            || summary.source_inputs_digest != generation.manifest.source_inputs_digest
            || summary.as_of_sequence > generation.head().sequence()
        {
            return Err(StoreError::at_path(
                StoreErrorCode::RecoveryRequired,
                self.root.as_path(),
                "WorkPackageSpec summaries do not match this generation",
            ));
        }
        let event = history_index::work_package_spec_event(
            self.ops.as_ref(),
            &self.io_scope,
            &self.root.authority_path().join("events.jsonl"),
            &summary.rows,
            key,
        )?;
        self.check_generation_source(generation)?;
        Ok(event)
    }

    /// Return the sorted, deduplicated last WorkPackageSpec events strictly before
    /// each requested sequence. A missing predecessor means the owner was
    /// empty at that cut, not that its history was unobserved. Requests may
    /// extend through head + 1 for a new command's pre-event facts. The result
    /// covers only these requests, never arbitrary later historical cuts.
    /// Engine interprets the original event and any required artifact; Store
    /// supplies source/range integrity, not historical domain authorization.
    pub fn generation_work_package_spec_events_before(
        &self,
        generation: &CurrentGenerationCandidate,
        before_sequences: &[u64],
    ) -> Result<Vec<keelume_model::event::StoredEvent>, StoreError> {
        self.check_generation_source(generation)?;
        let events = history_index::work_package_spec_events_before(
            self.ops.as_ref(),
            &self.io_scope,
            &self.root.authority_path().join(".runtime/history-v1"),
            &self.root.authority_path().join("events.jsonl"),
            &generation.history,
            before_sequences,
        )?;
        self.check_generation_source(generation)?;
        Ok(events)
    }

    /// Check the acquired canonical source, not the live cache publication.
    /// A rebuild of the same source does not invalidate already owned data.
    pub fn generation_is_current(
        &self,
        generation: &CurrentGenerationCandidate,
    ) -> Result<bool, StoreError> {
        history_index::record_generation_source_check();
        self.check_read_identity()?;
        Ok(generation.head().generation_id() == self.generation_id()
            && self.source_inputs_digest(&generation.stamps)?
                == generation.manifest.source_inputs_digest
            && self.collect_authority_file_stamps()?.as_ref() == Some(&generation.stamps))
    }

    fn check_generation_source(
        &self,
        generation: &CurrentGenerationCandidate,
    ) -> Result<(), StoreError> {
        if !self.generation_is_current(generation)? {
            return Err(self.read_changed("current generation source changed"));
        }
        Ok(())
    }

    fn read_generation_parts(
        &self,
        manifest: &GenerationManifest,
    ) -> Result<
        (
            CurrentCheckpointCandidate,
            Vec<JournalDeltaCandidate>,
            HistoryManifest,
            GenerationContentDigests,
        ),
        StoreError,
    > {
        #[cfg(test)]
        GENERATION_DECODES.set(GENERATION_DECODES.get() + 1);
        let directory = self.root.authority_path().join(".runtime/current-v1");
        let checkpoint_bytes = self.read_generation_file(&directory, "checkpoint.json")?;
        if sha256(&checkpoint_bytes) != manifest.checkpoint_digest {
            return Err(
                self.generation_unavailable("checkpoint bytes differ from current manifest")
            );
        }
        let checkpoint = CurrentCheckpointCandidate::decode(
            &checkpoint_bytes,
            self.generation_id(),
            &manifest.producer,
            &manifest.checkpoint_inputs_digest,
        )?;
        if checkpoint.head() != &manifest.checkpoint_head {
            return Err(
                self.generation_unavailable("checkpoint head differs from current manifest")
            );
        }
        let journal_bytes = self.read_generation_file(&directory, "delta.jsonl")?;
        let (position, deltas) = decode_journal(
            &journal_bytes,
            &manifest.producer,
            checkpoint.head().clone(),
        )?;
        if position != manifest.journal {
            return Err(self
                .generation_unavailable("journal length or chain differs from current manifest"));
        }
        let mut canonical_suffix_digest = sha256(b"");
        if !deltas.is_empty() {
            let canonical = self.ops.read_range(
                &self.io_scope,
                &self.root.authority_path().join("events.jsonl"),
                checkpoint.head().byte_boundary(),
                position.head().byte_boundary() - checkpoint.head().byte_boundary(),
            )?;
            let mut lines = canonical.split_inclusive(|byte| *byte == b'\n');
            for delta in &deltas {
                if lines.next().and_then(|line| line.strip_suffix(b"\n"))
                    != Some(canonical_value(delta.event())?.as_slice())
                {
                    return Err(self.read_changed("journal event differs from canonical suffix"));
                }
            }
            if lines.next().is_some() {
                return Err(self.read_changed("journal does not cover its canonical suffix"));
            }
            canonical_suffix_digest = sha256(&canonical);
        }
        let history_directory = self.root.authority_path().join(".runtime/history-v1");
        // Check real paths before following any cache dependency.
        self.read_generation_file(&history_directory, "manifest.json")?;
        let history = history_index::open(
            self.ops.as_ref(),
            &self.io_scope,
            &history_directory,
            &HistoryAnchor {
                generation_id: self.generation_id().as_str().to_owned(),
                last_sequence: position.head().sequence(),
                last_digest: position
                    .head()
                    .event_digest()
                    .map(|id| id.as_str().to_owned()),
                byte_boundary: position.head().byte_boundary(),
                source_inputs_digest: manifest.source_inputs_digest.as_str().to_owned(),
            },
        )?;
        if history.encoded_digest()? != manifest.history_digest {
            return Err(self.generation_unavailable("history index differs from current manifest"));
        }
        Ok((
            checkpoint,
            deltas,
            history,
            GenerationContentDigests {
                journal: sha256(&journal_bytes),
                canonical_suffix: canonical_suffix_digest,
            },
        ))
    }

    /// Recheck the bytes of an owned, fully decoded generation without parsing
    /// it again. The caller separately checks bound source and manifest before
    /// append/publication. A fresh reader and the published successor still use
    /// full generation decoding; this is not a second cache acceptance policy.
    fn revalidate_generation_content(
        &self,
        previous: &CurrentGenerationCandidate,
    ) -> Result<(), StoreError> {
        let directory = self.root.authority_path().join(".runtime/current-v1");
        if sha256(&self.read_generation_file(&directory, "checkpoint.json")?)
            != previous.manifest.checkpoint_digest
        {
            return Err(
                self.generation_unavailable("checkpoint bytes differ from current manifest")
            );
        }
        if sha256(&self.read_generation_file(&directory, "delta.jsonl")?)
            != previous.checked_content.journal
        {
            return Err(self.generation_unavailable("journal bytes changed after acquisition"));
        }
        if !previous.deltas.is_empty() {
            let canonical = self.ops.read_range(
                &self.io_scope,
                &self.root.authority_path().join("events.jsonl"),
                previous.checkpoint.head().byte_boundary(),
                previous.head().byte_boundary() - previous.checkpoint.head().byte_boundary(),
            )?;
            if sha256(&canonical) != previous.checked_content.canonical_suffix {
                return Err(self.read_changed("journal event differs from canonical suffix"));
            }
        }
        let history_directory = self.root.authority_path().join(".runtime/history-v1");
        if sha256(&self.read_generation_file(&history_directory, "manifest.json")?)
            != previous.manifest.history_digest
        {
            return Err(self.generation_unavailable("history index differs from current manifest"));
        }
        Ok(())
    }

    fn publish_generation_manifest(
        &self,
        manifest: &GenerationManifest,
        stamps: &[AuthorityFileStampV1],
    ) -> Result<(), StoreError> {
        self.ops.fault(FaultPoint::BeforeCachePublish)?;
        self.check_read_identity()?;
        if self.collect_authority_file_stamps()?.as_deref() != Some(stamps) {
            return Err(self.read_changed("source changed before current publication"));
        }
        let directory = self.root.authority_path().join(".runtime/current-v1");
        self.ops.atomic_replace(
            &self.io_scope,
            &directory,
            &directory.join("manifest.json"),
            &manifest.encode()?,
        )?;
        self.ops.sync_dir(&self.io_scope, &directory)?;
        self.check_read_identity()?;
        if self.collect_authority_file_stamps()?.as_deref() != Some(stamps) {
            return Err(self.read_changed("source changed during current publication"));
        }
        Ok(())
    }

    fn read_generation_file(
        &self,
        directory: &std::path::Path,
        name: &str,
    ) -> Result<Vec<u8>, StoreError> {
        let runtime = self.root.authority_path().join(".runtime");
        let path = directory.join(name);
        for (entry, is_directory) in [
            (runtime.as_path(), true),
            (directory, true),
            (path.as_path(), false),
        ] {
            let metadata = std::fs::symlink_metadata(entry).map_err(|error| {
                StoreError::at_path(StoreErrorCode::RecoveryRequired, entry, error.to_string())
            })?;
            if (is_directory && !metadata.is_dir()) || (!is_directory && !metadata.is_file()) {
                return Err(StoreError::at_path(
                    StoreErrorCode::RecoveryRequired,
                    entry,
                    "generation cache path is not a real directory/file",
                ));
            }
            if !is_directory
                && name == "delta.jsonl"
                && metadata.len() >= crate::checkpoint::CHECKPOINT_BYTE_LIMIT
            {
                return Err(self.generation_unavailable("journal exceeds its encoded byte limit"));
            }
        }
        self.ops.read(&self.io_scope, &path)
    }

    fn generation_unavailable(&self, detail: &str) -> StoreError {
        StoreError::at_path(
            StoreErrorCode::RecoveryRequired,
            self.root.authority_path().join(".runtime/current-v1"),
            detail,
        )
    }

    /// Explicit locked rebuild from a full, still-current Store oracle. Domain
    /// owners must supply and later validate the opaque current-only payload.
    /// This is not the normal append path and does not issue write authority.
    pub fn rebuild_current_checkpoint(
        &self,
        lease: &mut WriterLease,
        acquisition: &OwnedReadAcquisition,
        producer: &Sha256Digest,
        current: &CanonicalPayload,
    ) -> Result<CurrentCheckpointCandidate, StoreError> {
        self.validate_writer_lease(lease)?;
        if !self.read_is_current(acquisition)? {
            return Err(self.read_changed("checkpoint rebuild source is no longer current"));
        }
        let head = ChainHead::new(
            self.generation_id().clone(),
            acquisition.prefix.last_sequence,
            acquisition.prefix.last_digest.clone(),
            acquisition.prefix.byte_boundary,
        )?;
        // into_prefix_at retains live stamps; it must not publish an old prefix
        // as the current generation of a longer canonical file.
        self.check_checkpoint_boundary(&head, &acquisition.stamps)?;
        let inputs = self.source_inputs_digest(&acquisition.stamps)?;
        let bytes = CurrentCheckpointCandidate::encode(producer, &inputs, &head, current)?;
        let runtime = self.root.authority_path().join(".runtime");
        let directory = runtime.join("current-v1");
        for (depth, path) in [&runtime, &directory].into_iter().enumerate() {
            match std::fs::symlink_metadata(path) {
                Ok(metadata) if metadata.is_dir() => {}
                Ok(_) => {
                    return Err(self.read_changed("checkpoint directory is not a real directory"));
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(StoreError::io(path, error)),
            }
            self.create_dir_durable(path, depth)?;
        }
        self.ops.atomic_replace(
            &self.io_scope,
            &directory,
            &directory.join("checkpoint.json"),
            &bytes,
        )?;
        self.ops.sync_dir(&self.io_scope, &directory)?;
        if !self.read_is_current(acquisition)? {
            return Err(self.read_changed("checkpoint rebuild source changed during publication"));
        }
        CurrentCheckpointCandidate::decode(&bytes, self.generation_id(), producer, &inputs)
    }

    /// Fresh root binding without the old full replay/cache producer. A miss
    /// returns explicitly; the caller owns the one shared full-read fallback.
    /// Success is source-bound cache data, NOT completed domain validation.
    pub fn open_current_checkpoint(
        root: StoreRoot,
        producer: &Sha256Digest,
    ) -> Result<(Self, CurrentCheckpointCandidate), ReadOpenError> {
        let store =
            Self::bind_existing(root, Box::<StdFileOps>::default()).map_err(ReadOpenError::Open)?;
        let candidate = store
            .acquire_current_checkpoint(producer)
            .map_err(ReadOpenError::Acquisition)?;
        Ok((store, candidate))
    }

    /// Read only checkpoint bytes and complete source metadata, never history
    /// bodies. Drift, missing/unobservable inputs and corrupt cache refuse;
    /// this method performs no retries, repairs or implicit canonical writes.
    pub fn acquire_current_checkpoint(
        &self,
        producer: &Sha256Digest,
    ) -> Result<CurrentCheckpointCandidate, StoreError> {
        self.check_read_identity()?;
        let before = self
            .collect_authority_file_stamps()?
            .ok_or_else(|| self.read_changed("checkpoint source metadata is incomplete"))?;
        let inputs = self.source_inputs_digest(&before)?;
        let runtime = self.root.authority_path().join(".runtime");
        let directory = runtime.join("current-v1");
        let path = directory.join("checkpoint.json");
        for (entry, directory_expected) in [(&runtime, true), (&directory, true), (&path, false)] {
            let metadata = std::fs::symlink_metadata(entry).map_err(|error| {
                StoreError::at_path(StoreErrorCode::RecoveryRequired, entry, error.to_string())
            })?;
            if (directory_expected && !metadata.is_dir())
                || (!directory_expected && !metadata.is_file())
            {
                return Err(StoreError::at_path(
                    StoreErrorCode::RecoveryRequired,
                    entry,
                    "checkpoint cache path is not a real directory/file",
                ));
            }
        }
        let candidate = CurrentCheckpointCandidate::decode(
            &self.ops.read(&self.io_scope, &path)?,
            self.generation_id(),
            producer,
            &inputs,
        )
        .map_err(|mut error| {
            error.path = Some(path);
            error
        })?;
        self.check_checkpoint_boundary(candidate.head(), &before)?;
        self.ops.fault(FaultPoint::AfterReadScan)?;
        self.check_read_identity()?;
        if self.collect_authority_file_stamps()?.as_ref() != Some(&before) {
            return Err(self.read_changed("checkpoint source changed during acquisition"));
        }
        Ok(candidate)
    }

    pub fn checkpoint_is_current(
        &self,
        candidate: &CurrentCheckpointCandidate,
    ) -> Result<bool, StoreError> {
        self.check_read_identity()?;
        let Some(stamps) = self.collect_authority_file_stamps()? else {
            return Ok(false);
        };
        Ok(candidate.head().generation_id() == self.generation_id()
            && self.source_inputs_digest(&stamps)? == *candidate.source_inputs_digest())
    }

    // Complete discovery/stat remains O(file count). Persist only this digest,
    // never a historical metadata catalog; it is not ReadPrefix.bytes_digest.
    fn source_inputs_digest(
        &self,
        stamps: &[AuthorityFileStampV1],
    ) -> Result<Sha256Digest, StoreError> {
        Ok(sha256(&canonical_value(&(
            "keelume-current-source-v1",
            keelume_model::NG_PROTOCOL,
            self.generation_id(),
            &self.project_artifact().reference,
            self.root.as_path(),
            self.identity.st_dev,
            self.identity.st_ino,
            stamps,
        ))?))
    }

    fn check_checkpoint_boundary(
        &self,
        head: &ChainHead,
        stamps: &[AuthorityFileStampV1],
    ) -> Result<(), StoreError> {
        if head.generation_id() != self.generation_id()
            || !stamps.iter().any(|stamp| {
                stamp.relative_path == ".keelume/events.jsonl"
                    && stamp.length == head.byte_boundary()
            })
        {
            return Err(
                self.read_changed("checkpoint head is not the complete current ledger boundary")
            );
        }
        Ok(())
    }

    /// Explicit writer-only full rebuild from a checked acquisition. Normal
    /// append must not call this full-history producer. The manifest is published
    /// after all 256 buckets; interrupted builds never prove a missing key.
    pub fn rebuild_history_index(
        &self,
        lease: &mut WriterLease,
        acquisition: &OwnedReadAcquisition,
    ) -> Result<IndexedHistory, StoreError> {
        self.rebuild_history_with_summaries(lease, acquisition, &CurrentSummarySeed::default())
    }

    fn rebuild_history_with_summaries(
        &self,
        lease: &mut WriterLease,
        acquisition: &OwnedReadAcquisition,
        summaries: &CurrentSummarySeed<'_>,
    ) -> Result<IndexedHistory, StoreError> {
        self.validate_writer_lease(lease)?;
        if !self.read_is_current(acquisition)? {
            return Err(self.read_changed("history rebuild source is no longer current"));
        }
        let runtime = self.root.authority_path().join(".runtime");
        let directory = runtime.join("history-v1");
        for (depth, path) in [&runtime, &directory].into_iter().enumerate() {
            match std::fs::symlink_metadata(path) {
                Ok(metadata) if metadata.is_dir() => {}
                Ok(_) => return Err(self.read_changed("history directory is not a real directory")),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(StoreError::io(path, error)),
            }
            self.create_dir_durable(path, depth)?;
        }
        let manifest = history_index::rebuild_with_summaries(
            self.ops.as_ref(),
            &self.io_scope,
            &directory,
            acquisition
                .prefix
                .history_anchor(&self.source_inputs_digest(&acquisition.stamps)?),
            &acquisition.snapshot.events,
            &acquisition.ledger_bytes,
            summaries,
        )?;
        if !self.read_is_current(acquisition)? {
            return Err(
                self.read_changed("history rebuild source changed before publication completed")
            );
        }
        Ok(IndexedHistory {
            prefix: acquisition.prefix.clone(),
            manifest,
            stamps: acquisition.stamps.clone(),
        })
    }

    /// Read-only: a missing/stale/corrupt index requires explicit recovery.
    /// Initial acquisition still performs the existing full producer; this API
    /// isolates range lookup, not the later incremental active acquisition.
    pub fn open_history_index(
        &self,
        acquisition: &OwnedReadAcquisition,
    ) -> Result<IndexedHistory, StoreError> {
        if !self.read_is_current(acquisition)? {
            return Err(self.read_changed("history open source is no longer current"));
        }
        let manifest = history_index::open(
            self.ops.as_ref(),
            &self.io_scope,
            &self.root.authority_path().join(".runtime/history-v1"),
            &acquisition
                .prefix
                .history_anchor(&self.source_inputs_digest(&acquisition.stamps)?),
        )?;
        let history = IndexedHistory {
            prefix: acquisition.prefix.clone(),
            manifest,
            stamps: acquisition.stamps.clone(),
        };
        self.check_history_source(&history)?;
        Ok(history)
    }

    /// Publishes only locators for a checked canonical suffix. This is cache
    /// maintenance after canonical durability, not an event mutation or owner
    /// approval. Acquisition is still the existing full oracle until the
    /// incremental current producer supplies the same checked facts.
    pub fn advance_history_index(
        &self,
        lease: &mut WriterLease,
        previous: &IndexedHistory,
        acquisition: &OwnedReadAcquisition,
    ) -> Result<IndexedHistory, StoreError> {
        self.validate_writer_lease(lease)?;
        if !self.read_is_current(acquisition)? || !acquisition.contains_prefix(&previous.prefix) {
            return Err(self.read_changed("history delta does not extend the checked source"));
        }
        let directory = self.root.authority_path().join(".runtime/history-v1");
        for path in [
            self.root.authority_path().join(".runtime"),
            directory.clone(),
        ] {
            let metadata =
                std::fs::symlink_metadata(&path).map_err(|error| StoreError::io(&path, error))?;
            if !metadata.is_dir() {
                return Err(self.read_changed("history directory is not a real directory"));
            }
        }
        let manifest = history_index::extend(
            self.ops.as_ref(),
            &self.io_scope,
            &directory,
            &previous.manifest,
            acquisition
                .prefix
                .history_anchor(&self.source_inputs_digest(&acquisition.stamps)?),
            &acquisition.snapshot.events[previous.prefix.last_sequence as usize..],
            &acquisition.ledger_bytes[previous.prefix.byte_boundary as usize..],
        )?;
        let history = IndexedHistory {
            prefix: acquisition.prefix.clone(),
            manifest,
            stamps: acquisition.stamps.clone(),
        };
        self.check_history_source(&history)?;
        Ok(history)
    }

    /// One exact operation/subject page. No full-ledger read, replay or disk
    /// repair. Source races return a typed refusal rather than mixed results.
    pub fn history_events(
        &self,
        history: &IndexedHistory,
        key: HistoryKey<'_>,
        after_sequence: u64,
        limit: usize,
    ) -> Result<Vec<keelume_model::event::StoredEvent>, StoreError> {
        self.check_history_source(history)?;
        let events = history_index::lookup(
            self.ops.as_ref(),
            &self.io_scope,
            &self.root.authority_path().join(".runtime/history-v1"),
            &self.root.authority_path().join("events.jsonl"),
            &history.manifest,
            key,
            after_sequence,
            limit,
        )?;
        self.check_history_source(history)?;
        Ok(events)
    }

    fn check_history_source(&self, history: &IndexedHistory) -> Result<(), StoreError> {
        self.check_read_identity()?;
        if &history.prefix.generation_id != self.generation_id()
            || history.prefix.canonical_root != self.root.as_path()
            || history.prefix.authority_device != self.identity.st_dev
            || history.prefix.authority_inode != self.identity.st_ino
            || self.collect_authority_file_stamps()?.as_ref() != Some(&history.stamps)
        {
            return Err(self.read_changed("history source differs from its checked generation"));
        }
        Ok(())
    }

    /// Open and hand off the cache-miss scan directly. Ordinary `open` keeps no
    /// owned history; this explicit read call returns all scratch to its caller.
    pub fn open_read(root: StoreRoot) -> Result<(Self, OwnedReadAcquisition), StoreError> {
        Self::open_read_staged(root).map_err(|error| match error {
            ReadOpenError::Open(error) | ReadOpenError::Acquisition(error) => error,
        })
    }

    /// Same acquisition as `open_read`, retaining the phase that produced an
    /// error. The cache-miss scan is still handed off directly, not reopened.
    pub fn open_read_staged(
        root: StoreRoot,
    ) -> Result<(Self, OwnedReadAcquisition), ReadOpenError> {
        let (store, seed) = Self::open_with_scan(root, true).map_err(ReadOpenError::Open)?;
        let acquisition = store
            .acquire_read_seed(seed)
            .map_err(ReadOpenError::Acquisition)?;
        Ok((store, acquisition))
    }

    pub fn acquire_read(&self) -> Result<OwnedReadAcquisition, StoreError> {
        self.acquire_read_seed(None)
    }

    fn acquire_read_seed(
        &self,
        mut seed: ReadScanSeed,
    ) -> Result<OwnedReadAcquisition, StoreError> {
        for _ in 0..2 {
            self.check_read_identity()?;
            let (scan, candidate) = match seed.take() {
                Some(seed) => seed,
                None => self.scan_read_with_stable_candidate()?,
            };
            if scan.tail.is_some() {
                return Err(StoreError::at_path(
                    StoreErrorCode::RecoveryRequired,
                    self.root.authority_path().join("events.jsonl"),
                    "ledger ends with a non-newline partial suffix",
                ));
            }
            self.check_read_identity()?;
            if let Some(candidate) = candidate {
                let acquisition = OwnedReadAcquisition {
                    prefix: ReadPrefix {
                        generation_id: self.generation_id().clone(),
                        canonical_root: self.root.as_path().to_owned(),
                        authority_device: self.identity.st_dev,
                        authority_inode: self.identity.st_ino,
                        last_sequence: scan.snapshot.last_sequence,
                        last_digest: scan.snapshot.last_digest.clone(),
                        byte_boundary: scan.ledger_bytes.len() as u64,
                        bytes_digest: sha256(&scan.ledger_bytes),
                    },
                    snapshot: scan.snapshot,
                    artifacts: scan.artifacts,
                    ledger_bytes: scan.ledger_bytes,
                    stamps: candidate.authority_file_stamps().to_vec(),
                };
                if self.read_is_current(&acquisition)? {
                    return Ok(acquisition);
                }
            }
        }
        Err(self.read_changed("authority changed during both read acquisition attempts"))
    }

    pub fn read_is_current(&self, acquisition: &OwnedReadAcquisition) -> Result<bool, StoreError> {
        self.check_read_identity()?;
        Ok(&acquisition.prefix.generation_id == self.generation_id()
            && acquisition.prefix.canonical_root == self.root.as_path()
            && acquisition.prefix.authority_device == self.identity.st_dev
            && acquisition.prefix.authority_inode == self.identity.st_ino
            && self.collect_authority_file_stamps()?.as_ref() == Some(&acquisition.stamps))
    }

    fn check_read_identity(&self) -> Result<(), StoreError> {
        self.validate_project_binding()
            .map_err(|_| self.read_changed("bound authority or complete Project identity changed"))
    }

    fn read_changed(&self, detail: &str) -> StoreError {
        StoreError::at_path(
            StoreErrorCode::ReadSourceChanged,
            self.root.authority_path(),
            detail,
        )
    }
}

/// Inverse of the shared closed layout, with an exact round-trip check. Unknown
/// runtime files (including locks, leases and staging files) are never members.
fn owned_cache_member(relative: &str) -> Option<keelume_model::OwnedDerivedCacheMemberV1> {
    use keelume_model::OwnedDerivedCacheMemberV1 as M;
    let member = match relative.strip_prefix(".keelume/.runtime/")? {
        "index.json" => M::Index,
        "current-v1/checkpoint.json" => M::CurrentCheckpoint,
        "current-v1/delta.jsonl" => M::CurrentDelta,
        "current-v1/manifest.json" => M::CurrentManifest,
        "history-v1/manifest.json" => M::HistoryManifest,
        "operations-v2/manifest.json" => M::OperationsManifest,
        "operations-v3/manifest.json" => M::SegmentedOperationsManifest,
        path if path.starts_with("operations-v3/generation-") => {
            let suffix = path.strip_prefix("operations-v3/generation-")?;
            let (generation, filename) = suffix.split_once('/')?;
            let (bucket, ordinal) = filename.strip_suffix(".jsonl")?.split_once('-')?;
            M::SegmentedOperationsPage {
                generation: generation.parse().ok()?,
                bucket: u8::from_str_radix(bucket, 16).ok()?,
                ordinal: ordinal.parse().ok()?,
            }
        }
        path => {
            let (directory, filename) = path.split_once('/')?;
            let bucket = filename.strip_suffix(".jsonl")?;
            let (prefix, digits) = if let Some(digits) = bucket.strip_prefix("summary-") {
                ("summary", digits)
            } else if let Some(digits) = bucket.strip_prefix("artifact-") {
                ("artifact", digits)
            } else {
                ("event", bucket)
            };
            if digits.len() != 2 {
                return None;
            }
            let bucket = u8::from_str_radix(digits, 16).ok()?;
            match (directory, prefix) {
                ("history-v1", "summary") => M::HistorySummaryBucket(bucket),
                ("history-v1", "artifact") => M::HistoryArtifactBucket(bucket),
                ("history-v1", "event") => M::HistoryBucket(bucket),
                ("operations-v2", "summary") => M::OperationsSummaryBucket(bucket),
                ("operations-v2", "artifact") => M::OperationsArtifactBucket(bucket),
                ("operations-v2", "event") => M::OperationsBucket(bucket),
                _ => return None,
            }
        }
    };
    (member.canonical_relative_path() == relative).then_some(member)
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
                    id: keelume_model::ProjectId::new("READ").unwrap(),
                    name: keelume_model::ValidatedText::new("Read").unwrap(),
                },
            ),
            semantic_json: keelume_model::canonical::CanonicalJson::new(b"{}".to_vec()).unwrap(),
            markdown_body: "# Read\n".to_owned(),
        }
    }

    fn fixture_generation() -> keelume_model::GenerationId {
        keelume_model::GenerationId::new(format!("sha256:{}", "0".repeat(64))).unwrap()
    }

    use super::*;
    use crate::{
        artifact::ArtifactDraft,
        error::AppendError,
        fsops::{FaultPoint, FileOps, NoClobber, StdFileOps},
        ledger::EventDraft,
    };
    use keelume_model::{
        DeclaredRef, ModelSchemaVersion, ProjectId, ValidatedText,
        canonical::{CanonicalJson, CanonicalPayload},
        declaration::DeclarationPayload,
    };
    use std::{
        collections::VecDeque,
        path::Path,
        sync::{Arc, Mutex},
    };

    enum Change {
        Replace(PathBuf, Vec<u8>),
        Root(PathBuf),
    }

    #[test]
    fn range_io_seeks_without_full_read_and_rejects_incomplete_ranges() {
        use std::io::{Seek, SeekFrom, Write};

        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("sparse-history");
        let mut file = std::fs::File::create(&path).unwrap();
        // A small physical fixture at a large logical offset: a whole-file
        // read would allocate gigabytes just to return these eight bytes.
        let offset = 4_u64 * 1024 * 1024 * 1024;
        file.seek(SeekFrom::Start(offset)).unwrap();
        file.write_all(b"receipt\n").unwrap();
        drop(file);
        let reads = Arc::new(Mutex::new(BTreeMap::new()));
        let ops = ReadOps {
            reads: reads.clone(),
            ranges: Arc::default(),
            changes: Mutex::new(VecDeque::new()),
        };
        let owned_scope = crate::fsops::IoScope::open_project(temp.path()).unwrap();
        let scope = &owned_scope;
        let runtime = temp.path().join("runtime");
        let probe = crate::fsops::StoreIoProbe::start(&runtime).unwrap();
        assert!(crate::fsops::StoreIoProbe::start(&runtime).is_none());
        assert_eq!(
            ops.read_range(scope, &path, offset, 8).unwrap(),
            b"receipt\n"
        );
        assert!(
            ops.read_range(scope, &path, offset + 8, 0)
                .unwrap()
                .is_empty()
        );
        assert!(reads.lock().unwrap().is_empty(), "no full read fallback");
        for (start, length) in [(offset, 9), (offset + 9, 0), (u64::MAX, 1)] {
            let error = ops.read_range(scope, &path, start, length).unwrap_err();
            assert_eq!(error.code, StoreErrorCode::ReadSourceChanged);
            assert_eq!(error.path.as_ref(), Some(&path));
            assert_eq!(error.offset, Some(start));
        }
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(offset + 3)
            .unwrap();
        assert_eq!(
            ops.read_range(scope, &path, offset, 8).unwrap_err().code,
            StoreErrorCode::ReadSourceChanged
        );
        let work = probe.snapshot();
        assert_eq!(work.completed_range_reads, 2);
        assert_eq!(work.completed_read_bytes, 8);
        assert_eq!(work.failed_reads, 4);
        // Count temporary-file transfers even when no-clobber preserves the
        // first publication. Runtime classification is bounded by an explicit
        // directory, not a substring in a filename.
        std::fs::create_dir(&runtime).unwrap();
        let target = runtime.join("cache");
        StdFileOps
            .atomic_replace(scope, &runtime, &target, b"cache")
            .unwrap();
        assert_eq!(StdFileOps.read(scope, &target).unwrap(), b"cache");
        assert_eq!(
            StdFileOps
                .write_no_clobber(scope, &runtime, &target, b"old", false)
                .unwrap(),
            NoClobber::Exists
        );
        let outside = temp.path().join("runtime-other");
        StdFileOps
            .atomic_replace(scope, temp.path(), &outside, b"x")
            .unwrap();
        let work = probe.snapshot();
        assert_eq!((work.completed_reads, work.completed_read_bytes), (3, 13));
        assert_eq!(work.written_bytes, 9);
        assert_eq!(work.runtime_written_bytes, 8);
        assert_eq!((work.sync_attempts, work.completed_syncs), (3, 3));
        StdFileOps.sync_file(scope, &target).unwrap();
        StdFileOps.sync_dir(scope, &runtime).unwrap();
        let missing = runtime.join("missing");
        assert!(StdFileOps.sync_file(scope, &missing).is_err());
        assert!(StdFileOps.sync_dir(scope, &missing).is_err());
        assert_eq!(
            (
                probe.snapshot().sync_attempts,
                probe.snapshot().completed_syncs
            ),
            (5, 5)
        );
        StdFileOps.append(scope, &outside, b"y").unwrap();
        StdFileOps.truncate(scope, &outside, 1).unwrap();
        assert_eq!(
            (
                probe.snapshot().sync_attempts,
                probe.snapshot().completed_syncs
            ),
            (7, 7)
        );
        drop(probe);
        // Disabled work does not leak into a new scope; a different thread
        // cannot reset or add to the caller's counters.
        StdFileOps.read(scope, &target).unwrap();
        let probe = crate::fsops::StoreIoProbe::start(&runtime).unwrap();
        assert_eq!(probe.snapshot(), crate::fsops::StoreIoWork::default());
        let thread_runtime = runtime.clone();
        let scope_root = temp.path().to_owned();
        std::thread::spawn(move || {
            let thread_scope = crate::fsops::IoScope::open_project(&scope_root).unwrap();
            let scope = &thread_scope;
            let other = crate::fsops::StoreIoProbe::start(&thread_runtime).unwrap();
            StdFileOps.read(scope, &target).unwrap();
            assert_eq!(other.snapshot().completed_read_bytes, 5);
        })
        .join()
        .unwrap();
        assert_eq!(probe.snapshot(), crate::fsops::StoreIoWork::default());
    }
    struct ReadOps {
        reads: Arc<Mutex<BTreeMap<PathBuf, usize>>>,
        ranges: Arc<Mutex<Vec<(PathBuf, u64, u64)>>>,
        changes: Mutex<VecDeque<Change>>,
    }
    impl FileOps for ReadOps {
        fn read_range(
            &self,
            scope: &crate::fsops::IoScope,
            path: &Path,
            offset: u64,
            length: u64,
        ) -> Result<Vec<u8>, StoreError> {
            self.ranges
                .lock()
                .unwrap()
                .push((path.to_owned(), offset, length));
            StdFileOps.read_range(scope, path, offset, length)
        }
        fn read(&self, scope: &crate::fsops::IoScope, path: &Path) -> Result<Vec<u8>, StoreError> {
            *self
                .reads
                .lock()
                .unwrap()
                .entry(path.to_owned())
                .or_default() += 1;
            StdFileOps.read(scope, path)
        }
        fn fault(&self, point: FaultPoint) -> Result<(), StoreError> {
            if point == FaultPoint::AfterReadScan {
                match self.changes.lock().unwrap().pop_front() {
                    Some(Change::Replace(path, bytes)) => std::fs::write(path, bytes).unwrap(),
                    Some(Change::Root(path)) => {
                        std::fs::rename(&path, path.with_file_name("saved-authority")).unwrap();
                        std::fs::create_dir(&path).unwrap();
                    }
                    None => {}
                }
            }
            Ok(())
        }
        fn create_dir(&self, scope: &crate::fsops::IoScope, _: &Path) -> Result<(), StoreError> {
            panic!("read attempted create")
        }
        fn sync_dir(&self, scope: &crate::fsops::IoScope, _: &Path) -> Result<(), StoreError> {
            panic!("read attempted directory sync")
        }
        fn sync_file(&self, scope: &crate::fsops::IoScope, _: &Path) -> Result<(), StoreError> {
            panic!("read attempted file sync")
        }
        fn write_no_clobber(
            &self,
            scope: &crate::fsops::IoScope,
            _: &Path,
            _: &Path,
            _: &[u8],
            _: bool,
        ) -> Result<NoClobber, StoreError> {
            panic!("read attempted publish")
        }
        fn atomic_replace(
            &self,
            scope: &crate::fsops::IoScope,
            _: &Path,
            _: &Path,
            _: &[u8],
        ) -> Result<(), StoreError> {
            panic!("read attempted replace")
        }
        fn append(
            &self,
            scope: &crate::fsops::IoScope,
            _: &Path,
            _: &[u8],
        ) -> Result<(), AppendError> {
            panic!("read attempted append")
        }
        fn truncate(
            &self,
            scope: &crate::fsops::IoScope,
            _: &Path,
            _: u64,
        ) -> Result<(), StoreError> {
            panic!("read attempted truncate")
        }
    }

    // Complete full-read sets, kept separate from exact-range observations.
    // Project reads include complete identity checks, not historical replay.
    fn assert_full_reads(
        reads: &Arc<Mutex<BTreeMap<PathBuf, usize>>>,
        root: &StoreRoot,
        expected: &[(&str, usize)],
    ) {
        assert_eq!(
            *reads.lock().unwrap(),
            expected
                .iter()
                .map(|(path, count)| (root.authority_path().join(path), *count))
                .collect::<BTreeMap<_, _>>()
        );
    }

    // Only the cache-write boundary used by advance_history_index. Unexpected
    // canonical writes, rebuilds or truncation fail this focused witness.
    struct HistoryWriteOps {
        reads: Arc<Mutex<BTreeMap<PathBuf, usize>>>,
        appends: Arc<Mutex<Vec<PathBuf>>>,
        ranges: Arc<Mutex<Vec<PathBuf>>>,
        fail_manifest: bool,
        fail_sync: bool,
        manifest_published: Mutex<bool>,
    }
    impl FileOps for HistoryWriteOps {
        fn read(&self, scope: &crate::fsops::IoScope, path: &Path) -> Result<Vec<u8>, StoreError> {
            assert!(
                matches!(
                    path.file_name().and_then(|name| name.to_str()),
                    Some("manifest.json" | "project.md")
                ),
                "history extension reads its manifest and complete Project binding only"
            );
            *self
                .reads
                .lock()
                .unwrap()
                .entry(path.to_owned())
                .or_default() += 1;
            StdFileOps.read(scope, path)
        }
        fn read_range(
            &self,
            scope: &crate::fsops::IoScope,
            path: &Path,
            offset: u64,
            length: u64,
        ) -> Result<Vec<u8>, StoreError> {
            self.ranges.lock().unwrap().push(path.to_owned());
            StdFileOps.read_range(scope, path, offset, length)
        }
        fn append(
            &self,
            scope: &crate::fsops::IoScope,
            path: &Path,
            bytes: &[u8],
        ) -> Result<(), AppendError> {
            assert_eq!(path.parent().unwrap().file_name().unwrap(), "history-v1");
            self.appends.lock().unwrap().push(path.to_owned());
            StdFileOps.append(scope, path, bytes)
        }
        fn atomic_replace(
            &self,
            scope: &crate::fsops::IoScope,
            directory: &Path,
            path: &Path,
            bytes: &[u8],
        ) -> Result<(), StoreError> {
            let manifest = path.file_name().unwrap() == "manifest.json";
            assert!(
                manifest
                    || path
                        .file_name()
                        .unwrap()
                        .to_string_lossy()
                        .starts_with("summary-"),
                "no append-only history/membership bucket rewrite"
            );
            if self.fail_manifest && manifest {
                return Err(StoreError::at_path(
                    StoreErrorCode::Io,
                    path,
                    "injected manifest failure",
                ));
            }
            StdFileOps.atomic_replace(scope, directory, path, bytes)?;
            if manifest {
                *self.manifest_published.lock().unwrap() = true;
            }
            Ok(())
        }
        fn sync_dir(&self, scope: &crate::fsops::IoScope, path: &Path) -> Result<(), StoreError> {
            if self.fail_sync && *self.manifest_published.lock().unwrap() {
                return Err(StoreError::at_path(
                    StoreErrorCode::Io,
                    path,
                    "injected directory sync failure",
                ));
            }
            StdFileOps.sync_dir(scope, path)
        }
        fn create_dir(&self, scope: &crate::fsops::IoScope, _: &Path) -> Result<(), StoreError> {
            panic!("unexpected create")
        }
        fn sync_file(&self, scope: &crate::fsops::IoScope, _: &Path) -> Result<(), StoreError> {
            panic!("unexpected file sync")
        }
        fn write_no_clobber(
            &self,
            scope: &crate::fsops::IoScope,
            _: &Path,
            _: &Path,
            _: &[u8],
            _: bool,
        ) -> Result<NoClobber, StoreError> {
            panic!("unexpected artifact publish")
        }
        fn truncate(
            &self,
            scope: &crate::fsops::IoScope,
            _: &Path,
            _: u64,
        ) -> Result<(), StoreError> {
            panic!("unexpected truncate")
        }
    }

    fn event(operation: u64) -> EventDraft {
        EventDraft {
            protocol: keelume_model::NG_PROTOCOL.to_owned(),
            generation_id: fixture_generation(),
            operation_id: Sha256Digest::new(format!("sha256:{operation:064x}")).unwrap(),
            actor: DeclaredRef::new("read-test").unwrap(),
            action: ValidatedText::new("read.fixture").unwrap(),
            subjects: vec![],
            artifacts: vec![],
            payload: CanonicalPayload::new(b"{}".to_vec()).unwrap(),
        }
    }

    // Records real incremental I/O and injects only the transaction boundaries
    // under test. A whole-ledger read is an immediate failure, not a timing proxy.
    struct CurrentWriteOps {
        reads: ReadOps,
        change: Mutex<Option<CurrentWriteChange>>,
        range_change: Mutex<Option<Vec<u8>>>,
        fail_manifest: bool,
        allow_checkpoint: bool,
        writes: Arc<Mutex<Vec<PathBuf>>>,
    }
    struct CurrentWriteChange {
        point: FaultPoint,
        path: PathBuf,
        bytes: Vec<u8>,
        replace_inode: bool,
    }
    impl CurrentWriteOps {
        fn new() -> Self {
            Self {
                reads: ReadOps {
                    reads: Arc::default(),
                    ranges: Arc::default(),
                    changes: Mutex::default(),
                },
                change: Mutex::default(),
                range_change: Mutex::default(),
                fail_manifest: false,
                allow_checkpoint: false,
                writes: Arc::default(),
            }
        }
    }
    impl FileOps for CurrentWriteOps {
        fn fault(&self, point: FaultPoint) -> Result<(), StoreError> {
            let mut change = self.change.lock().unwrap();
            if change.as_ref().is_some_and(|change| change.point == point) {
                let CurrentWriteChange {
                    path,
                    bytes,
                    replace_inode,
                    ..
                } = change.take().unwrap();
                if replace_inode {
                    std::fs::rename(&path, path.with_extension("displaced")).unwrap();
                }
                std::fs::write(path, bytes).unwrap();
            }
            Ok(())
        }
        fn read(&self, scope: &crate::fsops::IoScope, path: &Path) -> Result<Vec<u8>, StoreError> {
            assert_ne!(
                path.file_name().unwrap(),
                "events.jsonl",
                "no whole-ledger read"
            );
            self.reads.read(scope, path)
        }
        fn read_range(
            &self,
            scope: &crate::fsops::IoScope,
            path: &Path,
            offset: u64,
            length: u64,
        ) -> Result<Vec<u8>, StoreError> {
            let bytes = self.reads.read_range(scope, path, offset, length)?;
            if path.ends_with("events.jsonl")
                && let Some(replacement) = self.range_change.lock().unwrap().take()
            {
                std::fs::write(path, replacement).unwrap();
            }
            Ok(bytes)
        }
        fn create_dir(&self, scope: &crate::fsops::IoScope, path: &Path) -> Result<(), StoreError> {
            StdFileOps.create_dir(scope, path)
        }
        fn sync_dir(&self, scope: &crate::fsops::IoScope, path: &Path) -> Result<(), StoreError> {
            StdFileOps.sync_dir(scope, path)
        }
        fn sync_file(&self, scope: &crate::fsops::IoScope, path: &Path) -> Result<(), StoreError> {
            StdFileOps.sync_file(scope, path)
        }
        fn write_no_clobber(
            &self,
            scope: &crate::fsops::IoScope,
            dir: &Path,
            path: &Path,
            bytes: &[u8],
            bootstrap: bool,
        ) -> Result<NoClobber, StoreError> {
            let result = StdFileOps.write_no_clobber(scope, dir, path, bytes, bootstrap)?;
            self.fault(FaultPoint::AfterPublish)?;
            Ok(result)
        }
        fn atomic_replace(
            &self,
            scope: &crate::fsops::IoScope,
            dir: &Path,
            path: &Path,
            bytes: &[u8],
        ) -> Result<(), StoreError> {
            if self.fail_manifest
                && path == dir.join("manifest.json")
                && dir.ends_with("current-v1")
            {
                return Err(StoreError::io(
                    path,
                    std::io::Error::other("injected current publication failure"),
                ));
            }
            assert!(
                self.allow_checkpoint
                    || path.file_name().unwrap() == "manifest.json"
                    || (dir.ends_with("history-v1")
                        && path
                            .file_name()
                            .unwrap()
                            .to_string_lossy()
                            .starts_with("summary-")),
                "normal append does not rewrite checkpoint or append-only buckets"
            );
            self.writes.lock().unwrap().push(path.to_owned());
            StdFileOps.atomic_replace(scope, dir, path, bytes)
        }
        fn append(
            &self,
            scope: &crate::fsops::IoScope,
            path: &Path,
            bytes: &[u8],
        ) -> Result<(), AppendError> {
            assert_ne!(
                path.file_name().unwrap(),
                "events.jsonl",
                "canonical write needs checked descriptor"
            );
            self.writes.lock().unwrap().push(path.to_owned());
            StdFileOps.append(scope, path, bytes)
        }
        fn truncate(
            &self,
            scope: &crate::fsops::IoScope,
            _: &Path,
            _: u64,
        ) -> Result<(), StoreError> {
            panic!("no implicit recovery")
        }
    }

    #[test]
    fn generation_declaration_reuse_checks_membership_metadata_and_exact_reference() {
        let (_temp, root, project, _) = fixture();
        let (mut store, _) = Store::open_read(root.clone()).unwrap();
        let mut lease = store.acquire_writer().unwrap();
        let orphan = store
            .publish_artifact(&mut lease, writer_artifact(99))
            .unwrap();
        let acquired = store.acquire_read().unwrap();
        let producer = sha256(b"declaration-reuse-not-domain-proof");
        let current = CanonicalPayload::new(b"{}".to_vec()).unwrap();
        let generation = store
            .rebuild_current_generation(&mut lease, &acquired, &producer, &current)
            .unwrap();
        let declarations = store.generation_declarations(&generation).unwrap();
        assert_eq!(declarations.orphan_count(), 1);
        let basis = declarations.reuse_basis().clone();
        let ops = CurrentWriteOps::new();
        let reads = ops.reads.reads.clone();
        store.ops = Box::new(ops); // whole-ledger reads and implicit repairs fail
        let (_, appended) = store
            .append_current_event(&mut lease, &generation, event(4), None)
            .unwrap()
            .into_parts();
        let next = store
            .publish_current_append(
                &mut lease,
                &generation,
                &appended.unwrap().unwrap(),
                &current,
                &current,
            )
            .unwrap();
        // Point membership shares all generation guards, but reads one bucket.
        let probe = history_index::HistoryReadProbe::start().unwrap();
        assert_eq!(
            store
                .generation_artifact_reference(&next, &project.path)
                .unwrap(),
            Some(project.clone())
        );
        assert_eq!(probe.snapshot().checked_bucket_reads, 1);
        drop(probe);
        let missing = (0..10_000)
            .map(|index| format!(".keelume/artifacts/missing-{index}.md"))
            .find(|path| {
                sha256(path.as_bytes()).as_str()[7..9]
                    == sha256(project.path.as_bytes()).as_str()[7..9]
            })
            .unwrap();
        assert_eq!(
            store
                .generation_artifact_reference(&next, &missing)
                .unwrap(),
            None,
            "a bucket collision must not return a different artifact"
        );
        reads.lock().unwrap().clear();
        let reused = store
            .reuse_generation_declarations(&next, &basis)
            .unwrap()
            .unwrap();
        // Membership checks both sides; reuse adds one final identity check.
        assert_full_reads(
            &reads,
            &root,
            &[("project.md", 3), (".runtime/current-v1/manifest.json", 2)],
        );
        assert_eq!(reused.reuse_basis().prefix().last_sequence(), 4);
        assert_eq!(basis.prefix().last_sequence(), 3);
        assert_eq!(reused.basis.metadata_digest, basis.metadata_digest);
        let expected_artifacts = declarations.artifacts().clone();
        let transferred = store
            .refresh_generation_declarations(&next, declarations)
            .unwrap();
        assert_eq!(transferred.prefix(), reused.reuse_basis().prefix());
        assert_eq!(transferred.artifacts(), &expected_artifacts);
        assert_eq!(transferred.orphan_count(), 1);
        // Transfer adds two prefix guards and the same three reuse guards.
        // Other declaration bodies, including the orphan, remain unread.
        assert_full_reads(
            &reads,
            &root,
            &[("project.md", 8), (".runtime/current-v1/manifest.json", 4)],
        );
        // Membership/metadata alone also match this fabricated coordinate.
        // The owned transfer must check history continuity independently.
        let mut wrong_cut = GenerationDeclarations {
            basis: basis.clone(),
            artifacts: BTreeMap::new(),
            orphan_count: 0,
        };
        wrong_cut.basis.prefix.last_digest = Some(sha256(b"wrong predecessor"));
        assert!(
            store
                .refresh_generation_declarations(&next, wrong_cut)
                .is_err()
        );
        assert_eq!(
            store
                .read_generation_artifact(&next, &reused, &project)
                .unwrap()
                .reference,
            project
        );
        let mut wrong = project.clone();
        wrong.raw_digest = sha256(b"not the exact artifact");
        let before = reads.lock().unwrap().clone();
        for reference in [&wrong, orphan.artifact_ref()] {
            assert_eq!(
                store
                    .read_generation_artifact(&next, &reused, reference)
                    .unwrap_err()
                    .code,
                StoreErrorCode::MissingOrCorruptArtifact
            );
        }
        let mut expected = before;
        // Each failed membership request still checks complete Project identity;
        // neither request reaches its requested declaration body.
        *expected
            .get_mut(&root.as_path().join(&project.path))
            .unwrap() += 2;
        assert_eq!(*reads.lock().unwrap(), expected);
        assert!(
            !reads
                .lock()
                .unwrap()
                .contains_key(&root.as_path().join(&orphan.artifact_ref().path))
        );

        // The frame owns the checked member set. A later cache-only failure
        // cannot force a second membership lookup during selection/catalog use.
        let member_path = membership_path(&root, &project);
        let original_member_bytes = std::fs::read(&member_path).unwrap();
        std::fs::write(&member_path, b"broken cache-only membership").unwrap();
        assert!(
            store
                .generation_artifact_reference(&next, &project.path)
                .is_err()
        );
        assert!(store.reuse_generation_declarations(&next, &basis).is_err());
        assert_eq!(
            store
                .read_generation_artifact(&next, &reused, &project)
                .unwrap()
                .reference,
            project
        );
        let loaded = store.load_reused_declarations(&next, &reused).unwrap();
        assert_eq!(loaded.artifacts().len(), 1);
        assert_eq!(loaded.orphan_count(), 1);
        std::fs::write(&member_path, original_member_bytes).unwrap();

        // Adoption changes complete membership without touching the orphan or
        // any non-ledger authority metadata. Metadata alone is insufficient.
        let mut draft = event(5);
        draft.artifacts.push(orphan.artifact_ref().clone());
        let (_, appended) = store
            .append_current_event(&mut lease, &next, draft, None)
            .unwrap()
            .into_parts();
        let adopted = store
            .publish_current_append(
                &mut lease,
                &next,
                &appended.unwrap().unwrap(),
                &current,
                &current,
            )
            .unwrap();
        let references = store.generation_artifact_references(&adopted).unwrap();
        assert!(
            store
                .generation_artifact_reference(&next, &project.path)
                .is_err()
        );
        assert_eq!(
            store
                .generation_artifact_reference(&adopted, &orphan.artifact_ref().path)
                .unwrap(),
            Some(orphan.artifact_ref().clone())
        );
        let adopted_basis = store.declaration_read_basis(&adopted, &references).unwrap();
        assert_eq!(adopted_basis.metadata_digest, reused.basis.metadata_digest);
        assert_ne!(
            adopted_basis.membership_digest,
            reused.basis.membership_digest
        );
        assert!(
            store
                .read_generation_artifact(&adopted, &reused, &project)
                .is_err(),
            "transient membership is tied to its exact generation"
        );
        assert!(
            store
                .reuse_generation_declarations(&adopted, reused.reuse_basis())
                .unwrap()
                .is_none()
        );
        reads.lock().unwrap().clear();
        let transferred = store
            .refresh_generation_declarations(&adopted, transferred)
            .unwrap();
        assert_eq!(transferred.prefix().last_sequence(), 5);
        assert_eq!(transferred.artifacts().len(), 2);
        assert_eq!(transferred.orphan_count(), 0);
        for reference in [&project, orphan.artifact_ref()] {
            assert!(
                reads
                    .lock()
                    .unwrap()
                    .contains_key(&root.as_path().join(&reference.path)),
                "changed membership must use the ordinary declaration reader"
            );
        }

        store.ops = Box::new(StdFileOps);
        let validated = store
            .generation_declarations(&adopted)
            .unwrap()
            .reuse_basis()
            .clone();
        // Inactive/orphan inputs and non-Markdown entries are also part of the
        // basis. Explicit fixture rebuild keeps the next cache qualified.
        for kind in ["orphan", "non-markdown"] {
            if kind == "orphan" {
                store
                    .publish_artifact(&mut lease, writer_artifact(100))
                    .unwrap();
            } else {
                std::fs::write(root.authority_path().join("artifacts/note.txt"), b"new").unwrap();
            }
            assert!(
                store
                    .reuse_generation_declarations(&adopted, &validated)
                    .is_err()
            );
            let source = store.acquire_read().unwrap();
            let rebuilt = store
                .rebuild_current_generation(&mut lease, &source, &producer, &current)
                .unwrap();
            let refs = store.generation_artifact_references(&rebuilt).unwrap();
            let changed = store.declaration_read_basis(&rebuilt, &refs).unwrap();
            assert_eq!(changed.membership_digest, validated.membership_digest);
            assert_ne!(changed.metadata_digest, validated.metadata_digest);
            assert!(
                store
                    .reuse_generation_declarations(&rebuilt, &validated)
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[test]
    fn indexed_prefix_continuity_survives_rollover_and_rejects_changed_coordinates() {
        let (_temp, root, _, versions) = fixture();
        let (mut store, _) = Store::open_read(root.clone()).unwrap();
        let mut lease = store.acquire_writer().unwrap();
        let mut draft = event(4);
        draft.payload = CanonicalPayload::new(
            canonical_value(&serde_json::json!({"large": "x".repeat(8193)})).unwrap(),
        )
        .unwrap();
        store.append_event(&mut lease, draft).unwrap();
        let acquired = store.acquire_read().unwrap();
        let producer = sha256(b"indexed-prefix-test-not-domain-proof");
        let current = CanonicalPayload::new(b"{}".to_vec()).unwrap();
        let generation = store
            .rebuild_current_generation(&mut lease, &acquired, &producer, &current)
            .unwrap();
        let earlier = store
            .generation_declarations(&generation)
            .unwrap()
            .prefix()
            .clone();
        assert_eq!(&acquired.prefix().indexed_coordinate(), &earlier);
        assert_eq!(
            store
                .generation_prefix_at(
                    &generation,
                    earlier.last_sequence(),
                    earlier.byte_boundary()
                )
                .unwrap(),
            earlier
        );
        assert!(
            serde_json::to_value(acquired.prefix().indexed_coordinate())
                .unwrap()
                .get("bytes_digest")
                .is_none()
        );
        let first = IndexedReadPrefix {
            last_sequence: 1,
            last_digest: Some(acquired.snapshot().events[0].event_digest.clone()),
            byte_boundary: versions[0].len() as u64,
            ..earlier.clone()
        };
        let empty = IndexedReadPrefix {
            last_sequence: 0,
            last_digest: None,
            byte_boundary: 0,
            ..earlier.clone()
        };
        assert_eq!(
            store
                .acquire_read()
                .unwrap()
                .into_prefix_at(1)
                .unwrap()
                .prefix()
                .indexed_coordinate(),
            first
        );
        assert_eq!(
            store
                .acquire_read()
                .unwrap()
                .into_prefix_at(0)
                .unwrap()
                .prefix()
                .indexed_coordinate(),
            empty
        );
        let mut ops = CurrentWriteOps::new();
        ops.allow_checkpoint = true;
        let ranges = ops.reads.ranges.clone();
        store.ops = Box::new(ops); // whole-ledger reads are an assertion failure
        let (_, appended) = store
            .append_current_event(&mut lease, &generation, event(5), None)
            .unwrap()
            .into_parts();
        let appended = appended.unwrap().unwrap();
        let delta = CanonicalPayload::new(
            canonical_value(&serde_json::json!({"rollover": "x".repeat(4 * 1024 * 1024)})).unwrap(),
        )
        .unwrap();
        let next = store
            .publish_current_append(&mut lease, &generation, &appended, &delta, &current)
            .unwrap();
        assert_eq!(next.checkpoint().head(), next.head());
        assert!(next.deltas().is_empty());
        assert!(earlier.last_sequence < next.checkpoint().head().sequence());
        ranges.lock().unwrap().clear();
        store
            .ensure_generation_contains_prefix(&next, &earlier)
            .unwrap();
        let reads = ranges.lock().unwrap().clone();
        assert!(reads.len() >= 3, "tip crosses multiple chunks");
        assert!(
            reads
                .iter()
                .all(|(path, offset, length)| path.ends_with("events.jsonl")
                    && *length <= 4096
                    && *offset + *length <= earlier.byte_boundary)
        );
        assert!(
            reads.iter().map(|(_, _, n)| n).sum::<u64>()
                <= earlier.byte_boundary - versions[2].len() as u64 + 4096
        );
        for prefix in [&first, &empty] {
            assert_eq!(
                store
                    .generation_prefix_at(&next, prefix.last_sequence(), prefix.byte_boundary())
                    .unwrap(),
                *prefix
            );
            store
                .ensure_generation_contains_prefix(&next, prefix)
                .unwrap();
        }
        // The same locator reader supplies exact operation-before cuts after
        // rollover, without whole-ledger reads or a caller-provided offset.
        let (first_event, first_before) = store
            .generation_operation_before(&next, &acquired.snapshot().events[0].operation_id)
            .unwrap()
            .unwrap();
        assert_eq!(first_event, acquired.snapshot().events[0]);
        assert_eq!(first_before, empty);
        let (last_event, last_before) = store
            .generation_operation_before(&next, &event(5).operation_id)
            .unwrap()
            .unwrap();
        assert_eq!(&last_event, appended.event());
        assert_eq!(last_before, earlier);
        assert!(
            store
                .generation_operation_before(&next, &event(999).operation_id)
                .unwrap()
                .is_none()
        );
        let tip = store
            .generation_declarations(&next)
            .unwrap()
            .prefix()
            .clone();
        ranges.lock().unwrap().clear();
        store
            .ensure_generation_contains_prefix(&next, &tip)
            .unwrap();
        assert!(
            ranges.lock().unwrap().is_empty(),
            "same head uses source guards only"
        );
        for case in [
            "root",
            "inode",
            "sequence",
            "digest",
            "boundary",
            "empty",
            "future",
            "same-head",
        ] {
            let mut wrong = earlier.clone();
            match case {
                "root" => wrong.canonical_root = root.as_path().join("other-root"),
                "inode" => wrong.authority_inode = wrong.authority_inode.wrapping_add(1),
                "sequence" => wrong.last_sequence -= 1,
                "digest" => wrong.last_digest = Some(sha256(b"other-tip")),
                "boundary" => wrong.byte_boundary -= 1,
                "empty" => wrong.last_sequence = 0,
                "future" => wrong.last_sequence = tip.last_sequence + 1,
                _ => {
                    wrong = tip.clone();
                    wrong.last_digest = Some(sha256(b"fork"));
                }
            }
            assert_eq!(
                store
                    .ensure_generation_contains_prefix(&next, &wrong)
                    .expect_err(case)
                    .code,
                StoreErrorCode::ReadSourceChanged,
                "{case}"
            );
        }
        // Valid bytes returned by range I/O are not sufficient if the source
        // changes before the final generation guard. No retry or disk repair.
        let ops = CurrentWriteOps::new();
        *ops.range_change.lock().unwrap() = Some(versions[2].clone());
        store.ops = Box::new(ops);
        assert_eq!(
            store
                .ensure_generation_contains_prefix(&next, &first)
                .unwrap_err()
                .code,
            StoreErrorCode::ReadSourceChanged
        );
        assert_eq!(
            std::fs::read(root.authority_path().join("events.jsonl")).unwrap(),
            versions[2]
        );
    }

    #[test]
    fn indexed_prefix_tip_validates_wire_and_both_digest_preimages() {
        let (_temp, root, _, versions) = fixture();
        let (store, source) = Store::open_read(root.clone()).unwrap();
        let ledger = root.authority_path().join("events.jsonl");
        for case in ["wire", "stored-digest", "draft-digest"] {
            let mut event = source.snapshot().events[0].clone();
            if case == "draft-digest" {
                event.draft_digest = sha256(b"wrong-draft");
                event.event_digest = sha256(&stored_preimage(&event).unwrap());
            } else if case == "stored-digest" {
                event.event_digest = sha256(b"wrong-event");
            }
            let mut bytes = canonical_value(&event).unwrap();
            if case == "wire" {
                bytes.push(b' ');
            }
            bytes.push(b'\n');
            std::fs::write(&ledger, &bytes).unwrap();
            assert_eq!(
                store
                    .read_event_ending_at(bytes.len() as u64)
                    .unwrap_err()
                    .code,
                StoreErrorCode::CorruptLedger,
                "{case}"
            );
        }
        std::fs::write(&ledger, &versions[0]).unwrap();
        assert_eq!(
            store
                .read_event_ending_at(versions[0].len() as u64 + 1)
                .unwrap_err()
                .code,
            StoreErrorCode::ReadSourceChanged
        );
    }

    fn membership_path(root: &StoreRoot, reference: &ArtifactRef) -> PathBuf {
        let digest = sha256(reference.path.as_bytes());
        root.authority_path().join(format!(
            ".runtime/history-v1/artifact-{}.jsonl",
            &digest.as_str()[7..9]
        ))
    }

    fn writer_artifact(revision: u64) -> ArtifactDraft {
        ArtifactDraft {
            protocol: keelume_model::NG_PROTOCOL.to_owned(),
            generation_id: fixture_generation(),
            work_package_candidate_publication: None,
            plan_candidate_publication: None,
            project_init: None,
            payload: DeclarationPayload::Survey(keelume_model::SurveyDraftRevision {
                schema_version: ModelSchemaVersion::V1,
                id: keelume_model::SurveyId::new("S1").unwrap(),
                project_id: ProjectId::new("READ").unwrap(),
                revision: keelume_model::Revision::new(revision).unwrap(),
                state: keelume_model::DeclarationState::Draft,
                body: ValidatedText::new("survey").unwrap(),
                sources: vec![],
            }),
            semantic_json: CanonicalJson::new(b"{}".to_vec()).unwrap(),
            markdown_body: "# Survey\n".to_owned(),
        }
    }

    #[test]
    fn current_writer_uses_index_and_exact_suffix_then_reopens_without_full_replay() {
        let (_temp, root, _, versions) = fixture();
        let (mut store, _) = Store::open_read(root.clone()).unwrap();
        let mut lease = store.acquire_writer().unwrap();
        let orphan = store
            .publish_artifact(&mut lease, writer_artifact(99))
            .unwrap();
        let acquired = store.acquire_read().unwrap();
        let producer = sha256(b"writer-test-not-domain-proof");
        let current = CanonicalPayload::new(b"{}".to_vec()).unwrap();
        let mut generation = store
            .rebuild_current_generation(&mut lease, &acquired, &producer, &current)
            .unwrap();
        let ops = CurrentWriteOps::new();
        let ranges = ops.reads.ranges.clone();
        let reads = ops.reads.reads.clone();
        let writes = ops.writes.clone();
        store.ops = Box::new(ops);
        let declarations = store.generation_declarations(&generation).unwrap();
        assert_eq!(declarations.artifacts().len(), 1);
        assert_eq!(declarations.orphan_count(), 1);
        assert!(declarations.prefix().same_coordinate(acquired.prefix()));
        assert!(acquired.contains_indexed_prefix(declarations.prefix()));
        let mut wrong = declarations.prefix().clone();
        wrong.byte_boundary -= 1;
        assert!(!acquired.contains_indexed_prefix(&wrong));
        wrong = declarations.prefix().clone();
        wrong.last_digest = Some(sha256(b"wrong-chain-head"));
        assert!(!acquired.contains_indexed_prefix(&wrong));
        wrong = declarations.prefix().clone();
        wrong.authority_inode = wrong.authority_inode.wrapping_add(1);
        assert!(!acquired.contains_indexed_prefix(&wrong));
        assert_eq!(
            reads
                .lock()
                .unwrap()
                .get(&root.as_path().join(&orphan.artifact_ref().path)),
            Some(&1)
        );
        assert!(
            !reads
                .lock()
                .unwrap()
                .contains_key(&root.authority_path().join("events.jsonl"))
        );
        drop(acquired);
        let checkpoint = std::fs::read(
            root.authority_path()
                .join(".runtime/current-v1/checkpoint.json"),
        )
        .unwrap();
        // First publication creates real nested artifact parents; the next
        // revision changes an existing immediate parent's metadata only.
        for operation in 4..=5 {
            GENERATION_DECODES.set(0);
            let writes_start = writes.lock().unwrap().len();
            let result = store
                .append_current_event(
                    &mut lease,
                    &generation,
                    event(operation),
                    Some(writer_artifact(operation - 3)),
                )
                .unwrap();
            assert!(result.append().is_new());
            let (receipt, appended) = result.into_parts();
            let appended = appended.unwrap().unwrap();
            assert_eq!(appended.event().sequence, operation);
            if operation == 4 {
                // Same inode and bytes, but not the bound root spelling.
                // Each Store uses its OWN lease; this is not a lease-mismatch
                // negative control or an assumption of normalized-only roots.
                drop(lease);
                let alias = Store::bind_existing(
                    StoreRoot::new(root.as_path().join(".")),
                    Box::new(StdFileOps),
                )
                .unwrap();
                let mut alias_lease = alias.acquire_writer().unwrap();
                let manifest_path = root
                    .authority_path()
                    .join(".runtime/current-v1/manifest.json");
                let manifest = std::fs::read(&manifest_path).unwrap();
                assert_eq!(
                    alias
                        .publish_current_append(
                            &mut alias_lease,
                            &generation,
                            &appended,
                            &current,
                            &current,
                        )
                        .unwrap_err()
                        .code,
                    StoreErrorCode::ReadSourceChanged
                );
                assert_eq!(std::fs::read(manifest_path).unwrap(), manifest);
                drop(alias_lease);
                // Reacquisition is full writer admission, not incremental append.
                // Keep its scans separate; restore the strict incremental probe
                // before publication so no whole-ledger read is hidden there.
                let admission_reads = Arc::new(Mutex::new(BTreeMap::new()));
                let admission_ranges = Arc::new(Mutex::new(Vec::new()));
                let incremental_ops = std::mem::replace(
                    &mut store.ops,
                    Box::new(ReadOps {
                        reads: admission_reads.clone(),
                        ranges: admission_ranges.clone(),
                        changes: Mutex::default(),
                    }),
                );
                let admission_probe = crate::replay::ReplayCostProbe::start().unwrap();
                lease = store.acquire_writer().unwrap();
                assert_eq!(admission_probe.snapshot().full_authority_scans, 2);
                assert_eq!(admission_probe.snapshot().event_decodes, 8);
                drop(admission_probe);
                assert_eq!(
                    *admission_reads.lock().unwrap(),
                    BTreeMap::from([
                        (root.authority_path().join("events.jsonl"), 2),
                        (root.authority_path().join("project.md"), 14),
                        (root.as_path().join(&appended.event().artifacts[0].path), 4),
                        (root.as_path().join(&orphan.artifact_ref().path), 2),
                    ]),
                    "pre/post-flock admission: two full scans plus full Project checks"
                );
                assert!(admission_ranges.lock().unwrap().is_empty());
                store.ops = incremental_ops;
            }
            let next = store
                .publish_current_append(&mut lease, &generation, &appended, &current, &current)
                .unwrap();
            assert_eq!(
                GENERATION_DECODES.get(),
                1,
                "decode only the successor, not the checked predecessor twice"
            );
            let membership = membership_path(&root, &appended.event().artifacts[0]);
            let membership_writes = writes.lock().unwrap()[writes_start..]
                .iter()
                .filter(|path| {
                    path.file_name()
                        .unwrap()
                        .to_string_lossy()
                        .starts_with("artifact-")
                })
                .cloned()
                .collect::<Vec<_>>();
            assert_eq!(
                membership_writes,
                vec![membership.clone()],
                "only affected membership bucket appended"
            );
            assert!(
                ranges
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|(path, _, _)| *path == membership)
            );
            // Simulate the history producer's post-rename/sync retry with a
            // real new reference. It must use the old prefix for deduplication.
            let writes_before = writes.lock().unwrap().len();
            let history = history_index::extend(
                store.ops.as_ref(),
                &store.io_scope,
                &root.authority_path().join(".runtime/history-v1"),
                &generation.history,
                HistoryAnchor {
                    generation_id: next.head().generation_id().as_str().to_owned(),
                    last_sequence: next.head().sequence(),
                    last_digest: next
                        .head()
                        .event_digest()
                        .map(|digest| digest.as_str().to_owned()),
                    byte_boundary: next.head().byte_boundary(),
                    source_inputs_digest: next.manifest.source_inputs_digest.as_str().to_owned(),
                },
                std::slice::from_ref(appended.event()),
                &appended.line,
            )
            .unwrap();
            assert_eq!(history, next.history);
            assert_eq!(
                writes.lock().unwrap().len(),
                writes_before,
                "published retry adds no rows"
            );
            let before_retry = std::fs::read(root.authority_path().join("events.jsonl")).unwrap();
            let retry = store
                .append_current_event(
                    &mut lease,
                    &next,
                    event(operation),
                    Some(writer_artifact(operation - 3)),
                )
                .unwrap();
            assert_eq!(retry.append().receipt(), receipt.receipt());
            assert!(!retry.append().is_new());
            assert!(retry.into_parts().1.unwrap().is_none());
            let mut drift = event(operation);
            drift.payload = CanonicalPayload::new(br#"{"drift":true}"#.to_vec()).unwrap();
            assert_eq!(
                store
                    .append_current_event(
                        &mut lease,
                        &next,
                        drift,
                        Some(writer_artifact(operation - 3))
                    )
                    .unwrap_err()
                    .store_error()
                    .code,
                StoreErrorCode::OperationConflict
            );
            assert_eq!(
                std::fs::read(root.authority_path().join("events.jsonl")).unwrap(),
                before_retry
            );
            assert_eq!(
                GENERATION_DECODES.get(),
                1,
                "Exact/Conflict do not decode again"
            );
            generation = next;
        }
        assert_eq!(
            std::fs::read(
                root.authority_path()
                    .join(".runtime/current-v1/checkpoint.json")
            )
            .unwrap(),
            checkpoint
        );
        let prefix = versions.last().unwrap();
        assert!(
            ranges
                .lock()
                .unwrap()
                .iter()
                .filter(|(path, _, _)| path.ends_with("events.jsonl"))
                .all(|(_, offset, _)| *offset >= prefix.len() as u64),
            "only new suffix/selected operation ranges"
        );
        drop(lease);
        assert!(
            reads
                .lock()
                .unwrap()
                .keys()
                .all(|path| !path.ends_with("catalog.json"))
        );
        ranges.lock().unwrap().clear();
        let references = store.generation_artifact_references(&generation).unwrap();
        assert!(
            ranges.lock().unwrap().iter().all(|(path, _, _)| path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("artifact-")),
            "membership enumeration must not read mixed event locator buckets"
        );
        assert_eq!(
            references.len(),
            3,
            "Project plus two non-owner Survey references"
        );
        assert!(
            !references.contains_key(&orphan.artifact_ref().path),
            "orphan is not referenced membership"
        );
        let (_, oracle) = Store::open_read(root.clone()).unwrap();
        assert_eq!(references, oracle.snapshot().referenced_artifacts);
        assert!(oracle.contains_indexed_prefix(declarations.prefix()));
        let (fresh, generation) = Store::open_current_generation(root.clone(), &producer).unwrap();
        let mut lease = fresh.acquire_writer().unwrap();
        let before_rebuild = fresh.generation_declarations(&generation).unwrap();
        let rebuilt = fresh
            .rebuild_current_generation(&mut lease, &oracle, &producer, &current)
            .unwrap();
        let after_rebuild = fresh.generation_declarations(&rebuilt).unwrap();
        assert_eq!(before_rebuild.prefix(), after_rebuild.prefix());
        let generation = rebuilt;
        assert!(
            !fresh
                .append_current_event(&mut lease, &generation, event(4), Some(writer_artifact(1)))
                .unwrap()
                .append()
                .is_new()
        );
        let oracle = fresh.acquire_read().unwrap();
        assert_eq!(oracle.prefix().last_sequence(), 5);
        assert_eq!(
            generation.head().event_digest(),
            oracle.prefix().last_digest()
        );
        assert_eq!(&oracle.ledger_bytes[..prefix.len()], prefix);
        let mut reference_orphan = event(6);
        reference_orphan.artifacts = vec![orphan.artifact_ref().clone(); 2];
        let (_, appended) = fresh
            .append_current_event(&mut lease, &generation, reference_orphan, None)
            .unwrap()
            .into_parts();
        let next = fresh
            .publish_current_append(
                &mut lease,
                &generation,
                &appended.unwrap().unwrap(),
                &current,
                &current,
            )
            .unwrap();
        let oracle = fresh.acquire_read().unwrap();
        let references = fresh.generation_artifact_references(&next).unwrap();
        assert_eq!(
            references.len(),
            4,
            "first reference adopts the orphan exactly once"
        );
        assert_eq!(references, oracle.snapshot().referenced_artifacts);
        // A different operation reusing an existing reference is a real event,
        // but must not grow membership. This is distinct from operation retry.
        let membership_path = membership_path(&root, orphan.artifact_ref());
        let membership_before = std::fs::read(&membership_path).unwrap();
        let mut repeated = event(8);
        repeated.artifacts.push(orphan.artifact_ref().clone());
        let (_, appended) = fresh
            .append_current_event(&mut lease, &next, repeated, None)
            .unwrap()
            .into_parts();
        let appended = appended.unwrap().unwrap();
        let next = fresh
            .publish_current_append(&mut lease, &next, &appended, &current, &current)
            .unwrap();
        assert_eq!(std::fs::read(&membership_path).unwrap(), membership_before);
        assert_eq!(
            fresh.generation_artifact_references(&next).unwrap(),
            references
        );
        // Every event owner contributes membership at first publication,
        // including later orphan adoption and repeated artifact references.
        for cut in [3, 4, 5, 6, 7] {
            let full = fresh.acquire_read().unwrap().into_prefix_at(cut).unwrap();
            let prefix = fresh
                .generation_prefix_at(&next, cut, full.prefix().byte_boundary())
                .unwrap();
            assert_eq!(
                fresh
                    .generation_artifact_references_at(&next, &prefix)
                    .unwrap(),
                full.snapshot().referenced_artifacts
            );
        }
        let mut wrong = orphan.artifact_ref().clone();
        wrong.raw_digest = sha256(b"wrong artifact bytes");
        let mut draft = event(7);
        draft.artifacts.push(wrong);
        let ledger = fresh.root.authority_path().join("events.jsonl");
        let before = std::fs::read(&ledger).unwrap();
        assert!(
            fresh
                .append_current_event(&mut lease, &next, draft, None)
                .is_err()
        );
        assert_eq!(
            std::fs::read(ledger).unwrap(),
            before,
            "same path with different reference cannot append"
        );
    }

    #[test]
    fn current_writer_rejects_unrelated_drift_and_ledger_replacement_without_blessing_source() {
        for case in [
            "old-artifact",
            "extra-sibling",
            "new-artifact-after-append",
            "ledger-replaced",
            "ledger-shortened",
        ] {
            let (_temp, root, reference, versions) = fixture();
            let (mut store, acquired) = Store::open_read(root.clone()).unwrap();
            let mut lease = store.acquire_writer().unwrap();
            let producer = sha256(b"writer-race-not-domain-proof");
            let current = CanonicalPayload::new(b"{}".to_vec()).unwrap();
            let generation = store
                .rebuild_current_generation(&mut lease, &acquired, &producer, &current)
                .unwrap();
            drop(acquired);
            let ledger = root.authority_path().join("events.jsonl");
            let prefix = versions.last().unwrap();
            let artifact = writer_artifact(1);
            let (point, path, bytes, replace) = match case {
                "old-artifact" => (
                    FaultPoint::AfterPublish,
                    root.as_path().join(&reference.path),
                    b"corrupt".to_vec(),
                    false,
                ),
                "extra-sibling" => (
                    FaultPoint::AfterPublish,
                    root.authority_path().join("surveys/S1/revisions/orphan.md"),
                    b"orphan".to_vec(),
                    false,
                ),
                "new-artifact-after-append" => (
                    FaultPoint::AfterEventSync,
                    root.as_path().join(artifact.reference().unwrap().path),
                    b"corrupt".to_vec(),
                    false,
                ),
                "ledger-replaced" => (
                    FaultPoint::BeforeEventAppend,
                    ledger.clone(),
                    prefix.clone(),
                    true,
                ),
                _ => (
                    FaultPoint::BeforeEventAppend,
                    ledger.clone(),
                    prefix[..prefix.len() - 1].to_vec(),
                    false,
                ),
            };
            let ops = CurrentWriteOps::new();
            *ops.change.lock().unwrap() = Some(CurrentWriteChange {
                point,
                path,
                bytes,
                replace_inode: replace,
            });
            store.ops = Box::new(ops);
            let manifest_path = root
                .authority_path()
                .join(".runtime/current-v1/manifest.json");
            let original_manifest = std::fs::read(&manifest_path).unwrap();
            let mut draft = event(4);
            draft.artifacts.push(reference);
            let result = store.append_current_event(&mut lease, &generation, draft, Some(artifact));
            if case == "new-artifact-after-append" {
                let (receipt, continuation) = result.unwrap().into_parts();
                assert!(receipt.is_new());
                assert_eq!(receipt.receipt().sequence, 4);
                assert_eq!(
                    continuation.unwrap_err().code,
                    StoreErrorCode::ReadSourceChanged
                );
                assert!(std::fs::read(&ledger).unwrap().starts_with(prefix));
            } else {
                let error = result.unwrap_err();
                assert_eq!(
                    error.observation(),
                    crate::error::AppendObservation::NotStarted
                );
                assert_eq!(error.store_error().code, StoreErrorCode::ReadSourceChanged);
                if case != "ledger-shortened" {
                    assert_eq!(std::fs::read(&ledger).unwrap(), *prefix);
                } else {
                    assert_eq!(
                        std::fs::metadata(&ledger).unwrap().len(),
                        prefix.len() as u64 - 1
                    );
                }
            }
            assert_eq!(std::fs::read(manifest_path).unwrap(), original_manifest);
        }
    }

    #[test]
    fn current_writer_durable_publication_failure_requires_rebuild_and_keeps_exact_receipt() {
        let (_temp, root, _, versions) = fixture();
        let (mut store, acquired) = Store::open_read(root.clone()).unwrap();
        let mut lease = store.acquire_writer().unwrap();
        let producer = sha256(b"writer-recovery-not-domain-proof");
        let current = CanonicalPayload::new(b"{}".to_vec()).unwrap();
        let generation = store
            .rebuild_current_generation(&mut lease, &acquired, &producer, &current)
            .unwrap();
        drop(acquired);
        let mut ops = CurrentWriteOps::new();
        ops.fail_manifest = true;
        store.ops = Box::new(ops);
        let (receipt, appended) = store
            .append_current_event(&mut lease, &generation, event(4), None)
            .unwrap()
            .into_parts();
        let appended = appended.unwrap().unwrap();
        // Corruption after durable append must not be blessed by publication
        // from the previously checked candidate. Restore cache bytes only in
        // this fault fixture; the production path never performs read repair.
        let checkpoint_path = root
            .authority_path()
            .join(".runtime/current-v1/checkpoint.json");
        let checkpoint_bytes = std::fs::read(&checkpoint_path).unwrap();
        let durable_before = std::fs::read(root.authority_path().join("events.jsonl")).unwrap();
        std::fs::write(&checkpoint_path, b"corrupt after append").unwrap();
        assert_eq!(
            store
                .publish_current_append(&mut lease, &generation, &appended, &current, &current)
                .unwrap_err()
                .code,
            StoreErrorCode::RecoveryRequired
        );
        assert_eq!(
            std::fs::read(root.authority_path().join("events.jsonl")).unwrap(),
            durable_before
        );
        std::fs::write(checkpoint_path, checkpoint_bytes).unwrap();
        assert_eq!(
            store
                .publish_current_append(&mut lease, &generation, &appended, &current, &current)
                .unwrap_err()
                .code,
            StoreErrorCode::Io
        );
        let committed = std::fs::read(root.authority_path().join("events.jsonl")).unwrap();
        assert!(committed.starts_with(versions.last().unwrap()));
        assert!(
            store
                .append_current_event(&mut lease, &generation, event(4), None)
                .is_err(),
            "stale Missing cannot append twice"
        );
        assert!(Store::open_current_generation(root.clone(), &producer).is_err());
        assert_eq!(
            std::fs::read(root.authority_path().join("events.jsonl")).unwrap(),
            committed
        );
        // Explicit full recovery is separate from normal append and read-only
        // acquisition. No reconstructed caller-supplied continuation is used.
        store.ops = Box::new(StdFileOps);
        let acquired = store.acquire_read().unwrap();
        let rebuilt = store
            .rebuild_current_generation(&mut lease, &acquired, &producer, &current)
            .unwrap();
        let retry = store
            .append_current_event(&mut lease, &rebuilt, event(4), None)
            .unwrap();
        assert_eq!(retry.append().receipt(), receipt.receipt());
        assert!(!retry.append().is_new());
        assert_eq!(
            std::fs::read(root.authority_path().join("events.jsonl")).unwrap(),
            committed
        );
        // Corrupt selected operation bucket is unavailable, never Missing.
        let key = format!("operation:{}", event(9).operation_id.as_str());
        let bucket = &sha256(key.as_bytes()).as_str()[7..9].to_owned();
        std::fs::write(
            root.authority_path()
                .join(format!(".runtime/history-v1/{bucket}.jsonl")),
            b"corrupt",
        )
        .unwrap();
        assert_eq!(
            store
                .append_current_event(&mut lease, &rebuilt, event(9), None)
                .unwrap_err()
                .store_error()
                .code,
            StoreErrorCode::RecoveryRequired
        );
        assert_eq!(
            std::fs::read(root.authority_path().join("events.jsonl")).unwrap(),
            committed
        );
    }

    fn fixture() -> (tempfile::TempDir, StoreRoot, ArtifactRef, Vec<Vec<u8>>) {
        fixture_with_artifact(initial_project())
    }

    // The non-Project variant keeps referenced-body corruption distinct from
    // rejection of the complete Project used to bind this Store.
    fn fixture_with_artifact(
        artifact: ArtifactDraft,
    ) -> (tempfile::TempDir, StoreRoot, ArtifactRef, Vec<Vec<u8>>) {
        let temp = tempfile::tempdir().unwrap();
        let root = StoreRoot::new(temp.path().to_owned());
        let (store, mut lease) = Store::initialize(root.clone(), initial_project()).unwrap();
        let reference = store
            .publish_and_append(&mut lease, artifact, event(1))
            .unwrap()
            .0
            .artifact_ref()
            .clone();
        let ledger = root.authority_path().join("events.jsonl");
        let mut versions = vec![std::fs::read(&ledger).unwrap()];
        for operation in 2..=3 {
            let mut draft = event(operation);
            draft.artifacts.push(reference.clone());
            store.append_event(&mut lease, draft).unwrap();
            versions.push(std::fs::read(&ledger).unwrap());
        }
        drop(lease);
        std::fs::remove_file(root.authority_path().join(".runtime/index.json")).unwrap();
        (temp, root, reference, versions)
    }

    // Deterministic valid Store history setup, not a domain lifecycle or a
    // timed normal-writer benchmark. Each seeded row is checked by full replay.
    fn fixture_stored_event(head: &ChainHead, operation: u64) -> keelume_model::event::StoredEvent {
        let draft = event(operation);
        let mut stored = keelume_model::event::StoredEvent {
            schema_version: 1,
            protocol: keelume_model::NG_PROTOCOL.to_owned(),
            generation_id: fixture_generation(),
            sequence: head.sequence() + 1,
            previous_digest: head.event_digest().cloned(),
            draft_digest: draft.draft_digest().unwrap(),
            operation_id: draft.operation_id,
            actor: draft.actor,
            action: draft.action,
            subjects: draft.subjects,
            artifacts: draft.artifacts,
            payload: draft.payload,
            event_digest: sha256(b"placeholder"),
        };
        stored.event_digest = sha256(&crate::event_codec::stored_preimage(&stored).unwrap());
        stored
    }

    #[test]
    fn current_generation_disk_thresholds_checkpoint_triggering_event_and_reset_journal() {
        use crate::checkpoint::{CHECKPOINT_BYTE_LIMIT, CHECKPOINT_EVENT_LIMIT};

        for case in ["events", "bytes", "oversized-canonical-event"] {
            let (_temp, root, _, _) = fixture();
            let (mut store, acquired) = Store::open_read(root.clone()).unwrap();
            let producer = sha256(b"threshold-test-not-domain-proof");
            let current = CanonicalPayload::new(br#"{"tip":3}"#.to_vec()).unwrap();
            let mut lease = store.acquire_writer().unwrap();
            let initial = store
                .rebuild_current_generation(&mut lease, &acquired, &producer, &current)
                .unwrap();
            let directory = root.authority_path().join(".runtime/current-v1");
            let mut position = initial.manifest.journal.clone();
            let mut journal = Vec::new();
            let mut suffix = Vec::new();
            let mut events = Vec::new();
            let count = match case {
                "events" => CHECKPOINT_EVENT_LIMIT - 1,
                "bytes" => 1,
                _ => 0,
            };
            let seed_delta = if case == "bytes" {
                CanonicalPayload::new(canonical_value(&serde_json::json!({"padding":"x".repeat(CHECKPOINT_BYTE_LIMIT as usize - 4096)})).unwrap()).unwrap()
            } else {
                current.clone()
            };
            for index in 0..count {
                let stored = fixture_stored_event(position.head(), index + 4);
                suffix.extend(canonical_value(&stored).unwrap());
                suffix.push(b'\n');
                let encoded = position
                    .encode_next(&producer, &stored, &seed_delta)
                    .unwrap();
                assert!(
                    !encoded.checkpoint_due(),
                    "setup remains below real threshold"
                );
                journal.extend_from_slice(encoded.bytes());
                position = encoded.next().clone();
                events.push(stored);
            }
            let mut previous = initial;
            if count != 0 {
                StdFileOps
                    .append(
                        &store.io_scope,
                        &root.authority_path().join("events.jsonl"),
                        &suffix,
                    )
                    .unwrap();
                let seed = store.acquire_read().unwrap();
                let inputs = store.source_inputs_digest(&seed.stamps).unwrap();
                let history = history_index::extend(
                    store.ops.as_ref(),
                    &store.io_scope,
                    &root.authority_path().join(".runtime/history-v1"),
                    &previous.history,
                    seed.prefix.history_anchor(&inputs),
                    &events,
                    &suffix,
                )
                .unwrap();
                StdFileOps
                    .atomic_replace(
                        &store.io_scope,
                        &directory,
                        &directory.join("delta.jsonl"),
                        &journal,
                    )
                    .unwrap();
                let mut manifest = previous.manifest.clone();
                manifest.source_inputs_digest = inputs;
                manifest.journal = position;
                manifest.history_digest = history.encoded_digest().unwrap();
                store
                    .publish_generation_manifest(&manifest, &seed.stamps)
                    .unwrap();
                previous = store.acquire_current_generation(&producer).unwrap();
            }
            assert_eq!(previous.deltas().len(), count as usize);
            let prefix = std::fs::read(root.authority_path().join("events.jsonl")).unwrap();
            let mut draft = event(count + 4);
            if case == "oversized-canonical-event" {
                draft.payload = CanonicalPayload::new(
                    canonical_value(
                        &serde_json::json!({"body":"x".repeat(CHECKPOINT_BYTE_LIMIT as usize)}),
                    )
                    .unwrap(),
                )
                .unwrap();
            }
            let (receipt, appended) = store
                .append_current_event(&mut lease, &previous, draft, Some(writer_artifact(1)))
                .unwrap()
                .into_parts();
            let appended = appended.unwrap().unwrap();
            let next_current = CanonicalPayload::new(
                canonical_value(&serde_json::json!({"tip":appended.event().sequence})).unwrap(),
            )
            .unwrap();
            let delta = if case == "bytes" {
                CanonicalPayload::new(
                    canonical_value(&serde_json::json!({"padding":"x".repeat(4096)})).unwrap(),
                )
                .unwrap()
            } else {
                next_current.clone()
            };
            let encoded = previous
                .manifest
                .journal
                .encode_next(&producer, appended.event(), &delta)
                .unwrap();
            assert!(encoded.checkpoint_due());
            if case == "events" {
                assert_eq!(encoded.next().events(), CHECKPOINT_EVENT_LIMIT);
            } else {
                assert!(encoded.next().encoded_bytes() >= CHECKPOINT_BYTE_LIMIT);
            }
            if case == "oversized-canonical-event" {
                assert!(appended.line.len() > CHECKPOINT_BYTE_LIMIT as usize);
            }
            if case == "bytes" {
                let path = membership_path(&root, &appended.event().artifacts[0]);
                let bytes = std::fs::read(&path).unwrap();
                let manifest = std::fs::read(directory.join("manifest.json")).unwrap();
                let durable = std::fs::read(root.authority_path().join("events.jsonl")).unwrap();
                std::fs::write(&path, b"broken").unwrap();
                assert_eq!(
                    store
                        .publish_current_append(
                            &mut lease,
                            &previous,
                            &appended,
                            &delta,
                            &next_current
                        )
                        .unwrap_err()
                        .code,
                    StoreErrorCode::RecoveryRequired
                );
                assert_eq!(
                    std::fs::read(directory.join("manifest.json")).unwrap(),
                    manifest
                );
                assert_eq!(
                    std::fs::read(root.authority_path().join("events.jsonl")).unwrap(),
                    durable
                );
                assert_eq!(
                    appended.event().event_digest,
                    receipt.receipt().event_digest
                );
                std::fs::write(path, bytes).unwrap();
            }
            let next = store
                .publish_current_append(&mut lease, &previous, &appended, &delta, &next_current)
                .unwrap();
            assert_eq!(next.checkpoint().head(), next.head());
            assert_eq!(next.checkpoint().current(), &next_current);
            assert!(next.deltas().is_empty());
            assert_eq!(
                (
                    next.manifest.journal.events(),
                    next.manifest.journal.encoded_bytes()
                ),
                (0, 0)
            );
            assert!(
                std::fs::read(directory.join("delta.jsonl"))
                    .unwrap()
                    .is_empty()
            );
            let latest = store.acquire_read().unwrap();
            assert_eq!(&latest.ledger_bytes[..prefix.len()], prefix);
            assert_eq!(
                store.generation_artifact_references(&next).unwrap(),
                latest.snapshot().referenced_artifacts,
                "rollover includes all journal references and triggering event"
            );
            assert_eq!(
                next.head().event_digest(),
                Some(&receipt.receipt().event_digest)
            );
            if case == "bytes" {
                // A following checkpoint with unchanged membership must not
                // reload or rewrite old references. The prior window already
                // contains the Project and a Survey. This is a cost witness,
                // not a representative performance fixture.
                let mut ops = CurrentWriteOps::new();
                ops.allow_checkpoint = true;
                let reads = ops.reads.reads.clone();
                let ranges = ops.reads.ranges.clone();
                let writes = ops.writes.clone();
                store.ops = Box::new(ops);
                let (_, appended) = store
                    .append_current_event(&mut lease, &next, event(900_001), None)
                    .unwrap()
                    .into_parts();
                let delta = CanonicalPayload::new(
                    canonical_value(
                        &serde_json::json!({"padding":"x".repeat(CHECKPOINT_BYTE_LIMIT as usize)}),
                    )
                    .unwrap(),
                )
                .unwrap();
                let last = store
                    .publish_current_append(
                        &mut lease,
                        &next,
                        &appended.unwrap().unwrap(),
                        &delta,
                        &next_current,
                    )
                    .unwrap();
                assert!(last.deltas().is_empty());
                let membership = |path: &Path| {
                    let name = path.file_name().unwrap().to_string_lossy();
                    name == "catalog.json" || name.starts_with("artifact-")
                };
                assert!(
                    reads.lock().unwrap().keys().all(|path| !membership(path)),
                    "checkpoint with no new reference must not read all membership"
                );
                assert!(
                    ranges
                        .lock()
                        .unwrap()
                        .iter()
                        .all(|(path, _, _)| !membership(path)),
                    "checkpoint with no new reference must not range-read membership"
                );
                assert!(
                    writes.lock().unwrap().iter().all(|path| !membership(path)),
                    "checkpoint with no new reference must not rewrite membership"
                );
                continue;
            }
            assert_eq!(
                Store::open_current_generation(root, &producer)
                    .unwrap()
                    .1
                    .head(),
                next.head()
            );
        }
    }

    // One cache-publication fault, using real disk I/O for its dependencies.
    struct GenerationWriteOps;
    impl FileOps for GenerationWriteOps {
        fn create_dir(&self, scope: &crate::fsops::IoScope, path: &Path) -> Result<(), StoreError> {
            StdFileOps.create_dir(scope, path)
        }
        fn sync_dir(&self, scope: &crate::fsops::IoScope, path: &Path) -> Result<(), StoreError> {
            StdFileOps.sync_dir(scope, path)
        }
        fn sync_file(&self, scope: &crate::fsops::IoScope, path: &Path) -> Result<(), StoreError> {
            StdFileOps.sync_file(scope, path)
        }
        fn read(&self, scope: &crate::fsops::IoScope, path: &Path) -> Result<Vec<u8>, StoreError> {
            StdFileOps.read(scope, path)
        }
        fn append(
            &self,
            scope: &crate::fsops::IoScope,
            path: &Path,
            bytes: &[u8],
        ) -> Result<(), AppendError> {
            StdFileOps.append(scope, path, bytes)
        }
        fn truncate(
            &self,
            scope: &crate::fsops::IoScope,
            _: &Path,
            _: u64,
        ) -> Result<(), StoreError> {
            panic!("no truncate")
        }
        fn write_no_clobber(
            &self,
            scope: &crate::fsops::IoScope,
            _: &Path,
            _: &Path,
            _: &[u8],
            _: bool,
        ) -> Result<NoClobber, StoreError> {
            panic!("no artifact write")
        }
        fn atomic_replace(
            &self,
            scope: &crate::fsops::IoScope,
            directory: &Path,
            path: &Path,
            bytes: &[u8],
        ) -> Result<(), StoreError> {
            if directory.ends_with("current-v1") && path.ends_with("manifest.json") {
                return Err(StoreError::at_path(
                    StoreErrorCode::Io,
                    path,
                    "injected current publication failure",
                ));
            }
            StdFileOps.atomic_replace(scope, directory, path, bytes)
        }
    }

    #[test]
    fn current_attempt_summaries_distinguish_cuts_and_unobserved_owner() {
        use keelume_model::{AttemptId, ObjectRef};

        let (_temp, root, _, _) = fixture();
        let (store, acquired) = Store::open_read(root.clone()).unwrap();
        let producer = sha256(b"summary-seam-not-domain-proof");
        let current = CanonicalPayload::new(b"{}".to_vec()).unwrap();
        let mut lease = store.acquire_writer().unwrap();
        let first = store
            .rebuild_current_generation(&mut lease, &acquired, &producer, &current)
            .unwrap();
        assert!(
            store
                .generation_attempt_summary_tips(&first, SummaryCut::Latest)
                .is_err()
        );
        let first = store
            .rebuild_current_generation_with_attempt_summaries(
                &mut lease,
                &acquired,
                &producer,
                &current,
                Some(&[]),
            )
            .unwrap();
        assert!(
            store
                .generation_attempt_summary_tips(&first, SummaryCut::Latest)
                .unwrap()
                .tips()
                .is_empty()
        );
        let attempt_id = AttemptId::new("T-A01").unwrap();
        let subject = ObjectRef::Attempt {
            attempt_id: attempt_id.clone(),
        };
        let draft = |id| {
            let mut draft = event(id);
            draft.subjects.push(subject.clone());
            draft
        };
        let payload =
            CanonicalPayload::new(br#"{"record_root":"opaque-root-4"}"#.to_vec()).unwrap();
        let change = AttemptSummaryDelta::Changed {
            history_units: None,
            attempt_id,
            payload: payload.clone(),
        };
        let (_, appended) = store
            .append_current_event(&mut lease, &first, draft(4), None)
            .unwrap()
            .into_parts();
        let appended = appended.unwrap().unwrap();
        let second = store
            .publish_current_append_with_attempt_summary(
                &mut lease,
                &first,
                &appended,
                &current,
                &current,
                Some(&change),
            )
            .unwrap();
        // A later non-Attempt mutation may still mention the Attempt subject.
        let (_, appended) = store
            .append_current_event(&mut lease, &second, draft(5), None)
            .unwrap()
            .into_parts();
        let third = store
            .publish_current_append_with_attempt_summary(
                &mut lease,
                &second,
                &appended.unwrap().unwrap(),
                &current,
                &current,
                Some(&AttemptSummaryDelta::Unchanged),
            )
            .unwrap();
        let reads = Arc::new(Mutex::new(BTreeMap::new()));
        let ranges = Arc::new(Mutex::new(Vec::new()));
        let reader = Store::bind_existing(
            root.clone(),
            Box::new(ReadOps {
                reads: reads.clone(),
                ranges: ranges.clone(),
                changes: Mutex::default(),
            }),
        )
        .unwrap();
        let reopened = reader.acquire_current_generation(&producer).unwrap();
        reads.lock().unwrap().clear();
        ranges.lock().unwrap().clear();
        let checkpoint = reader
            .generation_attempt_summary_tips(&reopened, SummaryCut::Checkpoint)
            .unwrap();
        ranges.lock().unwrap().clear();
        let latest = reader
            .generation_attempt_summary_tips(&reopened, SummaryCut::Latest)
            .unwrap();
        assert!(
            ranges.lock().unwrap().iter().all(|(path, _, _)| {
                path.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("summary-")
            }),
            "Latest reads only current summary buckets"
        );
        assert_eq!(checkpoint.as_of_sequence(), 3);
        assert!(checkpoint.tips().is_empty());
        assert_eq!(latest.as_of_sequence(), 5);
        assert_eq!(latest.head(), third.head());
        assert_eq!(
            latest.source_inputs_digest(),
            &third.manifest.source_inputs_digest
        );
        assert_eq!(latest.tips().len(), 1);
        assert_eq!(latest.tips()[0].event_sequence(), 4);
        assert_eq!(latest.tips()[0].payload(), &payload);
        assert!(
            reads
                .lock()
                .unwrap()
                .keys()
                .all(|path| !path.ends_with("events.jsonl"))
        );
        assert!(
            ranges
                .lock()
                .unwrap()
                .iter()
                .all(|(path, _, _)| path.parent().unwrap().ends_with("history-v1")),
            "summary scan never loads canonical bodies"
        );
        assert_eq!(
            reader
                .generation_history_events(&reopened, HistoryKey::Subject(&subject), 0, 10)
                .unwrap()
                .last()
                .unwrap()
                .sequence,
            5
        );

        let directory = root.authority_path().join(".runtime/history-v1");
        let digest = sha256(b"attempt-summary:T-A01");
        let index = &digest.as_str()[7..9];
        let history_bucket = directory.join(format!("{index}.jsonl"));
        let historical = std::fs::read(&history_bucket).unwrap();
        let mut corrupt = historical.clone();
        corrupt[0] ^= 1;
        std::fs::write(&history_bucket, &corrupt).unwrap();
        assert!(
            reader
                .generation_attempt_summary_tips(&reopened, SummaryCut::Checkpoint)
                .is_err()
        );
        assert_eq!(
            reader
                .generation_attempt_summary_tips(&reopened, SummaryCut::Latest)
                .unwrap()
                .tips()[0]
                .payload(),
            &payload,
            "Latest does not claim to audit unread history bytes"
        );
        assert_eq!(
            std::fs::read(&history_bucket).unwrap(),
            corrupt,
            "no history read repair"
        );
        std::fs::write(&history_bucket, historical).unwrap();
        let bucket = directory.join(format!("summary-{index}.jsonl"));
        let saved = std::fs::read(&bucket).unwrap();
        let mut corrupt = saved.clone();
        corrupt[0] ^= 1;
        for bytes in [
            Some(corrupt),
            Some([saved.clone(), b"unpublished\n".to_vec()].concat()),
            None,
        ] {
            match &bytes {
                Some(bytes) => std::fs::write(&bucket, bytes).unwrap(),
                None => std::fs::remove_file(&bucket).unwrap(),
            }
            assert_eq!(
                reader
                    .generation_attempt_summary_tips(&reopened, SummaryCut::Latest)
                    .unwrap_err()
                    .code,
                StoreErrorCode::RecoveryRequired
            );
            assert_eq!(
                reader
                    .generation_publication_summaries(&reopened)
                    .err()
                    .unwrap()
                    .code,
                StoreErrorCode::RecoveryRequired,
                "covered corruption is an error, not an unknown owner"
            );
            assert_eq!(
                std::fs::read(&bucket).ok(),
                bytes,
                "read never repairs cache"
            );
            std::fs::write(&bucket, &saved).unwrap();
        }
        // Existing locator-only callers have not observed the owner. They may
        // preserve history lookup, but must not certify complete summaries.
        let (_, appended) = store
            .append_current_event(&mut lease, &third, draft(6), None)
            .unwrap()
            .into_parts();
        let fourth = store
            .publish_current_append(
                &mut lease,
                &third,
                &appended.unwrap().unwrap(),
                &current,
                &current,
            )
            .unwrap();
        assert!(
            store
                .generation_attempt_summary_tips(&fourth, SummaryCut::Latest)
                .is_err()
        );
        assert_eq!(
            store
                .generation_history_events(
                    &fourth,
                    HistoryKey::Operation(&draft(6).operation_id),
                    0,
                    1
                )
                .unwrap()[0]
                .sequence,
            6
        );
        let canonical = std::fs::read(root.authority_path().join("events.jsonl")).unwrap();
        assert!(canonical.starts_with(&acquired.ledger_bytes));
        let (retry, appended) = store
            .append_current_event(&mut lease, &fourth, draft(6), None)
            .unwrap()
            .into_parts();
        assert!(!retry.is_new() && appended.unwrap().is_none());
        assert_eq!(
            std::fs::read(root.authority_path().join("events.jsonl")).unwrap(),
            canonical
        );
    }

    #[test]
    fn current_evidence_descriptors_preserve_complete_coverage_and_exact_ranges() {
        use crate::history_index::{
            EvidenceSummaryDelta, EvidenceSummarySeed, EvidenceSummarySeedEntry, HistoryReadProbe,
        };
        use keelume_model::{EvidenceId, ObjectRef};
        // Storage contract only. Engine/App witnesses validate actual Evidence.
        let (_temp, root, _, _) = fixture();
        let (store, source) = Store::open_read(root.clone()).unwrap();
        let mut lease = store.acquire_writer().unwrap();
        let producer = sha256(b"evidence-current-store-seam");
        let payload = CanonicalPayload::new(b"{}".to_vec()).unwrap();
        let unknown = store
            .rebuild_current_generation_with_summaries(
                &mut lease,
                &source,
                &producer,
                &payload,
                &CurrentSummarySeed::default(),
            )
            .unwrap();
        assert!(store.generation_evidence_summaries(&unknown).is_err());
        assert!(
            store
                .generation_publication_summaries(&unknown)
                .unwrap()
                .evidence
                .is_none()
        );
        let mut generation = store
            .rebuild_current_generation_with_summaries(
                &mut lease,
                &source,
                &producer,
                &payload,
                &CurrentSummarySeed {
                    effective_folds: None,
                    evidence: Some(EvidenceSummarySeed { records: &[] }),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(
            store
                .generation_evidence_summaries(&generation)
                .unwrap()
                .rows()
                .is_empty()
        );
        let original_prefix = std::fs::read(root.authority_path().join("events.jsonl")).unwrap();
        for sequence in [4, 5] {
            let id = EvidenceId::new(format!("E-{sequence}")).unwrap();
            let mut draft = event(sequence);
            draft.action = keelume_model::ValidatedText::new("record_evidence_v1").unwrap();
            draft.subjects = vec![ObjectRef::Evidence {
                evidence_id: id.clone(),
            }];
            let (_, appended) = store
                .append_current_event(&mut lease, &generation, draft, None)
                .unwrap()
                .into_parts();
            let appended = appended.unwrap().unwrap();
            // An Evidence append cannot claim the complete owner was unchanged.
            assert!(
                store
                    .publish_current_append_with_summaries(
                        &mut lease,
                        &generation,
                        &appended,
                        &payload,
                        &payload,
                        &CurrentSummaryDelta {
                            effective_fold: None,
                            evidence: Some(&EvidenceSummaryDelta::Unchanged),
                            ..Default::default()
                        }
                    )
                    .is_err()
            );
            let row = EvidenceSummarySeedEntry {
                evidence_id: id,
                event_sequence: sequence,
                payload: payload.clone(),
                history_units: 1,
            };
            generation = store
                .publish_current_append_with_summaries(
                    &mut lease,
                    &generation,
                    &appended,
                    &payload,
                    &payload,
                    &CurrentSummaryDelta {
                        effective_fold: None,
                        evidence: Some(&EvidenceSummaryDelta::Observed(&row)),
                        ..Default::default()
                    },
                )
                .unwrap();
        }
        let (reader, reopened) = Store::open_current_generation(root.clone(), &producer).unwrap();
        let probe = HistoryReadProbe::start().unwrap();
        let summaries = reader
            .generation_publication_summaries(&reopened)
            .unwrap()
            .evidence
            .unwrap();
        assert_eq!(probe.snapshot().summary_scans, 1);
        assert_eq!(
            summaries
                .rows()
                .iter()
                .map(|row| row.event_sequence())
                .collect::<Vec<_>>(),
            vec![4, 5]
        );
        let before = probe.snapshot();
        let selected = reader
            .generation_evidence_events(&reopened, &summaries, &[4])
            .unwrap();
        let after = probe.snapshot();
        assert_eq!(selected[0].sequence, 4);
        assert_eq!(
            after.canonical_range_reads - before.canonical_range_reads,
            1
        );
        assert_eq!(after.summary_scans, before.summary_scans);
        assert!(
            reader
                .generation_evidence_events(&reopened, &summaries, &[4, 4])
                .is_err()
        );
        assert!(
            reader
                .generation_evidence_events(&reopened, &summaries, &[3])
                .is_err()
        );
        drop(probe);
        let directory = root.authority_path().join(".runtime/history-v1");
        let digest = sha256(b"evidence-summary:E-4");
        let bucket = directory.join(format!("summary-{}.jsonl", &digest.as_str()[7..9]));
        let saved = std::fs::read(&bucket).unwrap();
        let mut corrupt = saved.clone();
        corrupt[0] ^= 1;
        std::fs::write(&bucket, &corrupt).unwrap();
        assert!(reader.generation_evidence_summaries(&reopened).is_err());
        assert!(reader.generation_publication_summaries(&reopened).is_err());
        assert_eq!(std::fs::read(&bucket).unwrap(), corrupt, "no read repair");
        std::fs::write(&bucket, saved).unwrap();
        let (_, appended) = store
            .append_current_event(&mut lease, &generation, event(6), None)
            .unwrap()
            .into_parts();
        let next = store
            .publish_current_append_with_summaries(
                &mut lease,
                &generation,
                &appended.unwrap().unwrap(),
                &payload,
                &payload,
                &CurrentSummaryDelta {
                    effective_fold: None,
                    evidence: Some(&EvidenceSummaryDelta::Unchanged),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(
            store
                .generation_evidence_summaries(&next)
                .unwrap()
                .rows()
                .len(),
            2
        );
        assert!(
            store
                .generation_evidence_events(&next, &summaries, &[4])
                .is_err(),
            "old-source candidate cannot cross generations"
        );
        let (_, appended) = store
            .append_current_event(&mut lease, &next, event(7), None)
            .unwrap()
            .into_parts();
        let uncovered = store
            .publish_current_append(
                &mut lease,
                &next,
                &appended.unwrap().unwrap(),
                &payload,
                &payload,
            )
            .unwrap();
        assert!(store.generation_evidence_summaries(&uncovered).is_err());
        assert!(
            store
                .generation_publication_summaries(&uncovered)
                .unwrap()
                .evidence
                .is_none()
        );
        assert!(
            std::fs::read(root.authority_path().join("events.jsonl"))
                .unwrap()
                .starts_with(&original_prefix)
        );
    }

    #[test]
    fn current_release_descriptors_require_complete_namespace_coverage() {
        use crate::history_index::{
            HistoryReadProbe, ReleaseSummaryDelta, ReleaseSummarySeedEntry,
        };
        // Storage completeness and ranges only; Engine validates dispositions.
        let (_temp, root, _, _) = fixture();
        let (store, source) = Store::open_read(root.clone()).unwrap();
        let mut lease = store.acquire_writer().unwrap();
        let producer = sha256(b"release-current-store-seam");
        let payload = CanonicalPayload::new(b"{}".to_vec()).unwrap();
        let unknown = store
            .rebuild_current_generation_with_summaries(
                &mut lease,
                &source,
                &producer,
                &payload,
                &CurrentSummarySeed::default(),
            )
            .unwrap();
        assert!(store.generation_release_summaries(&unknown).is_err());
        assert!(
            store
                .generation_publication_summaries(&unknown)
                .unwrap()
                .release
                .is_none()
        );
        let mut generation = store
            .rebuild_current_generation_with_summaries(
                &mut lease,
                &source,
                &producer,
                &payload,
                &CurrentSummarySeed {
                    effective_folds: None,
                    release: Some(&[]),
                    ..Default::default()
                },
            )
            .unwrap();
        let empty = store.generation_release_summaries(&generation).unwrap();
        assert!(empty.rows().is_empty());
        assert!(
            store
                .generation_latest_release_event(&generation, &empty)
                .unwrap()
                .is_none()
        );
        for (sequence, action) in [
            (4, "keelume.release.reconciled.v1"),
            (5, "keelume.release.unknown.v1"),
        ] {
            let mut draft = event(sequence);
            draft.action = keelume_model::ValidatedText::new(action).unwrap();
            draft.subjects.clear(); // Namespace coverage cannot rely on Project subjects.
            let (_, appended) = store
                .append_current_event(&mut lease, &generation, draft, None)
                .unwrap()
                .into_parts();
            let appended = appended.unwrap().unwrap();
            assert!(
                store
                    .publish_current_append_with_summaries(
                        &mut lease,
                        &generation,
                        &appended,
                        &payload,
                        &payload,
                        &CurrentSummaryDelta {
                            effective_fold: None,
                            release: Some(&ReleaseSummaryDelta::Unchanged),
                            ..Default::default()
                        },
                    )
                    .is_err()
            );
            let row = ReleaseSummarySeedEntry {
                event_sequence: sequence,
                record_root: sha256(action.as_bytes()),
                history_units: 1,
            };
            generation = store
                .publish_current_append_with_summaries(
                    &mut lease,
                    &generation,
                    &appended,
                    &payload,
                    &payload,
                    &CurrentSummaryDelta {
                        effective_fold: None,
                        release: Some(&ReleaseSummaryDelta::Observed(&row)),
                        ..Default::default()
                    },
                )
                .unwrap();
        }
        let (reader, reopened) = Store::open_current_generation(root.clone(), &producer).unwrap();
        let probe = HistoryReadProbe::start().unwrap();
        let rows = reader
            .generation_publication_summaries(&reopened)
            .unwrap()
            .release
            .unwrap();
        assert_eq!(probe.snapshot().summary_scans, 1);
        assert_eq!(
            rows.rows()
                .iter()
                .map(|row| row.event_sequence())
                .collect::<Vec<_>>(),
            vec![4, 5]
        );
        let before = probe.snapshot();
        let latest = reader
            .generation_latest_release_event(&reopened, &rows)
            .unwrap()
            .unwrap();
        assert_eq!(latest.sequence, 5);
        assert_eq!(
            probe.snapshot().canonical_range_reads - before.canonical_range_reads,
            1
        );
        assert_eq!(probe.snapshot().summary_scans, before.summary_scans);
        drop(probe);
        let (_, appended) = store
            .append_current_event(&mut lease, &generation, event(6), None)
            .unwrap()
            .into_parts();
        let uncovered = store
            .publish_current_append(
                &mut lease,
                &generation,
                &appended.unwrap().unwrap(),
                &payload,
                &payload,
            )
            .unwrap();
        assert!(store.generation_release_summaries(&uncovered).is_err());
        assert!(
            store
                .generation_latest_release_event(&uncovered, &rows)
                .is_err(),
            "old candidate cannot cross sources"
        );
        assert!(
            store
                .generation_publication_summaries(&uncovered)
                .unwrap()
                .release
                .is_none()
        );
        // A failed explicit rebuild can invalidate its runtime checkpoint.
        // Exercise this destructive negative control after the live-generation
        // assertions; do not assume the old cache remains usable afterward.
        let source = store.acquire_read().unwrap();
        assert!(
            store
                .rebuild_current_generation_with_summaries(
                    &mut lease,
                    &source,
                    &producer,
                    &payload,
                    &CurrentSummarySeed {
                        effective_folds: None,
                        release: Some(&[]),
                        ..Default::default()
                    },
                )
                .is_err(),
            "seed cannot certify missed Release events as empty"
        );
    }

    #[test]
    fn current_finding_summaries_bind_coverage_and_share_one_scan() {
        use crate::history_index::{
            FindingSummaryDelta, FindingSummarySeed, FindingSummarySeedEntry, HistoryReadProbe,
            PlanningSummaryDelta, PlanningSummarySeed, WorkPackageSpecSummaryDelta,
            WorkPackageSpecSummarySeed,
        };
        use keelume_model::{FindingId, ObjectRef};
        // Storage/source contract only: opaque owner payloads, not synthetic
        // approvals. Domain equivalence is covered by the App Finding family.
        let (_temp, root, _, _) = fixture();
        let (store, source) = Store::open_read(root.clone()).unwrap();
        let mut lease = store.acquire_writer().unwrap();
        let producer = sha256(b"finding-current-store-seam");
        let payload = CanonicalPayload::new(b"{}".to_vec()).unwrap();
        let seed = |findings| CurrentSummarySeed {
            effective_folds: None,
            evidence: None,
            release: None,
            attempts: Some(&[]),
            planning: Some(PlanningSummarySeed {
                revisions: &[],
                last_event_sequence: None,
            }),
            work_package_spec: Some(WorkPackageSpecSummarySeed {
                roots: &[],
                last_event_sequence: None,
            }),
            findings,
        };
        let unknown = store
            .rebuild_current_generation_with_summaries(
                &mut lease,
                &source,
                &producer,
                &payload,
                &seed(None),
            )
            .unwrap();
        assert!(
            store
                .generation_finding_summaries(&unknown)
                .unwrap_err()
                .detail
                .contains("Finding")
        );
        assert!(
            store
                .generation_publication_summaries(&unknown)
                .unwrap()
                .finding
                .is_none()
        );
        let mut generation = store
            .rebuild_current_generation_with_summaries(
                &mut lease,
                &source,
                &producer,
                &payload,
                &seed(Some(FindingSummarySeed {
                    tips: &[],
                    last_event_sequence: None,
                })),
            )
            .unwrap();
        let (_, empty) = store.generation_finding_summaries(&generation).unwrap();
        assert!(empty.tips().is_empty());
        assert!(
            store
                .generation_publication_summaries(&generation)
                .unwrap()
                .finding
                .unwrap()
                .tips()
                .is_empty()
        );
        let first = FindingId::new("F-001").unwrap();
        let second = FindingId::new("F-002").unwrap();
        let mut latest = Vec::new();
        for (sequence, id) in [(4, &first), (5, &second), (6, &first)] {
            let mut draft = event(sequence);
            draft.action = keelume_model::ValidatedText::new("finding.record.v1").unwrap();
            draft.subjects = vec![ObjectRef::Finding {
                finding_id: id.clone(),
            }];
            let (_, appended) = store
                .append_current_event(&mut lease, &generation, draft, None)
                .unwrap()
                .into_parts();
            let appended = appended.unwrap().unwrap();
            let row = FindingSummarySeedEntry {
                finding_id: id.clone(),
                event_sequence: sequence,
                payload: CanonicalPayload::new(format!("{{\"version\":{sequence}}}").into_bytes())
                    .unwrap(),
            };
            fn deltas<'a>(finding: Option<&'a FindingSummaryDelta<'a>>) -> CurrentSummaryDelta<'a> {
                CurrentSummaryDelta {
                    effective_fold: None,
                    evidence: None,
                    release: None,
                    attempt: Some(&AttemptSummaryDelta::Unchanged),
                    planning: Some(&PlanningSummaryDelta::Unchanged),
                    work_package_spec: Some(&WorkPackageSpecSummaryDelta::Unchanged),
                    finding,
                }
            }
            assert!(
                store
                    .publish_current_append_with_summaries(
                        &mut lease,
                        &generation,
                        &appended,
                        &payload,
                        &payload,
                        &deltas(Some(&FindingSummaryDelta::Unchanged))
                    )
                    .is_err()
            );
            let wrong = FindingSummarySeedEntry {
                finding_id: FindingId::new("F-OTHER").unwrap(),
                event_sequence: sequence,
                payload: row.payload.clone(),
            };
            assert!(
                store
                    .publish_current_append_with_summaries(
                        &mut lease,
                        &generation,
                        &appended,
                        &payload,
                        &payload,
                        &deltas(Some(&FindingSummaryDelta::Observed(&wrong)))
                    )
                    .is_err()
            );
            let next = store
                .publish_current_append_with_summaries(
                    &mut lease,
                    &generation,
                    &appended,
                    &payload,
                    &payload,
                    &deltas(Some(&FindingSummaryDelta::Observed(&row))),
                )
                .unwrap();
            // Exercise history publication's exact retry boundary. A complete
            // current publication deliberately rejects a stale generation;
            // command retry uses operation-first lookup, not this mutation API.
            let retry = history_index::extend_with_summaries(
                store.ops.as_ref(),
                &store.io_scope,
                &root.authority_path().join(".runtime/history-v1"),
                &generation.history,
                HistoryAnchor {
                    generation_id: next.head().generation_id().as_str().to_owned(),
                    last_sequence: next.head().sequence(),
                    last_digest: Some(appended.event.event_digest.as_str().into()),
                    byte_boundary: next.head().byte_boundary(),
                    source_inputs_digest: next.manifest.source_inputs_digest.as_str().into(),
                },
                std::slice::from_ref(&appended.event),
                &appended.line,
                &deltas(Some(&FindingSummaryDelta::Observed(&row))),
            )
            .unwrap();
            assert_eq!(
                retry.encoded_digest().unwrap(),
                next.history.encoded_digest().unwrap()
            );
            generation = next;
            latest.retain(|old: &FindingSummarySeedEntry| old.finding_id != row.finding_id);
            latest.push(row);
        }
        let probe = HistoryReadProbe::start().unwrap();
        let (_, summary) = store.generation_finding_summaries(&generation).unwrap();
        assert_eq!(summary.tips().len(), 2);
        assert_eq!(summary.tips()[0].finding_id(), &first);
        assert_eq!(summary.tips()[0].event_sequence(), 6);
        assert_eq!(summary.tips()[1].finding_id(), &second);
        let events = store
            .generation_finding_events(&generation, &summary, &[first.clone(), second.clone()])
            .unwrap();
        assert_eq!(
            events
                .iter()
                .map(|event| event.sequence)
                .collect::<Vec<_>>(),
            vec![6, 5]
        );
        assert_eq!(events[0].event_digest, *summary.tips()[0].event_digest());
        let work = probe.snapshot();
        assert_eq!(work.summary_scans, 1);
        assert_eq!(work.current_summary_bucket_reads, 256);
        assert_eq!(work.decoded_locator_rows, 0);
        assert_eq!(work.canonical_range_reads, 2);
        eprintln!("finding-store-summary work={work:?}");
        drop(probe);
        let digests = store
            .generation_finding_event_digests(
                &generation,
                &summary,
                &[second.clone(), first.clone()],
            )
            .unwrap();
        assert_eq!(digests.len(), 3);
        assert_eq!(digests[1], events[1].event_digest);
        assert_eq!(digests[2], events[0].event_digest);
        assert!(
            store
                .generation_finding_event_digests(
                    &generation,
                    &summary,
                    &[first.clone(), first.clone()]
                )
                .is_err()
        );
        let ledger = std::fs::read(root.authority_path().join("events.jsonl")).unwrap();
        let boundary = ledger
            .split_inclusive(|byte| *byte == b'\n')
            .take(5)
            .map(|line| line.len() as u64)
            .sum();
        let prefix = store
            .generation_prefix_at(&generation, 5, boundary)
            .unwrap();
        let historical = store
            .generation_finding_summaries_at(&generation, &prefix)
            .unwrap();
        assert_eq!(historical.as_of_sequence(), 5);
        let historical_events = store
            .generation_finding_events(&generation, &historical, &[first.clone(), second.clone()])
            .unwrap();
        assert_eq!(
            historical_events
                .iter()
                .map(|event| event.sequence)
                .collect::<Vec<_>>(),
            vec![4, 5]
        );
        assert_ne!(
            historical.tips()[0].event_digest(),
            summary.tips()[0].event_digest()
        );
        assert_eq!(
            store
                .generation_finding_event_digests(
                    &generation,
                    &historical,
                    &[first.clone(), second.clone()]
                )
                .unwrap(),
            digests[..2]
        );
        assert!(
            store
                .generation_finding_events(&generation, &summary, &[first.clone(), first.clone()])
                .is_err()
        );
        assert!(
            store
                .generation_finding_events(
                    &generation,
                    &summary,
                    &[FindingId::new("F-MISSING").unwrap()]
                )
                .is_err()
        );
        for sequence in [7, 8] {
            let mut unrelated = event(sequence);
            unrelated.subjects = vec![ObjectRef::Finding {
                finding_id: first.clone(),
            }];
            let (_, appended) = store
                .append_current_event(&mut lease, &generation, unrelated, None)
                .unwrap()
                .into_parts();
            generation = store
                .publish_current_append_with_summaries(
                    &mut lease,
                    &generation,
                    &appended.unwrap().unwrap(),
                    &payload,
                    &payload,
                    &CurrentSummaryDelta {
                        effective_fold: None,
                        attempt: Some(&AttemptSummaryDelta::Unchanged),
                        planning: Some(&PlanningSummaryDelta::Unchanged),
                        work_package_spec: Some(&WorkPackageSpecSummaryDelta::Unchanged),
                        finding: (sequence == 8).then_some(&FindingSummaryDelta::Unchanged),
                        evidence: None,
                        release: None,
                    },
                )
                .unwrap();
            assert!(
                store
                    .generation_finding_summaries(&generation)
                    .unwrap_err()
                    .detail
                    .contains("Finding")
            );
            assert!(
                store
                    .generation_publication_summaries(&generation)
                    .unwrap()
                    .finding
                    .is_none()
            );
        }
        assert!(
            store
                .generation_finding_events(&generation, &summary, &[first.clone()])
                .is_err()
        );
        assert!(
            store
                .generation_finding_event_digests(&generation, &summary, &[first.clone()])
                .is_err()
        );
        let rebuilt_source = store.acquire_read().unwrap();
        assert!(
            store
                .rebuild_current_generation_with_summaries(
                    &mut lease,
                    &rebuilt_source,
                    &producer,
                    &payload,
                    &seed(Some(FindingSummarySeed {
                        tips: &[],
                        last_event_sequence: None
                    }))
                )
                .is_err()
        );
        let generation = store
            .rebuild_current_generation_with_summaries(
                &mut lease,
                &rebuilt_source,
                &producer,
                &payload,
                &seed(Some(FindingSummarySeed {
                    tips: &latest,
                    last_event_sequence: Some(6),
                })),
            )
            .unwrap();
        let canonical = std::fs::read(root.authority_path().join("events.jsonl")).unwrap();
        drop(lease);
        drop(store);
        let store = Store::open(root.clone()).unwrap();
        let (_, summary) = store.generation_finding_summaries(&generation).unwrap();
        assert_eq!(summary.tips().len(), 2);
        assert_eq!(
            store
                .generation_finding_event_digests(
                    &generation,
                    &summary,
                    &[first.clone(), second.clone()]
                )
                .unwrap(),
            digests
        );
        assert_eq!(
            store
                .generation_finding_events(&generation, &summary, &[first])
                .unwrap()[0]
                .sequence,
            6
        );
        assert_eq!(
            std::fs::read(root.authority_path().join("events.jsonl")).unwrap(),
            canonical
        );
    }

    #[test]
    fn current_work_package_spec_roots_bind_cuts_review_tips_and_owner_coverage() {
        use crate::history_index::{
            WorkPackageSpecRootSummary, WorkPackageSpecSummaryDelta, WorkPackageSpecSummaryKey,
            WorkPackageSpecSummarySeed,
        };
        use keelume_model::{ObjectRef, Revision, WorkPackageId};

        // Real Store append/rebuild/range reads, opaque Engine roots. This is
        // not a WorkPackageSpec approval lifecycle or a fabricated domain witness.
        let (_temp, root, _, _) = fixture();
        let (store, source) = Store::open_read(root.clone()).unwrap();
        let mut lease = store.acquire_writer().unwrap();
        let producer = sha256(b"work_package-spec-root-store-seam");
        let payload = CanonicalPayload::new(b"{}".to_vec()).unwrap();
        let generation = store
            .rebuild_current_generation(&mut lease, &source, &producer, &payload)
            .unwrap();
        assert!(
            store
                .generation_work_package_spec_summary_rows(&generation, SummaryCut::Latest)
                .is_err()
        );
        let mut generation = store
            .rebuild_current_generation_with_summaries(
                &mut lease,
                &source,
                &producer,
                &payload,
                &CurrentSummarySeed {
                    effective_folds: None,
                    work_package_spec: Some(WorkPackageSpecSummarySeed {
                        roots: &[],
                        last_event_sequence: None,
                    }),
                    planning: Some(crate::history_index::PlanningSummarySeed {
                        revisions: &[],
                        last_event_sequence: None,
                    }),
                    ..Default::default()
                },
            )
            .unwrap();
        let empty = store
            .generation_work_package_spec_summary_rows(&generation, SummaryCut::Latest)
            .unwrap();
        assert!(
            store
                .generation_work_package_spec_events_before(&generation, &[1, 4])
                .unwrap()
                .is_empty()
        );
        assert!(empty.rows().roots.is_empty() && empty.rows().last_event.is_none());
        assert_eq!(empty.as_of_sequence(), 3);
        assert!(
            store.generation_current_summaries(&generation).is_err(),
            "Attempt is unobserved, not known-empty"
        );
        let (planning, work_packages) = store.generation_readiness_summaries(&generation).unwrap();
        assert!(planning.rows().revisions.is_empty() && work_packages.rows().roots.is_empty());
        let revision = |number| WorkPackageSpecSummaryKey::Revision {
            work_package_id: WorkPackageId::new("T").unwrap(),
            revision: Revision::new(number).unwrap(),
        };
        let review = |packet| WorkPackageSpecSummaryKey::Review {
            candidate_root: sha256(b"candidate"),
            packet_root: sha256(&[packet]),
        };
        let owner_event = |sequence: u64, key: &WorkPackageSpecSummaryKey| {
            let mut draft = event(sequence);
            draft.action = ValidatedText::new("keelume.work_package_spec.store_fixture").unwrap();
            if let WorkPackageSpecSummaryKey::Revision {
                work_package_id,
                revision,
            } = key
            {
                draft.subjects.push(ObjectRef::WorkPackageSpecRevision {
                    work_package_id: work_package_id.clone(),
                    revision: *revision,
                });
            }
            draft
        };
        let mut roots = Vec::new();
        for (index, key) in [revision(1), revision(2), review(1), review(2)]
            .into_iter()
            .enumerate()
        {
            let sequence = index as u64 + 4;
            let row = WorkPackageSpecRootSummary {
                key,
                event_sequence: sequence,
                root: sha256(&[sequence as u8]),
            };
            let (_, append) = store
                .append_current_event(
                    &mut lease,
                    &generation,
                    owner_event(sequence, &row.key),
                    None,
                )
                .unwrap()
                .into_parts();
            let appended = append.unwrap().unwrap();
            let before = std::fs::read(
                root.authority_path()
                    .join(".runtime/history-v1/manifest.json"),
            )
            .unwrap();
            assert!(
                store
                    .publish_current_append_with_summaries(
                        &mut lease,
                        &generation,
                        &appended,
                        &payload,
                        &payload,
                        &CurrentSummaryDelta {
                            effective_fold: None,
                            work_package_spec: Some(&WorkPackageSpecSummaryDelta::Unchanged),
                            ..Default::default()
                        },
                    )
                    .is_err(),
                "an owner event cannot be passed as unchanged"
            );
            let mut wrong = row.clone();
            wrong.event_sequence += 1;
            assert!(
                store
                    .publish_current_append_with_summaries(
                        &mut lease,
                        &generation,
                        &appended,
                        &payload,
                        &payload,
                        &CurrentSummaryDelta {
                            effective_fold: None,
                            work_package_spec: Some(&WorkPackageSpecSummaryDelta::Observed(&wrong)),
                            ..Default::default()
                        },
                    )
                    .is_err()
            );
            assert_eq!(
                std::fs::read(
                    root.authority_path()
                        .join(".runtime/history-v1/manifest.json")
                )
                .unwrap(),
                before
            );
            generation = store
                .publish_current_append_with_summaries(
                    &mut lease,
                    &generation,
                    &appended,
                    &payload,
                    &payload,
                    &CurrentSummaryDelta {
                        effective_fold: None,
                        work_package_spec: Some(&WorkPackageSpecSummaryDelta::Observed(&row)),
                        ..Default::default()
                    },
                )
                .unwrap();
            roots.push(row);
        }
        let acquired = store.acquire_read().unwrap();
        let directory = root.authority_path().join(".runtime/history-v1");
        let manifest_before = std::fs::read(directory.join("manifest.json")).unwrap();
        let anchor = acquired
            .prefix
            .history_anchor(&store.source_inputs_digest(&acquired.stamps).unwrap());
        let mut wrong_subject = roots.clone();
        wrong_subject[0].key = revision(9);
        let mut wrong_owner = roots.clone();
        wrong_owner[0].event_sequence = 3;
        for (bad, last) in [
            (vec![], None),
            (roots.clone(), Some(6)),
            (roots.clone(), Some(8)),
            (
                vec![roots[0].clone(), roots[0].clone(), roots[3].clone()],
                Some(7),
            ),
            (wrong_subject, Some(7)),
            (wrong_owner, Some(7)),
        ] {
            assert!(
                history_index::rebuild_with_summaries(
                    &StdFileOps,
                    &store.io_scope,
                    &directory,
                    anchor.clone(),
                    &acquired.snapshot.events,
                    &acquired.ledger_bytes,
                    &CurrentSummarySeed {
                        effective_folds: None,
                        work_package_spec: Some(WorkPackageSpecSummarySeed {
                            roots: &bad,
                            last_event_sequence: last
                        }),
                        ..Default::default()
                    },
                )
                .is_err()
            );
            assert_eq!(
                std::fs::read(directory.join("manifest.json")).unwrap(),
                manifest_before
            );
        }
        generation = store
            .rebuild_current_generation_with_summaries(
                &mut lease,
                &acquired,
                &producer,
                &payload,
                &CurrentSummarySeed {
                    effective_folds: None,
                    work_package_spec: Some(WorkPackageSpecSummarySeed {
                        roots: &roots,
                        last_event_sequence: Some(7),
                    }),
                    ..Default::default()
                },
            )
            .unwrap();
        let corrected = WorkPackageSpecRootSummary {
            key: review(1),
            event_sequence: 8,
            root: sha256(b"new review result"),
        };
        let (_, append) = store
            .append_current_event(
                &mut lease,
                &generation,
                owner_event(8, &corrected.key),
                None,
            )
            .unwrap()
            .into_parts();
        let appended = append.unwrap().unwrap();
        let old = generation;
        generation = store
            .publish_current_append_with_summaries(
                &mut lease,
                &old,
                &appended,
                &payload,
                &payload,
                &CurrentSummaryDelta {
                    effective_fold: None,
                    work_package_spec: Some(&WorkPackageSpecSummaryDelta::Observed(&corrected)),
                    ..Default::default()
                },
            )
            .unwrap();
        let history_bytes = (0..256)
            .map(|i| std::fs::read(directory.join(format!("{i:02x}.jsonl"))).unwrap())
            .collect::<Vec<_>>();
        // History publication retry uses its exact old/new cuts. The public
        // generation publisher correctly rejects a superseded generation.
        history_index::extend_with_summaries(
            &StdFileOps,
            &store.io_scope,
            &directory,
            &old.history,
            HistoryAnchor {
                generation_id: generation.head().generation_id().as_str().to_owned(),
                last_sequence: generation.head().sequence(),
                last_digest: generation
                    .head()
                    .event_digest()
                    .map(|digest| digest.as_str().into()),
                byte_boundary: generation.head().byte_boundary(),
                source_inputs_digest: generation.manifest.source_inputs_digest.as_str().into(),
            },
            std::slice::from_ref(appended.event()),
            &appended.line,
            &CurrentSummaryDelta {
                effective_fold: None,
                work_package_spec: Some(&WorkPackageSpecSummaryDelta::Observed(&corrected)),
                ..Default::default()
            },
        )
        .unwrap();
        for (i, bytes) in history_bytes.iter().enumerate() {
            assert_eq!(
                &std::fs::read(directory.join(format!("{i:02x}.jsonl"))).unwrap(),
                bytes
            );
        }
        let reads = Arc::new(Mutex::new(BTreeMap::new()));
        let ranges = Arc::new(Mutex::new(Vec::new()));
        let reader = Store::bind_existing(
            root.clone(),
            Box::new(ReadOps {
                reads: reads.clone(),
                ranges: ranges.clone(),
                changes: Mutex::default(),
            }),
        )
        .unwrap();
        let reopened = reader.acquire_current_generation(&producer).unwrap();
        reads.lock().unwrap().clear();
        ranges.lock().unwrap().clear();
        let checkpoint = reader
            .generation_work_package_spec_summary_rows(&reopened, SummaryCut::Checkpoint)
            .unwrap();
        let latest = reader
            .generation_work_package_spec_summary_rows(&reopened, SummaryCut::Latest)
            .unwrap();
        assert_eq!(checkpoint.as_of_sequence(), 7);
        assert_eq!(latest.as_of_sequence(), 8);
        assert_eq!(latest.head(), generation.head());
        assert_eq!(
            latest.source_inputs_digest(),
            &generation.manifest.source_inputs_digest
        );
        let mut expected_checkpoint = roots.clone();
        expected_checkpoint.sort_by(|a, b| a.key.cmp(&b.key));
        assert_eq!(checkpoint.rows().roots, expected_checkpoint);
        let mut expected = roots.clone();
        expected[2] = corrected.clone();
        expected.sort_by(|a, b| a.key.cmp(&b.key));
        assert_eq!(latest.rows().roots, expected);
        assert_eq!(checkpoint.rows().last_event.as_ref().unwrap().sequence, 7);
        let last = latest.rows().last_event.as_ref().unwrap();
        assert_eq!(last.sequence, 8);
        assert_eq!(last.operation_id, event(8).operation_id);
        assert_eq!(Some(&last.event_digest), generation.head().event_digest());
        // Two source guards for each of the two compact summary reads.
        assert_full_reads(&reads, &root, &[("project.md", 4)]);
        assert!(
            ranges
                .lock()
                .unwrap()
                .iter()
                .all(|(path, _, _)| path.parent().unwrap().ends_with("history-v1"))
        );
        ranges.lock().unwrap().clear();
        reads.lock().unwrap().clear();
        assert_eq!(
            reader
                .generation_work_package_spec_event(&reopened, &latest, Some(&revision(1)))
                .unwrap()
                .unwrap()
                .sequence,
            4
        );
        assert_eq!(
            reader
                .generation_work_package_spec_event(&reopened, &latest, None)
                .unwrap()
                .unwrap()
                .sequence,
            8
        );
        assert_eq!(
            reader
                .generation_work_package_spec_event(&reopened, &checkpoint, None)
                .unwrap()
                .unwrap()
                .sequence,
            7
        );
        assert!(
            reader
                .generation_work_package_spec_event(&reopened, &latest, Some(&revision(99)))
                .unwrap()
                .is_none()
        );
        assert!(
            reader
                .generation_work_package_spec_event(&reopened, &empty, None)
                .is_err(),
            "wrong source summary"
        );
        // Four valid summary requests check Project before/after; the wrong
        // source summary is refused after its first identity check.
        assert_full_reads(&reads, &root, &[("project.md", 9)]);
        let observed = ranges.lock().unwrap();
        assert_eq!(observed.len(), 3);
        assert!(
            observed
                .iter()
                .all(|(path, _, _)| path.ends_with("events.jsonl")),
            "already acquired locators do not reopen history buckets"
        );
        drop(observed);
        // Boundaries are ledger coordinates, not a Review-chain ordinal.
        // Superseded review(1) at 6 remains observable after correction at 8.
        ranges.lock().unwrap().clear();
        reads.lock().unwrap().clear();
        let demands = [9, 8, 7, 6, 5, 4, 9];
        let predecessors = reader
            .generation_work_package_spec_events_before(&reopened, &demands)
            .unwrap();
        assert_eq!(
            predecessors.iter().map(|e| e.sequence).collect::<Vec<_>>(),
            vec![4, 5, 6, 7, 8]
        );
        assert_full_reads(&reads, &root, &[("project.md", 2)]);
        let observed = ranges.lock().unwrap();
        assert_eq!(
            observed
                .iter()
                .filter(|(p, _, _)| p.ends_with("events.jsonl"))
                .count(),
            5
        );
        assert_eq!(
            observed
                .iter()
                .filter(|(p, _, _)| p.parent().unwrap().ends_with("history-v1"))
                .count(),
            1
        );
        drop(observed);
        for invalid in [0, 10] {
            assert!(
                reader
                    .generation_work_package_spec_events_before(&reopened, &[invalid])
                    .is_err()
            );
        }
        let bucket = history_bytes
            .iter()
            .position(|bytes| !bytes.is_empty())
            .unwrap();
        let path = directory.join(format!("{bucket:02x}.jsonl"));
        std::fs::write(&path, b"broken\n").unwrap();
        assert_eq!(
            reader
                .generation_work_package_spec_summary_rows(&reopened, SummaryCut::Checkpoint)
                .unwrap_err()
                .code,
            StoreErrorCode::RecoveryRequired
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            b"broken\n",
            "no read-side repair"
        );
        assert_eq!(
            reader
                .generation_work_package_spec_summary_rows(&reopened, SummaryCut::Latest)
                .unwrap()
                .rows()
                .roots,
            expected
        );
        std::fs::write(&path, &history_bytes[bucket]).unwrap();
        let compact_path = directory.join(format!("summary-{bucket:02x}.jsonl"));
        let compact_bytes = std::fs::read(&compact_path).unwrap();
        std::fs::write(&compact_path, b"broken\n").unwrap();
        assert!(
            reader
                .generation_work_package_spec_summary_rows(&reopened, SummaryCut::Latest)
                .is_err()
        );
        assert_eq!(std::fs::read(&compact_path).unwrap(), b"broken\n");
        std::fs::write(&compact_path, compact_bytes).unwrap();
        let (_, append) = store
            .append_current_event(&mut lease, &generation, event(9), None)
            .unwrap()
            .into_parts();
        generation = store
            .publish_current_append_with_summaries(
                &mut lease,
                &generation,
                &append.unwrap().unwrap(),
                &payload,
                &payload,
                &CurrentSummaryDelta {
                    effective_fold: None,
                    work_package_spec: Some(&WorkPackageSpecSummaryDelta::Unchanged),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(
            store
                .generation_work_package_spec_summary_rows(&generation, SummaryCut::Latest)
                .unwrap()
                .rows()
                .roots,
            expected
        );
        let (_, append) = store
            .append_current_event(&mut lease, &generation, event(10), None)
            .unwrap()
            .into_parts();
        generation = store
            .publish_current_append(
                &mut lease,
                &generation,
                &append.unwrap().unwrap(),
                &payload,
                &payload,
            )
            .unwrap();
        assert!(
            store
                .generation_work_package_spec_summary_rows(&generation, SummaryCut::Latest)
                .is_err(),
            "unobserved publisher loses coverage"
        );
        assert!(
            store
                .generation_work_package_spec_events_before(&generation, &[9])
                .is_err()
        );
        assert_eq!(
            store
                .generation_history_events(
                    &generation,
                    HistoryKey::Operation(&event(8).operation_id),
                    0,
                    1
                )
                .unwrap()[0]
                .sequence,
            8
        );
        let canonical = std::fs::read(root.authority_path().join("events.jsonl")).unwrap();
        assert!(canonical.starts_with(&source.ledger_bytes));
        let (receipt, append) = store
            .append_current_event(&mut lease, &generation, event(10), None)
            .unwrap()
            .into_parts();
        assert!(!receipt.is_new() && append.unwrap().is_none());
        assert_eq!(
            std::fs::read(root.authority_path().join("events.jsonl")).unwrap(),
            canonical
        );
        // Full rebuild receives current Review tips only; it must still
        // reconstruct every historical anchor from canonical occurrences.
        let source = store.acquire_read().unwrap();
        let rebuilt = store
            .rebuild_current_generation_with_summaries(
                &mut lease,
                &source,
                &producer,
                &payload,
                &CurrentSummarySeed {
                    effective_folds: None,
                    work_package_spec: Some(WorkPackageSpecSummarySeed {
                        roots: &expected,
                        last_event_sequence: Some(8),
                    }),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(
            store
                .generation_work_package_spec_events_before(&rebuilt, &demands)
                .unwrap(),
            predecessors
        );
        assert!(
            reader
                .generation_work_package_spec_events_before(&reopened, &[9])
                .is_err(),
            "old generation cannot mix later source"
        );
        let manifest_path = directory.join("manifest.json");
        let manifest_bytes = std::fs::read(&manifest_path).unwrap();
        let mut legacy: serde_json::Value = serde_json::from_slice(&manifest_bytes).unwrap();
        legacy["manifest"]["version"] = serde_json::json!(8);
        legacy["digest"] =
            serde_json::json!(sha256(&canonical_value(&legacy["manifest"]).unwrap()));
        std::fs::write(&manifest_path, canonical_value(&legacy).unwrap()).unwrap();
        assert!(
            store.acquire_current_generation(&producer).is_err(),
            "v8 rebuild may omit intermediate WorkPackageSpec anchors"
        );
        assert_eq!(
            std::fs::read(&manifest_path).unwrap(),
            canonical_value(&legacy).unwrap(),
            "read does not repair old cache"
        );
        std::fs::write(&manifest_path, manifest_bytes).unwrap();
    }

    #[test]
    fn current_planning_summaries_bind_revision_keys_empty_owner_and_selection_cuts() {
        use crate::history_index::{
            EffectiveFoldDelta, EffectiveFoldSummary, PlanningRevisionKey, PlanningRevisionSummary,
            PlanningSummaryDelta, PlanningSummarySeed,
        };
        use keelume_model::{PlanId, Revision, SurveyId};

        // Store seam only: opaque rows reuse the fixture's artifact, not a
        // pretend Planning policy lifecycle. Engine checks the row meaning.
        let (_temp, root, artifact, _) = fixture();
        let (store, acquired) = Store::open_read(root.clone()).unwrap();
        let mut lease = store.acquire_writer().unwrap();
        let producer = sha256(b"planning-summary-store-seam");
        let payload = CanonicalPayload::new(b"{}".to_vec()).unwrap();
        let first = store
            .rebuild_current_generation(&mut lease, &acquired, &producer, &payload)
            .unwrap();
        assert!(
            store
                .generation_planning_summary_rows(&first, SummaryCut::Latest)
                .is_err()
        );
        let first = store
            .rebuild_current_generation_with_summaries(
                &mut lease,
                &acquired,
                &producer,
                &payload,
                &CurrentSummarySeed {
                    effective_folds: Some(&[]),
                    findings: None,
                    evidence: None,
                    release: None,
                    work_package_spec: None,
                    attempts: Some(&[]),
                    planning: Some(PlanningSummarySeed {
                        revisions: &[],
                        last_event_sequence: None,
                    }),
                },
            )
            .unwrap();
        let empty = store
            .generation_planning_summary_rows(&first, SummaryCut::Latest)
            .unwrap();
        assert_eq!(empty.as_of_sequence(), 3);
        assert!(empty.rows().effective_folds.as_ref().unwrap().is_empty());
        assert!(empty.rows().revisions.is_empty() && empty.rows().last_event.is_none());

        let plan_key = |revision| PlanningRevisionKey::Plan {
            plan_id: PlanId::new("P").unwrap(),
            revision: Revision::new(revision).unwrap(),
        };
        let keys = [
            plan_key(1),
            plan_key(2),
            PlanningRevisionKey::Survey {
                survey_id: SurveyId::new("P").unwrap(),
                revision: Revision::new(1).unwrap(),
            },
        ];
        let mut generation = first;
        let mut rows = Vec::new();
        for (index, key) in keys.into_iter().enumerate() {
            let sequence = index as u64 + 4;
            let mut draft = event(sequence);
            draft.action =
                keelume_model::ValidatedText::new("keelume.planning.fixture.revision").unwrap();
            draft.artifacts.push(artifact.clone());
            assert!(
                draft.subjects.is_empty(),
                "Survey must not require an invented subject"
            );
            let row = PlanningRevisionSummary {
                key,
                event_sequence: sequence,
                artifact: artifact.clone(),
                payload: payload.clone(),
            };
            let (_, append) = store
                .append_current_event(&mut lease, &generation, draft, None)
                .unwrap()
                .into_parts();
            generation = store
                .publish_current_append_with_summaries(
                    &mut lease,
                    &generation,
                    &append.unwrap().unwrap(),
                    &payload,
                    &payload,
                    &CurrentSummaryDelta {
                        effective_fold: Some(&EffectiveFoldDelta::Unchanged),
                        finding: None,
                        evidence: None,
                        release: None,
                        work_package_spec: None,
                        attempt: Some(&AttemptSummaryDelta::Unchanged),
                        planning: Some(&PlanningSummaryDelta::Observed {
                            revision: Some(&row),
                        }),
                    },
                )
                .unwrap();
            rows.push(row);
        }
        // Selection updates its immutable occurrence and anchor, not revision rows.
        let fold = EffectiveFoldSummary {
            selection_sequence: 7,
            fold_root: sha256(b"sealed fold"),
        };
        let mut selection = event(7);
        selection.action =
            keelume_model::ValidatedText::new("keelume.planning.plan.selected.v1").unwrap();
        let (_, append) = store
            .append_current_event(&mut lease, &generation, selection, None)
            .unwrap()
            .into_parts();
        let before_selection_generation = generation;
        let append = append.unwrap().unwrap();
        generation = store
            .publish_current_append_with_summaries(
                &mut lease,
                &before_selection_generation,
                &append,
                &payload,
                &payload,
                &CurrentSummaryDelta {
                    effective_fold: Some(&EffectiveFoldDelta::Observed(&fold)),
                    finding: None,
                    evidence: None,
                    release: None,
                    work_package_spec: None,
                    attempt: Some(&AttemptSummaryDelta::Unchanged),
                    planning: Some(&PlanningSummaryDelta::Observed { revision: None }),
                },
            )
            .unwrap();
        let published_manifest = std::fs::read(
            root.authority_path()
                .join(".runtime/current-v1/manifest.json"),
        )
        .unwrap();
        let retried = store
            .publish_current_append_with_summaries(
                &mut lease,
                &before_selection_generation,
                &append,
                &payload,
                &payload,
                &CurrentSummaryDelta {
                    effective_fold: Some(&EffectiveFoldDelta::Observed(&fold)),
                    attempt: Some(&AttemptSummaryDelta::Unchanged),
                    planning: Some(&PlanningSummaryDelta::Observed { revision: None }),
                    ..CurrentSummaryDelta::default()
                },
            )
            .unwrap_err();
        // This low-level publication is not operation retry: the old source
        // must be rejected. Public Exact retry returns the original receipt.
        assert_eq!(retried.code, StoreErrorCode::ReadSourceChanged);
        assert_eq!(
            std::fs::read(
                root.authority_path()
                    .join(".runtime/current-v1/manifest.json")
            )
            .unwrap(),
            published_manifest
        );
        let reads = Arc::new(Mutex::new(BTreeMap::new()));
        let ranges = Arc::new(Mutex::new(Vec::new()));
        let reader = Store::bind_existing(
            root.clone(),
            Box::new(ReadOps {
                reads: reads.clone(),
                ranges: ranges.clone(),
                changes: Mutex::default(),
            }),
        )
        .unwrap();
        let reopened = reader.acquire_current_generation(&producer).unwrap();
        reads.lock().unwrap().clear();
        ranges.lock().unwrap().clear();
        let checkpoint = reader
            .generation_planning_summary_rows(&reopened, SummaryCut::Checkpoint)
            .unwrap();
        let latest = reader
            .generation_planning_summary_rows(&reopened, SummaryCut::Latest)
            .unwrap();
        assert_eq!(checkpoint.as_of_sequence(), 3);
        assert!(checkpoint.rows().revisions.is_empty());
        assert_eq!(latest.as_of_sequence(), 7);
        let folds = latest.rows().effective_folds.as_ref().unwrap();
        assert_eq!(folds.len(), 1);
        assert_eq!(folds[0].selection_sequence, 7);
        assert_eq!(folds[0].fold_root, fold.fold_root);
        assert_eq!(latest.head(), generation.head());
        assert_eq!(
            latest.source_inputs_digest(),
            &generation.manifest.source_inputs_digest
        );
        assert_eq!(latest.rows().revisions.len(), 3);
        assert_eq!(latest.rows().revisions[0].key, plan_key(1));
        assert_eq!(latest.rows().revisions[1].key, plan_key(2));
        let anchor = latest.rows().last_event.as_ref().unwrap();
        assert_eq!(anchor.sequence, 7);
        assert_eq!(anchor.operation_id, event(7).operation_id);
        assert_eq!(Some(&anchor.event_digest), generation.head().event_digest());
        // Two source guards for each of the two compact summary reads.
        assert_full_reads(&reads, &root, &[("project.md", 4)]);
        assert!(
            ranges
                .lock()
                .unwrap()
                .iter()
                .all(|(path, _, _)| path.parent().unwrap().ends_with("history-v1")),
            "only compact index buckets are scanned"
        );
        let probe = crate::history_index::HistoryReadProbe::start().unwrap();
        let (selections, selection_anchor) = reader
            .generation_planning_events(&reopened, &latest)
            .unwrap();
        assert_eq!(selections.len(), 1);
        assert_eq!(selections[0].sequence, 7);
        assert_eq!(selection_anchor.as_ref(), selections.first());
        let work = probe.snapshot();
        assert_eq!(
            work.summary_scans, 0,
            "range acquisition reuses the sealed inventory"
        );
        assert_eq!(
            work.canonical_range_reads, 1,
            "selection/anchor share one exact range"
        );
        assert!(work.canonical_range_bytes > 0);
        drop(probe);
        assert!(
            reader
                .generation_planning_events(&reopened, &checkpoint)
                .is_err()
        );
        let mut mixed = reader
            .generation_planning_summary_rows(&reopened, SummaryCut::Latest)
            .unwrap();
        mixed.source_inputs_digest = sha256(b"another source");
        assert!(
            reader
                .generation_planning_events(&reopened, &mixed)
                .is_err()
        );
        assert!(
            reader
                .generation_attempt_summary_tips(&reopened, SummaryCut::Latest)
                .unwrap()
                .tips()
                .is_empty()
        );
        let source = store.acquire_read().unwrap();
        let directory = root.authority_path().join(".runtime/history-v1");
        let source_anchor = source
            .prefix
            .history_anchor(&store.source_inputs_digest(&source.stamps).unwrap());
        let manifest_before = std::fs::read(directory.join("manifest.json")).unwrap();
        let mut wrong_artifact = rows[0].clone();
        wrong_artifact.artifact.raw_digest = sha256(b"wrong raw bytes");
        for (bad_rows, last) in [
            (rows.clone(), None),
            (rows.clone(), Some(5)),
            (rows.clone(), Some(8)),
            (vec![rows[0].clone(), rows[0].clone()], Some(7)),
            (vec![wrong_artifact], Some(7)),
        ] {
            assert!(
                history_index::rebuild_with_summaries(
                    &StdFileOps,
                    &store.io_scope,
                    &directory,
                    source_anchor.clone(),
                    &source.snapshot.events,
                    &source.ledger_bytes,
                    &CurrentSummarySeed {
                        effective_folds: None,
                        findings: None,
                        evidence: None,
                        release: None,
                        work_package_spec: None,
                        attempts: Some(&[]),
                        planning: Some(PlanningSummarySeed {
                            revisions: &bad_rows,
                            last_event_sequence: last,
                        })
                    }
                )
                .is_err()
            );
            assert_eq!(
                std::fs::read(directory.join("manifest.json")).unwrap(),
                manifest_before
            );
        }
        for invalid in [
            Vec::new(),
            vec![fold.clone(), fold.clone()],
            vec![EffectiveFoldSummary {
                selection_sequence: 6,
                fold_root: fold.fold_root.clone(),
            }],
        ] {
            assert!(
                history_index::rebuild_with_summaries(
                    &StdFileOps,
                    &store.io_scope,
                    &directory,
                    source_anchor.clone(),
                    &source.snapshot.events,
                    &source.ledger_bytes,
                    &CurrentSummarySeed {
                        effective_folds: Some(&invalid),
                        planning: Some(PlanningSummarySeed {
                            revisions: &rows,
                            last_event_sequence: Some(7)
                        }),
                        ..CurrentSummarySeed::default()
                    },
                )
                .is_err()
            );
            assert_eq!(
                std::fs::read(directory.join("manifest.json")).unwrap(),
                manifest_before
            );
        }
        generation = store
            .rebuild_current_generation_with_summaries(
                &mut lease,
                &source,
                &producer,
                &payload,
                &CurrentSummarySeed {
                    effective_folds: Some(std::slice::from_ref(&fold)),
                    findings: None,
                    evidence: None,
                    release: None,
                    work_package_spec: None,
                    attempts: Some(&[]),
                    planning: Some(PlanningSummarySeed {
                        revisions: &rows,
                        last_event_sequence: Some(7),
                    }),
                },
            )
            .unwrap();
        let rebuilt_summary = store
            .generation_planning_summary_rows(&generation, SummaryCut::Latest)
            .unwrap();
        assert_eq!(
            store
                .generation_planning_events(&generation, &rebuilt_summary)
                .unwrap(),
            (selections, selection_anchor)
        );
        assert_eq!(
            store
                .generation_planning_summary_rows(&generation, SummaryCut::Checkpoint)
                .unwrap()
                .rows()
                .revisions
                .len(),
            3
        );
        // Missing one observation permanently breaks fold coverage, even if
        // later deltas are Unchanged or contain a valid new selection root.
        for sequence in 8..=10 {
            let mut draft = event(sequence);
            if sequence == 10 {
                draft.action =
                    keelume_model::ValidatedText::new("keelume.planning.plan.selected.v1").unwrap();
            }
            let (_, append) = store
                .append_current_event(&mut lease, &generation, draft, None)
                .unwrap()
                .into_parts();
            let later_fold = EffectiveFoldSummary {
                selection_sequence: sequence,
                fold_root: sha256(b"later fold"),
            };
            let fold_delta = match sequence {
                8 => None,
                9 => Some(EffectiveFoldDelta::Unchanged),
                _ => Some(EffectiveFoldDelta::Observed(&later_fold)),
            };
            let planning_delta = if sequence == 10 {
                PlanningSummaryDelta::Observed { revision: None }
            } else {
                PlanningSummaryDelta::Unchanged
            };
            generation = store
                .publish_current_append_with_summaries(
                    &mut lease,
                    &generation,
                    &append.unwrap().unwrap(),
                    &payload,
                    &payload,
                    &CurrentSummaryDelta {
                        effective_fold: fold_delta.as_ref(),
                        planning: Some(&planning_delta),
                        attempt: Some(&AttemptSummaryDelta::Unchanged),
                        ..CurrentSummaryDelta::default()
                    },
                )
                .unwrap();
            assert!(
                store
                    .generation_planning_summary_rows(&generation, SummaryCut::Latest)
                    .unwrap()
                    .rows()
                    .effective_folds
                    .is_none()
            );
        }
        // An older Attempt-only publisher cannot preserve Planning coverage.
        let (_, append) = store
            .append_current_event(&mut lease, &generation, event(11), None)
            .unwrap()
            .into_parts();
        generation = store
            .publish_current_append_with_attempt_summary(
                &mut lease,
                &generation,
                &append.unwrap().unwrap(),
                &payload,
                &payload,
                Some(&AttemptSummaryDelta::Unchanged),
            )
            .unwrap();
        assert!(
            store
                .generation_planning_summary_rows(&generation, SummaryCut::Latest)
                .is_err()
        );
        assert!(
            store
                .generation_attempt_summary_tips(&generation, SummaryCut::Latest)
                .is_ok()
        );
        let ledger = std::fs::read(root.authority_path().join("events.jsonl")).unwrap();
        assert!(ledger.starts_with(&acquired.ledger_bytes));
        assert_eq!(
            store
                .generation_history_events(
                    &generation,
                    HistoryKey::Operation(&event(7).operation_id),
                    0,
                    1
                )
                .unwrap()[0]
                .sequence,
            7
        );
    }

    #[test]
    fn planning_timeline_range_work_tracks_occurrences_not_unrelated_events() {
        use crate::history_index::{
            HistoryReadProbe, PlanningSummaryDelta, PlanningSummarySeed, SummaryCut,
        };
        let (_temp, root, _, _) = fixture();
        let (store, source) = Store::open_read(root).unwrap();
        let mut lease = store.acquire_writer().unwrap();
        let producer = sha256(b"timeline-range-cost-store-seam");
        let payload = CanonicalPayload::new(b"{}".to_vec()).unwrap();
        let mut generation = store
            .rebuild_current_generation_with_summaries(
                &mut lease,
                &source,
                &producer,
                &payload,
                &CurrentSummarySeed {
                    effective_folds: None,
                    planning: Some(PlanningSummarySeed {
                        revisions: &[],
                        last_event_sequence: None,
                    }),
                    ..Default::default()
                },
            )
            .unwrap();
        let measure = |generation: &CurrentGenerationCandidate| {
            let probe = HistoryReadProbe::start().unwrap();
            let rows = store
                .generation_planning_summary_rows(generation, SummaryCut::Latest)
                .unwrap();
            let (events, _) = store.generation_planning_events(generation, &rows).unwrap();
            let work = probe.snapshot();
            assert_eq!(work.summary_scans, 1);
            assert_eq!(work.decoded_locator_rows, 0);
            (events, work)
        };
        assert!(measure(&generation).0.is_empty());
        let mut first = None;
        for sequence in 4..=9 {
            let selection = sequence == 4 || sequence == 9;
            let mut draft = event(sequence);
            if selection {
                draft.action =
                    keelume_model::ValidatedText::new("keelume.planning.plan.selected.v1").unwrap();
            }
            let (_, appended) = store
                .append_current_event(&mut lease, &generation, draft, None)
                .unwrap()
                .into_parts();
            let appended = appended.unwrap().unwrap();
            let delta = if selection {
                PlanningSummaryDelta::Observed { revision: None }
            } else {
                PlanningSummaryDelta::Unchanged
            };
            if selection {
                assert!(
                    store
                        .publish_current_append_with_summaries(
                            &mut lease,
                            &generation,
                            &appended,
                            &payload,
                            &payload,
                            &CurrentSummaryDelta {
                                effective_fold: None,
                                planning: Some(&PlanningSummaryDelta::Unchanged),
                                ..Default::default()
                            }
                        )
                        .is_err()
                );
            }
            generation = store
                .publish_current_append_with_summaries(
                    &mut lease,
                    &generation,
                    &appended,
                    &payload,
                    &payload,
                    &CurrentSummaryDelta {
                        effective_fold: None,
                        planning: Some(&delta),
                        ..Default::default()
                    },
                )
                .unwrap();
            if [4, 8, 9].contains(&sequence) {
                let (events, work) = measure(&generation);
                eprintln!(
                    "timeline-store-range sequence={sequence} selections={} summary_bytes={} canonical_ranges={} canonical_bytes={}",
                    events.len(),
                    work.current_summary_bucket_bytes,
                    work.canonical_range_reads,
                    work.canonical_range_bytes
                );
                assert_eq!(work.canonical_range_reads, events.len() as u64);
                if sequence == 4 {
                    first = Some(work);
                }
                if sequence == 8 {
                    let first = first.unwrap();
                    assert_eq!(
                        work.current_summary_bucket_bytes,
                        first.current_summary_bucket_bytes
                    );
                    assert_eq!(work.canonical_range_bytes, first.canonical_range_bytes);
                }
                if sequence == 9 {
                    assert_eq!(events.len(), 2);
                    assert!(work.canonical_range_bytes > first.unwrap().canonical_range_bytes);
                }
            }
        }
    }

    #[test]
    fn current_attempt_summary_seed_and_retry_bind_source_and_payload() {
        use crate::history_index::{
            PlanningRevisionKey, PlanningRevisionSummary, PlanningSummaryDelta, PlanningSummarySeed,
        };
        use keelume_model::{AttemptId, ObjectRef};

        let (_temp, root, artifact, _) = fixture();
        let (store, _) = Store::open_read(root.clone()).unwrap();
        let mut lease = store.acquire_writer().unwrap();
        let id = AttemptId::new("T-A01").unwrap();
        let subject = ObjectRef::Attempt {
            attempt_id: id.clone(),
        };
        let draft = |operation| {
            let mut draft = event(operation);
            if operation == 5 {
                draft.action =
                    keelume_model::ValidatedText::new("keelume.planning.fixture.revision").unwrap();
            }
            draft.subjects.push(subject.clone());
            draft.artifacts.push(artifact.clone());
            draft
        };
        store.append_event(&mut lease, draft(4)).unwrap();
        let source = store.acquire_read().unwrap();
        let directory = root.authority_path().join(".runtime/history-v1");
        let payload = CanonicalPayload::new(b"{}".to_vec()).unwrap();
        let anchor = source
            .prefix
            .history_anchor(&store.source_inputs_digest(&source.stamps).unwrap());
        for (sequence, attempt_id, duplicate, history_units) in [
            (0, id.clone(), false, None),
            (5, id.clone(), false, None),
            (3, id.clone(), false, None),
            (4, AttemptId::new("T-A02").unwrap(), false, None),
            (4, id.clone(), true, None),
            (4, id.clone(), false, Some(0)),
        ] {
            let mut rows = vec![AttemptSummarySeedEntry {
                history_units,
                attempt_id: attempt_id.clone(),
                event_sequence: sequence,
                payload: payload.clone(),
            }];
            if duplicate {
                rows.push(AttemptSummarySeedEntry {
                    history_units: None,
                    attempt_id,
                    event_sequence: sequence,
                    payload: payload.clone(),
                });
            }
            assert!(
                history_index::rebuild_with_summaries(
                    &StdFileOps,
                    &store.io_scope,
                    &directory,
                    anchor.clone(),
                    &source.snapshot.events,
                    &source.ledger_bytes,
                    &CurrentSummarySeed {
                        effective_folds: None,
                        findings: None,
                        evidence: None,
                        release: None,
                        work_package_spec: None,
                        attempts: Some(&rows),
                        planning: None
                    }
                )
                .is_err()
            );
        }
        let producer = sha256(b"summary-retry-seam-not-domain-proof");
        let first = store
            .rebuild_current_generation_with_summaries(
                &mut lease,
                &source,
                &producer,
                &payload,
                &CurrentSummarySeed {
                    effective_folds: None,
                    findings: None,
                    evidence: None,
                    release: None,
                    work_package_spec: None,
                    attempts: Some(&[AttemptSummarySeedEntry {
                        history_units: None,
                        attempt_id: id.clone(),
                        event_sequence: 4,
                        payload: payload.clone(),
                    }]),
                    planning: Some(PlanningSummarySeed {
                        revisions: &[],
                        last_event_sequence: None,
                    }),
                },
            )
            .unwrap();
        store.append_event(&mut lease, draft(5)).unwrap();
        let next = store.acquire_read().unwrap();
        let anchor = next
            .prefix
            .history_anchor(&store.source_inputs_digest(&next.stamps).unwrap());
        let suffix = &next.ledger_bytes[source.ledger_bytes.len()..];
        let change = AttemptSummaryDelta::Changed {
            history_units: None,
            attempt_id: id.clone(),
            payload: payload.clone(),
        };
        let planning_row = PlanningRevisionSummary {
            key: PlanningRevisionKey::Survey {
                survey_id: keelume_model::SurveyId::new("S").unwrap(),
                revision: keelume_model::Revision::new(1).unwrap(),
            },
            event_sequence: 5,
            artifact: artifact.clone(),
            payload,
        };
        let planning = PlanningSummaryDelta::Observed {
            revision: Some(&planning_row),
        };
        let appends = Arc::new(Mutex::new(Vec::new()));
        let mut ops = HistoryWriteOps {
            reads: Arc::default(),
            appends: appends.clone(),
            ranges: Arc::default(),
            fail_manifest: false,
            fail_sync: true,
            manifest_published: Default::default(),
        };
        let extend = |ops: &HistoryWriteOps, summary, planning| {
            history_index::extend_with_summaries(
                ops,
                &store.io_scope,
                &directory,
                &first.history,
                anchor.clone(),
                &next.snapshot.events[4..],
                suffix,
                &CurrentSummaryDelta {
                    effective_fold: None,
                    finding: None,
                    evidence: None,
                    release: None,
                    work_package_spec: None,
                    attempt: summary,
                    planning,
                },
            )
        };
        assert_eq!(
            extend(&ops, Some(&change), Some(&planning))
                .unwrap_err()
                .code,
            StoreErrorCode::Io
        );
        assert!(!appends.lock().unwrap().is_empty());
        appends.lock().unwrap().clear();
        ops.fail_sync = false;
        let published = extend(&ops, Some(&change), Some(&planning)).unwrap();
        let different = AttemptSummaryDelta::Changed {
            history_units: None,
            attempt_id: id,
            payload: CanonicalPayload::new(br#"{"different":true}"#.to_vec()).unwrap(),
        };
        for summary in [
            Some(&different),
            Some(&AttemptSummaryDelta::Unchanged),
            None,
        ] {
            assert_eq!(
                extend(&ops, summary, Some(&planning)).unwrap_err().code,
                StoreErrorCode::RecoveryRequired
            );
        }
        let mut wrong_row = planning_row.clone();
        wrong_row.payload = CanonicalPayload::new(br#"{"changed":true}"#.to_vec()).unwrap();
        let wrong_payload = PlanningSummaryDelta::Observed {
            revision: Some(&wrong_row),
        };
        let mut wrong_key_row = planning_row.clone();
        wrong_key_row.key = PlanningRevisionKey::Survey {
            survey_id: keelume_model::SurveyId::new("OTHER").unwrap(),
            revision: keelume_model::Revision::new(1).unwrap(),
        };
        let wrong_key = PlanningSummaryDelta::Observed {
            revision: Some(&wrong_key_row),
        };
        for observation in [
            Some(&wrong_payload),
            Some(&wrong_key),
            Some(&PlanningSummaryDelta::Observed { revision: None }),
            Some(&PlanningSummaryDelta::Unchanged),
            None,
        ] {
            assert_eq!(
                extend(&ops, Some(&change), observation).unwrap_err().code,
                StoreErrorCode::RecoveryRequired
            );
        }
        assert!(
            appends.lock().unwrap().is_empty(),
            "publication retry never appends twice"
        );
        // Retry must establish the caller's compact predecessor, not merely
        // obtain the same final tip after an overwrite.
        let mut wrong_prior = serde_json::to_value(&first.history).unwrap();
        let summary_key = format!(
            "attempt-summary:{}",
            match &change {
                AttemptSummaryDelta::Changed { attempt_id, .. } => attempt_id.as_str(),
                _ => unreachable!(),
            }
        );
        let index =
            usize::from_str_radix(&sha256(summary_key.as_bytes()).as_str()[7..9], 16).unwrap();
        wrong_prior["summaries"][index]["digest"] = sha256(b"wrong predecessor").as_str().into();
        let wrong_prior = serde_json::from_value(wrong_prior).unwrap();
        assert!(
            history_index::extend_with_summaries(
                &ops,
                &store.io_scope,
                &directory,
                &wrong_prior,
                anchor.clone(),
                &next.snapshot.events[4..],
                suffix,
                &CurrentSummaryDelta {
                    effective_fold: None,
                    finding: None,
                    evidence: None,
                    release: None,
                    attempt: Some(&change),
                    planning: Some(&planning),
                    work_package_spec: None
                },
            )
            .is_err()
        );
        assert!(appends.lock().unwrap().is_empty());
        let at_four = history_index::planning_summary_rows(
            &StdFileOps,
            &store.io_scope,
            &directory,
            &published,
            4,
        )
        .unwrap();
        assert!(at_four.revisions.is_empty() && at_four.last_event.is_none());
        let at_five = history_index::planning_summary_rows(
            &StdFileOps,
            &store.io_scope,
            &directory,
            &published,
            5,
        )
        .unwrap();
        assert_eq!(at_five.revisions.len(), 1);
        assert_eq!(
            at_five.last_event.unwrap().operation_id,
            draft(5).operation_id
        );
        assert_eq!(
            history_index::attempt_summary_tips(
                &StdFileOps,
                &store.io_scope,
                &directory,
                &published,
                4
            )
            .unwrap()[0]
                .event_sequence(),
            4
        );
        assert_eq!(
            history_index::attempt_summary_tips(
                &StdFileOps,
                &store.io_scope,
                &directory,
                &published,
                5
            )
            .unwrap()[0]
                .event_sequence(),
            5
        );
        assert!(
            history_index::attempt_summary_tips(
                &StdFileOps,
                &store.io_scope,
                &directory,
                &published,
                3
            )
            .is_err()
        );
        // A self-consistent published compact/head must still equal the result
        // derived from the exact old history prefix and original delta.
        let manifest_path = directory.join("manifest.json");
        let summary_path = directory.join(format!("summary-{index:02x}.jsonl"));
        let good_manifest = std::fs::read(&manifest_path).unwrap();
        let good_summary = std::fs::read(&summary_path).unwrap();
        let mut wrong_summary = Vec::new();
        let mut changed = false;
        for line in good_summary.split_inclusive(|byte| *byte == b'\n') {
            let mut row: serde_json::Value = serde_json::from_slice(line).unwrap();
            if row["attempt_id"] == "T-A01" {
                row["payload"] = serde_json::json!({"wrong": true});
                changed = true;
            }
            wrong_summary.extend(canonical_value(&row).unwrap());
            wrong_summary.push(b'\n');
        }
        assert!(changed);
        let mut wrong_manifest: serde_json::Value = serde_json::from_slice(&good_manifest).unwrap();
        wrong_manifest["manifest"]["summaries"][index] = serde_json::json!({
            "length": wrong_summary.len(), "digest": sha256(&wrong_summary).as_str(),
        });
        wrong_manifest["digest"] = sha256(&canonical_value(&wrong_manifest["manifest"]).unwrap())
            .as_str()
            .into();
        let wrong_manifest = canonical_value(&wrong_manifest).unwrap();
        std::fs::write(&summary_path, &wrong_summary).unwrap();
        std::fs::write(&manifest_path, &wrong_manifest).unwrap();
        assert_eq!(
            extend(&ops, Some(&change), Some(&planning))
                .unwrap_err()
                .detail,
            "published summaries differ from retry"
        );
        assert!(appends.lock().unwrap().is_empty());
        assert_eq!(std::fs::read(&summary_path).unwrap(), wrong_summary);
        assert_eq!(std::fs::read(&manifest_path).unwrap(), wrong_manifest);
        std::fs::write(&summary_path, good_summary).unwrap();
        std::fs::write(&manifest_path, good_manifest).unwrap();
        // One pre-manifest interruption after compact replacement. The same
        // request must not repair in place; explicit rebuild restores the cache.
        let seed = [AttemptSummarySeedEntry {
            history_units: None,
            attempt_id: keelume_model::AttemptId::new("T-A01").unwrap(),
            event_sequence: 4,
            payload: CanonicalPayload::new(b"{}".to_vec()).unwrap(),
        }];
        history_index::rebuild_with_summaries(
            &StdFileOps,
            &store.io_scope,
            &directory,
            source
                .prefix
                .history_anchor(&store.source_inputs_digest(&source.stamps).unwrap()),
            &source.snapshot.events,
            &source.ledger_bytes,
            &CurrentSummarySeed {
                effective_folds: None,
                findings: None,
                evidence: None,
                release: None,
                attempts: Some(&seed),
                planning: Some(PlanningSummarySeed {
                    revisions: &[],
                    last_event_sequence: None,
                }),
                work_package_spec: None,
            },
        )
        .unwrap();
        let manifest_path = directory.join("manifest.json");
        let summary_path = directory.join(format!("summary-{index:02x}.jsonl"));
        let before_manifest = std::fs::read(&manifest_path).unwrap();
        let before_summary = std::fs::read(&summary_path).unwrap();
        ops.fail_manifest = true;
        assert_eq!(
            extend(&ops, Some(&change), Some(&planning))
                .unwrap_err()
                .code,
            StoreErrorCode::Io
        );
        let after_summary = std::fs::read(&summary_path).unwrap();
        assert_ne!(before_summary, after_summary);
        assert_eq!(std::fs::read(&manifest_path).unwrap(), before_manifest);
        appends.lock().unwrap().clear();
        ops.fail_manifest = false;
        assert_eq!(
            extend(&ops, Some(&change), Some(&planning))
                .unwrap_err()
                .code,
            StoreErrorCode::RecoveryRequired
        );
        assert!(appends.lock().unwrap().is_empty());
        assert_eq!(std::fs::read(&summary_path).unwrap(), after_summary);
        let recovered = history_index::rebuild_with_summaries(
            &StdFileOps,
            &store.io_scope,
            &directory,
            anchor.clone(),
            &next.snapshot.events,
            &next.ledger_bytes,
            &CurrentSummarySeed {
                effective_folds: None,
                findings: None,
                evidence: None,
                release: None,
                attempts: Some(&[AttemptSummarySeedEntry {
                    history_units: None,
                    event_sequence: 5,
                    ..seed.into_iter().next().unwrap()
                }]),
                planning: Some(PlanningSummarySeed {
                    revisions: std::slice::from_ref(&planning_row),
                    last_event_sequence: Some(5),
                }),
                work_package_spec: None,
            },
        )
        .unwrap();
        assert_eq!(
            history_index::attempt_summary_tips(
                &StdFileOps,
                &store.io_scope,
                &directory,
                &recovered,
                5
            )
            .unwrap()[0]
                .event_sequence(),
            5
        );
        let path = directory.join("manifest.json");
        let mut old: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        old["manifest"]["version"] = 3.into();
        old["digest"] = sha256(&canonical_value(&old["manifest"]).unwrap())
            .as_str()
            .into();
        let bytes = canonical_value(&old).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(
            history_index::open(&StdFileOps, &store.io_scope, &directory, &anchor)
                .unwrap_err()
                .code,
            StoreErrorCode::RecoveryRequired
        );
        assert_eq!(
            std::fs::read(path).unwrap(),
            bytes,
            "old cache needs explicit rebuild"
        );
        assert_eq!(
            std::fs::read(root.authority_path().join("events.jsonl")).unwrap(),
            next.ledger_bytes
        );
    }

    #[test]
    fn current_caches_refuse_foreign_generation_even_with_valid_checksums() {
        let temp = tempfile::tempdir().unwrap();
        let root = StoreRoot::new(temp.path().to_owned());
        let (store, mut lease) = Store::initialize(root.clone(), initial_project()).unwrap();
        let acquired = store.acquire_read().unwrap();
        let producer = sha256(b"opaque-owner-fixture");
        let current = CanonicalPayload::new(b"{}".to_vec()).unwrap();
        let generation = store
            .rebuild_current_generation(&mut lease, &acquired, &producer, &current)
            .unwrap();
        assert_eq!(generation.head().sequence(), 0);
        assert_eq!(generation.head().generation_id(), store.generation_id());
        drop(lease);
        let reader = Store::bind_existing(
            root.clone(),
            Box::new(ReadOps {
                reads: Arc::default(),
                ranges: Arc::default(),
                changes: Mutex::default(),
            }),
        )
        .unwrap();
        let current_dir = root.authority_path().join(".runtime/current-v1");
        let checkpoint = current_dir.join("checkpoint.json");
        let manifest = current_dir.join("manifest.json");
        let history = root
            .authority_path()
            .join(".runtime/history-v1/manifest.json");
        let ledger = root.authority_path().join("events.jsonl");
        let canonical = std::fs::read(&ledger).unwrap();
        let files = [&checkpoint, &manifest, &history];
        let saved: Vec<_> = files.iter().map(|p| std::fs::read(p).unwrap()).collect();
        let foreign = format!("sha256:{}", "1".repeat(64));
        let resign = |value: &mut serde_json::Value, key: &str| {
            value["digest"] = serde_json::Value::String(
                sha256(&canonical_value(&value[key]).unwrap())
                    .as_str()
                    .into(),
            );
            canonical_value(value).unwrap()
        };
        // Tamper only the declared generation and recompute its checksum:
        // rejection must be due to binding, not a coincidental checksum error.
        for (index, (key, pointer)) in [
            ("checkpoint", "/checkpoint/head/generation_id"),
            ("generation", "/generation/head/generation_id"),
            ("manifest", "/manifest/anchor/generation_id"),
        ]
        .into_iter()
        .enumerate()
        {
            for replacement in [Some(foreign.clone()), None] {
                let mut value: serde_json::Value = serde_json::from_slice(&saved[index]).unwrap();
                if let Some(replacement) = replacement {
                    *value.pointer_mut(pointer).unwrap() = serde_json::Value::String(replacement);
                } else {
                    let parent = pointer.rsplit_once('/').unwrap().0;
                    value
                        .pointer_mut(parent)
                        .unwrap()
                        .as_object_mut()
                        .unwrap()
                        .remove("generation_id");
                }
                let changed = resign(&mut value, key);
                std::fs::write(files[index], &changed).unwrap();
                let error = match index {
                    0 => reader.acquire_current_checkpoint(&producer).unwrap_err(),
                    1 => reader.acquire_current_generation(&producer).unwrap_err(),
                    2 => reader.open_history_index(&acquired).unwrap_err(),
                    _ => unreachable!(),
                };
                assert_eq!(error.code, StoreErrorCode::RecoveryRequired);
                assert_eq!(
                    std::fs::read(files[index]).unwrap(),
                    changed,
                    "read never repairs rejected cache"
                );
                assert_eq!(
                    std::fs::read(&ledger).unwrap(),
                    canonical,
                    "read never appends or truncates"
                );
                std::fs::write(files[index], &saved[index]).unwrap();
            }
        }
        assert_eq!(
            reader.acquire_current_generation(&producer).unwrap().head(),
            generation.head()
        );
        assert!(reader.open_history_index(&acquired).is_ok());
        for (path, bytes) in files.into_iter().zip(saved) {
            assert_eq!(std::fs::read(path).unwrap(), bytes);
        }
    }

    #[test]
    fn history_inner_artifacts_reject_foreign_generation_with_valid_checksums() {
        use crate::history_index::{
            PlanningRevisionKey, PlanningRevisionSummary, PlanningSummaryDelta, PlanningSummarySeed,
        };
        use keelume_model::{PlanId, Revision, ValidatedText};

        // Real Store publication; the owner payload is deliberately opaque.
        let (_temp, root, artifact, _) = fixture();
        let (store, _) = Store::open_read(root.clone()).unwrap();
        let mut lease = store.acquire_writer().unwrap();
        let mut draft = event(4);
        draft.action = ValidatedText::new("keelume.planning.fixture.revision").unwrap();
        draft.artifacts.push(artifact.clone());
        store.append_event(&mut lease, draft).unwrap();
        let source = store.acquire_read().unwrap();
        let producer = sha256(b"history-inner-generation");
        let payload = CanonicalPayload::new(b"{}".to_vec()).unwrap();
        let row = PlanningRevisionSummary {
            key: PlanningRevisionKey::Plan {
                plan_id: PlanId::new("P").unwrap(),
                revision: Revision::new(1).unwrap(),
            },
            event_sequence: 4,
            artifact: artifact.clone(),
            payload: payload.clone(),
        };
        let generation = store
            .rebuild_current_generation_with_summaries(
                &mut lease,
                &source,
                &producer,
                &payload,
                &CurrentSummarySeed {
                    planning: Some(PlanningSummarySeed {
                        revisions: &[row],
                        last_event_sequence: Some(4),
                    }),
                    ..Default::default()
                },
            )
            .unwrap();
        let (_, appended) = store
            .append_current_event(&mut lease, &generation, event(5), None)
            .unwrap()
            .into_parts();
        let generation = store
            .publish_current_append_with_summaries(
                &mut lease,
                &generation,
                &appended.unwrap().unwrap(),
                &payload,
                &payload,
                &CurrentSummaryDelta {
                    planning: Some(&PlanningSummaryDelta::Unchanged),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(generation.checkpoint.head().sequence(), 4);
        assert_eq!(generation.head().sequence(), 5);
        drop(lease);
        let reader = Store::bind_existing(
            root.clone(),
            Box::new(ReadOps {
                reads: Arc::default(),
                ranges: Arc::default(),
                changes: Mutex::default(),
            }),
        )
        .unwrap();
        let history_dir = root.authority_path().join(".runtime/history-v1");
        let history_path = history_dir.join("manifest.json");
        let current_path = root
            .authority_path()
            .join(".runtime/current-v1/manifest.json");
        let ledger_path = root.authority_path().join("events.jsonl");
        let history_original = std::fs::read(&history_path).unwrap();
        let current_original = std::fs::read(&current_path).unwrap();
        let ledger_original = std::fs::read(&ledger_path).unwrap();
        let membership = membership_path(&root, &artifact);
        let summary = std::fs::read_dir(&history_dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| {
                path.file_name()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .starts_with("summary-")
                    && String::from_utf8(std::fs::read(path).unwrap())
                        .unwrap()
                        .contains("\"kind\":\"planning_revision\"")
            })
            .unwrap();
        let historical = history_dir.join(
            summary
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .strip_prefix("summary-")
                .unwrap(),
        );
        let foreign = format!("sha256:{}", "1".repeat(64));
        assert_ne!(foreign, store.generation_id().as_str());
        let resign = |value: &mut serde_json::Value, key: &str| {
            value["digest"] = serde_json::json!(sha256(&canonical_value(&value[key]).unwrap()));
            canonical_value(value).unwrap()
        };

        // Positive controls cover both complete membership and both summary cuts.
        assert_eq!(
            reader.generation_artifact_references(&generation).unwrap()[&artifact.path],
            artifact
        );
        for cut in [SummaryCut::Latest, SummaryCut::Checkpoint] {
            let rows = reader
                .generation_planning_summary_rows(&generation, cut)
                .unwrap();
            assert_eq!(rows.rows().revisions.len(), 1);
            assert_eq!(rows.rows().revisions[0].artifact, artifact);
        }
        for (path, table, prefix) in [
            (&membership, "membership", "artifact-"),
            (&summary, "summaries", "summary-"),
            (&historical, "buckets", ""),
        ] {
            let original = std::fs::read(path).unwrap();
            let mut changed = Vec::new();
            let mut substitutions = 0;
            for line in original.split_inclusive(|byte| *byte == b'\n') {
                let mut value: serde_json::Value = serde_json::from_slice(line).unwrap();
                let pointer = if table == "membership" {
                    Some("/generation_id")
                } else if value["kind"] == "planning_revision" {
                    Some("/revision/generation_id")
                } else {
                    None
                };
                if let Some(pointer) = pointer {
                    *value.pointer_mut(pointer).unwrap() = serde_json::json!(foreign);
                    substitutions += 1;
                }
                changed.extend(canonical_value(&value).unwrap());
                changed.push(b'\n');
            }
            assert!(substitutions > 0);
            let bucket = usize::from_str_radix(
                path.file_stem()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .strip_prefix(prefix)
                    .unwrap(),
                16,
            )
            .unwrap();
            let mut history: serde_json::Value = serde_json::from_slice(&history_original).unwrap();
            history["manifest"][table][bucket] = serde_json::json!({
                "length": changed.len(),
                "digest": sha256(&changed),
            });
            let history_bytes = resign(&mut history, "manifest");
            let mut current: serde_json::Value = serde_json::from_slice(&current_original).unwrap();
            current["generation"]["history_digest"] = serde_json::json!(sha256(&history_bytes));
            let current_bytes = resign(&mut current, "generation");
            std::fs::write(path, &changed).unwrap();
            std::fs::write(&history_path, &history_bytes).unwrap();
            std::fs::write(&current_path, &current_bytes).unwrap();

            // All outer checksums and source/head bindings remain valid.
            let tampered = reader.acquire_current_generation(&producer).unwrap();
            let error = match table {
                "membership" => {
                    let point = reader
                        .generation_artifact_reference(&tampered, &artifact.path)
                        .unwrap_err();
                    assert_eq!(point.code, StoreErrorCode::RecoveryRequired);
                    reader
                        .generation_artifact_references(&tampered)
                        .unwrap_err()
                }
                "summaries" => reader
                    .generation_planning_summary_rows(&tampered, SummaryCut::Latest)
                    .unwrap_err(),
                _ => reader
                    .generation_planning_summary_rows(&tampered, SummaryCut::Checkpoint)
                    .unwrap_err(),
            };
            assert_eq!(error.code, StoreErrorCode::RecoveryRequired);
            assert!(error.detail.contains("generation"), "{error:?}");
            assert_eq!(std::fs::read(path).unwrap(), changed);
            assert_eq!(std::fs::read(&history_path).unwrap(), history_bytes);
            assert_eq!(std::fs::read(&current_path).unwrap(), current_bytes);
            assert_eq!(std::fs::read(&ledger_path).unwrap(), ledger_original);
            // ReadOps panics on writes/fsync; restoration belongs only to this fixture.
            std::fs::write(path, original).unwrap();
            std::fs::write(&history_path, &history_original).unwrap();
            std::fs::write(&current_path, &current_original).unwrap();
        }
        assert_eq!(
            reader.acquire_current_generation(&producer).unwrap().head(),
            generation.head()
        );
    }

    #[test]
    fn current_generation_binds_old_checkpoint_suffix_and_history_without_read_repair() {
        let (_temp, root, reference, _) = fixture();
        let (mut store, acquired) = Store::open_read(root.clone()).unwrap();
        let producer = sha256(b"generation-test-not-domain-proof");
        let current = CanonicalPayload::new(br#"{"tip":3}"#.to_vec()).unwrap();
        let delta = CanonicalPayload::new(br#"{"tip":4}"#.to_vec()).unwrap();
        let mut lease = store.acquire_writer().unwrap();
        let first = store
            .rebuild_current_generation(&mut lease, &acquired, &producer, &current)
            .unwrap();
        let directory = root.authority_path().join(".runtime/current-v1");
        let checkpoint = std::fs::read(directory.join("checkpoint.json")).unwrap();
        let membership_path = membership_path(&root, &reference);
        let membership = std::fs::read(&membership_path).unwrap();
        let history_path = root
            .authority_path()
            .join(".runtime/history-v1/manifest.json");
        let old_history = std::fs::read(&history_path).unwrap();
        let old_manifest = std::fs::read(directory.join("manifest.json")).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&old_history).unwrap()["manifest"]["version"],
            19
        );
        assert_eq!(
            acquired.prefix.bytes_digest(),
            &sha256(&acquired.ledger_bytes)
        );

        let receipt = store.append_event(&mut lease, event(4)).unwrap();
        let latest = store.acquire_read().unwrap();
        let canonical = latest.ledger_bytes.clone();
        assert!(!store.generation_is_current(&first).unwrap());
        assert!(
            store.acquire_current_generation(&producer).is_err(),
            "canonical append alone does not publish current"
        );
        let second = store
            .advance_current_generation(&mut lease, &first, &latest, &delta, &delta)
            .unwrap();
        assert_eq!(
            first.head().sequence(),
            3,
            "old owned candidate is immutable"
        );
        assert_eq!(second.head().sequence(), 4);
        assert_eq!(second.checkpoint().head(), first.head());
        assert_ne!(
            second.manifest.source_inputs_digest,
            second.manifest.checkpoint_inputs_digest
        );
        assert_eq!(
            std::fs::read(directory.join("checkpoint.json")).unwrap(),
            checkpoint,
            "below threshold does not rewrite current checkpoint"
        );
        assert_eq!(second.deltas().len(), 1);
        assert_eq!(second.deltas()[0].delta(), &delta);
        assert_eq!(
            store
                .generation_history_events(
                    &second,
                    HistoryKey::Operation(&event(4).operation_id),
                    0,
                    1
                )
                .unwrap()[0]
                .event_digest,
            receipt.receipt().event_digest
        );

        let reads = Arc::new(Mutex::new(BTreeMap::new()));
        let ranges = Arc::new(Mutex::new(Vec::new()));
        let reader = Store::bind_existing(
            root.clone(),
            Box::new(ReadOps {
                reads: reads.clone(),
                ranges: ranges.clone(),
                changes: Mutex::default(),
            }),
        )
        .unwrap();
        let reopened = reader.acquire_current_generation(&producer).unwrap();
        assert_eq!(reopened.head(), second.head());
        // Binding reads Project twice; acquisition checks it before/after.
        // Historical bodies still use only the exact canonical suffix below.
        assert_full_reads(
            &reads,
            &root,
            &[
                (".gitignore", 1),
                ("project.md", 4),
                (".runtime/current-v1/manifest.json", 2),
                (".runtime/current-v1/checkpoint.json", 1),
                (".runtime/current-v1/delta.jsonl", 1),
                (".runtime/history-v1/manifest.json", 2),
            ],
        );
        assert_eq!(
            *ranges.lock().unwrap(),
            vec![(
                root.authority_path().join("events.jsonl"),
                first.head().byte_boundary(),
                second.head().byte_boundary() - first.head().byte_boundary()
            )]
        );
        assert!(Store::open_current_generation(root.clone(), &producer).is_ok());
        assert_eq!(
            reader.generation_artifact_references(&reopened).unwrap(),
            latest.snapshot().referenced_artifacts
        );
        for bad in [
            b"broken".to_vec(),
            [membership.clone(), membership.clone()].concat(),
        ] {
            std::fs::write(&membership_path, &bad).unwrap();
            assert!(
                reader.acquire_current_generation(&producer).is_ok(),
                "unrelated consumers do not enumerate membership"
            );
            assert!(reader.generation_artifact_references(&reopened).is_err());
            assert_eq!(
                std::fs::read(&membership_path).unwrap(),
                bad,
                "no read repair"
            );
        }
        std::fs::write(&membership_path, &membership).unwrap();
        let mut legacy: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&history_path).unwrap()).unwrap();
        legacy["manifest"]["version"] = 4.into();
        legacy["manifest"]
            .as_object_mut()
            .unwrap()
            .remove("membership");
        legacy["digest"] = sha256(&canonical_value(&legacy["manifest"]).unwrap())
            .as_str()
            .into();
        let mut previous_version: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&history_path).unwrap()).unwrap();
        previous_version["manifest"]["version"] = 5.into();
        previous_version["manifest"]
            .as_object_mut()
            .unwrap()
            .remove("work_package_spec_summary_base");
        previous_version["digest"] =
            sha256(&canonical_value(&previous_version["manifest"]).unwrap())
                .as_str()
                .into();
        for (path, bad) in [
            (history_path.clone(), canonical_value(&legacy).unwrap()),
            (
                history_path.clone(),
                canonical_value(&previous_version).unwrap(),
            ),
            (directory.join("manifest.json"), old_manifest),
            (directory.join("checkpoint.json"), b"broken".to_vec()),
            (
                directory.join("delta.jsonl"),
                [
                    std::fs::read(directory.join("delta.jsonl")).unwrap(),
                    b"unpublished\n".to_vec(),
                ]
                .concat(),
            ),
            (history_path.clone(), old_history),
        ] {
            let saved = std::fs::read(&path).unwrap();
            std::fs::write(&path, &bad).unwrap();
            assert!(
                reader.acquire_current_generation(&producer).is_err(),
                "reject {}",
                path.display()
            );
            let before = std::fs::read(root.authority_path().join("events.jsonl")).unwrap();
            assert!(
                store
                    .append_current_event(&mut lease, &second, event(5), None)
                    .is_err(),
                "owned candidate cannot append over corrupt {}",
                path.display()
            );
            assert_eq!(
                std::fs::read(root.authority_path().join("events.jsonl")).unwrap(),
                before
            );
            assert_eq!(std::fs::read(&path).unwrap(), bad, "no read repair");
            std::fs::write(&path, saved).unwrap();
        }
        // A valid cache chain is not a substitute for the real canonical range.
        let mut altered = canonical.clone();
        altered[first.head().byte_boundary() as usize] = b'!';
        std::fs::write(root.authority_path().join("events.jsonl"), &altered).unwrap();
        assert_eq!(
            reader
                .read_generation_parts(&second.manifest)
                .unwrap_err()
                .code,
            StoreErrorCode::ReadSourceChanged
        );
        assert_eq!(
            reader
                .revalidate_generation_content(&second)
                .unwrap_err()
                .code,
            StoreErrorCode::ReadSourceChanged,
            "byte reuse still compares the actual canonical suffix"
        );
        std::fs::write(root.authority_path().join("events.jsonl"), &canonical).unwrap();
        // Restoring bytes changes metadata; only explicit rebuild renews binding.
        assert!(reader.acquire_current_generation(&producer).is_err());
        let refreshed = store.acquire_read().unwrap();
        let second = store
            .rebuild_current_generation(&mut lease, &refreshed, &producer, &delta)
            .unwrap();
        assert_eq!(
            second.head(),
            reopened.head(),
            "rebuild preserves chain identity"
        );
        // Cache publication changes are not canonical source changes. An
        // already loaded candidate remains current across same-source rebuild.
        let same_source = store
            .rebuild_current_generation(&mut lease, &refreshed, &producer, &delta)
            .unwrap();
        assert!(reader.generation_is_current(&second).unwrap());
        assert!(reader.generation_is_current(&same_source).unwrap());

        let durable = store.append_event(&mut lease, event(5)).unwrap();
        let latest = store.acquire_read().unwrap();
        store.ops = Box::new(GenerationWriteOps);
        assert_eq!(
            store
                .advance_current_generation(&mut lease, &second, &latest, &current, &current)
                .unwrap_err()
                .code,
            StoreErrorCode::Io
        );
        store.ops = Box::new(StdFileOps);
        assert!(reader.acquire_current_generation(&producer).is_err());
        assert!(
            store
                .advance_current_generation(&mut lease, &second, &latest, &current, &current)
                .is_err(),
            "do not adopt unpublished dependency tails"
        );
        let retry = store.append_event(&mut lease, event(5)).unwrap();
        assert!(!retry.is_new());
        assert_eq!(retry.receipt(), durable.receipt());
        assert_eq!(
            std::fs::read(root.authority_path().join("events.jsonl")).unwrap(),
            latest.ledger_bytes
        );
        let recovered = store
            .rebuild_current_generation(&mut lease, &latest, &producer, &current)
            .unwrap();
        assert_eq!(recovered.head().sequence(), 5);
        assert!(recovered.deltas().is_empty());
        let race = Store::bind_existing(
            root.clone(),
            Box::new(ReadOps {
                reads: Arc::default(),
                ranges: Arc::default(),
                changes: Mutex::new(VecDeque::from([Change::Replace(
                    root.as_path().join(reference.path),
                    b"corrupt artifact".to_vec(),
                )])),
            }),
        )
        .unwrap();
        assert_eq!(
            race.acquire_current_generation(&producer).unwrap_err().code,
            StoreErrorCode::ReadSourceChanged
        );
    }

    #[test]
    fn current_checkpoint_reopens_without_history_reads_and_refuses_source_drift() {
        let producer = sha256(b"test-current-owner-v1");
        let current =
            CanonicalPayload::new(br#"{"tip":"test-not-domain-proof"}"#.to_vec()).unwrap();
        // Include an unreferenced Project declaration: lazy current loading may
        // reuse its completed Store check, not remove it from source validity.
        for orphan in [false, true] {
            let (_temp, root, reference, _) = fixture();
            let ledger = root.authority_path().join("events.jsonl");
            if orphan {
                std::fs::write(&ledger, b"").unwrap();
            }
            let (store, acquired) = Store::open_read(root.clone()).unwrap();
            assert_eq!(acquired.snapshot.orphan_artifacts.is_empty(), !orphan);
            let mut lease = store.acquire_writer().unwrap();
            let checkpoint = store
                .rebuild_current_checkpoint(&mut lease, &acquired, &producer, &current)
                .unwrap();
            let head = checkpoint.head().clone();
            let directory = root.authority_path().join(".runtime/current-v1");
            let path = directory.join("checkpoint.json");
            let saved = std::fs::read(&path).unwrap();
            let canonical = std::fs::read(&ledger).unwrap();
            if !orphan {
                let earlier = store.acquire_read().unwrap().into_prefix_at(1).unwrap();
                assert_eq!(
                    store
                        .rebuild_current_checkpoint(&mut lease, &earlier, &producer, &current)
                        .unwrap_err()
                        .code,
                    StoreErrorCode::ReadSourceChanged
                );
                assert_eq!(
                    std::fs::read(&path).unwrap(),
                    saved,
                    "old prefix never replaces current"
                );
            }
            drop(lease);
            drop(store);
            drop(acquired);

            let reads = Arc::new(Mutex::new(BTreeMap::new()));
            let ranges = Arc::new(Mutex::new(Vec::new()));
            let mut reader = Store::bind_existing(
                root.clone(),
                Box::new(ReadOps {
                    reads: reads.clone(),
                    ranges: ranges.clone(),
                    changes: Mutex::new(VecDeque::new()),
                }),
            )
            .unwrap();
            assert_full_reads(&reads, &root, &[(".gitignore", 1), ("project.md", 2)]);
            let restored = reader.acquire_current_checkpoint(&producer).unwrap();
            assert_eq!(restored.head(), &head);
            assert_eq!(restored.current(), &current);
            assert!(reader.checkpoint_is_current(&restored).unwrap());
            assert_eq!(
                *reads.lock().unwrap(),
                BTreeMap::from([
                    (root.authority_path().join(".gitignore"), 1),
                    // Bind twice, acquire twice, then explicit currentness once.
                    (root.authority_path().join("project.md"), 5),
                    (path.clone(), 1),
                ])
            );
            assert!(
                ranges.lock().unwrap().is_empty(),
                "no hidden ledger-range read"
            );
            let (_, public) = Store::open_current_checkpoint(root.clone(), &producer).unwrap();
            assert_eq!(public.head(), &head);
            assert_eq!(std::fs::read(&ledger).unwrap(), canonical);
            assert_eq!(std::fs::read(&path).unwrap(), saved);

            // Cache refusal cannot repair the file or claim canonical damage.
            std::fs::write(&path, &saved[..saved.len() - 1]).unwrap();
            assert_eq!(
                reader
                    .acquire_current_checkpoint(&producer)
                    .unwrap_err()
                    .code,
                StoreErrorCode::RecoveryRequired
            );
            assert_eq!(std::fs::read(&path).unwrap(), saved[..saved.len() - 1]);
            std::fs::write(&path, &saved).unwrap();
            std::fs::rename(&path, directory.join("saved.json")).unwrap();
            assert_eq!(
                reader
                    .acquire_current_checkpoint(&producer)
                    .unwrap_err()
                    .code,
                StoreErrorCode::RecoveryRequired
            );
            assert!(!path.exists());
            std::fs::rename(directory.join("saved.json"), &path).unwrap();

            let artifact = root.as_path().join(&reference.path);
            let original = std::fs::read(&artifact).unwrap();
            let mut corrupt = original.clone();
            corrupt[0] ^= 1; // same length, old directory mtime alone is insufficient
            std::fs::write(&artifact, &corrupt).unwrap();
            assert_eq!(
                reader.checkpoint_is_current(&restored).unwrap_err().code,
                StoreErrorCode::ReadSourceChanged,
                "complete Project drift invalidates the Store identity itself"
            );
            assert!(reader.acquire_current_checkpoint(&producer).is_err());
            assert_eq!(
                std::fs::read(&path).unwrap(),
                saved,
                "no read repair on source drift"
            );
            let old = Store::open(root.clone()).unwrap_err();
            let full = Store::open_read(root.clone()).unwrap_err();
            assert_eq!(
                (old.code, old.path, old.offset, old.detail),
                (full.code, full.path, full.offset, full.detail),
                "explicit full fallback keeps original failure"
            );

            std::fs::write(&artifact, original).unwrap();
            let (writer, full) = Store::open_read(root.clone()).unwrap();
            let mut lease = writer.acquire_writer().unwrap();
            let rebuilt = writer
                .rebuild_current_checkpoint(&mut lease, &full, &producer, &current)
                .unwrap();
            assert_eq!(
                rebuilt.head(),
                &head,
                "rebuild does not change canonical chain identity"
            );
            assert_ne!(
                rebuilt.source_inputs_digest(),
                restored.source_inputs_digest()
            );
            drop(lease);
            // Discovery includes newly added nested paths, even empty dirs.
            let nested = root.authority_path().join("artifacts/new-directory");
            std::fs::create_dir(&nested).unwrap();
            assert!(
                !reader.checkpoint_is_current(&rebuilt).unwrap(),
                "ordinary non-Project source drift remains Ok(false)"
            );
            assert!(reader.acquire_current_checkpoint(&producer).is_err());
            std::fs::remove_dir(&nested).unwrap();
            let full = writer.acquire_read().unwrap();
            let mut lease = writer.acquire_writer().unwrap();
            writer
                .rebuild_current_checkpoint(&mut lease, &full, &producer, &current)
                .unwrap();
            drop(lease);
            // A race after decoding cannot publish a mixed source-bound view.
            reader.ops = Box::new(ReadOps {
                reads,
                ranges,
                changes: Mutex::new(VecDeque::from([Change::Replace(
                    ledger.clone(),
                    b"{\n".to_vec(),
                )])),
            });
            assert_eq!(
                reader
                    .acquire_current_checkpoint(&producer)
                    .unwrap_err()
                    .code,
                StoreErrorCode::ReadSourceChanged
            );
            assert_eq!(
                std::fs::read(&ledger).unwrap(),
                b"{\n",
                "reader does not repair canonical bytes"
            );
        }
    }

    #[test]
    fn checked_prefix_prunes_durable_facts_and_keeps_live_acquisition_guard() {
        let (_temp, root, reference, versions) = fixture();
        let (store, full) = Store::open_read(root.clone()).unwrap();
        let original = full.prefix().clone();
        let one = full.into_prefix_at(1).unwrap();
        assert_eq!(one.snapshot().events.len(), 1);
        assert_eq!(one.snapshot().operations.len(), 1);
        assert_eq!(one.prefix().byte_boundary(), versions[0].len() as u64);
        assert_eq!(one.prefix().bytes_digest(), &sha256(&versions[0]));
        assert_eq!(
            one.snapshot().last_digest.as_ref(),
            one.prefix().last_digest()
        );
        assert_eq!(one.artifact(&reference).unwrap().reference, reference);
        assert!(store.read_is_current(&one).unwrap());
        let latest = store.acquire_read().unwrap();
        assert!(latest.contains_prefix(one.prefix()));
        assert_eq!(latest.into_prefix_at(3).unwrap().prefix(), &original);
        let empty = store.acquire_read().unwrap().into_prefix_at(0).unwrap();
        assert_eq!(empty.prefix().byte_boundary(), 0);
        assert_eq!(empty.prefix().bytes_digest(), &sha256(b""));
        assert!(empty.snapshot().events.is_empty());
        assert!(empty.snapshot().operations.is_empty());
        assert!(empty.snapshot().referenced_artifacts.is_empty());
        assert!(empty.snapshot().last_digest.is_none());
        assert!(empty.artifact(&reference).is_err());
        assert_eq!(
            store
                .acquire_read()
                .unwrap()
                .into_prefix_at(u64::MAX)
                .unwrap_err()
                .code,
            StoreErrorCode::ReadSourceChanged
        );

        // A declaration published only in the valid suffix cannot leak into
        // the historical event/reference/payload view.
        let mut lease = store.acquire_writer().unwrap();
        let late = store
            .publish_and_append(
                &mut lease,
                ArtifactDraft {
                    protocol: keelume_model::NG_PROTOCOL.to_owned(),
                    generation_id: fixture_generation(),
                    work_package_candidate_publication: None,
                    plan_candidate_publication: None,
                    project_init: None,
                    payload: DeclarationPayload::Survey(keelume_model::SurveyDraftRevision {
                        schema_version: ModelSchemaVersion::V1,
                        id: keelume_model::SurveyId::new("LATE").unwrap(),
                        project_id: ProjectId::new("READ").unwrap(),
                        revision: keelume_model::Revision::new(1).unwrap(),
                        state: keelume_model::DeclarationState::Draft,
                        body: ValidatedText::new("Later declaration").unwrap(),
                        sources: vec![],
                    }),
                    semantic_json: CanonicalJson::new(b"{}".to_vec()).unwrap(),
                    markdown_body: "# Later\n".to_owned(),
                },
                event(4),
            )
            .unwrap()
            .0
            .artifact_ref()
            .clone();
        drop(lease);
        let full = store.acquire_read().unwrap();
        assert!(full.artifact(&late).is_ok());
        let scoped = full.into_prefix_at(3).unwrap();
        assert_eq!(scoped.prefix(), &original);
        assert_eq!(scoped.snapshot().operations.len(), 3);
        assert_eq!(scoped.snapshot().referenced_artifacts.len(), 1);
        assert!(scoped.artifact(&late).is_err());
        assert!(scoped.snapshot().orphan_artifacts.is_empty());
        assert!(store.read_is_current(&scoped).unwrap());
        assert!(!store.read_is_current(&one).unwrap());
        // Even though this scoped view ends at event 3, its guard still sees
        // changes to the event-4 acquisition and refuses publication.
        std::fs::write(root.authority_path().join("events.jsonl"), &versions[1]).unwrap();
        assert!(!store.read_is_current(&scoped).unwrap());
        let shorter = Store::open_read(root).unwrap().1;
        assert!(!shorter.contains_prefix(&original));
        assert!(shorter.into_prefix_at(3).is_err());
    }

    #[test]
    fn indexed_history_uses_exact_bucket_ranges_and_refuses_incomplete_sources() {
        use keelume_model::{ObjectRef, WorkPackageId};

        let temp = tempfile::tempdir().unwrap();
        let root = StoreRoot::new(temp.path().to_owned());
        let (mut store, mut lease) = Store::initialize(root.clone(), initial_project()).unwrap();
        // Find three distinct operation keys in one bucket. Two exist and one
        // does not: a bucket hit must never substitute for full-key equality.
        let bucket_for = |operation| {
            let key = format!("operation:{}", event(operation).operation_id.as_str());
            sha256(key.as_bytes()).as_str()[7..9].to_owned()
        };
        let bucket_id = bucket_for(1);
        let collision = (2..100_000)
            .filter(|id| bucket_for(*id) == bucket_id)
            .take(2)
            .collect::<Vec<_>>();
        assert_eq!(collision.len(), 2);
        let subject = ObjectRef::WorkPackage {
            work_package_id: WorkPackageId::new("T1").unwrap(),
        };
        let different = (2..100_000)
            .find(|id| bucket_for(*id) != bucket_id)
            .unwrap();
        for operation in [1, collision[0], different] {
            let mut draft = event(operation);
            draft.subjects = vec![subject.clone(), subject.clone()];
            store.append_event(&mut lease, draft).unwrap();
        }
        let acquired = store.acquire_read().unwrap();
        let original = std::fs::read(root.authority_path().join("events.jsonl")).unwrap();
        let directory = root.authority_path().join(".runtime/history-v1");
        assert_eq!(
            store.open_history_index(&acquired).unwrap_err().code,
            StoreErrorCode::RecoveryRequired
        );
        assert!(!directory.exists(), "read-only lookup does not repair");
        store.rebuild_history_index(&mut lease, &acquired).unwrap();
        drop(lease);
        let history = store.open_history_index(&acquired).unwrap();
        let heads = std::fs::read_dir(&directory).unwrap().count();
        assert_eq!(
            heads, 769,
            "256 locator buckets, 256 membership buckets, 256 compact-summary buckets and one manifest"
        );
        assert_eq!(
            std::fs::read(root.authority_path().join("events.jsonl")).unwrap(),
            original
        );
        let ranges = Arc::new(Mutex::new(Vec::new()));
        let reads = Arc::new(Mutex::new(BTreeMap::new()));
        store.ops = Box::new(ReadOps {
            ranges: ranges.clone(),
            reads: reads.clone(),
            changes: Mutex::default(),
        });
        let operation = event(1).operation_id;
        let found = store
            .history_events(&history, HistoryKey::Operation(&operation), 0, 1)
            .unwrap();
        assert_eq!(found, acquired.snapshot.events[..1]);
        // Before/after identity checks read Project; neither bucket lookup
        // nor exact event acquisition performs a whole-ledger read.
        assert_full_reads(&reads, &root, &[("project.md", 2)]);
        let actual = ranges.lock().unwrap().clone();
        assert_eq!(actual.len(), 2, "one bucket and one canonical event range");
        assert_eq!(actual[0].0, directory.join(format!("{bucket_id}.jsonl")));
        assert_eq!(actual[1].0, root.authority_path().join("events.jsonl"));
        assert!(actual[1].2 < original.len() as u64);
        let absent = event(collision[1]).operation_id;
        ranges.lock().unwrap().clear();
        assert!(
            store
                .history_events(&history, HistoryKey::Operation(&absent), 0, 1)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            ranges.lock().unwrap().len(),
            1,
            "missing exact key only reads its bucket"
        );
        for sequence in 0..3 {
            let page = store
                .history_events(&history, HistoryKey::Subject(&subject), sequence, 1)
                .unwrap();
            assert_eq!(
                page,
                acquired.snapshot.events[sequence as usize..sequence as usize + 1]
            );
        }
        // Duplicate event subjects generate only one row per exact key.
        assert_eq!(
            store
                .history_events(&history, HistoryKey::Subject(&subject), 0, 256)
                .unwrap(),
            acquired.snapshot.events
        );
        // Reverse pages select locators before loading event bodies. Retain
        // ascending order, an exclusive upper cut and full-bucket integrity.
        let reverse = |key, before, limit| {
            history_index::lookup_current_before(
                store.ops.as_ref(),
                &store.io_scope,
                &directory,
                &root.authority_path().join("events.jsonl"),
                &history.manifest,
                key,
                before,
                limit,
            )
        };
        ranges.lock().unwrap().clear();
        assert_eq!(
            reverse(HistoryKey::Subject(&subject), 4, 2).unwrap(),
            acquired.snapshot.events[1..]
        );
        assert_eq!(
            ranges.lock().unwrap().len(),
            3,
            "one bucket and exactly two event bodies"
        );
        assert_eq!(
            reverse(HistoryKey::Subject(&subject), 3, 1).unwrap(),
            acquired.snapshot.events[1..2]
        );
        assert!(
            reverse(HistoryKey::Subject(&subject), 1, 2)
                .unwrap()
                .is_empty()
        );
        assert!(
            reverse(HistoryKey::Operation(&absent), 4, 2)
                .unwrap()
                .is_empty()
        );
        for (before, limit) in [(0, 1), (5, 1), (4, 0), (4, 257)] {
            assert!(reverse(HistoryKey::Subject(&subject), before, limit).is_err());
        }
        let bucket_path = directory.join(format!("{bucket_id}.jsonl"));
        let bucket_bytes = std::fs::read(&bucket_path).unwrap();
        for corrupt in [b"broken".as_slice(), b"".as_slice()] {
            std::fs::write(&bucket_path, corrupt).unwrap();
            assert!(
                reverse(HistoryKey::Operation(&absent), 4, 1).is_err(),
                "corrupt bucket cannot become a historical absence"
            );
            assert_eq!(
                store
                    .history_events(&history, HistoryKey::Operation(&absent), 0, 1)
                    .unwrap_err()
                    .code,
                StoreErrorCode::RecoveryRequired
            );
            assert_eq!(
                std::fs::read(&bucket_path).unwrap(),
                corrupt,
                "no read repair"
            );
        }
        std::fs::remove_file(&bucket_path).unwrap();
        assert_eq!(
            store
                .history_events(&history, HistoryKey::Operation(&absent), 0, 1)
                .unwrap_err()
                .code,
            StoreErrorCode::RecoveryRequired
        );
        std::fs::write(&bucket_path, bucket_bytes).unwrap();
        let manifest_path = directory.join("manifest.json");
        let manifest_bytes = std::fs::read(&manifest_path).unwrap();
        let mut wrong: serde_json::Value = serde_json::from_slice(&manifest_bytes).unwrap();
        wrong["manifest"]["buckets"][0]["length"] = serde_json::json!(1_000_000);
        let wrong_bytes = crate::event_codec::canonical_value(&wrong).unwrap();
        std::fs::write(&manifest_path, &wrong_bytes).unwrap();
        assert_eq!(
            store.open_history_index(&acquired).unwrap_err().code,
            StoreErrorCode::RecoveryRequired
        );
        assert_eq!(std::fs::read(&manifest_path).unwrap(), wrong_bytes);
        std::fs::write(&manifest_path, manifest_bytes).unwrap();
        let older = store.acquire_read().unwrap().into_prefix_at(1).unwrap();
        assert_eq!(
            store.open_history_index(&older).unwrap_err().code,
            StoreErrorCode::RecoveryRequired
        );
        let foreign = tempfile::tempdir().unwrap();
        let (other, _lease) =
            Store::initialize(StoreRoot::new(foreign.path().to_owned()), initial_project())
                .unwrap();
        assert_eq!(
            other
                .history_events(&history, HistoryKey::Operation(&operation), 0, 1)
                .unwrap_err()
                .code,
            StoreErrorCode::ReadSourceChanged
        );
        // A valid later append invalidates this current-source handle; it cannot
        // silently replace the previously selected prefix with newer results.
        store.ops = Box::new(StdFileOps);
        let mut lease = store.acquire_writer().unwrap();
        store.append_event(&mut lease, event(100_001)).unwrap();
        assert_eq!(
            store
                .history_events(&history, HistoryKey::Operation(&operation), 0, 1)
                .unwrap_err()
                .code,
            StoreErrorCode::ReadSourceChanged
        );
        assert_eq!(history.prefix(), acquired.prefix());
        let latest = store.acquire_read().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let saved = directory.with_file_name("saved-history");
        let saved_manifest = std::fs::read(directory.join("manifest.json")).unwrap();
        let saved_ledger = std::fs::read(root.authority_path().join("events.jsonl")).unwrap();
        std::fs::rename(&directory, &saved).unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), &directory).unwrap();
        assert_eq!(
            store
                .rebuild_history_index(&mut lease, &latest)
                .unwrap_err()
                .code,
            StoreErrorCode::ReadSourceChanged
        );
        // The history producer rejects its linked target before publication;
        // neither the displaced index nor canonical ledger moves. Ordinary
        // binding does not scan unrelated runtime descendants.
        assert_eq!(
            std::fs::read(saved.join("manifest.json")).unwrap(),
            saved_manifest
        );
        assert_eq!(
            std::fs::read(root.authority_path().join("events.jsonl")).unwrap(),
            saved_ledger
        );
        assert_eq!(
            std::fs::read_dir(elsewhere.path()).unwrap().count(),
            0,
            "rebuild cannot follow a runtime directory symlink"
        );
    }

    #[test]
    fn history_advance_appends_only_affected_buckets_and_recovers_publication() {
        use keelume_model::{ObjectRef, WorkPackageId};

        // One real writer, a tiny canonical history, and the existing full
        // oracle. This isolates cache extension; acquisition is not timed or
        // claimed incremental by this test.
        let temp = tempfile::tempdir().unwrap();
        let root = StoreRoot::new(temp.path().to_owned());
        let (mut store, mut lease) = Store::initialize(root.clone(), initial_project()).unwrap();
        let subject = ObjectRef::WorkPackage {
            work_package_id: WorkPackageId::new("T1").unwrap(),
        };
        let draft = |id| {
            let mut result = event(id);
            result.subjects = vec![subject.clone()];
            result
        };
        store.append_event(&mut lease, draft(1)).unwrap();
        let first = store.acquire_read().unwrap();
        let mut previous = store.rebuild_history_index(&mut lease, &first).unwrap();
        let directory = root.authority_path().join(".runtime/history-v1");
        let disk = || -> BTreeMap<PathBuf, Vec<u8>> {
            std::fs::read_dir(&directory)
                .unwrap()
                .map(|entry| {
                    let path = entry.unwrap().path();
                    let bytes = std::fs::read(&path).unwrap();
                    (path, bytes)
                })
                .collect()
        };
        for (id, fail_manifest, fail_sync) in
            [(2, false, false), (3, true, false), (4, false, true)]
        {
            store.ops = Box::new(StdFileOps);
            store.append_event(&mut lease, draft(id)).unwrap();
            let acquired = store.acquire_read().unwrap();
            let canonical = std::fs::read(root.authority_path().join("events.jsonl")).unwrap();
            let before = disk();
            let appends = Arc::new(Mutex::new(Vec::new()));
            let ranges = Arc::new(Mutex::new(Vec::new()));
            let reads = Arc::new(Mutex::new(BTreeMap::new()));
            store.ops = Box::new(HistoryWriteOps {
                reads: reads.clone(),
                appends: appends.clone(),
                ranges: ranges.clone(),
                fail_manifest,
                fail_sync,
                manifest_published: Default::default(),
            });
            let result = store.advance_history_index(&mut lease, &previous, &acquired);
            // Lease + read acquisition, and a final source guard only on success.
            assert_full_reads(
                &reads,
                &root,
                &[
                    ("project.md", if fail_manifest || fail_sync { 2 } else { 3 }),
                    (".runtime/history-v1/manifest.json", 1),
                ],
            );
            let after = disk();
            let written = appends.lock().unwrap().clone();
            assert!(!written.is_empty() && written.len() <= 2);
            assert_eq!(
                *ranges.lock().unwrap(),
                written,
                "only affected old bucket prefixes are read"
            );
            for (path, bytes) in &before {
                if path.file_name().unwrap() == "manifest.json" {
                    continue;
                }
                if written.contains(path) {
                    assert!(after[path].starts_with(bytes) && after[path].len() > bytes.len());
                } else {
                    assert_eq!(&after[path], bytes, "unaffected bucket unchanged");
                }
            }
            assert_eq!(
                std::fs::read(root.authority_path().join("events.jsonl")).unwrap(),
                canonical
            );
            if fail_manifest || fail_sync {
                assert_eq!(result.unwrap_err().code, StoreErrorCode::Io);
            } else {
                assert_eq!(result.unwrap().prefix(), acquired.prefix());
            }
            appends.lock().unwrap().clear();
            reads.lock().unwrap().clear();
            store.ops = Box::new(HistoryWriteOps {
                reads: reads.clone(),
                appends: appends.clone(),
                ranges,
                fail_manifest: false,
                fail_sync: false,
                manifest_published: Default::default(),
            });
            let retry = store.advance_history_index(&mut lease, &previous, &acquired);
            assert_full_reads(
                &reads,
                &root,
                &[
                    ("project.md", if fail_manifest { 2 } else { 3 }),
                    (".runtime/history-v1/manifest.json", 1),
                ],
            );
            assert!(
                appends.lock().unwrap().is_empty(),
                "retry never duplicates bucket rows"
            );
            assert_eq!(
                disk(),
                after,
                "retry does not rewrite or truncate cache bytes"
            );
            if fail_manifest {
                assert_eq!(
                    after[&directory.join("manifest.json")],
                    before[&directory.join("manifest.json")]
                );
                assert_eq!(retry.unwrap_err().code, StoreErrorCode::RecoveryRequired);
                assert_eq!(
                    store.open_history_index(&acquired).unwrap_err().code,
                    StoreErrorCode::RecoveryRequired
                );
                store.ops = Box::new(StdFileOps);
                previous = store.rebuild_history_index(&mut lease, &acquired).unwrap();
            } else {
                // Retry cannot certify a matching manifest with damaged data.
                let path = &written[0];
                let mut corrupt = after[path].clone();
                corrupt[0] ^= 1;
                std::fs::write(path, &corrupt).unwrap();
                assert_eq!(
                    store
                        .advance_history_index(&mut lease, &previous, &acquired)
                        .unwrap_err()
                        .code,
                    StoreErrorCode::RecoveryRequired
                );
                assert!(appends.lock().unwrap().is_empty());
                assert_eq!(
                    std::fs::read(path).unwrap(),
                    corrupt,
                    "no repair on failed retry"
                );
                std::fs::write(path, &after[path]).unwrap();
                previous = retry.unwrap();
            }
            store.ops = Box::new(StdFileOps);
            assert_eq!(
                store
                    .history_events(&previous, HistoryKey::Subject(&subject), 0, 256)
                    .unwrap(),
                acquired.snapshot.events
            );
            // Incremental bytes are exactly the deterministic full-rebuild
            // bytes, not merely a matching route count or query sample.
            let incremental = disk();
            let rebuilt = store.rebuild_history_index(&mut lease, &acquired).unwrap();
            assert_eq!(rebuilt.manifest, previous.manifest);
            assert_eq!(disk(), incremental);
            assert_eq!(
                std::fs::read(root.authority_path().join("events.jsonl")).unwrap(),
                canonical
            );
        }
        drop(lease);
        let (reopened, acquired) = Store::open_read(root).unwrap();
        let history = reopened.open_history_index(&acquired).unwrap();
        assert_eq!(
            reopened
                .history_events(&history, HistoryKey::Subject(&subject), 0, 256)
                .unwrap(),
            acquired.snapshot.events
        );
    }

    #[test]
    fn valid_same_length_rewrite_does_not_reuse_original_prefix() {
        use crate::event_codec::{canonical_value, decode_stored_event, stored_preimage};
        let (_temp, root, _, versions) = fixture();
        let (store, original) = Store::open_read(root.clone()).unwrap();
        let prefix = original.prefix().clone();
        let mut rewritten = Vec::new();
        let mut previous = None;
        for line in versions[2]
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
        {
            let mut event = decode_stored_event(line).unwrap();
            if event.sequence == 1 {
                event.operation_id = Sha256Digest::new(format!("sha256:{:064x}", 99)).unwrap();
            }
            event.previous_digest = previous;
            event.event_digest = sha256(&stored_preimage(&event).unwrap());
            rewritten.extend(canonical_value(&event).unwrap());
            rewritten.push(b'\n');
            previous = Some(event.event_digest);
        }
        assert_eq!(rewritten.len(), versions[2].len());
        std::fs::write(root.authority_path().join("events.jsonl"), rewritten).unwrap();
        assert!(!store.read_is_current(&original).unwrap());
        let fresh = Store::open_read(root).unwrap().1;
        assert_eq!(fresh.prefix().authority_inode, prefix.authority_inode);
        assert_eq!(fresh.prefix().byte_boundary(), prefix.byte_boundary());
        assert_eq!(fresh.prefix().last_sequence(), prefix.last_sequence());
        assert!(!fresh.contains_prefix(&prefix));
        assert_ne!(fresh.into_prefix_at(3).unwrap().prefix(), &prefix);
    }

    #[test]
    fn owned_open_miss_scans_once_and_reads_each_artifact_once_without_writes() {
        let (_temp, root, reference, _) = fixture();
        let reads = Arc::new(Mutex::new(BTreeMap::new()));
        let (store, seed) = Store::open_with_scan_ops(
            root.clone(),
            true,
            Box::new(ReadOps {
                ranges: Arc::default(),
                reads: reads.clone(),
                changes: Mutex::new(VecDeque::new()),
            }),
        )
        .unwrap();
        // Bind: two Project reads. Scan: before/after binding plus one
        // retained Project declaration; repeated references reuse that body.
        assert_full_reads(
            &reads,
            &root,
            &[(".gitignore", 1), ("project.md", 5), ("events.jsonl", 1)],
        );
        let acquired = store.acquire_read_seed(seed).unwrap();
        // Seed handoff adds three identity guards, no second ledger/body scan.
        assert_full_reads(
            &reads,
            &root,
            &[(".gitignore", 1), ("project.md", 8), ("events.jsonl", 1)],
        );
        let initial = reads.lock().unwrap().clone();
        assert_eq!(acquired.snapshot().last_sequence, 3);
        for _ in 0..10 {
            assert_eq!(acquired.artifact(&reference).unwrap().reference, reference);
            assert_eq!(acquired.snapshot().events.len(), 3);
        }
        assert_eq!(*reads.lock().unwrap(), initial);
    }

    #[test]
    fn bounded_read_races_retry_or_preserve_corruption_and_root_errors() {
        for scenario in 0..5 {
            let (_temp, root, reference, versions) = if scenario == 4 {
                fixture_with_artifact(writer_artifact(1))
            } else {
                fixture()
            };
            let ledger = root.authority_path().join("events.jsonl");
            std::fs::write(&ledger, &versions[0]).unwrap();
            let mut damaged = None;
            let changes = match scenario {
                0 => vec![Change::Replace(ledger.clone(), versions[1].clone())],
                1 => vec![
                    Change::Replace(ledger.clone(), versions[1].clone()),
                    Change::Replace(ledger.clone(), versions[2].clone()),
                ],
                2 | 4 => {
                    let path = root.as_path().join(&reference.path);
                    let mut bytes = std::fs::read(&path).unwrap();
                    let last = bytes.len() - 2;
                    bytes[last] = 0;
                    damaged = Some((path.clone(), bytes.clone()));
                    vec![Change::Replace(path, bytes)]
                }
                _ => vec![Change::Root(root.authority_path())],
            };
            let reads = Arc::new(Mutex::new(BTreeMap::new()));
            let (store, seed) = Store::open_with_scan_ops(
                root.clone(),
                true,
                Box::new(ReadOps {
                    ranges: Arc::default(),
                    reads: reads.clone(),
                    changes: Mutex::new(changes.into()),
                }),
            )
            .unwrap();
            let result = store.acquire_read_seed(seed);
            match scenario {
                0 => assert_eq!(result.unwrap().snapshot().last_sequence, 2),
                4 => {
                    // A normal referenced declaration is not Store identity.
                    // The retry reaches its original event and preserves offset.
                    let error = result.unwrap_err();
                    assert_eq!(error.code, StoreErrorCode::MissingOrCorruptArtifact);
                    assert_eq!(error.path, Some(ledger.clone()));
                    assert_eq!(error.offset, Some(0));
                }
                2 => {
                    let error = result.unwrap_err();
                    assert_eq!(error.code, StoreErrorCode::ReadSourceChanged);
                    assert_eq!(error.path, Some(root.authority_path()));
                    assert_eq!(error.offset, None, "Project identity fails before replay");
                }
                _ => assert_eq!(result.unwrap_err().code, StoreErrorCode::ReadSourceChanged),
            }
            assert_eq!(
                reads.lock().unwrap()[&ledger],
                [2, 2, 1, 1, 2][scenario],
                "one initial scan; one retry only for ledger or non-Project races"
            );
            if let Some((path, bytes)) = damaged {
                assert_eq!(std::fs::read(path).unwrap(), bytes, "no corruption repair");
            }
            if scenario == 3 {
                assert_eq!(
                    std::fs::read_dir(root.authority_path()).unwrap().count(),
                    0,
                    "replacement authority remains untouched"
                );
                assert_eq!(
                    std::fs::read(root.as_path().join("saved-authority/events.jsonl")).unwrap(),
                    versions[0],
                    "displaced ledger remains untouched"
                );
            } else {
                let version = match scenario {
                    0 => 1,
                    1 => 2,
                    _ => 0,
                };
                assert_eq!(
                    std::fs::read(&ledger).unwrap(),
                    versions[version],
                    "read acquisition preserves the injected canonical bytes"
                );
            }
            assert!(!root.authority_path().join(".runtime/index.json").exists());
        }
    }

    #[test]
    fn differing_reference_keeps_read_failure_before_conflict_at_original_offset() {
        use crate::event_codec::{
            canonical_value, decode_stored_event, draft_preimage, stored_preimage,
        };
        let (_temp, root, _, versions) = fixture();
        let first = &versions[0];
        let second_line = &versions[1][first.len()..versions[1].len() - 1];
        let mut second = decode_stored_event(second_line).unwrap();
        second.artifacts[0].raw_digest =
            Sha256Digest::new(format!("sha256:{}", "0".repeat(64))).unwrap();
        second.draft_digest = sha256(
            &draft_preimage(
                &second.protocol,
                &second.generation_id,
                &second.actor,
                &second.action,
                &second.subjects,
                &second.artifacts,
                &second.payload,
            )
            .unwrap(),
        );
        second.event_digest = sha256(&stored_preimage(&second).unwrap());
        let mut bytes = first.clone();
        bytes.extend(canonical_value(&second).unwrap());
        bytes.push(b'\n');
        std::fs::write(root.authority_path().join("events.jsonl"), bytes).unwrap();
        let original = Store::open(root.clone()).unwrap_err();
        let staged = Store::open_read_staged(root.clone()).unwrap_err();
        let ReadOpenError::Open(staged) = staged else {
            panic!("invalid artifact is rejected at Store opening");
        };
        let owned = Store::open_read(root).unwrap_err();
        assert_eq!(
            (staged.code, staged.path, staged.offset, staged.detail),
            (
                owned.code,
                owned.path.clone(),
                owned.offset,
                owned.detail.clone()
            )
        );
        assert_eq!(owned.code, StoreErrorCode::MissingOrCorruptArtifact);
        assert_eq!(owned.offset, Some(first.len() as u64));
        assert_eq!(
            owned.detail,
            "artifact reference digests do not match immutable bytes"
        );
        assert_eq!(
            (owned.code, owned.path, owned.offset, owned.detail),
            (
                original.code,
                original.path,
                original.offset,
                original.detail
            )
        );
    }

    #[test]
    fn partial_tail_retains_acquisition_phase_and_original_store_error() {
        let (_temp, root, _, _) = fixture();
        let ledger = root.authority_path().join("events.jsonl");
        let mut bytes = std::fs::read(&ledger).unwrap();
        bytes.extend_from_slice(b"{\"partial\":");
        std::fs::write(&ledger, &bytes).unwrap();
        let original = Store::open(root.clone())
            .unwrap()
            .verified_replay_view()
            .unwrap_err();
        let staged = Store::open_read_staged(root.clone()).unwrap_err();
        let ReadOpenError::Acquisition(staged) = staged else {
            panic!("partial tail is rejected after successful Store opening");
        };
        let flat = Store::open_read(root).unwrap_err();
        assert_eq!(staged.code, StoreErrorCode::RecoveryRequired);
        assert_eq!(
            (&staged.code, &staged.path, &staged.offset, &staged.detail),
            (
                &original.code,
                &original.path,
                &original.offset,
                &original.detail
            )
        );
        assert_eq!(
            (&flat.code, &flat.path, &flat.offset, &flat.detail),
            (
                &original.code,
                &original.path,
                &original.offset,
                &original.detail
            )
        );
        assert_eq!(std::fs::read(ledger).unwrap(), bytes);
    }
}
