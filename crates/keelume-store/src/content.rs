//! Bounded immutable content, with storage identity separate from owner meaning.
//!
//! A descriptor supplies a whole-content digest and length, not a list of chunk
//! references. Raw paths are derived here. Returned chunk bytes remain provisional
//! until `finish`; no partial read, staged input or publication is an owner receipt.

use std::{
    io::Read,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use keelume_model::{
    Sha256Digest,
    canonical::{CONTENT_CHUNK_BYTES, ContentRefV1},
};
use sha2::{Digest, Sha256};

use crate::{
    Store, StoreError, StoreErrorCode,
    digest::sha256,
    fsops::{FaultPoint, NoClobber},
    identity::observed_metadata,
    lock::WriterLease,
    replay_candidate::{AuthorityFileKindV1, AuthorityFileStampV1},
};

static STAGE_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// Confirmed local publication work. This is not canonical membership or owner admission.
#[derive(Clone, Debug)]
pub struct ContentPublicationV1 {
    reference: ContentRefV1,
    published_chunks: u64,
    reused_chunks: u64,
    source: ContentSourceV1,
}

impl ContentPublicationV1 {
    pub fn reference(&self) -> &ContentRefV1 {
        &self.reference
    }
    pub fn published_chunks(&self) -> u64 {
        self.published_chunks
    }
    pub fn reused_chunks(&self) -> u64 {
        self.reused_chunks
    }
    /// Final observed sources, for rechecking before a consumer publishes its
    /// own pointer. This avoids re-reading and hashing the newly stored bytes.
    pub(crate) fn into_source(self) -> ContentSourceV1 {
        self.source
    }
}

/// Runtime-only physical layout made from actual bytes. It is not a permanent
/// chunk manifest, a content publication or an owner/canonical membership proof.
#[derive(Clone, Debug)]
pub struct PlannedContentV1 {
    reference: ContentRefV1,
    chunk_digests: Vec<Sha256Digest>,
}
impl PlannedContentV1 {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, StoreError> {
        Ok(Self {
            reference: ContentRefV1::new(sha256(bytes), bytes.len() as u64).map_err(invalid)?,
            chunk_digests: bytes
                .chunks(CONTENT_CHUNK_BYTES as usize)
                .map(sha256)
                .collect(),
        })
    }
    /// A single raw chunk is the entire logical content, so its digest really
    /// is the whole-content digest. Multi-chunk contents require actual bytes.
    pub fn from_single_chunk_reference(reference: &ContentRefV1) -> Result<Self, StoreError> {
        if reference.chunk_count() > 1 {
            return Err(invalid(
                "multi-chunk layout requires actual encoded content",
            ));
        }
        Ok(Self {
            reference: reference.clone(),
            chunk_digests: (reference.chunk_count() == 1)
                .then(|| reference.digest().clone())
                .into_iter()
                .collect(),
        })
    }
    pub fn reference(&self) -> &ContentRefV1 {
        &self.reference
    }
}

struct ContentPlacementChunkV1 {
    path: String,
    raw_digest: Sha256Digest,
    byte_length: u64,
    present: bool,
}

pub struct ContentPlacementFileV1<'a> {
    pub path: &'a str,
    pub raw_digest: &'a Sha256Digest,
    pub byte_length: u64,
    pub present: bool,
}

/// Exact logical file-byte facts for one planned content. Allocation blocks,
/// directory overhead and free-space reservation are deliberately not claimed.
pub struct ContentPlacementV1 {
    reference: ContentRefV1,
    source: ContentSourceV1,
    missing: Vec<PathBuf>,
    files: Vec<ContentPlacementChunkV1>,
    reused_bytes: u64,
    new_final_bytes: u64,
}
impl ContentPlacementV1 {
    pub fn reference(&self) -> &ContentRefV1 {
        &self.reference
    }
    pub fn reused_bytes(&self) -> u64 {
        self.reused_bytes
    }
    pub fn new_final_bytes(&self) -> u64 {
        self.new_final_bytes
    }
    pub fn files(&self) -> impl Iterator<Item = ContentPlacementFileV1<'_>> {
        self.files.iter().map(|file| ContentPlacementFileV1 {
            path: &file.path,
            raw_digest: &file.raw_digest,
            byte_length: file.byte_length,
            present: file.present,
        })
    }
}

/// Volatile free-space observation for the existing staging/final ancestors.
/// None means unsupported, overflow or multiple devices; it never means zero.
pub struct ContentSpaceObservationV1 {
    store_id: u64,
    ancestors: Vec<AuthorityFileStampV1>,
    missing: Vec<PathBuf>,
    available_bytes: Option<u64>,
    filesystem_device: Option<u64>,
}
impl ContentSpaceObservationV1 {
    pub fn available_bytes(&self) -> Option<u64> {
        self.available_bytes
    }
    pub fn filesystem_device(&self) -> Option<u64> {
        self.filesystem_device
    }
}

/// The original failure plus this call's observations. Failure never promises rollback.
#[derive(Debug)]
pub struct ContentPublishErrorV1 {
    error: StoreError,
    effects_may_exist: bool,
    completed_chunks: u64,
    staging_directory: Option<PathBuf>,
    cleanup_error: Option<StoreError>,
}

impl ContentPublishErrorV1 {
    pub fn error(&self) -> &StoreError {
        &self.error
    }
    pub fn into_error(self) -> StoreError {
        self.error
    }
    pub fn effects_may_exist(&self) -> bool {
        self.effects_may_exist
    }
    pub fn completed_chunks(&self) -> u64 {
        self.completed_chunks
    }
    pub fn staging_directory(&self) -> Option<&Path> {
        self.staging_directory.as_deref()
    }
    pub fn cleanup_error(&self) -> Option<&StoreError> {
        self.cleanup_error.as_ref()
    }
}
impl std::fmt::Display for ContentPublishErrorV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "content publication after {} confirmed chunks: {}",
            self.completed_chunks, self.error
        )
    }
}
impl std::error::Error for ContentPublishErrorV1 {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// One bounded buffer. Its bytes have not yet passed the whole-content check.
#[derive(Debug)]
pub struct ContentChunkV1 {
    ordinal: u64,
    bytes: Vec<u8>,
}
impl ContentChunkV1 {
    pub fn ordinal(&self) -> u64 {
        self.ordinal
    }
    pub fn unverified_bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn into_unverified_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

/// Runtime source facts only. Never serialized as another content manifest.
/// Ancestors guard identity (device/inode/kind), while chunk stamps guard every
/// field. New sibling content may change directory times without replacing it.
#[derive(Clone, Debug)]
pub(crate) struct ContentSourceV1 {
    store_id: u64,
    pub(crate) ancestor_stamps: Vec<AuthorityFileStampV1>,
    pub(crate) chunk_stamps: Vec<AuthorityFileStampV1>,
}

/// A complete, same-Store content read with private source observations. Keep
/// this value through consumer work and recheck it with
/// [`Store::check_content_reads_v1`] at the consumer's final source boundary.
/// It establishes neither owner membership nor a current-cut or writer grant.
#[derive(Debug)]
pub struct ContentReadV1 {
    reference: ContentRefV1,
    source: ContentSourceV1,
}
impl ContentReadV1 {
    pub fn reference(&self) -> &ContentRefV1 {
        &self.reference
    }
    pub(crate) fn into_source(self) -> ContentSourceV1 {
        self.source
    }
}

pub struct ContentReaderV1<'a> {
    store: &'a Store,
    reference: ContentRefV1,
    source: ContentSourceV1,
    next: u64,
    digest: Sha256,
    failed: bool,
}

impl ContentReaderV1<'_> {
    /// Checks this new chunk and fixed ancestor identities. `finish` checks all
    /// accumulated source stamps once, avoiding a quadratic prefix rescan. Any
    /// failure invalidates this reader; recovery starts with a fresh reader.
    pub fn next_chunk(&mut self) -> Result<Option<ContentChunkV1>, StoreError> {
        if self.failed {
            return Err(changed("content reader already failed"));
        }
        self.failed = true;
        self.store
            .check_content_ancestors(&self.source.ancestor_stamps)?;
        if self.next == self.reference.chunk_count() {
            self.failed = false;
            return Ok(None);
        }
        let ordinal = self.next;
        let path = self.store.content_chunk_path_v1(&self.reference, ordinal)?;
        let read = self.store.ops.read_bounded_exact(
            &self.store.io_scope,
            &path,
            self.reference.chunk_length(ordinal).map_err(invalid)?,
        )?;
        self.store
            .ops
            .fault(FaultPoint::AfterContentReadChunk(ordinal))?;
        if self.store.io_scope.file_stamp(&path)? != read.stamp {
            return Err(changed(
                "new content chunk changed before observation completed",
            ));
        }
        self.store
            .check_content_ancestors(&self.source.ancestor_stamps)?;
        self.source.chunk_stamps.push(read.stamp);
        self.digest.update(&read.bytes);
        self.next += 1;
        self.failed = false;
        Ok(Some(ContentChunkV1 {
            ordinal,
            bytes: read.bytes,
        }))
    }

    /// Only this result confirms the complete digest and the retained source
    /// observations. Consumers must not use provisional bytes as qualified facts.
    pub fn finish(self) -> Result<ContentReadV1, StoreError> {
        if self.failed || self.next != self.reference.chunk_count() {
            return Err(changed("content reader did not complete every chunk"));
        }
        self.store.check_content_source_v1(&self.source)?;
        let digest =
            Sha256Digest::new(format!("sha256:{:x}", self.digest.finalize())).map_err(invalid)?;
        if &digest != self.reference.digest() {
            return Err(StoreError::new(
                StoreErrorCode::MissingOrCorruptArtifact,
                "complete raw content digest differs from its descriptor",
            ));
        }
        Ok(ContentReadV1 {
            reference: self.reference,
            source: self.source,
        })
    }
}

struct StagedChunk {
    stamp: AuthorityFileStampV1,
    digest: Sha256Digest,
}

impl Store {
    /// Streams a non-seekable input through a private temporary stage before
    /// exposing any canonical chunk under the expected whole digest. Otherwise
    /// a bad final digest could poison the correct no-clobber address forever.
    ///
    /// Uses at most one 4 MiB byte buffer; temporary disk and runtime source facts
    /// grow with input length. No on-disk chunk-ref list or global object table is
    /// created. Cleanup removes only this call's identity-checked temporary files
    /// and empty stage. Uncertain temporary effects and all published canonical
    /// chunks remain on failure; cleanup failure never replaces the original error.
    pub fn publish_content_v1(
        &self,
        lease: &WriterLease,
        expected: &ContentRefV1,
        source: &mut impl Read,
    ) -> Result<ContentPublicationV1, ContentPublishErrorV1> {
        let mut effects_may_exist = false;
        let mut completed_chunks = 0;
        let mut staging_directory = None;
        let mut staging_ancestors = Vec::new();
        let mut staged = Vec::new();
        let result = (|| {
            self.validate_writer_lease(lease)?;
            if expected.chunk_count() == 0 {
                require_eof(source)?;
                let source = ContentSourceV1 {
                    store_id: self.store_id,
                    ancestor_stamps: vec![
                        self.io_scope.directory_stamp(&self.root.authority_path())?,
                    ],
                    chunk_stamps: Vec::new(),
                };
                self.check_content_source_v1(&source)?;
                return Ok(ContentPublicationV1 {
                    reference: expected.clone(),
                    published_chunks: 0,
                    reused_chunks: 0,
                    source,
                });
            }
            effects_may_exist = true;
            let authority = self.root.authority_path();
            let runtime = authority.join(".runtime");
            let publish = runtime.join("publish");
            self.ensure_content_directory(&runtime)?;
            self.ensure_content_directory(&publish)?;
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(invalid)?
                .as_nanos();
            let sequence = STAGE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let stage = publish.join(format!(
                "content-stage-{}-{nonce}-{sequence}",
                std::process::id()
            ));
            staging_directory = Some(stage.clone());
            // Unique names are never adopted after AlreadyExists.
            self.ops.create_dir(&self.io_scope, &stage)?;
            self.ops.sync_dir(&self.io_scope, &stage)?;
            self.ops.sync_dir(&self.io_scope, &publish)?;
            staging_ancestors = [&authority, &runtime, &publish, &stage]
                .into_iter()
                .map(|path| self.io_scope.directory_stamp(path))
                .collect::<Result<Vec<_>, _>>()?;
            let mut whole = Sha256::new();
            let mut buffer = vec![0; CONTENT_CHUNK_BYTES as usize];
            for ordinal in 0..expected.chunk_count() {
                self.check_content_ancestors(&staging_ancestors)?;
                let length = expected.chunk_length(ordinal).map_err(invalid)? as usize;
                source.read_exact(&mut buffer[..length]).map_err(|error| {
                    StoreError::new(
                        if error.kind() == std::io::ErrorKind::UnexpectedEof {
                            StoreErrorCode::InvalidCanonicalPayload
                        } else {
                            StoreErrorCode::Io
                        },
                        format!(
                            "content input ended or failed before its declared length: {error}"
                        ),
                    )
                })?;
                let bytes = &buffer[..length];
                whole.update(bytes);
                let digest = sha256(bytes);
                let path = stage.join(chunk_name(ordinal));
                if self
                    .ops
                    .write_no_clobber(&self.io_scope, &publish, &path, bytes, false)?
                    != NoClobber::Published
                {
                    return Err(changed("unique content stage already contains a chunk"));
                }
                self.ops.sync_dir(&self.io_scope, &stage)?;
                let stamp = self.io_scope.file_stamp(&path)?;
                if stamp.length != length as u64 {
                    return Err(changed("staged content length changed"));
                }
                staged.push(StagedChunk { stamp, digest });
                self.check_content_ancestors(&staging_ancestors)?;
            }
            drop(buffer);
            require_eof(source)?;
            let digest =
                Sha256Digest::new(format!("sha256:{:x}", whole.finalize())).map_err(invalid)?;
            if &digest != expected.digest() {
                return Err(invalid(
                    "content input digest differs from the declared whole digest",
                ));
            }
            // The caller's Read may execute arbitrary code; revalidate the bound
            // writer after it finishes and before canonical publication begins.
            self.validate_writer_lease(lease)?;
            self.check_content_ancestors(&staging_ancestors)?;
            let content = authority.join("content-v1");
            let directory = self.content_directory_v1(expected);
            self.ensure_content_directory(&content)?;
            self.ensure_content_directory(&directory)?;
            let ancestors = [&authority, &content, &directory]
                .into_iter()
                .map(|path| self.io_scope.directory_stamp(path))
                .collect::<Result<Vec<_>, _>>()?;
            let mut published_chunks = 0;
            let mut reused_chunks = 0;
            let mut final_source = ContentSourceV1 {
                store_id: self.store_id,
                ancestor_stamps: ancestors.clone(),
                chunk_stamps: Vec::new(),
            };
            for (ordinal, original) in (0..expected.chunk_count()).zip(&staged) {
                self.check_content_ancestors(&staging_ancestors)?;
                self.check_content_ancestors(&ancestors)?;
                let staged_path = stage.join(chunk_name(ordinal));
                let staged_read = self.ops.read_bounded_exact(
                    &self.io_scope,
                    &staged_path,
                    expected.chunk_length(ordinal).map_err(invalid)?,
                )?;
                if staged_read.stamp != original.stamp
                    || sha256(&staged_read.bytes) != original.digest
                {
                    return Err(changed("verified content stage changed before publication"));
                }
                let path = self.content_chunk_path_v1(expected, ordinal)?;
                self.ops
                    .fault(FaultPoint::BeforeContentChunkPublish(ordinal))?;
                self.check_content_ancestors(&ancestors)?;
                let outcome = self.ops.write_no_clobber(
                    &self.io_scope,
                    &publish,
                    &path,
                    &staged_read.bytes,
                    false,
                )?;
                drop(staged_read);
                // Both Published and Exists verify the complete file and regain
                // durability, including a previous call's interrupted parent sync.
                let read = self.ops.read_bounded_exact(
                    &self.io_scope,
                    &path,
                    expected.chunk_length(ordinal).map_err(invalid)?,
                )?;
                if sha256(&read.bytes) != original.digest {
                    return Err(StoreError::at_path(
                        StoreErrorCode::ArtifactConflict,
                        &path,
                        "existing raw content chunk differs from the verified input",
                    ));
                }
                drop(read.bytes);
                self.ops.sync_file(&self.io_scope, &path)?;
                for ancestor in [&directory, &content, &authority, self.root.as_path()] {
                    self.ops.sync_dir(&self.io_scope, ancestor)?;
                }
                self.check_content_ancestors(&ancestors)?;
                if self.io_scope.file_stamp(&path)? != read.stamp {
                    return Err(changed(
                        "content chunk changed during durability confirmation",
                    ));
                }
                match outcome {
                    NoClobber::Published => published_chunks += 1,
                    NoClobber::Exists => reused_chunks += 1,
                }
                final_source.chunk_stamps.push(read.stamp);
                completed_chunks += 1;
                self.ops.fault(FaultPoint::AfterContentChunkSync(ordinal))?;
            }
            // Cleanup is strictly this call's private stage, never unreferenced
            // canonical chunks. Partial cleanup failure is reported with its path.
            self.cleanup_content_stage_v1(&stage, &staging_ancestors, &staged)?;
            staging_directory = None;
            // Earlier chunks can change while later chunks are being published
            // or while the stage is cleaned. Success binds the complete source,
            // and the consumer can recheck this same observation before commit.
            self.check_content_source_v1(&final_source)?;
            Ok(ContentPublicationV1 {
                reference: expected.clone(),
                published_chunks,
                reused_chunks,
                source: final_source,
            })
        })();
        result.map_err(|error| {
            let cleanup_error = staging_directory.as_ref().and_then(|stage| {
                self.cleanup_content_stage_v1(stage, &staging_ancestors, &staged)
                    .err()
            });
            if cleanup_error.is_none() {
                staging_directory = None;
            }
            ContentPublishErrorV1 {
                error,
                effects_may_exist,
                completed_chunks,
                staging_directory,
                cleanup_error,
            }
        })
    }

    pub fn read_content_v1(
        &self,
        reference: &ContentRefV1,
    ) -> Result<ContentReaderV1<'_>, StoreError> {
        self.validate_project_binding()?;
        let mut paths = vec![self.root.authority_path()];
        if reference.chunk_count() != 0 {
            paths.push(self.root.authority_path().join("content-v1"));
            paths.push(self.content_directory_v1(reference));
        }
        let source = ContentSourceV1 {
            store_id: self.store_id,
            ancestor_stamps: paths
                .iter()
                .map(|path| self.io_scope.directory_stamp(path))
                .collect::<Result<_, _>>()?,
            chunk_stamps: Vec::new(),
        };
        self.check_content_source_v1(&source)?;
        Ok(ContentReaderV1 {
            store: self,
            reference: reference.clone(),
            source,
            next: 0,
            digest: Sha256::new(),
            failed: false,
        })
    }

    /// Observe each expected final chunk, including partial previous publication.
    /// Existing chunks must match the real per-chunk digest before reuse is counted.
    /// This is read-only and creates neither staging directories nor content.
    pub fn preview_content_placement_v1(
        &self,
        plan: &PlannedContentV1,
    ) -> Result<ContentPlacementV1, StoreError> {
        self.validate_project_binding()?;
        let reference = &plan.reference;
        let mut source = ContentSourceV1 {
            store_id: self.store_id,
            ancestor_stamps: vec![self.io_scope.directory_stamp(&self.root.authority_path())?],
            chunk_stamps: Vec::new(),
        };
        let mut missing = Vec::new();
        let mut directory_exists = true;
        if reference.chunk_count() != 0 {
            for path in [
                self.root.authority_path().join("content-v1"),
                self.content_directory_v1(reference),
            ] {
                if !directory_exists {
                    break;
                }
                match observed_metadata(&path) {
                    Ok(_) => source
                        .ancestor_stamps
                        .push(self.io_scope.directory_stamp(&path)?),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        missing.push(path);
                        directory_exists = false;
                    }
                    Err(error) => return Err(StoreError::io(path, error)),
                }
            }
        }
        let mut files = Vec::with_capacity(plan.chunk_digests.len());
        let mut reused_bytes = 0_u64;
        let mut new_final_bytes = 0_u64;
        for (ordinal, raw_digest) in plan.chunk_digests.iter().enumerate() {
            let ordinal = ordinal as u64;
            let path = self.content_chunk_path_v1(reference, ordinal)?;
            let length = reference.chunk_length(ordinal).map_err(invalid)?;
            let present = if directory_exists {
                match observed_metadata(&path) {
                    Ok(_) => {
                        let read = self.ops.read_bounded_exact(&self.io_scope, &path, length)?;
                        if sha256(&read.bytes) != *raw_digest {
                            return Err(StoreError::at_path(
                                StoreErrorCode::MissingOrCorruptArtifact,
                                &path,
                                "planned content conflicts with an existing raw chunk",
                            ));
                        }
                        source.chunk_stamps.push(read.stamp);
                        true
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        missing.push(path.clone());
                        false
                    }
                    Err(error) => return Err(StoreError::io(&path, error)),
                }
            } else {
                false
            };
            let total = if present {
                &mut reused_bytes
            } else {
                &mut new_final_bytes
            };
            *total = total
                .checked_add(length)
                .ok_or_else(|| invalid("content placement byte overflow"))?;
            files.push(ContentPlacementChunkV1 {
                path: path
                    .strip_prefix(self.root.as_path())
                    .map_err(invalid)?
                    .to_str()
                    .ok_or_else(|| invalid("content path is not UTF-8"))?
                    .to_owned(),
                raw_digest: raw_digest.clone(),
                byte_length: length,
                present,
            });
        }
        let placement = ContentPlacementV1 {
            reference: reference.clone(),
            source,
            missing,
            files,
            reused_bytes,
            new_final_bytes,
        };
        self.check_content_placements_v1(std::slice::from_ref(&placement))?;
        Ok(placement)
    }

    pub fn check_content_placements_v1(
        &self,
        placements: &[ContentPlacementV1],
    ) -> Result<(), StoreError> {
        self.check_content_sources_v1(placements.iter().map(|placement| &placement.source))?;
        for placement in placements {
            for path in &placement.missing {
                match observed_metadata(path) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(StoreError::io(path, error)),
                    Ok(_) => return Err(changed("planned content absence changed")),
                }
            }
        }
        self.check_content_sources_v1(placements.iter().map(|placement| &placement.source))
    }

    /// Observe capacity on the actual existing directory descriptors used by
    /// content staging and final publication. This is volatile, not a lease.
    pub fn observe_content_space_v1(
        &self,
        placements: &[ContentPlacementV1],
    ) -> Result<ContentSpaceObservationV1, StoreError> {
        self.validate_project_binding()?;
        self.check_content_placements_v1(placements)?;
        let authority = self.root.authority_path();
        let mut ancestors = vec![self.io_scope.directory_stamp(&authority)?];
        let mut missing = Vec::new();
        let mut destinations = Vec::new();
        for suffixes in [&[".runtime", "publish"][..], &["content-v1"][..]] {
            let mut parent = authority.clone();
            for suffix in suffixes {
                let path = parent.join(suffix);
                match observed_metadata(&path) {
                    Ok(_) => {
                        ancestors.push(self.io_scope.directory_stamp(&path)?);
                        parent = path;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        missing.push(path);
                        break;
                    }
                    Err(error) => return Err(StoreError::io(path, error)),
                }
            }
            destinations.push(parent);
        }
        for placement in placements {
            ancestors.extend(placement.source.ancestor_stamps.iter().cloned());
        }
        let device = ancestors[0].device_id;
        let single_device = ancestors.iter().all(|stamp| stamp.device_id == device);
        let mut available = None;
        if single_device {
            for path in destinations {
                let sample = self.io_scope.available_bytes(&path)?;
                available = match (available, sample) {
                    (None, Some(value)) => Some(value),
                    (Some(previous), Some(value)) => Some(previous.min(value)),
                    (_, None) => {
                        available = None;
                        break;
                    }
                };
            }
        }
        let observation = ContentSpaceObservationV1 {
            store_id: self.store_id,
            ancestors,
            missing,
            available_bytes: available,
            filesystem_device: single_device.then_some(device),
        };
        self.check_content_space_observation_v1(&observation)?;
        Ok(observation)
    }

    pub fn check_content_space_observation_v1(
        &self,
        observation: &ContentSpaceObservationV1,
    ) -> Result<(), StoreError> {
        if observation.store_id != self.store_id {
            return Err(changed("space observation belongs to another Store"));
        }
        self.check_content_ancestors(&observation.ancestors)?;
        for path in &observation.missing {
            match observed_metadata(path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(StoreError::io(path, error)),
                Ok(_) => return Err(changed("space destination ancestry changed")),
            }
        }
        Ok(())
    }

    /// Recheck completed reads after consumer work, sharing repeated ancestor
    /// and chunk observations within this batch. This performs no content read,
    /// writer acquisition, publication or sync. Receipts must belong to this
    /// Store; a newly bound Store needs newly acquired observations.
    ///
    /// The consumer retains its original current acquisition and performs its
    /// normal final current-source check after this check. This content-only
    /// observation does not establish that a reference belongs to that cut.
    pub fn check_content_reads_v1(&self, reads: &[ContentReadV1]) -> Result<(), StoreError> {
        self.check_content_sources_v1(reads.iter().map(|read| &read.source))
    }

    /// Recheck completed publications before the consumer's canonical append
    /// or pointer publication, without rereading the newly stored content.
    /// The original writer/current-source checks are still required: a
    /// publication receipt is an observation, never permission to write.
    pub fn check_content_publications_v1(
        &self,
        publications: &[ContentPublicationV1],
    ) -> Result<(), StoreError> {
        self.check_content_sources_v1(publications.iter().map(|publication| &publication.source))
    }

    /// Exact lexical placement only; this does not inspect or qualify a file.
    pub fn content_chunk_relative_path_v1(
        reference: &ContentRefV1,
        ordinal: u64,
    ) -> Result<keelume_model::RepoRelativePath, StoreError> {
        reference.chunk_length(ordinal).map_err(invalid)?;
        keelume_model::RepoRelativePath::new(format!(
            ".keelume/content-v1/{}/{}",
            &reference.digest().as_str()[7..],
            chunk_name(ordinal),
        ))
        .map_err(invalid)
    }

    pub(crate) fn content_chunk_path_v1(
        &self,
        reference: &ContentRefV1,
        ordinal: u64,
    ) -> Result<PathBuf, StoreError> {
        Ok(self
            .root
            .as_path()
            .join(Self::content_chunk_relative_path_v1(reference, ordinal)?.as_str()))
    }

    fn content_directory_v1(&self, reference: &ContentRefV1) -> PathBuf {
        self.root
            .authority_path()
            .join("content-v1")
            .join(&reference.digest().as_str()[7..])
    }

    pub(crate) fn check_content_source_v1(
        &self,
        source: &ContentSourceV1,
    ) -> Result<(), StoreError> {
        if source.store_id != self.store_id {
            return Err(changed(
                "content source belongs to another Store acquisition",
            ));
        }
        self.check_content_ancestors(&source.ancestor_stamps)?;
        for stamp in &source.chunk_stamps {
            let path = self.root.as_path().join(&stamp.relative_path);
            if self.io_scope.file_stamp(&path)? != *stamp {
                return Err(changed("observed content chunk changed"));
            }
        }
        self.check_content_ancestors(&source.ancestor_stamps)
    }

    /// Recheck a finite same-Store content batch without revisiting shared
    /// ancestors or chunks for every body. Identity-only directory semantics
    /// match the single-source boundary; chunk stamps remain complete.
    pub(crate) fn check_content_sources_v1<'a>(
        &self,
        sources: impl IntoIterator<Item = &'a ContentSourceV1>,
    ) -> Result<(), StoreError> {
        let mut ancestors = std::collections::BTreeMap::<String, AuthorityFileStampV1>::new();
        let mut chunks = std::collections::BTreeMap::<String, AuthorityFileStampV1>::new();
        for source in sources {
            if source.store_id != self.store_id {
                return Err(changed(
                    "content source belongs to another Store acquisition",
                ));
            }
            for stamp in &source.ancestor_stamps {
                if let Some(prior) = ancestors.get(&stamp.relative_path) {
                    if prior.device_id != stamp.device_id
                        || prior.inode != stamp.inode
                        || prior.file_kind != stamp.file_kind
                    {
                        return Err(changed(
                            "shared content ancestor identity differs within batch",
                        ));
                    }
                } else {
                    ancestors.insert(stamp.relative_path.clone(), stamp.clone());
                }
            }
            for stamp in &source.chunk_stamps {
                if let Some(prior) = chunks.insert(stamp.relative_path.clone(), stamp.clone())
                    && prior != *stamp
                {
                    return Err(changed("shared content chunk changed within batch"));
                }
            }
        }
        let ancestors = ancestors.into_values().collect::<Vec<_>>();
        self.check_content_ancestors(&ancestors)?;
        for stamp in chunks.values() {
            if self
                .io_scope
                .file_stamp(&self.root.as_path().join(&stamp.relative_path))?
                != *stamp
            {
                return Err(changed("observed content chunk changed"));
            }
        }
        self.check_content_ancestors(&ancestors)
    }

    fn check_content_ancestors(&self, stamps: &[AuthorityFileStampV1]) -> Result<(), StoreError> {
        for expected in stamps {
            let path = self.root.as_path().join(&expected.relative_path);
            let actual = self.io_scope.directory_stamp(&path)?;
            if expected.file_kind != AuthorityFileKindV1::Directory
                || actual.device_id != expected.device_id
                || actual.inode != expected.inode
                || actual.file_kind != expected.file_kind
            {
                return Err(changed("content ancestor directory identity changed"));
            }
        }
        Ok(())
    }

    fn cleanup_content_stage_v1(
        &self,
        stage: &Path,
        ancestors: &[AuthorityFileStampV1],
        chunks: &[StagedChunk],
    ) -> Result<(), StoreError> {
        let Some(expected) = ancestors.last() else {
            return Err(changed(
                "temporary stage identity was not established; no cleanup attempted",
            ));
        };
        if self.root.as_path().join(&expected.relative_path) != stage {
            return Err(changed(
                "temporary stage is not the observed owned directory",
            ));
        }
        self.check_content_ancestors(ancestors)?;
        for chunk in chunks {
            self.check_content_ancestors(ancestors)?;
            let path = self.root.as_path().join(&chunk.stamp.relative_path);
            if path.parent() != Some(stage) {
                return Err(changed("temporary chunk escaped its stage"));
            }
            self.ops.remove_file(&self.io_scope, &path, &chunk.stamp)?;
        }
        self.check_content_ancestors(ancestors)?;
        self.ops.remove_empty_dir(&self.io_scope, stage, expected)?;
        self.ops.sync_dir(
            &self.io_scope,
            stage
                .parent()
                .ok_or_else(|| invalid("temporary stage lacks parent"))?,
        )
    }

    fn ensure_content_directory(&self, path: &Path) -> Result<(), StoreError> {
        match observed_metadata(path) {
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => {
                return Err(StoreError::at_path(
                    StoreErrorCode::AlreadyInitializedDifferently,
                    path,
                    "content directory is a symlink or another entry type",
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                self.ops.create_dir(&self.io_scope, path)?
            }
            Err(error) => return Err(StoreError::io(path, error)),
        }
        // Existing directories may be the effects of an interrupted call.
        let before = self.io_scope.directory_stamp(path)?;
        self.ops.sync_dir(&self.io_scope, path)?;
        self.ops.sync_dir(
            &self.io_scope,
            path.parent()
                .ok_or_else(|| invalid("content directory lacks parent"))?,
        )?;
        self.check_content_ancestors(&[before])
    }
}

fn chunk_name(ordinal: u64) -> String {
    format!("{ordinal:020}.raw")
}
fn invalid(error: impl std::fmt::Display) -> StoreError {
    StoreError::new(StoreErrorCode::InvalidCanonicalPayload, error.to_string())
}
fn changed(detail: impl Into<String>) -> StoreError {
    StoreError::new(StoreErrorCode::ReadSourceChanged, detail)
}
fn require_eof(source: &mut impl Read) -> Result<(), StoreError> {
    let mut extra = [0];
    loop {
        match source.read(&mut extra) {
            Ok(0) => return Ok(()),
            Ok(_) => {
                return Err(invalid(
                    "content input has bytes beyond its declared length",
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(StoreError::new(StoreErrorCode::Io, error.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        StoreRoot,
        artifact::ArtifactDraft,
        error::AppendError,
        fsops::{BoundedFileRead, FileOps, IoScope, StdFileOps},
    };
    use keelume_model::{
        DeclaredRef, GenerationId, ModelSchemaVersion, NG_PROTOCOL, Project, ProjectId,
        ValidatedText, artifact::ProjectInitBinding, canonical::CanonicalJson,
        declaration::DeclarationPayload,
    };
    use std::{
        fs,
        sync::{Arc, Mutex, atomic::AtomicBool},
    };

    #[derive(Default)]
    struct Controls {
        fault: Mutex<Option<FaultPoint>>,
        change_after_sync: Mutex<Option<(u64, PathBuf)>>,
        fail_content_sync: AtomicBool,
        syncs: Mutex<Vec<PathBuf>>,
        reads: Mutex<Vec<u64>>,
        full_reads: Mutex<Vec<PathBuf>>,
    }
    struct Ops(Arc<Controls>);
    impl FileOps for Ops {
        fn fault(&self, point: FaultPoint) -> Result<(), StoreError> {
            if let FaultPoint::AfterContentChunkSync(ordinal) = point {
                let mut change = self.0.change_after_sync.lock().unwrap();
                if change.as_ref().is_some_and(|(after, _)| *after == ordinal) {
                    let (_, path) = change.take().unwrap();
                    let mut bytes =
                        fs::read(&path).map_err(|error| StoreError::io(&path, error))?;
                    bytes[0] ^= 1;
                    fs::write(&path, bytes).map_err(|error| StoreError::io(&path, error))?;
                }
            }
            let mut selected = self.0.fault.lock().unwrap();
            if selected.as_ref() == Some(&point) {
                *selected = None;
                return Err(StoreError::new(
                    StoreErrorCode::Io,
                    "injected content boundary",
                ));
            }
            Ok(())
        }
        fn create_dir(&self, scope: &IoScope, path: &Path) -> Result<(), StoreError> {
            StdFileOps.create_dir(scope, path)
        }
        fn sync_dir(&self, scope: &IoScope, path: &Path) -> Result<(), StoreError> {
            self.0.syncs.lock().unwrap().push(path.to_owned());
            StdFileOps.sync_dir(scope, path)
        }
        fn sync_file(&self, scope: &IoScope, path: &Path) -> Result<(), StoreError> {
            self.0.syncs.lock().unwrap().push(path.to_owned());
            if path
                .components()
                .any(|part| part.as_os_str() == "content-v1")
                && self.0.fail_content_sync.swap(false, Ordering::SeqCst)
            {
                return Err(StoreError::new(
                    StoreErrorCode::Io,
                    "injected content sync failure",
                ));
            }
            StdFileOps.sync_file(scope, path)
        }
        fn read(&self, scope: &IoScope, path: &Path) -> Result<Vec<u8>, StoreError> {
            self.0.full_reads.lock().unwrap().push(path.to_owned());
            StdFileOps.read(scope, path)
        }
        fn read_bounded_exact(
            &self,
            scope: &IoScope,
            path: &Path,
            length: u64,
        ) -> Result<BoundedFileRead, StoreError> {
            self.0.reads.lock().unwrap().push(length);
            StdFileOps.read_bounded_exact(scope, path, length)
        }
        fn write_no_clobber(
            &self,
            scope: &IoScope,
            publish: &Path,
            path: &Path,
            bytes: &[u8],
            bootstrap: bool,
        ) -> Result<NoClobber, StoreError> {
            StdFileOps.write_no_clobber(scope, publish, path, bytes, bootstrap)
        }
        fn atomic_replace(
            &self,
            scope: &IoScope,
            publish: &Path,
            path: &Path,
            bytes: &[u8],
        ) -> Result<(), StoreError> {
            StdFileOps.atomic_replace(scope, publish, path, bytes)
        }
        fn append(&self, scope: &IoScope, path: &Path, bytes: &[u8]) -> Result<(), AppendError> {
            StdFileOps.append(scope, path, bytes)
        }
        fn truncate(&self, scope: &IoScope, path: &Path, length: u64) -> Result<(), StoreError> {
            StdFileOps.truncate(scope, path, length)
        }
    }

    fn fixture() -> (tempfile::TempDir, Store, WriterLease, Arc<Controls>) {
        let root = tempfile::tempdir().unwrap();
        let controls = Arc::new(Controls::default());
        let initial = ArtifactDraft {
            protocol: NG_PROTOCOL.into(),
            generation_id: GenerationId::new(sha256(b"content fixture").as_str()).unwrap(),
            plan_candidate_publication: None,
            work_package_candidate_publication: None,
            project_init: Some(ProjectInitBinding {
                operation_id: sha256(b"content init"),
                actor_reference: DeclaredRef::new("physical-fixture").unwrap(),
                provenance: vec![],
            }),
            payload: DeclarationPayload::Project(Project {
                schema_version: ModelSchemaVersion::V1,
                id: ProjectId::new("P").unwrap(),
                name: ValidatedText::new("Content physical fixture").unwrap(),
            }),
            semantic_json: CanonicalJson::new(b"{}".to_vec()).unwrap(),
            markdown_body: "# Content\n".into(),
        };
        let (store, lease) = Store::initialize_with_ops(
            StoreRoot::new(root.path().to_owned()),
            initial,
            Box::new(Ops(controls.clone())),
        )
        .unwrap();
        (root, store, lease, controls)
    }
    fn reference(bytes: &[u8]) -> ContentRefV1 {
        ContentRefV1::new(sha256(bytes), bytes.len() as u64).unwrap()
    }
    fn read_all(store: &Store, expected: &ContentRefV1) -> Vec<u8> {
        let mut reader = store.read_content_v1(expected).unwrap();
        let mut bytes = Vec::new();
        while let Some(chunk) = reader.next_chunk().unwrap() {
            bytes.extend_from_slice(chunk.unverified_bytes());
        }
        assert_eq!(reader.finish().unwrap().reference(), expected);
        bytes
    }

    #[test]
    fn content_placement_measures_absent_complete_partial_and_corrupt_chunks() {
        let (root, store, lease, controls) = fixture();
        let bytes = vec![73; CONTENT_CHUNK_BYTES as usize + 17];
        let plan = PlannedContentV1::from_bytes(&bytes).unwrap();
        assert!(PlannedContentV1::from_single_chunk_reference(plan.reference()).is_err());
        let syncs = controls.syncs.lock().unwrap().len();
        let missing = store.preview_content_placement_v1(&plan).unwrap();
        assert_eq!(missing.reused_bytes(), 0);
        assert_eq!(missing.new_final_bytes(), bytes.len() as u64);
        assert!(missing.files().all(|file| !file.present));
        assert!(!root.path().join(".keelume/content-v1").exists());
        let space = store
            .observe_content_space_v1(std::slice::from_ref(&missing))
            .unwrap();
        store.check_content_space_observation_v1(&space).unwrap();
        assert_eq!(controls.syncs.lock().unwrap().len(), syncs);

        store
            .publish_content_v1(&lease, plan.reference(), &mut bytes.as_slice())
            .unwrap();
        assert!(store.check_content_placements_v1(&[missing]).is_err());
        let complete = store.preview_content_placement_v1(&plan).unwrap();
        assert_eq!(complete.reused_bytes(), bytes.len() as u64);
        assert_eq!(complete.new_final_bytes(), 0);
        assert!(complete.files().all(|file| file.present));
        let second = store.content_chunk_path_v1(plan.reference(), 1).unwrap();
        fs::remove_file(&second).unwrap();
        let partial = store.preview_content_placement_v1(&plan).unwrap();
        assert_eq!(partial.reused_bytes(), CONTENT_CHUNK_BYTES);
        assert_eq!(partial.new_final_bytes(), 17);
        let first = store.content_chunk_path_v1(plan.reference(), 0).unwrap();
        fs::write(&first, vec![74; CONTENT_CHUNK_BYTES as usize]).unwrap();
        assert_eq!(
            store
                .preview_content_placement_v1(&plan)
                .err()
                .unwrap()
                .code,
            StoreErrorCode::MissingOrCorruptArtifact
        );
    }

    #[test]
    fn content_placement_rechecks_samebytes_inode_and_absent_final_chunk() {
        let (_root, store, lease, _controls) = fixture();
        let bytes = b"same physical source";
        let plan = PlannedContentV1::from_bytes(bytes).unwrap();
        store
            .publish_content_v1(&lease, plan.reference(), &mut bytes.as_slice())
            .unwrap();
        let observed = store.preview_content_placement_v1(&plan).unwrap();
        let path = store.content_chunk_path_v1(plan.reference(), 0).unwrap();
        fs::rename(&path, path.with_extension("old")).unwrap();
        fs::write(&path, bytes).unwrap();
        assert!(store.check_content_placements_v1(&[observed]).is_err());
        fs::remove_file(&path).unwrap();
        let absent = store.preview_content_placement_v1(&plan).unwrap();
        fs::write(&path, bytes).unwrap();
        assert!(store.check_content_placements_v1(&[absent]).is_err());
        let empty = PlannedContentV1::from_bytes(b"").unwrap();
        let placement = store.preview_content_placement_v1(&empty).unwrap();
        assert_eq!(
            (placement.reused_bytes(), placement.new_final_bytes()),
            (0, 0)
        );
        assert_eq!(placement.files().count(), 0);
    }

    #[test]
    fn content_stream_roundtrip_is_bounded_and_exact_retry_resynchronizes() {
        let (_root, store, lease, controls) = fixture();
        let bytes = vec![73; CONTENT_CHUNK_BYTES as usize + 17];
        let expected = reference(&bytes);
        let result = store
            .publish_content_v1(&lease, &expected, &mut bytes.as_slice())
            .unwrap();
        assert_eq!(result.published_chunks(), 2);
        assert_eq!(result.reused_chunks(), 0);
        assert_eq!(read_all(&store, &expected), bytes);
        let first = store.content_chunk_path_v1(&expected, 0).unwrap();
        assert!(first.ends_with("00000000000000000000.raw"));
        assert_eq!(fs::metadata(&first).unwrap().len(), CONTENT_CHUNK_BYTES);
        controls.syncs.lock().unwrap().clear();
        let again = store
            .publish_content_v1(&lease, &expected, &mut bytes.as_slice())
            .unwrap();
        assert_eq!(again.published_chunks(), 0);
        assert_eq!(again.reused_chunks(), 2);
        let syncs = controls.syncs.lock().unwrap();
        assert!(syncs.contains(&first));
        for ancestor in first.ancestors().skip(1) {
            assert!(syncs.iter().any(|path| path == ancestor));
            if ancestor == store.root.as_path() {
                break;
            }
        }
        let reads = controls.reads.lock().unwrap();
        assert!(reads.contains(&CONTENT_CHUNK_BYTES));
        assert!(reads.contains(&17));
        assert!(reads.iter().all(|length| *length <= CONTENT_CHUNK_BYTES));
        assert!(
            fs::read_dir(store.root.authority_path().join(".runtime/publish"))
                .unwrap()
                .next()
                .is_none()
        );
    }

    #[test]
    fn rejected_input_never_poisons_the_expected_content_address() {
        let (_root, store, lease, _) = fixture();
        let correct = b"correct original";
        let expected = reference(correct);
        for bytes in [
            &correct[..3],
            b"correct original extra".as_slice(),
            b"wrong!! original".as_slice(),
        ] {
            let error = store
                .publish_content_v1(&lease, &expected, &mut &*bytes)
                .unwrap_err();
            assert_eq!(error.error().code, StoreErrorCode::InvalidCanonicalPayload);
            assert!(error.effects_may_exist());
            assert_eq!(error.completed_chunks(), 0);
            assert!(!store.content_directory_v1(&expected).exists());
            assert!(error.staging_directory().is_none());
            assert!(error.cleanup_error().is_none());
        }
        store
            .publish_content_v1(&lease, &expected, &mut correct.as_slice())
            .unwrap();
        assert_eq!(read_all(&store, &expected), correct);
    }

    #[test]
    fn complete_digest_and_all_observed_sources_are_required() {
        let (_root, store, lease, _) = fixture();
        let bytes = vec![11; CONTENT_CHUNK_BYTES as usize + 1];
        let expected = reference(&bytes);
        store
            .publish_content_v1(&lease, &expected, &mut bytes.as_slice())
            .unwrap();
        let mut incomplete = store.read_content_v1(&expected).unwrap();
        incomplete.next_chunk().unwrap();
        assert!(incomplete.finish().is_err());
        let mut reader = store.read_content_v1(&expected).unwrap();
        reader.next_chunk().unwrap();
        let first = store.content_chunk_path_v1(&expected, 0).unwrap();
        let replacement = vec![12; CONTENT_CHUNK_BYTES as usize];
        fs::write(&first, &replacement).unwrap();
        reader.next_chunk().unwrap();
        assert_eq!(
            reader.finish().unwrap_err().code,
            StoreErrorCode::ReadSourceChanged
        );
        let mut changed_bytes = store.read_content_v1(&expected).unwrap();
        while changed_bytes.next_chunk().unwrap().is_some() {}
        assert_eq!(
            changed_bytes.finish().unwrap_err().code,
            StoreErrorCode::MissingOrCorruptArtifact
        );
        fs::write(&first, &bytes[..CONTENT_CHUNK_BYTES as usize]).unwrap();
        let mut stable = store.read_content_v1(&expected).unwrap();
        stable.next_chunk().unwrap();
        let sibling = b"unrelated new content";
        store
            .publish_content_v1(&lease, &reference(sibling), &mut sibling.as_slice())
            .unwrap();
        stable.next_chunk().unwrap();
        let observed = stable.finish().unwrap().into_source();
        store.check_content_source_v1(&observed).unwrap();
        let directory = store.content_directory_v1(&expected);
        let moved = directory.with_extension("moved");
        fs::rename(&directory, &moved).unwrap();
        fs::create_dir(&directory).unwrap();
        assert_eq!(
            store.check_content_source_v1(&observed).unwrap_err().code,
            StoreErrorCode::ReadSourceChanged
        );
    }

    #[test]
    fn content_reader_rejects_missing_extra_symlink_and_hardlink_chunks() {
        let (root, store, lease, _) = fixture();
        let bytes = b"content";
        let expected = reference(bytes);
        store
            .publish_content_v1(&lease, &expected, &mut bytes.as_slice())
            .unwrap();
        let path = store.content_chunk_path_v1(&expected, 0).unwrap();
        fs::remove_file(&path).unwrap();
        assert!(
            store
                .read_content_v1(&expected)
                .unwrap()
                .next_chunk()
                .is_err()
        );
        fs::write(&path, b"content extra").unwrap();
        assert_eq!(
            store
                .read_content_v1(&expected)
                .unwrap()
                .next_chunk()
                .unwrap_err()
                .code,
            StoreErrorCode::MissingOrCorruptArtifact
        );
        fs::remove_file(&path).unwrap();
        let outside = root.path().join("outside");
        fs::write(&outside, bytes).unwrap();
        std::os::unix::fs::symlink(&outside, &path).unwrap();
        assert!(
            store
                .read_content_v1(&expected)
                .unwrap()
                .next_chunk()
                .is_err()
        );
        fs::remove_file(&path).unwrap();
        fs::hard_link(&outside, &path).unwrap();
        assert_eq!(
            store
                .read_content_v1(&expected)
                .unwrap()
                .next_chunk()
                .unwrap_err()
                .code,
            StoreErrorCode::ReadSourceChanged
        );
        assert!(
            store
                .publish_content_v1(&lease, &expected, &mut bytes.as_slice())
                .is_err()
        );
        assert_eq!(fs::read(&outside).unwrap(), bytes);
    }

    #[test]
    fn interrupted_publication_preserves_effects_and_exact_retry_finishes_durability() {
        let (_root, store, lease, controls) = fixture();
        let bytes = vec![7; CONTENT_CHUNK_BYTES as usize + 3];
        let expected = reference(&bytes);
        *controls.fault.lock().unwrap() = Some(FaultPoint::AfterContentChunkSync(0));
        let error = store
            .publish_content_v1(&lease, &expected, &mut bytes.as_slice())
            .unwrap_err();
        assert!(error.effects_may_exist());
        assert_eq!(error.completed_chunks(), 1);
        assert!(store.content_chunk_path_v1(&expected, 0).unwrap().is_file());
        assert!(!store.content_chunk_path_v1(&expected, 1).unwrap().exists());
        let result = store
            .publish_content_v1(&lease, &expected, &mut bytes.as_slice())
            .unwrap();
        assert_eq!(result.reused_chunks(), 1);
        assert_eq!(result.published_chunks(), 1);
        controls.fail_content_sync.store(true, Ordering::SeqCst);
        assert!(
            store
                .publish_content_v1(&lease, &expected, &mut bytes.as_slice())
                .is_err()
        );
        let result = store
            .publish_content_v1(&lease, &expected, &mut bytes.as_slice())
            .unwrap();
        assert_eq!(result.reused_chunks(), 2);
        assert_eq!(read_all(&store, &expected), bytes);
    }

    #[test]
    fn changed_stage_is_not_published_or_removed_as_an_owned_original() {
        struct ChangingInput {
            cursor: std::io::Cursor<Vec<u8>>,
            publish: PathBuf,
            changed: bool,
        }
        impl Read for ChangingInput {
            fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
                if !self.changed && self.cursor.position() >= CONTENT_CHUNK_BYTES {
                    let stage = fs::read_dir(&self.publish)?
                        .map(|entry| entry.unwrap().path())
                        .find(|path| {
                            path.file_name()
                                .unwrap()
                                .to_string_lossy()
                                .starts_with("content-stage-")
                        })
                        .unwrap();
                    fs::write(
                        stage.join(chunk_name(0)),
                        vec![99; CONTENT_CHUNK_BYTES as usize],
                    )?;
                    self.changed = true;
                }
                self.cursor.read(output)
            }
        }
        let (_root, store, lease, _) = fixture();
        let bytes = vec![15; CONTENT_CHUNK_BYTES as usize + 1];
        let expected = reference(&bytes);
        let mut source = ChangingInput {
            cursor: std::io::Cursor::new(bytes.clone()),
            publish: store.root.authority_path().join(".runtime/publish"),
            changed: false,
        };
        let error = store
            .publish_content_v1(&lease, &expected, &mut source)
            .unwrap_err();
        assert_eq!(error.error().code, StoreErrorCode::ReadSourceChanged);
        assert_eq!(error.completed_chunks(), 0);
        assert!(error.cleanup_error().is_some());
        assert!(
            error
                .staging_directory()
                .unwrap()
                .join(chunk_name(0))
                .is_file()
        );
        assert!(!store.content_chunk_path_v1(&expected, 0).unwrap().exists());
        store
            .publish_content_v1(&lease, &expected, &mut bytes.as_slice())
            .unwrap();
        assert_eq!(read_all(&store, &expected), bytes);
    }

    #[test]
    fn publication_rechecks_earlier_chunks_after_later_chunks_and_cleanup() {
        let (_root, store, lease, controls) = fixture();
        let bytes = vec![31; CONTENT_CHUNK_BYTES as usize + 1];
        let expected = reference(&bytes);
        let first = store.content_chunk_path_v1(&expected, 0).unwrap();
        *controls.change_after_sync.lock().unwrap() = Some((1, first.clone()));
        let error = store
            .publish_content_v1(&lease, &expected, &mut bytes.as_slice())
            .unwrap_err();
        assert_eq!(error.error().code, StoreErrorCode::ReadSourceChanged);
        assert_eq!(error.completed_chunks(), 2);
        assert!(error.staging_directory().is_none());
        assert_ne!(
            fs::read(&first).unwrap(),
            bytes[..CONTENT_CHUNK_BYTES as usize]
        );
        assert!(store.content_chunk_path_v1(&expected, 1).unwrap().is_file());

        let other = b"a separately published source";
        let other_ref = reference(other);
        let publication = store
            .publish_content_v1(&lease, &other_ref, &mut other.as_slice())
            .unwrap();
        let source = publication.into_source();
        store.check_content_source_v1(&source).unwrap();
        let path = store.content_chunk_path_v1(&other_ref, 0).unwrap();
        fs::write(&path, b"a separately published sourcE").unwrap();
        assert_eq!(
            store.check_content_source_v1(&source).unwrap_err().code,
            StoreErrorCode::ReadSourceChanged
        );
    }

    #[test]
    fn empty_content_has_no_chunk_or_required_digest_directory() {
        let (_root, store, lease, _) = fixture();
        let expected = reference(b"");
        store
            .publish_content_v1(&lease, &expected, &mut b"".as_slice())
            .unwrap();
        assert!(!store.root.authority_path().join("content-v1").exists());
        assert_eq!(read_all(&store, &expected), b"");
        assert!(store.content_chunk_path_v1(&expected, 0).is_err());
        let error = store
            .publish_content_v1(&lease, &expected, &mut b"extra".as_slice())
            .unwrap_err();
        assert!(!error.effects_may_exist());
        assert!(error.staging_directory().is_none());
    }
    #[test]
    fn completed_content_receipts_recheck_without_raw_reads_or_sync() {
        let (_root, store, lease, controls) = fixture();
        let bytes = b"complete request body";
        let expected = reference(bytes);
        let publication = store
            .publish_content_v1(&lease, &expected, &mut bytes.as_slice())
            .unwrap();
        let mut reads = Vec::new();
        for _ in 0..2 {
            let mut reader = store.read_content_v1(&expected).unwrap();
            while reader.next_chunk().unwrap().is_some() {}
            reads.push(reader.finish().unwrap());
        }
        let retry = store
            .publish_content_v1(&lease, &expected, &mut bytes.as_slice())
            .unwrap();
        let publications = [publication, retry];
        // Sibling creation changes directory times but not the observed
        // ancestor identities or this content's complete chunk stamps.
        let sibling = b"another independent content";
        store
            .publish_content_v1(&lease, &reference(sibling), &mut sibling.as_slice())
            .unwrap();
        let before_reads = controls.reads.lock().unwrap().clone();
        let before_full_reads = controls.full_reads.lock().unwrap().clone();
        let before_syncs = controls.syncs.lock().unwrap().clone();
        store.check_content_reads_v1(&reads).unwrap();
        store.check_content_publications_v1(&publications).unwrap();
        assert_eq!(*controls.reads.lock().unwrap(), before_reads);
        assert_eq!(*controls.full_reads.lock().unwrap(), before_full_reads);
        assert_eq!(*controls.syncs.lock().unwrap(), before_syncs);
        assert_eq!(reads[0].reference(), &expected);
        assert_eq!(publications[0].reference(), &expected);
    }

    #[test]
    fn completed_content_receipts_reject_replacement_deletion_and_ancestor_exchange() {
        for change in ["replace_chunk", "delete_chunk", "replace_ancestor"] {
            let (_root, store, lease, _) = fixture();
            let bytes = b"content kept until final source check";
            let expected = reference(bytes);
            let publication = store
                .publish_content_v1(&lease, &expected, &mut bytes.as_slice())
                .unwrap();
            let mut reader = store.read_content_v1(&expected).unwrap();
            while reader.next_chunk().unwrap().is_some() {}
            let reads = [reader.finish().unwrap()];
            let publications = [publication];
            store.check_content_reads_v1(&reads).unwrap();
            store.check_content_publications_v1(&publications).unwrap();
            let chunk = store.content_chunk_path_v1(&expected, 0).unwrap();
            match change {
                "replace_chunk" => {
                    // Equal bytes and digest do not preserve the source inode.
                    let replacement = chunk.with_extension("replacement");
                    fs::write(&replacement, bytes).unwrap();
                    fs::rename(&replacement, &chunk).unwrap();
                }
                "delete_chunk" => fs::remove_file(&chunk).unwrap(),
                "replace_ancestor" => {
                    let directory = store.content_directory_v1(&expected);
                    fs::rename(&directory, directory.with_extension("moved")).unwrap();
                    fs::create_dir(&directory).unwrap();
                    fs::write(&chunk, bytes).unwrap();
                }
                _ => unreachable!(),
            }
            assert!(store.check_content_reads_v1(&reads).is_err(), "{change}");
            assert!(
                store.check_content_publications_v1(&publications).is_err(),
                "{change}"
            );
        }
    }

    #[test]
    fn completed_content_receipts_cannot_cross_a_new_store_binding_to_the_same_root() {
        let (_root, store, lease, _) = fixture();
        let bytes = b"same physical content and paths";
        let expected = reference(bytes);
        let publication = store
            .publish_content_v1(&lease, &expected, &mut bytes.as_slice())
            .unwrap();
        let mut reader = store.read_content_v1(&expected).unwrap();
        while reader.next_chunk().unwrap().is_some() {}
        let reads = [reader.finish().unwrap()];
        let publications = [publication];
        let rebound =
            Store::bind_existing(store.root.clone(), Box::<StdFileOps>::default()).unwrap();
        assert_eq!(
            rebound.check_content_reads_v1(&reads).unwrap_err().code,
            StoreErrorCode::ReadSourceChanged
        );
        assert_eq!(
            rebound
                .check_content_publications_v1(&publications)
                .unwrap_err()
                .code,
            StoreErrorCode::ReadSourceChanged
        );
        store.check_content_reads_v1(&reads).unwrap();
        store.check_content_publications_v1(&publications).unwrap();
    }
}
