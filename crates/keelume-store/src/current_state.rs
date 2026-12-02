//! Necessary canonical current bases and the original canonical event tail.
//! Physical continuity is checked here; owner state/root semantics are not.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use keelume_model::artifact::{ArtifactRef, PublishedArtifact};
use keelume_model::canonical::{
    CANONICAL_CONTROL_MAX_BYTES, CANONICAL_PAGE_MAX_BYTES, ContentRefV1,
    canonical_json_value_matches_v1, canonicalize_json_value_v1, parse_json_strict,
};
use keelume_model::current::{
    CurrentEventBodyV1, CurrentEventEnvelopeV1, CurrentEventPayload, CurrentRetirementTransitionV1,
    OwnerRoot, OwnerState, check_roots, profile::CurrentProfile,
};
use keelume_model::declaration::DeclarationPayload;
use keelume_model::event::{EventReceipt, StoredEvent};
use keelume_model::{GenerationId, NG_PROTOCOL, Sha256Digest};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::artifact::ArtifactDraft;
use crate::content::{ContentSourceV1, PlannedContentV1};
use crate::digest::sha256;
use crate::error::{AppendError, AppendObservation, AppendStage};
use crate::event_codec::canonical_value;
use crate::fsops::{CurrentWork, FaultPoint, StdFileOps, record_current_work};
use crate::history_index::{self, segmented as locator};
use crate::identity::{OPTIONAL_ARTIFACT_ROOTS, observed_metadata, observed_read_dir};
use crate::ledger::{EventDraft, encode_event};
use crate::lock::WriterLease;
use crate::replay_candidate::{AuthorityFileKindV1, AuthorityFileStampV1};
use crate::segments::{
    self, SegmentEventV1, SegmentHistoryReadSetV1, SegmentReadSetV1, SegmentSourceV1,
};
use crate::{Store, StoreError, StoreErrorCode, StoreRoot};
use keelume_model::{
    CanonicalEventCutV1 as SegmentCut, CanonicalSegmentEventRangeV1 as SegmentRange,
    CanonicalSegmentPositionV1 as SegmentPosition,
};

const CURRENT: &str = "current-v3";
const EVENT_LIMIT: u64 = 1024;
const BYTE_LIMIT: u64 = 4 * 1024 * 1024;
// Read granularity, not a limit on a legal event or a product latency budget.
#[cfg(test)]
const HISTORY_READ_CHUNK: u64 = 64 * 1024;

/// A retained original checked by the same codec as a canonical segment row.
/// This pure decoder proves encoding and content identity only. It carries no
/// Store acquisition, ledger membership, continuity or publication authority.
pub struct RetainedCurrentEventReadV1 {
    event: StoredEvent,
    envelope: CurrentEventEnvelopeV1,
    encoded_byte_length: u64,
}
impl RetainedCurrentEventReadV1 {
    pub fn from_bytes(
        generation: &GenerationId,
        profile: &CurrentProfile,
        original_without_lf: &[u8],
    ) -> Result<Self, StoreError> {
        profile.validate().map_err(recovery)?;
        let event = segments::checked_event(original_without_lf)?;
        let envelope = CurrentEventEnvelopeV1::from_payload(&event.payload).map_err(recovery)?;
        envelope.validate_event_identity(&event).map_err(recovery)?;
        if event.protocol != NG_PROTOCOL
            || &event.generation_id != generation
            || &envelope.profile != profile
        {
            return Err(recovery("retained original generation/profile differs"));
        }
        let encoded_byte_length = (original_without_lf.len() as u64)
            .checked_add(1)
            .ok_or_else(|| recovery("original event byte length overflow"))?;
        Ok(Self {
            event,
            envelope,
            encoded_byte_length,
        })
    }
    pub fn event(&self) -> &StoredEvent {
        &self.event
    }
    pub fn envelope(&self) -> &CurrentEventEnvelopeV1 {
        &self.envelope
    }
    pub fn body_reference(&self) -> &ContentRefV1 {
        &self.envelope.body
    }
    pub fn resolve_body(
        self,
        body_bytes: &[u8],
    ) -> Result<(StoredEvent, CurrentEventPayload), StoreError> {
        let payload = self.decode_body(body_bytes)?;
        Ok((self.event, payload))
    }

    /// Validate the supplied body while retaining this original for subsequent
    /// coordinate checks. This establishes the same encoding/content identity
    /// as `resolve_body`, without claiming membership or cloning the event.
    pub fn decode_body(&self, body_bytes: &[u8]) -> Result<CurrentEventPayload, StoreError> {
        if self.envelope.body.byte_length() != body_bytes.len() as u64
            || self.envelope.body.digest() != &sha256(body_bytes)
        {
            return Err(recovery("retained original body descriptor differs"));
        }
        let payload = Store::decode_current_event_body_v1(&self.envelope, body_bytes)?;
        payload
            .validate_event_identity(&self.event)
            .map_err(recovery)?;
        Ok(payload)
    }
}

/// Expected wire identity supplied by the caller. This value does not prove
/// Project artifact identity, acquisition, membership or permission to delete.
#[derive(Clone, Debug)]
pub struct CurrentWireBindingV1 {
    generation_id: GenerationId,
    project_id: keelume_model::ProjectId,
    profile: CurrentProfile,
}

impl CurrentWireBindingV1 {
    pub fn new(
        generation_id: GenerationId,
        project_id: keelume_model::ProjectId,
        profile: CurrentProfile,
    ) -> Result<Self, StoreError> {
        profile.validate().map_err(recovery)?;
        Ok(Self {
            generation_id,
            project_id,
            profile,
        })
    }

    fn check_envelope(
        &self,
        version: u64,
        protocol: &str,
        generation: &str,
        project_id: &str,
        encoded_profile: &Value,
    ) -> Result<(), StoreError> {
        let profile =
            CurrentProfile::from_json(&canonical_value(encoded_profile)?).map_err(recovery)?;
        if version != 3
            || protocol != NG_PROTOCOL
            || generation != self.generation_id.as_str()
            || project_id != self.project_id.as_str()
            || profile != self.profile
        {
            return Err(recovery(
                "incompatible current format, profile, project or generation",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CurrentBaseKindV3 {
    Ordinary,
    Retirement,
}

/// Structural coordinates only, including when the nested Model value uses
/// the Canonical name. No supplied-byte decoder proves ledger membership.
#[derive(Clone, Debug)]
pub struct DecodedCurrentBaseCoordinateV3 {
    pub coordinate: keelume_model::CanonicalSegmentedBaseV1,
    pub kind: CurrentBaseKindV3,
    pub retirement_anchor_path: Option<keelume_model::RepoRelativePath>,
}

#[derive(Clone, Debug)]
pub struct DecodedCurrentPointerV3 {
    pub current: DecodedCurrentBaseCoordinateV3,
    pub previous: Option<DecodedCurrentBaseCoordinateV3>,
    pub raw_digest: Sha256Digest,
}

#[derive(Clone, Debug)]
pub struct DecodedCurrentDependencyHeadV3 {
    pub count: u64,
    pub first: Option<ContentRefV1>,
}

/// References and coordinates only; catalog membership, original bytes and
/// owner roots must be checked from the caller's same-stage contents.
#[derive(Clone, Debug)]
pub struct DecodedCurrentRetentionV1 {
    pub catalog: ContentRefV1,
    pub predecessor_cut: SegmentCut,
    pub predecessor_range: SegmentRange,
    pub predecessor_original: Option<ContentRefV1>,
    pub first_retained_ordinal: u64,
}

#[derive(Clone, Debug)]
pub struct DecodedOrdinaryCurrentBaseV3 {
    pub coordinate: DecodedCurrentBaseCoordinateV3,
    pub owner_references: Vec<ContentRefV1>,
    pub anchor_event: ContentRefV1,
    pub dependencies: DecodedCurrentDependencyHeadV3,
    pub retirement: Option<DecodedCurrentBaseCoordinateV3>,
}

#[derive(Clone, Debug)]
pub struct DecodedRetirementCurrentBaseV1 {
    pub coordinate: DecodedCurrentBaseCoordinateV3,
    pub transition: CurrentRetirementTransitionV1,
    pub source_range: SegmentRange,
    pub source_event: ContentRefV1,
    pub owner_references: Vec<ContentRefV1>,
    pub dependencies: DecodedCurrentDependencyHeadV3,
    pub plan: ContentRefV1,
    pub retention: Option<DecodedCurrentRetentionV1>,
}

/// Decoded descriptors are unqualified values, not Store-sealed closures.
/// Resolving these references from live or another Git stage is not permitted
/// to stand in for a complete closure of the stage being classified.
#[derive(Clone, Debug)]
pub enum DecodedCurrentBaseDescriptorV3 {
    Ordinary(DecodedOrdinaryCurrentBaseV3),
    Retirement(DecodedRetirementCurrentBaseV1),
}

/// Supplied-stage structural cursor. The caller must independently qualify the
/// stage's committed B/E and plan before using any row to explain absence.
pub struct DecodedRetiredGitVersionsV1 {
    cursor: crate::retention::RetiredVersionsCursorV1,
}
impl DecodedRetiredGitVersionsV1 {
    pub fn from_bytes(
        binding: &keelume_model::current::RetiredGitVersionsBindingV1,
        reference: &ContentRefV1,
        bytes: &[u8],
    ) -> Result<Self, StoreError> {
        Ok(Self {
            cursor: crate::retention::RetiredVersionsCursorV1::from_bytes(
                binding, reference, bytes,
            )?,
        })
    }
    pub fn next_reference(&self) -> Option<&ContentRefV1> {
        self.cursor.next_reference()
    }
    pub fn decode_next(
        &mut self,
        bytes: &[u8],
    ) -> Result<Vec<keelume_model::current::RetiredGitVersionV1>, StoreError> {
        self.cursor.decode_next(bytes)
    }
    pub fn finish(self) -> Result<(), StoreError> {
        self.cursor.finish()
    }
}

#[derive(Clone, Debug)]
pub struct DecodedCurrentRetainedOperationV1 {
    pub address: keelume_model::event::OperationAddress,
    pub original_event: ContentRefV1,
}

/// Full catalog enumeration from supplied bytes. Entries and decoded originals
/// remain structural content until their containing B/E and stage are qualified.
pub struct DecodedCurrentRetainedCatalogV1 {
    cursor: crate::retention::RetainedCatalogCursorV1,
}
impl DecodedCurrentRetainedCatalogV1 {
    pub fn from_bytes(
        binding: &CurrentWireBindingV1,
        project_raw_digest: &Sha256Digest,
        source: &SegmentCut,
        reference: &ContentRefV1,
        bytes: &[u8],
    ) -> Result<Self, StoreError> {
        let expected = crate::retention::RetainedCatalogBindingV1::from_values(
            &binding.project_id,
            project_raw_digest,
            &binding.generation_id,
            &binding.profile,
            source,
        )?;
        Ok(Self {
            cursor: crate::retention::RetainedCatalogCursorV1::from_bytes(
                expected, reference, bytes,
            )?,
        })
    }
    pub fn next_reference(&self) -> Option<&ContentRefV1> {
        self.cursor.next_reference()
    }
    pub fn decode_next(
        &mut self,
        bytes: &[u8],
    ) -> Result<Vec<DecodedCurrentRetainedOperationV1>, StoreError> {
        Ok(self
            .cursor
            .decode_next(bytes)?
            .into_iter()
            .map(|entry| DecodedCurrentRetainedOperationV1 {
                address: entry.address,
                original_event: entry.original_event,
            })
            .collect())
    }
    pub fn finish(&self) -> Result<(), StoreError> {
        self.cursor.finish()
    }
    pub fn decode_original(
        &self,
        entry: &DecodedCurrentRetainedOperationV1,
        bytes: &[u8],
    ) -> Result<RetainedCurrentEventReadV1, StoreError> {
        let decoded = self.cursor.decode_original(
            &crate::retention::RetainedOperationEntryV1 {
                address: entry.address.clone(),
                original_event: entry.original_event.clone(),
            },
            bytes,
        )?;
        Ok(RetainedCurrentEventReadV1 {
            event: decoded.event,
            envelope: decoded.envelope,
            encoded_byte_length: entry.original_event.byte_length(),
        })
    }
}

/// One supplied segment buffer and one event at a time. This proves physical
/// prefix encoding/continuity only; body closure and stage membership are separate.
pub struct CurrentSegmentPrefixDecodeV1<'a> {
    binding: CurrentWireBindingV1,
    start: keelume_model::CanonicalSegmentStartV1,
    seal: Option<keelume_model::CanonicalSegmentSealV1>,
    bytes: &'a [u8],
    offset: usize,
    through: SegmentCut,
}
impl<'a> CurrentSegmentPrefixDecodeV1<'a> {
    pub fn new(
        binding: &CurrentWireBindingV1,
        start: &keelume_model::CanonicalSegmentStartV1,
        seal: Option<&keelume_model::CanonicalSegmentSealV1>,
        bytes: &'a [u8],
    ) -> Result<Self, StoreError> {
        segments::check_supplied_start_v1(start)?;
        if bytes.len() as u64 > keelume_model::canonical::CANONICAL_SEGMENT_MAX_BYTES
            || (!bytes.is_empty() && bytes.last() != Some(&b'\n'))
        {
            return Err(recovery(
                "supplied segment is oversized or has a partial final event",
            ));
        }
        if seal.is_some_and(|seal| {
            seal.prefix.start != *start
                || seal.prefix.byte_length == 0
                || seal.prefix.byte_length != bytes.len() as u64
        }) {
            return Err(recovery(
                "supplied complete segment differs from its seal coordinates",
            ));
        }
        Ok(Self {
            binding: binding.clone(),
            start: start.clone(),
            seal: seal.cloned(),
            bytes,
            offset: 0,
            through: start.before.clone(),
        })
    }
    pub fn next_event(
        &mut self,
    ) -> Result<Option<(SegmentRange, RetainedCurrentEventReadV1)>, StoreError> {
        if self.offset == self.bytes.len() {
            return Ok(None);
        }
        let remaining = &self.bytes[self.offset..];
        let length = remaining
            .iter()
            .position(|byte| *byte == b'\n')
            .and_then(|offset| offset.checked_add(1))
            .ok_or_else(|| recovery("partial supplied segment event"))?;
        let end = self
            .offset
            .checked_add(length)
            .ok_or_else(|| recovery("supplied segment offset overflow"))?;
        let read = RetainedCurrentEventReadV1::from_bytes(
            &self.binding.generation_id,
            &self.binding.profile,
            &self.bytes[self.offset..end - 1],
        )?;
        if read.event.sequence
            != self
                .through
                .sequence
                .checked_add(1)
                .ok_or_else(|| recovery("Git event sequence overflow"))?
            || read.event.previous_digest != self.through.event_digest
        {
            return Err(recovery(
                "Git segment prefix does not continue its actual chain start",
            ));
        }
        let through = SegmentCut {
            sequence: read.event.sequence,
            event_digest: Some(read.event.event_digest.clone()),
            encoded_byte_count: self
                .through
                .encoded_byte_count
                .checked_add(length as u64)
                .ok_or_else(|| recovery("Git encoded byte count overflow"))?,
        };
        let range = SegmentRange {
            ordinal: self.start.ordinal,
            byte_offset: self.offset as u64,
            byte_boundary: end as u64,
        };
        self.offset = end;
        self.through = through;
        Ok(Some((range, read)))
    }
    pub fn finish(self) -> Result<keelume_model::CanonicalSegmentPrefixV1, StoreError> {
        if self.offset != self.bytes.len() {
            return Err(recovery("supplied segment was not completely decoded"));
        }
        let prefix = keelume_model::CanonicalSegmentPrefixV1 {
            start: self.start,
            through: self.through,
            byte_length: self.bytes.len() as u64,
            bytes_digest: sha256(self.bytes),
        };
        if self.seal.is_some_and(|seal| prefix != seal.prefix) {
            return Err(recovery("supplied complete segment differs from its seal"));
        }
        Ok(prefix)
    }
}

/// Only a plan's cleanup metadata closure, never a permission to unlink or a
/// claim that any target still exists, is absent, or has been durably removed.
pub struct DecodedCurrentRetirementCleanupV1 {
    cursor: crate::retention::RetirementCleanupCursorV1,
}
impl DecodedCurrentRetirementCleanupV1 {
    pub fn from_bytes(
        plan: &keelume_model::current::CurrentRetirementPlanV1,
        bytes: &[u8],
    ) -> Result<Self, StoreError> {
        let binding = crate::retention::RetirementCleanupBindingV1 {
            generation_id: plan.generation_id().clone(),
            profile: plan.profile().clone(),
            source: plan.source().clone(),
            history_before: plan.history_before().clone(),
            history_start: plan.history_start().clone(),
        };
        Ok(Self {
            cursor: crate::retention::RetirementCleanupCursorV1::from_bytes(
                binding,
                plan.cleanup(),
                bytes,
            )?,
        })
    }
    pub fn next_reference(&self) -> Option<&ContentRefV1> {
        self.cursor.next_reference()
    }
    pub fn decode_next(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        self.cursor.decode_next(bytes).map(|_| ())
    }
    pub fn finish(&self) -> Result<(), StoreError> {
        self.cursor.finish()
    }
}

struct CurrentRetirementPlanInputsV1<'a> {
    generation: &'a GenerationId,
    profile: &'a CurrentProfile,
    source: &'a SegmentCut,
    history_before: &'a SegmentCut,
    history_start: &'a SegmentPosition,
    source_roots: &'a [OwnerRoot],
    catalog: Option<&'a ContentRefV1>,
    owners: &'a [OwnerState],
    owner_references: &'a [ContentRefV1],
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CurrentCutV2 {
    pub generation_id: GenerationId,
    pub last_sequence: u64,
    pub last_digest: Option<Sha256Digest>,
    pub byte_boundary: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Anchor {
    sequence: u64,
    event_digest: Option<String>,
    byte_offset: u64,
    byte_boundary: u64,
    range: locator::Range,
}

impl Anchor {
    fn empty() -> Self {
        Self {
            sequence: 0,
            event_digest: None,
            byte_offset: 0,
            byte_boundary: 0,
            range: locator::Range {
                ordinal: 0,
                byte_offset: 0,
                byte_boundary: 0,
            },
        }
    }
    fn logical(&self) -> Result<SegmentCut, StoreError> {
        Ok(SegmentCut {
            sequence: self.sequence,
            event_digest: self.event()?,
            encoded_byte_count: self.byte_boundary,
        })
    }
    fn from_row(row: &SegmentEventV1) -> Result<Self, StoreError> {
        let length = row
            .range
            .byte_boundary
            .checked_sub(row.range.byte_offset)
            .ok_or_else(|| recovery("reversed segment event range"))?;
        Ok(Self {
            sequence: row.event.sequence,
            event_digest: Some(row.event.event_digest.as_str().into()),
            byte_offset: row
                .through
                .encoded_byte_count
                .checked_sub(length)
                .ok_or_else(|| recovery("invalid encoded event counter"))?,
            byte_boundary: row.through.encoded_byte_count,
            range: locator::Range::from(&row.range),
        })
    }
    fn event(&self) -> Result<Option<Sha256Digest>, StoreError> {
        self.event_digest
            .as_ref()
            .map(Sha256Digest::new)
            .transpose()
            .map_err(recovery)
    }
}

fn is_retirement_coordinate(coordinate: &BaseCoordinate) -> bool {
    coordinate
        .digest
        .strip_prefix("sha256:")
        .is_some_and(|digest| {
            coordinate
                .anchor
                .sequence
                .checked_sub(1)
                .is_some_and(|source| {
                    coordinate.path
                        == format!(".keelume/{CURRENT}/retirement-{source}-{digest}.json",)
                })
        })
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct BaseCoordinate {
    path: String,
    digest: String,
    anchor: Anchor,
    resume_at: locator::Position,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Pointer {
    schema_version: u64,
    protocol: String,
    generation_id: String,
    project_id: String,
    profile: Value,
    current: BaseCoordinate,
    previous: Option<BaseCoordinate>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Base {
    schema_version: u64,
    protocol: String,
    generation_id: String,
    project_id: String,
    profile: Value,
    anchor: Anchor,
    resume_at: locator::Position,
    owners: Vec<Value>,
    anchor_event: Value,
    dependencies: DependencyPagesV3,
    // A reference to the latest real B/E installation, never a replacement
    // catalog or a chain of ordinary bases.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retirement: Option<BaseCoordinate>,
}

/// B is independently addressed before E exists. Its source anchor belongs to
/// C; its owner contents belong to the proposed post-retirement state. Keeping
/// this distinct from Base prevents ordinary rollover from installing it at C.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RetirementBaseV1 {
    schema_version: u64,
    protocol: String,
    generation_id: String,
    project_id: String,
    profile: Value,
    source: Anchor,
    source_event: Value,
    owners: Vec<Value>,
    dependencies: DependencyPagesV3,
    plan: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retention: Option<RetirementRetentionV1>,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct RetirementRetentionV1 {
    catalog: Value,
    history: RetirementHistoryBoundaryWireV1,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct RetirementHistoryBoundaryWireV1 {
    predecessor: Anchor,
    original_event: Option<Value>,
    first_retained_ordinal: u64,
}

#[derive(Clone)]
struct RetainedHistoryBoundaryV1 {
    predecessor: Anchor,
    event: Option<StoredEvent>,
    after_roots: Vec<OwnerRoot>,
    first_retained_ordinal: u64,
}

struct LoadedRetirementRetentionV1 {
    wire: RetirementRetentionV1,
    catalog: ContentRefV1,
    history: RetainedHistoryBoundaryV1,
}

/// Same-cut physical observation for B preparation. Choosing H and proving
/// owner retention completeness remain App/owner obligations.
pub struct CurrentRetirementHistoryBoundaryV1 {
    store_id: u64,
    cut: CurrentCutV2,
    profile: CurrentProfile,
    boundary: RetainedHistoryBoundaryV1,
    original_layout: Option<PlannedContentV1>,
    reads: SegmentReadSetV1,
}

impl CurrentRetirementHistoryBoundaryV1 {
    pub fn original_content_layout(&self) -> Option<&PlannedContentV1> {
        self.original_layout.as_ref()
    }
    pub fn before(&self) -> Result<SegmentCut, StoreError> {
        self.boundary.predecessor.logical()
    }
    pub fn position(&self) -> SegmentPosition {
        SegmentPosition {
            ordinal: self.boundary.first_retained_ordinal,
            byte_boundary: 0,
        }
    }
}

/// Read-only content layout for B. References are planned identities, not
/// publication receipts. Owner encodings are dropped after sizing; publication
/// deterministically re-encodes them instead of retaining another state copy.
pub struct CurrentRetirementBaseContentsPreviewV1 {
    store_id: u64,
    cut: CurrentCutV2,
    profile: CurrentProfile,
    owner_references: Vec<ContentRefV1>,
    source_event: ContentRefV1,
    dependency_pages: DependencyPagesV3,
    dependency_references: Vec<ContentRefV1>,
    planned_layouts: Vec<PlannedContentV1>,
    artifacts: Vec<CurrentArtifactInspectionV2>,
}

impl CurrentRetirementBaseContentsPreviewV1 {
    pub fn source(&self) -> SegmentCut {
        SegmentCut {
            sequence: self.cut.last_sequence,
            event_digest: self.cut.last_digest.clone(),
            encoded_byte_count: self.cut.byte_boundary,
        }
    }
    pub fn owner_references(&self) -> &[ContentRefV1] {
        &self.owner_references
    }
    pub fn planned_content_layouts(&self) -> impl Iterator<Item = &PlannedContentV1> {
        self.planned_layouts.iter()
    }
    pub fn planned_contents(&self) -> impl Iterator<Item = &ContentRefV1> {
        self.owner_references
            .iter()
            .chain(std::iter::once(&self.source_event))
            .chain(self.dependency_references.iter())
    }
}

/// B's exact unpublished control. No future E is part of this digest. The plan
/// may still be unpublished; this layout never tries to read its ContentRef.
pub struct CurrentRetirementBasePreviewV1 {
    store_id: u64,
    cut: CurrentCutV2,
    profile: CurrentProfile,
    transition: CurrentRetirementTransitionV1,
    relative_path: String,
    bytes: Vec<u8>,
    history_original: Option<ContentRefV1>,
    artifacts: Vec<CurrentArtifactInspectionV2>,
}

impl CurrentRetirementBasePreviewV1 {
    pub fn transition(&self) -> &CurrentRetirementTransitionV1 {
        &self.transition
    }
    pub fn relative_path(&self) -> &str {
        &self.relative_path
    }
    pub fn control_bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn history_original_reference(&self) -> Option<&ContentRefV1> {
        self.history_original.as_ref()
    }
}

/// Read-only placement of the exact planned B control. A matching existing
/// file is physical reuse only, never proof that E committed.
pub struct CurrentRetirementBasePlacementV1 {
    guard: CurrentPathGuardV2,
    byte_length: u64,
}
impl CurrentRetirementBasePlacementV1 {
    pub fn reused_bytes(&self) -> u64 {
        if self.guard.missing_path.is_none() {
            self.byte_length
        } else {
            0
        }
    }
    pub fn new_final_bytes(&self) -> u64 {
        if self.guard.missing_path.is_some() {
            self.byte_length
        } else {
            0
        }
    }
    pub fn filesystem_device(&self) -> Option<u64> {
        let device = self.guard.sources.first()?.device_id;
        self.guard
            .sources
            .iter()
            .all(|source| source.device_id == device)
            .then_some(device)
    }
}

/// A current B/E member plus the actual start descriptor of the continuous
/// retained suffix. It does not make omitted operations retained.
pub struct CurrentRetainedHistorySeedV1 {
    store_id: u64,
    cut: CurrentCutV2,
    profile: CurrentProfile,
    before: SegmentCut,
    position: SegmentPosition,
    source_binding: Sha256Digest,
    anchor: Anchor,
    roots: Vec<OwnerRoot>,
    reads: SegmentReadSetV1,
}

impl CurrentRetainedHistorySeedV1 {
    pub fn before(&self) -> &SegmentCut {
        &self.before
    }
    pub fn position(&self) -> &SegmentPosition {
        &self.position
    }
    pub fn source_binding(&self) -> &Sha256Digest {
        &self.source_binding
    }
    pub fn after_roots(&self) -> &[OwnerRoot] {
        &self.roots
    }
}

/// Checked physical B and its direct contents. This does not establish an E
/// commit, owner policy, a complete cleanup closure, or permission to delete.
/// The caller must qualify the owner states and the plan's referenced inputs.
pub struct CurrentRetirementBaseV1 {
    store_id: u64,
    profile: CurrentProfile,
    transition: CurrentRetirementTransitionV1,
    source: Anchor,
    source_event: StoredEvent,
    source_payload: CurrentEventPayload,
    owners: Arc<Vec<OwnerState>>,
    owner_references: Vec<ContentRefV1>,
    dependencies: Vec<ArtifactRef>,
    plan: ContentRefV1,
    retention: Option<LoadedRetirementRetentionV1>,
    stamp: AuthorityFileStampV1,
    dependency_sources: Vec<AuthorityFileStampV1>,
    content_sources: Vec<ContentSourceV1>,
    content_chunks: Vec<CurrentGitChunkV3>,
    direct_content_references: Vec<ContentRefV1>,
}

impl CurrentRetirementBaseV1 {
    pub fn transition(&self) -> &CurrentRetirementTransitionV1 {
        &self.transition
    }
    pub fn source_event(&self) -> &StoredEvent {
        &self.source_event
    }
    pub fn source_payload(&self) -> &CurrentEventPayload {
        &self.source_payload
    }
    pub fn owner_states(&self) -> &[OwnerState] {
        &self.owners
    }
    pub fn owner_references(&self) -> &[ContentRefV1] {
        &self.owner_references
    }
    pub fn catalog_reference(&self) -> Option<&ContentRefV1> {
        self.retention.as_ref().map(|retention| &retention.catalog)
    }
    pub fn dependencies(&self) -> &[ArtifactRef] {
        &self.dependencies
    }
    pub fn plan(&self) -> &ContentRefV1 {
        &self.plan
    }
    pub fn chunks(&self) -> &[CurrentGitChunkV3] {
        &self.content_chunks
    }
    pub fn direct_content_references(&self) -> &[ContentRefV1] {
        &self.direct_content_references
    }
}

/// B read through one already resolved canonical or retained E. Unlike a bare
/// physical B read, this carries that event's same-cut membership observation.
pub struct CurrentRetirementEventBaseV1 {
    base: CurrentRetirementBaseV1,
    event: CurrentResolvedEventObservationV1,
}
impl CurrentRetirementEventBaseV1 {
    pub fn base(&self) -> &CurrentRetirementBaseV1 {
        &self.base
    }
}

// Small physical facts only: converting a qualified B drops decoded owners,
// source-event payload and dependency-page bytes before the next history page.
struct CurrentRetirementBaseProtectionV1 {
    event: CurrentResolvedEventObservationV1,
    stamp: AuthorityFileStampV1,
    raw_digest: Sha256Digest,
    references: Vec<ContentRefV1>,
    content_sources: Vec<ContentSourceV1>,
    content_chunks: Vec<CurrentGitChunkV3>,
    dependencies: Vec<ArtifactRef>,
    dependency_sources: Vec<AuthorityFileStampV1>,
}
impl CurrentRetirementBaseProtectionV1 {
    fn files(&self) -> impl Iterator<Item = CurrentRetirementFileV1<'_>> {
        std::iter::once(CurrentRetirementFileV1 {
            role: CurrentRetirementFileRoleV1::RetirementBase,
            path: &self.stamp.relative_path,
            raw_digest: &self.raw_digest,
            byte_length: self.stamp.length,
        })
        .chain(
            self.content_chunks
                .iter()
                .map(|chunk| CurrentRetirementFileV1 {
                    role: CurrentRetirementFileRoleV1::ContentChunk,
                    path: chunk.path.as_str(),
                    raw_digest: &chunk.raw_digest,
                    byte_length: chunk.byte_length,
                }),
        )
        .chain(self.dependencies.iter().map(|reference| {
            CurrentRetirementFileV1 {
                role: CurrentRetirementFileRoleV1::Artifact,
                path: &reference.path,
                raw_digest: &reference.raw_digest,
                byte_length: self
                    .dependency_sources
                    .iter()
                    .find(|stamp| stamp.relative_path == reference.path)
                    .expect("checked B dependency retains target identity")
                    .length,
            }
        }))
    }
}

/// The latest real retirement installation reached by this acquisition.
/// Ordinary rollover carries its coordinate and rereads B and E; it cannot
/// manufacture membership from a catalog descriptor.
pub struct CurrentRetirementMembershipV1 {
    coordinate: BaseCoordinate,
    base: Arc<CurrentRetirementBaseV1>,
    decision_event: StoredEvent,
    decision_payload: CurrentEventPayload,
    decision_body_source: ContentSourceV1,
    anchor_source: Option<AuthorityFileStampV1>,
    // An ordinary base starts after E. Its carry therefore independently
    // retains the actual E-row observation, rather than only a copied anchor.
    canonical_source: Option<(SegmentSourceV1, Arc<SegmentReadSetV1>)>,
}

impl CurrentRetirementMembershipV1 {
    pub fn plan(&self) -> &ContentRefV1 {
        self.base.plan()
    }
    pub fn source_cut(&self) -> &SegmentCut {
        self.base.transition.source()
    }
    pub fn transition(&self) -> &CurrentRetirementTransitionV1 {
        &self.base.transition
    }
    pub fn catalog_reference(&self) -> Option<&ContentRefV1> {
        self.base.catalog_reference()
    }
    pub fn boundary_owner_states(&self) -> &[OwnerState] {
        self.base.owner_states()
    }
    pub fn boundary_owner_references(&self) -> &[ContentRefV1] {
        self.base.owner_references()
    }
    pub fn source_event(&self) -> &StoredEvent {
        &self.base.source_event
    }
    pub fn source_payload(&self) -> &CurrentEventPayload {
        &self.base.source_payload
    }
    pub fn decision_event(&self) -> &StoredEvent {
        &self.decision_event
    }
    pub fn decision_payload(&self) -> &CurrentEventPayload {
        &self.decision_payload
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DependencyPagesV3 {
    count: u64,
    first: Option<Value>,
}

/// One dependency chain's pure decoding progress. It owns no reader or raw
/// buffers and grants no canonical membership or owner dependency completeness.
pub struct CurrentDependencyPagesDecodeV3 {
    count: u64,
    decoded: u64,
    next: Option<ContentRefV1>,
    visited: BTreeSet<Sha256Digest>,
    last_path: Option<String>,
}

impl CurrentDependencyPagesDecodeV3 {
    pub fn new(head: &DecodedCurrentDependencyHeadV3) -> Result<Self, StoreError> {
        if (head.count == 0) != head.first.is_none()
            || head
                .first
                .as_ref()
                .is_some_and(|r| r.byte_length() > CANONICAL_PAGE_MAX_BYTES)
        {
            return Err(recovery("dependency count or first page is invalid"));
        }
        Ok(Self {
            count: head.count,
            decoded: 0,
            next: head.first.clone(),
            visited: BTreeSet::new(),
            last_path: None,
        })
    }

    pub fn next_reference(&self) -> Option<&ContentRefV1> {
        self.next.as_ref()
    }

    /// Verify the next complete logical content before advancing this chain.
    pub fn decode_next(&mut self, bytes: &[u8]) -> Result<Vec<ArtifactRef>, StoreError> {
        let reference = self
            .next
            .as_ref()
            .ok_or_else(|| recovery("dependency chain is already complete"))?;
        check_current_supplied_content_v3(reference, bytes)?;
        self.decode_observed_next(bytes)
    }

    // Live callers have already consumed and finished the exact next
    // ContentReader. Reuse the parser and chain checks without hashing again.
    fn decode_observed_next(&mut self, bytes: &[u8]) -> Result<Vec<ArtifactRef>, StoreError> {
        let reference = self
            .next
            .as_ref()
            .ok_or_else(|| recovery("dependency chain is already complete"))?;
        if reference.byte_length() > CANONICAL_PAGE_MAX_BYTES
            || bytes.len() as u64 != reference.byte_length()
            || self.visited.contains(reference.digest())
        {
            return Err(recovery("dependency page is oversized or repeated"));
        }
        let page: DependencyPageV3 =
            serde_json::from_value(parse_json_strict(bytes).map_err(recovery)?)
                .map_err(recovery)?;
        if canonical_value(&page)? != bytes || page.entries.is_empty() {
            return Err(recovery(
                "dependency page must be canonical, complete and nonempty",
            ));
        }
        let next = page
            .next
            .map(ContentRefV1::from_value)
            .transpose()
            .map_err(recovery)?;
        if next.as_ref().is_some_and(|r| {
            r.byte_length() > CANONICAL_PAGE_MAX_BYTES
                || r.digest() == reference.digest()
                || self.visited.contains(r.digest())
        }) {
            return Err(recovery("dependency page is oversized or repeated"));
        }
        let mut entries = Vec::with_capacity(page.entries.len());
        let decoded = self
            .decoded
            .checked_add(page.entries.len() as u64)
            .ok_or_else(|| recovery("dependency count overflow"))?;
        if decoded > self.count {
            return Err(recovery("dependency pages exceed declared count"));
        }
        for entry in page.entries {
            let artifact = ArtifactRef::from_json(&canonical_value(&entry)?).map_err(recovery)?;
            let prior = entries
                .last()
                .map(|entry: &ArtifactRef| entry.path.as_str())
                .or(self.last_path.as_deref());
            if prior.is_some_and(|prior| prior >= artifact.path.as_str()) {
                return Err(recovery("dependency pages are duplicated or unordered"));
            }
            entries.push(artifact);
        }
        if (decoded == self.count) != next.is_none() {
            return Err(recovery(
                "dependency page termination differs from declared count",
            ));
        }
        self.visited.insert(reference.digest().clone());
        self.decoded = decoded;
        self.last_path = entries.last().map(|entry| entry.path.clone());
        self.next = next;
        Ok(entries)
    }

    pub fn finish(&self) -> Result<(), StoreError> {
        if self.next.is_some() || self.decoded != self.count {
            return Err(recovery("dependency pages do not reach declared count"));
        }
        Ok(())
    }
}

struct CurrentRetirementBindingInputsV1<'a> {
    generation: &'a GenerationId,
    profile: &'a CurrentProfile,
    transition: &'a CurrentRetirementTransitionV1,
    source_range: &'a SegmentRange,
    source_after_roots: &'a [OwnerRoot],
    owners: &'a [OwnerState],
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DependencyPageV3 {
    entries: Vec<Value>,
    next: Option<Value>,
}

// One bounded dependency page shared by read-only layout and publication.
struct CurrentDependencyPageProducerV3<'a> {
    dependencies: &'a [ArtifactRef],
    remaining: usize,
    next: Option<Value>,
}

impl<'a> CurrentDependencyPageProducerV3<'a> {
    fn new(dependencies: &'a [ArtifactRef]) -> Self {
        Self {
            dependencies,
            remaining: dependencies.len(),
            next: None,
        }
    }

    fn next_page(&mut self) -> Result<Option<(ContentRefV1, Vec<u8>)>, StoreError> {
        if self.remaining == 0 {
            return Ok(None);
        }
        let mut page = DependencyPageV3 {
            entries: Vec::new(),
            next: self.next.clone(),
        };
        let mut length = canonical_value(&page)?.len() as u64;
        while self.remaining != 0 {
            let value =
                serde_json::to_value(&self.dependencies[self.remaining - 1]).map_err(recovery)?;
            let entry_length = canonical_value(&value)?.len() as u64;
            let wanted = length + entry_length + u64::from(!page.entries.is_empty());
            if wanted > CANONICAL_PAGE_MAX_BYTES {
                if page.entries.is_empty() {
                    return Err(recovery("one dependency entry exceeds a canonical page"));
                }
                break;
            }
            page.entries.push(value);
            self.remaining -= 1;
            length = wanted;
        }
        page.entries.reverse();
        let bytes = canonical_value(&page)?;
        if bytes.len() as u64 != length || length > CANONICAL_PAGE_MAX_BYTES {
            return Err(recovery("dependency page exceeds its exact encoded bound"));
        }
        let reference = ContentRefV1::new(sha256(&bytes), length).map_err(recovery)?;
        self.next = Some(serde_json::to_value(&reference).map_err(recovery)?);
        Ok(Some((reference, bytes)))
    }

    fn descriptor(&self) -> Result<DependencyPagesV3, StoreError> {
        if self.remaining != 0 {
            return Err(recovery("dependency layout is incomplete"));
        }
        Ok(DependencyPagesV3 {
            count: self.dependencies.len() as u64,
            first: self.next.clone(),
        })
    }
}

// Shared only within one base or Git-base batch acquisition. Raw content is
// discarded when that acquisition returns; no persisted result cache exists.
struct ResolvedBaseContentV3 {
    reference: ContentRefV1,
    bytes: Vec<u8>,
    source: ContentSourceV1,
    chunks: Vec<CurrentGitChunkV3>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Document {
    body: Value,
    digest: String,
}

struct LoadedBase {
    coordinate: BaseCoordinate,
    owners: Arc<Vec<OwnerState>>,
    dependencies: Vec<ArtifactRef>,
    event: StoredEvent,
    payload: CurrentEventPayload,
    content_sources: Vec<ContentSourceV1>,
    content_chunks: Vec<CurrentGitChunkV3>,
    artifacts: BTreeMap<String, LoadedCurrentArtifactV2>,
    retirement: Option<CurrentRetirementMembershipV1>,
}

struct LoadedCurrentArtifactV2 {
    artifact: Arc<PublishedArtifact>,
    sources: Vec<AuthorityFileStampV1>,
}

/// Partial bytes are never events and never evidence of operation Missing.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CurrentPartialTailV2 {
    pub active_ordinal: u64,
    pub original_len: u64,
    pub truncate_to: u64,
    pub prefix_last_digest: Option<Sha256Digest>,
    pub suffix_digest: Sha256Digest,
}

/// Exact active-local repair request. Cumulative encoded bytes are a logical
/// counter and never a truncate offset; sealed segments cannot be repaired.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CurrentTailRepairPlanV1 {
    pub generation_id: GenerationId,
    pub active_ordinal: u64,
    pub head_raw_digest: Sha256Digest,
    pub active_source_digest: Sha256Digest,
    pub valid_cut: CurrentCutV2,
    pub original_len: u64,
    pub truncate_to: u64,
    pub prefix_last_digest: Option<Sha256Digest>,
    pub suffix_digest: Sha256Digest,
    pub plan_digest: Sha256Digest,
}
fn current_tail_plan_preimage(plan: &CurrentTailRepairPlanV1) -> Result<Vec<u8>, StoreError> {
    let mut value = serde_json::to_value(plan).map_err(recovery)?;
    value
        .as_object_mut()
        .expect("repair plan object")
        .remove("plan_digest");
    canonical_value(&value)
}

// A shallow, same-cut observation of each optional artifact root. Absence is
// retained too: a root appearing after acquisition must not be ignored.
#[derive(Clone)]
struct ArtifactRootFact {
    relative_path: String,
    stamp: Option<AuthorityFileStampV1>,
}

/// Store-sealed physical observation, not a domain-qualified current state.
#[derive(Clone)]
pub struct CurrentAcquisitionV2 {
    store_id: u64,
    profile: CurrentProfile,
    pointer: Option<Pointer>,
    base: Option<Arc<LoadedBase>>,
    tail: Arc<Vec<StoredEvent>>,
    tail_payloads: Arc<Vec<CurrentEventPayload>>,
    tail_content_sources: Vec<ContentSourceV1>,
    tail_body_bytes: u64,
    head: Anchor,
    roots: Vec<OwnerRoot>,
    sources: Vec<AuthorityFileStampV1>,
    segment_source: SegmentSourceV1,
    segment_reads: Arc<SegmentReadSetV1>,
    partial: Option<CurrentPartialTailV2>,
    artifact_entries: usize,
    artifact_roots: Vec<ArtifactRootFact>,
    used_previous: bool,
    cut: CurrentCutV2,
}

// Shared physical guard for one clean path and any observed direct entries.
// It retains absence and ancestry without interpreting a domain namespace.
#[derive(Clone)]
struct CurrentPathGuardV2 {
    store_id: u64,
    cut: CurrentCutV2,
    profile: CurrentProfile,
    relative_path: String,
    sources: Vec<AuthorityFileStampV1>,
    missing_path: Option<String>,
}

/// An exact target observation, not event membership or owner admission.
/// None retains the first missing component and every existing ancestor.
#[derive(Clone)]
pub struct CurrentArtifactInspectionV2 {
    guard: CurrentPathGuardV2,
    reference: ArtifactRef,
    artifact: Option<Arc<PublishedArtifact>>,
}

impl CurrentArtifactInspectionV2 {
    pub fn reference(&self) -> &ArtifactRef {
        &self.reference
    }
    pub fn artifact(&self) -> Option<&PublishedArtifact> {
        self.artifact.as_deref()
    }
    pub fn shared_artifact(&self) -> Option<Arc<PublishedArtifact>> {
        self.artifact.as_ref().map(Arc::clone)
    }
}

/// A strict artifact observation at an exact path whose digest is not yet known.
/// Presence is only a physical fact, not membership or permission to recover it.
pub struct CurrentArtifactPathInspectionV2 {
    guard: CurrentPathGuardV2,
    artifact: Option<Arc<PublishedArtifact>>,
}

impl CurrentArtifactPathInspectionV2 {
    pub fn path(&self) -> &str {
        &self.guard.relative_path
    }
    pub fn artifact(&self) -> Option<&PublishedArtifact> {
        self.artifact.as_deref()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CurrentDirectoryEntryKindV2 {
    File,
    Directory,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CurrentDirectoryEntryV2 {
    name: String,
    kind: CurrentDirectoryEntryKindV2,
}

impl CurrentDirectoryEntryV2 {
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn kind(&self) -> CurrentDirectoryEntryKindV2 {
        self.kind
    }
}

/// One directory level only. None means absent; Some([]) means present and empty.
/// Entry names and types do not imply legal domain identifiers or membership.
pub struct CurrentDirectoryInspectionV2 {
    guard: CurrentPathGuardV2,
    entries: Option<Vec<CurrentDirectoryEntryV2>>,
}

impl CurrentDirectoryInspectionV2 {
    pub fn path(&self) -> &str {
        &self.guard.relative_path
    }
    pub fn entries(&self) -> Option<&[CurrentDirectoryEntryV2]> {
        self.entries.as_deref()
    }
}

/// Untrusted pagination transport, never an authorization or saved read lease.
/// Each use checks its cut, profile and actual canonical event coordinates.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CurrentHistoryCursorV2 {
    schema_version: u64,
    cut: Value,
    profile: Value,
    anchor: Anchor,
    operation_id: String,
}

impl CurrentHistoryCursorV2 {
    pub fn from_json(bytes: &[u8]) -> Result<Self, StoreError> {
        let value = parse_json_strict(bytes).map_err(recovery)?;
        let cursor: Self = serde_json::from_value(value.clone()).map_err(recovery)?;
        if serde_json::to_value(&cursor).map_err(recovery)? != value {
            return Err(recovery("history cursor omits required fields"));
        }
        Ok(cursor)
    }
}

/// Request-local history reads bound to one Store and one acquired cut.
/// Only the physical coverage origin is shared. Every supplied cursor is
/// validated and every page resolves just its requested physical rows.
pub struct CurrentHistoryReaderV2<'a> {
    store: &'a Store,
    acquired: &'a CurrentAcquisitionV2,
    coverage: Option<CurrentHistoryCoverage>,
}

struct CurrentHistoryCoverage {
    origin: Option<CurrentRetainedHistorySeedV1>,
    observed: locator::ObservedManifest,
    anchor: Anchor,
    roots: Vec<OwnerRoot>,
    reads: SegmentHistoryReadSetV1,
}

impl CurrentHistoryReaderV2<'_> {
    pub fn read_page(
        &mut self,
        after: Option<&CurrentHistoryCursorV2>,
        limit: usize,
    ) -> Result<CurrentHistoryPageV2, StoreError> {
        self.store.read_current_history_page_with_coverage(
            self.acquired,
            after,
            limit,
            &mut self.coverage,
        )
    }
}

/// Verified physical events only. Domain selection and history presentation
/// belong to the consuming owner/App, not the Store.
#[derive(Debug)]
pub struct CurrentHistoryPageV2 {
    events: Vec<ResolvedCurrentEventV1>,
    continuation: Option<CurrentHistoryCursorV2>,
}

impl CurrentHistoryPageV2 {
    pub fn events(&self) -> &[ResolvedCurrentEventV1] {
        &self.events
    }
    pub fn continuation(&self) -> Option<&CurrentHistoryCursorV2> {
        self.continuation.as_ref()
    }
    pub fn into_parts(self) -> (Vec<ResolvedCurrentEventV1>, Option<CurrentHistoryCursorV2>) {
        (self.events, self.continuation)
    }
}

/// An actual wire event paired with its fully checked logical body. This is
/// a source-bound Store observation, not serialization or an implicit event.
#[derive(Clone, Debug)]
pub struct ResolvedCurrentEventV1(Arc<ResolvedCurrentEventInner>);

/// Selected originals copied from one checked current cut. Publication may
/// leave immutable content, but only a subsequent B/E commit grants retention.
/// This value contains no owner retention policy or permission to delete.
pub struct PreparedCurrentRetainedCatalogV1 {
    store_id: u64,
    cut: CurrentCutV2,
    profile: CurrentProfile,
    reference: ContentRefV1,
    observation: crate::retention::RetainedCatalogObservationV1,
    original_sources: Vec<(ContentSourceV1, CurrentEventWireSourcesV1)>,
}

impl PreparedCurrentRetainedCatalogV1 {
    pub fn reference(&self) -> &ContentRefV1 {
        &self.reference
    }
}

/// Borrowed descriptor view; callers cannot construct a source-bound read or
/// preview from these fields. No duplicate public entry vector is retained.
pub struct CurrentRetainedOperationEntryV1<'a> {
    pub address: &'a keelume_model::event::OperationAddress,
    pub original_event: &'a ContentRefV1,
}

/// Source guards without a retained event or logical body. This is a same-cut
/// observation, not canonical membership, a new cache or write authority.
#[derive(Clone, Debug)]
pub struct CurrentResolvedEventObservationV1 {
    store_id: u64,
    cut: CurrentCutV2,
    profile: CurrentProfile,
    body: ContentSourceV1,
    wire: CurrentEventWireSourcesV1,
}

impl CurrentResolvedEventObservationV1 {
    fn same_source_as(&self, other: &Self) -> bool {
        if self.store_id != other.store_id
            || self.cut != other.cut
            || self.profile != other.profile
            || self.body.ancestor_stamps != other.body.ancestor_stamps
            || self.body.chunk_stamps != other.body.chunk_stamps
        {
            return false;
        }
        match (&self.wire, &other.wire) {
            (CurrentEventWireSourcesV1::Complete(a), CurrentEventWireSourcesV1::Complete(b)) => {
                Arc::ptr_eq(a, b)
            }
            (CurrentEventWireSourcesV1::History(a), CurrentEventWireSourcesV1::History(b)) => {
                Arc::ptr_eq(a, b)
            }
            (
                CurrentEventWireSourcesV1::Retained {
                    catalog: a,
                    segment: sa,
                },
                CurrentEventWireSourcesV1::Retained {
                    catalog: b,
                    segment: sb,
                },
            ) => {
                Arc::ptr_eq(a, b)
                    && match (sa, sb) {
                        (None, None) => true,
                        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                        _ => false,
                    }
            }
            (
                CurrentEventWireSourcesV1::RetainedPage {
                    catalog: a,
                    originals: oa,
                },
                CurrentEventWireSourcesV1::RetainedPage {
                    catalog: b,
                    originals: ob,
                },
            ) => Arc::ptr_eq(a, b) && Arc::ptr_eq(oa, ob),
            _ => false,
        }
    }
}

struct CurrentEventSourceObservationRefV1<'a> {
    store_id: u64,
    cut: &'a CurrentCutV2,
    profile: &'a CurrentProfile,
    body: &'a ContentSourceV1,
    wire: Option<&'a CurrentEventWireSourcesV1>,
}

struct CurrentRetainedOriginalSourceV1 {
    event_digest: Sha256Digest,
    original_event: ContentRefV1,
    body: ContentRefV1,
    range: Option<SegmentRange>,
    observations: Vec<CurrentResolvedEventObservationV1>,
}

/// Incremental selection keeps small references/source guards. App may drop
/// every consumed page's ResolvedCurrentEventV1 values immediately.
pub struct CurrentRetainedOperationsSelectionV1 {
    store_id: u64,
    cut: CurrentCutV2,
    profile: CurrentProfile,
    observed: BTreeMap<keelume_model::event::OperationAddress, CurrentRetainedOriginalSourceV1>,
    selected: BTreeSet<keelume_model::event::OperationAddress>,
}

/// Unpublished layout and small original/source facts for one acquired cut.
/// Planned references do not establish currently present physical contents.
pub struct CurrentRetainedOperationsPreviewV1 {
    store_id: u64,
    cut: CurrentCutV2,
    profile: CurrentProfile,
    observed: BTreeMap<keelume_model::event::OperationAddress, CurrentRetainedOriginalSourceV1>,
    layout: crate::retention::RetainedCatalogLayoutV1,
    body_references: Vec<ContentRefV1>,
    planned_content_bytes: u64,
}

impl CurrentRetainedOperationsPreviewV1 {
    pub fn catalog_reference(&self) -> &ContentRefV1 {
        self.layout.reference()
    }
    pub fn entries(&self) -> impl Iterator<Item = CurrentRetainedOperationEntryV1<'_>> {
        self.layout
            .entries()
            .map(|entry| CurrentRetainedOperationEntryV1 {
                address: &entry.address,
                original_event: &entry.original_event,
            })
    }
    pub fn planned_contents(&self) -> impl Iterator<Item = &ContentRefV1> {
        self.layout.content_references()
    }
    pub fn body_references(&self) -> &[ContentRefV1] {
        &self.body_references
    }
    /// Sum of encoded layout bytes, not new filesystem allocation or free space.
    pub fn planned_content_bytes(&self) -> u64 {
        self.planned_content_bytes
    }
    pub fn catalog_page_count(&self) -> usize {
        self.layout.page_count()
    }
    pub fn largest_catalog_page_bytes(&self) -> u64 {
        self.layout.largest_page_bytes()
    }
    pub fn catalog_control_bytes(&self) -> u64 {
        self.layout.reference().byte_length()
    }
}

pub struct CurrentRetainedOperationsReadV1 {
    store_id: u64,
    cut: CurrentCutV2,
    profile: CurrentProfile,
    catalog_reference: Option<ContentRefV1>,
    entries: Vec<crate::retention::RetainedOperationEntryV1>,
    observation: Arc<crate::retention::RetainedCatalogObservationV1>,
}

/// A finite original/body page from one already checked retained catalog.
/// Full catalog guards remain part of each event's source; no locator is read.
pub struct CurrentRetainedOperationPageV1 {
    events: Vec<ResolvedCurrentEventV1>,
    next_offset: Option<usize>,
}
impl CurrentRetainedOperationPageV1 {
    pub fn events(&self) -> &[ResolvedCurrentEventV1] {
        &self.events
    }
    pub fn next_offset(&self) -> Option<usize> {
        self.next_offset
    }
}

impl CurrentRetainedOperationsReadV1 {
    pub fn catalog_reference(&self) -> Option<&ContentRefV1> {
        self.catalog_reference.as_ref()
    }
    pub fn entries(&self) -> impl Iterator<Item = CurrentRetainedOperationEntryV1<'_>> {
        self.entries
            .iter()
            .map(|entry| CurrentRetainedOperationEntryV1 {
                address: &entry.address,
                original_event: &entry.original_event,
            })
    }
    /// Checked descriptor/pages only; originals are read only when selected.
    pub fn catalog_contents(&self) -> impl Iterator<Item = &ContentRefV1> {
        self.observation.references()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CurrentRetirementFileRoleV1 {
    ContentChunk,
    Artifact,
    OrdinaryBase,
    RetirementBase,
    RetirementAnchor,
    SegmentData,
    SegmentSeal,
    CurrentPointer,
    SegmentHead,
}

impl CurrentRetirementFileRoleV1 {
    pub fn retired_version_role(self) -> Option<keelume_model::current::RetiredGitVersionRoleV1> {
        use keelume_model::current::RetiredGitVersionRoleV1 as R;
        Some(match self {
            Self::ContentChunk => R::ContentChunk,
            Self::Artifact => R::Artifact,
            Self::OrdinaryBase => R::OrdinaryBase,
            Self::RetirementBase => R::RetirementBase,
            Self::RetirementAnchor => R::RetirementAnchor,
            Self::SegmentData => R::SegmentData,
            Self::SegmentSeal => R::SegmentSeal,
            Self::CurrentPointer | Self::SegmentHead => return None,
        })
    }
    fn cleanup_name(self) -> Option<&'static str> {
        Some(match self {
            Self::ContentChunk => "content_chunk",
            Self::Artifact => "artifact",
            Self::OrdinaryBase => "ordinary_base",
            Self::RetirementBase => "retirement_base",
            Self::RetirementAnchor => "retirement_anchor",
            Self::SegmentData => "segment_data",
            Self::SegmentSeal => "segment_seal",
            Self::CurrentPointer | Self::SegmentHead => return None,
        })
    }
    fn from_cleanup_name(name: &str) -> Result<Self, StoreError> {
        Ok(match name {
            "content_chunk" => Self::ContentChunk,
            "artifact" => Self::Artifact,
            "ordinary_base" => Self::OrdinaryBase,
            "retirement_base" => Self::RetirementBase,
            "retirement_anchor" => Self::RetirementAnchor,
            "segment_data" => Self::SegmentData,
            "segment_seal" => Self::SegmentSeal,
            _ => return Err(recovery("unknown or protected cleanup file role")),
        })
    }
}

pub struct CurrentRetirementCleanupFileV1<'a> {
    pub path: &'a str,
    pub role: CurrentRetirementFileRoleV1,
    pub raw_digest: &'a Sha256Digest,
    pub byte_length: u64,
    /// The sealed control will be produced by the actual rotation. Its absence
    /// before E is expected, not reclaimed space or completed cleanup.
    pub after_rotation: bool,
}
impl<'a> CurrentRetirementCleanupFileV1<'a> {
    fn from_entry(entry: &'a crate::retention::RetirementCleanupEntryV1) -> Self {
        Self {
            path: &entry.path,
            role: CurrentRetirementFileRoleV1::from_cleanup_name(&entry.role)
                .expect("cleanup rows are validated at construction"),
            raw_digest: &entry.raw_digest,
            byte_length: entry.byte_length,
            after_rotation: entry.after_rotation,
        }
    }
}

/// Source-bound finite difference, not a deletion permit. Raw page bytes are
/// generated one at a time by the same producer used for publication.
pub struct CurrentRetirementCleanupPreviewV1 {
    store_id: u64,
    cut: CurrentCutV2,
    profile: CurrentProfile,
    layout: crate::retention::RetirementCleanupLayoutV1,
}
impl CurrentRetirementCleanupPreviewV1 {
    pub fn reference(&self) -> &ContentRefV1 {
        self.layout.reference()
    }
    pub fn content_references(&self) -> impl Iterator<Item = &ContentRefV1> {
        self.layout.content_references()
    }
    pub fn files(&self) -> impl Iterator<Item = CurrentRetirementCleanupFileV1<'_>> {
        self.layout
            .entries()
            .iter()
            .map(CurrentRetirementCleanupFileV1::from_entry)
    }
}

/// The original plan and D reached through this cut's actual B/E membership.
/// Only requested rows survive; page sources can be reused as physical closure.
pub struct CurrentRetiredGitVersionsReadV1 {
    store_id: u64,
    cut: CurrentCutV2,
    profile: CurrentProfile,
    demanded: BTreeSet<keelume_model::current::RetiredGitVersionKeyV1>,
    binding: keelume_model::current::RetiredGitVersionsBindingV1,
    rows: Vec<keelume_model::current::RetiredGitVersionV1>,
    prior: CurrentRetiredGitVersionsPriorV1,
}
impl CurrentRetiredGitVersionsReadV1 {
    pub fn content_references(&self) -> impl Iterator<Item = &ContentRefV1> {
        std::iter::once(&self.prior.plan).chain(self.prior.contents.references())
    }
}

/// Ephemeral construction of D for one source cut. Git bytes are consumed by
/// one observation at a time; callers cannot inject preconstructed proof rows.
pub struct CurrentRetiredGitVersionsSelectionV1<'a> {
    acquired: &'a CurrentAcquisitionV2,
    inventory: &'a CurrentRetirementInventoryV1,
    cleanup: &'a CurrentRetirementCleanupPreviewV1,
    demanded: &'a BTreeSet<keelume_model::current::RetiredGitVersionKeyV1>,
    pending: BTreeSet<keelume_model::current::RetiredGitVersionKeyV1>,
    binding: keelume_model::current::RetiredGitVersionsBindingV1,
    rows: BTreeMap<
        keelume_model::current::RetiredGitVersionKeyV1,
        keelume_model::current::RetiredGitVersionV1,
    >,
    sources: CurrentRetiredGitVersionsSourcesV1,
}

impl CurrentRetiredGitVersionsSelectionV1<'_> {
    /// Only demanded keys whose paths can acquire fresh evidence. Already
    /// carried-only keys need no repeated Git blob read.
    pub fn pending_keys(
        &self,
    ) -> impl Iterator<Item = &keelume_model::current::RetiredGitVersionKeyV1> {
        self.pending.iter()
    }
}

struct CurrentRetiredGitVersionsPriorV1 {
    plan: ContentRefV1,
    plan_source: ContentSourceV1,
    contents: crate::retention::RetainedCatalogObservationV1,
}
struct CurrentRetiredGitVersionsSourcesV1 {
    batch: CurrentGitSegmentBatchV1,
    prior: Option<CurrentRetiredGitVersionsPriorV1>,
}

/// Source-bound, unpublished disappearance explanations. This neither admits
/// membership nor grants deletion. Its pages never link to a predecessor D.
pub struct CurrentRetiredGitVersionsPreviewV1 {
    layout: crate::retention::RetiredVersionsLayoutV1,
    cleanup: ContentRefV1,
    sources: Arc<CurrentRetiredGitVersionsSourcesV1>,
}
impl CurrentRetiredGitVersionsPreviewV1 {
    pub fn reference(&self) -> &ContentRefV1 {
        self.layout.reference()
    }
    pub fn content_references(&self) -> impl Iterator<Item = &ContentRefV1> {
        self.layout.content_references()
    }
    pub fn rows(&self) -> &[keelume_model::current::RetiredGitVersionV1] {
        self.layout.rows()
    }
    pub fn cleanup_reference(&self) -> &ContentRefV1 {
        &self.cleanup
    }
}

pub struct PreparedCurrentRetiredGitVersionsV1 {
    reference: ContentRefV1,
    observation: crate::retention::RetainedCatalogObservationV1,
    sources: Arc<CurrentRetiredGitVersionsSourcesV1>,
}
impl PreparedCurrentRetiredGitVersionsV1 {
    pub fn reference(&self) -> &ContentRefV1 {
        &self.reference
    }
}

pub struct PreparedCurrentRetirementCleanupV1 {
    store_id: u64,
    cut: CurrentCutV2,
    profile: CurrentProfile,
    reference: ContentRefV1,
    observation: crate::retention::RetainedCatalogObservationV1,
}
impl PreparedCurrentRetirementCleanupV1 {
    pub fn reference(&self) -> &ContentRefV1 {
        &self.reference
    }
}

/// A local observation of the latest actual B/E cleanup responsibility.
/// Persisted rows carry no inode: each invocation obtains fresh local identity.
pub struct CurrentPreviousRetirementCleanupV1 {
    store_id: u64,
    cut: CurrentCutV2,
    profile: CurrentProfile,
    publication_required: bool,
    plan: keelume_model::current::CurrentRetirementPlanV1,
    plan_reference: ContentRefV1,
    plan_source: ContentSourceV1,
    cleanup: crate::retention::RetirementCleanupReadV1,
    files: Vec<CurrentPathGuardV2>,
}
pub struct CurrentRetirementCleanupObservedFileV1<'a> {
    pub file: CurrentRetirementCleanupFileV1<'a>,
    /// None while publication is unfinished. Only committed, published scope
    /// permits a missing path to count as a completed cleanup row.
    pub present: Option<bool>,
}
impl CurrentPreviousRetirementCleanupV1 {
    pub fn publication_required(&self) -> bool {
        self.publication_required
    }
    pub fn plan(&self) -> &keelume_model::current::CurrentRetirementPlanV1 {
        &self.plan
    }
    pub fn files(&self) -> impl Iterator<Item = CurrentRetirementCleanupObservedFileV1<'_>> {
        self.cleanup
            .entries
            .iter()
            .enumerate()
            .map(|(index, entry)| CurrentRetirementCleanupObservedFileV1 {
                file: CurrentRetirementCleanupFileV1::from_entry(entry),
                present: self
                    .files
                    .get(index)
                    .map(|guard| guard.missing_path.is_none()),
            })
    }
    pub fn pending_count(&self) -> Option<usize> {
        (!self.publication_required).then(|| {
            self.files
                .iter()
                .filter(|g| g.missing_path.is_none())
                .count()
        })
    }
    pub fn done_count(&self) -> Option<usize> {
        (!self.publication_required).then(|| {
            self.files
                .iter()
                .filter(|g| g.missing_path.is_some())
                .count()
        })
    }
    /// Visible absence only. A writer must still execute every wire page to
    /// settle missing-row parent durability before retiring this responsibility.
    pub fn is_complete(&self) -> bool {
        self.pending_count() == Some(0)
    }
    pub fn page_count(&self) -> usize {
        self.cleanup.page_ranges.len()
    }
    pub fn content_references(&self) -> impl Iterator<Item = &ContentRefV1> {
        std::iter::once(&self.plan_reference).chain(self.cleanup.observation.references())
    }
}

/// Progress of this invocation over the committed cleanup wire pages. It is not a new receipt or
/// durable cursor. Callers retain the original E receipt on every failure.
pub struct CurrentRetirementCleanupOutcomeV1 {
    pub plan_reference: ContentRefV1,
    pub decision_sequence: u64,
    pub decision_digest: Sha256Digest,
    pub total_pages: usize,
    pub completed_pages: usize,
    pub total_rows: usize,
    pub already_missing: usize,
    pub unlinked_visible: usize,
    /// Rows whose absence was confirmed after a successful parent sync in
    /// this call, including rows already absent when the page was observed.
    pub durable_done: usize,
    /// Initially present rows minus this invocation's confirmed unlinks.
    /// On error, external reappearance may make this observation stale; use
    /// is_complete and the error, then reacquire on the next request.
    pub remaining_present: usize,
    /// Failures after entering the row loop retain all confirmed progress.
    pub error: Option<StoreError>,
}
impl CurrentRetirementCleanupOutcomeV1 {
    pub fn is_complete(&self) -> bool {
        self.error.is_none()
            && self.completed_pages == self.total_pages
            && self.durable_done == self.total_rows
    }
}

struct CurrentRetirementInventoryMemberV1 {
    role: CurrentRetirementFileRoleV1,
    raw_digest: Sha256Digest,
    stamp: AuthorityFileStampV1,
    history_required: bool,
    bytes_checked: bool,
}

#[derive(Clone)]
struct CurrentRetirementPendingBaseV1 {
    coordinate: BaseCoordinate,
    stamp: AuthorityFileStampV1,
}

/// Finite, same-cut source inventory. It is not a cleanup plan or permission to
/// delete. Unproved controls remain visible instead of becoming candidates.
pub struct CurrentRetirementInventoryV1 {
    store_id: u64,
    cut: CurrentCutV2,
    profile: CurrentProfile,
    history_before: SegmentCut,
    history_start: SegmentPosition,
    source_active_ordinal: u64,
    rotation_required: bool,
    directories: Vec<CurrentDirectoryInspectionV2>,
    files: BTreeMap<String, CurrentRetirementInventoryMemberV1>,
    content_ancestors: BTreeMap<String, AuthorityFileStampV1>,
    artifact_guards: BTreeMap<String, CurrentPathGuardV2>,
    pending_bases: BTreeMap<Sha256Digest, Vec<CurrentRetirementPendingBaseV1>>,
    unproved: BTreeSet<String>,
    segment_reads: SegmentReadSetV1,
}

pub struct CurrentRetirementInventoryFileV1<'a> {
    pub role: CurrentRetirementFileRoleV1,
    pub path: &'a str,
    pub raw_digest: &'a Sha256Digest,
    pub byte_length: u64,
    pub history_required: bool,
    pub bytes_checked: bool,
}

impl CurrentRetirementInventoryV1 {
    pub fn files(&self) -> impl Iterator<Item = CurrentRetirementInventoryFileV1<'_>> {
        self.files
            .iter()
            .map(|(path, file)| CurrentRetirementInventoryFileV1 {
                role: file.role,
                path,
                raw_digest: &file.raw_digest,
                byte_length: file.stamp.length,
                history_required: file.history_required,
                bytes_checked: file.bytes_checked,
            })
    }
    pub fn unproved_paths(&self) -> impl Iterator<Item = &str> {
        self.unproved.iter().map(String::as_str)
    }
    pub fn pending_base_paths(&self) -> impl Iterator<Item = &str> {
        self.pending_bases
            .values()
            .flatten()
            .map(|base| base.coordinate.path.as_str())
    }
    pub fn history_before(&self) -> &SegmentCut {
        &self.history_before
    }
    pub fn history_start(&self) -> &SegmentPosition {
        &self.history_start
    }
    pub fn source_active_ordinal(&self) -> u64 {
        self.source_active_ordinal
    }
    pub fn rotation_required(&self) -> bool {
        self.rotation_required
    }
    /// Existing current-control and segment destinations. Different devices
    /// or absent observations remain unknown, not a whole-operation guarantee.
    pub fn filesystem_device(&self) -> Option<u64> {
        let mut sources = self
            .directories
            .iter()
            .flat_map(|directory| &directory.guard.sources);
        let device = sources.next()?.device_id;
        sources
            .all(|source| source.device_id == device)
            .then_some(device)
    }
}

/// Borrowed physical facts; closure storage owns each observation only once.
pub struct CurrentRetirementFileV1<'a> {
    role: CurrentRetirementFileRoleV1,
    path: &'a str,
    raw_digest: &'a Sha256Digest,
    byte_length: u64,
}

impl CurrentRetirementFileV1<'_> {
    pub fn role(&self) -> CurrentRetirementFileRoleV1 {
        self.role
    }
    pub fn path(&self) -> &str {
        self.path
    }
    pub fn raw_digest(&self) -> &Sha256Digest {
        self.raw_digest
    }
    pub fn byte_length(&self) -> u64 {
        self.byte_length
    }
}

/// Physical closure of owner-selected inputs at one cut. This does not prove
/// semantic retention completeness or make any file eligible for deletion.
pub struct CurrentRetirementClosureV1 {
    store_id: u64,
    cut: CurrentCutV2,
    profile: CurrentProfile,
    contents: BTreeMap<Sha256Digest, EventBodyContentObservationV1>,
    artifacts: Vec<CurrentArtifactInspectionV2>,
    bases: Vec<CurrentRetirementBaseProtectionV1>,
    events: Vec<CurrentResolvedEventObservationV1>,
    path_observations: Vec<CurrentPathGuardV2>,
}

impl CurrentRetirementClosureV1 {
    pub fn files(&self) -> impl Iterator<Item = CurrentRetirementFileV1<'_>> {
        self.contents
            .values()
            .flat_map(|content| content.chunks.iter())
            .map(|chunk| CurrentRetirementFileV1 {
                role: CurrentRetirementFileRoleV1::ContentChunk,
                path: chunk.path.as_str(),
                raw_digest: &chunk.raw_digest,
                byte_length: chunk.byte_length,
            })
            .chain(self.artifacts.iter().map(|artifact| {
                CurrentRetirementFileV1 {
                    role: CurrentRetirementFileRoleV1::Artifact,
                    path: &artifact.reference.path,
                    raw_digest: &artifact.reference.raw_digest,
                    byte_length: artifact
                        .guard
                        .sources
                        .last()
                        .expect("required artifact retains its target stamp")
                        .length,
                }
            }))
            .chain(
                self.bases
                    .iter()
                    .flat_map(CurrentRetirementBaseProtectionV1::files),
            )
    }
    pub fn content_references(&self) -> impl Iterator<Item = &ContentRefV1> {
        self.contents
            .values()
            .map(|content| &content.reference)
            .chain(self.bases.iter().flat_map(|base| base.references.iter()))
    }
}

#[derive(Debug)]
struct ResolvedCurrentEventInner {
    store_id: u64,
    cut: CurrentCutV2,
    profile: CurrentProfile,
    event: StoredEvent,
    payload: CurrentEventPayload,
    source: ContentSourceV1,
    range: Option<SegmentRange>,
    wire_sources: Option<CurrentEventWireSourcesV1>,
}
#[derive(Clone, Debug)]
enum CurrentEventWireSourcesV1 {
    Complete(Arc<SegmentReadSetV1>),
    History(Arc<SegmentHistoryReadSetV1>),
    Retained {
        catalog: Arc<crate::retention::RetainedCatalogObservationV1>,
        segment: Option<Arc<SegmentReadSetV1>>,
    },
    RetainedPage {
        catalog: Arc<crate::retention::RetainedCatalogObservationV1>,
        originals: Arc<crate::retention::RetainedCatalogObservationV1>,
    },
}
impl ResolvedCurrentEventV1 {
    pub fn event(&self) -> &StoredEvent {
        &self.0.event
    }
    pub fn payload(&self) -> &CurrentEventPayload {
        &self.0.payload
    }
    pub fn event_range(&self) -> Option<&SegmentRange> {
        self.0.range.as_ref()
    }
}

/// A durable event is retained even when its derived locator update fails.
pub struct CurrentAppendOutcomeV2 {
    event: ResolvedCurrentEventV1,
    is_new: bool,
    locator_update: Result<(), StoreError>,
    post_current: Option<CurrentAcquisitionV2>,
}

impl CurrentAppendOutcomeV2 {
    pub fn event(&self) -> &StoredEvent {
        self.event.event()
    }
    pub fn resolved_event(&self) -> &ResolvedCurrentEventV1 {
        &self.event
    }
    pub fn event_range(&self) -> Option<&SegmentRange> {
        self.event.event_range()
    }
    pub fn receipt(&self) -> EventReceipt {
        EventReceipt::from(self.event.event())
    }
    pub fn is_new(&self) -> bool {
        self.is_new
    }
    /// Transfer the physical source already acquired for locator publication.
    /// Its guards must still pass when the caller consumes it. Absence never
    /// retracts the actual event or turns a locator failure into success.
    pub fn take_post_current(&mut self) -> Option<CurrentAcquisitionV2> {
        self.post_current.take()
    }
    pub fn into_parts(self) -> (ResolvedCurrentEventV1, bool, Result<(), StoreError>) {
        (self.event, self.is_new, self.locator_update)
    }
}

impl CurrentAcquisitionV2 {
    pub fn active_segment_ordinal(&self) -> u64 {
        self.segment_source.head.active.ordinal
    }
    pub fn active_segment_byte_length(&self) -> u64 {
        self.segment_source.active_stamp.length
    }
    pub fn head_event_range(&self) -> SegmentRange {
        self.head.range.physical()
    }
    pub fn resume_position(&self) -> SegmentPosition {
        self.base.as_ref().map_or(
            SegmentPosition {
                ordinal: 0,
                byte_boundary: 0,
            },
            |base| base.coordinate.resume_at.physical(),
        )
    }
    fn end_position(&self) -> SegmentPosition {
        SegmentPosition {
            ordinal: self.active_segment_ordinal(),
            byte_boundary: self.active_segment_byte_length(),
        }
    }

    pub fn profile(&self) -> &CurrentProfile {
        &self.profile
    }
    pub fn cut(&self) -> &CurrentCutV2 {
        &self.cut
    }
    pub fn owner_states(&self) -> &[OwnerState] {
        self.base.as_ref().map_or(&[], |base| &base.owners)
    }
    pub fn base_event(&self) -> Option<&StoredEvent> {
        self.base.as_ref().map(|base| &base.event)
    }
    pub fn base_payload(&self) -> Option<&CurrentEventPayload> {
        self.base.as_ref().map(|base| &base.payload)
    }
    pub fn retirement_membership_v1(&self) -> Option<&CurrentRetirementMembershipV1> {
        self.base.as_ref().and_then(|base| base.retirement.as_ref())
    }
    pub fn tail(&self) -> &[StoredEvent] {
        &self.tail
    }
    pub fn checked_tail(&self) -> impl Iterator<Item = (&StoredEvent, &CurrentEventPayload)> {
        self.tail.iter().zip(self.tail_payloads.iter())
    }
    /// Same immutable observation, not a substitute for a current source check.
    pub fn shares_observation_with(&self, other: &Self) -> bool {
        self.store_id == other.store_id
            && self.profile == other.profile
            && self.cut == other.cut
            && Arc::ptr_eq(&self.tail, &other.tail)
            && match (&self.base, &other.base) {
                (None, None) => true,
                (Some(left), Some(right)) => Arc::ptr_eq(left, right),
                _ => false,
            }
    }
    pub fn roots(&self) -> &[OwnerRoot] {
        &self.roots
    }
    pub fn partial_tail(&self) -> Option<&CurrentPartialTailV2> {
        self.partial.as_ref()
    }
    pub fn artifact_entries(&self) -> usize {
        self.artifact_entries
    }
    /// Physical root presence only; no owner settlement or artifact traversal.
    pub fn additional_artifact_roots(&self) -> impl Iterator<Item = &str> {
        self.artifact_roots
            .iter()
            .filter(|fact| fact.stamp.is_some() && fact.relative_path != ".keelume/artifacts")
            .map(|fact| fact.relative_path.as_str())
    }
    pub fn used_previous_base(&self) -> bool {
        self.used_previous
    }

    /// E has been observed and B restored, but the durable pointer still names
    /// its predecessor. A writer must finish publication before another append.
    pub fn retirement_publication_required(&self) -> bool {
        self.base.as_ref().is_some_and(|base| {
            is_retirement_coordinate(&base.coordinate)
                && self
                    .pointer
                    .as_ref()
                    .is_none_or(|pointer| pointer.current != base.coordinate)
        })
    }

    /// Call before constructing a full snapshot, not after eagerly building one.
    /// Crossing a threshold never invalidates an already durable event.
    pub fn rollover_due(&self) -> bool {
        self.head.sequence != 0
            && self.base.as_ref().is_none_or(|base| {
                self.head
                    .sequence
                    .saturating_sub(base.coordinate.anchor.sequence)
                    >= EVENT_LIMIT
                    || self
                        .head
                        .byte_boundary
                        .saturating_sub(base.coordinate.anchor.byte_boundary)
                        .saturating_add(self.tail_body_bytes)
                        >= BYTE_LIMIT
            })
    }
}

pub struct CurrentGitFileV2 {
    store_id: u64,
    stamp: AuthorityFileStampV1,
    bytes: Vec<u8>,
    segment_sources: Option<Arc<SegmentReadSetV1>>,
}

#[derive(Clone)]
pub struct CurrentGitFileSourceV1 {
    store_id: u64,
    stamp: AuthorityFileStampV1,
    segment_sources: Option<Arc<SegmentReadSetV1>>,
}
pub struct CurrentGitSegmentBatchV1 {
    store_id: u64,
    cut: CurrentCutV2,
    profile: CurrentProfile,
    set: Arc<SegmentReadSetV1>,
    files: BTreeMap<String, AuthorityFileStampV1>,
    ancestors: BTreeMap<String, AuthorityFileStampV1>,
    bodies: BTreeMap<Sha256Digest, EventBodyContentObservationV1>,
}
impl CurrentGitFileV2 {
    pub fn into_source(self) -> CurrentGitFileSourceV1 {
        CurrentGitFileSourceV1 {
            store_id: self.store_id,
            stamp: self.stamp,
            segment_sources: self.segment_sources,
        }
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// A raw chunk reached through a complete, whole-digest-checked base closure.
/// This fact alone is not independent content or event authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CurrentGitChunkV3 {
    path: keelume_model::RepoRelativePath,
    raw_digest: Sha256Digest,
    byte_length: u64,
}
impl CurrentGitChunkV3 {
    pub fn path(&self) -> &keelume_model::RepoRelativePath {
        &self.path
    }
    pub fn raw_digest(&self) -> &Sha256Digest {
        &self.raw_digest
    }
    pub fn byte_length(&self) -> u64 {
        self.byte_length
    }
}

/// Store-sealed live content closure. Git callers must separately match every
/// required chunk against each Git stage; live validity is not clone closure.
pub struct CurrentGitBaseClosureV3 {
    store_id: u64,
    cut: CurrentCutV2,
    profile: CurrentProfile,
    content: keelume_model::CanonicalSegmentedContentV1,
    owners: Vec<OwnerState>,
    dependencies: Vec<ArtifactRef>,
    chunks: Vec<CurrentGitChunkV3>,
    sources: Vec<ContentSourceV1>,
}
impl CurrentGitBaseClosureV3 {
    pub fn content(&self) -> &keelume_model::CanonicalSegmentedContentV1 {
        &self.content
    }
    pub fn owners(&self) -> &[OwnerState] {
        &self.owners
    }
    pub fn dependencies(&self) -> &[ArtifactRef] {
        &self.dependencies
    }
    pub fn chunks(&self) -> &[CurrentGitChunkV3] {
        &self.chunks
    }
}

/// Physical content closure of one actual retained ledger prefix. Each body
/// has passed its whole-content digest; owner history semantics are separate.
pub struct CurrentGitEventContentClosureV1 {
    store_id: u64,
    cut: CurrentCutV2,
    profile: CurrentProfile,
    prefix: keelume_model::CanonicalSegmentPrefixV1,
    wire_source: CurrentGitFileSourceV1,
    chunks: Vec<CurrentGitChunkV3>,
    sources: Vec<ContentSourceV1>,
}
impl CurrentGitEventContentClosureV1 {
    pub fn prefix(&self) -> &keelume_model::CanonicalSegmentPrefixV1 {
        &self.prefix
    }
    pub fn chunks(&self) -> &[CurrentGitChunkV3] {
        &self.chunks
    }
}

#[derive(Clone)]
struct EventBodyContentObservationV1 {
    reference: ContentRefV1,
    source: ContentSourceV1,
    chunks: Vec<CurrentGitChunkV3>,
}

impl Store {
    /// Create physical authority, then qualify the mandatory current provider.
    /// Owner semantic qualification remains the caller's responsibility.
    pub fn initialize_current_v2(
        root: StoreRoot,
        initial: ArtifactDraft,
        profile: &CurrentProfile,
    ) -> Result<(Self, WriterLease, CurrentAcquisitionV2), StoreError> {
        profile.validate().map_err(recovery)?;
        let (store, lease) =
            Self::initialize_root_with_layout(root, initial, Box::<StdFileOps>::default(), true)?;
        let source = store.acquire_current_v2(profile)?;
        Ok((store, lease, source))
    }

    /// Inspect only the exact immutable target predicted by the owner.
    /// An existing target must match the complete reference; corruption,
    /// mismatched originals and I/O errors are never interpreted as absence.
    /// Recheck the returned observation before relying on preflight under the
    /// writer. This does not acquire a writer, publish, sync or scan siblings.
    pub fn inspect_current_artifact_v2(
        &self,
        acquired: &CurrentAcquisitionV2,
        reference: &ArtifactRef,
    ) -> Result<CurrentArtifactInspectionV2, StoreError> {
        self.inspect_current_artifacts_v2(acquired, std::slice::from_ref(reference))?
            .pop()
            .expect("one reference produces one observation slot")
    }

    /// Preserve item order and errors inside a shared complete source bracket.
    pub fn inspect_current_artifacts_v2(
        &self,
        acquired: &CurrentAcquisitionV2,
        references: &[ArtifactRef],
    ) -> Result<Vec<Result<CurrentArtifactInspectionV2, StoreError>>, StoreError> {
        self.check_current_v2(acquired)?;
        let observations = references
            .iter()
            .map(|reference| self.inspect_current_artifact_inner_v2(acquired, reference))
            .collect();
        self.check_current_v2(acquired)?;
        Ok(observations)
    }

    fn inspect_current_artifact_inner_v2(
        &self,
        acquired: &CurrentAcquisitionV2,
        reference: &ArtifactRef,
    ) -> Result<CurrentArtifactInspectionV2, StoreError> {
        self.validate_generation(&reference.protocol, &reference.generation_id)?;
        let retained = acquired
            .base
            .as_ref()
            .and_then(|base| base.artifacts.get(&reference.path));
        let (guard, artifact) = if let Some(retained) = retained {
            if retained.artifact.reference != *reference {
                return Err(StoreError::at_path(
                    StoreErrorCode::MissingOrCorruptArtifact,
                    self.path_from_relative(&reference.path)?,
                    "artifact reference digests do not match immutable bytes",
                ));
            }
            (
                CurrentPathGuardV2 {
                    store_id: self.store_id,
                    cut: acquired.cut.clone(),
                    profile: acquired.profile.clone(),
                    relative_path: reference.path.clone(),
                    sources: retained.sources.clone(),
                    missing_path: None,
                },
                Some(Arc::clone(&retained.artifact)),
            )
        } else {
            let guard =
                self.observe_current_path_v2(acquired, &reference.path, AuthorityFileKindV1::File)?;
            let artifact = if guard.missing_path.is_none() {
                Some(Arc::new(self.read_artifact(reference)?))
            } else {
                None
            };
            (guard, artifact)
        };
        let observation = CurrentArtifactInspectionV2 {
            guard,
            reference: reference.clone(),
            artifact,
        };
        self.check_current_path_guard_v2(acquired, &observation.guard)?;
        if let Some(retained) = retained {
            record_current_work(CurrentWork::ArtifactReuse(
                retained
                    .sources
                    .last()
                    .expect("retained artifact has target stamp")
                    .length,
            ));
        }
        Ok(observation)
    }

    pub fn check_current_artifact_v2(
        &self,
        acquired: &CurrentAcquisitionV2,
        observation: &CurrentArtifactInspectionV2,
    ) -> Result<(), StoreError> {
        self.check_current_path_v2(acquired, &observation.guard)
    }

    /// Read only the requested path, using the existing strict artifact codec
    /// and generation check. No digest guess or namespace traversal is needed.
    pub fn inspect_current_artifact_path_v2(
        &self,
        acquired: &CurrentAcquisitionV2,
        relative_path: &str,
    ) -> Result<CurrentArtifactPathInspectionV2, StoreError> {
        self.inspect_current_artifact_paths_v2(acquired, &[relative_path.to_owned()])?
            .pop()
            .expect("one path produces one observation slot")
    }

    pub fn inspect_current_artifact_paths_v2(
        &self,
        acquired: &CurrentAcquisitionV2,
        paths: &[String],
    ) -> Result<Vec<Result<CurrentArtifactPathInspectionV2, StoreError>>, StoreError> {
        self.check_current_v2(acquired)?;
        let observations = paths
            .iter()
            .map(|path| self.inspect_current_artifact_path_inner_v2(acquired, path))
            .collect();
        self.check_current_v2(acquired)?;
        Ok(observations)
    }

    fn inspect_current_artifact_path_inner_v2(
        &self,
        acquired: &CurrentAcquisitionV2,
        relative_path: &str,
    ) -> Result<CurrentArtifactPathInspectionV2, StoreError> {
        let guard =
            self.observe_current_path_v2(acquired, relative_path, AuthorityFileKindV1::File)?;
        let artifact = if guard.missing_path.is_none() {
            Some(Arc::new(self.read_artifact_at(relative_path)?))
        } else {
            None
        };
        let observation = CurrentArtifactPathInspectionV2 { guard, artifact };
        self.check_current_path_guard_v2(acquired, &observation.guard)?;
        Ok(observation)
    }

    pub fn check_current_artifact_path_v2(
        &self,
        acquired: &CurrentAcquisitionV2,
        observation: &CurrentArtifactPathInspectionV2,
    ) -> Result<(), StoreError> {
        self.check_current_path_v2(acquired, &observation.guard)
    }

    /// Observe direct entries without opening their contents or descendants.
    /// Every returned entry keeps its own source stamp, in addition to the
    /// directory and ancestry guards. Symlinks and special files are errors.
    pub fn inspect_current_directory_v2(
        &self,
        acquired: &CurrentAcquisitionV2,
        relative_path: &str,
    ) -> Result<CurrentDirectoryInspectionV2, StoreError> {
        self.inspect_current_directories_v2(acquired, &[relative_path.to_owned()])?
            .pop()
            .expect("one path produces one observation slot")
    }

    pub fn inspect_current_directories_v2(
        &self,
        acquired: &CurrentAcquisitionV2,
        paths: &[String],
    ) -> Result<Vec<Result<CurrentDirectoryInspectionV2, StoreError>>, StoreError> {
        self.check_current_v2(acquired)?;
        let observations = paths
            .iter()
            .map(|path| self.inspect_current_directory_inner_v2(acquired, path))
            .collect();
        self.check_current_v2(acquired)?;
        Ok(observations)
    }

    fn inspect_current_directory_inner_v2(
        &self,
        acquired: &CurrentAcquisitionV2,
        relative_path: &str,
    ) -> Result<CurrentDirectoryInspectionV2, StoreError> {
        let mut guard =
            self.observe_current_path_v2(acquired, relative_path, AuthorityFileKindV1::Directory)?;
        let entries = if guard.missing_path.is_some() {
            None
        } else {
            let path = self.path_from_relative(relative_path)?;
            let mut entries = Vec::new();
            for entry in observed_read_dir(&path).map_err(|error| StoreError::io(&path, error))? {
                let name = entry
                    .file_name()
                    .into_string()
                    .map_err(|_| recovery("non-UTF8 directory observation entry"))?;
                let stamp = self.current_stamp(&entry.path())?;
                let kind = match stamp.file_kind {
                    AuthorityFileKindV1::File => CurrentDirectoryEntryKindV2::File,
                    AuthorityFileKindV1::Directory => CurrentDirectoryEntryKindV2::Directory,
                };
                guard.sources.push(stamp);
                entries.push(CurrentDirectoryEntryV2 { name, kind });
            }
            entries.sort_by(|left, right| left.name.cmp(&right.name));
            Some(entries)
        };
        let observation = CurrentDirectoryInspectionV2 { guard, entries };
        self.check_current_path_guard_v2(acquired, &observation.guard)?;
        Ok(observation)
    }

    pub fn check_current_directory_v2(
        &self,
        acquired: &CurrentAcquisitionV2,
        observation: &CurrentDirectoryInspectionV2,
    ) -> Result<(), StoreError> {
        self.check_current_path_v2(acquired, &observation.guard)
    }

    /// Check every retained observation inside one common source bracket.
    /// Each observation retains its own Store/cut/profile, ancestry, target,
    /// direct-entry and absence checks; none is deduplicated or cached.
    pub fn check_current_observations_v2<'a>(
        &self,
        acquired: &CurrentAcquisitionV2,
        directories: impl IntoIterator<Item = &'a CurrentDirectoryInspectionV2>,
        artifact_paths: impl IntoIterator<Item = &'a CurrentArtifactPathInspectionV2>,
        artifacts: impl IntoIterator<Item = &'a CurrentArtifactInspectionV2>,
    ) -> Result<(), StoreError> {
        self.check_current_v2(acquired)?;
        for observation in directories {
            self.check_current_path_guard_v2(acquired, &observation.guard)?;
        }
        for observation in artifact_paths {
            self.check_current_path_guard_v2(acquired, &observation.guard)?;
        }
        for observation in artifacts {
            self.check_current_path_guard_v2(acquired, &observation.guard)?;
        }
        self.check_current_v2(acquired)
    }

    fn observe_current_path_v2(
        &self,
        acquired: &CurrentAcquisitionV2,
        relative_path: &str,
        target_kind: AuthorityFileKindV1,
    ) -> Result<CurrentPathGuardV2, StoreError> {
        let (sources, missing_path) =
            self.observe_current_path_sources_v2(relative_path, target_kind)?;
        Ok(CurrentPathGuardV2 {
            store_id: self.store_id,
            cut: acquired.cut.clone(),
            profile: acquired.profile.clone(),
            relative_path: relative_path.to_owned(),
            sources,
            missing_path,
        })
    }

    fn observe_current_path_sources_v2(
        &self,
        relative_path: &str,
        target_kind: AuthorityFileKindV1,
    ) -> Result<(Vec<AuthorityFileStampV1>, Option<String>), StoreError> {
        let target = self.path_from_relative(relative_path)?;
        let mut path = self.root.as_path().to_owned();
        let mut sources = Vec::new();
        let mut missing_path = None;
        for component in relative_path.split('/') {
            path.push(component);
            match observed_metadata(&path) {
                Ok(_) => {
                    let stamp = self.current_stamp(&path)?;
                    let expected_kind = if path == target {
                        target_kind
                    } else {
                        AuthorityFileKindV1::Directory
                    };
                    if stamp.file_kind != expected_kind {
                        return Err(recovery(
                            "observed target or ancestor has the wrong file/directory type",
                        ));
                    }
                    sources.push(stamp);
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    missing_path = Some(
                        path.strip_prefix(self.root.as_path())
                            .map_err(recovery)?
                            .to_str()
                            .ok_or_else(|| recovery("non-UTF8 observation path"))?
                            .to_owned(),
                    );
                    break;
                }
                Err(error) => return Err(StoreError::io(&path, error)),
            }
        }
        Ok((sources, missing_path))
    }

    fn check_current_path_v2(
        &self,
        acquired: &CurrentAcquisitionV2,
        observation: &CurrentPathGuardV2,
    ) -> Result<(), StoreError> {
        self.check_current_v2(acquired)?;
        self.check_current_path_guard_v2(acquired, observation)?;
        self.check_current_v2(acquired)
    }

    // Every caller brackets this body with common source checks. Keeping the
    // path checks here gives single and batched inspections the same rules.
    fn check_current_path_guard_v2(
        &self,
        acquired: &CurrentAcquisitionV2,
        observation: &CurrentPathGuardV2,
    ) -> Result<(), StoreError> {
        if observation.store_id != self.store_id
            || observation.cut != acquired.cut
            || observation.profile != acquired.profile
        {
            return Err(changed(
                "path observation belongs to another Store/cut/profile",
            ));
        }
        // Only an existing file uses the root-ancestor identity rule. Directory
        // entries can follow their target stamp, so the last entry's kind alone
        // must never turn a namespace observation into a file observation.
        let existing_file = observation.missing_path.is_none()
            && observation.sources.last().is_some_and(|target| {
                target.relative_path == observation.relative_path
                    && target.file_kind == AuthorityFileKindV1::File
            });
        // A namespace or missing target keeps every complete ancestry stamp,
        // including the nearest existing parent of an absent target.
        for expected in &observation.sources {
            let actual = self.current_stamp(&self.root.as_path().join(&expected.relative_path))?;
            let matches = if existing_file {
                Self::current_existing_file_source_matches_v1(expected, &actual)
            } else {
                actual == *expected
            };
            if !matches {
                return Err(changed("observed target, ancestor or direct entry changed"));
            }
        }
        if let Some(relative) = &observation.missing_path {
            let path = self.root.as_path().join(relative);
            match observed_metadata(&path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(StoreError::io(path, error)),
                Ok(_) => return Err(changed("previously absent observed path appeared")),
            }
        }
        Ok(())
    }

    /// A source bracket only. Stage-local decoders establish their own H-floor
    /// closure; opening this bracket never traverses retired genesis seals.
    pub fn begin_current_git_source_batch_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
    ) -> Result<CurrentGitSegmentBatchV1, StoreError> {
        self.check_current_v2(acquired)?;
        Ok(CurrentGitSegmentBatchV1 {
            store_id: self.store_id,
            cut: acquired.cut.clone(),
            profile: acquired.profile.clone(),
            set: Arc::new(SegmentReadSetV1::default()),
            files: BTreeMap::new(),
            ancestors: BTreeMap::new(),
            bodies: BTreeMap::new(),
        })
    }

    fn observe_current_git_source_file_in_batch_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        batch: &mut CurrentGitSegmentBatchV1,
        path: &keelume_model::RepoRelativePath,
    ) -> Result<AuthorityFileStampV1, StoreError> {
        self.check_current_git_batch_binding_v1(acquired, batch)?;
        let (sources, missing) =
            self.observe_current_path_sources_v2(path.as_str(), AuthorityFileKindV1::File)?;
        if missing.is_some() {
            return Err(changed("Git canonical source is absent"));
        }
        let stamp = sources
            .last()
            .cloned()
            .ok_or_else(|| recovery("Git canonical source has no file identity"))?;
        for source in sources {
            if source.file_kind == AuthorityFileKindV1::Directory {
                if let Some(prior) = batch.ancestors.get(&source.relative_path) {
                    if prior.device_id != source.device_id
                        || prior.inode != source.inode
                        || prior.file_kind != source.file_kind
                    {
                        return Err(changed("Git canonical ancestor changed within batch"));
                    }
                } else {
                    batch.ancestors.insert(source.relative_path.clone(), source);
                }
            }
        }
        if let Some(prior) = batch.files.get(&stamp.relative_path) {
            if prior != &stamp {
                return Err(changed("Git canonical source changed within batch"));
            }
        } else {
            batch
                .files
                .insert(stamp.relative_path.clone(), stamp.clone());
        }
        Ok(stamp)
    }

    /// Raw physical bytes with final source guards, including segment files.
    /// This read alone proves no segment membership or semantic stage closure.
    pub fn read_current_git_source_file_in_batch_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        batch: &mut CurrentGitSegmentBatchV1,
        path: &keelume_model::RepoRelativePath,
    ) -> Result<CurrentGitFileV2, StoreError> {
        let stamp = self.observe_current_git_source_file_in_batch_v1(acquired, batch, path)?;
        let mut file = self.read_current_git_file_bytes_v1(path)?;
        if file.stamp != stamp {
            return Err(changed("Git canonical source changed while read"));
        }
        file.segment_sources = Some(Arc::clone(&batch.set));
        Ok(file)
    }

    pub fn begin_current_git_segment_batch_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
    ) -> Result<CurrentGitSegmentBatchV1, StoreError> {
        let mut batch = self.begin_current_git_source_batch_v1(acquired)?;
        self.segment_start_v1(&acquired.segment_source, 0, Arc::make_mut(&mut batch.set))?;
        self.check_segment_read_set_v1(&batch.set)?;
        Ok(batch)
    }
    fn check_current_git_batch_binding_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        batch: &CurrentGitSegmentBatchV1,
    ) -> Result<(), StoreError> {
        if batch.store_id != self.store_id
            || batch.cut != acquired.cut
            || batch.profile != acquired.profile
        {
            return Err(changed("Git segment batch belongs to another cut"));
        }
        Ok(())
    }
    fn check_current_git_batch_file_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        batch: &CurrentGitSegmentBatchV1,
        file: &CurrentGitFileV2,
    ) -> Result<(), StoreError> {
        self.check_current_git_batch_binding_v1(acquired, batch)?;
        if file.store_id != self.store_id
            || file
                .segment_sources
                .as_ref()
                .is_none_or(|set| !Arc::ptr_eq(set, &batch.set))
            || batch.files.get(&file.stamp.relative_path) != Some(&file.stamp)
        {
            return Err(changed(
                "Git segment file does not belong to this physical batch",
            ));
        }
        Ok(())
    }
    /// Completes the entire ephemeral batch. No intermediate observation grants
    /// source_revalidated; callers must finish after all same-stage consumption.
    pub fn finish_current_git_segment_batch_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        batch: &CurrentGitSegmentBatchV1,
    ) -> Result<(), StoreError> {
        self.check_current_git_batch_binding_v1(acquired, batch)?;
        for expected in batch.ancestors.values() {
            let actual = self.current_stamp(&self.root.as_path().join(&expected.relative_path))?;
            if actual.device_id != expected.device_id
                || actual.inode != expected.inode
                || actual.file_kind != expected.file_kind
            {
                return Err(changed(
                    "Git canonical ancestor changed before batch finish",
                ));
            }
        }
        let mut unique = batch.set.stamps.clone();
        for (path, stamp) in &batch.files {
            if let Some(prior) = unique.insert(path.clone(), stamp.clone())
                && prior != *stamp
            {
                return Err(changed("Git file changed within batch"));
            }
        }
        for stamp in unique.values() {
            if self.current_stamp(&self.root.as_path().join(&stamp.relative_path))? != *stamp {
                return Err(changed("Git canonical source changed before batch finish"));
            }
        }
        self.check_content_sources_v1(batch.bodies.values().map(|body| &body.source))?;
        self.check_current_v2(acquired)
    }
    pub fn read_current_git_segment_file_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        batch: &mut CurrentGitSegmentBatchV1,
        path: &keelume_model::RepoRelativePath,
    ) -> Result<CurrentGitFileV2, StoreError> {
        self.check_current_git_batch_binding_v1(acquired, batch)?;
        let relative = path.as_str();
        if relative != ".keelume/segments-v1/head.json" {
            let ordinal = segments::parse_data_path(relative)
                .or_else(|| segments::parse_seal_path(relative))
                .ok_or_else(|| recovery("Git segment path is outside exact layout"))?;
            if ordinal > acquired.active_segment_ordinal()
                || (ordinal < acquired.active_segment_ordinal()
                    && !batch.set.seals.contains_key(&ordinal))
            {
                return Err(recovery("Git segment path is outside retained chain"));
            }
        }
        let mut file = self.read_current_git_file_bytes_v1(path)?;
        file.segment_sources = Some(Arc::clone(&batch.set));
        if let Some(prior) = batch
            .files
            .insert(file.stamp.relative_path.clone(), file.stamp.clone())
            && prior != file.stamp
        {
            return Err(changed("Git segment file changed within batch"));
        }
        Ok(file)
    }
    /// Read within the existing operation's source bracket. First observations
    /// are retained until finish; a later same-path read cannot replace them.
    pub fn read_current_git_file_in_batch_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        batch: &mut CurrentGitSegmentBatchV1,
        path: &keelume_model::RepoRelativePath,
    ) -> Result<CurrentGitFileV2, StoreError> {
        if path.as_str().starts_with(".keelume/segments-v1/") {
            return self.read_current_git_segment_file_v1(acquired, batch, path);
        }
        self.check_current_git_batch_binding_v1(acquired, batch)?;
        let file = self.read_current_git_file_bytes_v1(path)?;
        if let Some(prior) = batch.files.get(&file.stamp.relative_path) {
            if prior != &file.stamp {
                return Err(changed("Git canonical file changed within batch"));
            }
        } else {
            batch
                .files
                .insert(file.stamp.relative_path.clone(), file.stamp.clone());
        }
        Ok(file)
    }

    pub fn read_current_git_file_v2(
        &self,
        acquired: &CurrentAcquisitionV2,
        path: &keelume_model::RepoRelativePath,
    ) -> Result<CurrentGitFileV2, StoreError> {
        if path.as_str().starts_with(".keelume/segments-v1/") {
            let mut batch = self.begin_current_git_segment_batch_v1(acquired)?;
            let file = self.read_current_git_segment_file_v1(acquired, &mut batch, path)?;
            self.finish_current_git_segment_batch_v1(acquired, &batch)?;
            Ok(file)
        } else {
            self.read_current_git_file_inner_v2(acquired, path)
        }
    }
    fn read_current_git_file_inner_v2(
        &self,
        acquired: &CurrentAcquisitionV2,
        path: &keelume_model::RepoRelativePath,
    ) -> Result<CurrentGitFileV2, StoreError> {
        self.check_current_v2(acquired)?;
        let file = self.read_current_git_file_bytes_v1(path)?;
        self.check_current_git_file_v2(acquired, &file)?;
        Ok(file)
    }
    fn read_current_git_file_bytes_v1(
        &self,
        path: &keelume_model::RepoRelativePath,
    ) -> Result<CurrentGitFileV2, StoreError> {
        let full = self.root.as_path().join(path.as_str());
        let stamp = self.current_stamp(&full)?;
        if stamp.file_kind != AuthorityFileKindV1::File {
            return Err(recovery("Git canonical member is not a regular file"));
        }
        let limit = if segments::parse_data_path(path.as_str()).is_some() {
            Some(keelume_model::canonical::CANONICAL_SEGMENT_MAX_BYTES)
        } else if path.as_str().starts_with(&format!(".keelume/{CURRENT}/"))
            || path.as_str().starts_with(".keelume/segments-v1/")
        {
            Some(CANONICAL_CONTROL_MAX_BYTES)
        } else {
            None
        };
        let bytes = if let Some(limit) = limit {
            if stamp.length > limit {
                return Err(recovery("Git canonical member exceeds format bound"));
            }
            let read = self
                .ops
                .read_bounded_exact(&self.io_scope, &full, stamp.length)?;
            if read.stamp != stamp {
                return Err(changed("Git canonical file changed while read"));
            }
            read.bytes
        } else {
            self.ops.read(&self.io_scope, &full)?
        };
        let file = CurrentGitFileV2 {
            store_id: self.store_id,
            stamp,
            bytes,
            segment_sources: None,
        };
        if self.current_stamp(&full)? != file.stamp {
            return Err(changed("Git canonical member changed while read"));
        }
        Ok(file)
    }
    pub fn check_current_git_file_source_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        source: &CurrentGitFileSourceV1,
    ) -> Result<(), StoreError> {
        self.check_current_git_file_parts_v1(
            acquired,
            source.store_id,
            &source.stamp,
            source.segment_sources.as_deref(),
        )
    }
    fn check_current_git_file_parts_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        store_id: u64,
        stamp: &AuthorityFileStampV1,
        set: Option<&SegmentReadSetV1>,
    ) -> Result<(), StoreError> {
        self.check_current_v2(acquired)?;
        if store_id != self.store_id
            || self.current_stamp(&self.root.as_path().join(&stamp.relative_path))? != *stamp
        {
            return Err(changed("Git canonical member changed after observation"));
        }
        if let Some(set) = set {
            self.check_segment_read_set_v1(set)?;
        }
        Ok(())
    }
    pub fn check_current_git_file_v2(
        &self,
        acquired: &CurrentAcquisitionV2,
        file: &CurrentGitFileV2,
    ) -> Result<(), StoreError> {
        self.check_current_git_file_parts_v1(
            acquired,
            file.store_id,
            &file.stamp,
            file.segment_sources.as_deref(),
        )
    }
    pub fn current_git_pointer_bytes_v2(
        &self,
        acquired: &CurrentAcquisitionV2,
    ) -> Result<Vec<u8>, StoreError> {
        self.check_current_v2(acquired)?;
        if acquired.used_previous || acquired.partial.is_some() {
            return Err(recovery(
                "unrepaired current base cannot establish a saved canonical baseline",
            ));
        }
        // decode_document accepted only canonical bytes and exact body roundtrip;
        // encoding the captured pointer therefore reproduces its actual raw bytes.
        encode_current_control_v3(acquired.pointer.as_ref().ok_or_else(|| {
            recovery("saved canonical baseline requires its materialized current pointer")
        })?)
    }
    pub fn current_git_segmented_source_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
    ) -> Result<keelume_model::CanonicalSegmentedSourceV1, StoreError> {
        self.check_current_v2(acquired)?;
        if acquired.partial.is_some() || acquired.used_previous {
            return Err(recovery(
                "unrepaired current source cannot establish Git baseline",
            ));
        }
        Ok(keelume_model::CanonicalSegmentedSourceV1 {
            source_format: 1,
            generation_id: self.generation_id().clone(),
            canonical_root: keelume_model::OpaqueLocator::new(
                self.root
                    .as_path()
                    .to_str()
                    .ok_or_else(|| recovery("non-UTF8 canonical root"))?,
            )
            .map_err(recovery)?,
            profile: acquired.profile.clone(),
            cut: acquired.head.logical()?,
            head: acquired.segment_source.head.clone(),
        })
    }
    pub fn decode_current_segment_head_from_bytes_v1(
        binding: &CurrentWireBindingV1,
        bytes: &[u8],
    ) -> Result<keelume_model::CanonicalSegmentHeadV1, StoreError> {
        segments::decode_head_bytes_v1(&binding.generation_id, bytes)
    }

    pub fn decode_current_segment_seal_from_bytes_v1(
        binding: &CurrentWireBindingV1,
        ordinal: u64,
        bytes: &[u8],
    ) -> Result<keelume_model::CanonicalSegmentSealV1, StoreError> {
        segments::decode_seal_bytes_v1(&binding.generation_id, ordinal, bytes)
    }

    pub fn current_git_segment_paths_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
    ) -> Result<Vec<keelume_model::RepoRelativePath>, StoreError> {
        self.check_current_v2(acquired)?;
        let mut paths = vec![
            keelume_model::RepoRelativePath::new(".keelume/segments-v1/head.json")
                .map_err(recovery)?,
        ];
        for ordinal in 0..=acquired.active_segment_ordinal() {
            paths.push(
                keelume_model::RepoRelativePath::new(segments::data_relative(ordinal))
                    .map_err(recovery)?,
            );
            if ordinal < acquired.active_segment_ordinal()
                || acquired.segment_source.pending_seal.is_some()
            {
                paths.push(
                    keelume_model::RepoRelativePath::new(segments::seal_relative(ordinal))
                        .map_err(recovery)?,
                );
            }
        }
        Ok(paths)
    }
    pub fn inspect_current_git_segment_head_in_batch_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        batch: &mut CurrentGitSegmentBatchV1,
        bytes: &[u8],
    ) -> Result<keelume_model::CanonicalSegmentedContentV1, StoreError> {
        self.check_current_git_batch_binding_v1(acquired, batch)?;
        let head = self.decode_segment_head_v1(bytes)?;
        let start = if head.active.ordinal == acquired.active_segment_ordinal() {
            &acquired.segment_source.head.active
        } else {
            &batch
                .set
                .seals
                .get(&head.active.ordinal)
                .ok_or_else(|| recovery("Git head is outside retained descriptor chain"))?
                .prefix
                .start
        };
        if &head.active != start {
            return Err(recovery("Git head differs from retained descriptor chain"));
        }
        Ok(keelume_model::CanonicalSegmentedContentV1::SegmentHead { head })
    }
    pub fn inspect_current_git_segment_seal_in_batch_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        batch: &mut CurrentGitSegmentBatchV1,
        ordinal: u64,
        bytes: &[u8],
    ) -> Result<keelume_model::CanonicalSegmentedContentV1, StoreError> {
        self.check_current_git_batch_binding_v1(acquired, batch)?;
        let seal = self.decode_segment_seal_v1(ordinal, bytes)?;
        let actual = if ordinal == acquired.active_segment_ordinal() {
            acquired.segment_source.pending_seal.as_ref()
        } else {
            batch.set.seals.get(&ordinal)
        };
        if actual != Some(&seal) {
            return Err(recovery("Git seal differs from retained descriptor chain"));
        }
        Ok(keelume_model::CanonicalSegmentedContentV1::SegmentSeal { seal })
    }
    pub fn inspect_current_git_segment_head_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        bytes: &[u8],
    ) -> Result<keelume_model::CanonicalSegmentedContentV1, StoreError> {
        self.check_current_v2(acquired)?;
        let head = self.decode_segment_head_v1(bytes)?;
        let mut set = SegmentReadSetV1::default();
        let (start, _) =
            self.segment_start_v1(&acquired.segment_source, head.active.ordinal, &mut set)?;
        if start != head.active {
            return Err(recovery("Git segment head is not a retained chain start"));
        }
        self.check_segment_read_set_v1(&set)?;
        self.check_current_v2(acquired)?;
        Ok(keelume_model::CanonicalSegmentedContentV1::SegmentHead { head })
    }
    pub fn inspect_current_git_segment_seal_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        ordinal: u64,
        bytes: &[u8],
    ) -> Result<keelume_model::CanonicalSegmentedContentV1, StoreError> {
        self.check_current_v2(acquired)?;
        let seal = self.decode_segment_seal_v1(ordinal, bytes)?;
        let mut set = SegmentReadSetV1::default();
        let (_, actual) = self.segment_start_v1(&acquired.segment_source, ordinal, &mut set)?;
        if actual.as_ref() != Some(&seal) {
            return Err(recovery("Git segment seal differs from retained chain"));
        }
        self.check_segment_read_set_v1(&set)?;
        self.check_current_v2(acquired)?;
        Ok(keelume_model::CanonicalSegmentedContentV1::SegmentSeal { seal })
    }
    pub fn current_git_segment_prefix_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        canonical: &CurrentGitFileV2,
        bytes: &[u8],
    ) -> Result<Option<keelume_model::CanonicalSegmentPrefixV1>, StoreError> {
        self.check_current_git_file_v2(acquired, canonical)?;
        let result = self.current_git_segment_prefix_bytes_v1(acquired, canonical, bytes)?;
        self.check_current_git_file_v2(acquired, canonical)?;
        Ok(result)
    }
    pub fn current_git_segment_prefix_in_batch_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        batch: &mut CurrentGitSegmentBatchV1,
        canonical: &CurrentGitFileV2,
        bytes: &[u8],
    ) -> Result<Option<keelume_model::CanonicalSegmentPrefixV1>, StoreError> {
        self.check_current_git_batch_file_v1(acquired, batch, canonical)?;
        self.current_git_segment_prefix_bytes_v1(acquired, canonical, bytes)
    }
    fn current_git_segment_prefix_bytes_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        canonical: &CurrentGitFileV2,
        bytes: &[u8],
    ) -> Result<Option<keelume_model::CanonicalSegmentPrefixV1>, StoreError> {
        let ordinal = segments::parse_data_path(&canonical.stamp.relative_path)
            .ok_or_else(|| recovery("Git prefix requires one actual segment file"))?;
        if acquired.partial.is_some()
            || !canonical.bytes.starts_with(bytes)
            || (!bytes.is_empty() && bytes.last() != Some(&b'\n'))
        {
            return Ok(None);
        }
        let (start, seal) = if ordinal == acquired.active_segment_ordinal() {
            (
                acquired.segment_source.head.active.clone(),
                acquired.segment_source.pending_seal.clone(),
            )
        } else {
            let seal = canonical
                .segment_sources
                .as_ref()
                .and_then(|set| set.seals.get(&ordinal))
                .ok_or_else(|| recovery("Git segment source lacks retained descriptor membership"))?
                .clone();
            (seal.prefix.start.clone(), Some(seal))
        };
        if let Some(expected) = &seal {
            if canonical.bytes.len() as u64 != expected.prefix.byte_length
                || sha256(&canonical.bytes) != expected.prefix.bytes_digest
            {
                return Err(recovery(
                    "actual retained segment differs from its complete seal",
                ));
            }
        }
        let mut decoder = CurrentSegmentPrefixDecodeV1::new(
            &self.current_wire_binding_v1(&acquired.profile)?,
            &start,
            None,
            bytes,
        )?;
        while decoder.next_event()?.is_some() {}
        let prefix = decoder.finish()?;
        if bytes.len() == canonical.bytes.len() {
            if let Some(seal) = seal {
                if prefix != seal.prefix {
                    return Err(recovery("Git sealed segment differs from complete seal"));
                }
            } else if prefix.through != acquired.head.logical()? {
                return Err(recovery("Git active segment does not reach current cut"));
            }
        }
        Ok(Some(prefix))
    }
    fn current_git_coordinate_v2(
        &self,
        acquired: &CurrentAcquisitionV2,
        coordinate: &BaseCoordinate,
    ) -> Result<keelume_model::CanonicalSegmentedBaseV1, StoreError> {
        self.current_base_path(coordinate)?;
        if coordinate.anchor.sequence > acquired.head.sequence
            || coordinate.anchor.byte_boundary > acquired.head.byte_boundary
        {
            return Err(recovery(
                "Git current coordinate is outside the checked generation cut",
            ));
        }
        let known = acquired
            .base
            .as_ref()
            .is_some_and(|base| base.coordinate == *coordinate)
            || acquired.pointer.as_ref().is_some_and(|pointer| {
                pointer.current == *coordinate || pointer.previous.as_ref() == Some(coordinate)
            });
        if !known {
            // Transitional historical Git membership proof. R3 must replace
            // this with retained ancestry before the original segment retires.
            // A self-consistent descriptor is not proof of chain membership.
            self.read_current_anchor(
                acquired,
                &coordinate.anchor,
                &mut SegmentReadSetV1::default(),
            )?;
        }
        Ok(keelume_model::CanonicalSegmentedBaseV1 {
            path: keelume_model::RepoRelativePath::new(&coordinate.path).map_err(recovery)?,
            raw_digest: Sha256Digest::new(&coordinate.digest).map_err(recovery)?,
            cut: coordinate.anchor.logical()?,
            anchor_range: coordinate.anchor.range.physical(),
            resume_at: coordinate.resume_at.physical(),
        })
    }
    pub fn inspect_current_git_pointer_v2(
        &self,
        acquired: &CurrentAcquisitionV2,
        bytes: &[u8],
    ) -> Result<keelume_model::CanonicalSegmentedContentV1, StoreError> {
        self.check_current_v2(acquired)?;
        let pointer = self.decode_current_pointer_bytes(&acquired.profile, bytes)?;
        let current = self.current_git_coordinate_v2(acquired, &pointer.current)?;
        let previous = pointer
            .previous
            .as_ref()
            .map(|coordinate| self.current_git_coordinate_v2(acquired, coordinate))
            .transpose()?;
        self.check_current_v2(acquired)?;
        Ok(keelume_model::CanonicalSegmentedContentV1::CurrentPointer {
            profile: acquired.profile.clone(),
            current,
            previous,
            raw_digest: sha256(bytes),
        })
    }
    pub fn inspect_current_git_base_v2(
        &self,
        acquired: &CurrentAcquisitionV2,
        coordinate: &keelume_model::CanonicalSegmentedBaseV1,
        bytes: &[u8],
    ) -> Result<
        (
            keelume_model::CanonicalSegmentedContentV1,
            Vec<OwnerState>,
            Vec<ArtifactRef>,
        ),
        StoreError,
    > {
        let closure = self.inspect_current_git_base_closure_v3(acquired, coordinate, bytes)?;
        Ok((closure.content, closure.owners, closure.dependencies))
    }

    pub fn inspect_current_git_base_closure_v3(
        &self,
        acquired: &CurrentAcquisitionV2,
        coordinate: &keelume_model::CanonicalSegmentedBaseV1,
        bytes: &[u8],
    ) -> Result<CurrentGitBaseClosureV3, StoreError> {
        Ok(self
            .inspect_current_git_base_closures_v3(acquired, &[(coordinate, bytes)])?
            .pop()
            .expect("one input produces one closure"))
    }

    /// Acquires shared logical content once for this complete batch. The
    /// returned closures retain source facts, not the temporary raw buffers.
    pub fn inspect_current_git_base_closures_v3(
        &self,
        acquired: &CurrentAcquisitionV2,
        inputs: &[(&keelume_model::CanonicalSegmentedBaseV1, &[u8])],
    ) -> Result<Vec<CurrentGitBaseClosureV3>, StoreError> {
        self.check_current_v2(acquired)?;
        let mut contents = BTreeMap::new();
        let mut closures = Vec::with_capacity(inputs.len());
        for (coordinate, bytes) in inputs {
            let internal = BaseCoordinate {
                path: coordinate.path.as_str().into(),
                digest: coordinate.raw_digest.as_str().into(),
                anchor: Anchor {
                    sequence: coordinate.cut.sequence,
                    event_digest: coordinate
                        .cut
                        .event_digest
                        .as_ref()
                        .map(|d| d.as_str().into()),
                    byte_offset: coordinate
                        .cut
                        .encoded_byte_count
                        .checked_sub(
                            coordinate
                                .anchor_range
                                .byte_boundary
                                .checked_sub(coordinate.anchor_range.byte_offset)
                                .ok_or_else(|| recovery("invalid Git base event range"))?,
                        )
                        .ok_or_else(|| recovery("invalid Git base byte counter"))?,
                    byte_boundary: coordinate.cut.encoded_byte_count,
                    range: locator::Range::from(&coordinate.anchor_range),
                },
                resume_at: locator::Position::from(&coordinate.resume_at),
            };
            if self.current_git_coordinate_v2(acquired, &internal)? != **coordinate {
                return Err(recovery(
                    "Git base coordinate differs from the current chain",
                ));
            }
            let base = self.decode_current_base_with_contents_v3(
                &internal,
                &acquired.profile,
                bytes,
                &mut contents,
            )?;
            closures.push(CurrentGitBaseClosureV3 {
                store_id: self.store_id,
                cut: acquired.cut.clone(),
                profile: acquired.profile.clone(),
                content: keelume_model::CanonicalSegmentedContentV1::CurrentBase {
                    profile: acquired.profile.clone(),
                    coordinate: (*coordinate).clone(),
                },
                owners: base.owners.as_ref().clone(),
                dependencies: base.dependencies,
                chunks: base.content_chunks,
                sources: base.content_sources,
            });
        }
        self.check_current_v2(acquired)?;
        for content in contents.values() {
            self.check_content_source_v1(&content.source)?;
        }
        Ok(closures)
    }

    pub fn check_current_git_base_closure_v3(
        &self,
        acquired: &CurrentAcquisitionV2,
        closure: &CurrentGitBaseClosureV3,
    ) -> Result<(), StoreError> {
        self.check_current_v2(acquired)?;
        if closure.store_id != self.store_id
            || closure.cut != acquired.cut
            || closure.profile != acquired.profile
        {
            return Err(changed("Git base closure belongs to another acquisition"));
        }
        for source in &closure.sources {
            self.check_content_source_v1(source)?;
        }
        self.check_current_v2(acquired)
    }

    /// Read one physical envelope from a batch-owned segment. The caller must
    /// first qualify the desired prefix and stop at its byte boundary. This
    /// does not establish owner semantics or independently grant membership.
    pub fn read_current_git_event_envelope_in_batch_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        batch: &CurrentGitSegmentBatchV1,
        canonical: &CurrentGitFileV2,
        byte_offset: usize,
    ) -> Result<(usize, CurrentEventEnvelopeV1), StoreError> {
        self.check_current_git_batch_file_v1(acquired, batch, canonical)?;
        if segments::parse_data_path(&canonical.stamp.relative_path).is_none()
            || byte_offset >= canonical.bytes.len()
            || (byte_offset != 0 && canonical.bytes[byte_offset - 1] != b'\n')
        {
            return Err(recovery(
                "Git event read needs an actual segment line boundary",
            ));
        }
        let tail = &canonical.bytes[byte_offset..];
        let length = tail
            .iter()
            .position(|byte| *byte == b'\n')
            .ok_or_else(|| recovery("Git event read needs a complete canonical LF line"))?;
        let event = segments::checked_event(&tail[..length])?;
        let envelope = CurrentEventEnvelopeV1::from_payload(&event.payload).map_err(recovery)?;
        envelope.validate_event_identity(&event).map_err(recovery)?;
        if event.protocol != NG_PROTOCOL
            || event.generation_id != *self.generation_id()
            || envelope.profile != acquired.profile
        {
            return Err(recovery(
                "Git event differs from its acquired profile/generation",
            ));
        }
        Ok((byte_offset + length + 1, envelope))
    }

    /// Decode one verified logical body without retaining historical payloads.
    /// Its physical guards join the same batch as the enclosing segment.
    pub fn read_current_git_event_payload_in_batch_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        batch: &mut CurrentGitSegmentBatchV1,
        envelope: &CurrentEventEnvelopeV1,
    ) -> Result<(CurrentEventPayload, Vec<CurrentGitChunkV3>), StoreError> {
        self.check_current_git_batch_binding_v1(acquired, batch)?;
        if envelope.profile != acquired.profile {
            return Err(recovery("Git event body differs from its acquired profile"));
        }
        let (bytes, chunks) =
            self.read_current_git_content_inner_v1(&mut batch.bodies, &envelope.body, true)?;
        Ok((
            Self::decode_current_event_body_v1(envelope, &bytes)?,
            chunks,
        ))
    }

    /// Read caller-selected canonical content; policy and additional references
    /// remain with its owner. Only source/chunk metadata survives in the batch.
    pub fn read_current_git_content_bytes_in_batch_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        batch: &mut CurrentGitSegmentBatchV1,
        reference: &ContentRefV1,
    ) -> Result<(Vec<u8>, Vec<CurrentGitChunkV3>), StoreError> {
        self.check_current_git_batch_binding_v1(acquired, batch)?;
        self.read_current_git_content_inner_v1(&mut batch.bodies, reference, true)
    }

    pub fn read_current_git_content_payload_in_batch_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        batch: &mut CurrentGitSegmentBatchV1,
        reference: &ContentRefV1,
    ) -> Result<
        (
            keelume_model::canonical::CanonicalPayload,
            Vec<CurrentGitChunkV3>,
        ),
        StoreError,
    > {
        let (bytes, chunks) =
            self.read_current_git_content_bytes_in_batch_v1(acquired, batch, reference)?;
        let payload = keelume_model::canonical::CanonicalPayload::new(bytes).map_err(recovery)?;
        Ok((payload, chunks))
    }

    /// Whole-content verification with bounded raw memory. Repeated physical
    /// references reuse metadata; finish rechecks the complete source union.
    pub fn inspect_current_git_content_in_batch_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        batch: &mut CurrentGitSegmentBatchV1,
        reference: &ContentRefV1,
    ) -> Result<Vec<CurrentGitChunkV3>, StoreError> {
        self.check_current_git_batch_binding_v1(acquired, batch)?;
        self.read_current_git_content_inner_v1(&mut batch.bodies, reference, false)
            .map(|(_, chunks)| chunks)
    }

    fn read_current_git_content_inner_v1(
        &self,
        bodies: &mut BTreeMap<Sha256Digest, EventBodyContentObservationV1>,
        reference: &ContentRefV1,
        retain_bytes: bool,
    ) -> Result<(Vec<u8>, Vec<CurrentGitChunkV3>), StoreError> {
        if let Some(prior) = bodies.get(reference.digest()) {
            if &prior.reference != reference {
                return Err(recovery(
                    "shared content digest has inconsistent descriptors",
                ));
            }
            if !retain_bytes {
                return Ok((Vec::new(), prior.chunks.clone()));
            }
        }
        let mut reader = self.read_content_v1(reference)?;
        let mut bytes = Vec::new();
        let mut chunks = Vec::new();
        while let Some(chunk) = reader.next_chunk()? {
            let path = self.content_chunk_path_v1(reference, chunk.ordinal())?;
            let relative = path
                .strip_prefix(self.root.as_path())
                .map_err(recovery)?
                .to_str()
                .ok_or_else(|| recovery("non-UTF8 content path"))?;
            chunks.push(CurrentGitChunkV3 {
                path: keelume_model::RepoRelativePath::new(relative).map_err(recovery)?,
                raw_digest: sha256(chunk.unverified_bytes()),
                byte_length: chunk.unverified_bytes().len() as u64,
            });
            if retain_bytes {
                bytes
                    .try_reserve(chunk.unverified_bytes().len())
                    .map_err(recovery)?;
                bytes.extend_from_slice(chunk.unverified_bytes());
            }
        }
        let source = reader.finish()?.into_source();
        if source.chunk_stamps.len() != chunks.len()
            || source
                .chunk_stamps
                .iter()
                .zip(&chunks)
                .any(|(stamp, chunk)| {
                    stamp.relative_path != chunk.path.as_str() || stamp.length != chunk.byte_length
                })
        {
            return Err(changed("content source does not cover its observed chunks"));
        }
        if let Some(prior) = bodies.get(reference.digest()) {
            if prior.chunks != chunks {
                return Err(changed("content changed within Git batch"));
            }
            // Retain the original guard: replacing it with a new read could hide
            // a same-byte source replacement earlier in this batch.
            self.check_content_source_v1(&prior.source)?;
        } else {
            bodies.insert(
                reference.digest().clone(),
                EventBodyContentObservationV1 {
                    reference: reference.clone(),
                    source,
                    chunks: chunks.clone(),
                },
            );
        }
        Ok((bytes, chunks))
    }

    /// Qualifies each real Git ledger prefix against one acquired live file.
    /// The largest prefix is traversed once, and each distinct body is read and
    /// hashed once. Raw historical bodies are never retained in this closure.
    pub fn inspect_current_git_event_closures_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        canonical: &CurrentGitFileV2,
        prefixes: &[&[u8]],
    ) -> Result<Vec<CurrentGitEventContentClosureV1>, StoreError> {
        self.check_current_git_file_v2(acquired, canonical)?;
        let mut bodies = BTreeMap::new();
        let result = self.inspect_current_git_event_closures_inner_v1(
            acquired,
            canonical,
            prefixes,
            &mut bodies,
        )?;
        self.check_content_sources_v1(bodies.values().map(|body| &body.source))?;
        self.check_current_git_file_v2(acquired, canonical)?;
        Ok(result)
    }
    pub fn inspect_current_git_event_closures_in_batch_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        batch: &mut CurrentGitSegmentBatchV1,
        canonical: &CurrentGitFileV2,
        prefixes: &[&[u8]],
    ) -> Result<Vec<CurrentGitEventContentClosureV1>, StoreError> {
        self.check_current_git_batch_file_v1(acquired, batch, canonical)?;
        self.inspect_current_git_event_closures_inner_v1(
            acquired,
            canonical,
            prefixes,
            &mut batch.bodies,
        )
    }
    fn inspect_current_git_event_closures_inner_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        canonical: &CurrentGitFileV2,
        prefixes: &[&[u8]],
        bodies: &mut BTreeMap<Sha256Digest, EventBodyContentObservationV1>,
    ) -> Result<Vec<CurrentGitEventContentClosureV1>, StoreError> {
        let mut qualified = Vec::with_capacity(prefixes.len());
        let mut maximum = 0;
        for bytes in prefixes {
            let prefix = self
                .current_git_segment_prefix_bytes_v1(acquired, canonical, bytes)?
                .ok_or_else(|| recovery("event closure input is not an actual ledger prefix"))?;
            maximum = maximum.max(bytes.len());
            qualified.push(prefix);
        }
        let mut boundary = 0_u64;
        let mut boundaries = BTreeMap::<Sha256Digest, u64>::new();
        for line in canonical.bytes[..maximum].split_inclusive(|byte| *byte == b'\n') {
            let event = segments::checked_event(
                line.strip_suffix(b"\n")
                    .ok_or_else(|| recovery("event closure needs canonical LF"))?,
            )?;
            let envelope =
                CurrentEventEnvelopeV1::from_payload(&event.payload).map_err(recovery)?;
            envelope.validate_event_identity(&event).map_err(recovery)?;
            boundary = boundary
                .checked_add(line.len() as u64)
                .ok_or_else(|| recovery("segment boundary overflow"))?;
            let reference = &envelope.body;
            boundaries
                .entry(reference.digest().clone())
                .or_insert(boundary);
            self.read_current_git_content_inner_v1(bodies, reference, false)?;
        }
        let mut result = Vec::with_capacity(qualified.len());
        for prefix in qualified {
            let mut sources = Vec::new();
            let mut chunks = BTreeMap::new();
            for (digest, _) in boundaries
                .iter()
                .filter(|(_, boundary)| **boundary <= prefix.byte_length)
            {
                let body = bodies.get(digest).expect("observed local body metadata");
                sources.push(body.source.clone());
                for chunk in &body.chunks {
                    if let Some(old) = chunks.insert(chunk.path.clone(), chunk.clone())
                        && old != *chunk
                    {
                        return Err(recovery("same event chunk path has inconsistent bindings"));
                    }
                }
            }
            result.push(CurrentGitEventContentClosureV1 {
                store_id: self.store_id,
                cut: acquired.cut.clone(),
                profile: acquired.profile.clone(),
                prefix,
                wire_source: CurrentGitFileSourceV1 {
                    store_id: canonical.store_id,
                    stamp: canonical.stamp.clone(),
                    segment_sources: canonical.segment_sources.clone(),
                },
                chunks: chunks.into_values().collect(),
                sources,
            });
        }
        Ok(result)
    }

    pub fn check_current_git_event_closure_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        closure: &CurrentGitEventContentClosureV1,
    ) -> Result<(), StoreError> {
        self.check_current_v2(acquired)?;
        if closure.store_id != self.store_id
            || closure.cut != acquired.cut
            || closure.profile != acquired.profile
        {
            return Err(changed(
                "event content closure belongs to another Store/cut/profile",
            ));
        }
        self.check_current_git_file_source_v1(acquired, &closure.wire_source)?;
        for source in &closure.sources {
            self.check_content_source_v1(source)?;
        }
        self.check_current_v2(acquired)
    }

    fn current_locator_directory(&self) -> PathBuf {
        locator::directory(self)
    }

    fn current_locator_seed_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
    ) -> Result<(Option<CurrentRetainedHistorySeedV1>, locator::RetentionSeed), StoreError> {
        let origin = self.current_retained_history_seed_v1(acquired)?;
        let seed = match origin.as_ref() {
            Some(origin) if origin.before.sequence != 0 => locator::RetentionSeed::retained(
                &origin.before,
                &origin.position,
                &origin.source_binding,
            )?,
            _ => locator::RetentionSeed::genesis(),
        };
        Ok((origin, seed))
    }
    fn current_locator_binding(
        &self,
        profile: &CurrentProfile,
    ) -> Result<Sha256Digest, StoreError> {
        Ok(sha256(&canonical_value(&serde_json::json!({
            "domain": "keelume/operation-locator/current-v3", "profile": profile,
            "project": self.project.reference,
        }))?))
    }
    fn current_coverage_start(
        &self,
        acquired: &CurrentAcquisitionV2,
        observed: &locator::ObservedManifest,
        origin: Option<&CurrentRetainedHistorySeedV1>,
        set: &mut SegmentReadSetV1,
    ) -> Result<(Anchor, Vec<OwnerRoot>), StoreError> {
        observed.check(self)?;
        let m = &observed.manifest;
        if m.through.sequence > acquired.head.sequence
            || m.through.encoded_byte_count > acquired.head.byte_boundary
        {
            return Err(recovery("locator coverage is ahead of current cut"));
        }
        let Some(row) = &m.anchor else {
            return Ok(origin.map_or_else(
                || (Anchor::empty(), Vec::new()),
                |seed| (seed.anchor.clone(), seed.roots.clone()),
            ));
        };
        let (event, anchor) = self.read_current_locator_row(acquired, row, set)?;
        let envelope = CurrentEventEnvelopeV1::from_payload(&event.payload).map_err(recovery)?;
        if locator::operation_key(&envelope.operation_address)? != row.key {
            return Err(recovery(
                "locator anchor operation differs from its actual event",
            ));
        }
        if anchor.sequence == acquired.head.sequence
            && (anchor != acquired.head || envelope.after_roots != acquired.roots)
        {
            return Err(recovery("locator coverage disagrees with current cut"));
        }
        Ok((anchor, envelope.after_roots))
    }
    fn read_current_locator_row(
        &self,
        acquired: &CurrentAcquisitionV2,
        row: &locator::Row,
        set: &mut SegmentReadSetV1,
    ) -> Result<(StoredEvent, Anchor), StoreError> {
        let through = row.through.logical()?;
        let length = row
            .range
            .byte_boundary
            .checked_sub(row.range.byte_offset)
            .filter(|n| *n > 0)
            .ok_or_else(|| recovery("invalid locator event range"))?;
        let anchor = Anchor {
            sequence: through.sequence,
            event_digest: row.through.event_digest.clone(),
            byte_boundary: through.encoded_byte_count,
            byte_offset: through
                .encoded_byte_count
                .checked_sub(length)
                .ok_or_else(|| recovery("invalid locator event counter"))?,
            range: row.range.clone(),
        };
        let event = self.read_current_anchor(acquired, &anchor, set)?;
        if event.previous_digest.as_ref().map(|d| d.as_str()) != row.previous_digest.as_deref() {
            return Err(recovery("locator predecessor differs from actual event"));
        }
        Ok((event, anchor))
    }
    pub fn lookup_current_operation_v2(
        &self,
        acquired: &CurrentAcquisitionV2,
        operation: &keelume_model::event::OperationAddress,
    ) -> Result<Option<ResolvedCurrentEventV1>, StoreError> {
        self.lookup_current_operations_v2(acquired, std::slice::from_ref(operation))?
            .pop()
            .expect("one operation slot")
    }
    /// Every requested bucket is checked once. Lag events are streamed and only
    /// requested matches are retained. Positive rows read actual segment members.
    pub fn lookup_current_operations_v2(
        &self,
        acquired: &CurrentAcquisitionV2,
        operations: &[keelume_model::event::OperationAddress],
    ) -> Result<Vec<Result<Option<ResolvedCurrentEventV1>, StoreError>>, StoreError> {
        self.check_current_v2(acquired)?;
        if operations
            .iter()
            .any(|a| &a.operation().generation_id != self.generation_id())
        {
            return Err(recovery("operation address belongs to another generation"));
        }
        if acquired.partial.is_some() {
            return Err(recovery("partial tail cannot establish operation absence"));
        }
        if operations.is_empty() || acquired.head.sequence == 0 {
            return Ok(operations.iter().map(|_| Ok(None)).collect());
        }
        let retained = acquired
            .retirement_membership_v1()
            .and_then(|membership| {
                membership
                    .catalog_reference()
                    .map(|reference| (membership, reference))
            })
            .map(|(membership, reference)| {
                let binding = crate::retention::RetainedCatalogBindingV1::new(
                    self,
                    &acquired.profile,
                    membership.source_cut(),
                )?;
                let catalog = self.read_retained_catalog_v1(reference, &binding)?;
                self.lookup_retained_catalog_v1(&catalog, operations)
            })
            .transpose()?;
        let (origin, seed) = self.current_locator_seed_v1(acquired)?;
        let observed = locator::load(
            self,
            &self.current_locator_binding(&acquired.profile)?,
            &seed,
        )?;
        let keys = operations
            .iter()
            .map(locator::operation_key)
            .collect::<Result<Vec<_>, _>>()?;
        let lookup = locator::lookup(self, &observed, &keys)?;
        let mut set = SegmentReadSetV1::default();
        let (mut head, mut roots) =
            self.current_coverage_start(acquired, &observed, origin.as_ref(), &mut set)?;
        let mut reader = self.segment_reader_with_set_v1(
            &acquired.segment_source,
            observed.manifest.position.physical(),
            acquired.end_position(),
            false,
            set,
        )?;
        let wanted: BTreeSet<_> = keys.iter().cloned().collect();
        let mut tail = BTreeMap::<String, Vec<SegmentEventV1>>::new();
        while let Some(row) = reader.next_event()? {
            let envelope = self.advance_current_history_row_v1(
                &acquired.profile,
                &mut head,
                &mut roots,
                &row,
            )?;
            let key = locator::operation_key(&envelope.operation_address)?;
            if wanted.contains(&key) {
                tail.entry(key).or_default().push(row);
            }
        }
        let (mut set, partial) = reader.finish()?;
        if partial.is_some() || head != acquired.head || roots != acquired.roots {
            return Err(recovery(
                "locator coverage and lag tail do not reach current cut",
            ));
        }
        let mut wires = BTreeMap::<(u64, u64, u64), StoredEvent>::new();
        let candidates = keys
            .iter()
            .enumerate()
            .map(
                |(index, key)| -> Result<Option<(StoredEvent, SegmentRange)>, StoreError> {
                    let rows = lookup.rows_for(index)?;
                    let lag = tail.get(key).map(Vec::as_slice).unwrap_or(&[]);
                    if rows.len() + lag.len() > 1 {
                        return Err(recovery("operation has multiple canonical occurrences"));
                    }
                    if let Some(row) = lag.first() {
                        return Ok(Some((row.event.clone(), row.range.clone())));
                    }
                    let Some(row) = rows.first() else {
                        return Ok(None);
                    };
                    let coordinate = (
                        row.range.ordinal,
                        row.range.byte_offset,
                        row.range.byte_boundary,
                    );
                    let event = match wires.get(&coordinate) {
                        Some(event) => event.clone(),
                        None => {
                            let (event, _) =
                                self.read_current_locator_row(acquired, row, &mut set)?;
                            wires.insert(coordinate, event.clone());
                            event
                        }
                    };
                    let envelope =
                        CurrentEventEnvelopeV1::from_payload(&event.payload).map_err(recovery)?;
                    if locator::operation_key(&envelope.operation_address)? != *key
                        || envelope.profile != acquired.profile
                    {
                        return Err(recovery("locator points to a different operation/profile"));
                    }
                    Ok(Some((event, row.range.physical())))
                },
            )
            .collect::<Vec<_>>();
        lookup.check(self)?;
        observed.check(self)?;
        self.check_segment_read_set_v1(&set)?;
        let set = Arc::new(set);
        let mut resolved = BTreeMap::<Sha256Digest, ResolvedCurrentEventV1>::new();
        let mut result: Vec<Result<Option<ResolvedCurrentEventV1>, StoreError>> = candidates
            .into_iter()
            .map(
                |candidate| -> Result<Option<ResolvedCurrentEventV1>, StoreError> {
                    let Some((event, range)) = candidate? else {
                        return Ok(None);
                    };
                    if let Some(prior) = resolved.get(&event.event_digest) {
                        if prior.event() != &event || prior.event_range() != Some(&range) {
                            return Err(recovery("same digest has inconsistent event coordinates"));
                        }
                        return Ok(Some(prior.clone()));
                    }
                    let value =
                        self.resolve_current_event_v1(acquired, event, range, Arc::clone(&set))?;
                    resolved.insert(value.event().event_digest.clone(), value.clone());
                    Ok(Some(value))
                },
            )
            .collect();
        if let Some(retained) = retained {
            let observation = Arc::new(retained.observation);
            for (slot, original) in result.iter_mut().zip(retained.originals) {
                let Some(original) = original else { continue };
                if let Ok(Some(segment)) = slot {
                    // Two checked representations of one event are not two
                    // occurrences. Another event under the same key is.
                    if segment.event() != &original.event {
                        *slot = Err(recovery(
                            "operation has different catalog and segment occurrences",
                        ));
                    }
                }
                if slot.is_err() {
                    continue;
                }
                if let Some(prior) = resolved.get(&original.event.event_digest)
                    && matches!(
                        prior.0.wire_sources,
                        Some(CurrentEventWireSourcesV1::Retained { .. })
                    )
                {
                    if prior.event() != &original.event {
                        *slot = Err(recovery(
                            "same retained digest has inconsistent event contents",
                        ));
                    } else {
                        *slot = Ok(Some(prior.clone()));
                    }
                    continue;
                }
                let value = self.resolve_retained_current_event_v1(
                    acquired,
                    original,
                    Arc::clone(&observation),
                    slot.as_ref().ok().and_then(Option::as_ref),
                    slot.as_ref()
                        .ok()
                        .and_then(Option::as_ref)
                        .map(|_| Arc::clone(&set)),
                );
                match value {
                    Ok(value) => {
                        resolved.insert(value.event().event_digest.clone(), value.clone());
                        *slot = Ok(Some(value));
                    }
                    Err(error) => *slot = Err(error),
                }
            }
            self.check_retained_catalog_observation_v1(&observation)?;
        }
        lookup.check(self)?;
        observed.check(self)?;
        self.check_resolved_current_events_v1(
            acquired,
            &resolved.into_values().collect::<Vec<_>>(),
        )?;
        if let Some(origin) = &origin {
            self.check_current_retained_history_seed_v1(acquired, origin)?;
        }
        Ok(result)
    }
    fn read_current_history_anchor(
        &self,
        acquired: &CurrentAcquisitionV2,
        anchor: &Anchor,
        set: &mut SegmentHistoryReadSetV1,
    ) -> Result<StoredEvent, StoreError> {
        if anchor.sequence == 0
            || anchor.byte_offset >= anchor.byte_boundary
            || anchor.range.byte_offset >= anchor.range.byte_boundary
            || anchor.sequence > acquired.head.sequence
            || anchor.byte_boundary > acquired.head.byte_boundary
        {
            return Err(recovery(
                "history coordinate is outside the acquired current cut",
            ));
        }
        // Find the first real LF from this coordinate. The caller's alleged
        // length never controls a potentially large range read.
        let mut reader = self.segment_history_reader_v1(
            &acquired.segment_source,
            SegmentPosition {
                ordinal: anchor.range.ordinal,
                byte_boundary: anchor.range.byte_offset,
            },
            acquired.end_position(),
            std::mem::take(set),
        )?;
        let row = reader
            .next_event()?
            .ok_or_else(|| recovery("history coordinate has no actual event"))?;
        if Anchor::from_row(&row)? != *anchor {
            return Err(recovery(
                "history coordinate differs from the actual LF event",
            ));
        }
        let event = row.event;
        let envelope = CurrentEventEnvelopeV1::from_payload(&event.payload).map_err(recovery)?;
        envelope.validate_event_identity(&event).map_err(recovery)?;
        if envelope.profile != acquired.profile {
            return Err(recovery("history coordinate profile differs"));
        }
        *set = reader.finish()?;
        Ok(event)
    }
    fn current_history_coverage_start(
        &self,
        acquired: &CurrentAcquisitionV2,
        observed: &locator::ObservedManifest,
        origin: Option<&CurrentRetainedHistorySeedV1>,
        set: &mut SegmentHistoryReadSetV1,
    ) -> Result<(Anchor, Vec<OwnerRoot>), StoreError> {
        observed.check(self)?;
        let m = &observed.manifest;
        if m.through.sequence > acquired.head.sequence
            || m.through.encoded_byte_count > acquired.head.byte_boundary
        {
            return Err(recovery("history locator coverage is ahead of current cut"));
        }
        let Some(row) = &m.anchor else {
            return Ok(origin.map_or_else(
                || (Anchor::empty(), Vec::new()),
                |seed| (seed.anchor.clone(), seed.roots.clone()),
            ));
        };
        let through = row.through.logical()?;
        let length = row
            .range
            .byte_boundary
            .checked_sub(row.range.byte_offset)
            .filter(|n| *n > 0)
            .ok_or_else(|| recovery("invalid history locator event range"))?;
        let anchor = Anchor {
            sequence: through.sequence,
            event_digest: row.through.event_digest.clone(),
            byte_boundary: through.encoded_byte_count,
            byte_offset: through
                .encoded_byte_count
                .checked_sub(length)
                .ok_or_else(|| recovery("invalid history locator counter"))?,
            range: row.range.clone(),
        };
        let event = self.read_current_history_anchor(acquired, &anchor, set)?;
        let envelope = CurrentEventEnvelopeV1::from_payload(&event.payload).map_err(recovery)?;
        if event.previous_digest.as_ref().map(|d| d.as_str()) != row.previous_digest.as_deref()
            || locator::operation_key(&envelope.operation_address)? != row.key
        {
            return Err(recovery("history locator anchor differs from actual event"));
        }
        if (anchor.sequence == acquired.head.sequence
            || anchor.byte_boundary == acquired.head.byte_boundary)
            && (anchor != acquired.head || envelope.after_roots != acquired.roots)
        {
            return Err(recovery("history coverage disagrees with current cut"));
        }
        Ok((anchor, envelope.after_roots))
    }

    pub fn current_history_reader_v2<'a>(
        &'a self,
        acquired: &'a CurrentAcquisitionV2,
    ) -> CurrentHistoryReaderV2<'a> {
        CurrentHistoryReaderV2 {
            store: self,
            acquired,
            coverage: None,
        }
    }

    /// Read only this page, its coordinate events, and bounded lookahead.
    /// Retained descriptor membership and selected bytes are checked; unread
    /// historical bytes are not certified as a complete segment prefix.
    pub fn read_current_history_page_v2(
        &self,
        acquired: &CurrentAcquisitionV2,
        after: Option<&CurrentHistoryCursorV2>,
        limit: usize,
    ) -> Result<CurrentHistoryPageV2, StoreError> {
        self.current_history_reader_v2(acquired)
            .read_page(after, limit)
    }

    fn read_current_history_page_with_coverage(
        &self,
        acquired: &CurrentAcquisitionV2,
        after: Option<&CurrentHistoryCursorV2>,
        limit: usize,
        coverage: &mut Option<CurrentHistoryCoverage>,
    ) -> Result<CurrentHistoryPageV2, StoreError> {
        if limit == 0 {
            return Err(recovery("history page limit must be positive"));
        }
        self.check_current_v2(acquired)?;
        if acquired.partial.is_some() {
            return Err(recovery(
                "partial tail cannot establish a complete history cut",
            ));
        }
        let cut = serde_json::to_value(&acquired.cut).map_err(recovery)?;
        let profile = serde_json::to_value(&acquired.profile).map_err(recovery)?;
        if let Some(cursor) = after
            && (cursor.schema_version != 2 || cursor.cut != cut || cursor.profile != profile)
        {
            return Err(changed(
                "history cursor belongs to another cut/profile/format",
            ));
        }
        if acquired.head.sequence == 0 {
            if after.is_some() {
                return Err(recovery("empty history has no cursor"));
            }
            return Ok(CurrentHistoryPageV2 {
                events: Vec::new(),
                continuation: None,
            });
        }
        let coverage = match coverage {
            Some(coverage) => {
                coverage.observed.check(self)?;
                self.check_segment_history_read_set_v1(&coverage.reads)?;
                if let Some(origin) = &coverage.origin {
                    self.check_current_retained_history_seed_v1(acquired, origin)?;
                }
                coverage
            }
            slot @ None => {
                let (origin, seed) = self.current_locator_seed_v1(acquired)?;
                let observed = locator::load(
                    self,
                    &self.current_locator_binding(&acquired.profile)?,
                    &seed,
                )?;
                let mut reads = SegmentHistoryReadSetV1::default();
                let (anchor, roots) = self.current_history_coverage_start(
                    acquired,
                    &observed,
                    origin.as_ref(),
                    &mut reads,
                )?;
                slot.insert(CurrentHistoryCoverage {
                    origin,
                    observed,
                    anchor,
                    roots,
                    reads,
                })
            }
        };
        let origin = &coverage.origin;
        let observed = &coverage.observed;
        let seed = &observed.manifest.seed;
        let covered = &coverage.anchor;
        let covered_roots = &coverage.roots;
        let mut set = coverage.reads.clone();
        let mut cursor_lookup = None;
        let (mut head, mut roots, from) = if let Some(cursor) = after {
            if cursor.anchor.sequence <= seed.before.sequence {
                return Err(recovery(
                    "history cursor precedes the retained history boundary",
                ));
            }
            let event = self.read_current_history_anchor(acquired, &cursor.anchor, &mut set)?;
            if event.operation_id.as_str() != cursor.operation_id
                || event.sequence > acquired.head.sequence
                || ((cursor.anchor.sequence == 1) != (cursor.anchor.byte_offset == 0))
                || (event.sequence == acquired.head.sequence && cursor.anchor != acquired.head)
            {
                return Err(recovery("history cursor differs from actual event"));
            }
            let envelope =
                CurrentEventEnvelopeV1::from_payload(&event.payload).map_err(recovery)?;
            if matches!(
                &envelope.before_roots,
                keelume_model::current::BeforeRoots::Uninitialized
            ) != (event.sequence == 1)
            {
                return Err(recovery("history cursor has an incompatible root origin"));
            }
            let lookup = locator::lookup(
                self,
                observed,
                &[locator::operation_key(&envelope.operation_address)?],
            )?;
            let rows = lookup.rows_for(0)?;
            match rows {
                [row] => {
                    if cursor.anchor.sequence > covered.sequence
                        || cursor.anchor.byte_boundary > covered.byte_boundary
                        || row.range != cursor.anchor.range
                        || row.through.logical()? != cursor.anchor.logical()?
                        || row.previous_digest.as_deref()
                            != event.previous_digest.as_ref().map(|d| d.as_str())
                    {
                        return Err(recovery("history cursor disagrees with checked locator"));
                    }
                }
                [] => {
                    // A missing indexed occurrence is usable only beyond the
                    // committed cut. Lookup errors never become an empty slot.
                    if cursor.anchor.sequence <= covered.sequence
                        || cursor.anchor.byte_offset < covered.byte_boundary
                    {
                        return Err(recovery("covered history cursor has no verified locator"));
                    }
                    let adjacent = covered.sequence.checked_add(1) == Some(cursor.anchor.sequence);
                    if adjacent != (cursor.anchor.byte_offset == covered.byte_boundary) {
                        return Err(recovery(
                            "history cursor sequence and coverage boundary disagree",
                        ));
                    }
                    if adjacent {
                        if event.previous_digest != covered.event()? {
                            return Err(recovery(
                                "history cursor does not continue locator coverage",
                            ));
                        }
                        envelope
                            .validate_against(
                                &acquired.profile,
                                (covered.sequence != 0).then_some(covered_roots.as_slice()),
                            )
                            .map_err(recovery)?;
                    }
                }
                _ => {
                    return Err(recovery(
                        "history cursor operation has multiple indexed occurrences",
                    ));
                }
            }
            cursor_lookup = Some(lookup);
            (
                cursor.anchor.clone(),
                envelope.after_roots,
                SegmentPosition {
                    ordinal: cursor.anchor.range.ordinal,
                    byte_boundary: cursor.anchor.range.byte_boundary,
                },
            )
        } else {
            (
                origin
                    .as_ref()
                    .map_or_else(Anchor::empty, |origin| origin.anchor.clone()),
                origin
                    .as_ref()
                    .map_or_else(Vec::new, |origin| origin.roots.clone()),
                seed.position.physical(),
            )
        };
        let mut reader = self.segment_history_reader_v1(
            &acquired.segment_source,
            from,
            acquired.end_position(),
            set,
        )?;
        let mut rows = Vec::new();
        while rows.len() < limit {
            let Some(row) = reader.next_event()? else {
                break;
            };
            self.advance_current_history_row_v1(&acquired.profile, &mut head, &mut roots, &row)?;
            rows.push(row);
        }
        if head.sequence > acquired.head.sequence
            || head.byte_boundary > acquired.head.byte_boundary
            || ((head.sequence == acquired.head.sequence
                || head.byte_boundary == acquired.head.byte_boundary)
                && (head != acquired.head || roots != acquired.roots))
        {
            return Err(recovery("history page does not reach its acquired cut"));
        }
        let set = reader.finish()?;
        let continuation = if head.sequence < acquired.head.sequence {
            Some(CurrentHistoryCursorV2 {
                schema_version: 2,
                cut,
                profile,
                anchor: head,
                operation_id: rows
                    .last()
                    .ok_or_else(|| recovery("history page made no progress"))?
                    .event
                    .operation_id
                    .as_str()
                    .into(),
            })
        } else {
            None
        };
        let set = Arc::new(set);
        let events = rows
            .into_iter()
            .map(|row| {
                self.resolve_current_wire_event_v1(
                    acquired,
                    row.event,
                    row.range,
                    CurrentEventWireSourcesV1::History(Arc::clone(&set)),
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        if let Some(lookup) = cursor_lookup {
            lookup.check(self)?;
        }
        observed.check(self)?;
        self.check_segment_history_read_set_v1(&set)?;
        self.check_resolved_current_events_v1(acquired, &events)?;
        if let Some(origin) = origin {
            self.check_current_retained_history_seed_v1(acquired, origin)?;
        }
        Ok(CurrentHistoryPageV2 {
            events,
            continuation,
        })
    }
    fn prepare_current_locator_v2(
        &self,
        lease: &WriterLease,
        acquired: &CurrentAcquisitionV2,
    ) -> Result<locator::ObservedManifest, StoreError> {
        self.validate_writer_lease(lease)?;
        self.check_current_v2(acquired)?;
        let binding = self.current_locator_binding(&acquired.profile)?;
        let (origin, seed) = self.current_locator_seed_v1(acquired)?;
        let path = self.current_locator_directory().join("manifest.json");
        let result = match observed_metadata(&path) {
            Ok(_) => locator::load(self, &binding, &seed),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && acquired.head.sequence == 0 => {
                self.ensure_runtime(lease)?;
                locator::initialize(self, lease, &binding)
            }
            Err(e) => Err(recovery(format!("locator requires explicit repair: {e}"))),
        };
        if let Some(origin) = &origin {
            self.check_current_retained_history_seed_v1(acquired, origin)?;
        }
        result
    }
    fn extend_current_locator_v3(
        &self,
        lease: &WriterLease,
        acquired: &CurrentAcquisitionV2,
        observed: &locator::ObservedManifest,
    ) -> Result<(), StoreError> {
        let (origin, seed) = self.current_locator_seed_v1(acquired)?;
        if observed.manifest.seed != seed {
            return Err(recovery(
                "locator extension requires rebuilding the changed retention origin",
            ));
        }
        let mut set = SegmentReadSetV1::default();
        let (mut head, mut roots) =
            self.current_coverage_start(acquired, observed, origin.as_ref(), &mut set)?;
        let mut reader = self.segment_reader_with_set_v1(
            &acquired.segment_source,
            observed.manifest.position.physical(),
            acquired.end_position(),
            false,
            set,
        )?;
        let mut writer = locator::Writer::extend(self, lease, observed)?;
        while let Some(row) = reader.next_event()? {
            self.advance_current_history_row_v1(&acquired.profile, &mut head, &mut roots, &row)?;
            writer.push(&row)?;
        }
        let (_, partial) = reader.finish()?;
        if partial.is_some() || head != acquired.head || roots != acquired.roots {
            return Err(recovery("locator extension differs from current cut"));
        }
        self.check_current_v2(acquired)?;
        if let Some(origin) = &origin {
            self.check_current_retained_history_seed_v1(acquired, origin)?;
        }
        writer.finish()?;
        self.check_current_v2(acquired)
    }

    fn prepare_current_wire_draft_v1(
        draft: &EventDraft,
        payload: &CurrentEventPayload,
    ) -> Result<
        (
            EventDraft,
            keelume_model::canonical::CanonicalPayload,
            CurrentEventEnvelopeV1,
        ),
        StoreError,
    > {
        let body = payload.to_body_payload().map_err(recovery)?;
        let reference = ContentRefV1::new(sha256(body.as_bytes()), body.as_bytes().len() as u64)
            .map_err(recovery)?;
        let envelope = CurrentEventEnvelopeV1::new(payload, reference).map_err(recovery)?;
        let wire = EventDraft {
            protocol: draft.protocol.clone(),
            generation_id: draft.generation_id.clone(),
            operation_id: draft.operation_id.clone(),
            actor: draft.actor.clone(),
            action: draft.action.clone(),
            subjects: draft.subjects.clone(),
            artifacts: draft.artifacts.clone(),
            payload: envelope.to_payload().map_err(recovery)?,
        };
        Ok((wire, body, envelope))
    }

    fn decode_current_event_body_v1(
        envelope: &CurrentEventEnvelopeV1,
        bytes: &[u8],
    ) -> Result<CurrentEventPayload, StoreError> {
        envelope
            .resolve_body(CurrentEventBodyV1::from_json(bytes).map_err(recovery)?)
            .map_err(recovery)
    }

    fn read_current_event_body_v1(
        &self,
        event: &StoredEvent,
        envelope: &CurrentEventEnvelopeV1,
    ) -> Result<(CurrentEventPayload, ContentSourceV1), StoreError> {
        envelope.validate_event_identity(event).map_err(recovery)?;
        let mut reader = self.read_content_v1(&envelope.body)?;
        let mut bytes = Vec::new();
        while let Some(chunk) = reader.next_chunk()? {
            bytes.extend_from_slice(chunk.unverified_bytes());
        }
        let source = reader.finish()?.into_source();
        let payload = Self::decode_current_event_body_v1(envelope, &bytes)?;
        self.check_content_source_v1(&source)?;
        Ok((payload, source))
    }

    fn resolve_current_event_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        event: StoredEvent,
        range: SegmentRange,
        wire_sources: Arc<SegmentReadSetV1>,
    ) -> Result<ResolvedCurrentEventV1, StoreError> {
        self.resolve_current_wire_event_v1(
            acquired,
            event,
            range,
            CurrentEventWireSourcesV1::Complete(wire_sources),
        )
    }
    fn resolve_current_wire_event_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        event: StoredEvent,
        range: SegmentRange,
        wire_sources: CurrentEventWireSourcesV1,
    ) -> Result<ResolvedCurrentEventV1, StoreError> {
        let envelope = CurrentEventEnvelopeV1::from_payload(&event.payload).map_err(recovery)?;
        if envelope.profile != acquired.profile || event.generation_id != *self.generation_id() {
            return Err(recovery(
                "resolved event profile/generation differs from its cut",
            ));
        }
        let (payload, source) = self.read_current_event_body_v1(&event, &envelope)?;
        Ok(ResolvedCurrentEventV1(Arc::new(
            ResolvedCurrentEventInner {
                store_id: self.store_id,
                cut: acquired.cut.clone(),
                profile: acquired.profile.clone(),
                event,
                payload,
                source,
                range: Some(range),
                wire_sources: Some(wire_sources),
            },
        )))
    }

    fn resolve_retained_current_event_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        original: crate::retention::RetainedCatalogOriginalV1,
        observation: Arc<crate::retention::RetainedCatalogObservationV1>,
        existing: Option<&ResolvedCurrentEventV1>,
        segment: Option<Arc<SegmentReadSetV1>>,
    ) -> Result<ResolvedCurrentEventV1, StoreError> {
        // Called only after catalog lookup through the acquired B/E membership.
        // The copied original has no canonical segment range of its own.
        let (payload, source) = if let Some(existing) = existing {
            if existing.event() != &original.event {
                return Err(recovery("overlapping retained and segment event differ"));
            }
            (existing.0.payload.clone(), existing.0.source.clone())
        } else {
            self.read_current_event_body_v1(&original.event, &original.envelope)?
        };
        self.check_retained_catalog_observation_v1(&observation)?;
        Ok(ResolvedCurrentEventV1(Arc::new(
            ResolvedCurrentEventInner {
                store_id: self.store_id,
                cut: acquired.cut.clone(),
                profile: acquired.profile.clone(),
                event: original.event,
                payload,
                source,
                range: None,
                wire_sources: Some(CurrentEventWireSourcesV1::Retained {
                    catalog: observation,
                    segment,
                }),
            },
        )))
    }

    /// Recheck after owner consumption, including historical bodies that were
    /// not dependencies of the original current base/tail acquisition.
    pub fn check_resolved_current_event_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        event: &ResolvedCurrentEventV1,
    ) -> Result<(), StoreError> {
        self.check_resolved_current_events_v1(acquired, std::slice::from_ref(event))
    }

    /// Shared current guards for one finite same-cut owner-consumption batch.
    pub fn check_resolved_current_events_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        events: &[ResolvedCurrentEventV1],
    ) -> Result<(), StoreError> {
        self.check_current_event_sources_v1(
            acquired,
            events.iter().map(|event| {
                Ok(CurrentEventSourceObservationRefV1 {
                    store_id: event.0.store_id,
                    cut: &event.0.cut,
                    profile: &event.0.profile,
                    body: &event.0.source,
                    wire: event.0.wire_sources.as_ref(),
                })
            }),
        )
    }

    pub fn observe_resolved_current_event_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        event: &ResolvedCurrentEventV1,
    ) -> Result<CurrentResolvedEventObservationV1, StoreError> {
        self.observe_resolved_current_events_v1(acquired, std::slice::from_ref(event))?
            .pop()
            .ok_or_else(|| recovery("one resolved event produced no observation"))
    }

    pub fn observe_resolved_current_events_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        events: &[ResolvedCurrentEventV1],
    ) -> Result<Vec<CurrentResolvedEventObservationV1>, StoreError> {
        self.check_resolved_current_events_v1(acquired, events)?;
        events
            .iter()
            .map(|event| {
                Ok(CurrentResolvedEventObservationV1 {
                    store_id: event.0.store_id,
                    cut: event.0.cut.clone(),
                    profile: event.0.profile.clone(),
                    body: event.0.source.clone(),
                    wire: event
                        .0
                        .wire_sources
                        .clone()
                        .ok_or_else(|| changed("event lacks its canonical source observation"))?,
                })
            })
            .collect()
    }

    pub fn check_resolved_current_event_observations_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        observations: &[CurrentResolvedEventObservationV1],
    ) -> Result<(), StoreError> {
        self.check_current_event_observations_iter_v1(acquired, observations.iter())
    }

    fn check_current_event_observations_iter_v1<'a>(
        &self,
        acquired: &CurrentAcquisitionV2,
        observations: impl IntoIterator<Item = &'a CurrentResolvedEventObservationV1>,
    ) -> Result<(), StoreError> {
        self.check_current_event_sources_v1(
            acquired,
            observations.into_iter().map(|observed| {
                Ok(CurrentEventSourceObservationRefV1 {
                    store_id: observed.store_id,
                    cut: &observed.cut,
                    profile: &observed.profile,
                    body: &observed.body,
                    wire: Some(&observed.wire),
                })
            }),
        )
    }

    fn check_current_event_sources_v1<'a>(
        &self,
        acquired: &CurrentAcquisitionV2,
        observations: impl IntoIterator<
            Item = Result<CurrentEventSourceObservationRefV1<'a>, StoreError>,
        >,
    ) -> Result<(), StoreError> {
        self.check_current_v2(acquired)?;
        // Events from one history page share its wire observation. Recheck the
        // physical page once in this bracket, not once per selected address.
        let mut complete = BTreeSet::new();
        let mut history = BTreeSet::new();
        let mut catalogs = BTreeSet::new();
        for observed in observations {
            let observed = observed?;
            if observed.store_id != self.store_id
                || observed.cut != &acquired.cut
                || observed.profile != &acquired.profile
            {
                return Err(changed(
                    "event observation belongs to another Store/cut/profile",
                ));
            }
            self.check_content_source_v1(observed.body)?;
            match observed
                .wire
                .ok_or_else(|| changed("durable receipt has no postappend wire acquisition"))?
            {
                CurrentEventWireSourcesV1::Complete(set) => {
                    if complete.insert(Arc::as_ptr(set) as usize) {
                        self.check_segment_read_set_v1(set)?;
                    }
                }
                CurrentEventWireSourcesV1::History(set) => {
                    if history.insert(Arc::as_ptr(set) as usize) {
                        self.check_segment_history_read_set_v1(set)?;
                    }
                }
                CurrentEventWireSourcesV1::RetainedPage { catalog, originals } => {
                    for observation in [catalog, originals] {
                        if catalogs.insert(Arc::as_ptr(observation) as usize) {
                            self.check_retained_catalog_observation_v1(observation)?;
                        }
                    }
                }
                CurrentEventWireSourcesV1::Retained { catalog, segment } => {
                    if catalogs.insert(Arc::as_ptr(catalog) as usize) {
                        self.check_retained_catalog_observation_v1(catalog)?;
                    }
                    if let Some(set) = segment {
                        if complete.insert(Arc::as_ptr(set) as usize) {
                            self.check_segment_read_set_v1(set)?;
                        }
                    }
                }
            }
        }
        self.check_current_v2(acquired)
    }

    pub fn begin_current_retained_operations_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
    ) -> Result<CurrentRetainedOperationsSelectionV1, StoreError> {
        self.check_current_v2(acquired)?;
        if acquired.partial.is_some() || acquired.head.sequence == 0 {
            return Err(recovery(
                "retained preview requires a complete nonempty cut",
            ));
        }
        Ok(CurrentRetainedOperationsSelectionV1 {
            store_id: self.store_id,
            cut: acquired.cut.clone(),
            profile: acquired.profile.clone(),
            observed: BTreeMap::new(),
            selected: BTreeSet::new(),
        })
    }

    /// Observe history without selecting it for the Exact catalog. This does
    /// not add body references to the selected catalog's protected closure.
    pub fn observe_current_retirement_events_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        selection: &mut CurrentRetainedOperationsSelectionV1,
        events: &[ResolvedCurrentEventV1],
    ) -> Result<(), StoreError> {
        if selection.store_id != self.store_id
            || selection.cut != acquired.cut
            || selection.profile != acquired.profile
        {
            return Err(changed(
                "retained selection belongs to another Store/cut/profile",
            ));
        }
        self.check_resolved_current_events_v1(acquired, events)?;
        for event in events {
            let address = &event.payload().operation_address;
            let observation = CurrentResolvedEventObservationV1 {
                store_id: event.0.store_id,
                cut: event.0.cut.clone(),
                profile: event.0.profile.clone(),
                body: event.0.source.clone(),
                wire: event
                    .0
                    .wire_sources
                    .clone()
                    .ok_or_else(|| changed("event lacks its canonical source observation"))?,
            };
            if let Some(previous) = selection.observed.get_mut(address) {
                if previous.event_digest != event.event().event_digest {
                    return Err(recovery(
                        "selected operation has different canonical occurrences",
                    ));
                }
                if !previous
                    .observations
                    .iter()
                    .any(|old| old.same_source_as(&observation))
                {
                    previous.observations.push(observation);
                }
                continue;
            }
            let mut bytes = canonical_value(event.event())?;
            bytes.push(b'\n');
            let original_event =
                ContentRefV1::new(sha256(&bytes), bytes.len() as u64).map_err(recovery)?;
            let envelope =
                CurrentEventEnvelopeV1::from_payload(&event.event().payload).map_err(recovery)?;
            envelope
                .validate_event_identity(event.event())
                .map_err(recovery)?;
            selection.observed.insert(
                address.clone(),
                CurrentRetainedOriginalSourceV1 {
                    event_digest: event.event().event_digest.clone(),
                    original_event,
                    body: envelope.body,
                    range: event.0.range.clone(),
                    observations: vec![observation],
                },
            );
        }
        self.check_current_v2(acquired)
    }

    pub fn add_current_retained_operations_page_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        selection: &mut CurrentRetainedOperationsSelectionV1,
        events: &[ResolvedCurrentEventV1],
    ) -> Result<(), StoreError> {
        self.observe_current_retirement_events_v1(acquired, selection, events)?;
        selection.selected.extend(
            events
                .iter()
                .map(|event| event.payload().operation_address.clone()),
        );
        Ok(())
    }

    pub fn finish_current_retained_operations_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        selection: CurrentRetainedOperationsSelectionV1,
    ) -> Result<CurrentRetainedOperationsPreviewV1, StoreError> {
        if selection.store_id != self.store_id
            || selection.cut != acquired.cut
            || selection.profile != acquired.profile
        {
            return Err(changed(
                "retained selection belongs to another Store/cut/profile",
            ));
        }
        self.check_current_event_observations_iter_v1(
            acquired,
            selection
                .observed
                .values()
                .flat_map(|value| value.observations.iter()),
        )?;
        let binding = crate::retention::RetainedCatalogBindingV1::new(
            self,
            &acquired.profile,
            &acquired.head.logical()?,
        )?;
        let mut entries = Vec::with_capacity(selection.selected.len());
        let mut body_references = BTreeMap::new();
        for address in selection.selected {
            let source = selection
                .observed
                .get(&address)
                .ok_or_else(|| recovery("selected operation has no source observation"))?;
            insert_retirement_content_ref_v1(&mut body_references, source.body.clone())?;
            entries.push(crate::retention::RetainedOperationEntryV1 {
                address,
                original_event: source.original_event.clone(),
            });
        }
        let layout = self.preview_retained_catalog_v1(&binding, entries)?;
        let planned_content_bytes =
            layout
                .content_references()
                .try_fold(0_u64, |total, reference| {
                    total
                        .checked_add(reference.byte_length())
                        .ok_or_else(|| recovery("retained layout byte count overflow"))
                })?;
        let preview = CurrentRetainedOperationsPreviewV1 {
            store_id: self.store_id,
            cut: acquired.cut.clone(),
            profile: acquired.profile.clone(),
            observed: selection.observed,
            layout,
            body_references: body_references.into_values().collect(),
            planned_content_bytes,
        };
        self.check_current_retained_operations_preview_v1(acquired, &preview)?;
        Ok(preview)
    }

    /// Source acquisition/checks are read-only. Only the catalog encoder itself
    /// is pure: current guards still perform physical source observations.
    pub fn preview_current_retained_operations_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        events: &[ResolvedCurrentEventV1],
    ) -> Result<CurrentRetainedOperationsPreviewV1, StoreError> {
        let mut selection = self.begin_current_retained_operations_v1(acquired)?;
        self.add_current_retained_operations_page_v1(acquired, &mut selection, events)?;
        self.finish_current_retained_operations_v1(acquired, selection)
    }

    pub fn check_current_retained_operations_preview_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        preview: &CurrentRetainedOperationsPreviewV1,
    ) -> Result<(), StoreError> {
        self.check_current_v2(acquired)?;
        if preview.store_id != self.store_id
            || preview.cut != acquired.cut
            || preview.profile != acquired.profile
        {
            return Err(changed(
                "retained preview belongs to another Store/cut/profile",
            ));
        }
        self.check_current_event_observations_iter_v1(
            acquired,
            preview
                .observed
                .values()
                .flat_map(|value| value.observations.iter()),
        )
    }

    /// Enumerates only the finite catalog reached through this cut's real B/E.
    /// It never scans or resolves all historical events/bodies.
    pub fn read_current_retained_operations_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
    ) -> Result<CurrentRetainedOperationsReadV1, StoreError> {
        self.check_current_v2(acquired)?;
        if acquired.partial.is_some() {
            return Err(recovery("partial cut cannot enumerate retained operations"));
        }
        let (catalog_reference, entries, observation) = if let Some((membership, reference)) =
            acquired.retirement_membership_v1().and_then(|membership| {
                membership
                    .catalog_reference()
                    .map(|reference| (membership, reference))
            }) {
            let binding = crate::retention::RetainedCatalogBindingV1::new(
                self,
                &acquired.profile,
                membership.source_cut(),
            )?;
            let catalog = self.read_retained_catalog_v1(reference, &binding)?;
            let (entries, observation) = self.read_retained_catalog_entries_v1(&catalog)?;
            (Some(reference.clone()), entries, observation)
        } else {
            (
                None,
                Vec::new(),
                crate::retention::RetainedCatalogObservationV1::default(),
            )
        };
        let read = CurrentRetainedOperationsReadV1 {
            store_id: self.store_id,
            cut: acquired.cut.clone(),
            profile: acquired.profile.clone(),
            catalog_reference,
            entries,
            observation: Arc::new(observation),
        };
        self.check_current_retained_operations_read_v1(acquired, &read)?;
        Ok(read)
    }

    pub fn check_current_retained_operations_read_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        read: &CurrentRetainedOperationsReadV1,
    ) -> Result<(), StoreError> {
        self.check_current_v2(acquired)?;
        if read.store_id != self.store_id
            || read.cut != acquired.cut
            || read.profile != acquired.profile
            || acquired
                .retirement_membership_v1()
                .and_then(CurrentRetirementMembershipV1::catalog_reference)
                != read.catalog_reference.as_ref()
        {
            return Err(changed(
                "retained enumeration belongs to another Store/cut/catalog",
            ));
        }
        self.check_retained_catalog_observation_v1(&read.observation)?;
        self.check_current_v2(acquired)
    }

    /// Reuse an acquired catalog's entries. Each call reads only this page's
    /// originals/bodies; it does not reload catalog pages, a locator or lag tail.
    /// This proves catalog originals, not uniqueness against the live history.
    /// Retirement selection must observe that history before accepting overlap.
    /// Source completeness costs a full catalog metadata check per page (P*G);
    /// the one shared Arc avoids copying G guards for every page/entry.
    pub fn read_current_retained_operation_page_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        read: &CurrentRetainedOperationsReadV1,
        offset: usize,
        limit: usize,
    ) -> Result<CurrentRetainedOperationPageV1, StoreError> {
        self.check_current_retained_operations_read_v1(acquired, read)?;
        if limit == 0 || offset > read.entries.len() {
            return Err(recovery("retained page offset/limit is invalid"));
        }
        let end = offset.saturating_add(limit).min(read.entries.len());
        if offset == end {
            return Ok(CurrentRetainedOperationPageV1 {
                events: Vec::new(),
                next_offset: None,
            });
        }
        let membership = acquired
            .retirement_membership_v1()
            .ok_or_else(|| recovery("retained page has no committed catalog membership"))?;
        let binding = crate::retention::RetainedCatalogBindingV1::new(
            self,
            &acquired.profile,
            membership.source_cut(),
        )?;
        let (originals, observation) =
            self.read_retained_catalog_original_page_v1(&binding, &read.entries[offset..end])?;
        let observation = Arc::new(observation);
        let mut events = Vec::with_capacity(originals.len());
        for original in originals {
            let (payload, source) =
                self.read_current_event_body_v1(&original.event, &original.envelope)?;
            events.push(ResolvedCurrentEventV1(Arc::new(
                ResolvedCurrentEventInner {
                    store_id: self.store_id,
                    cut: acquired.cut.clone(),
                    profile: acquired.profile.clone(),
                    event: original.event,
                    payload,
                    source,
                    range: None,
                    wire_sources: Some(CurrentEventWireSourcesV1::RetainedPage {
                        catalog: Arc::clone(&read.observation),
                        originals: Arc::clone(&observation),
                    }),
                },
            )));
        }
        self.check_resolved_current_events_v1(acquired, &events)?;
        Ok(CurrentRetainedOperationPageV1 {
            events,
            next_offset: (end < read.entries.len()).then_some(end),
        })
    }

    /// Content/artifact references come from the owners' same-cut semantic
    /// closure. Planned unpublished content must not be passed to this reader.
    pub fn resolve_current_retirement_closure_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        contents: &[ContentRefV1],
        artifacts: &[ArtifactRef],
    ) -> Result<CurrentRetirementClosureV1, StoreError> {
        self.check_current_v2(acquired)?;
        if acquired.partial.is_some() {
            return Err(recovery(
                "retirement closure requires a complete current cut",
            ));
        }
        let mut observed_contents = BTreeMap::new();
        for reference in contents {
            // Owner-local bounded reader; no Git segment batch/genesis walk.
            self.read_current_git_content_inner_v1(&mut observed_contents, reference, false)?;
        }
        let mut unique_artifacts = BTreeMap::<&str, &ArtifactRef>::new();
        for reference in artifacts {
            if let Some(prior) = unique_artifacts.get(reference.path.as_str()) {
                if *prior != reference {
                    return Err(recovery("retirement artifact has conflicting references"));
                }
            } else {
                unique_artifacts.insert(reference.path.as_str(), reference);
            }
        }
        let mut observed_artifacts = Vec::with_capacity(unique_artifacts.len());
        for reference in unique_artifacts.into_values() {
            let observed = self.inspect_current_artifact_inner_v2(acquired, reference)?;
            if observed.artifact().is_none() {
                return Err(recovery("required retirement artifact is missing"));
            }
            let path = self.path_from_relative(&reference.path)?;
            // Descriptor-relative observation also rejects multiply linked files.
            let stamp = self.io_scope.file_stamp(&path)?;
            if observed.guard.sources.last() != Some(&stamp) {
                return Err(changed(
                    "retirement artifact differs from its observed source",
                ));
            }
            observed_artifacts.push(observed);
        }
        let closure = CurrentRetirementClosureV1 {
            store_id: self.store_id,
            cut: acquired.cut.clone(),
            profile: acquired.profile.clone(),
            contents: observed_contents,
            artifacts: observed_artifacts,
            bases: Vec::new(),
            events: Vec::new(),
            path_observations: Vec::new(),
        };
        self.check_current_retirement_closure_v1(acquired, &closure)?;
        Ok(closure)
    }

    /// Keep only the sources of each already-qualified event page after App
    /// consumes its owner inputs. The final consumer checks the merged closure.
    pub fn observe_current_retirement_closure_events_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        closure: &mut CurrentRetirementClosureV1,
        events: &[ResolvedCurrentEventV1],
    ) -> Result<(), StoreError> {
        self.check_current_v2(acquired)?;
        if closure.store_id != self.store_id
            || closure.cut != acquired.cut
            || closure.profile != acquired.profile
        {
            return Err(changed(
                "event closure belongs to another Store/cut/profile",
            ));
        }
        closure
            .events
            .extend(self.observe_resolved_current_events_v1(acquired, events)?);
        self.check_current_v2(acquired)
    }

    /// Transfer the original namespace/frontier/dependency observations used
    /// by App admission. These guards add no retained artifacts or candidates.
    /// Cleanup may adjust them only for its own confirmed exact file removals.
    pub fn observe_current_retirement_closure_paths_v1<'a>(
        &self,
        acquired: &CurrentAcquisitionV2,
        closure: &mut CurrentRetirementClosureV1,
        directories: impl IntoIterator<Item = &'a CurrentDirectoryInspectionV2>,
        artifact_paths: impl IntoIterator<Item = &'a CurrentArtifactPathInspectionV2>,
        artifacts: impl IntoIterator<Item = &'a CurrentArtifactInspectionV2>,
    ) -> Result<(), StoreError> {
        self.check_current_v2(acquired)?;
        if closure.store_id != self.store_id
            || closure.cut != acquired.cut
            || closure.profile != acquired.profile
        {
            return Err(changed("path closure belongs to another Store/cut/profile"));
        }
        let guards = directories
            .into_iter()
            .map(|item| &item.guard)
            .chain(artifact_paths.into_iter().map(|item| &item.guard))
            .chain(artifacts.into_iter().map(|item| &item.guard));
        for guard in guards {
            self.check_current_path_guard_v2(acquired, guard)?;
            closure.path_observations.push(guard.clone());
        }
        self.check_current_v2(acquired)
    }

    pub fn check_current_retirement_closure_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        closure: &CurrentRetirementClosureV1,
    ) -> Result<(), StoreError> {
        self.check_current_v2(acquired)?;
        if closure.store_id != self.store_id
            || closure.cut != acquired.cut
            || closure.profile != acquired.profile
        {
            return Err(changed(
                "retirement closure belongs to another Store/cut/profile",
            ));
        }
        self.check_content_sources_v1(closure.contents.values().map(|content| &content.source))?;
        self.check_current_event_observations_iter_v1(
            acquired,
            closure
                .events
                .iter()
                .chain(closure.bases.iter().map(|base| &base.event)),
        )?;
        for base in &closure.bases {
            self.check_current_retirement_base_protection_v1(base)?;
        }
        for observation in &closure.path_observations {
            self.check_current_path_guard_v2(acquired, observation)?;
        }
        for artifact in &closure.artifacts {
            self.check_current_path_guard_v2(acquired, &artifact.guard)?;
            let stamp = self
                .io_scope
                .file_stamp(&self.path_from_relative(&artifact.reference.path)?)?;
            if artifact.guard.sources.last() != Some(&stamp) {
                return Err(changed("retirement artifact source changed"));
            }
        }
        self.check_current_v2(acquired)
    }

    /// Enumerate only the known current/segment namespaces. Historical base
    /// headers wait for an actual source event supplied by the history stream.
    /// This does not scan arbitrary repository paths or infer membership from
    /// a filename/checksum. Content and artifact closure arrives separately.
    pub fn begin_current_retirement_inventory_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        history: &CurrentRetirementHistoryBoundaryV1,
    ) -> Result<CurrentRetirementInventoryV1, StoreError> {
        self.check_prepared_retirement_history_boundary_v1(acquired, history)?;
        if acquired.partial.is_some()
            || acquired.used_previous
            || acquired.retirement_publication_required()
        {
            return Err(recovery(
                "retirement inventory requires completed current publication",
            ));
        }
        let mut inventory = CurrentRetirementInventoryV1 {
            store_id: self.store_id,
            cut: acquired.cut.clone(),
            profile: acquired.profile.clone(),
            history_before: history.before()?,
            history_start: history.position(),
            source_active_ordinal: acquired.active_segment_ordinal(),
            rotation_required: acquired.segment_source.active_stamp.length != 0,
            directories: Vec::new(),
            files: BTreeMap::new(),
            content_ancestors: BTreeMap::new(),
            artifact_guards: BTreeMap::new(),
            pending_bases: BTreeMap::new(),
            unproved: BTreeSet::new(),
            segment_reads: history.reads.clone(),
        };
        let current = self.inspect_current_directory_inner_v2(acquired, ".keelume/current-v3")?;
        let segments = self.inspect_current_directory_inner_v2(acquired, ".keelume/segments-v1")?;
        if let Some(membership) = acquired.retirement_membership_v1() {
            self.inventory_retirement_membership_v1(acquired, &mut inventory, membership)?;
        }
        for entry in current.entries().unwrap_or(&[]) {
            let relative = format!(".keelume/{CURRENT}/{}", entry.name());
            if inventory.files.contains_key(&relative) {
                continue;
            }
            if entry.kind() != CurrentDirectoryEntryKindV2::File {
                inventory.unproved.insert(relative);
                continue;
            }
            let path = self.path_from_relative(&relative)?;
            if entry.name() == "pointer.json" {
                let bytes = self.current_read_tracked(&path, &mut Vec::new())?;
                let pointer = self.decode_current_pointer_bytes(&acquired.profile, &bytes)?;
                if acquired.pointer.as_ref().is_none_or(|observed| {
                    observed.current != pointer.current || observed.previous != pointer.previous
                }) {
                    return Err(changed("inventory pointer differs from acquired current"));
                }
                self.inventory_file_v1(
                    &mut inventory,
                    &relative,
                    CurrentRetirementFileRoleV1::CurrentPointer,
                    sha256(&bytes),
                    true,
                    true,
                )?;
            } else if entry.name().starts_with("base-") && entry.name().ends_with(".json") {
                let bytes = self.current_read_tracked(&path, &mut Vec::new())?;
                check_current_control_size_v3(&bytes)?;
                let base: Base = decode_document(&bytes)?;
                self.check_current_envelope(
                    base.schema_version,
                    &base.protocol,
                    &base.generation_id,
                    &base.project_id,
                    &base.profile,
                    &acquired.profile,
                )?;
                let coordinate = BaseCoordinate {
                    path: relative.clone(),
                    digest: sha256(&bytes).as_str().to_owned(),
                    anchor: base.anchor,
                    resume_at: base.resume_at,
                };
                self.current_base_path(&coordinate)?;
                if coordinate.anchor.sequence > acquired.head.sequence
                    || coordinate.anchor.byte_boundary > acquired.head.byte_boundary
                {
                    return Err(recovery(
                        "historical base is beyond the acquired source cut",
                    ));
                }
                let digest = coordinate
                    .anchor
                    .event()?
                    .ok_or_else(|| recovery("historical base has an empty anchor"))?;
                let stamp = self.io_scope.file_stamp(&path)?;
                inventory
                    .pending_bases
                    .entry(digest)
                    .or_default()
                    .push(CurrentRetirementPendingBaseV1 { coordinate, stamp });
            } else {
                // Prepared B or copied E alone cannot establish a committed member.
                inventory.unproved.insert(relative);
            }
        }
        let floor = acquired
            .retirement_membership_v1()
            .and_then(|member| member.base.retention.as_ref())
            .map_or(0, |retention| retention.history.first_retained_ordinal);
        if inventory.history_start.ordinal < floor {
            return Err(recovery(
                "retirement inventory cannot move history before its installed floor",
            ));
        }
        let active = acquired.active_segment_ordinal();
        for ordinal in floor..=active {
            let (_, seal) = self.segment_start_v1(
                &acquired.segment_source,
                ordinal,
                &mut inventory.segment_reads,
            )?;
            let prefix = if let Some(seal) = &seal {
                &seal.prefix
            } else {
                acquired
                    .segment_reads
                    .prefixes
                    .get(&ordinal)
                    .ok_or_else(|| {
                        recovery("active inventory lacks its complete prefix observation")
                    })?
            };
            let data_path = segments::data_relative(ordinal);
            let required = ordinal >= inventory.history_start.ordinal;
            let already_checked = acquired.segment_reads.prefixes.get(&ordinal) == Some(prefix);
            self.inventory_file_v1(
                &mut inventory,
                &data_path,
                CurrentRetirementFileRoleV1::SegmentData,
                prefix.bytes_digest.clone(),
                required,
                already_checked,
            )?;
            if inventory.files[&data_path].stamp.length != prefix.byte_length {
                return Err(changed(
                    "inventory segment length differs from its linked prefix",
                ));
            }
            if let Some(seal) = seal {
                self.inventory_file_v1(
                    &mut inventory,
                    &segments::seal_relative(ordinal),
                    CurrentRetirementFileRoleV1::SegmentSeal,
                    seal.raw_digest,
                    required,
                    true,
                )?;
            }
        }
        self.inventory_file_v1(
            &mut inventory,
            ".keelume/segments-v1/head.json",
            CurrentRetirementFileRoleV1::SegmentHead,
            acquired.segment_source.head.raw_digest.clone(),
            true,
            true,
        )?;
        for entry in segments.entries().unwrap_or(&[]) {
            let path = format!(".keelume/segments-v1/{}", entry.name());
            if !inventory.files.contains_key(&path) {
                // Includes files below the installed floor: a prior committed
                // cleanup observation must settle them, never ordinal guessing.
                inventory.unproved.insert(path);
            }
        }
        inventory.directories.extend([current, segments]);
        self.check_current_retirement_inventory_v1(acquired, &inventory)?;
        Ok(inventory)
    }

    fn inventory_file_v1(
        &self,
        inventory: &mut CurrentRetirementInventoryV1,
        relative: &str,
        role: CurrentRetirementFileRoleV1,
        raw_digest: Sha256Digest,
        history_required: bool,
        bytes_checked: bool,
    ) -> Result<(), StoreError> {
        let stamp = self
            .io_scope
            .file_stamp(&self.path_from_relative(relative)?)?;
        if let Some(prior) = inventory.files.get_mut(relative) {
            if prior.role != role || prior.raw_digest != raw_digest || prior.stamp != stamp {
                return Err(changed(
                    "inventory member has conflicting physical observations",
                ));
            }
            prior.history_required |= history_required;
            prior.bytes_checked |= bytes_checked;
        } else {
            inventory.files.insert(
                relative.to_owned(),
                CurrentRetirementInventoryMemberV1 {
                    role,
                    raw_digest,
                    stamp,
                    history_required,
                    bytes_checked,
                },
            );
        }
        inventory.unproved.remove(relative);
        Ok(())
    }

    fn inventory_content_sources_v1(
        &self,
        inventory: &mut CurrentRetirementInventoryV1,
        sources: &[ContentSourceV1],
        chunks: &[CurrentGitChunkV3],
    ) -> Result<(), StoreError> {
        self.check_content_sources_v1(sources.iter())?;
        for source in sources {
            for ancestor in &source.ancestor_stamps {
                if let Some(prior) = inventory.content_ancestors.get(&ancestor.relative_path) {
                    if prior.device_id != ancestor.device_id
                        || prior.inode != ancestor.inode
                        || prior.file_kind != ancestor.file_kind
                    {
                        return Err(changed("inventory content ancestry changed"));
                    }
                } else {
                    inventory
                        .content_ancestors
                        .insert(ancestor.relative_path.clone(), ancestor.clone());
                }
            }
        }
        let expected: BTreeMap<_, _> = sources
            .iter()
            .flat_map(|source| source.chunk_stamps.iter())
            .map(|stamp| (stamp.relative_path.as_str(), stamp))
            .collect();
        for chunk in chunks {
            self.inventory_file_v1(
                inventory,
                chunk.path.as_str(),
                CurrentRetirementFileRoleV1::ContentChunk,
                chunk.raw_digest.clone(),
                false,
                true,
            )?;
            if inventory.files[chunk.path.as_str()].stamp.length != chunk.byte_length
                || expected.get(chunk.path.as_str()).copied()
                    != Some(&inventory.files[chunk.path.as_str()].stamp)
            {
                return Err(changed(
                    "inventory chunk length differs from its complete content read",
                ));
            }
        }
        Ok(())
    }

    fn inventory_retirement_membership_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        inventory: &mut CurrentRetirementInventoryV1,
        membership: &CurrentRetirementMembershipV1,
    ) -> Result<(), StoreError> {
        self.check_current_retirement_membership_inner_v1(membership, None)?;
        let base = &membership.base;
        self.inventory_file_v1(
            inventory,
            &base.stamp.relative_path,
            CurrentRetirementFileRoleV1::RetirementBase,
            base.transition.base_digest().clone(),
            false,
            true,
        )?;
        if inventory.files[&base.stamp.relative_path].stamp != base.stamp {
            return Err(changed("inventory retirement base changed"));
        }
        self.inventory_content_sources_v1(inventory, &base.content_sources, &base.content_chunks)?;
        let body = CurrentEventEnvelopeV1::from_payload(&membership.decision_event.payload)
            .map_err(recovery)?
            .body;
        let closure =
            self.resolve_current_retirement_closure_v1(acquired, &[body], base.dependencies())?;
        self.observe_current_retirement_inventory_closure_v1(acquired, inventory, &closure)?;
        if let Some(source) = &membership.anchor_source {
            let bytes = self.current_read_tracked(
                &self.root.as_path().join(&source.relative_path),
                &mut Vec::new(),
            )?;
            self.inventory_file_v1(
                inventory,
                &source.relative_path,
                CurrentRetirementFileRoleV1::RetirementAnchor,
                sha256(&bytes),
                false,
                true,
            )?;
            if inventory.files[&source.relative_path].stamp != *source {
                return Err(changed("inventory retirement anchor changed"));
            }
        }
        if let Some((source, reads)) = &membership.canonical_source {
            self.check_segment_source_v1(source)?;
            for stamp in reads.stamps.values() {
                inventory.segment_reads.insert(stamp.clone())?;
            }
        }
        self.check_current_retirement_membership_inner_v1(membership, None)
    }

    /// Use the caller's already acquired history pages to qualify historical
    /// ordinary bases. No per-base locator lookup or original-segment rescan.
    pub fn observe_current_retirement_inventory_events_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        inventory: &mut CurrentRetirementInventoryV1,
        events: &[ResolvedCurrentEventV1],
    ) -> Result<(), StoreError> {
        self.check_current_retirement_inventory_binding_v1(acquired, inventory)?;
        self.check_resolved_current_events_v1(acquired, events)?;
        for event in events {
            let Some(range) = event.event_range() else {
                continue;
            };
            let Some(candidates) = inventory
                .pending_bases
                .get(&event.event().event_digest)
                .cloned()
            else {
                continue;
            };
            let (start, _) = self.segment_start_v1(
                &acquired.segment_source,
                range.ordinal,
                &mut inventory.segment_reads,
            )?;
            for pending in candidates {
                let coordinate = &pending.coordinate;
                if coordinate.anchor.range.physical() != *range
                    || coordinate.anchor.sequence != event.event().sequence
                    || start
                        .before
                        .encoded_byte_count
                        .checked_add(range.byte_boundary)
                        != Some(coordinate.anchor.byte_boundary)
                    || start
                        .before
                        .encoded_byte_count
                        .checked_add(range.byte_offset)
                        != Some(coordinate.anchor.byte_offset)
                {
                    return Err(recovery(
                        "historical base coordinate differs from actual event source",
                    ));
                }
                let path = self.current_base_path(coordinate)?;
                if self.io_scope.file_stamp(&path)? != pending.stamp {
                    return Err(changed(
                        "historical base changed after inventory enumeration",
                    ));
                }
                let bytes = self.current_read_tracked(&path, &mut Vec::new())?;
                let loaded =
                    self.decode_current_base_bytes(coordinate, &acquired.profile, &bytes)?;
                if loaded.event != *event.event() {
                    return Err(recovery(
                        "historical base original differs from its canonical source",
                    ));
                }
                self.inventory_file_v1(
                    inventory,
                    &coordinate.path,
                    CurrentRetirementFileRoleV1::OrdinaryBase,
                    sha256(&bytes),
                    false,
                    true,
                )?;
                if inventory.files[&coordinate.path].stamp != pending.stamp {
                    return Err(changed(
                        "historical base changed during inventory qualification",
                    ));
                }
                self.inventory_content_sources_v1(
                    inventory,
                    &loaded.content_sources,
                    &loaded.content_chunks,
                )?;
                let closure = self.resolve_current_retirement_closure_v1(
                    acquired,
                    &[],
                    &loaded.dependencies,
                )?;
                self.observe_current_retirement_inventory_closure_v1(
                    acquired, inventory, &closure,
                )?;
                if let Some(membership) = &loaded.retirement {
                    self.inventory_retirement_membership_v1(acquired, inventory, membership)?;
                }
                // Drop this historical owner state and its raw content here.
            }
            inventory.pending_bases.remove(&event.event().event_digest);
        }
        self.check_resolved_current_events_v1(acquired, events)
    }

    /// The owner/App selects semantic references. Store adds their physically
    /// verified files to the inventory; this does not select a deletion policy.
    pub fn observe_current_retirement_inventory_closure_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        inventory: &mut CurrentRetirementInventoryV1,
        closure: &CurrentRetirementClosureV1,
    ) -> Result<(), StoreError> {
        self.check_current_retirement_inventory_binding_v1(acquired, inventory)?;
        self.check_current_retirement_closure_v1(acquired, closure)?;
        for content in closure.contents.values() {
            self.inventory_content_sources_v1(
                inventory,
                std::slice::from_ref(&content.source),
                &content.chunks,
            )?;
        }
        for artifact in &closure.artifacts {
            self.inventory_file_v1(
                inventory,
                &artifact.reference.path,
                CurrentRetirementFileRoleV1::Artifact,
                artifact.reference.raw_digest.clone(),
                false,
                true,
            )?;
            if artifact.guard.sources.last()
                != Some(&inventory.files[&artifact.reference.path].stamp)
            {
                return Err(changed("inventory artifact changed during observation"));
            }
            inventory
                .artifact_guards
                .entry(artifact.reference.path.clone())
                .or_insert_with(|| artifact.guard.clone());
        }
        for base in &closure.bases {
            self.inventory_current_retirement_base_protection_v1(inventory, base)?;
        }
        self.check_current_retirement_closure_v1(acquired, closure)
    }

    fn check_current_retirement_inventory_binding_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        inventory: &CurrentRetirementInventoryV1,
    ) -> Result<(), StoreError> {
        if inventory.store_id != self.store_id
            || inventory.cut != acquired.cut
            || inventory.profile != acquired.profile
        {
            return Err(changed(
                "retirement inventory belongs to another Store/cut/profile",
            ));
        }
        Ok(())
    }

    pub fn check_current_retirement_inventory_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        inventory: &CurrentRetirementInventoryV1,
    ) -> Result<(), StoreError> {
        self.check_current_v2(acquired)?;
        self.check_current_retirement_inventory_binding_v1(acquired, inventory)?;
        for directory in &inventory.directories {
            self.check_current_path_guard_v2(acquired, &directory.guard)?;
        }
        for artifact in inventory.artifact_guards.values() {
            self.check_current_path_guard_v2(acquired, artifact)?;
        }
        for ancestor in inventory.content_ancestors.values() {
            let current = self
                .io_scope
                .directory_stamp(&self.root.as_path().join(&ancestor.relative_path))?;
            if current.device_id != ancestor.device_id
                || current.inode != ancestor.inode
                || current.file_kind != ancestor.file_kind
            {
                return Err(changed("retirement inventory ancestor changed"));
            }
        }
        for (path, file) in &inventory.files {
            if self.io_scope.file_stamp(&self.path_from_relative(path)?)? != file.stamp {
                return Err(changed("retirement inventory member changed"));
            }
        }
        self.check_segment_read_set_v1(&inventory.segment_reads)?;
        self.check_current_v2(acquired)
    }

    /// Complete whole-file data checks where a bounded history page only proved
    /// an event range. This is one streaming raw checksum pass, not owner replay.
    /// Unknown paths and unproved bases remain explicit and are never deletion candidates.
    pub fn finish_current_retirement_inventory_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        mut inventory: CurrentRetirementInventoryV1,
    ) -> Result<CurrentRetirementInventoryV1, StoreError> {
        self.check_current_retirement_inventory_v1(acquired, &inventory)?;
        for (relative, member) in &mut inventory.files {
            if member.bytes_checked {
                continue;
            }
            self.check_current_retirement_file_bytes_v1(
                relative,
                &member.stamp,
                &member.raw_digest,
            )?;
            member.bytes_checked = true;
        }
        self.check_current_retirement_inventory_v1(acquired, &inventory)?;
        Ok(inventory)
    }

    fn current_retirement_cleanup_binding_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        history_before: &SegmentCut,
        history_start: &SegmentPosition,
    ) -> Result<crate::retention::RetirementCleanupBindingV1, StoreError> {
        Ok(crate::retention::RetirementCleanupBindingV1 {
            generation_id: self.generation_id().clone(),
            profile: acquired.profile.clone(),
            source: acquired.head.logical()?,
            history_before: history_before.clone(),
            history_start: history_start.clone(),
        })
    }

    fn check_current_retirement_cleanup_entry_v1(
        &self,
        entry: &crate::retention::RetirementCleanupEntryV1,
        binding: &crate::retention::RetirementCleanupBindingV1,
    ) -> Result<(), StoreError> {
        self.path_from_relative(&entry.path)?;
        crate::retention::check_cleanup_entry_v1(entry, binding)?;
        if entry.path == self.project_artifact().reference.path {
            return Err(recovery("cleanup path/role/history/availability differs"));
        }
        Ok(())
    }

    fn current_retirement_cleanup_entries_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        inventory: &CurrentRetirementInventoryV1,
        required: &CurrentRetirementClosureV1,
        planned: &[ContentRefV1],
    ) -> Result<Vec<crate::retention::RetirementCleanupEntryV1>, StoreError> {
        self.check_current_retirement_inventory_v1(acquired, inventory)?;
        self.check_current_retirement_closure_v1(acquired, required)?;
        if inventory.files.values().any(|member| !member.bytes_checked) {
            return Err(recovery(
                "cleanup requires a finished physical source inventory",
            ));
        }
        let binding = self.current_retirement_cleanup_binding_v1(
            acquired,
            &inventory.history_before,
            &inventory.history_start,
        )?;
        let mut protected = BTreeSet::<String>::new();
        protected.insert(self.project_artifact().reference.path.clone());
        for file in required.files() {
            protected.insert(file.path().to_owned());
        }
        for reference in planned {
            for ordinal in 0..reference.chunk_count() {
                let path = self.content_chunk_path_v1(reference, ordinal)?;
                protected.insert(
                    path.strip_prefix(self.root.as_path())
                        .map_err(recovery)?
                        .to_str()
                        .ok_or_else(|| recovery("non-UTF8 planned content path"))?
                        .to_owned(),
                );
            }
        }
        let mut entries = BTreeMap::new();
        for (path, member) in &inventory.files {
            if member.history_required || protected.contains(path) {
                continue;
            }
            let Some(role) = member.role.cleanup_name() else {
                continue;
            };
            let entry = crate::retention::RetirementCleanupEntryV1 {
                path: path.clone(),
                role: role.into(),
                raw_digest: member.raw_digest.clone(),
                byte_length: member.stamp.length,
                after_rotation: false,
            };
            self.check_current_retirement_cleanup_entry_v1(&entry, &binding)?;
            entries.insert(path.clone(), entry);
        }
        if inventory.rotation_required
            && inventory.source_active_ordinal < inventory.history_start.ordinal
        {
            let path = segments::seal_relative(inventory.source_active_ordinal);
            if !inventory.files.contains_key(&path) {
                let prefix = acquired
                    .segment_reads
                    .prefixes
                    .get(&inventory.source_active_ordinal)
                    .ok_or_else(|| recovery("planned rotation lacks its complete active prefix"))?;
                if prefix.through != acquired.head.logical()? {
                    return Err(recovery("planned rotation prefix differs from source C"));
                }
                let (seal, bytes) = self.encode_segment_seal_v1(prefix)?;
                let entry = crate::retention::RetirementCleanupEntryV1 {
                    path: path.clone(),
                    role: "segment_seal".into(),
                    raw_digest: seal.raw_digest,
                    byte_length: bytes.len() as u64,
                    after_rotation: true,
                };
                self.check_current_retirement_cleanup_entry_v1(&entry, &binding)?;
                entries.insert(path, entry);
            }
        }
        self.check_current_retirement_inventory_v1(acquired, inventory)?;
        self.check_current_retirement_closure_v1(acquired, required)?;
        Ok(entries.into_values().collect())
    }

    pub fn preview_current_retirement_cleanup_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        inventory: &CurrentRetirementInventoryV1,
        required: &CurrentRetirementClosureV1,
        planned: &[ContentRefV1],
    ) -> Result<CurrentRetirementCleanupPreviewV1, StoreError> {
        let entries =
            self.current_retirement_cleanup_entries_v1(acquired, inventory, required, planned)?;
        let binding = self.current_retirement_cleanup_binding_v1(
            acquired,
            &inventory.history_before,
            &inventory.history_start,
        )?;
        let layout = self.preview_retirement_cleanup_layout_v1(binding, entries)?;
        self.check_current_v2(acquired)?;
        Ok(CurrentRetirementCleanupPreviewV1 {
            store_id: self.store_id,
            cut: acquired.cut.clone(),
            profile: acquired.profile.clone(),
            layout,
        })
    }

    pub fn check_current_retirement_cleanup_preview_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        preview: &CurrentRetirementCleanupPreviewV1,
        inventory: &CurrentRetirementInventoryV1,
        required: &CurrentRetirementClosureV1,
        planned: &[ContentRefV1],
    ) -> Result<(), StoreError> {
        if preview.store_id != self.store_id
            || preview.cut != acquired.cut
            || preview.profile != acquired.profile
        {
            return Err(changed(
                "cleanup preview belongs to another Store/cut/profile",
            ));
        }
        let entries =
            self.current_retirement_cleanup_entries_v1(acquired, inventory, required, planned)?;
        if entries != preview.layout.entries() {
            return Err(changed("cleanup protected difference changed"));
        }
        Ok(())
    }

    pub fn publish_current_retirement_cleanup_v1(
        &self,
        lease: &WriterLease,
        acquired: &CurrentAcquisitionV2,
        preview: &CurrentRetirementCleanupPreviewV1,
        inventory: &CurrentRetirementInventoryV1,
        required: &CurrentRetirementClosureV1,
        planned: &[ContentRefV1],
    ) -> Result<PreparedCurrentRetirementCleanupV1, StoreError> {
        self.validate_writer_lease(lease)?;
        self.check_current_retirement_cleanup_preview_v1(
            acquired, preview, inventory, required, planned,
        )?;
        let observation = self.publish_retirement_cleanup_layout_v1(lease, &preview.layout)?;
        self.check_current_retirement_cleanup_preview_v1(
            acquired, preview, inventory, required, planned,
        )?;
        Ok(PreparedCurrentRetirementCleanupV1 {
            store_id: self.store_id,
            cut: acquired.cut.clone(),
            profile: acquired.profile.clone(),
            reference: preview.reference().clone(),
            observation,
        })
    }

    pub fn check_prepared_current_retirement_cleanup_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        prepared: &PreparedCurrentRetirementCleanupV1,
    ) -> Result<(), StoreError> {
        self.check_current_v2(acquired)?;
        if prepared.store_id != self.store_id
            || prepared.cut != acquired.cut
            || prepared.profile != acquired.profile
        {
            return Err(changed(
                "prepared cleanup belongs to another Store/cut/profile",
            ));
        }
        self.check_retained_catalog_observation_v1(&prepared.observation)?;
        self.check_current_v2(acquired)
    }

    /// Resolve only the latest actual retirement membership's E. This path
    /// uses its already-qualified exact canonical range, never the locator.
    /// Historical operation lookup retains its ordinary locator checks.
    pub fn read_current_retirement_decision_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
    ) -> Result<Option<ResolvedCurrentEventV1>, StoreError> {
        self.check_current_v2(acquired)?;
        let Some(membership) = acquired.retirement_membership_v1() else {
            return Ok(None);
        };
        let mut reads = SegmentReadSetV1::default();
        let event =
            self.read_current_anchor(acquired, &membership.coordinate.anchor, &mut reads)?;
        if event != membership.decision_event {
            return Err(changed(
                "retirement decision differs from its actual membership",
            ));
        }
        let resolved = ResolvedCurrentEventV1(Arc::new(ResolvedCurrentEventInner {
            store_id: self.store_id,
            cut: acquired.cut.clone(),
            profile: acquired.profile.clone(),
            event,
            payload: membership.decision_payload.clone(),
            source: membership.decision_body_source.clone(),
            range: Some(membership.coordinate.anchor.range.physical()),
            wire_sources: Some(CurrentEventWireSourcesV1::Complete(Arc::new(reads))),
        }));
        self.check_resolved_current_event_v1(acquired, &resolved)?;
        Ok(Some(resolved))
    }

    /// Read the current membership's original plan and D once. An empty
    /// demand still validates every page and retains its physical sources.
    pub fn read_current_retired_git_versions_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        demanded: &BTreeSet<keelume_model::current::RetiredGitVersionKeyV1>,
    ) -> Result<Option<CurrentRetiredGitVersionsReadV1>, StoreError> {
        self.check_current_v2(acquired)?;
        let Some(membership) = acquired.retirement_membership_v1() else {
            return Ok(None);
        };
        self.check_current_retirement_membership_inner_v1(membership, None)?;
        let (plan, plan_source) = self.read_retirement_plan_content_v1(membership.plan())?;
        self.check_current_membership_retirement_plan_v1(acquired, membership, plan.core())?;
        let binding = keelume_model::current::RetiredGitVersionsBindingV1::from_plan(
            self.current_wire_binding_v1(&acquired.profile)?.project_id,
            plan.core(),
        );
        let (rows, contents) = if let Some(reference) = plan.retired_versions() {
            self.read_retired_versions_v1(&binding, reference, demanded)?
        } else {
            // An explicit V1 has no D. Missing/corrupt V2 content never takes
            // this branch, and local side files cannot supply its evidence.
            (
                Vec::new(),
                crate::retention::RetainedCatalogObservationV1::default(),
            )
        };
        let read = CurrentRetiredGitVersionsReadV1 {
            store_id: self.store_id,
            cut: acquired.cut.clone(),
            profile: acquired.profile.clone(),
            demanded: demanded.clone(),
            binding,
            rows,
            prior: CurrentRetiredGitVersionsPriorV1 {
                plan: membership.plan().clone(),
                plan_source,
                contents,
            },
        };
        self.check_current_retired_git_versions_read_v1(acquired, &read)?;
        Ok(Some(read))
    }

    fn check_current_retired_git_versions_prior_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        prior: &CurrentRetiredGitVersionsPriorV1,
    ) -> Result<(), StoreError> {
        let membership = acquired
            .retirement_membership_v1()
            .filter(|member| member.plan() == &prior.plan)
            .ok_or_else(|| changed("D predecessor is no longer the acquired membership"))?;
        self.check_current_retirement_membership_inner_v1(membership, None)?;
        self.check_content_source_v1(&prior.plan_source)?;
        self.check_retained_catalog_observation_v1(&prior.contents)
    }

    fn check_current_retired_git_versions_read_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        read: &CurrentRetiredGitVersionsReadV1,
    ) -> Result<(), StoreError> {
        self.check_current_v2(acquired)?;
        if read.store_id != self.store_id
            || read.cut != acquired.cut
            || read.profile != acquired.profile
        {
            return Err(changed("D read belongs to another Store/cut/profile"));
        }
        self.check_current_retired_git_versions_prior_v1(acquired, &read.prior)?;
        self.check_current_v2(acquired)
    }

    /// Reuse verified plan/descriptor/page sources without reading raw content
    /// again. All these bounded formats fit one physical content chunk.
    pub fn current_retired_git_versions_closure_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        read: &CurrentRetiredGitVersionsReadV1,
    ) -> Result<CurrentRetirementClosureV1, StoreError> {
        self.check_current_retired_git_versions_read_v1(acquired, read)?;
        let mut contents = BTreeMap::new();
        for (reference, source) in std::iter::once((&read.prior.plan, &read.prior.plan_source))
            .chain(read.prior.contents.content_observations())
        {
            let path = Self::content_chunk_relative_path_v1(reference, 0)?;
            if reference.chunk_count() != 1
                || source.chunk_stamps.len() != 1
                || source.chunk_stamps[0].relative_path != path.as_str()
                || source.chunk_stamps[0].length != reference.byte_length()
            {
                return Err(recovery(
                    "bounded D/plan source is not its complete single chunk",
                ));
            }
            let content = EventBodyContentObservationV1 {
                reference: reference.clone(),
                source: source.clone(),
                chunks: vec![CurrentGitChunkV3 {
                    path,
                    raw_digest: reference.digest().clone(),
                    byte_length: reference.byte_length(),
                }],
            };
            if contents
                .insert(reference.digest().clone(), content)
                .is_some()
            {
                return Err(recovery("D/plan closure repeats a content identity"));
            }
        }
        let closure = CurrentRetirementClosureV1 {
            store_id: self.store_id,
            cut: acquired.cut.clone(),
            profile: acquired.profile.clone(),
            contents,
            artifacts: Vec::new(),
            bases: Vec::new(),
            events: Vec::new(),
            path_observations: Vec::new(),
        };
        self.check_current_retirement_closure_v1(acquired, &closure)?;
        Ok(closure)
    }

    pub fn begin_current_retired_git_versions_v1<'a>(
        &self,
        acquired: &'a CurrentAcquisitionV2,
        inventory: &'a CurrentRetirementInventoryV1,
        cleanup: &'a CurrentRetirementCleanupPreviewV1,
        demanded: &'a BTreeSet<keelume_model::current::RetiredGitVersionKeyV1>,
        previous: Option<CurrentRetiredGitVersionsReadV1>,
    ) -> Result<CurrentRetiredGitVersionsSelectionV1<'a>, StoreError> {
        self.check_current_retirement_inventory_v1(acquired, inventory)?;
        let cleanup_binding = self.current_retirement_cleanup_binding_v1(
            acquired,
            &inventory.history_before,
            &inventory.history_start,
        )?;
        if cleanup.store_id != self.store_id
            || cleanup.cut != acquired.cut
            || cleanup.profile != acquired.profile
            || cleanup.layout.binding() != &cleanup_binding
            || inventory.files.values().any(|member| !member.bytes_checked)
            || acquired.partial.is_some()
            || acquired.used_previous
        {
            return Err(recovery(
                "D requires a finished same-cut inventory and cleanup",
            ));
        }
        let binding = keelume_model::current::RetiredGitVersionsBindingV1 {
            generation_id: self.generation_id().clone(),
            project_id: self.current_wire_binding_v1(&acquired.profile)?.project_id,
            profile: acquired.profile.clone(),
            source: acquired.head.logical()?,
            history_before: inventory.history_before.clone(),
            history_start: inventory.history_start.clone(),
        };
        crate::retention::check_retired_versions_binding(&binding)?;
        let mut rows = BTreeMap::new();
        let mut prior = None;
        if previous.is_some() != acquired.retirement_membership_v1().is_some() {
            return Err(recovery(
                "D selection requires the actual preceding membership read",
            ));
        }
        if let Some(previous) = previous {
            self.check_current_retired_git_versions_read_v1(acquired, &previous)?;
            if previous.demanded != *demanded {
                return Err(recovery(
                    "D predecessor read used a different demanded key set",
                ));
            }
            let old = &previous.binding;
            if old.history_before.sequence > binding.history_before.sequence
                || old.history_before.encoded_byte_count > binding.history_before.encoded_byte_count
                || (old.history_before.sequence == binding.history_before.sequence
                    && old.history_before != binding.history_before)
                || old.history_start.ordinal > binding.history_start.ordinal
            {
                return Err(recovery(
                    "D history boundary moved backwards or changed at the same cut",
                ));
            }
            for row in previous.rows {
                crate::retention::check_retired_version(&binding, &row)?;
                rows.insert(row.key.clone(), row);
            }
            prior = Some(previous.prior);
        }
        let pending = demanded
            .iter()
            .filter(|key| {
                key.mode == 0o100644
                    && cleanup
                        .layout
                        .entries()
                        .binary_search_by(|entry| entry.path.as_str().cmp(key.path.as_str()))
                        .is_ok_and(|index| !cleanup.layout.entries()[index].after_rotation)
            })
            .cloned()
            .collect();
        let batch = self.begin_current_git_source_batch_v1(acquired)?;
        let selection = CurrentRetiredGitVersionsSelectionV1 {
            acquired,
            inventory,
            cleanup,
            demanded,
            pending,
            binding,
            rows,
            sources: CurrentRetiredGitVersionsSourcesV1 { batch, prior },
        };
        self.check_current_retired_git_versions_sources_v1(acquired, &selection.sources)?;
        Ok(selection)
    }

    /// Returns whether this exact demanded key has a verified disappearance
    /// explanation. A noncandidate version remains outside D.
    pub fn observe_current_retired_git_version_v1(
        &self,
        selection: &mut CurrentRetiredGitVersionsSelectionV1<'_>,
        key: &keelume_model::current::RetiredGitVersionKeyV1,
        git_bytes: &[u8],
    ) -> Result<bool, StoreError> {
        use keelume_model::current::{
            RetiredGitFileV1, RetiredGitSegmentPrefixV1, RetiredGitVersionRoleV1,
            RetiredGitVersionV1,
        };
        self.check_current_git_batch_binding_v1(selection.acquired, &selection.sources.batch)?;
        if !selection.demanded.contains(key) {
            return Err(recovery("D observation was not demanded"));
        }
        if key.byte_length != git_bytes.len() as u64 || key.raw_digest != sha256(git_bytes) {
            return Err(recovery(
                "demanded Git key differs from supplied actual bytes",
            ));
        }
        let carried = selection.rows.contains_key(key);
        if key.mode != 0o100644 {
            return Ok(carried);
        }
        let entries = selection.cleanup.layout.entries();
        let Ok(index) =
            entries.binary_search_by(|entry| entry.path.as_str().cmp(key.path.as_str()))
        else {
            return Ok(carried);
        };
        let cleanup = &entries[index];
        if cleanup.after_rotation {
            return Ok(carried);
        }
        let member = selection
            .inventory
            .files
            .get(key.path.as_str())
            .ok_or_else(|| recovery("existing cleanup row has no source inventory member"))?;
        let role = member
            .role
            .retired_version_role()
            .ok_or_else(|| recovery("protected inventory role cannot produce D"))?;
        if !member.bytes_checked
            || member.history_required
            || member.role.cleanup_name() != Some(cleanup.role.as_str())
            || member.raw_digest != cleanup.raw_digest
            || member.stamp.length != cleanup.byte_length
        {
            return Err(recovery("cleanup and physical inventory differ"));
        }
        let segment_prefix = if role == RetiredGitVersionRoleV1::SegmentData {
            let ordinal = segments::parse_data_path(key.path.as_str())
                .ok_or_else(|| recovery("D segment path has no ordinal"))?;
            self.segment_start_v1(
                &selection.acquired.segment_source,
                ordinal,
                Arc::make_mut(&mut selection.sources.batch.set),
            )?;
            let canonical = self.read_current_git_source_file_in_batch_v1(
                selection.acquired,
                &mut selection.sources.batch,
                &key.path,
            )?;
            if canonical.stamp != member.stamp || sha256(canonical.bytes()) != member.raw_digest {
                return Err(changed(
                    "D segment differs from the finished source inventory",
                ));
            }
            let Some(prefix) = self.current_git_segment_prefix_in_batch_v1(
                selection.acquired,
                &mut selection.sources.batch,
                &canonical,
                git_bytes,
            )?
            else {
                selection.pending.remove(key);
                return Ok(carried);
            };
            Some(RetiredGitSegmentPrefixV1 {
                start: prefix.start,
                through: prefix.through,
            })
        } else {
            if key.byte_length != member.stamp.length || key.raw_digest != member.raw_digest {
                selection.pending.remove(key);
                return Ok(carried);
            }
            let stamp = self.observe_current_git_source_file_in_batch_v1(
                selection.acquired,
                &mut selection.sources.batch,
                &key.path,
            )?;
            if stamp != member.stamp {
                return Err(changed(
                    "D exact file differs from the finished source inventory",
                ));
            }
            None
        };
        let row = RetiredGitVersionV1 {
            key: key.clone(),
            role,
            retired_file: RetiredGitFileV1 {
                byte_length: member.stamp.length,
                raw_digest: member.raw_digest.clone(),
            },
            segment_prefix,
        };
        crate::retention::check_retired_version(&selection.binding, &row)?;
        if let Some(prior) = selection.rows.get(key) {
            if prior != &row {
                return Err(recovery(
                    "one demanded Git key has conflicting retirement evidence",
                ));
            }
        } else {
            selection.rows.insert(key.clone(), row);
        }
        selection.pending.remove(key);
        Ok(true)
    }

    pub fn preview_current_retired_git_versions_v1(
        &self,
        selection: CurrentRetiredGitVersionsSelectionV1<'_>,
    ) -> Result<CurrentRetiredGitVersionsPreviewV1, StoreError> {
        if !selection.pending.is_empty() {
            return Err(recovery(
                "D preview has unobserved demanded cleanup candidates",
            ));
        }
        self.check_current_retirement_inventory_v1(selection.acquired, selection.inventory)?;
        self.check_current_retired_git_versions_sources_v1(selection.acquired, &selection.sources)?;
        let layout = crate::retention::RetiredVersionsLayoutV1::new(
            selection.binding,
            selection.rows.into_values().collect(),
        )?;
        let preview = CurrentRetiredGitVersionsPreviewV1 {
            layout,
            cleanup: selection.cleanup.reference().clone(),
            sources: Arc::new(selection.sources),
        };
        self.check_current_retired_git_versions_preview_v1(selection.acquired, &preview)?;
        Ok(preview)
    }

    pub fn check_current_retired_git_versions_preview_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        preview: &CurrentRetiredGitVersionsPreviewV1,
    ) -> Result<(), StoreError> {
        self.check_current_retired_git_versions_sources_v1(acquired, &preview.sources)
    }

    fn check_current_retired_git_versions_sources_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        sources: &CurrentRetiredGitVersionsSourcesV1,
    ) -> Result<(), StoreError> {
        self.finish_current_git_segment_batch_v1(acquired, &sources.batch)?;
        if let Some(prior) = &sources.prior {
            self.check_current_retired_git_versions_prior_v1(acquired, prior)?;
        }
        self.check_current_v2(acquired)
    }

    pub fn publish_current_retired_git_versions_v1(
        &self,
        lease: &WriterLease,
        acquired: &CurrentAcquisitionV2,
        preview: &CurrentRetiredGitVersionsPreviewV1,
    ) -> Result<PreparedCurrentRetiredGitVersionsV1, StoreError> {
        self.validate_writer_lease(lease)?;
        self.check_current_retired_git_versions_preview_v1(acquired, preview)?;
        let observation = self.publish_retired_versions_layout_v1(lease, &preview.layout)?;
        self.check_current_retired_git_versions_preview_v1(acquired, preview)?;
        Ok(PreparedCurrentRetiredGitVersionsV1 {
            reference: preview.reference().clone(),
            observation,
            sources: Arc::clone(&preview.sources),
        })
    }

    pub fn check_prepared_current_retired_git_versions_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        prepared: &PreparedCurrentRetiredGitVersionsV1,
    ) -> Result<(), StoreError> {
        self.check_current_retired_git_versions_sources_v1(acquired, &prepared.sources)?;
        self.check_retained_catalog_observation_v1(&prepared.observation)?;
        self.check_current_v2(acquired)
    }

    fn check_current_membership_retirement_plan_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        membership: &CurrentRetirementMembershipV1,
        plan: &keelume_model::current::CurrentRetirementPlanV1,
    ) -> Result<(), StoreError> {
        let base = &membership.base;
        let retention = base
            .retention
            .as_ref()
            .ok_or_else(|| recovery("committed plan requires the actual B history boundary"))?;
        let history_before = retention.history.predecessor.logical()?;
        let history_start = SegmentPosition {
            ordinal: retention.history.first_retained_ordinal,
            byte_boundary: 0,
        };
        Self::check_current_retirement_plan_values_v1(
            plan,
            CurrentRetirementPlanInputsV1 {
                generation: self.generation_id(),
                profile: &acquired.profile,
                source: base.transition.source(),
                history_before: &history_before,
                history_start: &history_start,
                source_roots: &base.source_payload.after_roots,
                catalog: base.catalog_reference(),
                owners: &base.owners,
                owner_references: &base.owner_references,
            },
        )
    }

    pub fn observe_previous_current_retirement_cleanup_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
    ) -> Result<Option<CurrentPreviousRetirementCleanupV1>, StoreError> {
        self.check_current_v2(acquired)?;
        let Some(membership) = acquired.retirement_membership_v1() else {
            return Ok(None);
        };
        self.check_current_retirement_membership_inner_v1(membership, None)?;
        let base = &membership.base;
        let (wire_plan, plan_source) = self.read_retirement_plan_content_v1(base.plan())?;
        let plan = wire_plan.core().clone();
        self.check_current_membership_retirement_plan_v1(acquired, membership, &plan)?;
        let binding = crate::retention::RetirementCleanupBindingV1 {
            generation_id: plan.generation_id().clone(),
            profile: plan.profile().clone(),
            source: plan.source().clone(),
            history_before: plan.history_before().clone(),
            history_start: plan.history_start().clone(),
        };
        let cleanup = self.read_retirement_cleanup_v1(&binding, plan.cleanup())?;
        let publication_required = acquired.retirement_publication_required();
        let mut files = Vec::new();
        for entry in &cleanup.entries {
            self.check_current_retirement_cleanup_entry_v1(entry, &binding)?;
            if publication_required {
                continue;
            }
            let guard =
                self.observe_current_path_v2(acquired, &entry.path, AuthorityFileKindV1::File)?;
            for source in &guard.sources {
                let path = self.root.as_path().join(&source.relative_path);
                let actual = match source.file_kind {
                    AuthorityFileKindV1::File => self.io_scope.file_stamp(&path)?,
                    AuthorityFileKindV1::Directory => self.io_scope.directory_stamp(&path)?,
                };
                if actual != *source {
                    return Err(changed("previous cleanup ancestry changed"));
                }
            }
            if guard.missing_path.is_none() {
                let stamp = guard
                    .sources
                    .last()
                    .ok_or_else(|| recovery("cleanup file source absent"))?;
                if stamp.length != entry.byte_length {
                    return Err(recovery("previous cleanup file length changed"));
                }
                self.check_current_retirement_file_bytes_v1(&entry.path, stamp, &entry.raw_digest)?;
            }
            self.check_current_path_guard_v2(acquired, &guard)?;
            files.push(guard);
        }
        let observation = CurrentPreviousRetirementCleanupV1 {
            store_id: self.store_id,
            cut: acquired.cut.clone(),
            profile: acquired.profile.clone(),
            publication_required,
            plan,
            plan_reference: base.plan().clone(),
            plan_source,
            cleanup,
            files,
        };
        self.check_previous_current_retirement_cleanup_v1(acquired, &observation)?;
        Ok(Some(observation))
    }

    pub fn check_previous_current_retirement_cleanup_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        observation: &CurrentPreviousRetirementCleanupV1,
    ) -> Result<(), StoreError> {
        self.check_current_v2(acquired)?;
        if observation.store_id != self.store_id
            || observation.cut != acquired.cut
            || observation.profile != acquired.profile
            || observation.publication_required != acquired.retirement_publication_required()
            || acquired
                .retirement_membership_v1()
                .is_none_or(|member| member.plan() != &observation.plan_reference)
        {
            return Err(changed(
                "previous cleanup belongs to another current membership",
            ));
        }
        self.check_content_source_v1(&observation.plan_source)?;
        self.check_retained_catalog_observation_v1(&observation.cleanup.observation)?;
        for guard in &observation.files {
            self.check_current_path_guard_v2(acquired, guard)?;
            if guard.missing_path.is_none() {
                let expected = guard
                    .sources
                    .last()
                    .ok_or_else(|| recovery("cleanup source missing"))?;
                if self
                    .io_scope
                    .file_stamp(&self.path_from_relative(&guard.relative_path)?)?
                    != *expected
                {
                    return Err(changed("previous cleanup file identity changed"));
                }
            }
        }
        self.check_current_v2(acquired)
    }

    /// Execute the existing committed wire pages. App supplies a fresh
    /// same-cut owner/history/catalog/seed closure while holding this writer.
    /// Err means no unlink was attempted. Once the row loop starts, failures
    /// are carried with visible and durable progress in the returned value.
    /// The same writer/cut and exact self-unlink guards span all wire pages;
    /// no owner restoration is repeated per page or file. Even all-missing
    /// pages must run to settle prior unlink durability. The next invocation
    /// obtains a new current/required/list observation.
    pub fn execute_current_retirement_cleanup_v1(
        &self,
        lease: &WriterLease,
        acquired: &CurrentAcquisitionV2,
        previous: &CurrentPreviousRetirementCleanupV1,
        required: &CurrentRetirementClosureV1,
    ) -> Result<CurrentRetirementCleanupOutcomeV1, StoreError> {
        self.validate_writer_lease(lease)?;
        self.check_previous_current_retirement_cleanup_v1(acquired, previous)?;
        self.check_current_retirement_closure_v1(acquired, required)?;
        if previous.publication_required || acquired.partial.is_some() {
            return Err(recovery(
                "settle committed retirement publication before cleanup",
            ));
        }
        let membership = acquired
            .retirement_membership_v1()
            .ok_or_else(|| recovery("cleanup requires actual B/E membership"))?;
        let pointer_relative = self
            .current_pointer_path()
            .strip_prefix(self.root.as_path())
            .map_err(recovery)?
            .to_str()
            .ok_or_else(|| recovery("non-UTF8 current pointer"))?
            .to_owned();
        let pointer = acquired
            .sources
            .iter()
            .find(|stamp| stamp.relative_path == pointer_relative)
            .ok_or_else(|| recovery("published cleanup requires an observed current pointer"))?;

        // Semantic closure belongs to App. These additional paths are direct
        // physical prerequisites of this acquisition and the committed list.
        let mut protected: BTreeSet<String> = required
            .files()
            .map(|file| file.path().to_owned())
            .collect();
        protected.extend(
            acquired
                .sources
                .iter()
                .filter(|stamp| stamp.file_kind == AuthorityFileKindV1::File)
                .map(|stamp| stamp.relative_path.clone()),
        );
        if let Some(pointer) = &acquired.pointer {
            protected.insert(pointer.current.path.clone());
            protected.extend(
                pointer
                    .previous
                    .iter()
                    .map(|coordinate| coordinate.path.clone()),
            );
        }
        for observation in required
            .events
            .iter()
            .chain(required.bases.iter().map(|base| &base.event))
        {
            protected.extend(
                observation
                    .body
                    .chunk_stamps
                    .iter()
                    .map(|stamp| stamp.relative_path.clone()),
            );
            match &observation.wire {
                CurrentEventWireSourcesV1::Complete(set) => {
                    protected.extend(set.stamps.keys().cloned());
                }
                CurrentEventWireSourcesV1::History(set) => {
                    protected.extend(set.file_stamps().map(|stamp| stamp.relative_path.clone()));
                }
                CurrentEventWireSourcesV1::Retained { catalog, segment } => {
                    for source in catalog.sources() {
                        protected.extend(
                            source
                                .chunk_stamps
                                .iter()
                                .map(|stamp| stamp.relative_path.clone()),
                        );
                    }
                    if let Some(set) = segment {
                        protected.extend(set.stamps.keys().cloned());
                    }
                }
                CurrentEventWireSourcesV1::RetainedPage { catalog, originals } => {
                    for source in catalog.sources().chain(originals.sources()) {
                        protected.extend(
                            source
                                .chunk_stamps
                                .iter()
                                .map(|stamp| stamp.relative_path.clone()),
                        );
                    }
                }
            }
        }
        protected.extend(acquired.segment_reads.stamps.keys().cloned());
        protected.insert(acquired.segment_source.head_stamp.relative_path.clone());
        protected.insert(acquired.segment_source.active_stamp.relative_path.clone());
        for source in &acquired.tail_content_sources {
            protected.extend(
                source
                    .chunk_stamps
                    .iter()
                    .map(|stamp| stamp.relative_path.clone()),
            );
        }
        if let Some(base) = &acquired.base {
            protected.extend(
                base.content_chunks
                    .iter()
                    .map(|chunk| chunk.path.as_str().to_owned()),
            );
            protected.extend(
                base.dependencies
                    .iter()
                    .map(|reference| reference.path.clone()),
            );
        }
        protected.insert(membership.base.stamp.relative_path.clone());
        protected.extend(
            membership
                .base
                .content_chunks
                .iter()
                .map(|chunk| chunk.path.as_str().to_owned()),
        );
        protected.extend(
            membership
                .base
                .dependencies
                .iter()
                .map(|reference| reference.path.clone()),
        );
        protected.extend(
            membership
                .decision_body_source
                .chunk_stamps
                .iter()
                .map(|stamp| stamp.relative_path.clone()),
        );
        if let Some(anchor) = &membership.anchor_source {
            protected.insert(anchor.relative_path.clone());
        }
        for source in previous.cleanup.observation.sources() {
            protected.extend(
                source
                    .chunk_stamps
                    .iter()
                    .map(|stamp| stamp.relative_path.clone()),
            );
        }
        protected.extend(
            previous
                .plan_source
                .chunk_stamps
                .iter()
                .map(|stamp| stamp.relative_path.clone()),
        );
        if previous
            .cleanup
            .entries
            .iter()
            .any(|entry| protected.contains(&entry.path))
        {
            return Err(recovery(
                "committed cleanup now intersects the current required closure",
            ));
        }

        // Visibility of a pointer or of an already-missing row is not durable
        // completion. Settle the real membership and all cleanup recovery inputs
        // before the first deletion, including on a later ordinary base.
        self.sync_current_retirement_membership_v1(lease, acquired)?;
        let mut directories = BTreeSet::new();
        for source in previous.cleanup.observation.sources() {
            for stamp in &source.chunk_stamps {
                self.ops.sync_file(
                    &self.io_scope,
                    &self.root.as_path().join(&stamp.relative_path),
                )?;
            }
            directories.extend(
                source
                    .ancestor_stamps
                    .iter()
                    .map(|stamp| stamp.relative_path.clone()),
            );
        }
        for directory in directories.iter().rev() {
            self.ops
                .sync_dir(&self.io_scope, &self.root.as_path().join(directory))?;
        }
        // Capture a physical finishing bracket, then recheck the original
        // semantic observations so a new inode cannot replace their identity
        // during handoff. This is local to this invocation, not a source cache.
        let mut protected_guards = Vec::new();
        for path in &protected {
            protected_guards.push(self.observe_current_path_v2(
                acquired,
                path,
                AuthorityFileKindV1::File,
            )?);
        }
        let root_paths: BTreeSet<_> = acquired
            .sources
            .iter()
            .filter(|stamp| stamp.file_kind == AuthorityFileKindV1::Directory)
            .map(|stamp| stamp.relative_path.as_str())
            .chain(
                acquired
                    .artifact_roots
                    .iter()
                    .map(|fact| fact.relative_path.as_str()),
            )
            .collect();
        for path in root_paths {
            if path == ".keelume" {
                // The authority directory is an observed source, not an
                // artifact path. Keep the artifact parser's .cpb/ boundary.
                protected_guards.push(CurrentPathGuardV2 {
                    store_id: self.store_id,
                    cut: acquired.cut.clone(),
                    profile: acquired.profile.clone(),
                    relative_path: path.to_owned(),
                    sources: vec![self.io_scope.directory_stamp(&self.root.authority_path())?],
                    missing_path: None,
                });
            } else {
                protected_guards.push(self.observe_current_path_v2(
                    acquired,
                    path,
                    AuthorityFileKindV1::Directory,
                )?);
            }
        }
        // Only namespaces whose direct entries this invocation may unlink are
        // observed. Unknown names remain opaque and are never candidates.
        // Each parent is scanned once before and once after the whole stream.
        let mut parent_entries = BTreeMap::new();
        for guard in previous
            .files
            .iter()
            .filter(|guard| guard.missing_path.is_none())
        {
            let parent = guard
                .sources
                .iter()
                .rev()
                .find(|stamp| stamp.file_kind == AuthorityFileKindV1::Directory)
                .ok_or_else(|| recovery("cleanup row has no observed direct parent"))?;
            if !parent_entries.contains_key(&parent.relative_path) {
                parent_entries.insert(
                    parent.relative_path.clone(),
                    self.read_current_retirement_cleanup_directory_v1(parent)?,
                );
            }
        }
        self.check_previous_current_retirement_cleanup_v1(acquired, previous)?;
        self.check_current_retirement_closure_v1(acquired, required)?;
        let mut result = CurrentRetirementCleanupOutcomeV1 {
            plan_reference: previous.plan_reference.clone(),
            decision_sequence: membership.decision_event.sequence,
            decision_digest: membership.decision_event.event_digest.clone(),
            total_pages: previous.cleanup.page_ranges.len(),
            completed_pages: 0,
            total_rows: previous.cleanup.entries.len(),
            already_missing: previous
                .files
                .iter()
                .filter(|guard| guard.missing_path.is_some())
                .count(),
            unlinked_visible: 0,
            durable_done: 0,
            remaining_present: previous.pending_count().expect("published observation"),
            error: None,
        };
        // Only successful unlinks below may evolve a direct parent's metadata.
        // All other source stamps and every directory identity remain fixed.
        let mut changed_parents = BTreeMap::<String, AuthorityFileStampV1>::new();
        let mut unlinked_sources = BTreeMap::<String, AuthorityFileStampV1>::new();
        'pages: for range in &previous.cleanup.page_ranges {
            for index in range.clone() {
                let row = &previous.cleanup.entries[index];
                let guard = &previous.files[index];
                let attempt = (|| -> Result<(), StoreError> {
                    self.ops
                        .fault(FaultPoint::BeforeCurrentCleanupUnlink(index))?;
                    self.check_current_retirement_cleanup_epoch_v1(lease, acquired, pointer)?;
                    self.check_current_retirement_cleanup_path_v1(guard, &changed_parents)?;
                    let parent = guard
                        .sources
                        .iter()
                        .rev()
                        .find(|stamp| stamp.file_kind == AuthorityFileKindV1::Directory)
                        .ok_or_else(|| recovery("cleanup row has no observed existing parent"))?;
                    let parent = changed_parents.get(&parent.relative_path).unwrap_or(parent);
                    let parent_path = self.root.as_path().join(&parent.relative_path);
                    let mut expected_parent = parent.clone();
                    if guard.missing_path.is_none() {
                        let expected = guard
                            .sources
                            .last()
                            .ok_or_else(|| recovery("cleanup target has no local identity"))?;
                        if expected.length != row.byte_length {
                            return Err(changed("cleanup target length changed"));
                        }
                        self.check_current_retirement_file_bytes_v1(
                            &row.path,
                            expected,
                            &row.raw_digest,
                        )?;
                        self.check_current_retirement_cleanup_epoch_v1(lease, acquired, pointer)?;
                        self.ops.remove_current_retirement_file(
                            &self.io_scope,
                            &self.path_from_relative(&row.path)?,
                            expected,
                            parent,
                        )?;
                        result.unlinked_visible += 1;
                        result.remaining_present -= 1;
                        unlinked_sources.insert(row.path.clone(), expected.clone());
                        let target_path = self.path_from_relative(&row.path)?;
                        let target_name = target_path
                            .file_name()
                            .ok_or_else(|| recovery("cleanup row lacks a filename"))?;
                        let removed = parent_entries
                            .get_mut(&parent.relative_path)
                            .and_then(|entries| entries.remove(target_name));
                        if removed != Some((expected.device_id, expected.inode)) {
                            return Err(changed(
                                "cleanup namespace differs from its initial target identity",
                            ));
                        }
                        self.ops
                            .fault(FaultPoint::AfterCurrentCleanupUnlink(index))?;
                        let updated = self.io_scope.directory_stamp(&parent_path)?;
                        if updated.device_id != parent.device_id || updated.inode != parent.inode {
                            return Err(changed("cleanup parent identity changed after unlink"));
                        }
                        expected_parent = updated.clone();
                        changed_parents.insert(updated.relative_path.clone(), updated);
                    }
                    self.ops
                        .fault(FaultPoint::BeforeCurrentCleanupParentSync(index))?;
                    self.check_current_retirement_cleanup_epoch_v1(lease, acquired, pointer)?;
                    if self.io_scope.directory_stamp(&parent_path)? != expected_parent {
                        return Err(changed(
                            "cleanup parent changed before durability confirmation",
                        ));
                    }
                    self.ops.sync_dir(&self.io_scope, &parent_path)?;
                    self.ops
                        .fault(FaultPoint::AfterCurrentCleanupParentSync(index))?;
                    if self.io_scope.directory_stamp(&parent_path)? != expected_parent {
                        return Err(changed(
                            "cleanup parent changed during durability confirmation",
                        ));
                    }
                    let mut absent = guard.clone();
                    if guard.missing_path.is_none() {
                        absent.sources.pop();
                        absent.missing_path = Some(row.path.clone());
                    }
                    self.check_current_retirement_cleanup_path_v1(&absent, &changed_parents)?;
                    result.durable_done += 1;
                    Ok(())
                })();
                if let Err(error) = attempt {
                    result.error = Some(error);
                    break 'pages;
                }
            }
            result.completed_pages += 1;
        }
        if result.error.is_none() {
            let finish = (|| -> Result<(), StoreError> {
                self.check_current_retirement_cleanup_epoch_v1(lease, acquired, pointer)?;
                for guard in &protected_guards {
                    self.check_current_retirement_cleanup_path_v1(guard, &changed_parents)?;
                }
                for original in &required.path_observations {
                    let mut adjusted = original.clone();
                    adjusted.sources.clear();
                    for source in &original.sources {
                        if let Some(removed) = unlinked_sources.get(&source.relative_path) {
                            if source != removed {
                                return Err(changed(
                                    "cleanup removal differs from the original admission source",
                                ));
                            }
                            continue;
                        }
                        if let Some(updated) = changed_parents.get(&source.relative_path) {
                            if source.file_kind != AuthorityFileKindV1::Directory
                                || source.device_id != updated.device_id
                                || source.inode != updated.inode
                            {
                                return Err(changed("cleanup admission ancestor identity changed"));
                            }
                            adjusted.sources.push(updated.clone());
                        } else {
                            adjusted.sources.push(source.clone());
                        }
                    }
                    if unlinked_sources.contains_key(&original.relative_path) {
                        adjusted.missing_path = Some(original.relative_path.clone());
                    }
                    // Preserve the original observation's complete namespace,
                    // ancestry and absence checks without reusing old whole-view
                    // root metadata after our own successful unlinks.
                    self.check_current_path_guard_v2(acquired, &adjusted)?;
                }
                // A previously missing row may have a parent outside both the
                // required closure and this call's unlink namespaces. Recheck
                // every absence at the end, including after later rows ran.
                for guard in &previous.files {
                    let mut absent = guard.clone();
                    if guard.missing_path.is_none() {
                        absent.sources.pop();
                        absent.missing_path = Some(guard.relative_path.clone());
                    }
                    self.check_current_retirement_cleanup_path_v1(&absent, &changed_parents)?;
                }
                for (path, expected_entries) in &parent_entries {
                    let expected_parent = changed_parents.get(path).ok_or_else(|| {
                        recovery("completed cleanup parent lacks its own unlink observation")
                    })?;
                    if &self.read_current_retirement_cleanup_directory_v1(expected_parent)?
                        != expected_entries
                    {
                        return Err(changed(
                            "cleanup parent contains effects other than this invocation's unlinks",
                        ));
                    }
                }
                Ok(())
            })();
            if let Err(error) = finish {
                result.error = Some(error);
            }
        }
        Ok(result)
    }

    // Opaque one-level identity observations, not role admission. In particular
    // unknown, non-UTF8 and symlink siblings do not become cleanup candidates or
    // cause a new global blocker; this only proves our exact namespace effect.
    fn read_current_retirement_cleanup_directory_v1(
        &self,
        expected: &AuthorityFileStampV1,
    ) -> Result<BTreeMap<std::ffi::OsString, (u64, u64)>, StoreError> {
        let path = self.root.as_path().join(&expected.relative_path);
        if self.io_scope.directory_stamp(&path)? != *expected {
            return Err(changed("cleanup namespace changed before observation"));
        }
        let mut entries = BTreeMap::new();
        for entry in observed_read_dir(&path).map_err(|error| StoreError::io(&path, error))? {
            let metadata = observed_metadata(&entry.path())
                .map_err(|error| StoreError::io(entry.path(), error))?;
            entries.insert(entry.file_name(), (metadata.dev(), metadata.ino()));
        }
        if self.io_scope.directory_stamp(&path)? != *expected {
            return Err(changed("cleanup namespace changed during observation"));
        }
        Ok(entries)
    }

    fn check_current_retirement_cleanup_epoch_v1(
        &self,
        lease: &WriterLease,
        acquired: &CurrentAcquisitionV2,
        pointer: &AuthorityFileStampV1,
    ) -> Result<(), StoreError> {
        self.validate_writer_lease(lease)?;
        self.check_segment_source_v1(&acquired.segment_source)?;
        if self
            .io_scope
            .file_stamp(&self.root.as_path().join(&pointer.relative_path))?
            != *pointer
        {
            return Err(changed("current pointer changed during cleanup"));
        }
        Ok(())
    }

    fn check_current_retirement_cleanup_path_v1(
        &self,
        guard: &CurrentPathGuardV2,
        changed_parents: &BTreeMap<String, AuthorityFileStampV1>,
    ) -> Result<(), StoreError> {
        for source in &guard.sources {
            let expected = if source.file_kind == AuthorityFileKindV1::Directory {
                changed_parents.get(&source.relative_path).unwrap_or(source)
            } else {
                source
            };
            let path = self.root.as_path().join(&source.relative_path);
            let actual = match source.file_kind {
                AuthorityFileKindV1::File => self.io_scope.file_stamp(&path)?,
                AuthorityFileKindV1::Directory => self.io_scope.directory_stamp(&path)?,
            };
            if actual != *expected {
                return Err(changed(
                    "cleanup target or ancestry changed within the page",
                ));
            }
        }
        if let Some(relative) = &guard.missing_path {
            let path = self.path_from_relative(relative)?;
            match observed_metadata(&path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(StoreError::io(path, error)),
                Ok(_) => return Err(changed("missing committed cleanup path reappeared")),
            }
        }
        Ok(())
    }

    /// Carry the already read plan and cleanup-page physical sources into the
    /// next inventory. Missing old rows are not resurrected as candidates.
    pub fn observe_current_retirement_inventory_previous_cleanup_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        inventory: &mut CurrentRetirementInventoryV1,
        previous: &CurrentPreviousRetirementCleanupV1,
    ) -> Result<(), StoreError> {
        self.check_current_retirement_inventory_binding_v1(acquired, inventory)?;
        self.check_previous_current_retirement_cleanup_v1(acquired, previous)?;
        for (reference, source) in
            std::iter::once((&previous.plan_reference, &previous.plan_source))
                .chain(previous.cleanup.observation.content_observations())
        {
            if reference.chunk_count() != 1 || source.chunk_stamps.len() != 1 {
                return Err(recovery("bounded cleanup control is not one raw chunk"));
            }
            let chunk = CurrentGitChunkV3 {
                path: keelume_model::RepoRelativePath::new(
                    source.chunk_stamps[0].relative_path.clone(),
                )
                .map_err(recovery)?,
                raw_digest: reference.digest().clone(),
                byte_length: reference.byte_length(),
            };
            self.inventory_content_sources_v1(inventory, std::slice::from_ref(source), &[chunk])?;
        }
        self.check_previous_current_retirement_cleanup_v1(acquired, previous)
    }

    fn check_current_retirement_file_bytes_v1(
        &self,
        relative: &str,
        stamp: &AuthorityFileStampV1,
        expected: &Sha256Digest,
    ) -> Result<(), StoreError> {
        use sha2::Digest;
        let path = self.path_from_relative(relative)?;
        if self.io_scope.file_stamp(&path)? != *stamp {
            return Err(changed("cleanup source changed before read"));
        }
        let mut digest = sha2::Sha256::new();
        let mut offset = 0;
        while offset < stamp.length {
            let length = (stamp.length - offset).min(CANONICAL_PAGE_MAX_BYTES);
            let bytes = self.ops.read_range(&self.io_scope, &path, offset, length)?;
            if bytes.len() as u64 != length {
                return Err(changed("short cleanup source checksum read"));
            }
            digest.update(&bytes);
            offset += length;
        }
        let actual =
            Sha256Digest::new(format!("sha256:{:x}", digest.finalize())).map_err(recovery)?;
        if &actual != expected {
            return Err(recovery(
                "cleanup source bytes differ from committed digest",
            ));
        }
        if self.io_scope.file_stamp(&path)? != *stamp {
            return Err(changed("cleanup source changed during read"));
        }
        Ok(())
    }

    /// Copy a finite owner-selected set of already resolved canonical originals.
    /// The catalog keeps complete wire events, not reconstructed receipts. Large
    /// bodies remain in their original contents; their semantic closure belongs
    /// to App and the original owners. This does not commit retirement.
    pub fn publish_current_retained_operations_v1(
        &self,
        lease: &WriterLease,
        acquired: &CurrentAcquisitionV2,
        events: &[ResolvedCurrentEventV1],
    ) -> Result<PreparedCurrentRetainedCatalogV1, StoreError> {
        self.validate_writer_lease(lease)?;
        let preview = self.preview_current_retained_operations_v1(acquired, events)?;
        self.publish_current_retained_operations_preview_v1(lease, acquired, &preview)
    }

    pub fn publish_current_retained_operations_preview_v1(
        &self,
        lease: &WriterLease,
        acquired: &CurrentAcquisitionV2,
        preview: &CurrentRetainedOperationsPreviewV1,
    ) -> Result<PreparedCurrentRetainedCatalogV1, StoreError> {
        self.validate_writer_lease(lease)?;
        self.check_current_retained_operations_preview_v1(acquired, preview)?;
        let mut copied_sources = Vec::new();
        for entry in preview.layout.entries() {
            let original = preview
                .observed
                .get(&entry.address)
                .ok_or_else(|| recovery("retained original has no source observation"))?;
            let bytes = if let Some(range) = &original.range {
                let length = range
                    .byte_boundary
                    .checked_sub(range.byte_offset)
                    .ok_or_else(|| recovery("retained original has an invalid range"))?;
                self.ops.read_range(
                    &self.io_scope,
                    &self.segment_data_path_v1(range.ordinal),
                    range.byte_offset,
                    length,
                )?
            } else {
                // Catalog-origin originals have no surviving segment coordinate.
                // Read the exact original ref already proved by the old B/E.
                let mut reader = self.read_content_v1(&original.original_event)?;
                let mut bytes = Vec::new();
                while let Some(chunk) = reader.next_chunk()? {
                    bytes.extend_from_slice(chunk.unverified_bytes());
                }
                self.check_content_source_v1(&reader.finish()?.into_source())?;
                bytes
            };
            if bytes.len() as u64 != entry.original_event.byte_length()
                || sha256(&bytes) != *entry.original_event.digest()
                || bytes.last() != Some(&b'\n')
            {
                return Err(changed("retained original wire differs from its preview"));
            }
            let decoded = RetainedCurrentEventReadV1::from_bytes(
                self.generation_id(),
                &acquired.profile,
                &bytes[..bytes.len() - 1],
            )?;
            if decoded.event.event_digest != original.event_digest
                || decoded.envelope.operation_address != entry.address
                || decoded.envelope.body != original.body
            {
                return Err(changed(
                    "retained original identity differs from its preview",
                ));
            }
            let published =
                self.publish_current_base_content_v3(lease, &bytes, &mut copied_sources)?;
            if published != entry.original_event {
                return Err(recovery(
                    "retained original publication differs from preview",
                ));
            }
        }
        let originals = preview
            .observed
            .values()
            .flat_map(|original| original.observations.iter())
            .map(|observation| (observation.body.clone(), observation.wire.clone()))
            .collect();
        self.check_current_retained_operations_preview_v1(acquired, preview)?;
        self.check_content_sources_v1(copied_sources.iter())?;
        let publication = self.publish_retained_catalog_layout_v1(lease, &preview.layout)?;
        let prepared = PreparedCurrentRetainedCatalogV1 {
            store_id: self.store_id,
            cut: acquired.cut.clone(),
            profile: acquired.profile.clone(),
            reference: publication.reference,
            observation: publication.observation,
            original_sources: originals,
        };
        self.check_prepared_current_retained_catalog_v1(acquired, &prepared)?;
        Ok(prepared)
    }

    pub fn check_prepared_current_retained_catalog_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        prepared: &PreparedCurrentRetainedCatalogV1,
    ) -> Result<(), StoreError> {
        self.check_current_v2(acquired)?;
        if prepared.store_id != self.store_id
            || prepared.cut != acquired.cut
            || prepared.profile != acquired.profile
        {
            return Err(changed(
                "prepared catalog belongs to another Store/cut/profile",
            ));
        }
        self.check_current_event_sources_v1(
            acquired,
            prepared.original_sources.iter().map(|(body, wire)| {
                Ok(CurrentEventSourceObservationRefV1 {
                    store_id: prepared.store_id,
                    cut: &prepared.cut,
                    profile: &prepared.profile,
                    body,
                    wire: Some(wire),
                })
            }),
        )?;
        self.check_retained_catalog_observation_v1(&prepared.observation)?;
        self.check_current_v2(acquired)
    }

    /// Only Missing takes this path. Exact returns its original event before
    /// the rollover requirement; no expired domain lease is reconstructed here.
    pub fn append_current_v2(
        &self,
        lease: &mut WriterLease,
        acquired: &CurrentAcquisitionV2,
        draft: EventDraft,
        artifact: Option<ArtifactDraft>,
    ) -> Result<CurrentAppendOutcomeV2, AppendError> {
        self.append_current_inner_v3(lease, acquired, draft, artifact, None)
    }

    /// Append exactly one E after independently prepared B. This is a physical
    /// transaction only: App must supply owner-qualified maintenance authority.
    /// Publication/cleanup are separate and failures retain the original E.
    pub fn append_current_retirement_v1(
        &self,
        lease: &mut WriterLease,
        acquired: &CurrentAcquisitionV2,
        draft: EventDraft,
        base: &CurrentRetirementBaseV1,
    ) -> Result<CurrentAppendOutcomeV2, AppendError> {
        self.append_current_inner_v3(lease, acquired, draft, None, Some(base))
    }

    fn append_current_inner_v3(
        &self,
        lease: &mut WriterLease,
        acquired: &CurrentAcquisitionV2,
        mut draft: EventDraft,
        artifact: Option<ArtifactDraft>,
        retirement: Option<&CurrentRetirementBaseV1>,
    ) -> Result<CurrentAppendOutcomeV2, AppendError> {
        let rejected = |stage, error| AppendError::new(AppendObservation::NotStarted, stage, error);
        self.validate_writer_lease(lease)
            .map_err(|error| rejected(AppendStage::ValidateWriter, error))?;
        self.check_current_v2(acquired)
            .map_err(|error| rejected(AppendStage::BeforeAppend, error))?;
        self.validate_generation(&draft.protocol, &draft.generation_id)
            .map_err(|error| rejected(AppendStage::DraftIdentity, error))?;
        let payload = CurrentEventPayload::from_payload(&draft.payload)
            .map_err(|error| rejected(AppendStage::DraftIdentity, recovery(error)))?;
        if (payload.route.as_str() == keelume_model::current::CURRENT_RETIREMENT_ROUTE)
            != retirement.is_some()
        {
            return Err(rejected(
                AppendStage::DraftIdentity,
                recovery("retirement requires its dedicated C/B/E append path"),
            ));
        }
        if payload.profile != acquired.profile
            || payload.operation_address.operation().generation_id != draft.generation_id
            || payload.operation_address.operation().operation_id != draft.operation_id
        {
            return Err(rejected(
                AppendStage::DraftIdentity,
                recovery("draft profile mismatch"),
            ));
        }
        let artifact_reference = artifact
            .as_ref()
            .map(ArtifactDraft::reference)
            .transpose()
            .map_err(|error| rejected(AppendStage::DraftIdentity, error))?;
        if let Some(reference) = &artifact_reference
            && !draft.artifacts.contains(reference)
        {
            draft.artifacts.push(reference.clone());
        }
        let (mut wire_draft, body, mut envelope) =
            Self::prepare_current_wire_draft_v1(&draft, &payload)
                .map_err(|error| rejected(AppendStage::DraftIdentity, error))?;
        if let Some(base) = retirement {
            self.check_current_retirement_base_v1(base)
                .map_err(|error| rejected(AppendStage::BeforeAppend, error))?;
            Self::check_current_retirement_state_references_v1(base, &payload)
                .map_err(|error| rejected(AppendStage::DraftIdentity, error))?;
            envelope = CurrentEventEnvelopeV1::new_retirement(
                &payload,
                envelope.body.clone(),
                base.transition.clone(),
            )
            .map_err(|error| rejected(AppendStage::DraftIdentity, recovery(error)))?;
            wire_draft.payload = envelope
                .to_payload()
                .map_err(|error| rejected(AppendStage::DraftIdentity, recovery(error)))?;
        }
        // The logical canonical payload is no longer needed after transformation.
        drop(draft);
        let draft_digest = wire_draft
            .draft_digest()
            .map_err(|error| rejected(AppendStage::DraftIdentity, error))?;
        if let Some(event) = self
            .lookup_current_operation_v2(acquired, &payload.operation_address)
            .map_err(|error| rejected(AppendStage::BeforeAppend, error))?
        {
            if event.event().draft_digest != draft_digest {
                return Err(rejected(
                    AppendStage::DraftIdentity,
                    StoreError::new(
                        StoreErrorCode::OperationConflict,
                        "operation_id has another complete draft",
                    ),
                ));
            }
            return Ok(CurrentAppendOutcomeV2 {
                event,
                is_new: false,
                locator_update: Ok(()),
                post_current: None,
            });
        }
        if acquired.retirement_publication_required() {
            return Err(rejected(
                AppendStage::BeforeAppend,
                recovery("complete committed retirement publication before another append"),
            ));
        }
        let rebound;
        let acquired = if let Some(base) = retirement {
            let roots: Vec<_> = base
                .owners
                .iter()
                .map(|state| OwnerRoot {
                    owner: state.owner,
                    root: state.root.clone(),
                })
                .collect();
            if base.profile != acquired.profile
                || base.source != acquired.head
                || payload.after_roots != roots
                || acquired.partial.is_some()
            {
                return Err(rejected(
                    AppendStage::DraftIdentity,
                    recovery("retirement preparation differs from current C or proposed B roots"),
                ));
            }
            // Reject a mismatched before-vector before any physical rotation;
            // the shared post-rotation validation still checks the rebound cut.
            payload
                .validate_against(&acquired.profile, Some(acquired.roots.as_slice()))
                .map_err(|error| rejected(AppendStage::DraftIdentity, recovery(error)))?;
            self.sync_current_retirement_base_v1(lease, base)
                .map_err(|error| rejected(AppendStage::BeforeAppend, error))?;
            let rotated = self
                .start_fresh_segment_v1(
                    lease,
                    &acquired.segment_source,
                    &acquired
                        .head
                        .logical()
                        .map_err(|error| rejected(AppendStage::BeforeAppend, error))?,
                )
                .map_err(|error| rejected(AppendStage::BeforeAppend, error))?;
            rebound = self
                .acquire_current_v2(&acquired.profile)
                .map_err(|error| rejected(AppendStage::BeforeAppend, error))?;
            if rebound.cut != acquired.cut || rebound.segment_source.head != rotated.head {
                return Err(rejected(
                    AppendStage::BeforeAppend,
                    changed("retirement rotation changed C"),
                ));
            }
            &rebound
        } else {
            acquired
        };
        if retirement.is_none() && acquired.rollover_due() {
            return Err(rejected(
                AppendStage::BeforeAppend,
                recovery("complete due current rollover before the next new mutation"),
            ));
        }
        payload
            .validate_against(
                &acquired.profile,
                (acquired.head.sequence != 0).then_some(acquired.roots.as_slice()),
            )
            .map_err(|error| rejected(AppendStage::DraftIdentity, recovery(error)))?;
        let sequence = acquired
            .head
            .sequence
            .checked_add(1)
            .ok_or_else(|| rejected(AppendStage::EncodeEvent, recovery("sequence overflow")))?;
        let (event, line) = encode_event(
            wire_draft,
            draft_digest,
            sequence,
            acquired
                .head
                .event()
                .map_err(|error| rejected(AppendStage::EncodeEvent, error))?,
        )
        .map_err(|error| rejected(AppendStage::EncodeEvent, error))?;
        if line.len() as u64 > CANONICAL_CONTROL_MAX_BYTES {
            return Err(rejected(
                AppendStage::EncodeEvent,
                recovery("current event including LF exceeds its 1 MiB wire bound"),
            ));
        }
        let manifest = self
            .prepare_current_locator_v2(lease, acquired)
            .map_err(|error| rejected(AppendStage::BeforeAppend, error))?;
        let (retained_origin, _) = self
            .current_locator_seed_v1(acquired)
            .map_err(|error| rejected(AppendStage::BeforeAppend, error))?;
        self.current_coverage_start(
            acquired,
            &manifest,
            retained_origin.as_ref(),
            &mut SegmentReadSetV1::default(),
        )
        .map_err(|error| rejected(AppendStage::BeforeAppend, error))?;
        let encoded_byte_count = acquired
            .cut
            .byte_boundary
            .checked_add(line.len() as u64)
            .ok_or_else(|| {
                rejected(
                    AppendStage::EncodeEvent,
                    recovery("encoded event counter overflow"),
                )
            })?;
        if let Some(artifact) = artifact {
            self.publish_artifact(lease, artifact)
                .map_err(|error| rejected(AppendStage::PublishArtifact, error))?;
        }
        for reference in &event.artifacts {
            self.read_artifact(reference)
                .map_err(|error| rejected(AppendStage::VerifyArtifacts, error))?;
            self.sync_artifact(reference)
                .map_err(|error| rejected(AppendStage::SyncArtifacts, error))?;
        }
        let mut input = body.as_bytes();
        let publication = self
            .publish_content_v1(lease, &envelope.body, &mut input)
            .map_err(|error| {
                rejected(AppendStage::BeforeAppend, content_publish_error_v1(error))
            })?;
        let body_source = publication.into_source();
        // Release temporary canonical body storage before postappend acquisition.
        drop(body);
        // Publishing the explicitly supplied artifact can change this directory
        // metadata, but cannot change any prior current dependency or cut.
        for expected in &acquired.sources {
            if expected.relative_path == ".keelume/artifacts"
                && artifact_reference
                    .as_ref()
                    .is_some_and(|reference| reference.path.starts_with(".keelume/artifacts/"))
            {
                continue;
            }
            let actual = self
                .current_stamp(&self.root.as_path().join(&expected.relative_path))
                .map_err(|error| rejected(AppendStage::BeforeAppend, error))?;
            if !Self::current_source_matches_published_artifact_v1(
                expected,
                &actual,
                artifact_reference.as_ref(),
            ) {
                return Err(rejected(
                    AppendStage::BeforeAppend,
                    changed("current source changed before append"),
                ));
            }
        }
        self.check_current_artifact_roots(acquired, artifact_reference.as_ref())
            .map_err(|error| rejected(AppendStage::BeforeAppend, error))?;
        for source in &acquired.tail_content_sources {
            self.check_content_source_v1(source)
                .map_err(|error| rejected(AppendStage::BeforeAppend, error))?;
        }
        if let Some(base) = &acquired.base {
            if let Some(membership) = &base.retirement {
                self.check_current_retirement_membership_inner_v1(
                    membership,
                    artifact_reference.as_ref(),
                )
                .map_err(|error| rejected(AppendStage::BeforeAppend, error))?;
            }
            for source in &base.content_sources {
                self.check_content_source_v1(source)
                    .map_err(|error| rejected(AppendStage::BeforeAppend, error))?;
            }
        }
        self.validate_writer_lease(lease)
            .map_err(|error| rejected(AppendStage::ValidateWriter, error))?;
        self.check_content_source_v1(&body_source)
            .map_err(|mut error| {
                error
                    .detail
                    .insert_str(0, "current event content verification: ");
                rejected(AppendStage::BeforeAppend, error)
            })?;
        self.check_segment_read_set_v1(&acquired.segment_reads)
            .map_err(|error| rejected(AppendStage::BeforeAppend, error))?;
        manifest
            .check(self)
            .map_err(|error| rejected(AppendStage::BeforeAppend, error))?;
        if let Some(base) = retirement {
            self.check_current_retirement_base_v1(base)
                .map_err(|error| rejected(AppendStage::BeforeAppend, error))?;
        }
        if let Some(origin) = &retained_origin {
            // Current's artifact-root checks above account for this append's
            // own publication; recheck only the additional history sources.
            self.check_segment_read_set_v1(&origin.reads)
                .map_err(|error| rejected(AppendStage::BeforeAppend, error))?;
        }
        let (_, range) = self.append_segment_line_v1(
            lease,
            &acquired.segment_source,
            &acquired
                .head
                .logical()
                .map_err(|error| rejected(AppendStage::BeforeAppend, error))?,
            &line,
        )?;
        let (post_current, locator_update) = match self.acquire_current_v2(&acquired.profile) {
            Ok(next) => {
                let locator_update = self.extend_current_locator_v3(lease, &next, &manifest);
                (Some(next), locator_update)
            }
            Err(error) => (None, Err(error)),
        };
        let cut = post_current
            .as_ref()
            .map(|source| source.cut.clone())
            .unwrap_or(CurrentCutV2 {
                generation_id: self.generation_id().clone(),
                last_sequence: event.sequence,
                last_digest: Some(event.event_digest.clone()),
                byte_boundary: encoded_byte_count,
            });
        let event = ResolvedCurrentEventV1(Arc::new(ResolvedCurrentEventInner {
            store_id: self.store_id,
            cut,
            profile: acquired.profile.clone(),
            event,
            payload,
            source: body_source,
            range: Some(range),
            wire_sources: post_current.as_ref().map(|current| {
                CurrentEventWireSourcesV1::Complete(Arc::clone(&current.segment_reads))
            }),
        }));
        Ok(CurrentAppendOutcomeV2 {
            event,
            is_new: true,
            locator_update,
            post_current,
        })
    }
    pub fn open_current_v2(
        root: StoreRoot,
        profile: &CurrentProfile,
    ) -> Result<(Self, CurrentAcquisitionV2), StoreError> {
        let store = Self::bind_existing(root, Box::<StdFileOps>::default())?;
        let acquired = store.acquire_current_v2(profile)?;
        Ok((store, acquired))
    }

    pub fn open_current_recovery_v2(
        root: StoreRoot,
        profile: &CurrentProfile,
    ) -> Result<(Self, CurrentAcquisitionV2), StoreError> {
        let store = Self::bind_existing(root, Box::<StdFileOps>::default())?;
        let acquired = store.inspect_current_recovery_v2(profile)?;
        Ok((store, acquired))
    }

    pub fn acquire_current_v2(
        &self,
        profile: &CurrentProfile,
    ) -> Result<CurrentAcquisitionV2, StoreError> {
        self.acquire_current_inner(profile, false, false)
    }

    /// Narrow mutation durability confirmation; read-only queries never call this.
    /// Original-operation artifact sync settles uncertain mutation durability.
    /// Bootstrap only references its still-required Project. Later owners must not
    /// reuse this as a blanket prerequisite for settled Exact with retired support.
    pub fn confirm_current_event_v2(
        &self,
        lease: &WriterLease,
        acquired: &CurrentAcquisitionV2,
        address: &keelume_model::event::OperationAddress,
        expected: &EventReceipt,
    ) -> Result<(), StoreError> {
        self.validate_writer_lease(lease)?;
        let event = self
            .lookup_current_operation_v2(acquired, address)?
            .ok_or_else(|| recovery("original operation is not present at the current cut"))?;
        if EventReceipt::from(event.event()) != *expected {
            return Err(recovery(
                "current event differs from the owner-checked receipt",
            ));
        }
        let mut contents = vec![&event.0.source];
        if let Some(CurrentEventWireSourcesV1::Retained { catalog, .. }) = &event.0.wire_sources {
            // Settle the actual retained authority. Supporting artifacts and
            // the old segment may have been lawfully retired already.
            self.sync_current_retirement_membership_v1(lease, acquired)?;
            contents.extend(catalog.sources());
        } else {
            for reference in &event.event().artifacts {
                self.read_artifact(reference)?;
                self.sync_artifact(reference)?;
            }
        }
        self.check_resolved_current_event_v1(acquired, &event)?;
        let mut files = BTreeSet::new();
        let mut directories = BTreeSet::new();
        for source in contents {
            files.extend(
                source
                    .chunk_stamps
                    .iter()
                    .map(|stamp| self.root.as_path().join(&stamp.relative_path)),
            );
            directories.extend(
                source
                    .ancestor_stamps
                    .iter()
                    .map(|stamp| self.root.as_path().join(&stamp.relative_path)),
            );
        }
        for file in files {
            self.ops.sync_file(&self.io_scope, &file)?;
        }
        for directory in directories.iter().rev() {
            self.ops.sync_dir(&self.io_scope, directory)?;
        }
        self.check_resolved_current_event_v1(acquired, &event)?;
        if let Some(range) = &event.0.range {
            self.ops
                .sync_file(&self.io_scope, &self.segment_data_path_v1(range.ordinal))?;
            self.ops.sync_dir(
                &self.io_scope,
                &self.root.authority_path().join(segments::DIRECTORY),
            )?;
        }
        self.ops.sync_dir(&self.io_scope, self.root.as_path())?;
        self.check_resolved_current_event_v1(acquired, &event)
    }

    /// The named alternate is only the pointer's one retained prior coordinate.
    /// App may use it when owner decoding rejects the physically valid new base.
    pub fn acquire_previous_current_v2(
        &self,
        profile: &CurrentProfile,
    ) -> Result<CurrentAcquisitionV2, StoreError> {
        self.acquire_current_inner(profile, false, true)
    }

    pub fn inspect_current_recovery_v2(
        &self,
        profile: &CurrentProfile,
    ) -> Result<CurrentAcquisitionV2, StoreError> {
        self.acquire_current_inner(profile, true, false)
    }

    pub fn inspect_previous_current_recovery_v2(
        &self,
        profile: &CurrentProfile,
    ) -> Result<CurrentAcquisitionV2, StoreError> {
        self.acquire_current_inner(profile, true, true)
    }

    pub fn acquire_current_writer_v2(
        &self,
        profile: &CurrentProfile,
    ) -> Result<WriterLease, StoreError> {
        self.acquire_current_writer_inner(profile, false, None)
            .map(|(lease, _)| lease)
    }

    pub fn acquire_current_recovery_writer_v2(
        &self,
        profile: &CurrentProfile,
    ) -> Result<WriterLease, StoreError> {
        self.acquire_current_writer_inner(profile, true, None)
            .map(|(lease, _)| lease)
    }

    /// Reuse only after the real writer and complete physical source guards
    /// are rechecked. Caller-owned admission and fresh operation/locator
    /// resolution remain necessary; this is not durability confirmation.
    pub fn acquire_current_writer_with_source_v2(
        &self,
        profile: &CurrentProfile,
        prior: Option<&CurrentAcquisitionV2>,
    ) -> Result<(WriterLease, CurrentAcquisitionV2), StoreError> {
        self.acquire_current_writer_inner(profile, false, prior)
    }

    pub fn acquire_current_recovery_writer_with_source_v2(
        &self,
        profile: &CurrentProfile,
        prior: Option<&CurrentAcquisitionV2>,
    ) -> Result<(WriterLease, CurrentAcquisitionV2), StoreError> {
        self.acquire_current_writer_inner(profile, true, prior)
    }

    fn acquire_current_writer_inner(
        &self,
        profile: &CurrentProfile,
        allow_partial: bool,
        prior: Option<&CurrentAcquisitionV2>,
    ) -> Result<(WriterLease, CurrentAcquisitionV2), StoreError> {
        profile.validate().map_err(recovery)?;
        let refreshed = match prior {
            Some(prior) => {
                if prior.store_id != self.store_id || prior.profile != *profile {
                    return Err(changed(
                        "prior current acquisition belongs to another Store/profile",
                    ));
                }
                if !allow_partial && prior.partial.is_some() {
                    return Err(recovery(
                        "canonical tail is partial; operation absence is unknown",
                    ));
                }
                match self.check_current_v2(prior) {
                    Ok(()) => None,
                    // A concurrent completed operation must remain able to
                    // reach Exact under the writer. This is only physical
                    // refresh; App still controls semantic-cut admission.
                    Err(error) if error.code == StoreErrorCode::ReadSourceChanged => {
                        Some(self.acquire_current_inner(profile, allow_partial, false)?)
                    }
                    Err(error) => return Err(error),
                }
            }
            None => Some(self.acquire_current_inner(profile, allow_partial, false)?),
        };
        let candidate = refreshed
            .as_ref()
            .or(prior)
            .expect("one checked physical acquisition");
        let lease = crate::lock::acquire(
            self.io_scope.lock_directory()?,
            self.store_id,
            self.identity,
            self.project.reference.clone(),
        )?;
        self.validate_writer_lease(&lease)?;
        let source = match self.check_current_v2(candidate) {
            Ok(()) => candidate.clone(),
            Err(error) if error.code == StoreErrorCode::ReadSourceChanged => {
                self.acquire_current_inner(profile, allow_partial, false)?
            }
            Err(error) => return Err(error),
        };
        Ok((lease, source))
    }

    fn acquire_current_inner(
        &self,
        profile: &CurrentProfile,
        allow_partial: bool,
        previous_only: bool,
    ) -> Result<CurrentAcquisitionV2, StoreError> {
        record_current_work(CurrentWork::Acquisition);
        profile.validate().map_err(recovery)?;
        self.validate_project_binding()?;
        let mut sources = Vec::new();
        let segment_source = self.acquire_segment_source_v1()?;
        let project_path = self.root.authority_path().join("project.md");
        sources.push(self.current_stamp(&project_path)?);
        let artifacts = self.root.authority_path().join("artifacts");
        let artifacts_stamp = self.current_artifact_root_stamp(".keelume/artifacts")?;
        // This is one optional directory, not a historical descendant scan.
        // Preserve absence as a source fact; reads never recreate an empty root.
        let artifact_entries = if artifacts_stamp.is_some() {
            observed_read_dir(&artifacts)
                .map_err(|error| StoreError::io(&artifacts, error))?
                .len()
        } else {
            0
        };
        let mut artifact_roots = vec![ArtifactRootFact {
            relative_path: ".keelume/artifacts".into(),
            stamp: artifacts_stamp,
        }];
        artifact_roots.extend(
            OPTIONAL_ARTIFACT_ROOTS
                .iter()
                .map(|name| {
                    let relative_path = format!(".keelume/{name}");
                    let stamp = self.current_artifact_root_stamp(&relative_path)?;
                    Ok(ArtifactRootFact {
                        relative_path,
                        stamp,
                    })
                })
                .collect::<Result<Vec<_>, StoreError>>()?,
        );
        let pointer_path = self.current_pointer_path();
        let pointer = match observed_metadata(&pointer_path) {
            Ok(_) => {
                let bytes = self.current_read_tracked(&pointer_path, &mut sources)?;
                let pointer = self.decode_current_pointer_bytes(profile, &bytes)?;
                Some(pointer)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(StoreError::io(&pointer_path, error)),
        };
        let mut used_previous = previous_only;
        let mut base = if let Some(pointer) = &pointer {
            if previous_only {
                Some(
                    self.load_current_base(
                        pointer
                            .previous
                            .as_ref()
                            .ok_or_else(|| recovery("pointer has no previous base"))?,
                        profile,
                        &mut sources,
                    )?,
                )
            } else {
                let source_count = sources.len();
                match self.load_current_base(&pointer.current, profile, &mut sources) {
                    Ok(base) => Some(base),
                    Err(current_error) => {
                        let Some(previous) = &pointer.previous else {
                            return Err(current_error);
                        };
                        // A failed candidate is not a dependency of the recovered state.
                        sources.truncate(source_count);
                        used_previous = true;
                        Some(self.load_current_base(previous, profile, &mut sources)?)
                    }
                }
            }
        } else {
            if previous_only {
                return Err(recovery("no current pointer"));
            }
            None
        };
        let mut head = base
            .as_ref()
            .map_or_else(Anchor::empty, |base| base.coordinate.anchor.clone());
        let mut roots = base.as_ref().map_or_else(Vec::new, |base| {
            base.owners
                .iter()
                .map(|state| OwnerRoot {
                    owner: state.owner,
                    root: state.root.clone(),
                })
                .collect()
        });
        let from = base.as_ref().map_or(
            SegmentPosition {
                ordinal: 0,
                byte_boundary: 0,
            },
            |base| base.coordinate.resume_at.physical(),
        );
        let end = SegmentPosition {
            ordinal: segment_source.head.active.ordinal,
            byte_boundary: segment_source.active_stamp.length,
        };
        let mut reader =
            self.segment_reader_v1(&segment_source, from.clone(), end, allow_partial)?;
        let mut tail = Vec::new();
        let mut envelopes = Vec::new();
        while let Some(row) = reader.next_event()? {
            let decoded =
                CurrentEventEnvelopeV1::from_payload(&row.event.payload).map_err(recovery)?;
            if let Some(transition) = decoded.retirement() {
                if transition.source() != &head.logical()?
                    || decoded.before_roots
                        != keelume_model::current::BeforeRoots::Initialized(roots.clone())
                {
                    return Err(recovery("retirement does not continue the acquired source"));
                }
                let next = self.load_retirement_row_v1(profile, &row, Some(&head), &mut sources)?;
                head = next.coordinate.anchor.clone();
                roots = next
                    .owners
                    .iter()
                    .map(|state| OwnerRoot {
                        owner: state.owner,
                        root: state.root.clone(),
                    })
                    .collect();
                base = Some(next);
                tail.clear();
                envelopes.clear();
                used_previous = false;
                continue;
            }
            let envelope =
                self.advance_current_envelope_v1(profile, &mut head, &mut roots, &row, decoded)?;
            tail.push(row.event);
            envelopes.push(envelope);
            if base.is_none() && tail.len() > 1 {
                return Err(recovery(
                    "necessary current base is missing; arbitrary history replay is not a recovery substitute",
                ));
            }
        }
        let (segment_reads, partial) = reader.finish()?;
        let observed_cut = partial.as_ref().map(|p| &p.prefix_cut).or_else(|| {
            segment_reads
                .prefixes
                .get(&segment_source.head.active.ordinal)
                .map(|prefix| &prefix.through)
        });
        if observed_cut != Some(&head.logical()?) {
            return Err(recovery(
                "actual complete segment prefix differs from the acquired current cut",
            ));
        }
        if tail.is_empty() {
            let resume = base
                .as_ref()
                .map_or(from.clone(), |base| base.coordinate.resume_at.physical());
            // The reader has verified every intervening sealed segment. A
            // rotation may move the active segment beyond the base cursor,
            // and an incomplete first append is not part of the valid cut.
            let complete_boundary = partial
                .as_ref()
                .map_or(segment_source.active_stamp.length, |p| p.truncate_to);
            let resumes_cut = if resume.ordinal == segment_source.head.active.ordinal {
                resume.byte_boundary == complete_boundary
                    && (complete_boundary != 0
                        || segment_source.head.active.before == head.logical()?)
            } else {
                resume.ordinal < segment_source.head.active.ordinal
                    && complete_boundary == 0
                    && segment_source.head.active.before == head.logical()?
            };
            if !resumes_cut {
                return Err(recovery(
                    "empty current tail does not resume its independent base cut",
                ));
            }
        }
        let partial = partial.map(|p| CurrentPartialTailV2 {
            active_ordinal: p.ordinal,
            original_len: p.original_length,
            truncate_to: p.truncate_to,
            prefix_last_digest: head.event().expect("checked current cut"),
            suffix_digest: p.suffix_digest,
        });
        let mut tail_payloads = Vec::with_capacity(tail.len());
        let mut tail_content_sources = Vec::with_capacity(tail.len());
        let tail_body_bytes = checked_tail_body_bytes_v1(&envelopes)?;
        for (event, envelope) in tail.iter().zip(envelopes) {
            let (payload, source) = self.read_current_event_body_v1(event, &envelope)?;
            tail_payloads.push(payload);
            tail_content_sources.push(source);
        }
        if base.is_none() && tail.len() > 1 {
            return Err(recovery(
                "necessary current base is missing; arbitrary history replay is not a recovery substitute",
            ));
        }
        let cut = CurrentCutV2 {
            generation_id: self.generation_id().clone(),
            last_sequence: head.sequence,
            last_digest: head.event()?,
            byte_boundary: head.byte_boundary,
        };
        let acquired = CurrentAcquisitionV2 {
            store_id: self.store_id,
            profile: profile.clone(),
            pointer,
            base: base.map(Arc::new),
            tail: Arc::new(tail),
            tail_payloads: Arc::new(tail_payloads),
            tail_content_sources,
            tail_body_bytes,
            head,
            roots,
            sources,
            segment_source,
            segment_reads: Arc::new(segment_reads),
            partial,
            artifact_entries,
            artifact_roots,
            used_previous,
            cut,
        };
        self.check_current_v2(&acquired)?;
        Ok(acquired)
    }

    /// Decode an exact supplied owner content. Generation membership comes
    /// from its containing descriptor; the owner wire has no generation field.
    pub fn decode_current_owner_content_v3(
        binding: &CurrentWireBindingV1,
        expected_owner: keelume_model::current::profile::CurrentOwner,
        reference: &ContentRefV1,
        bytes: &[u8],
    ) -> Result<OwnerState, StoreError> {
        if !binding.profile.enabled_owners.contains(&expected_owner) {
            return Err(recovery("owner is not enabled by the supplied profile"));
        }
        check_current_supplied_content_v3(reference, bytes)?;
        Self::decode_current_owner_bytes_v3(expected_owner, bytes)
    }

    fn decode_current_owner_bytes_v3(
        expected_owner: keelume_model::current::profile::CurrentOwner,
        bytes: &[u8],
    ) -> Result<OwnerState, StoreError> {
        let value = parse_json_strict(bytes).map_err(recovery)?;
        if !value.is_object()
            || !canonical_json_value_matches_v1(&value, bytes).map_err(recovery)?
        {
            return Err(recovery("owner content is not its exact canonical wire"));
        }
        let state = OwnerState::from_value(value).map_err(recovery)?;
        if state.owner != expected_owner {
            return Err(recovery(
                "owner content differs from its ordered profile slot",
            ));
        }
        Ok(state)
    }

    /// Decode the supplied artifact only. This does not prove publication,
    /// current eligibility, dependency completeness or canonical membership.
    pub fn decode_current_artifact_bytes_v3(
        binding: &CurrentWireBindingV1,
        expected: &ArtifactRef,
        bytes: &[u8],
    ) -> Result<PublishedArtifact, StoreError> {
        if expected.protocol != NG_PROTOCOL || expected.generation_id != binding.generation_id {
            return Err(recovery("artifact reference generation/protocol differs"));
        }
        let artifact = crate::artifact::decode_artifact(&expected.path, bytes)?;
        if artifact.reference != *expected {
            return Err(recovery(
                "artifact reference differs from supplied immutable bytes",
            ));
        }
        if let DeclarationPayload::Project(project) = &artifact.payload
            && project.id != binding.project_id
        {
            return Err(recovery("supplied Project id differs"));
        }
        Ok(artifact)
    }

    /// A copied event original has a canonical LF; it is not a content ref.
    pub fn decode_current_anchor_from_bytes_v3(
        binding: &CurrentWireBindingV1,
        cut: &SegmentCut,
        range: &SegmentRange,
        bytes: &[u8],
    ) -> Result<RetainedCurrentEventReadV1, StoreError> {
        Self::decode_current_anchor_wire_v3(
            &binding.generation_id,
            &binding.profile,
            cut,
            range,
            bytes,
        )
    }

    /// Resolve one descriptor's anchor content from this stage's bytes only.
    pub fn decode_current_anchor_from_content_v3(
        binding: &CurrentWireBindingV1,
        cut: &SegmentCut,
        range: &SegmentRange,
        reference: &ContentRefV1,
        bytes: &[u8],
    ) -> Result<RetainedCurrentEventReadV1, StoreError> {
        check_current_supplied_content_v3(reference, bytes)?;
        Self::decode_current_anchor_from_bytes_v3(binding, cut, range, bytes)
    }

    fn decode_current_anchor_wire_v3(
        generation: &GenerationId,
        profile: &CurrentProfile,
        cut: &SegmentCut,
        range: &SegmentRange,
        bytes: &[u8],
    ) -> Result<RetainedCurrentEventReadV1, StoreError> {
        let length = range
            .byte_boundary
            .checked_sub(range.byte_offset)
            .filter(|length| *length != 0)
            .ok_or_else(|| recovery("invalid current anchor physical span"))?;
        if cut.sequence == 0 || cut.encoded_byte_count < length || bytes.len() as u64 != length {
            return Err(recovery(
                "invalid current anchor coordinates or content span",
            ));
        }
        let line = bytes
            .strip_suffix(b"\n")
            .ok_or_else(|| recovery("anchor lacks canonical LF boundary"))?;
        let read = RetainedCurrentEventReadV1::from_bytes(generation, profile, line)?;
        if read.event.sequence != cut.sequence
            || Some(&read.event.event_digest) != cut.event_digest.as_ref()
        {
            return Err(recovery(
                "anchor event/profile differs from current coordinate",
            ));
        }
        Ok(read)
    }

    pub fn check_current_ordinary_base_binding_v3(
        binding: &CurrentWireBindingV1,
        owners: &[OwnerState],
        anchor: &RetainedCurrentEventReadV1,
    ) -> Result<(), StoreError> {
        if anchor.event.generation_id != binding.generation_id {
            return Err(recovery("ordinary anchor generation differs"));
        }
        Self::check_current_ordinary_owner_roots_v3(&binding.profile, owners, &anchor.envelope)
    }

    fn check_current_ordinary_owner_roots_v3(
        profile: &CurrentProfile,
        owners: &[OwnerState],
        envelope: &CurrentEventEnvelopeV1,
    ) -> Result<(), StoreError> {
        let roots: Vec<_> = owners
            .iter()
            .map(|state| OwnerRoot {
                owner: state.owner,
                root: state.root.clone(),
            })
            .collect();
        check_roots(profile, &roots).map_err(recovery)?;
        if envelope.retirement().is_some() {
            return Err(recovery(
                "retirement anchor requires its dedicated C/B/E base",
            ));
        }
        if envelope.profile != *profile || envelope.after_roots != roots {
            return Err(recovery(
                "base owner vector differs from exact canonical anchor",
            ));
        }
        Ok(())
    }

    /// Check the relationship between already decoded supplied originals and
    /// B. Referenced contents and E's actual segment membership remain separate.
    pub fn check_current_retirement_binding_v1(
        binding: &CurrentWireBindingV1,
        base: &DecodedRetirementCurrentBaseV1,
        source: &RetainedCurrentEventReadV1,
        owners: &[OwnerState],
        decision: &RetainedCurrentEventReadV1,
    ) -> Result<(), StoreError> {
        let source_cut = base.transition.source();
        if source.event.generation_id != binding.generation_id
            || source.envelope.profile != binding.profile
            || source.event.sequence != source_cut.sequence
            || Some(&source.event.event_digest) != source_cut.event_digest.as_ref()
            || base
                .source_range
                .byte_boundary
                .checked_sub(base.source_range.byte_offset)
                != Some(source.encoded_byte_length)
            || source_cut.encoded_byte_count < source.encoded_byte_length
            || base.coordinate.kind != CurrentBaseKindV3::Retirement
            || &base.coordinate.coordinate.raw_digest != base.transition.base_digest()
        {
            return Err(recovery(
                "retirement source original or B coordinate differs",
            ));
        }
        Self::check_current_retirement_envelope_v1(
            CurrentRetirementBindingInputsV1 {
                generation: &binding.generation_id,
                profile: &binding.profile,
                transition: &base.transition,
                source_range: &base.source_range,
                source_after_roots: &source.envelope.after_roots,
                owners,
            },
            decision,
            Some(&base.coordinate.coordinate.anchor_range),
            Some(&base.coordinate.coordinate.cut),
        )
    }

    fn check_current_retirement_envelope_v1(
        inputs: CurrentRetirementBindingInputsV1<'_>,
        decision: &RetainedCurrentEventReadV1,
        range: Option<&SegmentRange>,
        through: Option<&SegmentCut>,
    ) -> Result<(), StoreError> {
        let roots: Vec<_> = inputs
            .owners
            .iter()
            .map(|state| OwnerRoot {
                owner: state.owner,
                root: state.root.clone(),
            })
            .collect();
        check_roots(inputs.profile, &roots).map_err(recovery)?;
        let expected_range = SegmentRange {
            ordinal: inputs
                .source_range
                .ordinal
                .checked_add(1)
                .ok_or_else(|| recovery("retirement segment ordinal overflow"))?,
            byte_offset: 0,
            byte_boundary: decision.encoded_byte_length,
        };
        let expected_through = SegmentCut {
            sequence: decision.event.sequence,
            event_digest: Some(decision.event.event_digest.clone()),
            encoded_byte_count: inputs
                .transition
                .source()
                .encoded_byte_count
                .checked_add(decision.encoded_byte_length)
                .ok_or_else(|| recovery("retirement cumulative byte count overflow"))?,
        };
        if &decision.event.generation_id != inputs.generation
            || decision.envelope.retirement() != Some(inputs.transition)
            || &decision.envelope.profile != inputs.profile
            || decision.envelope.before_roots
                != keelume_model::current::BeforeRoots::Initialized(
                    inputs.source_after_roots.to_vec(),
                )
            || decision.envelope.after_roots != roots
            || range.is_some_and(|actual| actual != &expected_range)
            || through.is_some_and(|actual| actual != &expected_through)
            || decision.encoded_byte_length > CANONICAL_CONTROL_MAX_BYTES
        {
            return Err(recovery(
                "retirement C/B/E roots, cut or first-segment position differs",
            ));
        }
        Ok(())
    }

    /// This checks the complete ordered E state-reference vector only.
    /// Its payload must first be resolved from that E's exact body reference.
    pub fn check_current_retirement_owner_references_v1(
        owners: &[OwnerState],
        payload: &CurrentEventPayload,
    ) -> Result<(), StoreError> {
        if payload.deltas.len() != owners.len()
            || payload.deltas.iter().zip(owners).any(|(delta, state)| {
                delta.owner != state.owner
                    || delta.delta_version != 1
                    || delta.payload.as_value()
                        != &serde_json::json!({
                            "kind":"retirement_state_reference",
                            "state_version":state.state_version,
                            "root":state.root,
                        })
            })
        {
            return Err(recovery(
                "retirement state references differ from the exact B owner/version/root vector",
            ));
        }
        Ok(())
    }

    pub fn check_current_retirement_plan_binding_v1(
        binding: &CurrentWireBindingV1,
        base: &DecodedRetirementCurrentBaseV1,
        plan: &keelume_model::current::CurrentRetirementPlanV1,
        source: &RetainedCurrentEventReadV1,
        owners: &[OwnerState],
    ) -> Result<(), StoreError> {
        let retention = base
            .retention
            .as_ref()
            .ok_or_else(|| recovery("committed cleanup requires the actual B history boundary"))?;
        if source.event.generation_id != binding.generation_id
            || source.envelope.profile != binding.profile
            || source.event.sequence != base.transition.source().sequence
            || Some(&source.event.event_digest) != base.transition.source().event_digest.as_ref()
        {
            return Err(recovery("retirement plan source original differs"));
        }
        let history_start = SegmentPosition {
            ordinal: retention.first_retained_ordinal,
            byte_boundary: 0,
        };
        Self::check_current_retirement_plan_values_v1(
            plan,
            CurrentRetirementPlanInputsV1 {
                generation: &binding.generation_id,
                profile: &binding.profile,
                source: base.transition.source(),
                history_before: &retention.predecessor_cut,
                history_start: &history_start,
                source_roots: &source.envelope.after_roots,
                catalog: Some(&retention.catalog),
                owners,
                owner_references: &base.owner_references,
            },
        )
    }

    fn check_current_retirement_plan_values_v1(
        plan: &keelume_model::current::CurrentRetirementPlanV1,
        expected: CurrentRetirementPlanInputsV1<'_>,
    ) -> Result<(), StoreError> {
        if plan.generation_id() != expected.generation
            || plan.profile() != expected.profile
            || plan.source() != expected.source
            || plan.history_before() != expected.history_before
            || plan.history_start() != expected.history_start
            || plan.source_roots() != expected.source_roots
            || plan.retained_operations() != expected.catalog
            || plan.owner_contents().len() != expected.owners.len()
            || expected.owner_references.len() != expected.owners.len()
            || plan
                .owner_contents()
                .iter()
                .zip(expected.owners.iter().zip(expected.owner_references))
                .any(|(record, (owner, reference))| {
                    record.owner() != owner.owner
                        || record.state_version() != owner.state_version
                        || record.root() != &owner.root
                        || record.content() != reference
                })
        {
            return Err(recovery(
                "committed cleanup plan differs from actual B/source/history/owners/catalog",
            ));
        }
        Ok(())
    }

    pub fn check_current_retirement_history_binding_v1(
        binding: &CurrentWireBindingV1,
        base: &DecodedRetirementCurrentBaseV1,
        original: Option<&RetainedCurrentEventReadV1>,
    ) -> Result<(), StoreError> {
        let Some(retention) = &base.retention else {
            return if original.is_none() {
                Ok(())
            } else {
                Err(recovery("history original supplied without a B boundary"))
            };
        };
        if retention.predecessor_original.is_some() != original.is_some() {
            return Err(recovery("retained history original presence differs"));
        }
        let source =
            Self::current_anchor_from_cut_range_v1(base.transition.source(), &base.source_range)?;
        let predecessor = Self::current_anchor_from_cut_range_v1(
            &retention.predecessor_cut,
            &retention.predecessor_range,
        )?;
        let roots = if let Some(read) = original {
            if read.event.generation_id != binding.generation_id
                || read.envelope.profile != binding.profile
                || read.event.sequence != predecessor.sequence
                || Some(&read.event.event_digest) != retention.predecessor_cut.event_digest.as_ref()
                || read.encoded_byte_length != predecessor.byte_boundary - predecessor.byte_offset
                || retention
                    .predecessor_original
                    .as_ref()
                    .is_none_or(|reference| reference.byte_length() != read.encoded_byte_length)
            {
                return Err(recovery(
                    "retained history original differs from its boundary",
                ));
            }
            read.envelope.after_roots.as_slice()
        } else {
            &[]
        };
        Self::check_retirement_history_coordinates_v1(
            &source,
            &predecessor,
            retention.first_retained_ordinal,
            original.is_some(),
            roots,
        )
    }

    fn current_anchor_from_cut_range_v1(
        cut: &SegmentCut,
        range: &SegmentRange,
    ) -> Result<Anchor, StoreError> {
        let length = range
            .byte_boundary
            .checked_sub(range.byte_offset)
            .ok_or_else(|| recovery("reversed current event range"))?;
        Ok(Anchor {
            sequence: cut.sequence,
            event_digest: cut
                .event_digest
                .as_ref()
                .map(|digest| digest.as_str().into()),
            byte_offset: cut
                .encoded_byte_count
                .checked_sub(length)
                .ok_or_else(|| recovery("current event range exceeds logical byte count"))?,
            byte_boundary: cut.encoded_byte_count,
            range: locator::Range::from(range),
        })
    }

    pub fn retirement_base_path_v1(
        transition: &CurrentRetirementTransitionV1,
    ) -> Result<keelume_model::RepoRelativePath, StoreError> {
        keelume_model::RepoRelativePath::new(Self::current_retirement_base_relative_v1(transition))
            .map_err(recovery)
    }

    fn current_retirement_base_relative_v1(transition: &CurrentRetirementTransitionV1) -> String {
        format!(
            ".keelume/{CURRENT}/retirement-{}-{}.json",
            transition.source().sequence,
            &transition.base_digest().as_str()[7..],
        )
    }

    /// Derive B's structural E coordinate from that supplied E and B's source
    /// span. This does not claim that the original E segment still exists.
    pub fn decode_current_retirement_base_from_event_v1(
        binding: &CurrentWireBindingV1,
        transition: &CurrentRetirementTransitionV1,
        decision: &RetainedCurrentEventReadV1,
        bytes: &[u8],
    ) -> Result<DecodedRetirementCurrentBaseV1, StoreError> {
        check_current_control_size_v3(bytes)?;
        let base =
            Self::decode_current_retirement_base_wire_v1(binding, transition.base_digest(), bytes)?;
        if base.source.logical()? != *transition.source()
            || decision.event.generation_id != binding.generation_id
            || decision.envelope.profile != binding.profile
            || decision.envelope.retirement() != Some(transition)
        {
            return Err(recovery("supplied historical E/B/source binding differs"));
        }
        let ordinal = base
            .source
            .range
            .ordinal
            .checked_add(1)
            .ok_or_else(|| recovery("retirement segment ordinal overflow"))?;
        let wire = BaseCoordinate {
            path: Self::current_retirement_base_relative_v1(transition),
            digest: transition.base_digest().as_str().into(),
            anchor: Anchor {
                sequence: decision.event.sequence,
                event_digest: Some(decision.event.event_digest.as_str().into()),
                byte_offset: base.source.byte_boundary,
                byte_boundary: base
                    .source
                    .byte_boundary
                    .checked_add(decision.encoded_byte_length)
                    .ok_or_else(|| recovery("retirement cumulative byte count overflow"))?,
                range: locator::Range {
                    ordinal,
                    byte_offset: 0,
                    byte_boundary: decision.encoded_byte_length,
                },
            },
            resume_at: locator::Position {
                ordinal,
                byte_boundary: decision.encoded_byte_length,
            },
        };
        let decoded = Self::decode_current_coordinate_v3(&wire)?;
        Self::decode_current_retirement_descriptor_fields_v1(binding, &wire, decoded, base)
    }

    /// Decode only the supplied pointer. No Store or filesystem is consulted.
    pub fn decode_current_pointer_bytes_v3(
        binding: &CurrentWireBindingV1,
        bytes: &[u8],
    ) -> Result<DecodedCurrentPointerV3, StoreError> {
        let pointer = Self::decode_current_pointer_wire_v3(binding, bytes)?;
        Ok(DecodedCurrentPointerV3 {
            current: Self::decode_current_coordinate_v3(&pointer.current)?,
            previous: pointer
                .previous
                .as_ref()
                .map(Self::decode_current_coordinate_v3)
                .transpose()?,
            raw_digest: sha256(bytes),
        })
    }

    /// Read a coordinate candidate from one already-selected ordinary base path.
    /// This checks its wire envelope and exact content-addressed path, but grants
    /// no membership: the caller must qualify the descriptor, owner contents,
    /// anchor and resume prefix in each consuming Git stage.
    pub fn decode_current_ordinary_base_coordinate_v3(
        binding: &CurrentWireBindingV1,
        path: &keelume_model::RepoRelativePath,
        bytes: &[u8],
    ) -> Result<keelume_model::CanonicalSegmentedBaseV1, StoreError> {
        check_current_control_size_v3(bytes)?;
        let base: Base = decode_document(bytes)?;
        binding.check_envelope(
            base.schema_version,
            &base.protocol,
            &base.generation_id,
            &base.project_id,
            &base.profile,
        )?;
        let decoded = Self::decode_current_coordinate_v3(&BaseCoordinate {
            path: path.as_str().into(),
            digest: sha256(bytes).as_str().into(),
            anchor: base.anchor,
            resume_at: base.resume_at,
        })?;
        if decoded.kind != CurrentBaseKindV3::Ordinary {
            return Err(recovery(
                "ordinary base candidate is not an ordinary coordinate",
            ));
        }
        Ok(decoded.coordinate)
    }

    /// Decode one exact descriptor from caller-supplied bytes. This does not
    /// resolve content, prove E committed, or establish canonical membership.
    pub fn decode_current_base_descriptor_v3(
        binding: &CurrentWireBindingV1,
        coordinate: &keelume_model::CanonicalSegmentedBaseV1,
        bytes: &[u8],
    ) -> Result<DecodedCurrentBaseDescriptorV3, StoreError> {
        check_current_control_size_v3(bytes)?;
        let wire = Self::current_coordinate_wire_v3(coordinate)?;
        let decoded = Self::decode_current_coordinate_v3(&wire)?;
        if decoded.kind == CurrentBaseKindV3::Ordinary {
            let base = Self::decode_current_ordinary_base_wire_v3(binding, &wire, bytes)?;
            return Ok(DecodedCurrentBaseDescriptorV3::Ordinary(
                DecodedOrdinaryCurrentBaseV3 {
                    coordinate: decoded,
                    owner_references: Self::decode_current_owner_references_v3(
                        &base.owners,
                        &binding.profile,
                    )?,
                    anchor_event: ContentRefV1::from_value(base.anchor_event).map_err(recovery)?,
                    dependencies: Self::decode_current_dependency_head_v3(&base.dependencies)?,
                    retirement: base
                        .retirement
                        .as_ref()
                        .map(Self::decode_current_coordinate_v3)
                        .transpose()?,
                },
            ));
        }
        let base =
            Self::decode_current_retirement_base_wire_v1(binding, &coordinate.raw_digest, bytes)?;
        Ok(DecodedCurrentBaseDescriptorV3::Retirement(
            Self::decode_current_retirement_descriptor_fields_v1(binding, &wire, decoded, base)?,
        ))
    }

    fn decode_current_retirement_descriptor_fields_v1(
        binding: &CurrentWireBindingV1,
        wire: &BaseCoordinate,
        decoded: DecodedCurrentBaseCoordinateV3,
        base: RetirementBaseV1,
    ) -> Result<DecodedRetirementCurrentBaseV1, StoreError> {
        let transition = CurrentRetirementTransitionV1::new(
            base.source.logical()?,
            decoded.coordinate.raw_digest.clone(),
        )
        .map_err(recovery)?;
        if base.source.sequence.checked_add(1) != Some(wire.anchor.sequence)
            || base.source.byte_boundary != wire.anchor.byte_offset
            || base.source.range.ordinal.checked_add(1) != Some(wire.anchor.range.ordinal)
            || wire.anchor.range.byte_offset != 0
        {
            return Err(recovery(
                "retirement descriptor and decision coordinate differ",
            ));
        }
        let retention = base
            .retention
            .map(|retention| {
                Ok::<_, StoreError>(DecodedCurrentRetentionV1 {
                    catalog: ContentRefV1::from_value(retention.catalog).map_err(recovery)?,
                    predecessor_cut: retention.history.predecessor.logical()?,
                    predecessor_range: retention.history.predecessor.range.physical(),
                    predecessor_original: retention
                        .history
                        .original_event
                        .map(ContentRefV1::from_value)
                        .transpose()
                        .map_err(recovery)?,
                    first_retained_ordinal: retention.history.first_retained_ordinal,
                })
            })
            .transpose()?;
        Ok(DecodedRetirementCurrentBaseV1 {
            coordinate: decoded,
            transition,
            source_range: base.source.range.physical(),
            source_event: ContentRefV1::from_value(base.source_event).map_err(recovery)?,
            owner_references: Self::decode_current_owner_references_v3(
                &base.owners,
                &binding.profile,
            )?,
            dependencies: Self::decode_current_dependency_head_v3(&base.dependencies)?,
            plan: ContentRefV1::from_value(base.plan).map_err(recovery)?,
            retention,
        })
    }

    fn current_wire_binding_v1(
        &self,
        profile: &CurrentProfile,
    ) -> Result<CurrentWireBindingV1, StoreError> {
        let DeclarationPayload::Project(project) = &self.project.payload else {
            return Err(recovery("bound declaration is not Project"));
        };
        CurrentWireBindingV1::new(
            self.generation_id().clone(),
            project.id.clone(),
            profile.clone(),
        )
    }

    fn current_coordinate_wire_v3(
        coordinate: &keelume_model::CanonicalSegmentedBaseV1,
    ) -> Result<BaseCoordinate, StoreError> {
        Ok(BaseCoordinate {
            path: coordinate.path.as_str().into(),
            digest: coordinate.raw_digest.as_str().into(),
            anchor: Anchor {
                sequence: coordinate.cut.sequence,
                event_digest: coordinate
                    .cut
                    .event_digest
                    .as_ref()
                    .map(|d| d.as_str().into()),
                byte_offset: coordinate
                    .cut
                    .encoded_byte_count
                    .checked_sub(
                        coordinate
                            .anchor_range
                            .byte_boundary
                            .checked_sub(coordinate.anchor_range.byte_offset)
                            .ok_or_else(|| recovery("invalid base event range"))?,
                    )
                    .ok_or_else(|| recovery("invalid base byte counter"))?,
                byte_boundary: coordinate.cut.encoded_byte_count,
                range: locator::Range::from(&coordinate.anchor_range),
            },
            resume_at: locator::Position::from(&coordinate.resume_at),
        })
    }

    fn decode_current_coordinate_v3(
        coordinate: &BaseCoordinate,
    ) -> Result<DecodedCurrentBaseCoordinateV3, StoreError> {
        Self::check_current_coordinate_v3(coordinate)?;
        let kind = if is_retirement_coordinate(coordinate) {
            CurrentBaseKindV3::Retirement
        } else {
            CurrentBaseKindV3::Ordinary
        };
        let retirement_anchor_path = if kind == CurrentBaseKindV3::Retirement {
            Some(Self::current_retirement_anchor_relative_v1(coordinate)?)
        } else {
            None
        };
        Ok(DecodedCurrentBaseCoordinateV3 {
            coordinate: keelume_model::CanonicalSegmentedBaseV1 {
                path: keelume_model::RepoRelativePath::new(&coordinate.path).map_err(recovery)?,
                raw_digest: Sha256Digest::new(&coordinate.digest).map_err(recovery)?,
                cut: coordinate.anchor.logical()?,
                anchor_range: coordinate.anchor.range.physical(),
                resume_at: coordinate.resume_at.physical(),
            },
            kind,
            retirement_anchor_path,
        })
    }

    fn current_retirement_anchor_relative_v1(
        coordinate: &BaseCoordinate,
    ) -> Result<keelume_model::RepoRelativePath, StoreError> {
        Self::check_current_base_path_v3(coordinate)?;
        let digest = coordinate
            .anchor
            .event()?
            .ok_or_else(|| recovery("retirement anchor is empty"))?;
        keelume_model::RepoRelativePath::new(format!(
            ".keelume/{CURRENT}/retirement-anchor-{}-{}.jsonl",
            coordinate.anchor.sequence,
            &digest.as_str()[7..],
        ))
        .map_err(recovery)
    }

    fn check_current_base_path_v3(coordinate: &BaseCoordinate) -> Result<(), StoreError> {
        let digest = Sha256Digest::new(&coordinate.digest).map_err(recovery)?;
        let expected = format!(
            ".keelume/{CURRENT}/base-{}-{}.json",
            coordinate.anchor.sequence,
            &digest.as_str()[7..],
        );
        if coordinate.path != expected && !is_retirement_coordinate(coordinate) {
            return Err(recovery(
                "current base coordinate is not its exact canonical path",
            ));
        }
        Ok(())
    }

    fn check_current_coordinate_v3(coordinate: &BaseCoordinate) -> Result<(), StoreError> {
        Self::check_current_base_path_v3(coordinate)?;
        if coordinate.anchor.sequence == 0
            || coordinate.anchor.event()?.is_none()
            || coordinate.anchor.byte_offset >= coordinate.anchor.byte_boundary
            || coordinate.anchor.range.byte_offset >= coordinate.anchor.range.byte_boundary
            || coordinate.anchor.range.byte_boundary - coordinate.anchor.range.byte_offset
                != coordinate.anchor.byte_boundary - coordinate.anchor.byte_offset
            || !((coordinate.resume_at.ordinal == coordinate.anchor.range.ordinal
                && coordinate.resume_at.byte_boundary == coordinate.anchor.range.byte_boundary)
                || (coordinate.anchor.range.ordinal.checked_add(1)
                    == Some(coordinate.resume_at.ordinal)
                    && coordinate.resume_at.byte_boundary == 0))
        {
            return Err(recovery(
                "current pointer coordinate is not a nonempty event boundary",
            ));
        }
        Ok(())
    }

    fn decode_current_ordinary_base_wire_v3(
        binding: &CurrentWireBindingV1,
        coordinate: &BaseCoordinate,
        bytes: &[u8],
    ) -> Result<Base, StoreError> {
        Self::check_current_base_path_v3(coordinate)?;
        check_current_control_size_v3(bytes)?;
        if sha256(bytes).as_str() != coordinate.digest {
            return Err(recovery("current base digest differs from pointer"));
        }
        let base: Base = decode_document(bytes)?;
        binding.check_envelope(
            base.schema_version,
            &base.protocol,
            &base.generation_id,
            &base.project_id,
            &base.profile,
        )?;
        if base.anchor != coordinate.anchor || base.resume_at != coordinate.resume_at {
            return Err(recovery("current base and pointer anchors differ"));
        }
        if let Some(retirement) = &base.retirement {
            if !is_retirement_coordinate(retirement)
                || retirement.anchor.sequence >= coordinate.anchor.sequence
                || retirement.anchor.byte_boundary > coordinate.anchor.byte_offset
            {
                return Err(recovery(
                    "ordinary base retirement carry is not a preceding B/E installation",
                ));
            }
        }
        Ok(base)
    }

    fn decode_current_retirement_base_wire_v1(
        binding: &CurrentWireBindingV1,
        digest: &Sha256Digest,
        bytes: &[u8],
    ) -> Result<RetirementBaseV1, StoreError> {
        if &sha256(bytes) != digest {
            return Err(recovery("retirement base digest differs"));
        }
        let base: RetirementBaseV1 = decode_document(bytes)?;
        binding.check_envelope(
            base.schema_version,
            &base.protocol,
            &base.generation_id,
            &base.project_id,
            &base.profile,
        )?;
        if base.source.range.byte_offset >= base.source.range.byte_boundary
            || base.source.byte_offset >= base.source.byte_boundary
            || base.source.range.byte_boundary - base.source.range.byte_offset
                != base.source.byte_boundary - base.source.byte_offset
        {
            return Err(recovery(
                "retirement source has inconsistent physical coordinates",
            ));
        }
        Ok(base)
    }

    fn decode_current_owner_references_v3(
        values: &[Value],
        profile: &CurrentProfile,
    ) -> Result<Vec<ContentRefV1>, StoreError> {
        if values.len() != profile.enabled_owners.len() {
            return Err(recovery(
                "base must contain exactly the enabled owner content refs",
            ));
        }
        values
            .iter()
            .cloned()
            .map(ContentRefV1::from_value)
            .collect::<Result<Vec<_>, _>>()
            .map_err(recovery)
    }

    fn decode_current_dependency_head_v3(
        root: &DependencyPagesV3,
    ) -> Result<DecodedCurrentDependencyHeadV3, StoreError> {
        if (root.count == 0) != root.first.is_none() {
            return Err(recovery("dependency count and first page disagree"));
        }
        let first = root
            .first
            .clone()
            .map(ContentRefV1::from_value)
            .transpose()
            .map_err(recovery)?;
        if first
            .as_ref()
            .is_some_and(|reference| reference.byte_length() > CANONICAL_PAGE_MAX_BYTES)
        {
            return Err(recovery("dependency page is oversized or repeated"));
        }
        Ok(DecodedCurrentDependencyHeadV3 {
            count: root.count,
            first,
        })
    }

    fn decode_current_pointer_bytes(
        &self,
        profile: &CurrentProfile,
        bytes: &[u8],
    ) -> Result<Pointer, StoreError> {
        Self::decode_current_pointer_wire_v3(&self.current_wire_binding_v1(profile)?, bytes)
    }

    fn decode_current_pointer_wire_v3(
        binding: &CurrentWireBindingV1,
        bytes: &[u8],
    ) -> Result<Pointer, StoreError> {
        check_current_control_size_v3(bytes)?;
        let pointer: Pointer = decode_document(bytes)?;
        binding.check_envelope(
            pointer.schema_version,
            &pointer.protocol,
            &pointer.generation_id,
            &pointer.project_id,
            &pointer.profile,
        )?;
        for coordinate in std::iter::once(&pointer.current).chain(pointer.previous.iter()) {
            Self::check_current_coordinate_v3(coordinate)?;
        }
        if pointer.previous.as_ref().is_some_and(|previous| {
            previous.anchor.sequence >= pointer.current.anchor.sequence
                || previous.anchor.byte_boundary > pointer.current.anchor.byte_offset
        }) {
            return Err(recovery(
                "current pointer predecessor does not precede its selected base",
            ));
        }
        Ok(pointer)
    }

    fn current_base_path(&self, coordinate: &BaseCoordinate) -> Result<PathBuf, StoreError> {
        Self::check_current_base_path_v3(coordinate)?;
        Ok(self.root.as_path().join(&coordinate.path))
    }
    fn decode_current_base_bytes(
        &self,
        coordinate: &BaseCoordinate,
        profile: &CurrentProfile,
        bytes: &[u8],
    ) -> Result<LoadedBase, StoreError> {
        self.decode_current_base_with_contents_v3(coordinate, profile, bytes, &mut BTreeMap::new())
    }

    fn decode_current_base_with_contents_v3(
        &self,
        coordinate: &BaseCoordinate,
        profile: &CurrentProfile,
        bytes: &[u8],
        contents: &mut BTreeMap<Sha256Digest, ResolvedBaseContentV3>,
    ) -> Result<LoadedBase, StoreError> {
        let base = Self::decode_current_ordinary_base_wire_v3(
            &self.current_wire_binding_v1(profile)?,
            coordinate,
            bytes,
        )?;
        let mut needed = BTreeSet::new();
        let owners =
            self.decode_current_owner_contents_v3(base.owners, profile, contents, &mut needed)?;
        let reference = ContentRefV1::from_value(base.anchor_event).map_err(recovery)?;
        if reference.byte_length()
            != base
                .anchor
                .byte_boundary
                .checked_sub(base.anchor.byte_offset)
                .ok_or_else(|| recovery("invalid current anchor coordinates"))?
        {
            return Err(recovery(
                "anchor content length differs from its canonical span",
            ));
        }
        needed.insert(reference.digest().clone());
        let content = self.resolve_current_base_content_v3(&reference, contents)?;
        let event = self.decode_current_anchor_bytes_v3(&base.anchor, profile, &content.bytes)?;
        let envelope = CurrentEventEnvelopeV1::from_payload(&event.payload).map_err(recovery)?;
        Self::check_current_ordinary_owner_roots_v3(profile, &owners, &envelope)?;
        needed.insert(envelope.body.digest().clone());
        let body = self.resolve_current_base_content_v3(&envelope.body, contents)?;
        let payload = Self::decode_current_event_body_v1(&envelope, &body.bytes)?;
        payload.validate_event_identity(&event).map_err(recovery)?;
        let dependencies =
            self.decode_current_dependencies_v3(base.dependencies, contents, &mut needed)?;
        self.check_current_base_dependencies_v3(&dependencies)?;
        let (mut content_sources, mut content_chunks) =
            self.current_base_content_sources_v3(contents, needed)?;
        let retirement = if let Some(retirement_coordinate) = base.retirement {
            let mut proof_sources = Vec::new();
            let mut retired = self.load_installed_retirement_v1(
                &retirement_coordinate,
                profile,
                &mut proof_sources,
            )?;
            let mut membership = retired
                .retirement
                .take()
                .ok_or_else(|| recovery("retirement installation has no B/E membership"))?;
            self.qualify_carried_retirement_row_v1(&mut membership)?;
            content_sources.extend(retired.content_sources);
            content_chunks.extend(retired.content_chunks);
            content_chunks.sort_by(|a, b| a.path.cmp(&b.path));
            content_chunks.dedup();
            Some(membership)
        } else {
            None
        };
        Ok(LoadedBase {
            coordinate: coordinate.clone(),
            owners: Arc::new(owners),
            dependencies,
            event,
            payload,
            content_sources,
            content_chunks,
            artifacts: BTreeMap::new(),
            retirement,
        })
    }

    fn decode_current_owner_contents_v3(
        &self,
        values: Vec<Value>,
        profile: &CurrentProfile,
        contents: &mut BTreeMap<Sha256Digest, ResolvedBaseContentV3>,
        needed: &mut BTreeSet<Sha256Digest>,
    ) -> Result<Vec<OwnerState>, StoreError> {
        let references = Self::decode_current_owner_references_v3(&values, profile)?;
        let mut owners = Vec::with_capacity(references.len());
        for (reference, expected_owner) in references.iter().zip(&profile.enabled_owners) {
            needed.insert(reference.digest().clone());
            let content = self.resolve_current_base_content_v3(reference, contents)?;
            owners.push(Self::decode_current_owner_bytes_v3(
                *expected_owner,
                &content.bytes,
            )?);
        }
        let roots: Vec<_> = owners
            .iter()
            .map(|state| OwnerRoot {
                owner: state.owner,
                root: state.root.clone(),
            })
            .collect();
        check_roots(profile, &roots).map_err(recovery)?;
        Ok(owners)
    }

    fn check_current_base_dependencies_v3(
        &self,
        dependencies: &[ArtifactRef],
    ) -> Result<(), StoreError> {
        if !dependencies
            .windows(2)
            .all(|pair| pair[0].path < pair[1].path)
            || !dependencies.contains(&self.project.reference)
        {
            return Err(recovery(
                "current dependencies are duplicated, unordered or lack the bound Project",
            ));
        }
        Ok(())
    }

    fn current_base_content_sources_v3(
        &self,
        contents: &BTreeMap<Sha256Digest, ResolvedBaseContentV3>,
        needed: BTreeSet<Sha256Digest>,
    ) -> Result<(Vec<ContentSourceV1>, Vec<CurrentGitChunkV3>), StoreError> {
        let mut content_sources = Vec::new();
        let mut content_chunks = BTreeMap::new();
        for digest in needed {
            let content = contents
                .get(&digest)
                .expect("every needed content was resolved");
            self.check_content_source_v1(&content.source)?;
            content_sources.push(content.source.clone());
            for chunk in &content.chunks {
                if let Some(old) = content_chunks.insert(chunk.path.clone(), chunk.clone())
                    && old != *chunk
                {
                    return Err(recovery(
                        "same content chunk path has inconsistent bindings",
                    ));
                }
            }
        }
        Ok((content_sources, content_chunks.into_values().collect()))
    }

    fn current_retirement_base_path_v1(
        &self,
        transition: &CurrentRetirementTransitionV1,
    ) -> PathBuf {
        self.root
            .as_path()
            .join(Self::current_retirement_base_relative_v1(transition))
    }

    /// Observe the predecessor of the first continuous retained segment.
    /// C itself is already source-bound by acquired. Otherwise this reads the
    /// nearest nonempty predecessor segment, or reuses the previous B proof
    /// when that predecessor's original segment has already been retired.
    pub fn observe_current_retirement_history_boundary_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        first_retained_ordinal: u64,
    ) -> Result<CurrentRetirementHistoryBoundaryV1, StoreError> {
        self.check_current_v2(acquired)?;
        if acquired.partial.is_some() || acquired.head.sequence == 0 {
            return Err(recovery(
                "history retention requires a complete nonempty cut",
            ));
        }
        let after_source = acquired
            .head
            .range
            .ordinal
            .checked_add(1)
            .ok_or_else(|| recovery("history retention ordinal overflow"))?;
        if first_retained_ordinal > after_source {
            return Err(recovery(
                "history retention starts after the proposed decision",
            ));
        }
        let mut reads = SegmentReadSetV1::default();
        let boundary = if first_retained_ordinal == 0 {
            RetainedHistoryBoundaryV1 {
                predecessor: Anchor::empty(),
                event: None,
                after_roots: Vec::new(),
                first_retained_ordinal,
            }
        } else if first_retained_ordinal == after_source {
            let event = acquired
                .tail
                .last()
                .or_else(|| acquired.base.as_ref().map(|base| &base.event))
                .ok_or_else(|| recovery("history retention source event is absent"))?;
            RetainedHistoryBoundaryV1 {
                predecessor: acquired.head.clone(),
                event: Some(event.clone()),
                after_roots: acquired.roots.clone(),
                first_retained_ordinal,
            }
        } else {
            let (start, _) = self.segment_start_v1(
                &acquired.segment_source,
                first_retained_ordinal,
                &mut reads,
            )?;
            let carried = acquired
                .retirement_membership_v1()
                .and_then(|membership| membership.base.retention.as_ref())
                .map(|retention| &retention.history)
                .filter(|history| {
                    history.predecessor.logical().ok().as_ref() == Some(&start.before)
                });
            if let Some(carried) = carried {
                let mut boundary = carried.clone();
                boundary.first_retained_ordinal = first_retained_ordinal;
                boundary
            } else {
                let mut predecessor = None;
                for ordinal in (0..first_retained_ordinal).rev() {
                    let (_, seal) =
                        self.segment_start_v1(&acquired.segment_source, ordinal, &mut reads)?;
                    let seal = seal
                        .ok_or_else(|| recovery("history predecessor is not a sealed segment"))?;
                    if seal.prefix.byte_length == 0 {
                        continue;
                    }
                    let mut reader = self.segment_reader_with_set_v1(
                        &acquired.segment_source,
                        SegmentPosition {
                            ordinal,
                            byte_boundary: 0,
                        },
                        SegmentPosition {
                            ordinal,
                            byte_boundary: seal.prefix.byte_length,
                        },
                        false,
                        std::mem::take(&mut reads),
                    )?;
                    while let Some(row) = reader.next_event()? {
                        predecessor = Some(row);
                    }
                    let (observed, partial) = reader.finish()?;
                    if partial.is_some() {
                        return Err(recovery("history predecessor has a partial source"));
                    }
                    reads = observed;
                    break;
                }
                let row = predecessor
                    .ok_or_else(|| recovery("history predecessor original is unavailable"))?;
                if row.through != start.before {
                    return Err(recovery(
                        "history predecessor does not reach the retained segment start",
                    ));
                }
                let envelope =
                    CurrentEventEnvelopeV1::from_payload(&row.event.payload).map_err(recovery)?;
                envelope
                    .validate_event_identity(&row.event)
                    .map_err(recovery)?;
                if envelope.profile != acquired.profile {
                    return Err(recovery("history predecessor profile differs"));
                }
                RetainedHistoryBoundaryV1 {
                    predecessor: Anchor::from_row(&row)?,
                    event: Some(row.event),
                    after_roots: envelope.after_roots,
                    first_retained_ordinal,
                }
            }
        };
        Self::check_retirement_history_boundary_v1(&acquired.head, &boundary)?;
        let original_layout = boundary
            .event
            .as_ref()
            .map(|event| {
                let mut bytes = canonical_value(event)?;
                bytes.push(b'\n');
                if bytes.len() as u64 > CANONICAL_CONTROL_MAX_BYTES {
                    return Err(recovery(
                        "retained history predecessor exceeds the event bound",
                    ));
                }
                self.decode_current_anchor_bytes_v3(
                    &boundary.predecessor,
                    &acquired.profile,
                    &bytes,
                )?;
                PlannedContentV1::from_bytes(&bytes)
            })
            .transpose()?;
        let observed = CurrentRetirementHistoryBoundaryV1 {
            store_id: self.store_id,
            cut: acquired.cut.clone(),
            profile: acquired.profile.clone(),
            boundary,
            original_layout,
            reads,
        };
        self.check_prepared_retirement_history_boundary_v1(acquired, &observed)?;
        Ok(observed)
    }

    fn check_retirement_history_boundary_v1(
        source: &Anchor,
        boundary: &RetainedHistoryBoundaryV1,
    ) -> Result<(), StoreError> {
        Self::check_retirement_history_coordinates_v1(
            source,
            &boundary.predecessor,
            boundary.first_retained_ordinal,
            boundary.event.is_some(),
            &boundary.after_roots,
        )
    }

    fn check_retirement_history_coordinates_v1(
        source: &Anchor,
        anchor: &Anchor,
        first_retained_ordinal: u64,
        has_original: bool,
        after_roots: &[OwnerRoot],
    ) -> Result<(), StoreError> {
        if first_retained_ordinal == 0 {
            if *anchor != Anchor::empty() || has_original || !after_roots.is_empty() {
                return Err(recovery("genesis history boundary contains a predecessor"));
            }
            return Ok(());
        }
        let maximum = source
            .range
            .ordinal
            .checked_add(1)
            .ok_or_else(|| recovery("retirement history ordinal overflow"))?;
        if anchor.sequence == 0
            || anchor.event()?.is_none()
            || !has_original
            || anchor.sequence > source.sequence
            || anchor.byte_boundary > source.byte_boundary
            || (anchor.sequence == source.sequence && anchor != source)
            || anchor.byte_offset >= anchor.byte_boundary
            || anchor.range.byte_offset >= anchor.range.byte_boundary
            || anchor.range.byte_boundary - anchor.range.byte_offset
                != anchor.byte_boundary - anchor.byte_offset
            || anchor.range.ordinal >= first_retained_ordinal
            || first_retained_ordinal > maximum
        {
            return Err(recovery(
                "retirement history boundary is inconsistent with C",
            ));
        }
        Ok(())
    }

    fn check_prepared_retirement_history_boundary_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        boundary: &CurrentRetirementHistoryBoundaryV1,
    ) -> Result<(), StoreError> {
        self.check_current_v2(acquired)?;
        if boundary.store_id != self.store_id
            || boundary.cut != acquired.cut
            || boundary.profile != acquired.profile
        {
            return Err(changed(
                "history retention belongs to another Store/cut/profile",
            ));
        }
        Self::check_retirement_history_boundary_v1(&acquired.head, &boundary.boundary)?;
        self.check_segment_read_set_v1(&boundary.reads)
    }

    /// B supplies the predecessor proof; the retained live chain supplies the
    /// actual segment start. The digest deliberately excludes ordinary bases,
    /// pointer generations and the current tail cut.
    pub fn current_retained_history_seed_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
    ) -> Result<Option<CurrentRetainedHistorySeedV1>, StoreError> {
        self.check_current_v2(acquired)?;
        let Some(retention) = acquired
            .retirement_membership_v1()
            .and_then(|membership| membership.base.retention.as_ref())
        else {
            return Ok(None);
        };
        let history = &retention.history;
        let mut reads = SegmentReadSetV1::default();
        let (start, _) = self.segment_start_v1(
            &acquired.segment_source,
            history.first_retained_ordinal,
            &mut reads,
        )?;
        let before = history.predecessor.logical()?;
        if start.before != before {
            return Err(recovery(
                "retained segment start differs from B's predecessor",
            ));
        }
        let position = SegmentPosition {
            ordinal: start.ordinal,
            byte_boundary: 0,
        };
        let source_binding = sha256(&canonical_value(&serde_json::json!({
            "domain": "keelume/current-retained-history-seed/v1",
            "generation_id": self.generation_id(),
            "project": &self.project.reference,
            "profile": &acquired.profile,
            "start": &start,
            "predecessor": &history.predecessor,
            "after_roots": &history.after_roots,
        }))?);
        let seed = CurrentRetainedHistorySeedV1 {
            store_id: self.store_id,
            cut: acquired.cut.clone(),
            profile: acquired.profile.clone(),
            before,
            position,
            source_binding,
            anchor: history.predecessor.clone(),
            roots: history.after_roots.clone(),
            reads,
        };
        self.check_current_retained_history_seed_v1(acquired, &seed)?;
        Ok(Some(seed))
    }

    pub fn check_current_retained_history_seed_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        seed: &CurrentRetainedHistorySeedV1,
    ) -> Result<(), StoreError> {
        self.check_current_v2(acquired)?;
        if seed.store_id != self.store_id
            || seed.cut != acquired.cut
            || seed.profile != acquired.profile
        {
            return Err(changed(
                "retained history seed belongs to another Store/cut/profile",
            ));
        }
        self.check_segment_read_set_v1(&seed.reads)
    }

    /// Read-only first stage: encode each owner once, keep its descriptor and
    /// discard encoded bytes. Dependency pages use the publication producer.
    pub fn preview_current_retirement_base_contents_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        owners: &[OwnerState],
        dependencies: &[ArtifactRef],
    ) -> Result<CurrentRetirementBaseContentsPreviewV1, StoreError> {
        self.check_current_v2(acquired)?;
        if acquired.partial.is_some() || acquired.head.sequence == 0 {
            return Err(recovery(
                "retirement base requires a complete nonempty source cut",
            ));
        }
        let roots: Vec<_> = owners
            .iter()
            .map(|state| OwnerRoot {
                owner: state.owner,
                root: state.root.clone(),
            })
            .collect();
        check_roots(&acquired.profile, &roots).map_err(recovery)?;
        if owners.iter().any(|state| state.state_version == 0) {
            return Err(recovery("retirement owner version is invalid"));
        }
        self.check_current_base_dependencies_v3(dependencies)?;
        let mut artifacts = Vec::with_capacity(dependencies.len());
        for reference in dependencies {
            let observation = self.inspect_current_artifact_inner_v2(acquired, reference)?;
            if observation.artifact().is_none() {
                return Err(recovery("retirement dependency is absent"));
            }
            artifacts.push(observation);
        }
        let mut planned_layouts = owners
            .iter()
            .map(|owner| PlannedContentV1::from_bytes(&canonical_value(owner)?))
            .collect::<Result<Vec<_>, _>>()?;
        let owner_references = planned_layouts
            .iter()
            .map(|layout| layout.reference().clone())
            .collect();
        let event = acquired
            .tail
            .last()
            .or_else(|| acquired.base.as_ref().map(|base| &base.event))
            .ok_or_else(|| recovery("retirement source anchor is absent"))?;
        let mut bytes = canonical_value(event)?;
        bytes.push(b'\n');
        self.decode_current_anchor_bytes_v3(&acquired.head, &acquired.profile, &bytes)?;
        let source_layout = PlannedContentV1::from_bytes(&bytes)?;
        let source_event = source_layout.reference().clone();
        planned_layouts.push(source_layout);
        let mut producer = CurrentDependencyPageProducerV3::new(dependencies);
        let mut dependency_references = Vec::new();
        while let Some((reference, bytes)) = producer.next_page()? {
            let layout = PlannedContentV1::from_bytes(&bytes)?;
            if layout.reference() != &reference {
                return Err(recovery("dependency page layout differs from producer"));
            }
            planned_layouts.push(layout);
            dependency_references.push(reference);
        }
        let preview = CurrentRetirementBaseContentsPreviewV1 {
            store_id: self.store_id,
            cut: acquired.cut.clone(),
            profile: acquired.profile.clone(),
            owner_references,
            source_event,
            dependency_pages: producer.descriptor()?,
            dependency_references,
            planned_layouts,
            artifacts,
        };
        self.check_current_retirement_base_contents_preview_v1(acquired, &preview)?;
        Ok(preview)
    }

    pub fn check_current_retirement_base_contents_preview_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        preview: &CurrentRetirementBaseContentsPreviewV1,
    ) -> Result<(), StoreError> {
        self.check_current_v2(acquired)?;
        if preview.store_id != self.store_id
            || preview.cut != acquired.cut
            || preview.profile != acquired.profile
        {
            return Err(changed(
                "retirement content layout belongs to another Store/cut/profile",
            ));
        }
        for artifact in &preview.artifacts {
            self.check_current_path_guard_v2(acquired, &artifact.guard)?;
        }
        self.check_current_v2(acquired)
    }

    /// Complete the small B control after the caller has laid out the plan.
    /// No plan or catalog content need exist on disk at this stage.
    pub fn preview_current_retirement_base_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        contents: &CurrentRetirementBaseContentsPreviewV1,
        plan: &ContentRefV1,
        catalog: &CurrentRetainedOperationsPreviewV1,
        history: &CurrentRetirementHistoryBoundaryV1,
    ) -> Result<CurrentRetirementBasePreviewV1, StoreError> {
        self.check_current_retirement_base_contents_preview_v1(acquired, contents)?;
        self.check_current_retained_operations_preview_v1(acquired, catalog)?;
        self.check_prepared_retirement_history_boundary_v1(acquired, history)?;
        let history_original = history
            .original_content_layout()
            .map(|layout| layout.reference().clone());
        let retention = RetirementRetentionV1 {
            catalog: serde_json::to_value(catalog.catalog_reference()).map_err(recovery)?,
            history: RetirementHistoryBoundaryWireV1 {
                predecessor: history.boundary.predecessor.clone(),
                original_event: history_original
                    .as_ref()
                    .map(serde_json::to_value)
                    .transpose()
                    .map_err(recovery)?,
                first_retained_ordinal: history.boundary.first_retained_ordinal,
            },
        };
        let (_, bytes, transition) = self.layout_current_retirement_base_v1(
            acquired,
            &contents.owner_references,
            &contents.source_event,
            contents.dependency_pages.clone(),
            plan,
            Some(retention),
        )?;
        self.check_current_retirement_base_contents_preview_v1(acquired, contents)?;
        self.check_current_retained_operations_preview_v1(acquired, catalog)?;
        self.check_prepared_retirement_history_boundary_v1(acquired, history)?;
        Ok(CurrentRetirementBasePreviewV1 {
            store_id: self.store_id,
            cut: acquired.cut.clone(),
            profile: acquired.profile.clone(),
            relative_path: self
                .current_retirement_base_path_v1(&transition)
                .strip_prefix(self.root.as_path())
                .map_err(recovery)?
                .to_str()
                .ok_or_else(|| recovery("retirement path is not UTF-8"))?
                .to_owned(),
            transition,
            bytes,
            history_original,
            artifacts: contents.artifacts.clone(),
        })
    }

    pub fn preview_current_retirement_base_placement_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        preview: &CurrentRetirementBasePreviewV1,
    ) -> Result<CurrentRetirementBasePlacementV1, StoreError> {
        self.check_current_retirement_base_preview_v1(acquired, preview)?;
        let guard = self.observe_current_path_v2(
            acquired,
            preview.relative_path(),
            AuthorityFileKindV1::File,
        )?;
        if guard.missing_path.is_none() {
            let path = self.path_from_relative(preview.relative_path())?;
            let actual = self.current_read_tracked(&path, &mut Vec::new())?;
            if actual != preview.control_bytes() {
                return Err(recovery(
                    "existing retirement B conflicts with the exact planned control",
                ));
            }
            if guard.sources.last() != Some(&self.io_scope.file_stamp(&path)?) {
                return Err(changed("retirement B placement changed during read"));
            }
        }
        let observation = CurrentRetirementBasePlacementV1 {
            guard,
            byte_length: preview.control_bytes().len() as u64,
        };
        self.check_current_retirement_base_placement_v1(acquired, &observation)?;
        Ok(observation)
    }

    pub fn check_current_retirement_base_placement_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        observation: &CurrentRetirementBasePlacementV1,
    ) -> Result<(), StoreError> {
        self.check_current_v2(acquired)?;
        self.check_current_path_guard_v2(acquired, &observation.guard)?;
        for source in &observation.guard.sources {
            let path = self.root.as_path().join(&source.relative_path);
            let actual = match source.file_kind {
                AuthorityFileKindV1::File => self.io_scope.file_stamp(&path)?,
                AuthorityFileKindV1::Directory => self.io_scope.directory_stamp(&path)?,
            };
            if actual != *source {
                return Err(changed("retirement B placement identity changed"));
            }
        }
        self.check_current_v2(acquired)
    }

    fn check_current_retirement_base_preview_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        preview: &CurrentRetirementBasePreviewV1,
    ) -> Result<(), StoreError> {
        self.check_current_v2(acquired)?;
        if preview.store_id != self.store_id
            || preview.cut != acquired.cut
            || preview.profile != acquired.profile
        {
            return Err(changed(
                "retirement base preview belongs to another Store/cut/profile",
            ));
        }
        for artifact in &preview.artifacts {
            self.check_current_path_guard_v2(acquired, &artifact.guard)?;
            let stamp = self
                .io_scope
                .file_stamp(&self.path_from_relative(&artifact.reference.path)?)?;
            if artifact.guard.sources.last() != Some(&stamp) {
                return Err(changed("retirement preview artifact identity changed"));
            }
        }
        self.check_current_v2(acquired)
    }

    // One physical B codec for read-only layout and durable preparation.
    fn layout_current_retirement_base_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        owner_references: &[ContentRefV1],
        source_event: &ContentRefV1,
        dependencies: DependencyPagesV3,
        plan: &ContentRefV1,
        retention: Option<RetirementRetentionV1>,
    ) -> Result<(RetirementBaseV1, Vec<u8>, CurrentRetirementTransitionV1), StoreError> {
        let DeclarationPayload::Project(project) = &self.project.payload else {
            return Err(recovery("bound declaration is not Project"));
        };
        let document = RetirementBaseV1 {
            schema_version: 3,
            protocol: NG_PROTOCOL.into(),
            generation_id: self.generation_id().as_str().into(),
            project_id: project.id.as_str().into(),
            profile: serde_json::to_value(&acquired.profile).map_err(recovery)?,
            source: acquired.head.clone(),
            source_event: serde_json::to_value(source_event).map_err(recovery)?,
            owners: owner_references
                .iter()
                .map(serde_json::to_value)
                .collect::<Result<_, _>>()
                .map_err(recovery)?,
            dependencies,
            plan: serde_json::to_value(plan).map_err(recovery)?,
            retention,
        };
        let bytes = encode_current_control_v3(&document)?;
        let transition =
            CurrentRetirementTransitionV1::new(acquired.head.logical()?, sha256(&bytes))
                .map_err(recovery)?;
        Ok((document, bytes, transition))
    }

    /// Publish the same B preview. Re-encoding is deliberate: preview holds no
    /// second full owner-state byte array. Mismatch may leave immutable content,
    /// but cannot publish B or commit E.
    pub fn prepare_current_retirement_base_preview_v1(
        &self,
        lease: &WriterLease,
        acquired: &CurrentAcquisitionV2,
        owners: &[OwnerState],
        dependencies: &[ArtifactRef],
        plan: &ContentRefV1,
        catalog: &PreparedCurrentRetainedCatalogV1,
        history: &CurrentRetirementHistoryBoundaryV1,
        preview: &CurrentRetirementBasePreviewV1,
    ) -> Result<CurrentRetirementBaseV1, StoreError> {
        self.check_current_retirement_base_preview_v1(acquired, preview)?;
        self.prepare_current_retirement_base_inner_v1(
            lease,
            acquired,
            owners,
            dependencies,
            plan,
            Some((catalog, history)),
            Some(preview),
        )
    }

    /// Persist B without changing the current pointer or committing retirement.
    /// Owner semantics, maintenance authority and the plan's transitive closure
    /// are the caller's obligations; this method checks physical bindings only.
    pub fn prepare_current_retirement_base_v1(
        &self,
        lease: &WriterLease,
        acquired: &CurrentAcquisitionV2,
        owners: &[OwnerState],
        dependencies: &[ArtifactRef],
        plan: &ContentRefV1,
    ) -> Result<CurrentRetirementBaseV1, StoreError> {
        self.prepare_current_retirement_base_inner_v1(
            lease,
            acquired,
            owners,
            dependencies,
            plan,
            None,
            None,
        )
    }

    /// Prepare B from source-bound originals and a source-bound history
    /// predecessor. This still does not commit E or authorize cleanup.
    pub fn prepare_current_retirement_base_with_retention_v1(
        &self,
        lease: &WriterLease,
        acquired: &CurrentAcquisitionV2,
        owners: &[OwnerState],
        dependencies: &[ArtifactRef],
        plan: &ContentRefV1,
        catalog: &PreparedCurrentRetainedCatalogV1,
        history: &CurrentRetirementHistoryBoundaryV1,
    ) -> Result<CurrentRetirementBaseV1, StoreError> {
        self.prepare_current_retirement_base_inner_v1(
            lease,
            acquired,
            owners,
            dependencies,
            plan,
            Some((catalog, history)),
            None,
        )
    }

    fn prepare_current_retirement_base_inner_v1(
        &self,
        lease: &WriterLease,
        acquired: &CurrentAcquisitionV2,
        owners: &[OwnerState],
        dependencies: &[ArtifactRef],
        plan: &ContentRefV1,
        retained: Option<(
            &PreparedCurrentRetainedCatalogV1,
            &CurrentRetirementHistoryBoundaryV1,
        )>,
        expected: Option<&CurrentRetirementBasePreviewV1>,
    ) -> Result<CurrentRetirementBaseV1, StoreError> {
        self.validate_writer_lease(lease)?;
        self.check_current_v2(acquired)?;
        if let Some(expected) = expected {
            self.check_current_retirement_base_preview_v1(acquired, expected)?;
        }
        if let Some((catalog, history)) = retained {
            self.check_prepared_current_retained_catalog_v1(acquired, catalog)?;
            self.check_prepared_retirement_history_boundary_v1(acquired, history)?;
        }
        if acquired.partial.is_some() || acquired.head.sequence == 0 {
            return Err(recovery(
                "retirement base requires a complete nonempty source cut",
            ));
        }
        let roots: Vec<_> = owners
            .iter()
            .map(|state| OwnerRoot {
                owner: state.owner,
                root: state.root.clone(),
            })
            .collect();
        check_roots(&acquired.profile, &roots).map_err(recovery)?;
        if owners.iter().any(|state| state.state_version == 0) {
            return Err(recovery("retirement owner version is invalid"));
        }
        self.check_current_base_dependencies_v3(dependencies)?;
        for reference in dependencies {
            self.read_artifact(reference)?;
            self.sync_artifact(reference)?;
        }
        // Verify the already-published plan without retaining its raw bytes.
        let mut reader = self.read_content_v1(plan)?;
        while reader.next_chunk()?.is_some() {}
        let plan_source = reader.finish()?.into_source();
        let event = acquired
            .tail
            .last()
            .or_else(|| acquired.base.as_ref().map(|base| &base.event))
            .ok_or_else(|| recovery("retirement source anchor is absent"))?;
        let mut event_bytes = canonical_value(event)?;
        event_bytes.push(b'\n');
        self.decode_current_anchor_bytes_v3(&acquired.head, &acquired.profile, &event_bytes)?;
        let mut published_sources = Vec::new();
        let mut owner_contents = Vec::with_capacity(owners.len());
        for owner in owners {
            let reference = self.publish_current_base_content_v3(
                lease,
                &canonical_value(owner)?,
                &mut published_sources,
            )?;
            owner_contents.push(reference);
        }
        let source_event =
            self.publish_current_base_content_v3(lease, &event_bytes, &mut published_sources)?;
        let pages =
            self.publish_current_dependency_pages_v3(lease, dependencies, &mut published_sources)?;
        let retention = if let Some((catalog, history)) = retained {
            let original_event = if let Some(event) = &history.boundary.event {
                let mut bytes = canonical_value(event)?;
                bytes.push(b'\n');
                self.decode_current_anchor_bytes_v3(
                    &history.boundary.predecessor,
                    &acquired.profile,
                    &bytes,
                )?;
                Some(
                    serde_json::to_value(self.publish_current_base_content_v3(
                        lease,
                        &bytes,
                        &mut published_sources,
                    )?)
                    .map_err(recovery)?,
                )
            } else {
                None
            };
            Some(RetirementRetentionV1 {
                catalog: serde_json::to_value(&catalog.reference).map_err(recovery)?,
                history: RetirementHistoryBoundaryWireV1 {
                    predecessor: history.boundary.predecessor.clone(),
                    original_event,
                    first_retained_ordinal: history.boundary.first_retained_ordinal,
                },
            })
        } else {
            None
        };
        let (document, bytes, transition) = self.layout_current_retirement_base_v1(
            acquired,
            &owner_contents,
            &source_event,
            pages,
            plan,
            retention,
        )?;
        if let Some(expected) = expected {
            if transition != expected.transition || bytes != expected.bytes {
                return Err(changed(
                    "retirement base differs from its read-only preview",
                ));
            }
        }
        let directory = self.root.authority_path().join(CURRENT);
        self.create_dir_durable(&directory, 0)?;
        self.ops.fault(FaultPoint::BeforeCurrentBasePublish)?;
        self.validate_writer_lease(lease)?;
        self.check_current_v2(acquired)?;
        if let Some(expected) = expected {
            self.check_current_retirement_base_preview_v1(acquired, expected)?;
        }
        self.check_content_source_v1(&plan_source)?;
        for source in &published_sources {
            self.check_content_source_v1(source)?;
        }
        if let Some((catalog, history)) = retained {
            self.check_prepared_current_retained_catalog_v1(acquired, catalog)?;
            self.check_prepared_retirement_history_boundary_v1(acquired, history)?;
        }
        self.ensure_bootstrap_file(
            &directory,
            &self.current_retirement_base_path_v1(&transition),
            &bytes,
        )?;
        self.ops.sync_dir(&self.io_scope, &directory)?;
        self.ops.fault(FaultPoint::AfterCurrentBaseSync)?;
        let base = self.read_current_retirement_base_v1(&acquired.profile, &transition)?;
        self.check_current_v2(acquired)?;
        if let Some(expected) = expected {
            self.check_current_retirement_base_preview_v1(acquired, expected)?;
        }
        if let Some((catalog, history)) = retained {
            self.check_prepared_current_retained_catalog_v1(acquired, catalog)?;
            self.check_prepared_retirement_history_boundary_v1(acquired, history)?;
        }
        if base.source != acquired.head
            || base.owners.as_slice() != owners
            || base.dependencies != dependencies
            || base.retention.as_ref().map(|retention| &retention.wire)
                != document.retention.as_ref()
        {
            return Err(changed(
                "retirement base readback differs from its preparation",
            ));
        }
        Ok(base)
    }

    /// Independently read B from its exact C/digest binding. No current pointer,
    /// surviving source segment or caller request is used as a content backup.
    /// The result alone does not prove that E ever committed.
    pub fn read_current_retirement_base_v1(
        &self,
        profile: &CurrentProfile,
        transition: &CurrentRetirementTransitionV1,
    ) -> Result<CurrentRetirementBaseV1, StoreError> {
        profile.validate().map_err(recovery)?;
        self.validate_project_binding()?;
        let path = self.current_retirement_base_path_v1(transition);
        let mut stamps = Vec::new();
        let bytes = self.current_read_tracked(&path, &mut stamps)?;
        let base = Self::decode_current_retirement_base_wire_v1(
            &self.current_wire_binding_v1(profile)?,
            transition.base_digest(),
            &bytes,
        )?;
        if &base.source.logical()? != transition.source() {
            return Err(recovery("retirement base source cut differs"));
        }
        let mut contents = BTreeMap::new();
        let mut needed = BTreeSet::new();
        let owner_references = Self::decode_current_owner_references_v3(&base.owners, profile)?;
        let owners = self.decode_current_owner_contents_v3(
            base.owners,
            profile,
            &mut contents,
            &mut needed,
        )?;
        let reference = ContentRefV1::from_value(base.source_event).map_err(recovery)?;
        needed.insert(reference.digest().clone());
        let content = self.resolve_current_base_content_v3(&reference, &mut contents)?;
        let event = self.decode_current_anchor_bytes_v3(&base.source, profile, &content.bytes)?;
        let envelope = CurrentEventEnvelopeV1::from_payload(&event.payload).map_err(recovery)?;
        needed.insert(envelope.body.digest().clone());
        let body = self.resolve_current_base_content_v3(&envelope.body, &mut contents)?;
        let payload = Self::decode_current_event_body_v1(&envelope, &body.bytes)?;
        payload.validate_event_identity(&event).map_err(recovery)?;
        let dependencies =
            self.decode_current_dependencies_v3(base.dependencies, &mut contents, &mut needed)?;
        self.check_current_base_dependencies_v3(&dependencies)?;
        let mut dependency_sources = Vec::new();
        for reference in &dependencies {
            let (sources, missing) =
                self.observe_current_path_sources_v2(&reference.path, AuthorityFileKindV1::File)?;
            self.read_artifact(reference)?;
            if missing.is_some() {
                return Err(changed("retirement dependency appeared during acquisition"));
            }
            dependency_sources.extend(sources);
        }
        let plan = ContentRefV1::from_value(base.plan).map_err(recovery)?;
        // The plan may be chunked; its bytes are not an owner codec input.
        let mut plans = BTreeMap::new();
        let (_, plan_chunks) = self.read_current_git_content_inner_v1(&mut plans, &plan, false)?;
        let retention = self.decode_retirement_retention_v1(
            profile,
            transition,
            &base.source,
            base.retention,
            &mut contents,
            &mut needed,
        )?;
        let mut direct_content_references = needed
            .iter()
            .map(|digest| {
                contents
                    .get(digest)
                    .map(|content| content.reference.clone())
                    .ok_or_else(|| recovery("B direct content observation missing"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        direct_content_references.push(plan.clone());
        let (mut content_sources, mut content_chunks) =
            self.current_base_content_sources_v3(&contents, needed)?;
        content_sources.push(plans.remove(plan.digest()).expect("observed plan").source);
        content_chunks.extend(plan_chunks);
        content_chunks.sort_by(|a, b| a.path.cmp(&b.path));
        content_chunks.dedup();
        let value = CurrentRetirementBaseV1 {
            store_id: self.store_id,
            profile: profile.clone(),
            transition: transition.clone(),
            source: base.source,
            source_event: event,
            source_payload: payload,
            owners: Arc::new(owners),
            owner_references,
            dependencies,
            plan,
            retention,
            stamp: stamps
                .pop()
                .ok_or_else(|| recovery("retirement base source absent"))?,
            dependency_sources,
            content_sources,
            content_chunks,
            direct_content_references,
        };
        self.check_current_retirement_base_v1(&value)?;
        Ok(value)
    }

    fn decode_retirement_retention_v1(
        &self,
        profile: &CurrentProfile,
        transition: &CurrentRetirementTransitionV1,
        source: &Anchor,
        wire: Option<RetirementRetentionV1>,
        contents: &mut BTreeMap<Sha256Digest, ResolvedBaseContentV3>,
        needed: &mut BTreeSet<Sha256Digest>,
    ) -> Result<Option<LoadedRetirementRetentionV1>, StoreError> {
        let Some(wire) = wire else {
            return Ok(None);
        };
        let catalog = ContentRefV1::from_value(wire.catalog.clone()).map_err(recovery)?;
        let binding =
            crate::retention::RetainedCatalogBindingV1::new(self, profile, transition.source())?;
        // This proves descriptor encoding/binding only. Its membership comes
        // from this exact B and its real E, not from the descriptor itself.
        self.read_retained_catalog_v1(&catalog, &binding)?;
        needed.insert(catalog.digest().clone());
        self.resolve_current_base_content_v3(&catalog, contents)?;
        let (event, after_roots) = if let Some(value) = &wire.history.original_event {
            let reference = ContentRefV1::from_value(value.clone()).map_err(recovery)?;
            if reference.byte_length() > CANONICAL_CONTROL_MAX_BYTES {
                return Err(recovery(
                    "retained history predecessor exceeds the event bound",
                ));
            }
            needed.insert(reference.digest().clone());
            let content = self.resolve_current_base_content_v3(&reference, contents)?;
            let event = self.decode_current_anchor_bytes_v3(
                &wire.history.predecessor,
                profile,
                &content.bytes,
            )?;
            let envelope =
                CurrentEventEnvelopeV1::from_payload(&event.payload).map_err(recovery)?;
            (Some(event), envelope.after_roots)
        } else {
            (None, Vec::new())
        };
        let history = RetainedHistoryBoundaryV1 {
            predecessor: wire.history.predecessor.clone(),
            event,
            after_roots,
            first_retained_ordinal: wire.history.first_retained_ordinal,
        };
        Self::check_retirement_history_boundary_v1(source, &history)?;
        Ok(Some(LoadedRetirementRetentionV1 {
            wire,
            catalog,
            history,
        }))
    }

    pub fn check_current_retirement_base_v1(
        &self,
        base: &CurrentRetirementBaseV1,
    ) -> Result<(), StoreError> {
        self.check_current_retirement_base_sources_v1(base, None)
    }

    // Existing canonical files share the authority root with derived runtime
    // entries. Root metadata is not their namespace observation: keep its exact
    // identity, every file stamp and all lower ancestor stamps. Directory and
    // missing-target observations must not use this rule.
    fn current_existing_file_source_matches_v1(
        expected: &AuthorityFileStampV1,
        actual: &AuthorityFileStampV1,
    ) -> bool {
        expected == actual
            || (expected.relative_path == ".keelume"
                && actual.relative_path == expected.relative_path
                && expected.file_kind == AuthorityFileKindV1::Directory
                && actual.file_kind == AuthorityFileKindV1::Directory
                && expected.device_id == actual.device_id
                && expected.inode == actual.inode)
    }

    // Beyond the shared root rule, only an explicitly supplied publication may
    // change its own ancestor metadata; identities and all file stamps remain.
    fn current_source_matches_published_artifact_v1(
        expected: &AuthorityFileStampV1,
        actual: &AuthorityFileStampV1,
        published: Option<&ArtifactRef>,
    ) -> bool {
        Self::current_existing_file_source_matches_v1(expected, actual)
            || (expected.file_kind == AuthorityFileKindV1::Directory
                && actual.file_kind == AuthorityFileKindV1::Directory
                && expected.relative_path == actual.relative_path
                && expected.device_id == actual.device_id
                && expected.inode == actual.inode
                && published.is_some_and(|artifact| {
                    artifact
                        .path
                        .starts_with(&format!("{}/", expected.relative_path))
                }))
    }

    fn check_current_retirement_base_sources_v1(
        &self,
        base: &CurrentRetirementBaseV1,
        published: Option<&ArtifactRef>,
    ) -> Result<(), StoreError> {
        if base.store_id != self.store_id {
            return Err(changed("retirement base belongs to another Store"));
        }
        self.validate_project_binding()?;
        for stamp in std::iter::once(&base.stamp).chain(base.dependency_sources.iter()) {
            let actual = self.current_stamp(&self.root.as_path().join(&stamp.relative_path))?;
            if !Self::current_source_matches_published_artifact_v1(stamp, &actual, published) {
                return Err(changed("retirement base or dependency source changed"));
            }
        }
        for source in &base.content_sources {
            self.check_content_source_v1(source)?;
        }
        Ok(())
    }

    fn sync_current_retirement_base_v1(
        &self,
        lease: &WriterLease,
        base: &CurrentRetirementBaseV1,
    ) -> Result<(), StoreError> {
        self.validate_writer_lease(lease)?;
        self.check_current_retirement_base_v1(base)?;
        for reference in &base.dependencies {
            self.sync_artifact(reference)?;
        }
        let mut files = BTreeSet::new();
        let mut directories = BTreeSet::new();
        for source in &base.content_sources {
            for stamp in &source.chunk_stamps {
                files.insert(self.root.as_path().join(&stamp.relative_path));
            }
            for stamp in &source.ancestor_stamps {
                directories.insert(self.root.as_path().join(&stamp.relative_path));
            }
        }
        files.insert(self.current_retirement_base_path_v1(&base.transition));
        directories.insert(self.root.authority_path().join(CURRENT));
        directories.insert(self.root.authority_path());
        directories.insert(self.root.as_path().to_owned());
        for file in files {
            self.ops.sync_file(&self.io_scope, &file)?;
        }
        for directory in directories.iter().rev() {
            self.ops.sync_dir(&self.io_scope, directory)?;
        }
        self.check_current_retirement_base_v1(base)
    }

    /// Match the complete E reference vector to the exact B already selected
    /// by its envelope transition. This is structural content validation only:
    /// owner semantics and canonical E membership remain separate obligations.
    fn check_current_retirement_state_references_v1(
        base: &CurrentRetirementBaseV1,
        payload: &CurrentEventPayload,
    ) -> Result<(), StoreError> {
        Self::check_current_retirement_owner_references_v1(&base.owners, payload)
    }

    /// Check the C/B/E relation and E's complete logical body. This is content
    /// validation, not evidence that E belongs to a durable canonical segment.
    /// Installation must separately acquire that segment and publish its anchor.
    pub fn validate_current_retirement_event_v1(
        &self,
        base: &CurrentRetirementBaseV1,
        event: &StoredEvent,
        range: &SegmentRange,
        through: &SegmentCut,
    ) -> Result<CurrentEventPayload, StoreError> {
        self.read_current_retirement_event_v1(base, event, range, through)
            .map(|value| value.0)
    }

    /// Resolve only the B named by this checked E. The old segment need not
    /// survive for a catalog original, but C/B/E identity and owner bindings do.
    pub fn read_current_retirement_event_base_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        event: &ResolvedCurrentEventV1,
    ) -> Result<Option<CurrentRetirementEventBaseV1>, StoreError> {
        self.check_resolved_current_events_v1(acquired, std::slice::from_ref(event))?;
        let envelope =
            CurrentEventEnvelopeV1::from_payload(&event.event().payload).map_err(recovery)?;
        let Some(transition) = envelope.retirement() else {
            return Ok(None);
        };
        let base = self.read_current_retirement_base_v1(&acquired.profile, transition)?;
        self.check_current_retirement_event_binding_v1(
            &base,
            event.event(),
            event.event_range(),
            None,
        )?;
        Self::check_current_retirement_state_references_v1(&base, event.payload())?;
        let observation = self.observe_resolved_current_event_v1(acquired, event)?;
        self.check_current_retirement_base_v1(&base)?;
        Ok(Some(CurrentRetirementEventBaseV1 {
            base,
            event: observation,
        }))
    }

    /// Preserve B's direct physical dependencies without retaining its decoded
    /// owners. App separately expands original-owner, seed and catalog meaning.
    pub fn into_current_retirement_base_closure_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        qualified: CurrentRetirementEventBaseV1,
    ) -> Result<CurrentRetirementClosureV1, StoreError> {
        self.check_resolved_current_event_observations_v1(
            acquired,
            std::slice::from_ref(&qualified.event),
        )?;
        self.check_current_retirement_base_v1(&qualified.base)?;
        let base = qualified.base;
        let protection = CurrentRetirementBaseProtectionV1 {
            event: qualified.event,
            stamp: base.stamp,
            raw_digest: base.transition.base_digest().clone(),
            references: base.direct_content_references,
            content_sources: base.content_sources,
            content_chunks: base.content_chunks,
            dependencies: base.dependencies,
            dependency_sources: base.dependency_sources,
        };
        let closure = CurrentRetirementClosureV1 {
            store_id: self.store_id,
            cut: acquired.cut.clone(),
            profile: acquired.profile.clone(),
            contents: BTreeMap::new(),
            artifacts: Vec::new(),
            bases: vec![protection],
            events: Vec::new(),
            path_observations: Vec::new(),
        };
        self.check_current_retirement_closure_v1(acquired, &closure)?;
        Ok(closure)
    }

    pub fn merge_current_retirement_closure_v1(
        &self,
        acquired: &CurrentAcquisitionV2,
        target: &mut CurrentRetirementClosureV1,
        source: CurrentRetirementClosureV1,
    ) -> Result<(), StoreError> {
        self.check_current_v2(acquired)?;
        if target.store_id != self.store_id
            || target.cut != acquired.cut
            || target.profile != acquired.profile
        {
            return Err(changed(
                "closure merge target belongs to another Store/cut/profile",
            ));
        }
        self.check_current_retirement_closure_v1(acquired, &source)?;
        for (digest, content) in source.contents {
            if let Some(prior) = target.contents.get(&digest) {
                if prior.reference != content.reference {
                    return Err(recovery("merged retirement content descriptors conflict"));
                }
            } else {
                target.contents.insert(digest, content);
            }
        }
        target.artifacts.extend(source.artifacts);
        target.bases.extend(source.bases);
        target.events.extend(source.events);
        target.path_observations.extend(source.path_observations);
        // The complete merged closure is rechecked once by its final consumer.
        // Do not revisit every older B while assembling each subsequent page.
        self.check_current_v2(acquired)
    }

    fn check_current_retirement_base_protection_v1(
        &self,
        protection: &CurrentRetirementBaseProtectionV1,
    ) -> Result<(), StoreError> {
        for expected in std::iter::once(&protection.stamp).chain(&protection.dependency_sources) {
            let path = self.root.as_path().join(&expected.relative_path);
            let actual = match expected.file_kind {
                AuthorityFileKindV1::File => self.io_scope.file_stamp(&path)?,
                AuthorityFileKindV1::Directory => self.io_scope.directory_stamp(&path)?,
            };
            if !Self::current_existing_file_source_matches_v1(expected, &actual) {
                return Err(changed("retained E base/dependency source changed"));
            }
        }
        self.check_content_sources_v1(&protection.content_sources)?;
        Ok(())
    }

    fn inventory_current_retirement_base_protection_v1(
        &self,
        inventory: &mut CurrentRetirementInventoryV1,
        protection: &CurrentRetirementBaseProtectionV1,
    ) -> Result<(), StoreError> {
        self.check_current_retirement_base_protection_v1(protection)?;
        self.inventory_file_v1(
            inventory,
            &protection.stamp.relative_path,
            CurrentRetirementFileRoleV1::RetirementBase,
            protection.raw_digest.clone(),
            false,
            true,
        )?;
        if inventory.files[&protection.stamp.relative_path].stamp != protection.stamp {
            return Err(changed("inventory retained E base changed"));
        }
        self.inventory_content_sources_v1(
            inventory,
            &protection.content_sources,
            &protection.content_chunks,
        )?;
        for reference in &protection.dependencies {
            self.inventory_file_v1(
                inventory,
                &reference.path,
                CurrentRetirementFileRoleV1::Artifact,
                reference.raw_digest.clone(),
                false,
                true,
            )?;
            let expected = protection
                .dependency_sources
                .iter()
                .find(|stamp| stamp.relative_path == reference.path)
                .ok_or_else(|| recovery("retained E dependency target source missing"))?;
            if inventory.files[&reference.path].stamp != *expected {
                return Err(changed("inventory retained E dependency changed"));
            }
        }
        for ancestor in protection
            .dependency_sources
            .iter()
            .filter(|s| s.file_kind == AuthorityFileKindV1::Directory)
        {
            if let Some(prior) = inventory.content_ancestors.get(&ancestor.relative_path) {
                if prior.device_id != ancestor.device_id || prior.inode != ancestor.inode {
                    return Err(changed("inventory retained E ancestry changed"));
                }
            } else {
                inventory
                    .content_ancestors
                    .insert(ancestor.relative_path.clone(), ancestor.clone());
            }
        }
        self.check_current_retirement_base_protection_v1(protection)
    }

    fn check_current_retirement_event_binding_v1(
        &self,
        base: &CurrentRetirementBaseV1,
        event: &StoredEvent,
        range: Option<&SegmentRange>,
        through: Option<&SegmentCut>,
    ) -> Result<CurrentEventEnvelopeV1, StoreError> {
        self.check_current_retirement_base_v1(base)?;
        let bytes = canonical_value(event)?;
        let decision =
            RetainedCurrentEventReadV1::from_bytes(self.generation_id(), &base.profile, &bytes)?;
        let source_range = base.source.range.physical();
        Self::check_current_retirement_envelope_v1(
            CurrentRetirementBindingInputsV1 {
                generation: self.generation_id(),
                profile: &base.profile,
                transition: &base.transition,
                source_range: &source_range,
                source_after_roots: &base.source_payload.after_roots,
                owners: &base.owners,
            },
            &decision,
            range,
            through,
        )?;
        Ok(decision.envelope)
    }

    fn read_current_retirement_event_v1(
        &self,
        base: &CurrentRetirementBaseV1,
        event: &StoredEvent,
        range: &SegmentRange,
        through: &SegmentCut,
    ) -> Result<(CurrentEventPayload, ContentSourceV1, Vec<CurrentGitChunkV3>), StoreError> {
        let envelope = self.check_current_retirement_event_binding_v1(
            base,
            event,
            Some(range),
            Some(through),
        )?;
        let mut bodies = BTreeMap::new();
        let (bytes, chunks) =
            self.read_current_git_content_inner_v1(&mut bodies, &envelope.body, true)?;
        let payload = Self::decode_current_event_body_v1(&envelope, &bytes)?;
        Self::check_current_retirement_state_references_v1(base, &payload)?;
        payload.validate_event_identity(event).map_err(recovery)?;
        let source = bodies
            .remove(envelope.body.digest())
            .expect("checked retirement body")
            .source;
        self.check_current_retirement_base_v1(base)?;
        self.check_content_source_v1(&source)?;
        Ok((payload, source, chunks))
    }

    fn retirement_anchor_path_v1(
        &self,
        coordinate: &BaseCoordinate,
    ) -> Result<PathBuf, StoreError> {
        let relative = Self::current_retirement_anchor_relative_v1(coordinate)?;
        Ok(self.root.as_path().join(relative.as_str()))
    }

    fn load_retirement_row_v1(
        &self,
        profile: &CurrentProfile,
        row: &SegmentEventV1,
        expected_source: Option<&Anchor>,
        sources: &mut Vec<AuthorityFileStampV1>,
    ) -> Result<LoadedBase, StoreError> {
        let envelope =
            CurrentEventEnvelopeV1::from_payload(&row.event.payload).map_err(recovery)?;
        let transition = envelope
            .retirement()
            .ok_or_else(|| recovery("retirement declaration absent"))?;
        let base = Arc::new(self.read_current_retirement_base_v1(profile, transition)?);
        if expected_source.is_some_and(|expected| *expected != base.source) {
            return Err(recovery(
                "retirement source anchor differs from the exact predecessor",
            ));
        }
        let (payload, body_source, body_chunks) =
            self.read_current_retirement_event_v1(&base, &row.event, &row.range, &row.through)?;
        sources.push(base.stamp.clone());
        sources.extend(base.dependency_sources.iter().cloned());
        let path = self.current_retirement_base_path_v1(transition);
        let mut content_sources = base.content_sources.clone();
        content_sources.push(body_source.clone());
        let mut content_chunks = base.content_chunks.clone();
        content_chunks.extend(body_chunks);
        content_chunks.sort_by(|a, b| a.path.cmp(&b.path));
        content_chunks.dedup();
        let coordinate = BaseCoordinate {
            path: path
                .strip_prefix(self.root.as_path())
                .map_err(recovery)?
                .to_str()
                .ok_or_else(|| recovery("non-UTF8 retirement path"))?
                .into(),
            digest: transition.base_digest().as_str().into(),
            anchor: Anchor::from_row(row)?,
            resume_at: locator::Position {
                ordinal: row.range.ordinal,
                byte_boundary: row.range.byte_boundary,
            },
        };
        let membership = CurrentRetirementMembershipV1 {
            coordinate: coordinate.clone(),
            base: Arc::clone(&base),
            decision_event: row.event.clone(),
            decision_payload: payload.clone(),
            decision_body_source: body_source,
            anchor_source: None,
            canonical_source: None,
        };
        let mut loaded = LoadedBase {
            coordinate,
            owners: Arc::clone(&base.owners),
            dependencies: base.dependencies.clone(),
            event: row.event.clone(),
            payload,
            content_sources,
            content_chunks,
            artifacts: BTreeMap::new(),
            retirement: Some(membership),
        };
        self.load_current_base_artifacts_v3(&mut loaded, sources)?;
        Ok(loaded)
    }

    fn load_installed_retirement_v1(
        &self,
        coordinate: &BaseCoordinate,
        profile: &CurrentProfile,
        sources: &mut Vec<AuthorityFileStampV1>,
    ) -> Result<LoadedBase, StoreError> {
        let bytes =
            self.current_read_tracked(&self.retirement_anchor_path_v1(coordinate)?, sources)?;
        let anchor_source = sources
            .last()
            .cloned()
            .ok_or_else(|| recovery("retirement anchor source absent"))?;
        let event = self.decode_current_anchor_bytes_v3(&coordinate.anchor, profile, &bytes)?;
        let row = SegmentEventV1 {
            event,
            range: coordinate.anchor.range.physical(),
            through: coordinate.anchor.logical()?,
        };
        let mut loaded = self.load_retirement_row_v1(profile, &row, None, sources)?;
        if loaded.coordinate != *coordinate {
            return Err(recovery(
                "retirement pointer differs from C/B/E installation",
            ));
        }
        loaded
            .retirement
            .as_mut()
            .ok_or_else(|| recovery("retirement installation has no membership"))?
            .anchor_source = Some(anchor_source);
        Ok(loaded)
    }

    /// An ordinary base resumes after E, so its carry must separately prove
    /// E's occurrence in the retained live segment chain. A self-consistent
    /// B plus an arbitrary copied E file is insufficient.
    fn qualify_carried_retirement_row_v1(
        &self,
        membership: &mut CurrentRetirementMembershipV1,
    ) -> Result<(), StoreError> {
        let source = self.acquire_segment_source_v1()?;
        let anchor = &membership.coordinate.anchor;
        let mut reader = self.segment_reader_v1(
            &source,
            SegmentPosition {
                ordinal: anchor.range.ordinal,
                byte_boundary: anchor.range.byte_offset,
            },
            SegmentPosition {
                ordinal: anchor.range.ordinal,
                byte_boundary: anchor.range.byte_boundary,
            },
            false,
        )?;
        let row = reader
            .next_event()?
            .ok_or_else(|| recovery("carried retirement decision is absent"))?;
        if row.event != membership.decision_event || Anchor::from_row(&row)? != *anchor {
            return Err(recovery(
                "carried retirement differs from its actual canonical row",
            ));
        }
        let (reads, partial) = reader.finish()?;
        if partial.is_some() {
            return Err(recovery(
                "carried retirement has a partial canonical source",
            ));
        }
        self.check_segment_source_v1(&source)?;
        self.check_segment_read_set_v1(&reads)?;
        membership.canonical_source = Some((source, Arc::new(reads)));
        self.check_current_retirement_membership_inner_v1(membership, None)
    }

    fn check_current_retirement_membership_inner_v1(
        &self,
        membership: &CurrentRetirementMembershipV1,
        published: Option<&ArtifactRef>,
    ) -> Result<(), StoreError> {
        self.check_current_retirement_base_sources_v1(&membership.base, published)?;
        self.check_content_source_v1(&membership.decision_body_source)?;
        if let Some(stamp) = &membership.anchor_source
            && self.current_stamp(&self.root.as_path().join(&stamp.relative_path))? != *stamp
        {
            return Err(changed("retirement decision anchor changed"));
        }
        if let Some((source, reads)) = &membership.canonical_source {
            self.check_segment_source_v1(source)?;
            self.check_segment_read_set_v1(reads)?;
        }
        Ok(())
    }

    /// Settle the actual membership that admits a retained original. The
    /// target original's catalog pages/body are separately synchronized by
    /// its resolved observation. No cleanup or second E occurs here.
    pub fn sync_current_retirement_membership_v1(
        &self,
        lease: &WriterLease,
        acquired: &CurrentAcquisitionV2,
    ) -> Result<(), StoreError> {
        self.validate_writer_lease(lease)?;
        self.check_current_v2(acquired)?;
        let membership = acquired
            .retirement_membership_v1()
            .ok_or_else(|| recovery("current cut has no retirement membership"))?;
        self.sync_current_retirement_base_v1(lease, &membership.base)?;
        let mut files = BTreeSet::new();
        let mut directories = BTreeSet::new();
        for stamp in &membership.decision_body_source.chunk_stamps {
            files.insert(self.root.as_path().join(&stamp.relative_path));
        }
        for stamp in &membership.decision_body_source.ancestor_stamps {
            directories.insert(self.root.as_path().join(&stamp.relative_path));
        }
        if let Some(stamp) = &membership.anchor_source {
            files.insert(self.root.as_path().join(&stamp.relative_path));
        }
        // E itself is in the retained continuous suffix, including when its
        // copied installation anchor has not yet been published.
        files.insert(self.segment_data_path_v1(membership.coordinate.anchor.range.ordinal));
        files.insert(self.segment_head_path_v1());
        if let Some(base) = &acquired.base {
            files.insert(self.current_base_path(&base.coordinate)?);
        }
        if acquired.pointer.is_some() {
            files.insert(self.current_pointer_path());
        }
        directories.insert(self.root.authority_path().join(CURRENT));
        directories.insert(self.root.authority_path().join(segments::DIRECTORY));
        directories.insert(self.root.authority_path());
        directories.insert(self.root.as_path().to_owned());
        for file in files {
            self.ops.sync_file(&self.io_scope, &file)?;
        }
        for directory in directories.iter().rev() {
            self.ops.sync_dir(&self.io_scope, directory)?;
        }
        self.check_current_v2(acquired)
    }

    /// Finish publication of the already observed E. Reentry resynchronizes
    /// the same contents, decision and pointer; it never appends another E.
    /// This publishes no cleanup permission and removes no canonical data.
    pub fn publish_current_retirement_v1(
        &self,
        lease: &WriterLease,
        acquired: &CurrentAcquisitionV2,
    ) -> Result<CurrentAcquisitionV2, StoreError> {
        self.validate_writer_lease(lease)?;
        self.check_current_v2(acquired)?;
        if acquired.partial.is_some() {
            return Err(recovery(
                "retirement publication cannot cross a partial tail",
            ));
        }
        let base = acquired
            .base
            .as_ref()
            .filter(|base| is_retirement_coordinate(&base.coordinate))
            .ok_or_else(|| recovery("current cut has no committed retirement base"))?;
        // Reads establish visibility, never durability. Settle all direct B/E
        // contents and artifacts again before publishing the installation.
        let mut files = BTreeSet::new();
        let mut directories = BTreeSet::new();
        for source in &base.content_sources {
            for stamp in &source.chunk_stamps {
                files.insert(self.root.as_path().join(&stamp.relative_path));
            }
            for stamp in &source.ancestor_stamps {
                directories.insert(self.root.as_path().join(&stamp.relative_path));
            }
        }
        files.insert(self.current_base_path(&base.coordinate)?);
        files.insert(self.segment_data_path_v1(base.coordinate.anchor.range.ordinal));
        files.insert(self.segment_head_path_v1());
        for reference in &base.dependencies {
            self.sync_artifact(reference)?;
        }
        for file in files {
            self.ops.sync_file(&self.io_scope, &file)?;
        }
        directories.insert(self.root.authority_path().join(CURRENT));
        directories.insert(self.root.authority_path().join(segments::DIRECTORY));
        directories.insert(self.root.authority_path());
        directories.insert(self.root.as_path().to_owned());
        for directory in directories.iter().rev() {
            self.ops.sync_dir(&self.io_scope, directory)?;
        }
        self.check_current_v2(acquired)?;
        let directory = self.root.authority_path().join(CURRENT);
        let anchor_path = self.retirement_anchor_path_v1(&base.coordinate)?;
        let mut anchor_bytes = canonical_value(&base.event)?;
        anchor_bytes.push(b'\n');
        self.ensure_bootstrap_file(&directory, &anchor_path, &anchor_bytes)?;
        self.ops.sync_file(&self.io_scope, &anchor_path)?;
        self.ops.sync_dir(&self.io_scope, &directory)?;
        let anchor =
            self.ops
                .read_bounded_exact(&self.io_scope, &anchor_path, anchor_bytes.len() as u64)?;
        if anchor.bytes != anchor_bytes {
            return Err(changed("retirement anchor changed during publication"));
        }
        let DeclarationPayload::Project(project) = &self.project.payload else {
            return Err(recovery("bound declaration is not Project"));
        };
        let pointer = Pointer {
            schema_version: 3,
            protocol: NG_PROTOCOL.into(),
            generation_id: self.generation_id().as_str().into(),
            project_id: project.id.as_str().into(),
            profile: serde_json::to_value(&acquired.profile).map_err(recovery)?,
            current: base.coordinate.clone(),
            // Crossing this boundary may never fall back to the pre-retirement
            // base. Later ordinary rollovers can retain post-E predecessors.
            previous: None,
        };
        let bytes = encode_current_control_v3(&pointer)?;
        self.ops.fault(FaultPoint::BeforeCurrentPointerPublish)?;
        self.validate_writer_lease(lease)?;
        self.check_current_v2(acquired)?;
        if self.current_stamp(&anchor_path)? != anchor.stamp {
            return Err(changed(
                "retirement anchor changed before pointer publication",
            ));
        }
        self.ops.atomic_replace(
            &self.io_scope,
            &directory,
            &self.current_pointer_path(),
            &bytes,
        )?;
        self.ops.fault(FaultPoint::AfterCurrentPointerRename)?;
        self.ops.sync_dir(&self.io_scope, &directory)?;
        self.ops.fault(FaultPoint::AfterCurrentPointerSync)?;
        let installed = self.acquire_current_v2(&acquired.profile)?;
        if installed.cut != acquired.cut || installed.retirement_publication_required() {
            return Err(changed(
                "retirement installation changed the observed logical cut",
            ));
        }
        Ok(installed)
    }

    fn resolve_current_base_content_v3<'a>(
        &self,
        reference: &ContentRefV1,
        contents: &'a mut BTreeMap<Sha256Digest, ResolvedBaseContentV3>,
    ) -> Result<&'a ResolvedBaseContentV3, StoreError> {
        if !contents.contains_key(reference.digest()) {
            let mut reader = self.read_content_v1(reference)?;
            let mut bytes = Vec::new();
            let mut chunks = Vec::new();
            while let Some(chunk) = reader.next_chunk()? {
                let full = self.content_chunk_path_v1(reference, chunk.ordinal())?;
                let relative = full
                    .strip_prefix(self.root.as_path())
                    .map_err(recovery)?
                    .to_str()
                    .ok_or_else(|| recovery("non-UTF8 content chunk path"))?;
                chunks.push(CurrentGitChunkV3 {
                    path: keelume_model::RepoRelativePath::new(relative).map_err(recovery)?,
                    raw_digest: sha256(chunk.unverified_bytes()),
                    byte_length: chunk.unverified_bytes().len() as u64,
                });
                bytes.extend_from_slice(chunk.unverified_bytes());
            }
            let source = reader.finish()?.into_source();
            // Only whole-content success exposes the bytes and per-chunk facts.
            if source.chunk_stamps.len() != chunks.len()
                || source
                    .chunk_stamps
                    .iter()
                    .zip(&chunks)
                    .any(|(stamp, chunk)| {
                        stamp.relative_path != chunk.path.as_str()
                            || stamp.length != chunk.byte_length
                    })
            {
                return Err(changed("content source does not cover its observed chunks"));
            }
            contents.insert(
                reference.digest().clone(),
                ResolvedBaseContentV3 {
                    reference: reference.clone(),
                    bytes,
                    source,
                    chunks,
                },
            );
        }
        let content = contents
            .get(reference.digest())
            .expect("content inserted above");
        if &content.reference != reference {
            return Err(recovery(
                "same content digest has inconsistent descriptor fields",
            ));
        }
        Ok(content)
    }

    fn decode_current_dependencies_v3(
        &self,
        root: DependencyPagesV3,
        contents: &mut BTreeMap<Sha256Digest, ResolvedBaseContentV3>,
        needed: &mut BTreeSet<Sha256Digest>,
    ) -> Result<Vec<ArtifactRef>, StoreError> {
        let head = Self::decode_current_dependency_head_v3(&root)?;
        let mut decoder = CurrentDependencyPagesDecodeV3::new(&head)?;
        let mut dependencies = Vec::new();
        while let Some(reference) = decoder.next_reference().cloned() {
            needed.insert(reference.digest().clone());
            let content = self.resolve_current_base_content_v3(&reference, contents)?;
            dependencies.extend(decoder.decode_observed_next(&content.bytes)?);
        }
        decoder.finish()?;
        Ok(dependencies)
    }

    fn load_current_base(
        &self,
        coordinate: &BaseCoordinate,
        profile: &CurrentProfile,
        sources: &mut Vec<AuthorityFileStampV1>,
    ) -> Result<LoadedBase, StoreError> {
        let path = self.current_base_path(coordinate)?;
        if is_retirement_coordinate(coordinate) {
            return self.load_installed_retirement_v1(coordinate, profile, sources);
        }
        let bytes = self.current_read_tracked(&path, sources)?;
        let mut base = self.decode_current_base_bytes(coordinate, profile, &bytes)?;
        self.load_current_base_artifacts_v3(&mut base, sources)?;
        Ok(base)
    }

    fn load_current_base_artifacts_v3(
        &self,
        base: &mut LoadedBase,
        sources: &mut Vec<AuthorityFileStampV1>,
    ) -> Result<(), StoreError> {
        for reference in &base.dependencies {
            let path = self.path_from_relative(&reference.path)?;
            let (path_sources, missing) =
                self.observe_current_path_sources_v2(&reference.path, AuthorityFileKindV1::File)?;
            sources.push(self.current_stamp(&path)?);
            let artifact = Arc::new(self.read_artifact(reference)?);
            if missing.is_some() {
                return Err(changed(
                    "necessary base artifact appeared during acquisition",
                ));
            }
            base.artifacts.insert(
                reference.path.clone(),
                LoadedCurrentArtifactV2 {
                    artifact,
                    sources: path_sources,
                },
            );
        }
        Ok(())
    }

    fn check_current_envelope(
        &self,
        version: u64,
        protocol: &str,
        generation: &str,
        project_id: &str,
        encoded_profile: &Value,
        expected: &CurrentProfile,
    ) -> Result<(), StoreError> {
        self.current_wire_binding_v1(expected)?.check_envelope(
            version,
            protocol,
            generation,
            project_id,
            encoded_profile,
        )
    }

    fn read_current_anchor(
        &self,
        acquired: &CurrentAcquisitionV2,
        anchor: &Anchor,
        set: &mut SegmentReadSetV1,
    ) -> Result<StoredEvent, StoreError> {
        let range = anchor.range.physical();
        let mut reader = self.segment_reader_with_set_v1(
            &acquired.segment_source,
            SegmentPosition {
                ordinal: range.ordinal,
                byte_boundary: range.byte_offset,
            },
            SegmentPosition {
                ordinal: range.ordinal,
                byte_boundary: range.byte_boundary,
            },
            false,
            std::mem::take(set),
        )?;
        let row = reader
            .next_event()?
            .ok_or_else(|| recovery("anchor event is absent"))?;
        if Anchor::from_row(&row)? != *anchor {
            return Err(recovery("anchor differs from its actual segment event"));
        }
        let (observed, partial) = reader.finish()?;
        if partial.is_some() {
            return Err(recovery("anchor has a partial canonical source"));
        }
        *set = observed;
        let envelope =
            CurrentEventEnvelopeV1::from_payload(&row.event.payload).map_err(recovery)?;
        envelope
            .validate_event_identity(&row.event)
            .map_err(recovery)?;
        if envelope.profile != acquired.profile {
            return Err(recovery("anchor profile differs"));
        }
        Ok(row.event)
    }

    fn decode_current_anchor_bytes_v3(
        &self,
        anchor: &Anchor,
        profile: &CurrentProfile,
        bytes: &[u8],
    ) -> Result<StoredEvent, StoreError> {
        if anchor.byte_boundary.checked_sub(anchor.byte_offset)
            != anchor
                .range
                .byte_boundary
                .checked_sub(anchor.range.byte_offset)
        {
            return Err(recovery("invalid current anchor physical span"));
        }
        Ok(Self::decode_current_anchor_wire_v3(
            self.generation_id(),
            profile,
            &anchor.logical()?,
            &anchor.range.physical(),
            bytes,
        )?
        .event)
    }

    /// A locator/history walk checks event continuity; it never restores owner
    /// state. E remains an actual row here even though current acquisition must
    /// replace the base through C/B/E instead of replaying an owner delta.
    fn advance_current_history_row_v1(
        &self,
        profile: &CurrentProfile,
        head: &mut Anchor,
        roots: &mut Vec<OwnerRoot>,
        row: &SegmentEventV1,
    ) -> Result<CurrentEventEnvelopeV1, StoreError> {
        let envelope =
            CurrentEventEnvelopeV1::from_payload(&row.event.payload).map_err(recovery)?;
        if let Some(transition) = envelope.retirement()
            && (transition.source() != &head.logical()?
                || row.range.byte_offset != 0
                || head.range.ordinal.checked_add(1) != Some(row.range.ordinal))
        {
            return Err(recovery(
                "historical retirement differs from its source boundary",
            ));
        }
        self.check_current_row_envelope_v1(profile, head, roots, row, &envelope)?;
        *head = Anchor::from_row(row)?;
        *roots = envelope.after_roots.clone();
        Ok(envelope)
    }

    fn advance_current_envelope_v1(
        &self,
        profile: &CurrentProfile,
        head: &mut Anchor,
        roots: &mut Vec<OwnerRoot>,
        row: &SegmentEventV1,
        envelope: CurrentEventEnvelopeV1,
    ) -> Result<CurrentEventEnvelopeV1, StoreError> {
        // Current-state restoration always takes the dedicated C/B/E path.
        if envelope.retirement().is_some() {
            return Err(recovery(
                "retirement cannot advance an ordinary current tail",
            ));
        }
        self.check_current_row_envelope_v1(profile, head, roots, row, &envelope)?;
        *roots = envelope.after_roots.clone();
        *head = Anchor::from_row(row)?;
        Ok(envelope)
    }

    fn check_current_row_envelope_v1(
        &self,
        profile: &CurrentProfile,
        head: &Anchor,
        roots: &[OwnerRoot],
        row: &SegmentEventV1,
        envelope: &CurrentEventEnvelopeV1,
    ) -> Result<(), StoreError> {
        if row.event.sequence
            != head
                .sequence
                .checked_add(1)
                .ok_or_else(|| recovery("sequence overflow"))?
            || row.event.previous_digest != head.event()?
            || row.through.encoded_byte_count
                != head
                    .byte_boundary
                    .checked_add(row.range.byte_boundary - row.range.byte_offset)
                    .ok_or_else(|| recovery("encoded byte count overflow"))?
        {
            return Err(recovery(
                "segment tail does not continue the exact independent base/coverage cut",
            ));
        }
        envelope
            .validate_event_identity(&row.event)
            .map_err(recovery)?;
        envelope
            .validate_against(profile, (head.sequence != 0).then_some(roots))
            .map_err(recovery)?;
        Ok(())
    }

    fn current_artifact_root_stamp(
        &self,
        relative_path: &str,
    ) -> Result<Option<AuthorityFileStampV1>, StoreError> {
        let path = self.root.as_path().join(relative_path);
        match observed_metadata(&path) {
            Ok(metadata) if metadata.is_dir() => self.current_stamp(&path).map(Some),
            Ok(_) => Err(recovery("artifact root is not a real directory")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(StoreError::io(path, error)),
        }
    }

    fn check_current_artifact_roots(
        &self,
        acquired: &CurrentAcquisitionV2,
        published: Option<&ArtifactRef>,
    ) -> Result<(), StoreError> {
        for fact in &acquired.artifact_roots {
            let observed = self.current_artifact_root_stamp(&fact.relative_path)?;
            // Only the exact supplied publication may create/change its own
            // root. It cannot excuse another root or any current dependency.
            if published.is_some_and(|reference| {
                reference
                    .path
                    .starts_with(&format!("{}/", fact.relative_path))
            }) {
                continue;
            }
            if observed != fact.stamp {
                return Err(changed(
                    "a canonical artifact root changed during acquisition",
                ));
            }
        }
        Ok(())
    }

    pub fn check_current_v2(&self, acquired: &CurrentAcquisitionV2) -> Result<(), StoreError> {
        record_current_work(CurrentWork::SourceCheck);
        if acquired.store_id != self.store_id {
            return Err(changed("current acquisition belongs to another Store"));
        }
        self.validate_project_binding()?;
        self.check_current_artifact_roots(acquired, None)?;
        self.check_segment_source_v1(&acquired.segment_source)?;
        self.check_segment_read_set_v1(&acquired.segment_reads)?;
        for source in &acquired.tail_content_sources {
            self.check_content_source_v1(source)?;
        }
        // These are control files and existing retirement-file dependencies,
        // not directory listings or missing-target observations.
        for expected in &acquired.sources {
            let actual = self.current_stamp(&self.root.as_path().join(&expected.relative_path))?;
            if !Self::current_existing_file_source_matches_v1(expected, &actual) {
                return Err(changed("a current dependency or ledger coordinate changed"));
            }
        }
        // Artifact namespaces above retain complete directory observations;
        // existing base files retain root identity and every other source stamp.
        if let Some(base) = &acquired.base {
            if let Some(membership) = &base.retirement {
                self.check_current_retirement_membership_inner_v1(membership, None)?;
            }
            for source in &base.content_sources {
                self.check_content_source_v1(source)?;
            }
            for artifact in base.artifacts.values() {
                for expected in &artifact.sources {
                    let actual =
                        self.current_stamp(&self.root.as_path().join(&expected.relative_path))?;
                    if !Self::current_existing_file_source_matches_v1(expected, &actual) {
                        return Err(changed(
                            "necessary base artifact ancestry or source changed",
                        ));
                    }
                }
            }
        }
        if acquired.pointer.is_none() {
            match observed_metadata(&self.current_pointer_path()) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(StoreError::io(self.current_pointer_path(), error)),
                Ok(_) => return Err(changed("current pointer appeared during acquisition")),
            }
        }
        Ok(())
    }

    /// The caller first checks rollover_due and constructs owner states only
    /// then. This publishes a materialization of the existing durable event,
    /// never a new domain commit. No canonical ledger truncation or GC occurs.
    pub fn rollover_current_v2(
        &self,
        lease: &WriterLease,
        acquired: &CurrentAcquisitionV2,
        owners: &[OwnerState],
        dependencies: &[ArtifactRef],
    ) -> Result<bool, StoreError> {
        self.publish_current_base_v2(lease, acquired, owners, dependencies, false)
    }

    /// Explicit repair of a rejected current base from the retained previous
    /// base plus the exact canonical tail. Never an ordinary eager snapshot.
    pub fn repair_current_base_v2(
        &self,
        lease: &WriterLease,
        acquired: &CurrentAcquisitionV2,
        owners: &[OwnerState],
        dependencies: &[ArtifactRef],
    ) -> Result<bool, StoreError> {
        self.publish_current_base_v2(lease, acquired, owners, dependencies, true)
    }

    fn publish_current_base_v2(
        &self,
        lease: &WriterLease,
        acquired: &CurrentAcquisitionV2,
        owners: &[OwnerState],
        dependencies: &[ArtifactRef],
        repair: bool,
    ) -> Result<bool, StoreError> {
        self.validate_writer_lease(lease)?;
        self.check_current_v2(acquired)?;
        if acquired.partial.is_some() {
            return Err(recovery("cannot materialize an unresolved partial tail"));
        }
        if !acquired.rollover_due() && !(repair && acquired.used_previous) {
            return Ok(false);
        }
        let roots: Vec<_> = owners
            .iter()
            .map(|state| OwnerRoot {
                owner: state.owner,
                root: state.root.clone(),
            })
            .collect();
        check_roots(&acquired.profile, &roots).map_err(recovery)?;
        if roots != acquired.roots
            || owners.iter().any(|state| state.state_version == 0)
            || !dependencies
                .windows(2)
                .all(|pair| pair[0].path < pair[1].path)
            || !dependencies.contains(&self.project.reference)
        {
            return Err(recovery(
                "materialization does not match current roots/dependencies",
            ));
        }
        for dependency in dependencies {
            self.read_artifact(dependency)?;
        }
        self.check_current_v2(acquired)?;
        let rotated = self.start_fresh_segment_v1(
            lease,
            &acquired.segment_source,
            &acquired.head.logical()?,
        )?;
        let rebound = self.acquire_current_v2(&acquired.profile)?;
        if rebound.cut != acquired.cut || rebound.segment_source.head != rotated.head {
            return Err(changed("rotation changed the logical current cut"));
        }
        let acquired = &rebound;
        let resume_at = locator::Position {
            ordinal: acquired.active_segment_ordinal(),
            byte_boundary: 0,
        };
        let DeclarationPayload::Project(project) = &self.project.payload else {
            return Err(recovery("bound declaration is not Project"));
        };
        let mut published_sources = Vec::new();
        let mut owner_contents = Vec::with_capacity(owners.len());
        for owner in owners {
            let reference = self.publish_current_base_content_v3(
                lease,
                &canonical_value(owner)?,
                &mut published_sources,
            )?;
            owner_contents.push(serde_json::to_value(reference).map_err(recovery)?);
        }
        let event = acquired
            .tail
            .last()
            .or_else(|| acquired.base.as_ref().map(|base| &base.event))
            .ok_or_else(|| recovery("materialization requires its exact anchor event"))?;
        let mut event_bytes = canonical_value(event)?;
        event_bytes.push(b'\n');
        self.decode_current_anchor_bytes_v3(&acquired.head, &acquired.profile, &event_bytes)?;
        let anchor_event =
            self.publish_current_base_content_v3(lease, &event_bytes, &mut published_sources)?;
        let dependency_pages =
            self.publish_current_dependency_pages_v3(lease, dependencies, &mut published_sources)?;
        let base = Base {
            schema_version: 3,
            protocol: NG_PROTOCOL.into(),
            generation_id: self.generation_id().as_str().into(),
            project_id: project.id.as_str().into(),
            profile: serde_json::to_value(&acquired.profile).map_err(recovery)?,
            anchor: acquired.head.clone(),
            resume_at: resume_at.clone(),
            owners: owner_contents,
            anchor_event: serde_json::to_value(anchor_event).map_err(recovery)?,
            dependencies: dependency_pages,
            retirement: acquired
                .retirement_membership_v1()
                .map(|membership| membership.coordinate.clone()),
        };
        let bytes = encode_current_control_v3(&base)?;
        let digest = sha256(&bytes);
        let coordinate = BaseCoordinate {
            path: format!(
                ".keelume/{CURRENT}/base-{}-{}.json",
                acquired.head.sequence,
                &digest.as_str()[7..]
            ),
            digest: digest.as_str().into(),
            anchor: acquired.head.clone(),
            resume_at,
        };
        let directory = self.root.authority_path().join(CURRENT);
        self.create_dir_durable(&directory, 0)?;
        self.ops.fault(FaultPoint::BeforeCurrentBasePublish)?;
        for source in &published_sources {
            self.check_content_source_v1(source)?;
        }
        self.ensure_bootstrap_file(
            &directory,
            &self.root.as_path().join(&coordinate.path),
            &bytes,
        )?;
        self.ops.sync_dir(&self.io_scope, &directory)?;
        self.ops.fault(FaultPoint::AfterCurrentBaseSync)?;
        let published_base = self.ops.read_bounded_exact(
            &self.io_scope,
            &self.root.as_path().join(&coordinate.path),
            bytes.len() as u64,
        )?;
        if published_base.bytes != bytes {
            return Err(changed("new current base bytes changed during publication"));
        }
        let published_base = published_base.stamp;
        let pointer = Pointer {
            schema_version: 3,
            protocol: NG_PROTOCOL.into(),
            generation_id: self.generation_id().as_str().into(),
            project_id: project.id.as_str().into(),
            profile: base.profile,
            current: coordinate,
            previous: acquired.base.as_ref().map(|base| base.coordinate.clone()),
        };
        let pointer_bytes = encode_current_control_v3(&pointer)?;
        self.validate_writer_lease(lease)?;
        self.ops.fault(FaultPoint::BeforeCurrentPointerPublish)?;
        self.check_current_v2(acquired)?;
        for source in &published_sources {
            self.check_content_source_v1(source)?;
        }
        if self.current_stamp(&self.root.as_path().join(&published_base.relative_path))?
            != published_base
        {
            return Err(changed(
                "new current base changed before pointer publication",
            ));
        }
        self.ops.atomic_replace(
            &self.io_scope,
            &directory,
            &self.current_pointer_path(),
            &pointer_bytes,
        )?;
        self.ops.fault(FaultPoint::AfterCurrentPointerRename)?;
        self.ops.sync_dir(&self.io_scope, &directory)?;
        self.ops.fault(FaultPoint::AfterCurrentPointerSync)?;
        Ok(true)
    }

    fn publish_current_base_content_v3(
        &self,
        lease: &WriterLease,
        bytes: &[u8],
        sources: &mut Vec<ContentSourceV1>,
    ) -> Result<ContentRefV1, StoreError> {
        let reference = ContentRefV1::new(sha256(bytes), bytes.len() as u64).map_err(recovery)?;
        let mut input = bytes;
        let publication = self
            .publish_content_v1(lease, &reference, &mut input)
            .map_err(|error| {
                let cleanup = error.cleanup_error().map(ToString::to_string);
                let mut original = error.into_error();
                if let Some(cleanup) = cleanup {
                    original
                        .detail
                        .push_str(&format!("; content staging cleanup also failed: {cleanup}"));
                }
                original
            })?;
        sources.push(publication.into_source());
        Ok(reference)
    }

    fn publish_current_dependency_pages_v3(
        &self,
        lease: &WriterLease,
        dependencies: &[ArtifactRef],
        sources: &mut Vec<ContentSourceV1>,
    ) -> Result<DependencyPagesV3, StoreError> {
        let mut producer = CurrentDependencyPageProducerV3::new(dependencies);
        while let Some((expected, bytes)) = producer.next_page()? {
            let published = self.publish_current_base_content_v3(lease, &bytes, sources)?;
            if published != expected {
                return Err(changed("dependency publication differs from its layout"));
            }
        }
        producer.descriptor()
    }

    fn current_pointer_path(&self) -> PathBuf {
        self.root
            .authority_path()
            .join(CURRENT)
            .join("pointer.json")
    }

    pub fn current_tail_repair_plan_v2(
        &self,
        acquired: &CurrentAcquisitionV2,
    ) -> Result<Option<CurrentTailRepairPlanV1>, StoreError> {
        self.check_current_v2(acquired)?;
        acquired
            .partial
            .as_ref()
            .map(|tail| {
                if acquired.segment_source.pending_seal.is_some()
                    || tail.active_ordinal != acquired.active_segment_ordinal()
                {
                    return Err(recovery("only an unsealed active suffix may be repaired"));
                }
                let mut plan = CurrentTailRepairPlanV1 {
                    generation_id: self.generation_id().clone(),
                    active_ordinal: tail.active_ordinal,
                    head_raw_digest: acquired.segment_source.head.raw_digest.clone(),
                    active_source_digest: sha256(&canonical_value(
                        &acquired.segment_source.active_stamp,
                    )?),
                    valid_cut: acquired.cut.clone(),
                    original_len: tail.original_len,
                    truncate_to: tail.truncate_to,
                    prefix_last_digest: tail.prefix_last_digest.clone(),
                    suffix_digest: tail.suffix_digest.clone(),
                    plan_digest: sha256(b"pending"),
                };
                plan.plan_digest = sha256(&current_tail_plan_preimage(&plan)?);
                Ok(plan)
            })
            .transpose()
    }
    pub fn apply_current_tail_repair_v2(
        &self,
        lease: &WriterLease,
        acquired: &CurrentAcquisitionV2,
        plan: &CurrentTailRepairPlanV1,
    ) -> Result<crate::recovery::TailRepairOutcome, StoreError> {
        self.validate_writer_lease(lease)?;
        self.check_current_v2(acquired)?;
        let stale = || {
            StoreError::new(
                StoreErrorCode::StaleRecoveryPlan,
                "active canonical suffix differs from exact repair plan",
            )
        };
        if plan.generation_id != *self.generation_id()
            || sha256(&current_tail_plan_preimage(plan)?) != plan.plan_digest
            || acquired.active_segment_ordinal() != plan.active_ordinal
            || acquired.segment_source.head.raw_digest != plan.head_raw_digest
            || acquired.segment_source.pending_seal.is_some()
            || acquired.cut != plan.valid_cut
        {
            return Err(stale());
        }
        let path = self.segment_data_path_v1(plan.active_ordinal);
        if acquired.partial.is_none() {
            if acquired.active_segment_byte_length() != plan.truncate_to
                || acquired.cut.last_digest != plan.prefix_last_digest
            {
                return Err(stale());
            }
            self.ops.sync_file(&self.io_scope, &path)?;
            self.ops.sync_dir(
                &self.io_scope,
                &self.root.authority_path().join(segments::DIRECTORY),
            )?;
            self.check_current_v2(acquired)?;
            return Ok(crate::recovery::TailRepairOutcome::AlreadyApplied);
        }
        if self.current_tail_repair_plan_v2(acquired)?.as_ref() != Some(plan) {
            return Err(stale());
        }
        self.validate_writer_lease(lease)?;
        self.check_current_v2(acquired)?;
        self.ops.truncate(&self.io_scope, &path, plan.truncate_to)?;
        self.ops.sync_dir(
            &self.io_scope,
            &self.root.authority_path().join(segments::DIRECTORY),
        )?;
        let repaired = self.acquire_current_v2(&acquired.profile)?;
        if repaired.cut != plan.valid_cut
            || repaired.active_segment_ordinal() != plan.active_ordinal
            || repaired.active_segment_byte_length() != plan.truncate_to
        {
            return Err(recovery(
                "active suffix repair did not preserve its exact valid cut",
            ));
        }
        Ok(crate::recovery::TailRepairOutcome::Applied)
    }
    /// Explicit rebuild streams retained wire events into a new unpublished
    /// generation. No canonical event/body, base, or previous cache is deleted.
    pub fn rebuild_current_locator_v2(
        &self,
        lease: &WriterLease,
        acquired: &CurrentAcquisitionV2,
    ) -> Result<(), StoreError> {
        self.validate_writer_lease(lease)?;
        self.check_current_v2(acquired)?;
        if acquired.partial.is_some() {
            return Err(recovery(
                "repair partial canonical tail before locator rebuild",
            ));
        }
        self.ensure_runtime(lease)?;
        let binding = self.current_locator_binding(&acquired.profile)?;
        let (origin, seed) = self.current_locator_seed_v1(acquired)?;
        // Pick an unused exact owned generation. Existing cache generations are
        // retained; this only avoids overwriting a published or interrupted one.
        let mut generation = locator::load(self, &binding, &seed)
            .map_or(0, |m| m.manifest.generation.saturating_add(1));
        loop {
            let path = self
                .current_locator_directory()
                .join(format!("generation-{generation:020}"));
            match observed_metadata(&path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(e) => return Err(StoreError::io(&path, e)),
                Ok(_) => {
                    generation = generation
                        .checked_add(1)
                        .ok_or_else(|| recovery("locator generation overflow"))?
                }
            }
        }
        let mut reader = self.segment_reader_v1(
            &acquired.segment_source,
            seed.position.physical(),
            acquired.end_position(),
            false,
        )?;
        let mut writer = locator::Writer::rebuild(self, lease, &binding, generation, &seed)?;
        let mut head = origin
            .as_ref()
            .map_or_else(Anchor::empty, |origin| origin.anchor.clone());
        let mut roots = origin
            .as_ref()
            .map_or_else(Vec::new, |origin| origin.roots.clone());
        while let Some(row) = reader.next_event()? {
            self.advance_current_history_row_v1(&acquired.profile, &mut head, &mut roots, &row)?;
            writer.push(&row)?;
        }
        let (_, partial) = reader.finish()?;
        if partial.is_some() || head != acquired.head || roots != acquired.roots {
            return Err(recovery("locator rebuild does not reach its acquired cut"));
        }
        if let Some(origin) = &origin {
            self.check_current_retained_history_seed_v1(acquired, origin)?;
        }
        self.check_current_v2(acquired)?;
        writer.finish()?;
        self.check_current_v2(acquired)
    }

    fn current_read_tracked(
        &self,
        path: &Path,
        sources: &mut Vec<AuthorityFileStampV1>,
    ) -> Result<Vec<u8>, StoreError> {
        let before = self.current_stamp(path)?;
        if before.file_kind != AuthorityFileKindV1::File
            || before.length > CANONICAL_CONTROL_MAX_BYTES
        {
            return Err(recovery(
                "current control must be a regular file of at most 1 MiB",
            ));
        }
        let read = self
            .ops
            .read_bounded_exact(&self.io_scope, path, before.length)?;
        check_current_control_size_v3(&read.bytes)?;
        if read.stamp != before || self.current_stamp(path)? != before {
            return Err(changed("current source changed while being read"));
        }
        sources.push(before);
        Ok(read.bytes)
    }

    fn current_stamp(&self, path: &Path) -> Result<AuthorityFileStampV1, StoreError> {
        let metadata = observed_metadata(path).map_err(|error| StoreError::io(path, error))?;
        let file_kind = if metadata.is_file() {
            AuthorityFileKindV1::File
        } else if metadata.is_dir() {
            AuthorityFileKindV1::Directory
        } else {
            return Err(recovery("current dependency is a symlink or special file"));
        };
        let nanos = |seconds: i64, remainder: i64| -> Result<u64, StoreError> {
            u64::try_from(seconds)
                .ok()
                .and_then(|seconds| seconds.checked_mul(1_000_000_000))
                .and_then(|seconds| {
                    u64::try_from(remainder)
                        .ok()
                        .and_then(|remainder| seconds.checked_add(remainder))
                })
                .ok_or_else(|| recovery("unrepresentable source timestamp"))
        };
        Ok(AuthorityFileStampV1 {
            changed_ns: nanos(metadata.ctime(), metadata.ctime_nsec())?,
            device_id: metadata.dev(),
            file_kind,
            inode: metadata.ino(),
            length: metadata.len(),
            modified_ns: nanos(metadata.mtime(), metadata.mtime_nsec())?,
            relative_path: path
                .strip_prefix(self.root.as_path())
                .map_err(recovery)?
                .to_str()
                .ok_or_else(|| recovery("non-UTF8 current path"))?
                .into(),
        })
    }
}

fn insert_retirement_content_ref_v1(
    references: &mut BTreeMap<Sha256Digest, ContentRefV1>,
    reference: ContentRefV1,
) -> Result<(), StoreError> {
    if let Some(prior) = references.get(reference.digest()) {
        if prior != &reference {
            return Err(recovery(
                "shared retirement content has inconsistent descriptors",
            ));
        }
    } else {
        references.insert(reference.digest().clone(), reference);
    }
    Ok(())
}

fn content_publish_error_v1(error: crate::content::ContentPublishErrorV1) -> StoreError {
    let cleanup = error.cleanup_error().map(ToString::to_string);
    let mut original = error.into_error();
    original
        .detail
        .insert_str(0, "current event content publication: ");
    if let Some(cleanup) = cleanup {
        original
            .detail
            .push_str(&format!("; content staging cleanup also failed: {cleanup}"));
    }
    original
}

fn check_current_control_size_v3(bytes: &[u8]) -> Result<(), StoreError> {
    if bytes.len() as u64 > CANONICAL_CONTROL_MAX_BYTES {
        return Err(recovery("current control exceeds its 1 MiB encoded bound"));
    }
    Ok(())
}

fn encode_current_control_v3(value: &impl Serialize) -> Result<Vec<u8>, StoreError> {
    let bytes = encode_document(value)?;
    check_current_control_size_v3(&bytes)?;
    Ok(bytes)
}

fn encode_document(value: &impl Serialize) -> Result<Vec<u8>, StoreError> {
    let body = serde_json::to_value(value).map_err(recovery)?;
    let digest = sha256(&canonical_value(&body)?).as_str().to_owned();
    canonical_value(&Document { body, digest })
}

fn decode_document<T: serde::de::DeserializeOwned + Serialize>(
    bytes: &[u8],
) -> Result<T, StoreError> {
    let document: Document =
        serde_json::from_value(parse_json_strict(bytes).map_err(recovery)?).map_err(recovery)?;
    // Move the parsed body into the exact two-field wire projection, without
    // cloning it. Retain the original struct decoder first: serde also accepts
    // a sequence for a struct, which must still fail its object byte comparison.
    let projected = Value::Object(
        [
            ("body".to_owned(), document.body),
            ("digest".to_owned(), Value::String(document.digest)),
        ]
        .into_iter()
        .collect(),
    );
    let body = &projected["body"];
    let digest = projected["digest"]
        .as_str()
        .expect("Document digest is a string");
    let invalid_encoding = |error: keelume_model::ModelError| {
        StoreError::new(StoreErrorCode::InvalidEvent, error.to_string())
    };
    if !canonical_json_value_matches_v1(&projected, bytes).map_err(invalid_encoding)?
        || sha256(&canonicalize_json_value_v1(body).map_err(invalid_encoding)?).as_str() != digest
    {
        return Err(recovery(
            "current document canonical encoding or integrity digest is invalid",
        ));
    }
    let value = T::deserialize(body).map_err(recovery)?;
    if serde_json::to_value(&value).map_err(recovery)? != *body {
        return Err(recovery("current document omits required fields"));
    }
    Ok(value)
}

fn check_current_supplied_content_v3(
    reference: &ContentRefV1,
    bytes: &[u8],
) -> Result<(), StoreError> {
    if reference.byte_length() != bytes.len() as u64 || reference.digest() != &sha256(bytes) {
        return Err(recovery(
            "supplied logical content differs from its exact reference",
        ));
    }
    Ok(())
}

fn recovery(error: impl std::fmt::Display) -> StoreError {
    StoreError::new(StoreErrorCode::RecoveryRequired, error.to_string())
}
fn changed(detail: &str) -> StoreError {
    StoreError::new(StoreErrorCode::ReadSourceChanged, detail)
}

fn checked_tail_body_bytes_v1(envelopes: &[CurrentEventEnvelopeV1]) -> Result<u64, StoreError> {
    envelopes.iter().try_fold(0_u64, |total, envelope| {
        total
            .checked_add(envelope.body.byte_length())
            .ok_or_else(|| recovery("current tail body byte count overflow"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event_codec::{decode_stored_event, draft_preimage, stored_preimage};
    use crate::segments::checked_event;
    use keelume_model::canonical::{CanonicalJson, CanonicalPayload};
    use keelume_model::current::{BeforeRoots, OwnerDelta, profile::CurrentOwner};
    use keelume_model::event::{OperationAddress, OperationKey};
    use keelume_model::{
        DeclaredRef, ModelSchemaVersion, OperationEpoch, Project, ProjectId, ValidatedText,
    };
    use std::{fs, io::Write};

    // Preserve the old complete reconstruction as a differential oracle for
    // this boundary. The Model suite separately retains the old encoder.
    fn legacy_decode_document<T: serde::de::DeserializeOwned + Serialize>(
        bytes: &[u8],
    ) -> Result<T, StoreError> {
        let document: Document =
            serde_json::from_value(parse_json_strict(bytes).map_err(recovery)?)
                .map_err(recovery)?;
        if canonical_value(&document)? != bytes
            || sha256(&canonical_value(&document.body)?).as_str() != document.digest
        {
            return Err(recovery(
                "current document canonical encoding or integrity digest is invalid",
            ));
        }
        let value: T = serde_json::from_value(document.body.clone()).map_err(recovery)?;
        if serde_json::to_value(&value).map_err(recovery)? != document.body {
            return Err(recovery("current document omits required fields"));
        }
        Ok(value)
    }

    #[test]
    fn document_borrowed_decode_preserves_complete_validation_and_error_order() {
        #[derive(Debug, Deserialize, PartialEq, Serialize)]
        #[serde(deny_unknown_fields)]
        struct TypedBody {
            count: u64,
            optional: Option<String>,
            text: String,
            values: Value,
        }
        let body = serde_json::json!({
            "count":u64::MAX,"optional":null,"text":"✻\u{0000}\n",
            "values":[{"z":true,"a":[i64::MIN,{}]}]
        });
        let valid = encode_document(&body).unwrap();
        let mut cases = vec![
            valid.clone(),
            b"{}".to_vec(),
            b"[]".to_vec(),
            br#"[{},"unused"]"#.to_vec(),
            br#"[{"n":1.5},"unused"]"#.to_vec(),
            b"null".to_vec(),
            b"{".to_vec(),
            br#"{"body":{},"digest":null}"#.to_vec(),
            br#"{"body":{},"digest":0}"#.to_vec(),
            br#"{"body":{},"digest":[]}"#.to_vec(),
            br#"{"body":{}}"#.to_vec(),
            br#"{"digest":"unused"}"#.to_vec(),
            br#"{"body":{},"body":{},"digest":"unused"}"#.to_vec(),
            br#"{"body":{"a":0,"a":1},"digest":"unused"}"#.to_vec(),
            br#"{"body":{"n":1.5},"digest":"unused"}"#.to_vec(),
            br#" {"body":{"n":1.5},"digest":"unused"}"#.to_vec(),
            br#"{"body":{"n":1.5},"digest":0}"#.to_vec(),
            br#"{"body":{},"digest":"unused","extra":true}"#.to_vec(),
        ];
        let mut spaced = valid.clone();
        spaced.insert(0, b' ');
        cases.push(spaced);
        let mut trailing = valid.clone();
        trailing.push(b'\n');
        cases.push(trailing);
        let mut corrupt: Value = parse_json_strict(&valid).unwrap();
        corrupt["digest"] = serde_json::json!(sha256(b"not this body").as_str());
        cases.push(canonical_value(&corrupt).unwrap());
        for field in ["count", "optional", "text", "values"] {
            let mut missing = body.clone();
            missing.as_object_mut().unwrap().remove(field);
            cases.push(encode_document(&missing).unwrap());
        }
        for invalid_body in [
            Value::Null,
            serde_json::json!("not an object"),
            serde_json::json!({"count":-1,"optional":null,"text":"x","values":[]}),
            serde_json::json!({"count":1,"optional":null,"text":false,"values":[]}),
            serde_json::json!({"count":1,"optional":null,"text":"x","values":[],"extra":0}),
        ] {
            cases.push(encode_document(&invalid_body).unwrap());
        }
        let diagnostic = |error: StoreError| (error.code, error.path, error.offset, error.detail);
        for bytes in cases {
            assert_eq!(
                decode_document::<TypedBody>(&bytes).map_err(diagnostic),
                legacy_decode_document::<TypedBody>(&bytes).map_err(diagnostic),
                "document boundary differs for {:?}",
                String::from_utf8_lossy(&bytes)
            );
        }
        let decoded = decode_document::<TypedBody>(&valid).unwrap();
        assert_eq!(serde_json::to_value(decoded).unwrap(), body);
        let mut missing_optional = body;
        missing_optional.as_object_mut().unwrap().remove("optional");
        let error =
            decode_document::<TypedBody>(&encode_document(&missing_optional).unwrap()).unwrap_err();
        assert_eq!(error.code, StoreErrorCode::RecoveryRequired);
        assert_eq!(error.detail, "current document omits required fields");
    }

    fn owner() -> OwnerState {
        OwnerState {
            owner: CurrentOwner::Bootstrap,
            state_version: 3,
            root: sha256(b"synthetic current state"),
            payload: CanonicalPayload::new(b"{}".to_vec()).unwrap(),
        }
    }
    fn initial() -> ArtifactDraft {
        ArtifactDraft {
            protocol: NG_PROTOCOL.into(),
            generation_id: GenerationId::new(sha256(b"physical current fixture").as_str()).unwrap(),
            work_package_candidate_publication: None,
            plan_candidate_publication: None,
            project_init: Some(keelume_model::artifact::ProjectInitBinding {
                operation_id: sha256(b"initial operation"),
                actor_reference: DeclaredRef::new("fixture/author").unwrap(),
                provenance: vec![],
            }),
            payload: DeclarationPayload::Project(Project {
                schema_version: ModelSchemaVersion::V1,
                id: ProjectId::new("P").unwrap(),
                name: ValidatedText::new("Physical fixture").unwrap(),
            }),
            semantic_json: CanonicalJson::new(b"{}".to_vec()).unwrap(),
            markdown_body: "# Physical fixture".into(),
        }
    }
    fn fixture() -> (tempfile::TempDir, Store, WriterLease) {
        let root = tempfile::tempdir().unwrap();
        let (store, lease, _) = Store::initialize_current_v2(
            StoreRoot::new(root.path().to_owned()),
            initial(),
            &CurrentProfile::bootstrap(),
        )
        .unwrap();
        (root, store, lease)
    }
    fn segment_path(store: &Store, ordinal: u64) -> PathBuf {
        store
            .root
            .as_path()
            .join(format!(".keelume/segments-v1/{ordinal:020}.jsonl"))
    }
    fn active_segment_path(store: &Store) -> PathBuf {
        let bytes = fs::read(store.root.authority_path().join("segments-v1/head.json")).unwrap();
        let head = store.decode_segment_head_v1(&bytes).unwrap();
        segment_path(store, head.active.ordinal)
    }
    fn segment_snapshot(store: &Store) -> BTreeMap<PathBuf, Vec<u8>> {
        fs::read_dir(store.root.authority_path().join("segments-v1"))
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                assert!(entry.file_type().unwrap().is_file());
                let path = entry.path();
                let bytes = fs::read(&path).unwrap();
                (path, bytes)
            })
            .collect()
    }
    fn physical_segment_ordinal(path: &Path) -> Option<u64> {
        if path.parent()?.file_name()? != "segments-v1" {
            return None;
        }
        segments::parse_data_path(&format!(
            ".keelume/segments-v1/{}",
            path.file_name()?.to_str()?
        ))
    }
    fn locator_manifest(store: &Store) -> Value {
        parse_json_strict(
            &fs::read(store.current_locator_directory().join("manifest.json")).unwrap(),
        )
        .unwrap()
    }
    fn locator_page_path(store: &Store, manifest: &Value, bucket: usize, ordinal: u64) -> PathBuf {
        let generation = manifest["manifest"]["generation"].as_u64().unwrap();
        store.current_locator_directory().join(format!(
            "generation-{generation:020}/{bucket:02x}-{ordinal:020}.jsonl"
        ))
    }

    // This physical fixture has one explicit epoch; it does not model owner
    // epoch admission. Located events retain the complete address they stored.
    fn fixture_address(store: &Store, operation_id: Sha256Digest) -> OperationAddress {
        OperationAddress::Public(OperationKey {
            generation_id: store.generation_id().clone(),
            operation_epoch: OperationEpoch::INITIAL,
            operation_id,
        })
    }
    fn event_address(event: &StoredEvent) -> OperationAddress {
        CurrentEventEnvelopeV1::from_payload(&event.payload)
            .unwrap()
            .operation_address
    }
    fn operation_key_digest(address: &OperationAddress) -> Sha256Digest {
        let encoded = String::from_utf8(canonical_value(address).unwrap()).unwrap();
        sha256(format!("operation-v3:{encoded}").as_bytes())
    }
    fn draft(store: &Store, sequence: u64, padding: usize) -> EventDraft {
        let owner = owner();
        let roots = vec![OwnerRoot {
            owner: owner.owner,
            root: owner.root,
        }];
        let payload = CurrentEventPayload {
            payload_version: 3,
            profile: CurrentProfile::bootstrap(),
            operation_address: fixture_address(
                store,
                sha256(format!("operation-{sequence}").as_bytes()),
            ),
            route: ValidatedText::new("fixture.physical_commit").unwrap(),
            request_fingerprint: sha256(format!("request-{sequence}").as_bytes()),
            before_roots: if sequence == 1 {
                BeforeRoots::Uninitialized
            } else {
                BeforeRoots::Initialized(roots.clone())
            },
            after_roots: roots,
            deltas: vec![OwnerDelta {
                owner: CurrentOwner::Bootstrap,
                delta_version: 3,
                payload: CanonicalPayload::new(b"{}".to_vec()).unwrap(),
            }],
            first_result: CanonicalPayload::new(
                canonical_value(
                    &serde_json::json!({"sequence":sequence, "padding":"x".repeat(padding)}),
                )
                .unwrap(),
            )
            .unwrap(),
        };
        EventDraft {
            protocol: NG_PROTOCOL.into(),
            generation_id: store.generation_id().clone(),
            operation_id: sha256(format!("operation-{sequence}").as_bytes()),
            actor: DeclaredRef::new("fixture/author").unwrap(),
            action: ValidatedText::new("fixture.physical_commit").unwrap(),
            subjects: vec![],
            artifacts: vec![store.project.reference.clone()],
            payload: payload.to_payload().unwrap(),
        }
    }
    fn retirement_references(states: &[OwnerState]) -> Vec<OwnerDelta> {
        states
            .iter()
            .map(|state| OwnerDelta {
                owner: state.owner,
                delta_version: 1,
                payload: CanonicalPayload::from_value(serde_json::json!({
                    "kind":"retirement_state_reference",
                    "state_version":state.state_version,
                    "root":state.root,
                }))
                .unwrap(),
            })
            .collect()
    }
    fn append(store: &Store, lease: &mut WriterLease, event: EventDraft) -> StoredEvent {
        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        let (event, is_new, locator) = store
            .append_current_v2(lease, &source, event, None)
            .unwrap()
            .into_parts();
        assert!(is_new);
        locator.unwrap();
        event.event().clone()
    }
    fn materialize(store: &Store, lease: &WriterLease) {
        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        assert!(
            store
                .rollover_current_v2(
                    lease,
                    &source,
                    &[owner()],
                    std::slice::from_ref(&store.project.reference)
                )
                .unwrap()
        );
    }
    fn seed_rows(store: &Store, lease: &WriterLease, first: u64, last: u64) {
        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        assert_eq!(source.cut.last_sequence + 1, first);
        let mut previous = source.cut.last_digest.clone();
        let mut all = Vec::new();
        for sequence in first..=last {
            let value = draft(store, sequence, 0);
            let mut payload = CurrentEventPayload::from_payload(&value.payload).unwrap();
            // These physical continuity rows share one owner body; sequence and
            // operation identity remain distinct in each wire envelope.
            payload.first_result =
                CanonicalPayload::new(b"{\"fixture\":\"shared body\"}".to_vec()).unwrap();
            let (wire, body, envelope) =
                Store::prepare_current_wire_draft_v1(&value, &payload).unwrap();
            if sequence == first {
                store
                    .publish_content_v1(lease, &envelope.body, &mut body.as_bytes())
                    .unwrap();
            }
            let (event, bytes) = encode_event(
                wire.clone(),
                wire.draft_digest().unwrap(),
                sequence,
                previous,
            )
            .unwrap();
            previous = Some(event.event_digest);
            all.extend(bytes);
        }
        let active = active_segment_path(&store);
        assert!(
            fs::metadata(&active).unwrap().len() + all.len() as u64
                <= keelume_model::canonical::CANONICAL_SEGMENT_MAX_BYTES
        );
        let mut file = fs::OpenOptions::new().append(true).open(&active).unwrap();
        file.write_all(&all).unwrap();
        file.sync_all().unwrap();
    }

    fn survey_artifact(store: &Store) -> ArtifactDraft {
        ArtifactDraft {
            protocol: NG_PROTOCOL.into(),
            generation_id: store.generation_id().clone(),
            work_package_candidate_publication: None,
            plan_candidate_publication: None,
            project_init: None,
            payload: DeclarationPayload::Survey(keelume_model::SurveyDraftRevision {
                schema_version: ModelSchemaVersion::V1,
                id: keelume_model::SurveyId::new("S1").unwrap(),
                project_id: ProjectId::new("P").unwrap(),
                revision: keelume_model::Revision::new(1).unwrap(),
                state: keelume_model::DeclarationState::Draft,
                body: ValidatedText::new("physical publication only").unwrap(),
                sources: vec![],
            }),
            semantic_json: CanonicalJson::new(b"{}".to_vec()).unwrap(),
            markdown_body: "# Retained publication".into(),
        }
    }

    fn plan_artifact(store: &Store) -> ArtifactDraft {
        ArtifactDraft {
            plan_candidate_publication: Some(
                keelume_model::artifact::PlanCandidatePublicationBindingV1 {
                    operation_epoch: OperationEpoch::INITIAL,
                    operation_id: sha256(b"uncommitted physical Plan publication"),
                    request_digest: sha256(b"opaque original Plan request"),
                },
            ),
            payload: DeclarationPayload::Plan(keelume_model::PlanRevision {
                schema_version: ModelSchemaVersion::V1,
                id: keelume_model::PlanId::new("P1").unwrap(),
                project_id: ProjectId::new("P").unwrap(),
                revision: keelume_model::Revision::new(1).unwrap(),
                state: keelume_model::DeclarationState::Draft,
                goal: ValidatedText::new("physical publication only").unwrap(),
                observable_success: vec![],
                non_goals: vec![],
                constraints: vec![],
                assumptions: vec![],
                unacceptable_failures: vec![],
                requirements: vec![],
                milestones: vec![],
                execution_dependencies: vec![],
                selected_frontier: vec![],
                sources: vec![],
                responsibility_contract: None,
            }),
            ..survey_artifact(store)
        }
    }

    fn history_fixture(indexed: bool) -> (tempfile::TempDir, Store, WriterLease) {
        let (root, store, mut lease) = fixture();
        append(&store, &mut lease, draft(&store, 1, 0));
        materialize(&store, &lease);
        let manifest_path = store.current_locator_directory().join("manifest.json");
        let first_coverage = fs::read(&manifest_path).unwrap();
        let mut second = draft(&store, 2, 256);
        second.action = ValidatedText::new("x".repeat(256)).unwrap();
        append(&store, &mut lease, second);
        // Typed physical rows, not additional legal Bootstrap operations.
        seed_rows(&store, &lease, 3, 1026);
        materialize(&store, &lease);
        if indexed {
            let source = store
                .acquire_current_v2(&CurrentProfile::bootstrap())
                .unwrap();
            store.rebuild_current_locator_v2(&lease, &source).unwrap();
        } else {
            // Later bucket bytes remain unpublished suffixes of the old head.
            fs::write(&manifest_path, first_coverage).unwrap();
        }
        seed_rows(&store, &lease, 1027, 1028);
        (root, store, lease)
    }

    #[test]
    fn current_missing_artifacts_root_is_read_only_and_source_guarded() {
        let (root, store, mut lease) = fixture();
        let original = append(&store, &mut lease, draft(&store, 1, 0));
        materialize(&store, &lease);
        let segments = segment_snapshot(&store);
        drop(lease);
        drop(store);
        let artifacts = root.path().join(".keelume/artifacts");
        let runtime = root.path().join(".keelume/.runtime");
        fs::remove_dir(&artifacts).unwrap();
        fs::remove_dir_all(&runtime).unwrap();

        let profile = CurrentProfile::bootstrap();
        let probe = crate::fsops::StoreIoProbe::start(&runtime).unwrap();
        let (store, absent) =
            Store::open_current_v2(StoreRoot::new(root.path().to_owned()), &profile).unwrap();
        assert_eq!(absent.cut().last_sequence, 1);
        assert_eq!(absent.artifact_entries(), 0);
        assert_eq!(absent.additional_artifact_roots().count(), 0);
        store.check_current_v2(&absent).unwrap();
        // A missing derived locator cannot establish operation absence and
        // ordinary lookup must not rebuild it as a side effect.
        assert!(
            store
                .lookup_current_operation_v2(&absent, &event_address(&original))
                .is_err()
        );
        assert!(!artifacts.exists());
        assert!(!runtime.exists());
        assert_eq!(segment_snapshot(&store), segments);
        assert_eq!(probe.snapshot().write_chunks, 0);
        assert_eq!(probe.snapshot().sync_attempts, 0);
        drop(probe);

        fs::create_dir(&artifacts).unwrap();
        assert_eq!(
            store.check_current_v2(&absent).unwrap_err().code,
            StoreErrorCode::ReadSourceChanged
        );
        let empty = store.acquire_current_v2(&profile).unwrap();
        assert_eq!(empty.artifact_entries(), 0);
        assert_eq!(empty.additional_artifact_roots().count(), 0);
        let entry = artifacts.join("unsettled.txt");
        fs::write(&entry, b"an observed directory entry").unwrap();
        assert_eq!(
            store.check_current_v2(&empty).unwrap_err().code,
            StoreErrorCode::ReadSourceChanged
        );
        let populated = store.acquire_current_v2(&profile).unwrap();
        assert_eq!(populated.artifact_entries(), 1);
        fs::remove_file(&entry).unwrap();
        fs::remove_dir(&artifacts).unwrap();
        assert_eq!(
            store.check_current_v2(&populated).unwrap_err().code,
            StoreErrorCode::ReadSourceChanged
        );

        // A real writer can create its typed publication namespace on demand.
        // This synthetic delta witnesses Store mechanics, not owner admission.
        let source = store.acquire_current_v2(&profile).unwrap();
        let (mut lease, source) = store
            .acquire_current_writer_with_source_v2(&profile, Some(&source))
            .unwrap();
        let artifact = survey_artifact(&store);
        let reference = artifact.reference().unwrap();
        let project = store
            .inspect_current_artifact_v2(&source, &store.project.reference)
            .unwrap();
        let directory = store
            .inspect_current_directory_v2(&source, ".keelume/segments-v1")
            .unwrap();
        let missing = store
            .inspect_current_artifact_path_v2(&source, &reference.path)
            .unwrap();
        assert!(missing.artifact().is_none());
        assert!(!runtime.exists());
        // Explicit repair creates only its runtime parents from canonical
        // inputs; neither the source event nor its segments are rewritten.
        store.rebuild_current_locator_v2(&lease, &source).unwrap();
        store.check_current_artifact_v2(&source, &project).unwrap();
        // Namespace and absence observations retain their full ancestry stamps.
        assert_eq!(
            store
                .check_current_directory_v2(&source, &directory)
                .unwrap_err()
                .code,
            StoreErrorCode::ReadSourceChanged
        );
        assert_eq!(
            store
                .check_current_artifact_path_v2(&source, &missing)
                .unwrap_err()
                .code,
            StoreErrorCode::ReadSourceChanged
        );
        assert_eq!(segment_snapshot(&store), segments);
        assert_eq!(
            store
                .lookup_current_operation_v2(&source, &event_address(&original))
                .unwrap()
                .unwrap()
                .event(),
            &original
        );
        let (event, is_new, locator) = store
            .append_current_v2(&mut lease, &source, draft(&store, 2, 0), Some(artifact))
            .unwrap()
            .into_parts();
        assert!(is_new);
        locator.unwrap();
        assert_eq!(event.event().sequence, 2);
        assert_eq!(
            store.read_artifact(&reference).unwrap().markdown_body,
            "# Retained publication"
        );
        assert!(!artifacts.exists());
        store.acquire_current_v2(&profile).unwrap();
    }

    #[test]
    fn current_optional_artifacts_root_preserves_required_scaffold_and_entry_types() {
        let (root, store, mut lease) = fixture();
        let event = append(&store, &mut lease, draft(&store, 1, 0));
        let envelope = CurrentEventEnvelopeV1::from_payload(&event.payload).unwrap();
        let body = store.content_chunk_path_v1(&envelope.body, 0).unwrap();
        drop(lease);
        let authority = root.path().join(".keelume");
        let artifacts = authority.join("artifacts");
        fs::remove_dir(&artifacts).unwrap();
        let profile = CurrentProfile::bootstrap();
        let open = || Store::open_current_v2(store.root.clone(), &profile);
        open().unwrap();
        for path in [
            authority.join("project.md"),
            authority.join(".gitignore"),
            authority.join("segments-v1/head.json"),
            active_segment_path(&store),
            body,
        ] {
            let bytes = fs::read(&path).unwrap();
            fs::remove_file(&path).unwrap();
            assert!(open().is_err(), "missing required {}", path.display());
            assert!(!path.exists(), "read recreated {}", path.display());
            fs::write(&path, bytes).unwrap();
        }
        let source = store.acquire_current_v2(&profile).unwrap();
        let project = authority.join("project.md");
        let bytes = fs::read(&project).unwrap();
        let inode = store.current_stamp(&project).unwrap().inode;
        let replacement = root.path().join("replacement-project.md");
        fs::write(&replacement, &bytes).unwrap();
        fs::rename(&replacement, &project).unwrap();
        assert_ne!(store.current_stamp(&project).unwrap().inode, inode);
        assert_eq!(fs::read(&project).unwrap(), bytes);
        assert_eq!(
            store.check_current_v2(&source).unwrap_err().code,
            StoreErrorCode::ReadSourceChanged,
            "identical Project bytes cannot excuse a changed file identity"
        );
        open().unwrap();
        let source = store.acquire_current_v2(&profile).unwrap();
        let unknown = authority.join("unknown-component");
        fs::write(&unknown, b"not a canonical scaffold component").unwrap();
        assert!(open().is_err());
        assert!(store.check_current_v2(&source).is_err());
        fs::remove_file(&unknown).unwrap();
        let external = tempfile::tempdir().unwrap();
        let keep = external.path().join("keep");
        fs::write(&keep, b"external bytes").unwrap();
        std::os::unix::fs::symlink(external.path(), &artifacts).unwrap();
        assert!(open().is_err());
        assert!(store.acquire_current_v2(&profile).is_err());
        assert_eq!(fs::read(&keep).unwrap(), b"external bytes");
        fs::remove_file(&artifacts).unwrap();
        fs::write(&artifacts, b"not a directory").unwrap();
        assert!(open().is_err());
        assert!(store.acquire_current_v2(&profile).is_err());
        fs::remove_file(&artifacts).unwrap();
        open().unwrap();

        let legacy_root = tempfile::tempdir().unwrap();
        let (legacy, legacy_lease) =
            Store::initialize(StoreRoot::new(legacy_root.path().to_owned()), initial()).unwrap();
        drop(legacy_lease);
        fs::remove_dir(legacy.root.authority_path().join("artifacts")).unwrap();
        assert_eq!(
            Store::open(legacy.root.clone()).err().unwrap().code,
            StoreErrorCode::RecoveryRequired
        );
    }

    #[test]
    fn current_artifact_publication_allows_its_root_but_rejects_unrelated_root_drift() {
        for drift in [false, true] {
            let (_root, mut store, mut lease) = fixture();
            append(&store, &mut lease, draft(&store, 1, 0));
            materialize(&store, &lease);
            let artifact = survey_artifact(&store);
            let reference = artifact.reference().unwrap();
            let source = store
                .acquire_current_v2(&CurrentProfile::bootstrap())
                .unwrap();
            let ledger = active_segment_path(&store);
            let before = fs::read(&ledger).unwrap();
            let control = instrument(&mut store);
            if drift {
                *control.after_artifact_publication.lock().unwrap() =
                    Some(store.root.authority_path().join("work_packages"));
            }
            // The synthetic owner delta is a common Store mechanics witness,
            // not a legal second Bootstrap or a Survey domain workflow.
            let result =
                store.append_current_v2(&mut lease, &source, draft(&store, 2, 0), Some(artifact));
            if drift {
                let error = result.err().unwrap();
                assert_eq!(error.observation(), AppendObservation::NotStarted);
                assert_eq!(error.stage(), AppendStage::BeforeAppend);
                assert_eq!(error.store_error().code, StoreErrorCode::ReadSourceChanged);
                assert_eq!(fs::read(&ledger).unwrap(), before);
            } else {
                let (event, is_new, locator) = result.unwrap().into_parts();
                let event = event.event().clone();
                assert!(is_new);
                locator.unwrap();
                assert!(event.artifacts.contains(&reference));
                assert_eq!(event.sequence, 2);
                let (_, reopened) =
                    Store::open_current_v2(store.root.clone(), &CurrentProfile::bootstrap())
                        .unwrap();
                assert_eq!(
                    reopened.cut().last_digest.as_ref(),
                    Some(&event.event_digest)
                );
            }
            // Failed append retains the published original for recovery too.
            assert_eq!(
                store.read_artifact(&reference).unwrap().markdown_body,
                "# Retained publication"
            );
        }
    }

    #[test]
    fn current_base_artifacts_share_checked_originals_and_retain_ancestry_guards() {
        let (_root, mut store, mut lease) = fixture();
        let artifact = survey_artifact(&store);
        let reference = artifact.reference().unwrap();
        store.publish_artifact(&mut lease, artifact).unwrap();
        append(&store, &mut lease, draft(&store, 1, 0));
        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        assert!(
            store
                .rollover_current_v2(
                    &lease,
                    &source,
                    &[owner()],
                    &[store.project.reference.clone(), reference.clone()]
                )
                .unwrap()
        );
        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        let retained =
            Arc::clone(&source.base.as_ref().unwrap().artifacts[&reference.path].artifact);
        let path = store.path_from_relative(&reference.path).unwrap();
        let project = store.root.authority_path().join("project.md");
        let original = fs::read(&path).unwrap();
        let control = instrument(&mut store);
        let probe =
            crate::fsops::StoreIoProbe::start(&store.root.authority_path().join(".runtime"))
                .unwrap();
        let inspected = store
            .inspect_current_artifacts_v2(&source, &[reference.clone(), reference.clone()])
            .unwrap();
        assert_eq!(inspected.len(), 2);
        for observation in inspected {
            let observation = observation.unwrap();
            assert!(Arc::ptr_eq(
                &retained,
                &observation.shared_artifact().unwrap()
            ));
            assert_eq!(observation.artifact(), Some(retained.as_ref()));
        }
        let work = probe.snapshot();
        assert_eq!((work.artifact_reads, work.artifact_read_bytes), (0, 0));
        assert_eq!(
            (work.retained_artifact_reuses, work.retained_artifact_bytes),
            (2, original.len() as u64 * 2)
        );
        assert_eq!(
            (work.current_acquisitions, work.current_source_checks),
            (0, 2)
        );
        assert_eq!(work.sync_attempts, 0);
        {
            let reads = control.read_paths.lock().unwrap();
            assert_eq!(
                reads.iter().filter(|read| **read == path).count(),
                0,
                "strictly checked base artifact must not be decoded/read again"
            );
            assert_eq!(
                reads.iter().filter(|read| **read == project).count(),
                2,
                "batch performs one complete source bracket"
            );
        }
        for kind in ["raw", "content", "semantic"] {
            let mut wrong = reference.clone();
            match kind {
                "raw" => wrong.raw_digest = sha256(b"different raw binding"),
                "content" => wrong.content_digest = sha256(b"different content binding"),
                "semantic" => wrong.semantic_digest = sha256(b"different semantic binding"),
                _ => unreachable!(),
            }
            assert_eq!(
                store
                    .inspect_current_artifact_v2(&source, &wrong)
                    .err()
                    .unwrap()
                    .code,
                StoreErrorCode::MissingOrCorruptArtifact
            );
        }
        fs::write(&path, b"changed retained original").unwrap();
        assert_eq!(
            store
                .inspect_current_artifacts_v2(&source, &[reference.clone()])
                .err()
                .unwrap()
                .code,
            StoreErrorCode::ReadSourceChanged
        );
        fs::write(&path, &original).unwrap();
        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        fs::write(
            path.parent().unwrap().join("new-sibling"),
            b"ancestry changed",
        )
        .unwrap();
        assert_eq!(fs::read(&path).unwrap(), original);
        assert_eq!(
            store
                .inspect_current_artifacts_v2(&source, &[reference])
                .err()
                .unwrap()
                .code,
            StoreErrorCode::ReadSourceChanged,
            "same artifact bytes do not excuse changed retained ancestry"
        );
        assert_eq!(control.effects.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn current_exact_artifact_inspection_tracks_absence_original_and_drift_without_writes() {
        let (_root, mut store, mut lease) = fixture();
        append(&store, &mut lease, draft(&store, 1, 0));
        materialize(&store, &lease);
        let artifact = survey_artifact(&store);
        let preview = artifact.canonical_preview().unwrap();
        let reference = preview.reference.clone();
        let path = store.path_from_relative(&reference.path).unwrap();
        let segments_before = segment_snapshot(&store);
        let control = instrument(&mut store);
        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        let absent = store
            .inspect_current_artifact_v2(&source, &reference)
            .unwrap();
        assert!(absent.artifact().is_none());
        assert_eq!(absent.reference(), &reference);
        assert_eq!(
            absent.guard.missing_path.as_deref(),
            Some(".keelume/surveys")
        );
        store.check_current_artifact_v2(&source, &absent).unwrap();
        assert_eq!(control.effects.load(Ordering::SeqCst), 0);

        fs::create_dir_all(path.parent().unwrap()).unwrap();
        assert!(store.check_current_artifact_v2(&source, &absent).is_err());
        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        let absent = store
            .inspect_current_artifact_v2(&source, &reference)
            .unwrap();
        assert_eq!(
            absent.guard.missing_path.as_deref(),
            Some(reference.path.as_str())
        );
        assert_eq!(
            absent.guard.sources.last().unwrap().relative_path,
            ".keelume/surveys/S1/revisions"
        );
        fs::write(&path, b"existing corrupt original").unwrap();
        assert!(store.check_current_artifact_v2(&source, &absent).is_err());
        assert!(
            store
                .inspect_current_artifact_v2(&source, &reference)
                .is_err()
        );
        assert_eq!(control.effects.load(Ordering::SeqCst), 0);
        assert_eq!(segment_snapshot(&store), segments_before);

        fs::remove_file(&path).unwrap();
        store.publish_artifact(&mut lease, artifact).unwrap();
        control.effects.store(0, Ordering::SeqCst);
        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        let present = store
            .inspect_current_artifact_v2(&source, &reference)
            .unwrap();
        assert_eq!(present.artifact(), Some(&preview));
        store.check_current_artifact_v2(&source, &present).unwrap();
        let mut wrong = reference.clone();
        wrong.raw_digest = sha256(b"another immutable original");
        assert!(store.inspect_current_artifact_v2(&source, &wrong).is_err());
        wrong = reference.clone();
        wrong.content_digest = sha256(b"another content binding");
        assert!(store.inspect_current_artifact_v2(&source, &wrong).is_err());
        wrong = reference.clone();
        wrong.semantic_digest = sha256(b"another semantic binding");
        assert!(store.inspect_current_artifact_v2(&source, &wrong).is_err());
        wrong = reference.clone();
        wrong.generation_id = GenerationId::new(sha256(b"another generation").as_str()).unwrap();
        assert!(store.inspect_current_artifact_v2(&source, &wrong).is_err());

        let original = fs::read(&path).unwrap();
        let mut drifted = original.clone();
        drifted.extend_from_slice(b"\nexternal target change");
        fs::write(&path, &drifted).unwrap();
        assert!(store.check_current_artifact_v2(&source, &present).is_err());
        assert!(
            store
                .inspect_current_artifact_v2(&source, &reference)
                .is_err()
        );
        fs::write(&path, &original).unwrap();
        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        *control.replace_after_read.lock().unwrap() = Some((path.clone(), drifted.clone()));
        assert!(
            store
                .inspect_current_artifact_v2(&source, &reference)
                .is_err()
        );
        assert_eq!(fs::read(&path).unwrap(), drifted);
        assert_eq!(segment_snapshot(&store), segments_before);
        assert_eq!(control.effects.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn current_exact_artifact_inspection_rejects_unsafe_ancestry_without_writes() {
        use std::os::unix::{ffi::OsStrExt, fs::symlink};

        for kind in [
            "ancestor-link",
            "ancestor-file",
            "leaf-link",
            "leaf-directory",
            "leaf-fifo",
        ] {
            let (root, mut store, mut lease) = fixture();
            append(&store, &mut lease, draft(&store, 1, 0));
            materialize(&store, &lease);
            let reference = survey_artifact(&store).reference().unwrap();
            let path = store.path_from_relative(&reference.path).unwrap();
            let surveys = root.path().join(".keelume/surveys");
            fs::create_dir(&surveys).unwrap();
            match kind {
                "ancestor-link" => {
                    symlink(
                        root.path().join("missing-outside-target"),
                        surveys.join("S1"),
                    )
                    .unwrap();
                }
                "ancestor-file" => {
                    fs::write(surveys.join("S1"), b"not a directory").unwrap();
                }
                _ => {
                    fs::create_dir_all(path.parent().unwrap()).unwrap();
                    match kind {
                        "leaf-link" => {
                            symlink(root.path().join("missing-outside-target"), &path).unwrap();
                        }
                        "leaf-directory" => fs::create_dir(&path).unwrap(),
                        "leaf-fifo" => {
                            let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
                            // SAFETY: the fixture owns this valid terminated path.
                            assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
                        }
                        _ => unreachable!(),
                    }
                }
            }
            let control = instrument(&mut store);
            let source = store
                .acquire_current_v2(&CurrentProfile::bootstrap())
                .unwrap();
            assert!(
                store
                    .inspect_current_artifact_v2(&source, &reference)
                    .is_err(),
                "{kind}"
            );
            assert!(
                store
                    .inspect_current_artifact_path_v2(&source, &reference.path)
                    .is_err(),
                "{kind}"
            );
            assert_eq!(control.effects.load(Ordering::SeqCst), 0, "{kind}");
        }
    }

    #[test]
    fn current_path_inspections_discover_cold_orphan_without_reading_old_revisions() {
        let mut previous_work = None;
        for old_revision_count in [1, 64] {
            let (root, store, mut lease) = fixture();
            append(&store, &mut lease, draft(&store, 1, 0));
            materialize(&store, &lease);
            let artifact = plan_artifact(&store);
            let preview = artifact.canonical_preview().unwrap();
            let target = store.path_from_relative(&preview.reference.path).unwrap();
            // Ordinary interruption after immutable publication, before its event.
            store.publish_artifact(&mut lease, artifact).unwrap();
            let plans = root.path().join(".keelume/plans");
            fs::create_dir(plans.join("EMPTY")).unwrap();
            fs::write(plans.join("NOTICE"), b"a direct regular-file fact").unwrap();
            let old = plans.join("OLD/revisions");
            fs::create_dir_all(&old).unwrap();
            for revision in 1..=old_revision_count {
                fs::write(
                    old.join(format!("{revision}.md")),
                    b"retired, deliberately undecodable",
                )
                .unwrap();
            }
            drop(lease);
            drop(store);

            let (mut store, source) = Store::open_current_v2(
                StoreRoot::new(root.path().to_owned()),
                &CurrentProfile::bootstrap(),
            )
            .unwrap();
            assert_eq!(source.cut().last_sequence, 1);
            let segments_before = segment_snapshot(&store);
            let pointer_before = fs::read(store.current_pointer_path()).unwrap();
            let control = instrument(&mut store);
            let probe =
                crate::fsops::StoreIoProbe::start(&root.path().join(".keelume/.runtime")).unwrap();

            let directory = store
                .inspect_current_directory_v2(&source, ".keelume/plans")
                .unwrap();
            assert_eq!(directory.path(), ".keelume/plans");
            assert_eq!(
                directory
                    .entries()
                    .unwrap()
                    .iter()
                    .map(|entry| (entry.name(), entry.kind()))
                    .collect::<Vec<_>>(),
                vec![
                    ("EMPTY", CurrentDirectoryEntryKindV2::Directory),
                    ("NOTICE", CurrentDirectoryEntryKindV2::File),
                    ("OLD", CurrentDirectoryEntryKindV2::Directory),
                    ("P1", CurrentDirectoryEntryKindV2::Directory),
                ]
            );
            let empty = store
                .inspect_current_directory_v2(&source, ".keelume/plans/EMPTY")
                .unwrap();
            assert!(empty.entries().unwrap().is_empty());
            let empty_target = store
                .inspect_current_artifact_path_v2(&source, ".keelume/plans/EMPTY/revisions/1.md")
                .unwrap();
            assert!(empty_target.artifact().is_none());
            let present = store
                .inspect_current_artifact_path_v2(&source, &preview.reference.path)
                .unwrap();
            assert_eq!(present.path(), preview.reference.path);
            assert_eq!(present.artifact(), Some(&preview));
            store
                .check_current_directory_v2(&source, &directory)
                .unwrap();
            store.check_current_directory_v2(&source, &empty).unwrap();
            store
                .check_current_artifact_path_v2(&source, &empty_target)
                .unwrap();
            store
                .check_current_artifact_path_v2(&source, &present)
                .unwrap();

            let work = probe.snapshot();
            drop(probe);
            assert!(work.metadata_calls > 0 && work.directory_reads > 0);
            assert_eq!(work.write_chunks, 0);
            assert_eq!(work.runtime_write_chunks, 0);
            if let Some(previous) = previous_work {
                assert_eq!(work, previous, "only the old revision count changed");
            }
            previous_work = Some(work);
            let reads = control.read_paths.lock().unwrap();
            assert!(reads.iter().all(|path| !path.starts_with(&old)));
            assert_eq!(reads.iter().filter(|path| **path == target).count(), 1);
            assert_eq!(control.effects.load(Ordering::SeqCst), 0);
            assert_eq!(segment_snapshot(&store), segments_before);
            assert_eq!(
                fs::read(store.current_pointer_path()).unwrap(),
                pointer_before
            );
        }
    }

    #[test]
    fn current_path_inspections_track_absence_and_replaced_ancestry() {
        let (root, mut store, _lease) = fixture();
        let control = instrument(&mut store);
        let relative = ".keelume/plans/P1/revisions/1.md";
        let target = root.path().join(relative);
        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        let absent_directory = store
            .inspect_current_directory_v2(&source, ".keelume/plans")
            .unwrap();
        let absent_artifact = store
            .inspect_current_artifact_path_v2(&source, relative)
            .unwrap();
        assert!(absent_directory.entries().is_none());
        assert!(absent_artifact.artifact().is_none());
        assert_eq!(
            absent_artifact.guard.missing_path.as_deref(),
            Some(".keelume/plans")
        );
        fs::create_dir(root.path().join(".keelume/plans")).unwrap();
        assert!(
            store
                .check_current_directory_v2(&source, &absent_directory)
                .is_err()
        );
        assert!(
            store
                .check_current_artifact_path_v2(&source, &absent_artifact)
                .is_err()
        );

        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        let empty = store
            .inspect_current_directory_v2(&source, ".keelume/plans")
            .unwrap();
        assert!(empty.entries().unwrap().is_empty());
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        let absent = store
            .inspect_current_artifact_path_v2(&source, relative)
            .unwrap();
        let directory = store
            .inspect_current_directory_v2(&source, ".keelume/plans/P1/revisions")
            .unwrap();
        assert_eq!(absent.guard.missing_path.as_deref(), Some(relative));
        assert_eq!(
            absent.guard.sources.last().unwrap().relative_path,
            ".keelume/plans/P1/revisions"
        );
        fs::rename(
            target.parent().unwrap(),
            root.path().join(".keelume/plans/P1/retained"),
        )
        .unwrap();
        fs::create_dir(target.parent().unwrap()).unwrap();
        // Root-level acquisition alone does not observe this replaced ancestor.
        store.check_current_v2(&source).unwrap();
        assert!(
            store
                .check_current_artifact_path_v2(&source, &absent)
                .is_err()
        );
        assert!(
            store
                .check_current_directory_v2(&source, &directory)
                .is_err()
        );

        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        let absent = store
            .inspect_current_artifact_path_v2(&source, relative)
            .unwrap();
        fs::write(&target, b"appeared but corrupt").unwrap();
        store.check_current_v2(&source).unwrap();
        assert!(
            store
                .check_current_artifact_path_v2(&source, &absent)
                .is_err()
        );
        assert!(
            store
                .inspect_current_artifact_path_v2(&source, relative)
                .is_err()
        );

        let nested = store
            .inspect_current_artifact_path_v2(&source, ".keelume/plans/P1/MISSING/deeper/1.md")
            .unwrap();
        assert_eq!(
            nested.guard.missing_path.as_deref(),
            Some(".keelume/plans/P1/MISSING")
        );
        fs::create_dir(root.path().join(".keelume/plans/P1/MISSING")).unwrap();
        store.check_current_v2(&source).unwrap();
        assert!(
            store
                .check_current_artifact_path_v2(&source, &nested)
                .is_err()
        );
        assert_eq!(control.effects.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn current_directory_inspection_rechecks_each_returned_entry_source() {
        for directory_entry in [false, true] {
            let (root, mut store, _lease) = fixture();
            let plans = root.path().join(".keelume/plans");
            fs::create_dir(&plans).unwrap();
            let entry = plans.join("entry");
            if directory_entry {
                fs::create_dir(&entry).unwrap();
            } else {
                fs::write(&entry, b"before").unwrap();
            }
            let source = store
                .acquire_current_v2(&CurrentProfile::bootstrap())
                .unwrap();
            let control = instrument(&mut store);
            let observed = store
                .inspect_current_directory_v2(&source, ".keelume/plans")
                .unwrap();
            assert_eq!(observed.entries().unwrap().len(), 1);
            if directory_entry {
                fs::write(entry.join("unread-child"), b"new child").unwrap();
            } else {
                fs::write(&entry, b"different longer bytes").unwrap();
            }
            // Neither mutation changes the .cpb/plans entry set or its stamp.
            store.check_current_v2(&source).unwrap();
            assert_eq!(
                store
                    .check_current_directory_v2(&source, &observed)
                    .err()
                    .unwrap()
                    .code,
                StoreErrorCode::ReadSourceChanged
            );
            assert!(
                control
                    .read_paths
                    .lock()
                    .unwrap()
                    .iter()
                    .all(|path| !path.starts_with(&entry))
            );
            assert_eq!(control.effects.load(Ordering::SeqCst), 0);
        }
    }

    #[test]
    fn current_directory_inspection_rejects_unsafe_entries_and_metadata_io() {
        use std::os::unix::{
            ffi::{OsStrExt, OsStringExt},
            fs::symlink,
        };

        for kind in [
            "file-target",
            "entry-link",
            "entry-fifo",
            "entry-non-utf8",
            "path-io",
        ] {
            let (root, mut store, _lease) = fixture();
            let plans = root.path().join(".keelume/plans");
            fs::create_dir(&plans).unwrap();
            let mut relative = ".keelume/plans".to_owned();
            match kind {
                "file-target" => {
                    fs::write(plans.join("P1"), b"not a directory").unwrap();
                    relative.push_str("/P1");
                }
                "entry-link" => {
                    symlink(root.path().join("missing-outside-target"), plans.join("P1")).unwrap()
                }
                "entry-fifo" => {
                    let path = plans.join("P1");
                    let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
                    // SAFETY: the fixture owns this valid terminated path.
                    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
                }
                "entry-non-utf8" => {
                    match fs::write(
                        plans.join(std::ffi::OsString::from_vec(vec![0xff])),
                        b"unsafe name",
                    ) {
                        Ok(()) => {}
                        Err(error)
                            if cfg!(target_os = "macos")
                                && matches!(
                                    error.raw_os_error(),
                                    Some(libc::EPERM) | Some(libc::EILSEQ)
                                ) =>
                        {
                            // This observed fixture limit does not identify the
                            // rejecting layer or prove a Store rejection.
                            eprintln!(
                                "fixture limitation: macOS rejected the non-UTF8 filename \
                                 with {error}; Store non-UTF8 rejection was not dynamically \
                                 exercised; continuing the remaining cases"
                            );
                            continue;
                        }
                        Err(error) => panic!("non-UTF8 filename fixture failed: {error}"),
                    }
                }
                "path-io" => {
                    relative.push('/');
                    relative.push_str(&"x".repeat(300));
                }
                _ => unreachable!(),
            }
            let source = store
                .acquire_current_v2(&CurrentProfile::bootstrap())
                .unwrap();
            let control = instrument(&mut store);
            let error = store
                .inspect_current_directory_v2(&source, &relative)
                .err()
                .unwrap();
            if kind == "path-io" {
                assert_eq!(error.code, StoreErrorCode::Io);
            }
            assert_eq!(control.effects.load(Ordering::SeqCst), 0, "{kind}");
        }
    }

    #[test]
    fn current_path_artifact_inspection_preserves_codec_generation_io_and_drift_errors() {
        for kind in ["corrupt", "generation", "io", "drift"] {
            let (root, mut store, _lease) = fixture();
            let mut artifact = plan_artifact(&store);
            if kind == "generation" {
                artifact.generation_id =
                    GenerationId::new(sha256(b"another generation").as_str()).unwrap();
            }
            let encoded = crate::artifact::encode_artifact(&artifact).unwrap();
            let relative = encoded.reference.path;
            let target = root.path().join(&relative);
            fs::create_dir_all(target.parent().unwrap()).unwrap();
            if kind == "corrupt" {
                fs::write(&target, b"existing corrupt original").unwrap();
            } else {
                fs::write(&target, &encoded.bytes).unwrap();
            }
            let source = store
                .acquire_current_v2(&CurrentProfile::bootstrap())
                .unwrap();
            let control = instrument(&mut store);
            if kind == "io" {
                *control.fail_read.lock().unwrap() = Some(target.clone());
            }
            if kind == "drift" {
                let mut replacement = encoded.bytes;
                replacement.extend_from_slice(b"external source change");
                *control.replace_after_read.lock().unwrap() = Some((target, replacement));
            }
            let error = store
                .inspect_current_artifact_path_v2(&source, &relative)
                .err()
                .unwrap();
            match kind {
                "generation" => assert_eq!(error.code, StoreErrorCode::InvalidEvent),
                "io" => assert_eq!(error.code, StoreErrorCode::Io),
                "drift" => assert_eq!(error.code, StoreErrorCode::ReadSourceChanged),
                "corrupt" => {}
                _ => unreachable!(),
            }
            assert_eq!(control.effects.load(Ordering::SeqCst), 0, "{kind}");
        }
    }

    #[test]
    fn current_initial_inspection_batches_preserve_slots_with_one_source_bracket() {
        let (_root, mut store, mut lease) = fixture();
        append(&store, &mut lease, draft(&store, 1, 0));
        materialize(&store, &lease);
        let artifact = plan_artifact(&store);
        let present = artifact.reference().unwrap();
        store.publish_artifact(&mut lease, artifact).unwrap();
        let mut absent = present.clone();
        absent.path = ".keelume/plans/MISSING/revisions/1.md".into();
        let mut corrupt = present.clone();
        corrupt.path = ".keelume/plans/CORRUPT/revisions/1.md".into();
        let corrupt_path = store.path_from_relative(&corrupt.path).unwrap();
        fs::create_dir_all(corrupt_path.parent().unwrap()).unwrap();
        fs::write(&corrupt_path, b"corrupt original").unwrap();
        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        let control = instrument(&mut store);
        let project = store.root.authority_path().join("project.md");
        let assert_bracket = || {
            let mut reads = control.read_paths.lock().unwrap();
            assert_eq!(reads.iter().filter(|path| **path == project).count(), 2);
            reads.clear();
            assert_eq!(control.effects.load(Ordering::SeqCst), 0);
        };
        let exact = store
            .inspect_current_artifacts_v2(
                &source,
                &[absent.clone(), corrupt.clone(), present.clone()],
            )
            .unwrap();
        assert_eq!(exact.len(), 3);
        assert!(exact[0].as_ref().unwrap().artifact().is_none());
        assert!(exact[1].is_err());
        assert_eq!(
            &exact[2].as_ref().unwrap().artifact().unwrap().reference,
            &present
        );
        assert_bracket();
        let paths = vec![
            absent.path.clone(),
            corrupt.path.clone(),
            present.path.clone(),
        ];
        let by_path = store
            .inspect_current_artifact_paths_v2(&source, &paths)
            .unwrap();
        assert_eq!(by_path.len(), 3);
        assert!(by_path[0].as_ref().unwrap().artifact().is_none());
        assert!(by_path[1].is_err());
        assert_eq!(
            &by_path[2].as_ref().unwrap().artifact().unwrap().reference,
            &present
        );
        assert_bracket();
        let directories = vec![
            ".keelume/plans/MISSING".to_owned(),
            corrupt.path.clone(),
            ".keelume/plans/P1/revisions".to_owned(),
        ];
        let by_directory = store
            .inspect_current_directories_v2(&source, &directories)
            .unwrap();
        assert_eq!(by_directory.len(), 3);
        assert!(by_directory[0].as_ref().unwrap().entries().is_none());
        assert!(by_directory[1].is_err());
        assert_eq!(
            by_directory[2].as_ref().unwrap().entries().unwrap()[0].name(),
            "1.md"
        );
        assert_bracket();
        // A stale common source is an outer failure, never a per-item absence/error.
        fs::OpenOptions::new()
            .append(true)
            .open(active_segment_path(&store))
            .unwrap()
            .write_all(b"external drift")
            .unwrap();
        assert_eq!(
            store
                .inspect_current_artifacts_v2(&source, &[present])
                .err()
                .unwrap()
                .code,
            StoreErrorCode::ReadSourceChanged
        );
        assert_eq!(
            store
                .inspect_current_artifact_paths_v2(&source, &paths)
                .err()
                .unwrap()
                .code,
            StoreErrorCode::ReadSourceChanged
        );
        assert_eq!(
            store
                .inspect_current_directories_v2(&source, &directories)
                .err()
                .unwrap()
                .code,
            StoreErrorCode::ReadSourceChanged
        );
        assert_eq!(control.effects.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn current_observation_batch_brackets_once_and_keeps_each_path_guard() {
        for changed_guard in ["directory", "artifact_path", "exact_artifact"] {
            let (_root, mut store, mut lease) = fixture();
            append(&store, &mut lease, draft(&store, 1, 0));
            materialize(&store, &lease);
            let artifact = plan_artifact(&store);
            let reference = artifact.reference().unwrap();
            store.publish_artifact(&mut lease, artifact).unwrap();

            let directory_path = store.root.authority_path().join("plans/DIRECTORY");
            let child_path = directory_path.join("child");
            fs::create_dir_all(&directory_path).unwrap();
            fs::write(&child_path, b"original child").unwrap();
            let absent_relative = ".keelume/plans/PATH/revisions/1.md";
            let absent_path = store.path_from_relative(absent_relative).unwrap();
            fs::create_dir_all(absent_path.parent().unwrap()).unwrap();

            let source = store
                .acquire_current_v2(&CurrentProfile::bootstrap())
                .unwrap();
            let directory = store
                .inspect_current_directory_v2(&source, ".keelume/plans/DIRECTORY")
                .unwrap();
            let path = store
                .inspect_current_artifact_path_v2(&source, absent_relative)
                .unwrap();
            let exact = store
                .inspect_current_artifact_v2(&source, &reference)
                .unwrap();
            let control = instrument(&mut store);
            store
                .check_current_observations_v2(&source, [&directory], [&path], [&exact])
                .unwrap();
            let project = store.root.authority_path().join("project.md");
            assert_eq!(
                control
                    .read_paths
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|path| **path == project)
                    .count(),
                2,
                "one common check before and after all observations"
            );
            assert_eq!(control.effects.load(Ordering::SeqCst), 0);

            match changed_guard {
                "directory" => fs::write(&child_path, b"changed direct child bytes").unwrap(),
                "artifact_path" => fs::write(&absent_path, b"appeared").unwrap(),
                "exact_artifact" => fs::write(
                    store.path_from_relative(&reference.path).unwrap(),
                    b"changed exact artifact bytes",
                )
                .unwrap(),
                _ => unreachable!(),
            }
            // These nested changes do not alter the common current source.
            // The corresponding individual observation must detect each one.
            store.check_current_v2(&source).unwrap();
            assert_eq!(
                store
                    .check_current_observations_v2(&source, [&directory], [&path], [&exact])
                    .err()
                    .unwrap()
                    .code,
                StoreErrorCode::ReadSourceChanged,
                "{changed_guard}"
            );
            assert_eq!(control.effects.load(Ordering::SeqCst), 0);
        }
    }

    #[test]
    fn current_writer_handoff_shares_checked_source_under_lock_and_refreshes_stale_prior() {
        let (_root, mut store, mut lease) = fixture();
        let profile = CurrentProfile::bootstrap();
        append(&store, &mut lease, draft(&store, 1, 0));
        materialize(&store, &lease);
        append(&store, &mut lease, draft(&store, 2, 0));
        drop(lease);
        let control = instrument(&mut store);

        let prior = store.acquire_current_v2(&profile).unwrap();
        let one_acquisition = control.segment_ranges.lock().unwrap().clone();
        assert!(!one_acquisition.is_empty());
        control.segment_ranges.lock().unwrap().clear();
        let probe =
            crate::fsops::StoreIoProbe::start(&store.root.authority_path().join(".runtime"))
                .unwrap();
        let (mut lease, under_writer) = store
            .acquire_current_writer_with_source_v2(&profile, Some(&prior))
            .unwrap();
        assert_eq!(under_writer.cut(), prior.cut());
        assert!(
            control.segment_ranges.lock().unwrap().is_empty(),
            "unchanged lock acquisition must not decode physical ledger ranges again"
        );
        assert!(under_writer.shares_observation_with(&prior));
        assert!(Arc::ptr_eq(
            under_writer.base.as_ref().unwrap(),
            prior.base.as_ref().unwrap()
        ));
        assert_eq!(
            (
                probe.snapshot().current_acquisitions,
                probe.snapshot().current_source_checks
            ),
            (0, 2)
        );
        store.check_current_v2(&under_writer).unwrap();
        assert_eq!(
            store
                .acquire_current_writer_with_source_v2(&profile, Some(&under_writer))
                .err()
                .unwrap()
                .code,
            StoreErrorCode::WriterBusy,
            "sharing a valid prior must still acquire the real exclusive lock"
        );

        let event = append(&store, &mut lease, draft(&store, 3, 0));
        drop(lease);
        let before_refresh = probe.snapshot();
        let (lease, refreshed) = store
            .acquire_current_writer_with_source_v2(&profile, Some(&under_writer))
            .unwrap();
        assert_eq!(
            probe.snapshot().current_acquisitions - before_refresh.current_acquisitions,
            1
        );
        assert_eq!(refreshed.cut().last_sequence, event.sequence);
        assert_eq!(
            store
                .lookup_current_operation_v2(&refreshed, &event_address(&event))
                .unwrap()
                .map(|resolved| resolved.event().clone()),
            Some(event)
        );
        store.check_current_v2(&refreshed).unwrap();
        drop(lease);

        *control.fail_read.lock().unwrap() = Some(store.root.authority_path().join("project.md"));
        assert_eq!(
            store
                .acquire_current_writer_with_source_v2(&profile, Some(&refreshed))
                .err()
                .unwrap()
                .code,
            StoreErrorCode::Io,
            "I/O failure is not a stale-source refresh"
        );
    }

    #[test]
    fn current_writer_handoff_rejects_foreign_profile_and_normal_partial_source() {
        let (_root, store, mut lease) = fixture();
        let profile = CurrentProfile::bootstrap();
        let source = store.acquire_current_v2(&profile).unwrap();
        let (_other_store, foreign) = Store::open_current_v2(store.root.clone(), &profile).unwrap();
        assert_eq!(
            store
                .acquire_current_writer_with_source_v2(&profile, Some(&foreign))
                .err()
                .unwrap()
                .code,
            StoreErrorCode::ReadSourceChanged
        );
        let other_profile = CurrentProfile {
            state_format: 3,
            enabled_owners: vec![CurrentOwner::Bootstrap, CurrentOwner::Planning],
        };
        assert_eq!(
            store
                .acquire_current_writer_with_source_v2(&other_profile, Some(&source))
                .err()
                .unwrap()
                .code,
            StoreErrorCode::ReadSourceChanged
        );

        append(&store, &mut lease, draft(&store, 1, 0));
        materialize(&store, &lease);
        fs::OpenOptions::new()
            .append(true)
            .open(active_segment_path(&store))
            .unwrap()
            .write_all(b"{\"partial\":")
            .unwrap();
        let partial = store.inspect_current_recovery_v2(&profile).unwrap();
        assert_eq!(
            store
                .acquire_current_writer_with_source_v2(&profile, Some(&partial))
                .err()
                .unwrap()
                .code,
            StoreErrorCode::RecoveryRequired
        );
        drop(lease);
        let (_lease, recovered) = store
            .acquire_current_recovery_writer_with_source_v2(&profile, Some(&partial))
            .unwrap();
        assert_eq!(recovered.cut(), partial.cut());
        assert!(recovered.partial_tail().is_some());
        store.check_current_v2(&recovered).unwrap();
    }

    #[test]
    fn current_append_handoff_keeps_event_source_and_locator_outcomes_distinct() {
        for failure in ["none", "post_source", "post_body", "locator"] {
            let (_root, mut store, mut lease) = fixture();
            let profile = CurrentProfile::bootstrap();
            append(&store, &mut lease, draft(&store, 1, 0));
            materialize(&store, &lease);
            let before = store.acquire_current_v2(&profile).unwrap();
            let control = instrument(&mut store);
            match failure {
                "post_source" => {
                    *control.fail_read_after_append.lock().unwrap() =
                        Some(store.root.authority_path().join("project.md"));
                }
                "post_body" => {
                    let logical =
                        CurrentEventPayload::from_payload(&draft(&store, 2, 0).payload).unwrap();
                    let body = logical.to_body_payload().unwrap();
                    let reference =
                        ContentRefV1::new(sha256(body.as_bytes()), body.as_bytes().len() as u64)
                            .unwrap();
                    *control.fail_read_after_append.lock().unwrap() =
                        Some(store.content_chunk_path_v1(&reference, 0).unwrap());
                }
                "locator" => {
                    *control.fail_replace.lock().unwrap() =
                        Some(store.current_locator_directory().join("manifest.json"));
                }
                "none" => {}
                _ => unreachable!(),
            }
            let next = draft(&store, 2, 0);
            let mut outcome = store
                .append_current_v2(&mut lease, &before, next.clone(), None)
                .unwrap();
            let receipt = outcome.receipt();
            let wire_bytes = canonical_value(outcome.event()).unwrap();
            assert_eq!(checked_event(&wire_bytes).unwrap(), *outcome.event());
            let post = outcome.take_post_current();
            assert!(outcome.take_post_current().is_none());
            let (event, is_new, locator) = outcome.into_parts();
            let event = event.event().clone();
            assert!(is_new);
            assert_eq!(receipt, EventReceipt::from(&event));
            let ledger_bytes = fs::read(active_segment_path(&store)).unwrap();
            assert_eq!(
                ledger_bytes
                    .split_inclusive(|byte| *byte == b'\n')
                    .last()
                    .unwrap()
                    .strip_suffix(b"\n")
                    .unwrap(),
                wire_bytes
            );
            assert_eq!(event.sequence, 2);
            assert_eq!(
                post.is_some(),
                !matches!(failure, "post_source" | "post_body"),
                "{failure}"
            );
            assert_eq!(locator.is_ok(), failure == "none", "{failure}");
            if let Some(post) = post {
                assert_eq!(post.cut().last_sequence, event.sequence);
                assert_eq!(post.cut().last_digest.as_ref(), Some(&event.event_digest));
                store.check_current_v2(&post).unwrap();
            }
            *control.fail_read.lock().unwrap() = None;
            *control.fail_replace.lock().unwrap() = None;
            let reopened = store.acquire_current_v2(&profile).unwrap();
            assert_eq!(
                reopened.cut().last_digest.as_ref(),
                Some(&event.event_digest)
            );
            if failure == "none" {
                let mut exact = store
                    .append_current_v2(&mut lease, &reopened, next, None)
                    .unwrap();
                assert!(!exact.is_new());
                assert_eq!(exact.event(), &event);
                assert!(exact.take_post_current().is_none());
                exact.into_parts().2.unwrap();
            }
        }
    }

    #[test]
    fn current_path_inspections_reject_cross_store_cut_and_profile() {
        let (_root, store, mut lease) = fixture();
        let profile = CurrentProfile::bootstrap();
        let source = store.acquire_current_v2(&profile).unwrap();
        let reference = plan_artifact(&store).reference().unwrap();
        let directory = store
            .inspect_current_directory_v2(&source, ".keelume/plans")
            .unwrap();
        let artifact = store
            .inspect_current_artifact_path_v2(&source, &reference.path)
            .unwrap();
        let exact = store
            .inspect_current_artifact_v2(&source, &reference)
            .unwrap();
        // Before the first event, the physical empty cut can be observed under
        // either declared profile. An observation still cannot cross profiles.
        let other_profile = store
            .acquire_current_v2(&CurrentProfile {
                state_format: 3,
                enabled_owners: vec![CurrentOwner::Bootstrap, CurrentOwner::Planning],
            })
            .unwrap();
        assert_eq!(source.cut(), other_profile.cut());
        let (other_store, other_source) =
            Store::open_current_v2(store.root.clone(), &profile).unwrap();
        for (checker, acquired) in [(&store, &other_profile), (&other_store, &other_source)] {
            assert_eq!(
                checker
                    .check_current_observations_v2(acquired, [&directory], [&artifact], [&exact],)
                    .err()
                    .unwrap()
                    .code,
                StoreErrorCode::ReadSourceChanged
            );
            assert_eq!(
                checker
                    .check_current_directory_v2(acquired, &directory)
                    .err()
                    .unwrap()
                    .code,
                StoreErrorCode::ReadSourceChanged
            );
            assert_eq!(
                checker
                    .check_current_artifact_path_v2(acquired, &artifact)
                    .err()
                    .unwrap()
                    .code,
                StoreErrorCode::ReadSourceChanged
            );
            assert_eq!(
                checker
                    .check_current_artifact_v2(acquired, &exact)
                    .err()
                    .unwrap()
                    .code,
                StoreErrorCode::ReadSourceChanged
            );
        }
        append(&store, &mut lease, draft(&store, 1, 0));
        let newer = store.acquire_current_v2(&profile).unwrap();
        assert_ne!(source.cut(), newer.cut());
        assert_eq!(
            store
                .check_current_observations_v2(&newer, [&directory], [&artifact], [&exact],)
                .err()
                .unwrap()
                .code,
            StoreErrorCode::ReadSourceChanged
        );
        assert_eq!(
            store
                .check_current_directory_v2(&newer, &directory)
                .err()
                .unwrap()
                .code,
            StoreErrorCode::ReadSourceChanged
        );
        assert_eq!(
            store
                .check_current_artifact_path_v2(&newer, &artifact)
                .err()
                .unwrap()
                .code,
            StoreErrorCode::ReadSourceChanged
        );
        assert_eq!(
            store
                .check_current_artifact_v2(&newer, &exact)
                .err()
                .unwrap()
                .code,
            StoreErrorCode::ReadSourceChanged
        );
    }

    #[test]
    fn current_locator_rebuild_streams_retained_wire_in_bounded_reads() {
        // Physical typed rows exercise the rebuild, not public owner admission
        // or endpoint performance. Setup and outcome lookup are outside the probe.
        let (_root, mut store, lease) = history_fixture(false);
        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        let before = segment_snapshot(&store);
        let pointer = fs::read(store.current_pointer_path()).unwrap();
        let expected: BTreeMap<_, _> = before
            .iter()
            .filter_map(|(path, bytes)| {
                physical_segment_ordinal(path).map(|ordinal| (ordinal, bytes.len() as u64))
            })
            .collect();
        let control = instrument(&mut store);
        let probe =
            crate::fsops::StoreIoProbe::start(&store.root.authority_path().join(".runtime"))
                .unwrap();
        store.rebuild_current_locator_v2(&lease, &source).unwrap();
        let work = probe.snapshot();
        drop(probe);
        let ranges = control.segment_ranges.lock().unwrap().clone();
        assert!(!ranges.is_empty());
        assert_eq!(control.segment_full_reads.load(Ordering::SeqCst), 0);
        let mut covered = BTreeMap::new();
        for (ordinal, offset, length) in &ranges {
            assert!(*length > 0 && *length <= HISTORY_READ_CHUNK);
            let end = covered.entry(*ordinal).or_insert(0);
            assert_eq!(*offset, *end, "rebuild ranges overlap or leave a gap");
            *end += *length;
        }
        assert_eq!(covered, expected);
        let segment_bytes: u64 = ranges.iter().map(|(_, _, length)| length).sum();
        assert_eq!(segment_bytes, source.cut().byte_boundary);
        eprintln!(
            "{}",
            serde_json::json!({
                "observation":"retained_locator_rebuild",
                "events":source.cut().last_sequence,
                "canonical_segment_read_bytes":segment_bytes,
                "canonical_segment_range_count":ranges.len(),
                "canonical_segment_max_read_range":ranges.iter().map(|(_, _, length)| length).max(),
                "canonical_segment_full_reads":0,
                "store_work":work,
                "limits":"physical fixture; range length is not total buffer memory or RSS"
            })
        );
        assert_eq!(segment_snapshot(&store), before);
        assert_eq!(fs::read(store.current_pointer_path()).unwrap(), pointer);
        let last = CurrentEventPayload::from_payload(&draft(&store, 1028, 0).payload).unwrap();
        let found = store
            .lookup_current_operation_v2(&source, &last.operation_address)
            .unwrap()
            .unwrap();
        assert_eq!(found.event().sequence, 1028);
    }

    #[test]
    fn current_history_pages_cross_checkpoint_and_cold_reopen_with_bounded_lag_reads() {
        for indexed in [false, true] {
            let (root, mut store, lease) = history_fixture(indexed);
            let profile = CurrentProfile::bootstrap();
            let source = store.acquire_current_v2(&profile).unwrap();
            assert_eq!(source.base_event().unwrap().sequence, 1026);
            assert_eq!(source.tail().len(), 2);
            let control = instrument(&mut store);
            let first = store
                .read_current_history_page_v2(&source, None, 3)
                .unwrap();
            assert_eq!(
                first
                    .events()
                    .iter()
                    .map(|event| event.event().sequence)
                    .collect::<Vec<_>>(),
                vec![1, 2, 3]
            );
            let mut cursor = Some(
                CurrentHistoryCursorV2::from_json(
                    &canonical_value(first.continuation().unwrap()).unwrap(),
                )
                .unwrap(),
            );
            assert_eq!(control.effects.load(Ordering::SeqCst), 0);
            assert_eq!(control.segment_full_reads.load(Ordering::SeqCst), 0);
            drop(lease);
            drop(store);

            let (mut store, reopened) =
                Store::open_current_v2(StoreRoot::new(root.path().to_owned()), &profile).unwrap();
            assert_eq!(reopened.cut(), source.cut());
            let control = instrument(&mut store);
            let pointer = fs::read(store.current_pointer_path()).unwrap();
            let mut sequences = vec![1, 2, 3];
            while let Some(after) = cursor {
                control.segment_ranges.lock().unwrap().clear();
                let probe = history_index::HistoryReadProbe::start().unwrap();
                let page = store
                    .read_current_history_page_v2(&reopened, Some(&after), 127)
                    .unwrap();
                assert!(!page.events().is_empty());
                assert!(page.events().len() <= 127);
                assert!(probe.snapshot().checked_bucket_reads <= 1);
                let page_bytes: u64 = page
                    .events()
                    .iter()
                    .map(|event| canonical_value(event.event()).unwrap().len() as u64 + 1)
                    .sum();
                let ranges = control.segment_ranges.lock().unwrap();
                assert!(
                    ranges
                        .iter()
                        .all(|(_, _, length)| *length <= HISTORY_READ_CHUNK)
                );
                // Page chunks plus coverage/cursor coordinates and lookahead;
                // never the entire 1025-event unindexed gap on each page.
                assert!(
                    ranges.iter().map(|(_, _, length)| length).sum::<u64>()
                        <= page_bytes + 6 * HISTORY_READ_CHUNK
                );
                drop(ranges);
                sequences.extend(page.events().iter().map(|event| event.event().sequence));
                cursor = page.continuation().cloned();
            }
            assert_eq!(sequences, (1..=1028).collect::<Vec<_>>());
            assert_eq!(control.effects.load(Ordering::SeqCst), 0);
            assert_eq!(control.segment_full_reads.load(Ordering::SeqCst), 0);
            assert_eq!(fs::read(store.current_pointer_path()).unwrap(), pointer);
        }
    }

    #[test]
    fn current_history_pages_reject_forged_stale_and_unstable_sources_without_effects() {
        let (_root, mut store, lease) = history_fixture(false);
        let profile = CurrentProfile::bootstrap();
        let source = store.acquire_current_v2(&profile).unwrap();
        let control = instrument(&mut store);
        let indexed = store
            .read_current_history_page_v2(&source, None, 1)
            .unwrap()
            .continuation()
            .unwrap()
            .clone();
        let unindexed = store
            .read_current_history_page_v2(&source, None, 2)
            .unwrap()
            .continuation()
            .unwrap()
            .clone();
        for field in [
            "version",
            "cut",
            "profile",
            "sequence",
            "digest",
            "offset",
            "boundary",
            "logical-offset",
            "logical-boundary",
            "ordinal",
            "operation",
        ] {
            let mut forged = unindexed.clone();
            match field {
                "version" => forged.schema_version += 1,
                "cut" => forged.cut["last_sequence"] = serde_json::json!(999_999),
                "profile" => forged.profile["state_format"] = serde_json::json!(1),
                "sequence" => forged.anchor.sequence += 1,
                "digest" => {
                    forged.anchor.event_digest = Some(sha256(b"wrong event").as_str().into())
                }
                "offset" => forged.anchor.range.byte_offset += 1,
                "logical-offset" => forged.anchor.byte_offset += 1,
                "logical-boundary" => forged.anchor.byte_boundary += 1,
                "ordinal" => forged.anchor.range.ordinal += 1,
                // A forged large length must not cause a whole-history read.
                "boundary" => {
                    forged.anchor.range.byte_boundary =
                        keelume_model::canonical::CANONICAL_SEGMENT_MAX_BYTES
                }
                "operation" => forged.operation_id = sha256(b"wrong operation").as_str().into(),
                _ => unreachable!(),
            }
            control.segment_ranges.lock().unwrap().clear();
            assert!(
                store
                    .read_current_history_page_v2(&source, Some(&forged), 2)
                    .is_err(),
                "{field}"
            );
            assert!(
                control
                    .segment_ranges
                    .lock()
                    .unwrap()
                    .iter()
                    .all(|(_, _, length)| *length <= HISTORY_READ_CHUNK),
                "{field}"
            );
        }
        let operation = fixture_address(&store, Sha256Digest::new(&indexed.operation_id).unwrap());
        let key = operation_key_digest(&operation);
        let bucket = usize::from_str_radix(&key.as_str()[7..9], 16).unwrap();
        let bucket_path = locator_page_path(&store, &locator_manifest(&store), bucket, 0);
        let bucket_before = fs::read(&bucket_path).unwrap();
        fs::write(&bucket_path, b"corrupt covered operation bucket").unwrap();
        assert!(
            store
                .read_current_history_page_v2(&source, Some(&indexed), 2)
                .is_err()
        );
        fs::remove_file(&bucket_path).unwrap();
        assert!(
            store
                .read_current_history_page_v2(&source, Some(&indexed), 2)
                .is_err()
        );
        fs::write(&bucket_path, bucket_before).unwrap();
        assert_eq!(
            store
                .read_current_history_page_v2(&source, Some(&indexed), 2)
                .unwrap()
                .events()[0]
                .event()
                .sequence,
            2
        );
        control.short_range.store(2, Ordering::SeqCst);
        assert!(
            store
                .read_current_history_page_v2(&source, None, 2)
                .is_err()
        );
        control.short_range.store(0, Ordering::SeqCst);

        let ledger = active_segment_path(&store);
        let original = fs::read(&ledger).unwrap();
        let pointer = fs::read(store.current_pointer_path()).unwrap();
        fs::OpenOptions::new()
            .append(true)
            .open(&ledger)
            .unwrap()
            .write_all(b"{\"partial\":")
            .unwrap();
        let partial = store.inspect_current_recovery_v2(&profile).unwrap();
        assert!(partial.partial_tail().is_some());
        assert!(
            store
                .read_current_history_page_v2(&partial, None, 2)
                .is_err()
        );
        fs::write(&ledger, &original).unwrap();
        let source = store.acquire_current_v2(&profile).unwrap();
        assert_eq!(control.effects.load(Ordering::SeqCst), 0);
        // Fixture seeding republishes its shared body through the real content
        // writer. Preserve all earlier read checks and bracket only that setup.
        seed_rows(&store, &lease, 1029, 1029);
        let effects_after_seed = control.effects.load(Ordering::SeqCst);
        assert!(
            store
                .read_current_history_page_v2(&source, None, 2)
                .is_err()
        );
        let advanced = store.acquire_current_v2(&profile).unwrap();
        assert!(
            store
                .read_current_history_page_v2(&advanced, Some(&unindexed), 2)
                .is_err()
        );
        let historical_segment = segment_path(&store, 0);
        let mut drifted = fs::read(&historical_segment).unwrap();
        drifted.extend_from_slice(b"external concurrent suffix");
        *control.replace_after_read.lock().unwrap() =
            Some((historical_segment.clone(), drifted.clone()));
        let error = store
            .read_current_history_page_v2(&advanced, None, 2)
            .err()
            .unwrap();
        assert_eq!(error.code, StoreErrorCode::ReadSourceChanged);
        assert_eq!(fs::read(&historical_segment).unwrap(), drifted);
        assert_eq!(fs::read(store.current_pointer_path()).unwrap(), pointer);
        assert_eq!(control.effects.load(Ordering::SeqCst), effects_after_seed);
        assert_eq!(control.segment_full_reads.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn request_local_history_keeps_unconsumed_rows_lazy_and_rejects_coverage_drift() {
        let (_root, store, _lease) = history_fixture(false);
        // Sequence 2 is old history, independent of the acquired base and tail.
        let ledger = segment_path(&store, 1);
        let mut damaged = fs::read(&ledger).unwrap();
        damaged[0] = b'!';
        fs::write(&ledger, damaged).unwrap();

        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        let mut reader = store.current_history_reader_v2(&source);
        let page = reader.read_page(None, 1).unwrap();
        assert_eq!(page.events()[0].event().sequence, 1);
        let cursor = page.continuation().unwrap();
        assert!(reader.read_page(Some(cursor), 1).is_err());

        // Even identical bytes at a replacement manifest path invalidate
        // this request's observation, including a page that needs no cursor.
        let manifest = store.current_locator_directory().join("manifest.json");
        let replacement = manifest.with_extension("replacement");
        fs::copy(&manifest, &replacement).unwrap();
        fs::rename(replacement, manifest).unwrap();
        assert_eq!(
            reader.read_page(None, 1).unwrap_err().code,
            StoreErrorCode::ReadSourceChanged
        );
        assert!(store.read_current_history_page_v2(&source, None, 1).is_ok());
    }

    #[test]
    fn current_history_pages_validate_historical_rows_without_owner_replay() {
        let (_root, mut store, _lease) = history_fixture(false);
        let profile = CurrentProfile::bootstrap();
        let ledger = segment_path(&store, 1);
        let original = fs::read(&ledger).unwrap();
        let lines: Vec<_> = original.split_inclusive(|byte| *byte == b'\n').collect();
        let row = checked_event(lines[0].strip_suffix(b"\n").unwrap()).unwrap();
        let start = 0;
        let end = start + lines[0].len();
        let pointer = fs::read(store.current_pointer_path()).unwrap();
        let control = instrument(&mut store);
        for kind in [
            "digest",
            "generation",
            "profile",
            "root-vector",
            "before-root",
            "sequence",
            "previous",
            "lf",
        ] {
            let mut value = serde_json::to_value(&row).unwrap();
            match kind {
                "generation" => {
                    let generation = sha256(b"wrong historical generation");
                    value["generation_id"] = serde_json::json!(generation.as_str());
                    for artifact in value["artifacts"].as_array_mut().unwrap() {
                        artifact["generation_id"] = serde_json::json!(generation.as_str());
                    }
                }
                "profile" => {
                    value["payload"]["profile"]["enabled_owners"] = serde_json::json!(["planning"]);
                    value["payload"]["before_roots"]["roots"][0]["owner"] =
                        serde_json::json!("planning");
                    value["payload"]["after_roots"][0]["owner"] = serde_json::json!("planning");
                }
                "root-vector" => value["payload"]["after_roots"] = serde_json::json!([]),
                "before-root" => {
                    value["payload"]["before_roots"]["roots"][0]["root"] =
                        serde_json::json!(sha256(b"wrong previous owner root").as_str());
                }
                "sequence" => value["sequence"] = serde_json::json!(9),
                "previous" => {
                    value["previous_digest"] = serde_json::json!(sha256(b"wrong previous").as_str())
                }
                "digest" | "lf" => {}
                _ => unreachable!(),
            }
            let encode = |value: &Value| {
                let mut event = decode_stored_event(&canonical_value(value).unwrap()).unwrap();
                event.draft_digest = sha256(
                    &draft_preimage(
                        &event.protocol,
                        &event.generation_id,
                        &event.actor,
                        &event.action,
                        &event.subjects,
                        &event.artifacts,
                        &event.payload,
                    )
                    .unwrap(),
                );
                event.event_digest = sha256(&stored_preimage(&event).unwrap());
                if kind == "digest" {
                    event.event_digest = sha256(b"wrong stored digest");
                }
                let mut bytes = canonical_value(&event).unwrap();
                bytes.push(b'\n');
                bytes
            };
            let first = encode(&value);
            let padding = 256isize + lines[0].len() as isize - first.len() as isize;
            assert!(padding >= 0);
            value["action"] = serde_json::json!("x".repeat(padding as usize));
            let mut replacement = encode(&value);
            if kind == "lf" {
                *replacement.last_mut().unwrap() = b' ';
            }
            assert_eq!(replacement.len(), lines[0].len(), "{kind}");
            let mut changed = original.clone();
            changed[start..end].copy_from_slice(&replacement);
            fs::write(&ledger, changed).unwrap();
            // The unchanged current anchor/tail still opens. Only the explicit
            // history request reaches this old physical corruption.
            let source = store.acquire_current_v2(&profile).unwrap();
            assert!(
                store
                    .read_current_history_page_v2(&source, None, 2)
                    .is_err(),
                "{kind}"
            );
        }
        fs::write(&ledger, &original).unwrap();
        let source = store.acquire_current_v2(&profile).unwrap();
        assert_eq!(
            store
                .read_current_history_page_v2(&source, None, 2)
                .unwrap()
                .events()
                .iter()
                .map(|event| event.event().sequence)
                .collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert_eq!(fs::read(store.current_pointer_path()).unwrap(), pointer);
        assert_eq!(control.effects.load(Ordering::SeqCst), 0);
        assert_eq!(control.segment_full_reads.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn current_std_snapshot_batches_writes_and_preserves_exact() {
        let (root, store, mut lease) = fixture();
        let request = draft(&store, 1, 0);
        let committed = append(&store, &mut lease, request.clone());
        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        let ledger_path = active_segment_path(&store);
        let ledger = fs::read(&ledger_path).unwrap();
        let runtime = store.root.authority_path().join(".runtime");

        // fixture() retains real StdFileOps; setup is outside this observation.
        let probe = crate::fsops::StoreIoProbe::start(&runtime).unwrap();
        materialize(&store, &lease);
        let work = probe.snapshot();
        drop(probe);

        let pointer_path = store.current_pointer_path();
        let pointer_bytes = fs::read(&pointer_path).unwrap();
        let pointer: Pointer = decode_document(&pointer_bytes).unwrap();
        let base_path = store.root.as_path().join(&pointer.current.path);
        let base_bytes = fs::read(&base_path).unwrap();
        assert_eq!(sha256(&base_bytes).as_str(), pointer.current.digest);
        assert_eq!(pointer.current.anchor, source.head);
        assert!(work.write_chunks > 0);
        // Detect one-write-per-base-byte without assuming full OS writes.
        assert!(work.write_chunks < base_bytes.len() as u64);
        let base: Base = decode_document(&base_bytes).unwrap();
        assert_eq!(base.owners.len(), 1);
        assert_eq!(base.dependencies.count, 1);
        let contents = [
            ContentRefV1::from_value(base.owners[0].clone()).unwrap(),
            ContentRefV1::from_value(base.anchor_event).unwrap(),
            ContentRefV1::from_value(base.dependencies.first.unwrap()).unwrap(),
        ];
        let mut content_bytes = 0;
        for reference in &contents {
            let physical_bytes: u64 = (0..reference.chunk_count())
                .map(|ordinal| {
                    fs::metadata(store.content_chunk_path_v1(reference, ordinal).unwrap())
                        .unwrap()
                        .len()
                })
                .sum();
            assert_eq!(physical_bytes, reference.byte_length());
            content_bytes += physical_bytes;
        }
        let seal_bytes = fs::read(store.root.as_path().join(format!(
            ".keelume/segments-v1/{:020}.seal.json",
            source.active_segment_ordinal()
        )))
        .unwrap();
        let head_bytes =
            fs::read(store.root.authority_path().join("segments-v1/head.json")).unwrap();
        assert_eq!(fs::metadata(active_segment_path(&store)).unwrap().len(), 0);
        // Each base content is staged once and published once; the empty next
        // segment contributes no bytes. Controls each publish their exact bytes.
        assert_eq!(
            work.written_bytes,
            (base_bytes.len() + pointer_bytes.len() + seal_bytes.len() + head_bytes.len()) as u64
                + 2 * content_bytes
        );
        assert_eq!(work.runtime_written_bytes, content_bytes);
        assert!(work.sync_attempts > 0);
        assert_eq!(work.sync_attempts, work.completed_syncs);
        assert_eq!(fs::read(&ledger_path).unwrap(), ledger);
        drop(lease);
        drop(store);

        let (store, reopened) = Store::open_current_v2(
            StoreRoot::new(root.path().to_owned()),
            &CurrentProfile::bootstrap(),
        )
        .unwrap();
        assert_eq!(reopened.cut(), source.cut());
        assert_eq!(reopened.owner_states(), &[owner()]);
        assert_eq!(reopened.base_event(), Some(&committed));
        assert!(reopened.tail().is_empty());
        assert!(!reopened.rollover_due());

        // This probes Store-level Exact only. Public App Exact performs
        // separate durability confirmation, outside this observation.
        let probe = crate::fsops::StoreIoProbe::start(&runtime).unwrap();
        let (mut lease, locked) = store
            .acquire_current_writer_with_source_v2(&CurrentProfile::bootstrap(), Some(&reopened))
            .unwrap();
        let exact = store
            .append_current_v2(&mut lease, &locked, request, None)
            .unwrap();
        assert!(!exact.is_new());
        assert_eq!(exact.event(), &committed);
        assert_eq!(exact.receipt(), EventReceipt::from(&committed));
        exact.into_parts().2.unwrap();
        assert_eq!(probe.snapshot().write_chunks, 0);
        assert_eq!(probe.snapshot().written_bytes, 0);
        assert_eq!(probe.snapshot().sync_attempts, 0);
        assert_eq!(fs::read(&ledger_path).unwrap(), ledger);
        assert_eq!(fs::read(&base_path).unwrap(), base_bytes);
        assert_eq!(fs::read(&pointer_path).unwrap(), pointer_bytes);
    }

    #[test]
    fn current_real_jsonl_thresholds_preserve_exact_before_next_missing_rollover() {
        for bytes_trigger in [false, true] {
            let (_root, store, mut lease) = fixture();
            append(&store, &mut lease, draft(&store, 1, 0));
            materialize(&store, &lease);
            let next = if bytes_trigger {
                2
            } else {
                seed_rows(&store, &lease, 2, 1024);
                1025
            };
            let before = store
                .acquire_current_v2(&CurrentProfile::bootstrap())
                .unwrap();
            assert!(!before.rollover_due());
            let crossing = draft(
                &store,
                next,
                if bytes_trigger {
                    BYTE_LIMIT as usize
                } else {
                    0
                },
            );
            let committed = append(&store, &mut lease, crossing.clone());
            let due = store
                .acquire_current_v2(&CurrentProfile::bootstrap())
                .unwrap();
            assert!(due.rollover_due());
            assert_eq!(
                due.cut.byte_boundary - due.base.as_ref().unwrap().coordinate.anchor.byte_boundary,
                fs::metadata(active_segment_path(&store)).unwrap().len()
                    - due.resume_position().byte_boundary
            );
            let exact = store
                .append_current_v2(&mut lease, &due, crossing, None)
                .unwrap();
            assert!(!exact.is_new());
            assert_eq!(exact.event(), &committed);
            let missing = draft(&store, next + 1, 0);
            assert!(
                store
                    .append_current_v2(&mut lease, &due, missing.clone(), None)
                    .is_err()
            );
            let sealed_path = active_segment_path(&store);
            let bytes = fs::read(&sealed_path).unwrap();
            materialize(&store, &lease);
            assert_eq!(fs::read(&sealed_path).unwrap(), bytes);
            let reopened = store
                .acquire_current_v2(&CurrentProfile::bootstrap())
                .unwrap();
            assert!(!reopened.rollover_due());
            assert_eq!(
                store
                    .lookup_current_operation_v2(&reopened, &event_address(&committed))
                    .unwrap()
                    .map(|resolved| resolved.event().clone()),
                Some(committed)
            );
            append(&store, &mut lease, missing);
        }
    }

    #[test]
    fn current_v3_large_owner_uses_bounded_descriptor_and_independent_anchor() {
        let (_root, store, mut lease) = fixture();
        let committed = append(&store, &mut lease, draft(&store, 1, 0));
        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        let mut large_owner = owner();
        large_owner.payload = CanonicalPayload::from_value(serde_json::json!({
            "large": "x".repeat(keelume_model::canonical::CONTENT_CHUNK_BYTES as usize + 1),
        }))
        .unwrap();
        assert!(
            store
                .rollover_current_v2(
                    &lease,
                    &source,
                    &[large_owner.clone()],
                    std::slice::from_ref(&store.project.reference)
                )
                .unwrap()
        );
        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        let coordinate = &source.pointer.as_ref().unwrap().current;
        let bytes = fs::read(store.root.as_path().join(&coordinate.path)).unwrap();
        assert!(bytes.len() as u64 <= CANONICAL_CONTROL_MAX_BYTES);
        let base: Base = decode_document(&bytes).unwrap();
        assert_eq!(base.schema_version, 3);
        assert_eq!(base.owners.len(), 1);
        let owner_ref = ContentRefV1::from_value(base.owners[0].clone()).unwrap();
        assert!(owner_ref.byte_length() > keelume_model::canonical::CONTENT_CHUNK_BYTES);
        assert_eq!(owner_ref.chunk_count(), 2);
        assert_eq!(source.owner_states(), &[large_owner]);
        assert_eq!(source.base_event(), Some(&committed));
        let anchor_ref = ContentRefV1::from_value(base.anchor_event).unwrap();
        assert_eq!(
            anchor_ref.byte_length(),
            coordinate.anchor.range.byte_boundary - coordinate.anchor.range.byte_offset
        );

        // The base's independently verified event bytes survive replacement of
        // the old ledger anchor. This is decoder independence, not retirement.
        let ledger = segment_path(&store, coordinate.anchor.range.ordinal);
        let original_len = fs::metadata(&ledger).unwrap().len();
        fs::write(&ledger, vec![b'x'; original_len as usize]).unwrap();
        let decoded = store
            .decode_current_base_bytes(coordinate, source.profile(), &bytes)
            .unwrap();
        assert_eq!(decoded.event, committed);

        let mut bad_event = committed;
        bad_event.operation_id = sha256(b"substituted operation");
        let mut event_bytes = canonical_value(&bad_event).unwrap();
        event_bytes.push(b'\n');
        assert!(
            store
                .decode_current_anchor_bytes_v3(&coordinate.anchor, source.profile(), &event_bytes)
                .is_err()
        );
    }

    #[test]
    fn current_v3_dependency_pages_follow_actual_encoded_byte_boundary() {
        let (_root, store, lease) = fixture();
        let small = ArtifactRef {
            path: ".keelume/artifacts/a".into(),
            ..store.project.reference.clone()
        };
        let mut large = ArtifactRef {
            path: ".keelume/artifacts/z".into(),
            ..store.project.reference.clone()
        };
        let initial = canonical_value(&DependencyPageV3 {
            entries: vec![serde_json::to_value(&large).unwrap()],
            next: None,
        })
        .unwrap()
        .len();
        large
            .path
            .push_str(&"x".repeat(CANONICAL_PAGE_MAX_BYTES as usize - initial));
        let dependencies = vec![small, large.clone()];
        let pages = store
            .publish_current_dependency_pages_v3(&lease, &dependencies, &mut Vec::new())
            .unwrap();
        assert_eq!(pages.count, 2);
        let mut contents = BTreeMap::new();
        let mut needed = BTreeSet::new();
        assert_eq!(
            store
                .decode_current_dependencies_v3(pages, &mut contents, &mut needed)
                .unwrap(),
            dependencies
        );
        assert_eq!(contents.len(), 2);
        assert!(
            contents
                .values()
                .all(|content| content.bytes.len() as u64 <= CANONICAL_PAGE_MAX_BYTES)
        );
        assert!(
            contents
                .values()
                .any(|content| content.bytes.len() as u64 == CANONICAL_PAGE_MAX_BYTES)
        );
        for content in contents.values() {
            let page: DependencyPageV3 = serde_json::from_slice(&content.bytes).unwrap();
            assert_eq!(page.entries.len(), 1);
        }
        large.path.push('x');
        assert!(
            store
                .publish_current_dependency_pages_v3(&lease, &[large], &mut Vec::new())
                .is_err()
        );

        let first = contents
            .values()
            .find(|content| {
                let page: DependencyPageV3 = serde_json::from_slice(&content.bytes).unwrap();
                page.next.is_some()
            })
            .unwrap()
            .reference
            .clone();
        for count in [0, 1, 3] {
            let invalid = DependencyPagesV3 {
                count,
                first: Some(serde_json::to_value(&first).unwrap()),
            };
            assert!(
                store
                    .decode_current_dependencies_v3(
                        invalid,
                        &mut BTreeMap::new(),
                        &mut BTreeSet::new()
                    )
                    .is_err()
            );
        }
        let oversized = ContentRefV1::new(
            sha256(b"unread oversized page"),
            CANONICAL_PAGE_MAX_BYTES + 1,
        )
        .unwrap();
        assert!(
            store
                .decode_current_dependencies_v3(
                    DependencyPagesV3 {
                        count: 1,
                        first: Some(serde_json::to_value(oversized).unwrap()),
                    },
                    &mut BTreeMap::new(),
                    &mut BTreeSet::new()
                )
                .is_err()
        );
        for bytes in [
            br#"{"entries":[],"next":null}"#.as_slice(),
            br#"{"entries":[]}"#,
        ] {
            let reference = store
                .publish_current_base_content_v3(&lease, bytes, &mut Vec::new())
                .unwrap();
            assert!(
                store
                    .decode_current_dependencies_v3(
                        DependencyPagesV3 {
                            count: 1,
                            first: Some(serde_json::to_value(reference).unwrap()),
                        },
                        &mut BTreeMap::new(),
                        &mut BTreeSet::new()
                    )
                    .is_err()
            );
        }
    }

    #[test]
    fn retirement_dependencies_allow_sibling_publication_but_reject_existing_file_change() {
        // Store mechanics only. Exercise both E as the current base and its carry
        // through an ordinary base; the synthetic delta is not Survey admission.
        for ordinary_carry in [false, true] {
            let (_root, mut store, mut lease) = fixture();
            let profile = CurrentProfile::bootstrap();
            let required = survey_artifact(&store);
            let required_ref = required.reference().unwrap();
            store.publish_artifact(&mut lease, required).unwrap();
            append(&store, &mut lease, draft(&store, 1, 0));
            materialize(&store, &lease);
            let source = store.acquire_current_v2(&profile).unwrap();
            let plan = store
                .publish_current_base_content_v3(
                    &lease,
                    br#"{"fixture":"retirement artifact ancestry"}"#,
                    &mut Vec::new(),
                )
                .unwrap();
            let prepared = store
                .prepare_current_retirement_base_v1(
                    &lease,
                    &source,
                    &[owner()],
                    &[store.project.reference.clone(), required_ref.clone()],
                    &plan,
                )
                .unwrap();
            let mut retirement = draft(&store, 2, 0);
            let mut payload = CurrentEventPayload::from_payload(&retirement.payload).unwrap();
            payload.route =
                ValidatedText::new(keelume_model::current::CURRENT_RETIREMENT_ROUTE).unwrap();
            payload.deltas = retirement_references(prepared.owner_states());
            retirement.payload = payload.to_payload().unwrap();
            let committed = store
                .append_current_retirement_v1(&mut lease, &source, retirement, &prepared)
                .unwrap();
            let decision = committed.event().clone();
            assert!(committed.is_new());
            committed.into_parts().2.unwrap();
            let unpublished = store.acquire_current_v2(&profile).unwrap();
            store
                .publish_current_retirement_v1(&lease, &unpublished)
                .unwrap();
            if ordinary_carry {
                append(&store, &mut lease, draft(&store, 3, BYTE_LIMIT as usize));
                // Only B retains survey rev1; the ordinary base requires Project.
                materialize(&store, &lease);
            }
            let source = store.acquire_current_v2(&profile).unwrap();
            assert_eq!(
                is_retirement_coordinate(&source.base.as_ref().unwrap().coordinate),
                !ordinary_carry
            );
            assert_eq!(
                source.retirement_membership_v1().unwrap().decision_event(),
                &decision
            );
            assert!(
                source
                    .retirement_membership_v1()
                    .unwrap()
                    .base
                    .dependencies
                    .contains(&required_ref)
            );
            if ordinary_carry {
                assert!(
                    !source
                        .base
                        .as_ref()
                        .unwrap()
                        .dependencies
                        .contains(&required_ref)
                );
            }
            let required_path = store.root.as_path().join(&required_ref.path);
            let required_bytes = fs::read(&required_path).unwrap();
            let mut next = survey_artifact(&store);
            let DeclarationPayload::Survey(revision) = &mut next.payload else {
                unreachable!()
            };
            revision.revision = keelume_model::Revision::new(2).unwrap();
            let next_ref = next.reference().unwrap();
            assert_eq!(
                Path::new(&next_ref.path).parent(),
                Path::new(&required_ref.path).parent()
            );
            let next_sequence = source.cut().last_sequence + 1;
            let outcome = store
                .append_current_v2(
                    &mut lease,
                    &source,
                    draft(&store, next_sequence, 0),
                    Some(next),
                )
                .unwrap();
            assert!(outcome.is_new());
            assert_eq!(outcome.event().sequence, next_sequence);
            assert!(outcome.event().artifacts.contains(&next_ref));
            let event = outcome.event().clone();
            outcome.into_parts().2.unwrap();
            assert_eq!(fs::read(&required_path).unwrap(), required_bytes);
            assert_eq!(store.read_artifact(&next_ref).unwrap().reference, next_ref);
            let (_, cold) = Store::open_current_v2(store.root.clone(), &profile).unwrap();
            assert_eq!(cold.cut().last_digest.as_ref(), Some(&event.event_digest));
            if !ordinary_carry {
                continue;
            }

            // Modify the old required file after a different sibling is published.
            // This bypasses the initial source check, so the postpublication guard
            // must still reject the file change while allowing its own directory drift.
            let source = store.acquire_current_v2(&profile).unwrap();
            let ledger_path = active_segment_path(&store);
            let ledger_before = fs::read(&ledger_path).unwrap();
            let pointer_before = fs::read(store.current_pointer_path()).unwrap();
            let locator_path = store.current_locator_directory().join("manifest.json");
            let locator_before = fs::read(&locator_path).unwrap();
            let mut another = survey_artifact(&store);
            let DeclarationPayload::Survey(revision) = &mut another.payload else {
                unreachable!()
            };
            revision.revision = keelume_model::Revision::new(3).unwrap();
            let another_ref = another.reference().unwrap();
            let mut changed = required_bytes.clone();
            changed[0] ^= 1;
            let control = instrument(&mut store);
            *control.replace_after_artifact_publication.lock().unwrap() =
                Some((required_path.clone(), changed.clone()));
            let error = store
                .append_current_v2(
                    &mut lease,
                    &source,
                    draft(&store, next_sequence + 1, 0),
                    Some(another),
                )
                .err()
                .unwrap();
            assert!(
                control
                    .replace_after_artifact_publication
                    .lock()
                    .unwrap()
                    .is_none()
            );
            assert_eq!(error.observation(), AppendObservation::NotStarted);
            assert_eq!(error.stage(), AppendStage::BeforeAppend);
            assert_eq!(error.store_error().code, StoreErrorCode::ReadSourceChanged);
            assert_eq!(fs::read(&required_path).unwrap(), changed);
            assert_eq!(fs::read(&ledger_path).unwrap(), ledger_before);
            assert_eq!(
                fs::read(store.current_pointer_path()).unwrap(),
                pointer_before
            );
            assert_eq!(fs::read(&locator_path).unwrap(), locator_before);
            assert_eq!(
                store.read_artifact(&another_ref).unwrap().reference,
                another_ref
            );
            assert!(store.check_current_v2(&source).is_err());
            assert!(store.acquire_current_v2(&profile).is_err());
            fs::write(&required_path, required_bytes).unwrap();
            assert_eq!(
                store.acquire_current_v2(&profile).unwrap().cut(),
                source.cut()
            );
        }
    }

    #[test]
    fn retained_preview_matches_publication_without_effects_and_rejects_source_drift() {
        let (_root, mut store, mut lease) = fixture();
        let original = append(&store, &mut lease, draft(&store, 1, 0));
        materialize(&store, &lease);
        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        let resolved = store
            .lookup_current_operation_v2(&source, &event_address(&original))
            .unwrap()
            .unwrap();
        let control = instrument(&mut store);
        let preview = store
            .preview_current_retained_operations_v1(&source, std::slice::from_ref(&resolved))
            .unwrap();
        assert_eq!(control.effects.load(Ordering::SeqCst), 0);
        assert_eq!(preview.entries().count(), 1);
        let expected = preview.catalog_reference().clone();
        let planned = preview.planned_contents().cloned().collect::<Vec<_>>();
        assert_eq!(
            preview.planned_content_bytes(),
            planned.iter().map(ContentRefV1::byte_length).sum::<u64>(),
        );
        let published = store
            .publish_current_retained_operations_preview_v1(&lease, &source, &preview)
            .unwrap();
        assert_eq!(published.reference(), &expected);
        for reference in &planned {
            assert!(
                published
                    .observation
                    .references()
                    .any(|actual| actual == reference)
            );
        }
        store
            .check_current_retained_operations_preview_v1(&source, &preview)
            .unwrap();
        let body = &preview.body_references()[0];
        let path = store.content_chunk_path_v1(body, 0).unwrap();
        let same_bytes = fs::read(&path).unwrap();
        let replacement = path.with_extension("replacement");
        fs::write(&replacement, &same_bytes).unwrap();
        fs::rename(&replacement, &path).unwrap();
        assert!(
            store
                .check_current_retained_operations_preview_v1(&source, &preview)
                .is_err()
        );
        let effects = control.effects.load(Ordering::SeqCst);
        assert!(
            store
                .publish_current_retained_operations_preview_v1(&lease, &source, &preview,)
                .is_err()
        );
        assert_eq!(control.effects.load(Ordering::SeqCst), effects);
    }

    #[test]
    fn retained_selection_drops_bodies_and_keeps_observe_only_source_guards() {
        let (_root, store, mut lease) = fixture();
        let selected = append(&store, &mut lease, draft(&store, 1, 0));
        materialize(&store, &lease);
        let unselected = append(&store, &mut lease, draft(&store, 2, 256 * 1024));
        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        let events = store
            .lookup_current_operations_v2(
                &source,
                &[event_address(&selected), event_address(&unselected)],
            )
            .unwrap()
            .into_iter()
            .map(|event| event.unwrap().unwrap())
            .collect::<Vec<_>>();
        let weak = events
            .iter()
            .map(|event| Arc::downgrade(&event.0))
            .collect::<Vec<_>>();
        let unselected_body = CurrentEventEnvelopeV1::from_payload(&unselected.payload)
            .unwrap()
            .body;
        let observation = store
            .observe_resolved_current_event_v1(&source, &events[1])
            .unwrap();
        let mut selection = store.begin_current_retained_operations_v1(&source).unwrap();
        store
            .observe_current_retirement_events_v1(&source, &mut selection, &events)
            .unwrap();
        store
            .add_current_retained_operations_page_v1(&source, &mut selection, &events[..1])
            .unwrap();
        drop(events);
        assert!(weak.iter().all(|event| event.upgrade().is_none()));
        let preview = store
            .finish_current_retained_operations_v1(&source, selection)
            .unwrap();
        assert_eq!(preview.entries().count(), 1);
        assert_eq!(preview.body_references().len(), 1);
        assert!(!preview.body_references().contains(&unselected_body));
        store
            .check_resolved_current_event_observations_v1(
                &source,
                std::slice::from_ref(&observation),
            )
            .unwrap();
        let prepared = store
            .publish_current_retained_operations_preview_v1(&lease, &source, &preview)
            .unwrap();
        assert_eq!(prepared.reference(), preview.catalog_reference());

        let body_path = store.content_chunk_path_v1(&unselected_body, 0).unwrap();
        let replacement = body_path.with_extension("replacement");
        fs::write(&replacement, fs::read(&body_path).unwrap()).unwrap();
        fs::rename(replacement, body_path).unwrap();
        assert!(
            store
                .check_current_retained_operations_preview_v1(&source, &preview)
                .is_err()
        );
        assert!(
            store
                .check_prepared_current_retained_catalog_v1(&source, &prepared)
                .is_err()
        );
        assert!(
            store
                .check_resolved_current_event_observations_v1(
                    &source,
                    std::slice::from_ref(&observation),
                )
                .is_err()
        );
    }

    #[test]
    fn retirement_base_preview_is_read_only_and_binds_exact_preparation() {
        let (_root, mut store, mut lease) = fixture();
        let original = append(&store, &mut lease, draft(&store, 1, 0));
        materialize(&store, &lease);
        let extra = survey_artifact(&store);
        let extra_ref = extra.reference().unwrap();
        store.publish_artifact(&mut lease, extra).unwrap();
        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        let resolved = store
            .lookup_current_operation_v2(&source, &event_address(&original))
            .unwrap()
            .unwrap();
        let mut dependencies = vec![store.project.reference.clone(), extra_ref];
        dependencies.sort_by(|a, b| a.path.cmp(&b.path));
        let plan_bytes = br#"{"fixture":"unpublished plan"}"#;
        let plan = ContentRefV1::new(sha256(plan_bytes), plan_bytes.len() as u64).unwrap();
        let control = instrument(&mut store);
        let catalog_preview = store
            .preview_current_retained_operations_v1(&source, std::slice::from_ref(&resolved))
            .unwrap();
        let history = store
            .observe_current_retirement_history_boundary_v1(&source, source.head.range.ordinal + 1)
            .unwrap();
        assert_eq!(history.before().unwrap(), source.head.logical().unwrap());
        let contents = store
            .preview_current_retirement_base_contents_v1(&source, &[owner()], &dependencies)
            .unwrap();
        assert_eq!(contents.source(), source.head.logical().unwrap());
        // The shared producer preserves the ordinary base's original one-page wire.
        let expected_dependency_bytes = canonical_value(&DependencyPageV3 {
            entries: dependencies
                .iter()
                .map(serde_json::to_value)
                .collect::<Result<Vec<_>, _>>()
                .unwrap(),
            next: None,
        })
        .unwrap();
        let expected_dependency = ContentRefV1::new(
            sha256(&expected_dependency_bytes),
            expected_dependency_bytes.len() as u64,
        )
        .unwrap();
        assert_eq!(
            contents.dependency_references,
            vec![expected_dependency.clone()]
        );
        assert_eq!(
            contents.dependency_pages.first,
            Some(serde_json::to_value(&expected_dependency).unwrap())
        );
        let preview = store
            .preview_current_retirement_base_v1(
                &source,
                &contents,
                &plan,
                &catalog_preview,
                &history,
            )
            .unwrap();
        assert_eq!(control.effects.load(Ordering::SeqCst), 0);
        assert_eq!(
            sha256(preview.control_bytes()),
            *preview.transition().base_digest()
        );
        let base_path = store.root.as_path().join(preview.relative_path());
        assert!(!base_path.exists());
        let absent = store
            .preview_current_retirement_base_placement_v1(&source, &preview)
            .unwrap();
        assert_eq!(absent.reused_bytes(), 0);
        assert_eq!(
            absent.new_final_bytes(),
            preview.control_bytes().len() as u64
        );
        store
            .check_current_retirement_base_placement_v1(&source, &absent)
            .unwrap();
        assert_eq!(control.effects.load(Ordering::SeqCst), 0);

        store
            .publish_current_base_content_v3(&lease, plan_bytes, &mut Vec::new())
            .unwrap();
        let catalog = store
            .publish_current_retained_operations_preview_v1(&lease, &source, &catalog_preview)
            .unwrap();
        let other_plan = store
            .publish_current_base_content_v3(
                &lease,
                br#"{"fixture":"different plan"}"#,
                &mut Vec::new(),
            )
            .unwrap();
        let names = || {
            fs::read_dir(store.root.authority_path().join(CURRENT))
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect::<BTreeSet<_>>()
        };
        let before = names();
        let mut changed_owner = owner();
        changed_owner.root = sha256(b"different target owner");
        assert!(
            store
                .prepare_current_retirement_base_preview_v1(
                    &lease,
                    &source,
                    &[changed_owner],
                    &dependencies,
                    &plan,
                    &catalog,
                    &history,
                    &preview,
                )
                .is_err()
        );
        assert_eq!(names(), before);
        assert!(
            store
                .prepare_current_retirement_base_preview_v1(
                    &lease,
                    &source,
                    &[owner()],
                    std::slice::from_ref(&store.project.reference),
                    &plan,
                    &catalog,
                    &history,
                    &preview,
                )
                .is_err()
        );
        assert_eq!(names(), before);
        assert!(
            store
                .prepare_current_retirement_base_preview_v1(
                    &lease,
                    &source,
                    &[owner()],
                    &dependencies,
                    &other_plan,
                    &catalog,
                    &history,
                    &preview,
                )
                .is_err()
        );
        assert_eq!(names(), before);
        assert!(!base_path.exists());
        let prepared = store
            .prepare_current_retirement_base_preview_v1(
                &lease,
                &source,
                &[owner()],
                &dependencies,
                &plan,
                &catalog,
                &history,
                &preview,
            )
            .unwrap();
        assert_eq!(prepared.transition(), preview.transition());
        assert_eq!(fs::read(&base_path).unwrap(), preview.control_bytes());
        assert!(
            store
                .check_current_retirement_base_placement_v1(&source, &absent)
                .is_err()
        );
        let existing = store
            .preview_current_retirement_base_placement_v1(&source, &preview)
            .unwrap();
        assert_eq!(
            existing.reused_bytes(),
            preview.control_bytes().len() as u64
        );
        assert_eq!(existing.new_final_bytes(), 0);
        let replaced_base = base_path.with_extension("replacement");
        fs::write(&replaced_base, preview.control_bytes()).unwrap();
        fs::rename(replaced_base, &base_path).unwrap();
        assert!(
            store
                .check_current_retirement_base_placement_v1(&source, &existing)
                .is_err(),
            "same bytes under another inode must invalidate B placement"
        );

        // Identical bytes under another inode invalidate the acquired source.
        let segment = store.segment_data_path_v1(source.active_segment_ordinal());
        let replacement = segment.with_extension("replacement");
        fs::write(&replacement, fs::read(&segment).unwrap()).unwrap();
        fs::rename(replacement, segment).unwrap();
        let effects = control.effects.load(Ordering::SeqCst);
        assert!(
            store
                .prepare_current_retirement_base_preview_v1(
                    &lease,
                    &source,
                    &[owner()],
                    &dependencies,
                    &plan,
                    &catalog,
                    &history,
                    &preview,
                )
                .is_err()
        );
        assert_eq!(control.effects.load(Ordering::SeqCst), effects);
    }

    #[test]
    fn retirement_base_preview_rejects_extra_dependency_inode_exchange() {
        for at_publication in [false, true] {
            let (_root, mut store, mut lease) = fixture();
            let original = append(&store, &mut lease, draft(&store, 1, 0));
            materialize(&store, &lease);
            let extra = survey_artifact(&store);
            let extra_ref = extra.reference().unwrap();
            store.publish_artifact(&mut lease, extra).unwrap();
            let source = store
                .acquire_current_v2(&CurrentProfile::bootstrap())
                .unwrap();
            assert!(
                !source
                    .base
                    .as_ref()
                    .unwrap()
                    .dependencies
                    .contains(&extra_ref)
            );
            let mut dependencies = vec![store.project.reference.clone(), extra_ref.clone()];
            dependencies.sort_by(|a, b| a.path.cmp(&b.path));
            let resolved = store
                .lookup_current_operation_v2(&source, &event_address(&original))
                .unwrap()
                .unwrap();
            let catalog_preview = store
                .preview_current_retained_operations_v1(&source, std::slice::from_ref(&resolved))
                .unwrap();
            let history = store
                .observe_current_retirement_history_boundary_v1(
                    &source,
                    source.head.range.ordinal + 1,
                )
                .unwrap();
            let contents = store
                .preview_current_retirement_base_contents_v1(&source, &[owner()], &dependencies)
                .unwrap();
            let plan = store
                .publish_current_base_content_v3(
                    &lease,
                    br#"{"fixture":"source identity"}"#,
                    &mut Vec::new(),
                )
                .unwrap();
            let preview = store
                .preview_current_retirement_base_v1(
                    &source,
                    &contents,
                    &plan,
                    &catalog_preview,
                    &history,
                )
                .unwrap();
            let catalog = store
                .publish_current_retained_operations_preview_v1(&lease, &source, &catalog_preview)
                .unwrap();
            let path = store.root.as_path().join(&extra_ref.path);
            let before_bytes = fs::read(&path).unwrap();
            let before_identity = store.io_scope.file_stamp(&path).unwrap();
            let control = instrument(&mut store);
            if at_publication {
                *control.exchange_before_base.lock().unwrap() = Some(path.clone());
            } else {
                let replacement = path.with_extension("replacement");
                fs::write(&replacement, &before_bytes).unwrap();
                fs::rename(replacement, &path).unwrap();
            }
            let effects = control.effects.load(Ordering::SeqCst);
            assert!(
                store
                    .prepare_current_retirement_base_preview_v1(
                        &lease,
                        &source,
                        &[owner()],
                        &dependencies,
                        &plan,
                        &catalog,
                        &history,
                        &preview,
                    )
                    .is_err()
            );
            assert_eq!(fs::read(&path).unwrap(), before_bytes);
            assert_ne!(
                store.io_scope.file_stamp(&path).unwrap().inode,
                before_identity.inode
            );
            assert!(!store.root.as_path().join(preview.relative_path()).exists());
            if at_publication {
                assert!(control.exchange_before_base.lock().unwrap().is_none());
            } else {
                assert_eq!(control.effects.load(Ordering::SeqCst), effects);
            }
        }
    }

    #[test]
    fn retirement_closure_keeps_event_sources_after_owner_consumption() {
        let (_root, store, mut lease) = fixture();
        let first = append(&store, &mut lease, draft(&store, 1, 0));
        materialize(&store, &lease);
        append(&store, &mut lease, draft(&store, 2, BYTE_LIMIT as usize));
        materialize(&store, &lease);
        let acquired = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        let history = store
            .read_current_history_page_v2(&acquired, None, 1)
            .unwrap();
        assert_eq!(history.events()[0].event(), &first);
        let mut closure = store
            .resolve_current_retirement_closure_v1(&acquired, &[], &[])
            .unwrap();
        store
            .observe_current_retirement_closure_events_v1(&acquired, &mut closure, history.events())
            .unwrap();
        let body = CurrentEventEnvelopeV1::from_payload(&first.payload)
            .unwrap()
            .body;
        let path = store.content_chunk_path_v1(&body, 0).unwrap();
        let bytes = fs::read(&path).unwrap();
        fs::rename(&path, path.with_extension("original")).unwrap();
        fs::write(&path, bytes).unwrap();
        // This old body is not a current-base dependency. The retained event
        // observation, rather than current acquisition alone, rejects its drift.
        store.check_current_v2(&acquired).unwrap();
        assert!(
            store
                .check_current_retirement_closure_v1(&acquired, &closure)
                .is_err()
        );
    }

    #[test]
    fn retirement_closure_keeps_original_namespace_and_missing_frontier_guards() {
        for namespace_only in [false, true] {
            let (_root, store, mut lease) = fixture();
            append(&store, &mut lease, draft(&store, 1, 0));
            materialize(&store, &lease);
            let directory = store
                .root
                .authority_path()
                .join("work_packages/GUARD/revisions");
            fs::create_dir_all(&directory).unwrap();
            let acquired = store
                .acquire_current_v2(&CurrentProfile::bootstrap())
                .unwrap();
            let namespace = store
                .inspect_current_directory_v2(&acquired, ".keelume/work_packages/GUARD/revisions")
                .unwrap();
            let frontier = store
                .inspect_current_artifact_path_v2(
                    &acquired,
                    ".keelume/work_packages/GUARD/revisions/1.md",
                )
                .unwrap();
            assert!(frontier.artifact().is_none());
            let mut observed = store
                .resolve_current_retirement_closure_v1(&acquired, &[], &[])
                .unwrap();
            store
                .observe_current_retirement_closure_paths_v1(
                    &acquired,
                    &mut observed,
                    namespace_only.then_some(&namespace),
                    (!namespace_only).then_some(&frontier),
                    std::iter::empty(),
                )
                .unwrap();
            let mut merged = store
                .resolve_current_retirement_closure_v1(&acquired, &[], &[])
                .unwrap();
            store
                .merge_current_retirement_closure_v1(&acquired, &mut merged, observed)
                .unwrap();
            store
                .check_current_retirement_closure_v1(&acquired, &merged)
                .unwrap();
            fs::write(
                directory.join(if namespace_only { "unrelated" } else { "1.md" }),
                b"late publication",
            )
            .unwrap();
            // Neither the current ledger nor the top-level WorkPackage root changed.
            store.check_current_v2(&acquired).unwrap();
            assert!(
                store
                    .check_current_retirement_closure_v1(&acquired, &merged)
                    .is_err()
            );
            let mut fresh = store
                .resolve_current_retirement_closure_v1(&acquired, &[], &[])
                .unwrap();
            assert!(
                store
                    .observe_current_retirement_closure_paths_v1(
                        &acquired,
                        &mut fresh,
                        namespace_only.then_some(&namespace),
                        (!namespace_only).then_some(&frontier),
                        std::iter::empty(),
                    )
                    .is_err()
            );
        }
    }

    #[test]
    fn retired_git_versions_join_actual_short_prefix_and_cleanup_without_granting_membership() {
        use keelume_model::current::{RetiredGitVersionKeyV1, RetiredGitVersionRoleV1};
        // Physical producer witness only. These owner roots are synthetic;
        // public retirement admission and Git stage membership are separate.
        let (_root, mut store, mut lease) = fixture();
        append(&store, &mut lease, draft(&store, 1, 0));
        materialize(&store, &lease);
        append(&store, &mut lease, draft(&store, 2, 0));
        append(&store, &mut lease, draft(&store, 3, BYTE_LIMIT as usize));
        materialize(&store, &lease);
        let current = append(&store, &mut lease, draft(&store, 4, 0));
        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        let path = keelume_model::RepoRelativePath::new(segments::data_relative(1)).unwrap();
        let full_path = store.root.as_path().join(path.as_str());
        let sealed = fs::read(&full_path).unwrap();
        let first_end = sealed.iter().position(|byte| *byte == b'\n').unwrap() + 1;
        assert!(first_end < sealed.len());
        let prefix = &sealed[..first_end];
        let mut false_prefix = prefix.to_vec();
        false_prefix[0] = b'[';
        let key = |bytes: &[u8]| RetiredGitVersionKeyV1 {
            path: path.clone(),
            mode: 0o100644,
            byte_length: bytes.len() as u64,
            raw_digest: sha256(bytes),
        };
        let short = key(prefix);
        let whole = key(&sealed);
        let wrong = key(&false_prefix);
        let project_bytes = fs::read(store.root.as_path().join(".keelume/project.md")).unwrap();
        let project = RetiredGitVersionKeyV1 {
            path: keelume_model::RepoRelativePath::new(".keelume/project.md").unwrap(),
            mode: 0o100644,
            byte_length: project_bytes.len() as u64,
            raw_digest: sha256(&project_bytes),
        };
        let demanded =
            BTreeSet::from([short.clone(), whole.clone(), wrong.clone(), project.clone()]);
        let history = store
            .observe_current_retirement_history_boundary_v1(&source, source.head.range.ordinal + 1)
            .unwrap();
        let mut inventory = store
            .begin_current_retirement_inventory_v1(&source, &history)
            .unwrap();
        let mut cursor = None;
        loop {
            let page = store
                .read_current_history_page_v2(&source, cursor.as_ref(), 1)
                .unwrap();
            store
                .observe_current_retirement_inventory_events_v1(
                    &source,
                    &mut inventory,
                    page.events(),
                )
                .unwrap();
            cursor = page.continuation().cloned();
            if cursor.is_none() {
                break;
            }
        }
        let inventory = store
            .finish_current_retirement_inventory_v1(&source, inventory)
            .unwrap();
        let body = CurrentEventEnvelopeV1::from_payload(&current.payload)
            .unwrap()
            .body;
        let required = store
            .resolve_current_retirement_closure_v1(
                &source,
                &[body],
                std::slice::from_ref(&store.project.reference),
            )
            .unwrap();
        let cleanup = store
            .preview_current_retirement_cleanup_v1(&source, &inventory, &required, &[])
            .unwrap();
        let control = instrument(&mut store);
        let selection = store
            .begin_current_retired_git_versions_v1(&source, &inventory, &cleanup, &demanded, None)
            .unwrap();
        assert!(
            store
                .preview_current_retired_git_versions_v1(selection)
                .is_err()
        );
        let mut selection = store
            .begin_current_retired_git_versions_v1(&source, &inventory, &cleanup, &demanded, None)
            .unwrap();
        assert!(
            store
                .observe_current_retired_git_version_v1(&mut selection, &short, &sealed)
                .is_err()
        );
        assert!(
            store
                .observe_current_retired_git_version_v1(&mut selection, &short, prefix)
                .unwrap()
        );
        assert!(
            store
                .observe_current_retired_git_version_v1(&mut selection, &whole, &sealed)
                .unwrap()
        );
        assert!(
            !store
                .observe_current_retired_git_version_v1(&mut selection, &wrong, &false_prefix)
                .unwrap()
        );
        assert!(
            !store
                .observe_current_retired_git_version_v1(&mut selection, &project, &project_bytes)
                .unwrap()
        );
        let binding = selection.binding.clone();
        let preview = store
            .preview_current_retired_git_versions_v1(selection)
            .unwrap();
        assert_eq!(preview.rows().len(), 2);
        for row in preview.rows() {
            assert_eq!(row.role, RetiredGitVersionRoleV1::SegmentData);
            assert_eq!(row.retired_file.byte_length, sealed.len() as u64);
            assert_eq!(row.retired_file.raw_digest, sha256(&sealed));
        }
        let short_row = preview.rows().iter().find(|row| row.key == short).unwrap();
        assert_eq!(
            short_row.segment_prefix.as_ref().unwrap().through.sequence,
            2
        );
        assert_eq!(control.effects.load(Ordering::SeqCst), 0);
        let prepared = store
            .publish_current_retired_git_versions_v1(&lease, &source, &preview)
            .unwrap();
        store
            .check_prepared_current_retired_git_versions_v1(&source, &prepared)
            .unwrap();
        let (rows, _) = store
            .read_retired_versions_v1(&binding, prepared.reference(), &demanded)
            .unwrap();
        assert_eq!(rows, preview.rows());
        // Same bytes at a new inode still invalidate the original observation.
        let old = full_path.with_extension("original");
        fs::rename(&full_path, &old).unwrap();
        fs::write(&full_path, &sealed).unwrap();
        assert!(
            store
                .check_prepared_current_retired_git_versions_v1(&source, &prepared)
                .is_err()
        );
    }

    #[test]
    fn retirement_cleanup_publishes_exact_difference_and_observes_real_committed_completion() {
        for scenario in [
            "recover",
            "wrong_plan_owner",
            "foreign_add",
            "foreign_replace",
            "missing_reappear",
            "missing_reappear_later",
            "frontier_appears",
        ] {
            let wrong_plan_owner = scenario == "wrong_plan_owner";
            let (_root, mut store, mut lease) = fixture();
            let frontier_path = store
                .root
                .authority_path()
                .join("work_packages/GUARD/revisions/1.md");
            fs::create_dir_all(frontier_path.parent().unwrap()).unwrap();
            let first = append(&store, &mut lease, draft(&store, 1, 0));
            materialize(&store, &lease);
            let second = append(&store, &mut lease, draft(&store, 2, 0));
            let unknown = store
                .root
                .authority_path()
                .join(CURRENT)
                .join("unproved.json");
            fs::write(&unknown, b"{}").unwrap();
            let source = store
                .acquire_current_v2(&CurrentProfile::bootstrap())
                .unwrap();
            let control = instrument(&mut store);
            let history = store
                .observe_current_retirement_history_boundary_v1(
                    &source,
                    source.head.range.ordinal + 1,
                )
                .unwrap();
            let catalog_preview = store
                .preview_current_retained_operations_v1(&source, &[])
                .unwrap();
            let dependencies = vec![store.project.reference.clone()];
            let mut target = owner();
            target.root = sha256(b"cleanup boundary state differs from source C");
            let contents = store
                .preview_current_retirement_base_contents_v1(
                    &source,
                    &[target.clone()],
                    &dependencies,
                )
                .unwrap();
            let c_body = CurrentEventEnvelopeV1::from_payload(&second.payload)
                .unwrap()
                .body;
            let old_body = CurrentEventEnvelopeV1::from_payload(&first.payload)
                .unwrap()
                .body;
            let required = store
                .resolve_current_retirement_closure_v1(
                    &source,
                    std::slice::from_ref(&c_body),
                    &dependencies,
                )
                .unwrap();
            let mut inventory = store
                .begin_current_retirement_inventory_v1(&source, &history)
                .unwrap();
            let mut cursor = None;
            loop {
                let page = store
                    .read_current_history_page_v2(&source, cursor.as_ref(), 1)
                    .unwrap();
                store
                    .observe_current_retirement_inventory_events_v1(
                        &source,
                        &mut inventory,
                        page.events(),
                    )
                    .unwrap();
                cursor = page.continuation().cloned();
                if cursor.is_none() {
                    break;
                }
            }
            let inventory = store
                .finish_current_retirement_inventory_v1(&source, inventory)
                .unwrap();
            let mut planned = contents.planned_contents().cloned().collect::<Vec<_>>();
            planned.extend(catalog_preview.planned_contents().cloned());
            planned.extend(
                history
                    .original_content_layout()
                    .map(|layout| layout.reference().clone()),
            );
            let preview = store
                .preview_current_retirement_cleanup_v1(&source, &inventory, &required, &planned)
                .unwrap();
            let old_body_path = store.content_chunk_path_v1(&old_body, 0).unwrap();
            let c_body_path = store.content_chunk_path_v1(&c_body, 0).unwrap();
            assert!(
                preview
                    .files()
                    .any(|file| store.root.as_path().join(file.path) == old_body_path)
            );
            assert!(
                !preview
                    .files()
                    .any(|file| store.root.as_path().join(file.path) == c_body_path)
            );
            assert!(
                !preview
                    .files()
                    .any(|file| store.root.as_path().join(file.path) == unknown)
            );
            assert!(
                inventory
                    .unproved_paths()
                    .any(|path| path.ends_with("unproved.json"))
            );
            let planned_seal = preview.files().find(|file| file.after_rotation).unwrap();
            assert_eq!(planned_seal.role, CurrentRetirementFileRoleV1::SegmentSeal);
            assert!(!store.root.as_path().join(planned_seal.path).exists());
            assert_eq!(control.effects.load(Ordering::SeqCst), 0);

            let mut additionally_protected = planned.clone();
            additionally_protected.push(old_body.clone());
            assert!(
                store
                    .check_current_retirement_cleanup_preview_v1(
                        &source,
                        &preview,
                        &inventory,
                        &required,
                        &additionally_protected
                    )
                    .is_err()
            );
            let published = store
                .publish_current_retirement_cleanup_v1(
                    &lease, &source, &preview, &inventory, &required, &planned,
                )
                .unwrap();
            assert_eq!(published.reference(), preview.reference());
            store
                .check_prepared_current_retirement_cleanup_v1(&source, &published)
                .unwrap();
            let binding = store
                .current_retirement_cleanup_binding_v1(
                    &source,
                    inventory.history_before(),
                    inventory.history_start(),
                )
                .unwrap();
            let read = store
                .read_retirement_cleanup_v1(&binding, preview.reference())
                .unwrap();
            assert_eq!(read.entries, preview.layout.entries());
            let mut wrong_binding = binding.clone();
            wrong_binding.source.event_digest = Some(sha256(b"not source C"));
            assert!(
                store
                    .read_retirement_cleanup_v1(&wrong_binding, preview.reference())
                    .is_err()
            );
            let mut unsafe_row = read.entries[0].clone();
            unsafe_row.path = ".keelume/config.json".into();
            assert!(
                store
                    .check_current_retirement_cleanup_entry_v1(&unsafe_row, &binding)
                    .is_err()
            );

            let record = keelume_model::current::CurrentRetirementOwnerContentV1::new(
                target.owner,
                target.state_version,
                if wrong_plan_owner {
                    sha256(b"wrong target owner")
                } else {
                    target.root.clone()
                },
                contents.owner_references()[0].clone(),
            )
            .unwrap();
            let plan = keelume_model::current::CurrentRetirementPlanV1::new(
                store.generation_id().clone(),
                source.profile.clone(),
                source.head.logical().unwrap(),
                history.before().unwrap(),
                history.position(),
                keelume_model::OperationEpoch::INITIAL,
                0,
                0,
                source.roots.clone(),
                vec![record],
                Some(catalog_preview.catalog_reference().clone()),
                preview.reference().clone(),
                CanonicalPayload::new(b"{}".to_vec()).unwrap(),
            )
            .unwrap();
            let plan_bytes = plan.to_payload().unwrap();
            let plan_ref = store
                .publish_current_base_content_v3(&lease, plan_bytes.as_bytes(), &mut Vec::new())
                .unwrap();
            let catalog = store
                .publish_current_retained_operations_preview_v1(&lease, &source, &catalog_preview)
                .unwrap();
            let base_preview = store
                .preview_current_retirement_base_v1(
                    &source,
                    &contents,
                    &plan_ref,
                    &catalog_preview,
                    &history,
                )
                .unwrap();
            let prepared = store
                .prepare_current_retirement_base_preview_v1(
                    &lease,
                    &source,
                    &[target],
                    &dependencies,
                    &plan_ref,
                    &catalog,
                    &history,
                    &base_preview,
                )
                .unwrap();
            let mut retirement_draft = draft(&store, 3, 0);
            let mut payload = CurrentEventPayload::from_payload(&retirement_draft.payload).unwrap();
            payload.route =
                ValidatedText::new(keelume_model::current::CURRENT_RETIREMENT_ROUTE).unwrap();
            payload.deltas = retirement_references(prepared.owner_states());
            payload.after_roots = prepared
                .owner_states()
                .iter()
                .map(|state| OwnerRoot {
                    owner: state.owner,
                    root: state.root.clone(),
                })
                .collect();
            assert_ne!(payload.after_roots, source.roots);
            retirement_draft.payload = payload.to_payload().unwrap();
            let committed = store
                .append_current_retirement_v1(&mut lease, &source, retirement_draft, &prepared)
                .unwrap();
            assert!(committed.is_new());
            let unpublished = store.acquire_current_v2(source.profile()).unwrap();
            let locator_path = store.current_locator_directory().join("manifest.json");
            let locator_bytes = fs::read(&locator_path).unwrap();
            fs::write(&locator_path, b"{broken locator").unwrap();
            control.read_paths.lock().unwrap().clear();
            let decision = store
                .read_current_retirement_decision_v1(&unpublished)
                .unwrap()
                .unwrap();
            assert_eq!(decision.event(), committed.event());
            assert!(
                !control
                    .read_paths
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|path| path.starts_with(store.current_locator_directory()))
            );
            assert!(
                store
                    .lookup_current_operation_v2(&unpublished, &event_address(committed.event()))
                    .is_err()
            );
            fs::write(&locator_path, locator_bytes).unwrap();
            if wrong_plan_owner {
                assert!(
                    store
                        .observe_previous_current_retirement_cleanup_v1(&unpublished)
                        .is_err()
                );
                continue;
            }
            let pending = store
                .observe_previous_current_retirement_cleanup_v1(&unpublished)
                .unwrap()
                .unwrap();
            assert!(pending.publication_required());
            assert_eq!(pending.pending_count(), None);
            assert_eq!(pending.done_count(), None);
            assert!(pending.files().all(|file| file.present.is_none()));
            let unpublished_required = store
                .resolve_current_retirement_closure_v1(&unpublished, &[], &dependencies)
                .unwrap();
            assert!(
                store
                    .execute_current_retirement_cleanup_v1(
                        &lease,
                        &unpublished,
                        &pending,
                        &unpublished_required,
                    )
                    .is_err()
            );
            assert!(
                preview
                    .files()
                    .all(|file| store.root.as_path().join(file.path).exists())
            );
            let installed = store
                .publish_current_retirement_v1(&lease, &unpublished)
                .unwrap();
            let pending = store
                .observe_previous_current_retirement_cleanup_v1(&installed)
                .unwrap()
                .unwrap();
            assert!(!pending.publication_required());
            assert_eq!(pending.pending_count(), Some(preview.files().count()));
            assert_eq!(pending.done_count(), Some(0));
            assert!(pending.files().all(|file| file.present == Some(true)));
            let seal_bytes = fs::read(store.root.as_path().join(planned_seal.path)).unwrap();
            assert_eq!(seal_bytes.len() as u64, planned_seal.byte_length);
            assert_eq!(&sha256(&seal_bytes), planned_seal.raw_digest);
            assert_eq!(pending.page_count(), 1);
            let newly_required = store
                .resolve_current_retirement_closure_v1(
                    &installed,
                    std::slice::from_ref(&old_body),
                    &dependencies,
                )
                .unwrap();
            assert!(
                store
                    .execute_current_retirement_cleanup_v1(
                        &lease,
                        &installed,
                        &pending,
                        &newly_required,
                    )
                    .is_err()
            );
            assert!(
                preview
                    .files()
                    .all(|file| store.root.as_path().join(file.path).exists())
            );
            let safe_required = store
                .resolve_current_retirement_closure_v1(
                    &installed,
                    std::slice::from_ref(&c_body),
                    &dependencies,
                )
                .unwrap();
            let (_other_root, _other_store, other_lease) = fixture();
            assert!(
                store
                    .execute_current_retirement_cleanup_v1(
                        &other_lease,
                        &installed,
                        &pending,
                        &safe_required,
                    )
                    .is_err()
            );

            let old_segment = store.root.as_path().join(segments::data_relative(0));
            let original = fs::read(&old_segment).unwrap();
            fs::rename(&old_segment, old_segment.with_extension("replaced")).unwrap();
            fs::write(&old_segment, &original).unwrap();
            assert!(
                store
                    .check_previous_current_retirement_cleanup_v1(&installed, &pending)
                    .is_err()
            );
            let fresh = store.acquire_current_v2(source.profile()).unwrap();
            let fresh_pending = store
                .observe_previous_current_retirement_cleanup_v1(&fresh)
                .unwrap()
                .unwrap();
            assert_eq!(fresh_pending.pending_count(), pending.pending_count());
            let mut corrupt = original.clone();
            corrupt[0] ^= 1;
            fs::write(&old_segment, &corrupt).unwrap();
            let fresh = store.acquire_current_v2(source.profile()).unwrap();
            assert!(
                store
                    .observe_previous_current_retirement_cleanup_v1(&fresh)
                    .is_err()
            );
            fs::write(&old_segment, &original).unwrap();
            // The real executor must reject per-invocation identity changes
            // after its preflight. A fresh invocation may observe the restored
            // original identity, but no failed invocation unlinks the replacement.
            let first_path = store
                .root
                .as_path()
                .join(preview.files().next().unwrap().path);
            let first_bytes = fs::read(&first_path).unwrap();
            if matches!(scenario, "foreign_add" | "foreign_replace") {
                let sibling = first_path.with_file_name("unknown-cleanup-sibling");
                let replace = scenario == "foreign_replace";
                if replace {
                    fs::write(&sibling, b"opaque original sibling").unwrap();
                }
                let fresh = store.acquire_current_v2(source.profile()).unwrap();
                let rows = store
                    .observe_previous_current_retirement_cleanup_v1(&fresh)
                    .unwrap()
                    .unwrap();
                let required = store
                    .resolve_current_retirement_closure_v1(
                        &fresh,
                        std::slice::from_ref(&c_body),
                        &dependencies,
                    )
                    .unwrap();
                *control.namespace_after_cleanup_unlink.lock().unwrap() =
                    Some((sibling.clone(), replace));
                let partial = store
                    .execute_current_retirement_cleanup_v1(&lease, &fresh, &rows, &required)
                    .unwrap();
                assert!(partial.error.is_some());
                assert!(!partial.is_complete());
                // All unlinks may already be durable. The final namespace
                // refusal must still retain progress and the original E.
                assert_eq!(partial.unlinked_visible, preview.files().count());
                assert_eq!(partial.durable_done, preview.files().count());
                assert_eq!(partial.decision_digest, committed.event().event_digest);
                assert!(sibling.exists());
                assert_eq!(
                    store
                        .acquire_current_v2(source.profile())
                        .unwrap()
                        .head
                        .sequence,
                    committed.event().sequence
                );
                continue;
            }
            for symlink in [false, true] {
                let fresh = store.acquire_current_v2(source.profile()).unwrap();
                let rows = store
                    .observe_previous_current_retirement_cleanup_v1(&fresh)
                    .unwrap()
                    .unwrap();
                let required = store
                    .resolve_current_retirement_closure_v1(
                        &fresh,
                        std::slice::from_ref(&c_body),
                        &dependencies,
                    )
                    .unwrap();
                *control.exchange_before_cleanup.lock().unwrap() =
                    Some((first_path.clone(), symlink));
                let refused = store
                    .execute_current_retirement_cleanup_v1(&lease, &fresh, &rows, &required)
                    .unwrap();
                assert!(refused.error.is_some());
                assert_eq!(refused.unlinked_visible, 0);
                assert_eq!(refused.durable_done, 0);
                assert!(fs::symlink_metadata(&first_path).is_ok());
                fs::remove_file(&first_path).unwrap();
                fs::rename(first_path.with_extension("cleanup-original"), &first_path).unwrap();
            }
            let fresh = store.acquire_current_v2(source.profile()).unwrap();
            let rows = store
                .observe_previous_current_retirement_cleanup_v1(&fresh)
                .unwrap()
                .unwrap();
            let required = store
                .resolve_current_retirement_closure_v1(
                    &fresh,
                    std::slice::from_ref(&c_body),
                    &dependencies,
                )
                .unwrap();
            *control.target.lock().unwrap() = Some(FaultPoint::BeforeCurrentCleanupUnlink(0));
            let stopped = store
                .execute_current_retirement_cleanup_v1(&lease, &fresh, &rows, &required)
                .unwrap();
            assert!(stopped.error.is_some());
            assert_eq!((stopped.unlinked_visible, stopped.durable_done), (0, 0));
            assert!(
                preview
                    .files()
                    .all(|file| store.root.as_path().join(file.path).exists())
            );

            *control.target.lock().unwrap() = Some(FaultPoint::AfterCurrentCleanupUnlink(0));
            let partial = store
                .execute_current_retirement_cleanup_v1(&lease, &fresh, &rows, &required)
                .unwrap();
            assert!(partial.error.is_some());
            assert_eq!((partial.unlinked_visible, partial.durable_done), (1, 0));
            assert_eq!(partial.plan_reference, plan_ref);
            assert_eq!(partial.decision_sequence, committed.event().sequence);
            assert_eq!(partial.decision_digest, committed.event().event_digest);
            assert!(!first_path.exists());
            // Recover the same committed page. Missing alone is not durable
            // done: even this path must reach and pass parent synchronization.
            let fresh = store.acquire_current_v2(source.profile()).unwrap();
            assert_eq!(fresh.head.sequence, committed.event().sequence);
            let rows = store
                .observe_previous_current_retirement_cleanup_v1(&fresh)
                .unwrap()
                .unwrap();
            let mut required = store
                .resolve_current_retirement_closure_v1(
                    &fresh,
                    std::slice::from_ref(&c_body),
                    &dependencies,
                )
                .unwrap();
            let namespace = store
                .inspect_current_directory_v2(&fresh, ".keelume/current-v3")
                .unwrap();
            let frontier = store
                .inspect_current_artifact_path_v2(
                    &fresh,
                    ".keelume/work_packages/GUARD/revisions/1.md",
                )
                .unwrap();
            store
                .observe_current_retirement_closure_paths_v1(
                    &fresh,
                    &mut required,
                    [&namespace],
                    [&frontier],
                    std::iter::empty(),
                )
                .unwrap();
            if scenario == "frontier_appears" {
                *control.recreate_later_in_cleanup.lock().unwrap() =
                    Some((frontier_path.clone(), b"late frontier publication".to_vec()));
                let changed = store
                    .execute_current_retirement_cleanup_v1(&lease, &fresh, &rows, &required)
                    .unwrap();
                assert!(changed.error.is_some());
                assert!(!changed.is_complete());
                // The late nested frontier does not change the top-level
                // namespace or head. Its original missing guard must survive
                // until the effect-aware finishing bracket.
                assert_eq!(changed.durable_done, preview.files().count());
                assert_eq!(changed.unlinked_visible + 1, preview.files().count());
                assert_eq!(changed.decision_digest, committed.event().event_digest);
                assert!(frontier_path.exists());
                continue;
            }
            if matches!(scenario, "missing_reappear" | "missing_reappear_later") {
                if scenario == "missing_reappear" {
                    *control.recreate_after_cleanup_sync.lock().unwrap() =
                        Some((first_path.clone(), first_bytes));
                } else {
                    *control.recreate_later_in_cleanup.lock().unwrap() =
                        Some((first_path.clone(), first_bytes));
                }
                let reappeared = store
                    .execute_current_retirement_cleanup_v1(&lease, &fresh, &rows, &required)
                    .unwrap();
                assert!(reappeared.error.is_some());
                assert!(!reappeared.is_complete());
                assert_eq!(reappeared.already_missing, 1);
                if scenario == "missing_reappear" {
                    assert_eq!(
                        (reappeared.unlinked_visible, reappeared.durable_done),
                        (0, 0)
                    );
                } else {
                    // Row 0 was confirmed absent, then recreated while a later
                    // row ran. Only the final complete-absence bracket catches it.
                    assert_eq!(reappeared.durable_done, preview.files().count());
                    assert_eq!(reappeared.unlinked_visible + 1, preview.files().count());
                }
                assert_eq!(reappeared.decision_digest, committed.event().event_digest);
                assert!(first_path.exists());
                continue;
            }
            *control.target.lock().unwrap() = Some(FaultPoint::BeforeCurrentCleanupParentSync(0));
            let unsynced = store
                .execute_current_retirement_cleanup_v1(&lease, &fresh, &rows, &required)
                .unwrap();
            assert!(unsynced.error.is_some());
            assert_eq!(unsynced.already_missing, 1);
            assert_eq!((unsynced.unlinked_visible, unsynced.durable_done), (0, 0));
            let completed = store
                .execute_current_retirement_cleanup_v1(&lease, &fresh, &rows, &required)
                .unwrap();
            assert!(completed.error.is_none());
            assert!(completed.is_complete());
            assert_eq!(completed.durable_done, preview.files().count());
            assert_eq!(
                completed.unlinked_visible + completed.already_missing,
                completed.total_rows
            );
            assert_eq!(completed.remaining_present, 0);
            assert_eq!(completed.decision_digest, committed.event().event_digest);
            assert!(unknown.exists());
            assert!(c_body_path.exists());
            let cold = store.acquire_current_v2(source.profile()).unwrap();
            let complete = store
                .observe_previous_current_retirement_cleanup_v1(&cold)
                .unwrap()
                .unwrap();
            assert!(complete.is_complete());
            assert_eq!(complete.done_count(), Some(preview.files().count()));
            assert!(complete.files().all(|file| file.present == Some(false)));
            let required = store
                .resolve_current_retirement_closure_v1(
                    &cold,
                    std::slice::from_ref(&c_body),
                    &dependencies,
                )
                .unwrap();
            let again = store
                .execute_current_retirement_cleanup_v1(&lease, &cold, &complete, &required)
                .unwrap();
            assert!(again.is_complete());
            assert_eq!(again.unlinked_visible, 0);
            assert_eq!(again.already_missing, preview.files().count());
            assert_eq!(again.durable_done, again.total_rows);
            let history = store
                .observe_current_retirement_history_boundary_v1(&cold, cold.head.range.ordinal + 1)
                .unwrap();
            let mut next_inventory = store
                .begin_current_retirement_inventory_v1(&cold, &history)
                .unwrap();
            store
                .observe_current_retirement_inventory_previous_cleanup_v1(
                    &cold,
                    &mut next_inventory,
                    &complete,
                )
                .unwrap();
            for reference in complete.content_references() {
                let path = store.content_chunk_path_v1(reference, 0).unwrap();
                assert!(
                    next_inventory
                        .files()
                        .any(|file| store.root.as_path().join(file.path) == path)
                );
            }

            // A retained/history E still needs the exact B that its reference
            // points to, even when a later cleanup would otherwise retire B.
            store.rebuild_current_locator_v2(&lease, &cold).unwrap();
            let resolved = store
                .lookup_current_operation_v2(&cold, &event_address(committed.event()))
                .unwrap()
                .unwrap();
            let qualified = store
                .read_current_retirement_event_base_v1(&cold, &resolved)
                .unwrap()
                .unwrap();
            let b_path = store.current_retirement_base_path_v1(qualified.base().transition());
            assert!(
                qualified
                    .base()
                    .direct_content_references()
                    .contains(&plan_ref)
            );
            store
                .check_current_retirement_event_binding_v1(
                    qualified.base(),
                    resolved.event(),
                    None,
                    None,
                )
                .unwrap();
            for wrong_sequence in [true, false] {
                let mut bad = resolved.event().clone();
                if wrong_sequence {
                    bad.sequence += 1;
                } else {
                    bad.previous_digest = Some(sha256(b"not C"));
                }
                bad.event_digest = sha256(&stored_preimage(&bad).unwrap());
                assert!(
                    store
                        .check_current_retirement_event_binding_v1(
                            qualified.base(),
                            &bad,
                            None,
                            None
                        )
                        .is_err()
                );
            }
            let b_closure = store
                .into_current_retirement_base_closure_v1(&cold, qualified)
                .unwrap();
            let b_files = b_closure
                .files()
                .map(|file| file.path().to_owned())
                .collect::<BTreeSet<_>>();
            store
                .observe_current_retirement_inventory_closure_v1(
                    &cold,
                    &mut next_inventory,
                    &b_closure,
                )
                .unwrap();
            let next_inventory = store
                .finish_current_retirement_inventory_v1(&cold, next_inventory)
                .unwrap();
            let mut protected = store
                .resolve_current_retirement_closure_v1(&cold, &[], &dependencies)
                .unwrap();
            let unprotected = store
                .preview_current_retirement_cleanup_v1(&cold, &next_inventory, &protected, &[])
                .unwrap();
            assert!(
                unprotected
                    .files()
                    .any(|file| store.root.as_path().join(file.path) == b_path)
            );
            store
                .merge_current_retirement_closure_v1(&cold, &mut protected, b_closure)
                .unwrap();
            let protected_preview = store
                .preview_current_retirement_cleanup_v1(&cold, &next_inventory, &protected, &[])
                .unwrap();
            assert!(
                !protected_preview
                    .files()
                    .any(|file| b_files.contains(file.path))
            );
            store
                .check_current_retirement_closure_v1(&cold, &protected)
                .unwrap();

            let b_bytes = fs::read(&b_path).unwrap();
            fs::rename(&b_path, b_path.with_extension("old-b")).unwrap();
            fs::write(&b_path, b_bytes).unwrap();
            assert!(
                store
                    .check_current_retirement_closure_v1(&cold, &protected)
                    .is_err()
            );
            let fresh = store.acquire_current_v2(cold.profile()).unwrap();
            let resolved = store
                .lookup_current_operation_v2(&fresh, &event_address(committed.event()))
                .unwrap()
                .unwrap();
            let qualified = store
                .read_current_retirement_event_base_v1(&fresh, &resolved)
                .unwrap()
                .unwrap();
            let fresh_protected = store
                .into_current_retirement_base_closure_v1(&fresh, qualified)
                .unwrap();
            let e_body = CurrentEventEnvelopeV1::from_payload(&resolved.event().payload)
                .unwrap()
                .body;
            let e_body_path = store.content_chunk_path_v1(&e_body, 0).unwrap();
            let e_bytes = fs::read(&e_body_path).unwrap();
            fs::rename(&e_body_path, e_body_path.with_extension("old-e")).unwrap();
            fs::write(&e_body_path, e_bytes).unwrap();
            assert!(
                store
                    .check_current_retirement_closure_v1(&fresh, &fresh_protected)
                    .is_err()
            );
        }
    }

    #[test]
    fn retirement_inventory_includes_unpointed_bases_and_reports_unknown_controls() {
        let (_root, mut store, mut lease) = fixture();
        for sequence in 1..=3 {
            append(
                &store,
                &mut lease,
                draft(&store, sequence, BYTE_LIMIT as usize),
            );
            materialize(&store, &lease);
        }
        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        let history = store
            .observe_current_retirement_history_boundary_v1(&source, source.head.range.ordinal + 1)
            .unwrap();
        let control = instrument(&mut store);
        let mut inventory = store
            .begin_current_retirement_inventory_v1(&source, &history)
            .unwrap();
        assert_eq!(inventory.pending_base_paths().count(), 3);
        let mut cursor = None;
        loop {
            let page = store
                .read_current_history_page_v2(&source, cursor.as_ref(), 1)
                .unwrap();
            store
                .observe_current_retirement_inventory_events_v1(
                    &source,
                    &mut inventory,
                    page.events(),
                )
                .unwrap();
            cursor = page.continuation().cloned();
            if cursor.is_none() {
                break;
            }
        }
        let inventory = store
            .finish_current_retirement_inventory_v1(&source, inventory)
            .unwrap();
        assert_eq!(inventory.pending_base_paths().count(), 0);
        assert_eq!(inventory.unproved_paths().count(), 0);
        let bases = inventory
            .files()
            .filter(|file| file.role == CurrentRetirementFileRoleV1::OrdinaryBase)
            .map(|file| file.path.to_owned())
            .collect::<Vec<_>>();
        assert_eq!(bases.len(), 3);
        let pointer = source.pointer.as_ref().unwrap();
        assert!(bases.iter().any(|path| {
            path != &pointer.current.path
                && pointer
                    .previous
                    .as_ref()
                    .is_none_or(|previous| path != &previous.path)
        }));
        assert!(inventory.files().all(|file| file.bytes_checked));
        assert_eq!(control.effects.load(Ordering::SeqCst), 0);

        let unknown = store
            .root
            .authority_path()
            .join(CURRENT)
            .join("unproved.json");
        fs::write(&unknown, b"{}").unwrap();
        assert!(
            store
                .check_current_retirement_inventory_v1(&source, &inventory)
                .is_err()
        );
        let next = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        let history = store
            .observe_current_retirement_history_boundary_v1(&next, next.head.range.ordinal + 1)
            .unwrap();
        let inventory = store
            .begin_current_retirement_inventory_v1(&next, &history)
            .unwrap();
        assert!(
            inventory
                .unproved_paths()
                .any(|path| path == ".keelume/current-v3/unproved.json")
        );

        let old_base = store.root.as_path().join(&bases[0]);
        let replacement = old_base.with_extension("replacement");
        fs::write(&replacement, fs::read(&old_base).unwrap()).unwrap();
        fs::rename(replacement, old_base).unwrap();
        assert!(
            store
                .check_current_retirement_inventory_v1(&next, &inventory)
                .is_err()
        );
    }

    #[test]
    fn retirement_closure_shares_reads_and_rejects_inode_chunk_and_absence_changes() {
        for change in ["replace_inode", "change_chunk", "delete_chunk"] {
            let (_root, mut store, mut lease) = fixture();
            append(&store, &mut lease, draft(&store, 1, 0));
            materialize(&store, &lease);
            let bytes = vec![73; keelume_model::canonical::CONTENT_CHUNK_BYTES as usize + 1];
            let reference = store
                .publish_current_base_content_v3(&lease, &bytes, &mut Vec::new())
                .unwrap();
            let source = store
                .acquire_current_v2(&CurrentProfile::bootstrap())
                .unwrap();
            let project = store.project.reference.clone();
            let control = instrument(&mut store);
            let closure = store
                .resolve_current_retirement_closure_v1(
                    &source,
                    &[reference.clone(), reference.clone()],
                    &[project.clone(), project],
                )
                .unwrap();
            assert_eq!(closure.content_references().count(), 1);
            assert_eq!(closure.artifacts.len(), 1);
            assert_eq!(
                closure.files().count(),
                reference.chunk_count() as usize + 1
            );
            let reads = control.read_paths.lock().unwrap().clone();
            for ordinal in 0..reference.chunk_count() {
                let path = store.content_chunk_path_v1(&reference, ordinal).unwrap();
                assert_eq!(
                    reads
                        .iter()
                        .filter(|actual| actual.as_path() == path.as_path())
                        .count(),
                    1
                );
            }
            store
                .check_current_retirement_closure_v1(&source, &closure)
                .unwrap();
            let after_check = control.read_paths.lock().unwrap().clone();
            let project_path = store.root.authority_path().join("project.md");
            assert!(
                after_check[reads.len()..]
                    .iter()
                    .all(|path| path == &project_path)
            );
            assert_eq!(control.effects.load(Ordering::SeqCst), 0);

            let first = store.content_chunk_path_v1(&reference, 0).unwrap();
            let last = store
                .content_chunk_path_v1(&reference, reference.chunk_count() - 1)
                .unwrap();
            match change {
                "replace_inode" => {
                    let replacement = first.with_extension("replacement");
                    fs::write(
                        &replacement,
                        &bytes[..keelume_model::canonical::CONTENT_CHUNK_BYTES as usize],
                    )
                    .unwrap();
                    fs::rename(&replacement, &first).unwrap();
                }
                "change_chunk" => fs::write(&last, [74]).unwrap(),
                "delete_chunk" => fs::remove_file(&last).unwrap(),
                _ => unreachable!(),
            }
            assert!(
                store
                    .check_current_retirement_closure_v1(&source, &closure)
                    .is_err(),
                "{change}",
            );
        }
    }

    #[test]
    fn retained_catalog_and_locator_survive_deletion_rebuild_and_two_rollovers() {
        // Physical Store witness only: one owner, synthetic cleanup and a finite
        // retained set. No public maintenance admission or owner-policy PASS.
        let (root, store, mut lease) = fixture();
        let profile = CurrentProfile::bootstrap();
        let original_draft = draft(&store, 1, 0);
        let original = append(&store, &mut lease, original_draft.clone());
        let original_address = event_address(&original);
        let original_receipt = EventReceipt::from(&original);
        materialize(&store, &lease);

        // Keep the retained original distinct from the H predecessor. A large
        // body reaches the real rollover threshold without thousands of rows.
        let predecessor = append(&store, &mut lease, draft(&store, 2, BYTE_LIMIT as usize));
        materialize(&store, &lease);
        let first_retained_ordinal = store
            .acquire_current_v2(&profile)
            .unwrap()
            .active_segment_ordinal();
        assert_eq!(first_retained_ordinal, 2);
        let overlap = append(&store, &mut lease, draft(&store, 3, 0));
        let source_event = append(&store, &mut lease, draft(&store, 4, 0));
        let source = store.acquire_current_v2(&profile).unwrap();
        let retired_bases = std::iter::once(&source.pointer.as_ref().unwrap().current)
            .chain(source.pointer.as_ref().unwrap().previous.iter())
            .map(|coordinate| store.root.as_path().join(&coordinate.path))
            .collect::<Vec<_>>();
        assert_eq!(retired_bases.len(), 2);
        let old_cursor = store
            .read_current_history_page_v2(&source, None, 1)
            .unwrap()
            .continuation()
            .unwrap()
            .clone();
        let originals = store
            .lookup_current_operations_v2(
                &source,
                &[original_address.clone(), event_address(&overlap)],
            )
            .unwrap()
            .into_iter()
            .map(|slot| slot.unwrap().unwrap())
            .collect::<Vec<_>>();
        let catalog = store
            .publish_current_retained_operations_v1(&lease, &source, &originals)
            .unwrap();
        let catalog_reference = catalog.reference().clone();
        let catalog_binding = crate::retention::RetainedCatalogBindingV1::new(
            &store,
            &profile,
            &source.head.logical().unwrap(),
        )
        .unwrap();
        let history = store
            .observe_current_retirement_history_boundary_v1(&source, first_retained_ordinal)
            .unwrap();
        assert_eq!(history.boundary.predecessor.sequence, predecessor.sequence);
        assert_eq!(history.boundary.event.as_ref(), Some(&predecessor));
        let plan = store
            .publish_current_base_content_v3(
                &lease,
                br#"{"fixture":"retained originals and continuous history"}"#,
                &mut Vec::new(),
            )
            .unwrap();
        let prepared = store
            .prepare_current_retirement_base_with_retention_v1(
                &lease,
                &source,
                &[owner()],
                std::slice::from_ref(&store.project.reference),
                &plan,
                &catalog,
                &history,
            )
            .unwrap();
        let mut retirement_draft = draft(&store, 5, 0);
        let mut payload = CurrentEventPayload::from_payload(&retirement_draft.payload).unwrap();
        payload.route =
            ValidatedText::new(keelume_model::current::CURRENT_RETIREMENT_ROUTE).unwrap();
        payload.deltas = retirement_references(prepared.owner_states());
        retirement_draft.payload = payload.to_payload().unwrap();
        let committed = store
            .append_current_retirement_v1(&mut lease, &source, retirement_draft, &prepared)
            .unwrap();
        let decision = committed.event().clone();
        let (_, is_new, locator_update) = committed.into_parts();
        assert!(is_new);
        // E is durable; changing the retention origin requires explicit locator
        // repair, not a hidden historical scan in ordinary extension.
        assert_eq!(
            locator_update.unwrap_err().code,
            StoreErrorCode::RecoveryRequired
        );
        let unpublished = store.acquire_current_v2(&profile).unwrap();
        let installed = store
            .publish_current_retirement_v1(&lease, &unpublished)
            .unwrap();
        assert_eq!(installed.base_event(), Some(&decision));
        assert_eq!(
            installed
                .retirement_membership_v1()
                .unwrap()
                .catalog_reference(),
            Some(&catalog_reference)
        );
        assert!(installed.tail().is_empty());

        // Actually remove both old data and seals, plus both pre-E ordinary bases.
        // The retained suffix begins before C and E, at the segment after H.
        for ordinal in 0..first_retained_ordinal {
            fs::remove_file(segment_path(&store, ordinal)).unwrap();
            fs::remove_file(
                store
                    .root
                    .authority_path()
                    .join(format!("segments-v1/{ordinal:020}.seal.json",)),
            )
            .unwrap();
        }
        for path in &retired_bases {
            fs::remove_file(path).unwrap();
        }
        fs::remove_dir_all(store.current_locator_directory()).unwrap();
        drop(lease);
        drop(store);

        let (store, reopened) =
            Store::open_current_v2(StoreRoot::new(root.path().to_owned()), &profile).unwrap();
        let (mut lease, source) = store
            .acquire_current_writer_with_source_v2(&profile, Some(&reopened))
            .unwrap();
        assert_eq!(source.base_event(), Some(&decision));
        assert!(
            store
                .lookup_current_operation_v2(&source, &original_address)
                .is_err()
        );
        let catalog_only = store.read_current_retained_operations_v1(&source).unwrap();
        let direct_page = store
            .read_current_retained_operation_page_v1(&source, &catalog_only, 0, 1)
            .unwrap();
        assert_eq!(direct_page.events().len(), 1);
        assert!(direct_page.next_offset().is_some());
        assert!(!store.current_locator_directory().exists());
        assert!(
            store
                .read_current_retained_operation_page_v1(&source, &catalog_only, 0, 0)
                .is_err()
        );
        store.rebuild_current_locator_v2(&lease, &source).unwrap();
        assert!(
            store
                .read_current_history_page_v2(&source, Some(&old_cursor), 1)
                .is_err()
        );

        // The catalog contains an old deleted-segment original and also the exact
        // same event as a real retained segment row. The latter is one occurrence.
        for expected in [&original, &overlap] {
            let found = store
                .lookup_current_operation_v2(&source, &event_address(expected))
                .unwrap()
                .unwrap();
            assert_eq!(found.event(), expected);
            assert_eq!(
                EventReceipt::from(found.event()),
                EventReceipt::from(expected)
            );
            store
                .check_resolved_current_event_v1(&source, &found)
                .unwrap();
        }
        // Re-select after actual old-segment deletion. The new preview must
        // reopen its known original ContentRef, never rescan a missing segment.
        let retained = store
            .lookup_current_operation_v2(&source, &original_address)
            .unwrap()
            .unwrap();
        assert!(retained.event_range().is_none());
        let weak = Arc::downgrade(&retained.0);
        let next_preview = store
            .preview_current_retained_operations_v1(&source, std::slice::from_ref(&retained))
            .unwrap();
        drop(retained);
        assert!(weak.upgrade().is_none());
        let next_catalog = store
            .publish_current_retained_operations_preview_v1(&lease, &source, &next_preview)
            .unwrap();
        assert_eq!(next_catalog.reference(), next_preview.catalog_reference());

        // One event has a history-range source AND a copied-catalog source.
        // Deduplicating its identity must retain both independent source guards.
        let catalog_read = store.read_current_retained_operations_v1(&source).unwrap();
        let overlap_address = event_address(&overlap);
        let copied_overlap = catalog_read
            .entries()
            .find(|entry| entry.address == &overlap_address)
            .unwrap()
            .original_event
            .clone();
        let history_page = store
            .read_current_history_page_v2(&source, None, 1)
            .unwrap();
        assert_eq!(history_page.events()[0].event(), &overlap);
        let mut selection = store.begin_current_retained_operations_v1(&source).unwrap();
        store
            .observe_current_retirement_events_v1(&source, &mut selection, history_page.events())
            .unwrap();
        let observations = store
            .observe_resolved_current_events_v1(&source, history_page.events())
            .unwrap();
        store
            .check_resolved_current_event_observations_v1(&source, &observations)
            .unwrap();
        let mut offset = 0;
        loop {
            let page = store
                .read_current_retained_operation_page_v1(&source, &catalog_read, offset, 1)
                .unwrap();
            assert_eq!(page.events().len(), 1);
            store
                .observe_current_retirement_events_v1(&source, &mut selection, page.events())
                .unwrap();
            if page.events()[0].payload().operation_address == overlap_address {
                store
                    .add_current_retained_operations_page_v1(&source, &mut selection, page.events())
                    .unwrap();
            }
            let Some(next) = page.next_offset() else {
                break;
            };
            offset = next;
        }
        let shared_preview = store
            .finish_current_retained_operations_v1(&source, selection)
            .unwrap();
        assert_eq!(shared_preview.entries().count(), 1);
        let shared_prepared = store
            .publish_current_retained_operations_preview_v1(&lease, &source, &shared_preview)
            .unwrap();
        let copied_path = store.content_chunk_path_v1(&copied_overlap, 0).unwrap();
        let replacement = copied_path.with_extension("replacement");
        fs::write(&replacement, fs::read(&copied_path).unwrap()).unwrap();
        fs::rename(replacement, copied_path).unwrap();
        assert!(
            store
                .check_current_retained_operations_preview_v1(&source, &shared_preview)
                .is_err()
        );
        assert!(
            store
                .check_prepared_current_retained_catalog_v1(&source, &shared_prepared)
                .is_err()
        );
        // Catalog descriptor/page guards alone cannot cover the copied original.
        store
            .check_current_retained_operations_read_v1(&source, &catalog_read)
            .unwrap();

        let exact = store
            .append_current_v2(&mut lease, &source, original_draft.clone(), None)
            .unwrap();
        assert!(!exact.is_new());
        assert_eq!(exact.event(), &original);
        assert_eq!(exact.receipt(), original_receipt);
        exact.into_parts().2.unwrap();
        store
            .confirm_current_event_v2(&lease, &source, &original_address, &original_receipt)
            .unwrap();
        assert_eq!(
            store.acquire_current_v2(&profile).unwrap().cut(),
            source.cut()
        );

        let mut cursor = None;
        for expected in [&overlap, &source_event, &decision] {
            let page = store
                .read_current_history_page_v2(&source, cursor.as_ref(), 1)
                .unwrap();
            assert_eq!(page.events().len(), 1);
            assert_eq!(page.events()[0].event(), expected);
            cursor = page.continuation().cloned();
        }
        assert!(cursor.is_none());

        // Neither latest nor previous ordinary base remains at C or E after two
        // genuine rollovers. Their explicit B/E carry must keep the old original.
        for sequence in [6, 7] {
            append(
                &store,
                &mut lease,
                draft(&store, sequence, BYTE_LIMIT as usize),
            );
            materialize(&store, &lease);
            let rolled = store.acquire_current_v2(&profile).unwrap();
            assert_eq!(rolled.base_event().unwrap().sequence, sequence);
            assert_eq!(
                rolled
                    .retirement_membership_v1()
                    .unwrap()
                    .catalog_reference(),
                Some(&catalog_reference)
            );
            assert_eq!(
                store
                    .lookup_current_operation_v2(&rolled, &original_address)
                    .unwrap()
                    .unwrap()
                    .event(),
                &original
            );
        }
        let rolled = store.acquire_current_v2(&profile).unwrap();
        let pointer = rolled.pointer.as_ref().unwrap();
        assert_eq!(pointer.current.anchor.sequence, 7);
        assert_eq!(pointer.previous.as_ref().unwrap().anchor.sequence, 6);
        drop(lease);
        drop(store);

        let (store, reopened) =
            Store::open_current_v2(StoreRoot::new(root.path().to_owned()), &profile).unwrap();
        let (mut lease, source) = store
            .acquire_current_writer_with_source_v2(&profile, Some(&reopened))
            .unwrap();
        let exact = store
            .append_current_v2(&mut lease, &source, original_draft, None)
            .unwrap();
        assert!(!exact.is_new());
        assert_eq!(exact.event(), &original);
        assert_eq!(exact.receipt(), original_receipt);
        exact.into_parts().2.unwrap();
        store
            .confirm_current_event_v2(&lease, &source, &original_address, &original_receipt)
            .unwrap();
        let first = store
            .read_current_history_page_v2(&source, None, 1)
            .unwrap();
        assert_eq!(first.events()[0].event(), &overlap);
        assert!(first.continuation().is_some());

        let enumerated = store.read_current_retained_operations_v1(&source).unwrap();
        assert_eq!(enumerated.catalog_reference(), Some(&catalog_reference));
        assert_eq!(enumerated.entries().count(), 2);
        assert!(
            enumerated
                .entries()
                .any(|entry| entry.address == &original_address)
        );
        store
            .check_current_retained_operations_read_v1(&source, &enumerated)
            .unwrap();

        // Delete a real requested bucket page, not the descriptor or original.
        // Fresh acquisition plus lookup must fail; missing proof is never Missing.
        let physical = store
            .read_retained_catalog_v1(&catalog_reference, &catalog_binding)
            .unwrap();
        let lookup = store
            .lookup_retained_catalog_v1(&physical, std::slice::from_ref(&original_address))
            .unwrap();
        let original_reference = &lookup.originals[0].as_ref().unwrap().entry.original_event;
        let page = lookup
            .observation
            .references()
            .find(|reference| *reference != &catalog_reference && *reference != original_reference)
            .expect("nonempty requested bucket has a page")
            .clone();
        assert_eq!(page.chunk_count(), 1);
        let page_path = store.content_chunk_path_v1(&page, 0).unwrap();
        let page_bytes = fs::read(&page_path).unwrap();
        fs::remove_file(&page_path).unwrap();
        assert!(
            store
                .check_current_retained_operations_read_v1(&source, &enumerated)
                .is_err()
        );
        assert!(
            store
                .acquire_current_v2(&profile)
                .and_then(|fresh| store.read_current_retained_operations_v1(&fresh))
                .is_err()
        );
        assert!(
            store
                .acquire_current_v2(&profile)
                .and_then(|fresh| { store.lookup_current_operation_v2(&fresh, &original_address) })
                .is_err()
        );
        fs::write(&page_path, page_bytes).unwrap();
        let source = store.acquire_current_v2(&profile).unwrap();
        assert_eq!(
            store
                .lookup_current_operation_v2(&source, &original_address)
                .unwrap()
                .unwrap()
                .event(),
            &original
        );

        // Only a deliberately constructed physical fixture can add another
        // occurrence: normal append already enforces Exact/Conflict. The wire and
        // chain are valid, but its address repeats the deleted original's address.
        let sequence = source.cut().last_sequence + 1;
        let mut duplicate = draft(&store, sequence, 0);
        duplicate.operation_id = original.operation_id.clone();
        let mut payload = CurrentEventPayload::from_payload(&duplicate.payload).unwrap();
        payload.operation_address = original_address.clone();
        duplicate.payload = payload.to_payload().unwrap();
        let (wire, body, envelope) =
            Store::prepare_current_wire_draft_v1(&duplicate, &payload).unwrap();
        store
            .publish_content_v1(&lease, &envelope.body, &mut body.as_bytes())
            .unwrap();
        let (other, line) = encode_event(
            wire.clone(),
            wire.draft_digest().unwrap(),
            sequence,
            source.cut().last_digest.clone(),
        )
        .unwrap();
        assert_eq!(event_address(&other), original_address);
        assert_ne!(other.event_digest, original.event_digest);
        let mut active = fs::OpenOptions::new()
            .append(true)
            .open(active_segment_path(&store))
            .unwrap();
        active.write_all(&line).unwrap();
        active.sync_all().unwrap();
        let duplicated = store.acquire_current_v2(&profile).unwrap();
        assert_eq!(duplicated.cut().last_sequence, sequence);
        let error = store
            .lookup_current_operation_v2(&duplicated, &original_address)
            .unwrap_err();
        assert_eq!(error.code, StoreErrorCode::RecoveryRequired);
        assert_eq!(
            error.detail,
            "operation has different catalog and segment occurrences"
        );
        store
            .rebuild_current_locator_v2(&lease, &duplicated)
            .unwrap();
        let indexed = store
            .lookup_current_operation_v2(&duplicated, &original_address)
            .unwrap_err();
        assert_eq!(indexed.code, error.code);
        assert_eq!(indexed.detail, error.detail);
    }

    #[test]
    fn consecutive_retirements_survive_empty_rotation_and_partial_first_append() {
        // This is only a physical Store witness, with no public maintenance
        // admission or real-project cleanup authority.
        let (_root, store, mut lease) = fixture();
        append(&store, &mut lease, draft(&store, 1, 0));
        materialize(&store, &lease);
        let profile = CurrentProfile::bootstrap();
        let plan = store
            .publish_current_base_content_v3(
                &lease,
                br#"{"fixture":"two retirement boundaries"}"#,
                &mut Vec::new(),
            )
            .unwrap();
        for sequence in [2, 3] {
            let before = store.acquire_current_v2(&profile).unwrap();
            assert!(before.tail.is_empty());
            let mut state = owner();
            state.payload =
                CanonicalPayload::new(format!("{{\"retirement\":{sequence}}}").into_bytes())
                    .unwrap();
            state.root = sha256(state.payload.as_bytes());
            let prepared = store
                .prepare_current_retirement_base_v1(
                    &lease,
                    &before,
                    std::slice::from_ref(&state),
                    std::slice::from_ref(&store.project.reference),
                    &plan,
                )
                .unwrap();
            let mut next = draft(&store, sequence, 0);
            let mut payload = CurrentEventPayload::from_payload(&next.payload).unwrap();
            payload.route =
                ValidatedText::new(keelume_model::current::CURRENT_RETIREMENT_ROUTE).unwrap();
            payload.deltas = retirement_references(prepared.owner_states());
            payload.before_roots = BeforeRoots::Initialized(before.roots.clone());
            payload.after_roots = vec![OwnerRoot {
                owner: state.owner,
                root: state.root.clone(),
            }];
            next.payload = payload.to_payload().unwrap();
            let committed = store
                .append_current_retirement_v1(&mut lease, &before, next, &prepared)
                .unwrap();
            let event = committed.event().clone();
            committed.into_parts().2.unwrap();
            let unpublished = store.acquire_current_v2(&profile).unwrap();
            let installed = store
                .publish_current_retirement_v1(&lease, &unpublished)
                .unwrap();
            assert_eq!(installed.base_event(), Some(&event));
            assert_eq!(installed.owner_states(), &[state.clone()]);
            assert!(installed.tail.is_empty());
            fs::remove_file(segment_path(&store, before.head.range.ordinal)).unwrap();
            fs::remove_file(
                store
                    .root
                    .as_path()
                    .join(&before.pointer.as_ref().unwrap().current.path),
            )
            .unwrap();
            let cold = store.acquire_current_v2(&profile).unwrap();
            assert_eq!(cold.cut(), installed.cut());
            assert_eq!(cold.owner_states(), &[state]);

            // A first interrupted append after either boundary remains
            // inspectable and repairable without forgetting the retirement.
            fs::OpenOptions::new()
                .append(true)
                .open(active_segment_path(&store))
                .unwrap()
                .write_all(b"{\"partial\":")
                .unwrap();
            assert!(store.acquire_current_v2(&profile).is_err());
            let partial = store.inspect_current_recovery_v2(&profile).unwrap();
            let repair = store
                .current_tail_repair_plan_v2(&partial)
                .unwrap()
                .unwrap();
            assert_eq!(partial.cut(), cold.cut());
            assert_eq!(repair.truncate_to, cold.active_segment_byte_length());
            store
                .apply_current_tail_repair_v2(&lease, &partial, &repair)
                .unwrap();
            assert_eq!(
                store.acquire_current_v2(&profile).unwrap().cut(),
                cold.cut()
            );
        }
    }

    #[test]
    fn retirement_base_is_independent_but_cannot_install_before_its_exact_event() {
        // Physical one-owner fixture: no maintenance policy, epoch admission,
        // public retirement, or cleanup authorization is inferred from it.
        let (_root, mut store, mut lease) = fixture();
        let original = append(&store, &mut lease, draft(&store, 1, 0));
        materialize(&store, &lease);
        let plan = store
            .publish_current_base_content_v3(
                &lease,
                br#"{"fixture":"retirement plan"}"#,
                &mut Vec::new(),
            )
            .unwrap();
        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        let pointer_before = fs::read(store.current_pointer_path()).unwrap();
        let segments_before = segment_snapshot(&store);
        let mut next_owner = owner();
        next_owner.root = sha256(b"different post-retirement owner");
        next_owner.payload = CanonicalPayload::new(br#"{"retired":true}"#.to_vec()).unwrap();
        let prepared = store
            .prepare_current_retirement_base_v1(
                &lease,
                &source,
                std::slice::from_ref(&next_owner),
                std::slice::from_ref(&store.project.reference),
                &plan,
            )
            .unwrap();
        assert_eq!(prepared.owner_states(), &[next_owner.clone()]);
        assert_eq!(prepared.source_event(), &original);
        assert_eq!(
            fs::read(store.current_pointer_path()).unwrap(),
            pointer_before
        );
        assert_eq!(segment_snapshot(&store), segments_before);
        let still_current = store.acquire_current_v2(source.profile()).unwrap();
        assert_eq!(still_current.cut(), source.cut());
        assert_eq!(still_current.roots(), source.roots());
        let b_path = store.current_retirement_base_path_v1(prepared.transition());
        let b_bytes = fs::read(&b_path).unwrap();
        assert!(decode_document::<Base>(&b_bytes).is_err());

        let event_draft = draft(&store, 2, 0);
        let mut payload = CurrentEventPayload::from_payload(&event_draft.payload).unwrap();
        payload.route =
            ValidatedText::new(keelume_model::current::CURRENT_RETIREMENT_ROUTE).unwrap();
        payload.deltas = retirement_references(prepared.owner_states());
        payload.after_roots = vec![OwnerRoot {
            owner: next_owner.owner,
            root: next_owner.root.clone(),
        }];
        let (mut wire, body, _) =
            Store::prepare_current_wire_draft_v1(&event_draft, &payload).unwrap();
        let body_ref =
            ContentRefV1::new(sha256(body.as_bytes()), body.as_bytes().len() as u64).unwrap();
        store
            .publish_content_v1(&lease, &body_ref, &mut body.as_bytes())
            .unwrap();
        let envelope = CurrentEventEnvelopeV1::new_retirement(
            &payload,
            body_ref,
            prepared.transition().clone(),
        )
        .unwrap();
        wire.payload = envelope.to_payload().unwrap();
        let (event, line) = encode_event(
            wire.clone(),
            wire.draft_digest().unwrap(),
            2,
            Some(original.event_digest.clone()),
        )
        .unwrap();
        let range = SegmentRange {
            ordinal: source.head.range.ordinal + 1,
            byte_offset: 0,
            byte_boundary: line.len() as u64,
        };
        let through = SegmentCut {
            sequence: 2,
            event_digest: Some(event.event_digest.clone()),
            encoded_byte_count: source.cut.byte_boundary + line.len() as u64,
        };
        assert_eq!(
            store
                .validate_current_retirement_event_v1(&prepared, &event, &range, &through,)
                .unwrap(),
            payload
        );
        // Fully re-encode the negative candidates. A wrong B digest must fail
        // the C/B/E binding; matching B with a wrong marker must fail its rows.
        // These published bodies are test inputs, never canonical membership.
        let mut invalid_references = vec![(
            payload.clone(),
            CurrentRetirementTransitionV1::new(
                prepared.transition().source().clone(),
                sha256(b"another retirement B"),
            )
            .unwrap(),
        )];
        for (field, value) in [
            ("kind", serde_json::json!("ordinary_owner_state")),
            (
                "state_version",
                serde_json::json!(next_owner.state_version + 1),
            ),
            ("root", serde_json::json!(sha256(b"another owner root"))),
        ] {
            let mut invalid = payload.clone();
            let mut reference = invalid.deltas[0].payload.as_value().clone();
            reference[field] = value;
            invalid.deltas[0].payload = CanonicalPayload::from_value(reference).unwrap();
            invalid_references.push((invalid, prepared.transition().clone()));
        }
        for (invalid, transition) in invalid_references {
            let (mut invalid_wire, invalid_body, _) =
                Store::prepare_current_wire_draft_v1(&event_draft, &invalid).unwrap();
            let invalid_body_ref = ContentRefV1::new(
                sha256(invalid_body.as_bytes()),
                invalid_body.as_bytes().len() as u64,
            )
            .unwrap();
            store
                .publish_content_v1(&lease, &invalid_body_ref, &mut invalid_body.as_bytes())
                .unwrap();
            invalid_wire.payload = CurrentEventEnvelopeV1::new_retirement(
                &invalid,
                invalid_body_ref,
                transition.clone(),
            )
            .unwrap()
            .to_payload()
            .unwrap();
            let (invalid_event, invalid_line) = encode_event(
                invalid_wire.clone(),
                invalid_wire.draft_digest().unwrap(),
                2,
                Some(original.event_digest.clone()),
            )
            .unwrap();
            let invalid_range = SegmentRange {
                byte_boundary: invalid_line.len() as u64,
                ..range.clone()
            };
            let invalid_through = SegmentCut {
                event_digest: Some(invalid_event.event_digest.clone()),
                encoded_byte_count: source.cut.byte_boundary + invalid_line.len() as u64,
                ..through.clone()
            };
            assert!(
                store
                    .validate_current_retirement_event_v1(
                        &prepared,
                        &invalid_event,
                        &invalid_range,
                        &invalid_through,
                    )
                    .is_err()
            );
            if &transition == prepared.transition() {
                let error = store
                    .append_current_retirement_v1(
                        &mut lease,
                        &source,
                        EventDraft {
                            payload: invalid.to_payload().unwrap(),
                            ..event_draft.clone()
                        },
                        &prepared,
                    )
                    .err()
                    .unwrap();
                assert_eq!(error.observation(), AppendObservation::NotStarted);
                assert_eq!(error.stage(), AppendStage::DraftIdentity);
            }
        }
        assert_eq!(segment_snapshot(&store), segments_before);
        assert_eq!(
            fs::read(store.current_pointer_path()).unwrap(),
            pointer_before
        );
        let mut wrong_range = range.clone();
        wrong_range.byte_offset = 1;
        assert!(
            store
                .validate_current_retirement_event_v1(&prepared, &event, &wrong_range, &through,)
                .is_err()
        );
        let mut wrong_through = through.clone();
        wrong_through.encoded_byte_count += 1;
        assert!(
            store
                .validate_current_retirement_event_v1(&prepared, &event, &range, &wrong_through,)
                .is_err()
        );
        // Even a fully checked E must never take the ordinary delta path.
        let mut head = source.head.clone();
        let mut roots = source.roots.clone();
        assert!(
            store
                .advance_current_envelope_v1(
                    source.profile(),
                    &mut head,
                    &mut roots,
                    &SegmentEventV1 {
                        event: event.clone(),
                        range: range.clone(),
                        through: through.clone()
                    },
                    envelope.clone(),
                )
                .is_err()
        );
        assert_eq!(head, source.head);
        assert_eq!(roots, source.roots);
        let mut wrong_envelope = envelope;
        wrong_envelope.after_roots = source.roots.clone();
        wire.payload = wrong_envelope.to_payload().unwrap();
        let (wrong_event, wrong_line) = encode_event(
            wire.clone(),
            wire.draft_digest().unwrap(),
            2,
            Some(original.event_digest.clone()),
        )
        .unwrap();
        let wrong_range = SegmentRange {
            byte_boundary: wrong_line.len() as u64,
            ..range
        };
        let wrong_through = SegmentCut {
            event_digest: Some(wrong_event.event_digest.clone()),
            encoded_byte_count: source.cut.byte_boundary + wrong_line.len() as u64,
            ..through
        };
        assert!(
            store
                .validate_current_retirement_event_v1(
                    &prepared,
                    &wrong_event,
                    &wrong_range,
                    &wrong_through,
                )
                .is_err()
        );

        // The fixture now durably appends E through the dedicated Store path.
        // A public maintenance route and owner policy are intentionally absent.
        let retirement_draft = EventDraft {
            payload: payload.to_payload().unwrap(),
            ..event_draft
        };
        let mut bad_before = retirement_draft.clone();
        let mut bad_payload = payload.clone();
        bad_payload.before_roots = BeforeRoots::Initialized(payload.after_roots.clone());
        bad_before.payload = bad_payload.to_payload().unwrap();
        assert!(
            store
                .append_current_retirement_v1(&mut lease, &source, bad_before, &prepared)
                .is_err()
        );
        assert_eq!(segment_snapshot(&store), segments_before);
        assert_eq!(
            fs::read(store.current_pointer_path()).unwrap(),
            pointer_before
        );
        assert!(
            store
                .append_current_v2(&mut lease, &source, retirement_draft.clone(), None)
                .is_err()
        );
        let appended = store
            .append_current_retirement_v1(&mut lease, &source, retirement_draft.clone(), &prepared)
            .unwrap();
        assert!(appended.is_new());
        assert_eq!(appended.event(), &event);
        appended.into_parts().2.unwrap();
        let unpublished = store.acquire_current_v2(source.profile()).unwrap();
        assert!(unpublished.retirement_publication_required());
        assert_eq!(unpublished.base_event(), Some(&event));
        assert_eq!(unpublished.cut.last_sequence, 2);
        assert!(unpublished.tail.is_empty());
        assert_eq!(unpublished.roots, payload.after_roots);
        let exact = store
            .append_current_retirement_v1(
                &mut lease,
                &unpublished,
                retirement_draft.clone(),
                &prepared,
            )
            .unwrap();
        assert!(!exact.is_new());
        assert_eq!(exact.receipt(), EventReceipt::from(&event));
        let mut conflicting = retirement_draft;
        let mut conflict_payload = payload.clone();
        conflict_payload.request_fingerprint = sha256(b"different retirement request");
        conflicting.payload = conflict_payload.to_payload().unwrap();
        assert!(
            store
                .append_current_retirement_v1(&mut lease, &unpublished, conflicting, &prepared)
                .err()
                .unwrap()
                .to_string()
                .contains("operation_conflict")
        );
        let error = store
            .append_current_v2(&mut lease, &unpublished, draft(&store, 3, 0), None)
            .err()
            .unwrap();
        assert!(error.to_string().contains("retirement publication"));
        let committed_segments = segment_snapshot(&store);
        let controls = instrument(&mut store);
        // E is already durable. Fail its separate anchor copy before pointer
        // installation; the old pointer must still discover E and the new roots.
        let anchor_path = store
            .retirement_anchor_path_v1(&unpublished.base.as_ref().unwrap().coordinate)
            .unwrap();
        assert!(!anchor_path.exists());
        *controls.fail_no_clobber.lock().unwrap() = Some(anchor_path.clone());
        assert!(
            store
                .publish_current_retirement_v1(&lease, &unpublished)
                .is_err()
        );
        assert!(controls.hit.load(Ordering::SeqCst));
        assert!(!anchor_path.exists());
        assert_eq!(
            fs::read(store.current_pointer_path()).unwrap(),
            pointer_before
        );
        assert_eq!(segment_snapshot(&store), committed_segments);
        let recovered = store.acquire_current_v2(source.profile()).unwrap();
        assert!(recovered.retirement_publication_required());
        assert_eq!(recovered.base_event(), Some(&event));
        assert_eq!(recovered.roots(), payload.after_roots.as_slice());
        assert!(store.acquire_previous_current_v2(source.profile()).is_err());
        let retained = store
            .lookup_current_operation_v2(&recovered, &payload.operation_address)
            .unwrap()
            .unwrap();
        assert_eq!(
            EventReceipt::from(retained.event()),
            EventReceipt::from(&event)
        );
        *controls.fail_no_clobber.lock().unwrap() = None;
        for point in [
            FaultPoint::BeforeCurrentPointerPublish,
            FaultPoint::AfterCurrentPointerRename,
        ] {
            let current = store.acquire_current_v2(source.profile()).unwrap();
            *controls.target.lock().unwrap() = Some(point);
            controls.hit.store(false, Ordering::SeqCst);
            assert!(
                store
                    .publish_current_retirement_v1(&lease, &current)
                    .is_err()
            );
            assert!(controls.hit.load(Ordering::SeqCst));
            let observed = store.acquire_current_v2(source.profile()).unwrap();
            assert_eq!(observed.base_event(), Some(&event));
            assert_eq!(observed.cut.last_sequence, 2);
            assert_eq!(segment_snapshot(&store), committed_segments);
        }
        let current = store.acquire_current_v2(source.profile()).unwrap();
        let installed = store
            .publish_current_retirement_v1(&lease, &current)
            .unwrap();
        assert!(!installed.retirement_publication_required());
        assert_eq!(installed.base_event(), Some(&event));
        assert!(installed.pointer.as_ref().unwrap().previous.is_none());
        assert_eq!(segment_snapshot(&store), committed_segments);

        // The same actual C/B/E fixture also passes the supplied-byte joins.
        let binding = store.current_wire_binding_v1(source.profile()).unwrap();
        let decoded_pointer = Store::decode_current_pointer_bytes_v3(
            &binding,
            &fs::read(store.current_pointer_path()).unwrap(),
        )
        .unwrap();
        let coordinate = &decoded_pointer.current.coordinate;
        let DecodedCurrentBaseDescriptorV3::Retirement(descriptor) =
            Store::decode_current_base_descriptor_v3(&binding, coordinate, &b_bytes).unwrap()
        else {
            panic!("installed B must decode as retirement")
        };
        let mut original_line = canonical_value(&original).unwrap();
        original_line.push(b'\n');
        let c = Store::decode_current_anchor_from_content_v3(
            &binding,
            descriptor.transition.source(),
            &descriptor.source_range,
            &descriptor.source_event,
            &original_line,
        )
        .unwrap();
        let e = Store::decode_current_anchor_from_bytes_v3(
            &binding,
            &coordinate.cut,
            &coordinate.anchor_range,
            &line,
        )
        .unwrap();
        Store::check_current_retirement_binding_v1(
            &binding,
            &descriptor,
            &c,
            std::slice::from_ref(&next_owner),
            &e,
        )
        .unwrap();
        assert!(
            Store::check_current_retirement_binding_v1(&binding, &descriptor, &c, &[owner()], &e,)
                .is_err()
        );
        let historical = Store::decode_current_retirement_base_from_event_v1(
            &binding,
            prepared.transition(),
            &e,
            &b_bytes,
        )
        .unwrap();
        assert_eq!(historical.coordinate.coordinate, *coordinate);
        assert_eq!(historical.source_event, descriptor.source_event);
        Store::check_current_retirement_history_binding_v1(&binding, &historical, None).unwrap();
        let head_bytes =
            fs::read(store.root.authority_path().join("segments-v1/head.json")).unwrap();
        assert_eq!(
            Store::decode_current_segment_head_from_bytes_v1(&binding, &head_bytes).unwrap(),
            installed.segment_source.head,
        );
        let mut segment = CurrentSegmentPrefixDecodeV1::new(
            &binding,
            &installed.segment_source.head.active,
            None,
            &line,
        )
        .unwrap();
        let (actual_range, actual_e) = segment.next_event().unwrap().unwrap();
        assert_eq!(actual_range, coordinate.anchor_range);
        assert_eq!(actual_e.event(), &event);
        assert!(segment.next_event().unwrap().is_none());
        assert_eq!(segment.finish().unwrap().through, coordinate.cut);
        let seal_bytes = fs::read(
            store
                .root
                .as_path()
                .join(segments::seal_relative(source.head.range.ordinal)),
        )
        .unwrap();
        let seal = Store::decode_current_segment_seal_from_bytes_v1(
            &binding,
            source.head.range.ordinal,
            &seal_bytes,
        )
        .unwrap();
        let mut original_segment = CurrentSegmentPrefixDecodeV1::new(
            &binding,
            &seal.prefix.start,
            Some(&seal),
            &original_line,
        )
        .unwrap();
        assert_eq!(
            original_segment.next_event().unwrap().unwrap().1.event(),
            &original
        );
        assert_eq!(original_segment.finish().unwrap(), seal.prefix);
        assert!(
            CurrentSegmentPrefixDecodeV1::new(&binding, &seal.prefix.start, Some(&seal), &[],)
                .is_err()
        );
        let (_, supplied_payload) = e.resolve_body(body.as_bytes()).unwrap();
        Store::check_current_retirement_owner_references_v1(
            std::slice::from_ref(&next_owner),
            &supplied_payload,
        )
        .unwrap();
        assert_eq!(
            supplied_payload,
            store
                .validate_current_retirement_event_v1(
                    &prepared,
                    &event,
                    &coordinate.anchor_range,
                    &coordinate.cut,
                )
                .unwrap(),
        );
        let mut wrong_references = supplied_payload;
        wrong_references.deltas.clear();
        assert!(
            Store::check_current_retirement_owner_references_v1(
                std::slice::from_ref(&next_owner),
                &wrong_references,
            )
            .is_err()
        );

        // A self-consistent, same-length replacement of the retained E row
        // cannot disagree with the independently copied E anchor, including
        // when recovery is inspecting a partial first suffix.
        let mut alternate_payload = payload.clone();
        alternate_payload.request_fingerprint = sha256(b"alternate committed request");
        let alternate_draft = EventDraft {
            payload: alternate_payload.to_payload().unwrap(),
            ..draft(&store, 2, 0)
        };
        let (mut alternate_wire, alternate_body, _) =
            Store::prepare_current_wire_draft_v1(&alternate_draft, &alternate_payload).unwrap();
        let alternate_body_ref = ContentRefV1::new(
            sha256(alternate_body.as_bytes()),
            alternate_body.as_bytes().len() as u64,
        )
        .unwrap();
        store
            .publish_content_v1(&lease, &alternate_body_ref, &mut alternate_body.as_bytes())
            .unwrap();
        alternate_wire.payload = CurrentEventEnvelopeV1::new_retirement(
            &alternate_payload,
            alternate_body_ref,
            prepared.transition().clone(),
        )
        .unwrap()
        .to_payload()
        .unwrap();
        let (_, alternate_line) = encode_event(
            alternate_wire.clone(),
            alternate_wire.draft_digest().unwrap(),
            2,
            Some(original.event_digest.clone()),
        )
        .unwrap();
        let active_path = active_segment_path(&store);
        let actual_line = fs::read(&active_path).unwrap();
        assert_eq!(alternate_line.len(), actual_line.len());
        for suffix in [b"".as_slice(), b"{\"partial\":".as_slice()] {
            let mut replacement = alternate_line.clone();
            replacement.extend_from_slice(suffix);
            fs::write(&active_path, replacement).unwrap();
            assert!(store.acquire_current_v2(source.profile()).is_err());
            assert!(store.inspect_current_recovery_v2(source.profile()).is_err());
        }
        fs::write(&active_path, actual_line).unwrap();

        // Remove originals only in this disposable physical fixture. The
        // installed cut remains E and cold reads use B and its copied anchors.
        fs::remove_file(segment_path(&store, source.head.range.ordinal)).unwrap();
        fs::remove_file(
            store
                .root
                .as_path()
                .join(&source.pointer.as_ref().unwrap().current.path),
        )
        .unwrap();
        let cold = store
            .read_current_retirement_base_v1(source.profile(), prepared.transition())
            .unwrap();
        assert_eq!(cold.source_event(), &original);
        assert_eq!(cold.owner_states(), &[next_owner.clone()]);
        let reopened = store.acquire_current_v2(source.profile()).unwrap();
        assert_eq!(reopened.cut(), installed.cut());
        assert_eq!(reopened.owner_states(), &[next_owner.clone()]);
        assert!(reopened.tail.is_empty());
        assert_eq!(
            store
                .lookup_current_operation_v2(&reopened, &payload.operation_address)
                .unwrap()
                .unwrap()
                .event(),
            &event
        );
        let mut next = draft(&store, 3, 0);
        let mut next_payload = CurrentEventPayload::from_payload(&next.payload).unwrap();
        next_payload.before_roots = BeforeRoots::Initialized(reopened.roots.clone());
        next_payload.after_roots = reopened.roots.clone();
        next.payload = next_payload.to_payload().unwrap();
        let next_event = store
            .append_current_v2(&mut lease, &reopened, next, None)
            .unwrap();
        assert_eq!(next_event.event().sequence, 3);
        next_event.into_parts().2.unwrap();
        let after = store.acquire_current_v2(source.profile()).unwrap();
        assert_eq!(after.cut.last_sequence, 3);
        assert_eq!(after.base_event(), Some(&event));
        assert_eq!(after.tail.len(), 1);
        let anchor_path = store
            .retirement_anchor_path_v1(&installed.base.as_ref().unwrap().coordinate)
            .unwrap();
        let anchor_original = fs::read(&anchor_path).unwrap();
        fs::write(&anchor_path, b"broken E publication").unwrap();
        assert!(store.acquire_current_v2(source.profile()).is_err());
        assert!(store.acquire_previous_current_v2(source.profile()).is_err());
        fs::write(&anchor_path, anchor_original).unwrap();
        let descriptor: RetirementBaseV1 = decode_document(&b_bytes).unwrap();
        let source_ref = ContentRefV1::from_value(descriptor.source_event).unwrap();
        fs::remove_file(store.content_chunk_path_v1(&source_ref, 0).unwrap()).unwrap();
        assert!(
            store
                .read_current_retirement_base_v1(source.profile(), prepared.transition())
                .is_err()
        );
        assert!(store.check_current_retirement_base_v1(&cold).is_err());
    }

    #[test]
    fn supplied_content_codecs_match_live_and_reject_an_unfinished_dependency_chain() {
        fn content(store: &Store, reference: &ContentRefV1) -> Vec<u8> {
            let mut reader = store.read_content_v1(reference).unwrap();
            let mut bytes = Vec::new();
            while let Some(chunk) = reader.next_chunk().unwrap() {
                bytes.extend_from_slice(chunk.unverified_bytes());
            }
            reader.finish().unwrap();
            bytes
        }

        let (_root, store, mut lease) = fixture();
        append(&store, &mut lease, draft(&store, 1, 0));
        materialize(&store, &lease);
        let acquired = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        let binding = store.current_wire_binding_v1(acquired.profile()).unwrap();
        let pointer = Store::decode_current_pointer_bytes_v3(
            &binding,
            &fs::read(store.current_pointer_path()).unwrap(),
        )
        .unwrap();
        let coordinate = &pointer.current.coordinate;
        let base_bytes = fs::read(store.root.as_path().join(coordinate.path.as_str())).unwrap();
        let DecodedCurrentBaseDescriptorV3::Ordinary(base) =
            Store::decode_current_base_descriptor_v3(&binding, coordinate, &base_bytes).unwrap()
        else {
            panic!("fixture must have an ordinary base")
        };
        let live = store
            .inspect_current_git_base_closure_v3(&acquired, coordinate, &base_bytes)
            .unwrap();
        let owner_bytes = content(&store, &base.owner_references[0]);
        let state = Store::decode_current_owner_content_v3(
            &binding,
            CurrentOwner::Bootstrap,
            &base.owner_references[0],
            &owner_bytes,
        )
        .unwrap();
        assert_eq!(live.owners(), std::slice::from_ref(&state));
        let mut damaged = owner_bytes.clone();
        damaged.push(b' ');
        assert!(
            Store::decode_current_owner_content_v3(
                &binding,
                CurrentOwner::Bootstrap,
                &base.owner_references[0],
                &damaged,
            )
            .is_err()
        );
        assert!(
            Store::decode_current_owner_content_v3(
                &binding,
                CurrentOwner::Planning,
                &base.owner_references[0],
                &owner_bytes,
            )
            .is_err()
        );

        let original = content(&store, &base.anchor_event);
        let anchor = Store::decode_current_anchor_from_content_v3(
            &binding,
            &coordinate.cut,
            &coordinate.anchor_range,
            &base.anchor_event,
            &original,
        )
        .unwrap();
        Store::check_current_ordinary_base_binding_v3(
            &binding,
            std::slice::from_ref(&state),
            &anchor,
        )
        .unwrap();
        let raw = Store::decode_current_anchor_from_bytes_v3(
            &binding,
            &coordinate.cut,
            &coordinate.anchor_range,
            &original,
        )
        .unwrap();
        assert_eq!(anchor.event(), raw.event());
        assert_eq!(anchor.envelope(), raw.envelope());
        let body = content(&store, anchor.body_reference());
        let (event, payload) = anchor.resolve_body(&body).unwrap();
        assert_eq!(Some(&event), acquired.base_event());
        assert_eq!(Some(&payload), acquired.base_payload());
        assert!(
            Store::decode_current_anchor_from_bytes_v3(
                &binding,
                &coordinate.cut,
                &coordinate.anchor_range,
                &original[..original.len() - 1],
            )
            .is_err()
        );

        let mut cursor = CurrentDependencyPagesDecodeV3::new(&base.dependencies).unwrap();
        let mut dependencies = Vec::new();
        while let Some(reference) = cursor.next_reference().cloned() {
            dependencies.extend(cursor.decode_next(&content(&store, &reference)).unwrap());
        }
        cursor.finish().unwrap();
        assert_eq!(dependencies, live.dependencies());
        for reference in &dependencies {
            let bytes = fs::read(store.root.as_path().join(&reference.path)).unwrap();
            assert_eq!(
                Store::decode_current_artifact_bytes_v3(&binding, reference, &bytes).unwrap(),
                store.read_artifact(reference).unwrap(),
            );
        }
        let relative = Store::content_chunk_relative_path_v1(&base.anchor_event, 0).unwrap();
        assert_eq!(
            store.root.as_path().join(relative.as_str()),
            store.content_chunk_path_v1(&base.anchor_event, 0).unwrap(),
        );
        assert!(
            Store::content_chunk_relative_path_v1(
                &base.anchor_event,
                base.anchor_event.chunk_count(),
            )
            .is_err()
        );

        // Two small real published pages exercise the same live parser without
        // requiring a large owner snapshot merely to cross a page boundary.
        let latter = survey_artifact(&store).reference().unwrap();
        let last_bytes = canonical_value(&DependencyPageV3 {
            entries: vec![serde_json::to_value(&latter).unwrap()],
            next: None,
        })
        .unwrap();
        let last = store
            .publish_current_base_content_v3(&lease, &last_bytes, &mut Vec::new())
            .unwrap();
        let first_bytes = canonical_value(&DependencyPageV3 {
            entries: vec![serde_json::to_value(&store.project.reference).unwrap()],
            next: Some(serde_json::to_value(&last).unwrap()),
        })
        .unwrap();
        let first = store
            .publish_current_base_content_v3(&lease, &first_bytes, &mut Vec::new())
            .unwrap();
        let root = DependencyPagesV3 {
            count: 2,
            first: Some(serde_json::to_value(&first).unwrap()),
        };
        let head = Store::decode_current_dependency_head_v3(&root).unwrap();
        let mut incomplete = CurrentDependencyPagesDecodeV3::new(&head).unwrap();
        assert!(incomplete.finish().is_err());
        let mut pure = incomplete.decode_next(&first_bytes).unwrap();
        assert_eq!(incomplete.next_reference(), Some(&last));
        assert!(incomplete.finish().is_err());
        assert!(incomplete.decode_next(b"").is_err());
        assert_eq!(incomplete.next_reference(), Some(&last));
        pure.extend(incomplete.decode_next(&last_bytes).unwrap());
        incomplete.finish().unwrap();
        assert_eq!(
            pure,
            store
                .decode_current_dependencies_v3(root, &mut BTreeMap::new(), &mut BTreeSet::new(),)
                .unwrap(),
        );
        store
            .check_current_git_base_closure_v3(&acquired, &live)
            .unwrap();
    }

    #[test]
    fn supplied_current_descriptors_decode_without_store_and_reject_wrong_bindings() {
        // No Store or content files exist. Successful decoding deliberately
        // means descriptor structure only, not that these refs or E are real.
        let generation =
            GenerationId::new(sha256(b"supplied descriptor fixture").as_str()).unwrap();
        let project = ProjectId::new("SUPPLIED").unwrap();
        let profile = CurrentProfile::bootstrap();
        let binding =
            CurrentWireBindingV1::new(generation.clone(), project.clone(), profile.clone())
                .unwrap();
        let content = ContentRefV1::new(sha256(b"unresolved content"), 10).unwrap();
        let content_value = serde_json::to_value(&content).unwrap();
        let source = Anchor {
            sequence: 1,
            event_digest: Some(sha256(b"C").as_str().into()),
            byte_offset: 0,
            byte_boundary: 10,
            range: locator::Range {
                ordinal: 0,
                byte_offset: 0,
                byte_boundary: 10,
            },
        };
        let decision = Anchor {
            sequence: 2,
            event_digest: Some(sha256(b"E").as_str().into()),
            byte_offset: 10,
            byte_boundary: 23,
            range: locator::Range {
                ordinal: 1,
                byte_offset: 0,
                byte_boundary: 13,
            },
        };
        let ordinary = Base {
            schema_version: 3,
            protocol: NG_PROTOCOL.into(),
            generation_id: generation.as_str().into(),
            project_id: project.as_str().into(),
            profile: serde_json::to_value(&profile).unwrap(),
            anchor: source.clone(),
            resume_at: locator::Position {
                ordinal: 0,
                byte_boundary: 10,
            },
            owners: vec![content_value.clone()],
            anchor_event: content_value.clone(),
            dependencies: DependencyPagesV3 {
                count: 0,
                first: None,
            },
            retirement: None,
        };
        let retired = RetirementBaseV1 {
            schema_version: 3,
            protocol: NG_PROTOCOL.into(),
            generation_id: generation.as_str().into(),
            project_id: project.as_str().into(),
            profile: serde_json::to_value(&profile).unwrap(),
            source: source.clone(),
            source_event: content_value.clone(),
            owners: vec![content_value.clone()],
            dependencies: DependencyPagesV3 {
                count: 0,
                first: None,
            },
            plan: content_value.clone(),
            retention: Some(RetirementRetentionV1 {
                catalog: content_value,
                history: RetirementHistoryBoundaryWireV1 {
                    predecessor: Anchor::empty(),
                    original_event: None,
                    first_retained_ordinal: 0,
                },
            }),
        };
        let ordinary_bytes = encode_document(&ordinary).unwrap();
        let retirement_bytes = encode_document(&retired).unwrap();
        let ordinary_digest = sha256(&ordinary_bytes);
        let retirement_digest = sha256(&retirement_bytes);
        let ordinary_wire = BaseCoordinate {
            path: format!(
                ".keelume/{CURRENT}/base-1-{}.json",
                &ordinary_digest.as_str()[7..]
            ),
            digest: ordinary_digest.as_str().into(),
            anchor: source.clone(),
            resume_at: ordinary.resume_at.clone(),
        };
        let retirement_wire = BaseCoordinate {
            path: format!(
                ".keelume/{CURRENT}/retirement-1-{}.json",
                &retirement_digest.as_str()[7..],
            ),
            digest: retirement_digest.as_str().into(),
            anchor: decision.clone(),
            resume_at: locator::Position {
                ordinal: 1,
                byte_boundary: 13,
            },
        };
        let pointer = Pointer {
            schema_version: 3,
            protocol: NG_PROTOCOL.into(),
            generation_id: generation.as_str().into(),
            project_id: project.as_str().into(),
            profile: serde_json::to_value(&profile).unwrap(),
            current: retirement_wire,
            previous: Some(ordinary_wire),
        };
        let pointer_bytes = encode_document(&pointer).unwrap();
        let decoded = Store::decode_current_pointer_bytes_v3(&binding, &pointer_bytes).unwrap();
        assert_eq!(decoded.raw_digest, sha256(&pointer_bytes));
        assert_eq!(decoded.current.kind, CurrentBaseKindV3::Retirement);
        assert_eq!(decoded.current.coordinate.cut, decision.logical().unwrap());
        assert_eq!(
            decoded
                .current
                .retirement_anchor_path
                .as_ref()
                .unwrap()
                .as_str(),
            format!(
                ".keelume/{CURRENT}/retirement-anchor-2-{}.jsonl",
                &sha256(b"E").as_str()[7..]
            ),
        );
        let previous = decoded.previous.as_ref().unwrap();
        assert_eq!(previous.kind, CurrentBaseKindV3::Ordinary);
        assert!(previous.retirement_anchor_path.is_none());
        let ordinary_coordinate = &previous.coordinate;
        let retirement_coordinate = &decoded.current.coordinate;
        let DecodedCurrentBaseDescriptorV3::Ordinary(base) =
            Store::decode_current_base_descriptor_v3(
                &binding,
                ordinary_coordinate,
                &ordinary_bytes,
            )
            .unwrap()
        else {
            panic!("ordinary descriptor changed kind")
        };
        assert_eq!(base.anchor_event, content);
        assert_eq!(base.owner_references, vec![content.clone()]);
        assert_eq!(base.dependencies.count, 0);
        assert!(base.dependencies.first.is_none());
        assert!(base.retirement.is_none());
        let DecodedCurrentBaseDescriptorV3::Retirement(base) =
            Store::decode_current_base_descriptor_v3(
                &binding,
                retirement_coordinate,
                &retirement_bytes,
            )
            .unwrap()
        else {
            panic!("retirement descriptor changed kind")
        };
        assert_eq!(base.transition.source(), &source.logical().unwrap());
        assert_eq!(base.transition.base_digest(), &retirement_digest);
        assert_eq!(base.source_range, source.range.physical());
        assert_eq!(base.source_event, content);
        assert_eq!(base.plan, content);
        let retention = base.retention.unwrap();
        assert_eq!(retention.catalog, content);
        assert_eq!(retention.predecessor_cut.sequence, 0);
        assert!(retention.predecessor_original.is_none());

        let mut wrong_coordinate = ordinary_coordinate.clone();
        wrong_coordinate.cut.event_digest = Some(sha256(b"another anchor"));
        assert!(
            Store::decode_current_base_descriptor_v3(&binding, &wrong_coordinate, &ordinary_bytes,)
                .is_err()
        );
        let mut wrong_decision = retirement_coordinate.clone();
        wrong_decision.cut.sequence = 3;
        wrong_decision.path = keelume_model::RepoRelativePath::new(format!(
            ".keelume/{CURRENT}/retirement-2-{}.json",
            &retirement_digest.as_str()[7..],
        ))
        .unwrap();
        assert!(
            Store::decode_current_base_descriptor_v3(&binding, &wrong_decision, &retirement_bytes,)
                .is_err()
        );
        let mut wrong_path = pointer.clone();
        wrong_path.current.path = ".keelume/current-v3/not-the-coordinate.json".into();
        assert!(
            Store::decode_current_pointer_bytes_v3(
                &binding,
                &encode_document(&wrong_path).unwrap(),
            )
            .is_err()
        );

        for other in [
            CurrentWireBindingV1::new(
                generation.clone(),
                project.clone(),
                CurrentProfile {
                    state_format: 3,
                    enabled_owners: vec![CurrentOwner::Planning],
                },
            )
            .unwrap(),
            CurrentWireBindingV1::new(
                GenerationId::new(sha256(b"other generation").as_str()).unwrap(),
                project.clone(),
                profile.clone(),
            )
            .unwrap(),
            CurrentWireBindingV1::new(
                generation.clone(),
                ProjectId::new("OTHER").unwrap(),
                profile.clone(),
            )
            .unwrap(),
        ] {
            assert!(Store::decode_current_pointer_bytes_v3(&other, &pointer_bytes).is_err());
            for (coordinate, bytes) in [
                (ordinary_coordinate, &ordinary_bytes),
                (retirement_coordinate, &retirement_bytes),
            ] {
                assert!(
                    Store::decode_current_base_descriptor_v3(&other, coordinate, bytes,).is_err()
                );
            }
        }
        let mut noncanonical_pointer = pointer_bytes;
        noncanonical_pointer.insert(0, b' ');
        assert!(Store::decode_current_pointer_bytes_v3(&binding, &noncanonical_pointer,).is_err());
        for (coordinate, bytes) in [
            (ordinary_coordinate, ordinary_bytes),
            (retirement_coordinate, retirement_bytes),
        ] {
            let mut noncanonical = bytes;
            noncanonical.insert(0, b' ');
            let mut addressed = coordinate.clone();
            let digest = sha256(&noncanonical);
            addressed.path = keelume_model::RepoRelativePath::new(
                coordinate
                    .path
                    .as_str()
                    .replace(&coordinate.raw_digest.as_str()[7..], &digest.as_str()[7..]),
            )
            .unwrap();
            addressed.raw_digest = digest;
            // Re-address the exact bytes so rejection tests canonical encoding,
            // rather than merely failing the descriptor's outer digest.
            assert!(
                Store::decode_current_base_descriptor_v3(&binding, &addressed, &noncanonical,)
                    .is_err()
            );
        }
    }

    #[test]
    fn current_v3_git_closure_shares_content_reads_and_rechecks_chunk_sources() {
        let (_root, mut store, mut lease) = fixture();
        append(&store, &mut lease, draft(&store, 1, 0));
        materialize(&store, &lease);
        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        let coordinate = store
            .current_git_coordinate_v2(&source, &source.pointer.as_ref().unwrap().current)
            .unwrap();
        let bytes = fs::read(store.root.as_path().join(coordinate.path.as_str())).unwrap();
        let control = instrument(&mut store);
        let closures = store
            .inspect_current_git_base_closures_v3(
                &source,
                &[
                    (&coordinate, bytes.as_slice()),
                    (&coordinate, bytes.as_slice()),
                ],
            )
            .unwrap();
        assert_eq!(closures.len(), 2);
        assert_eq!(closures[0].chunks(), closures[1].chunks());
        assert_eq!(closures[0].owners(), source.owner_states());
        assert_eq!(
            closures[0].dependencies(),
            std::slice::from_ref(&store.project.reference)
        );
        let reads = control.read_paths.lock().unwrap().clone();
        assert!(!closures[0].chunks().is_empty());
        for chunk in closures[0].chunks() {
            let path = store.root.as_path().join(chunk.path().as_str());
            assert_eq!(reads.iter().filter(|read| **read == path).count(), 1);
            let bytes = fs::read(path).unwrap();
            assert_eq!(sha256(&bytes), *chunk.raw_digest());
            assert_eq!(bytes.len() as u64, chunk.byte_length());
        }
        assert!(control.segment_ranges.lock().unwrap().is_empty());
        assert_eq!(control.effects.load(Ordering::SeqCst), 0);
        store
            .publish_current_base_content_v3(&lease, b"unrelated later content", &mut Vec::new())
            .unwrap();
        store
            .check_current_git_base_closure_v3(&source, &closures[0])
            .unwrap();
        let path = store
            .root
            .as_path()
            .join(closures[0].chunks()[0].path().as_str());
        let mut changed = fs::read(&path).unwrap();
        changed[0] ^= 1;
        fs::write(&path, changed).unwrap();
        assert!(
            store
                .check_current_git_base_closure_v3(&source, &closures[0])
                .is_err()
        );
        assert!(store.check_current_v2(&source).is_err());
    }

    #[test]
    fn git_file_batch_keeps_first_inode_and_rejects_replacement_at_finish() {
        let (_root, store, mut lease) = fixture();
        append(&store, &mut lease, draft(&store, 1, 0));
        materialize(&store, &lease);
        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        // This extra immutable content is not among Current's own source
        // guards. Only the Git batch can protect this original observation.
        let reference = store
            .publish_current_base_content_v3(&lease, b"batch-only", &mut Vec::new())
            .unwrap();
        let path = Store::content_chunk_relative_path_v1(&reference, 0).unwrap();
        let mut batch = store.begin_current_git_segment_batch_v1(&source).unwrap();
        let file = store
            .read_current_git_file_in_batch_v1(&source, &mut batch, &path)
            .unwrap();
        assert_eq!(file.bytes(), b"batch-only");
        store
            .finish_current_git_segment_batch_v1(&source, &batch)
            .unwrap();
        let full = store.root.as_path().join(path.as_str());
        let replacement = full.with_extension("replacement");
        fs::write(&replacement, file.bytes()).unwrap();
        fs::rename(&replacement, &full).unwrap();
        assert_ne!(store.current_stamp(&full).unwrap().inode, file.stamp.inode);
        store.check_current_v2(&source).unwrap();
        assert!(
            store
                .finish_current_git_segment_batch_v1(&source, &batch)
                .is_err()
        );
        assert!(
            store
                .read_current_git_file_in_batch_v1(&source, &mut batch, &path)
                .is_err()
        );
    }

    #[test]
    fn current_v3_publication_rechecks_new_content_before_pointer_effect() {
        let (_root, mut store, mut lease) = fixture();
        append(&store, &mut lease, draft(&store, 1, 0));
        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        let owner_bytes = canonical_value(&owner()).unwrap();
        let owner_ref = ContentRefV1::new(sha256(&owner_bytes), owner_bytes.len() as u64).unwrap();
        let path = store.content_chunk_path_v1(&owner_ref, 0).unwrap();
        let mut corrupt = owner_bytes;
        corrupt[0] ^= 1;
        let control = instrument(&mut store);
        *control.replace_before_pointer.lock().unwrap() = Some((path.clone(), corrupt.clone()));
        let result = store.rollover_current_v2(
            &lease,
            &source,
            &[owner()],
            std::slice::from_ref(&store.project.reference),
        );
        assert_eq!(result.unwrap_err().code, StoreErrorCode::ReadSourceChanged);
        assert!(!store.current_pointer_path().exists());
        assert_eq!(fs::read(path).unwrap(), corrupt);
        assert_eq!(
            store.acquire_current_v2(source.profile()).unwrap().cut(),
            source.cut()
        );
    }

    #[test]
    fn current_v3_control_rejects_old_schema_missing_refs_and_oversized_encoding() {
        let (_root, store, mut lease) = fixture();
        append(&store, &mut lease, draft(&store, 1, 0));
        materialize(&store, &lease);
        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        let mut pointer = source.pointer.clone().unwrap();
        pointer.schema_version = 2;
        assert!(
            store
                .decode_current_pointer_bytes(source.profile(), &encode_document(&pointer).unwrap())
                .is_err()
        );
        let coordinate = &source.pointer.as_ref().unwrap().current;
        let bytes = fs::read(store.root.as_path().join(&coordinate.path)).unwrap();
        let base: Base = decode_document(&bytes).unwrap();
        let mut body = serde_json::to_value(base).unwrap();
        body.as_object_mut().unwrap().remove("anchor_event");
        assert!(decode_document::<Base>(&encode_document(&body).unwrap()).is_err());
        let large =
            serde_json::json!({ "padding": "x".repeat(CANONICAL_CONTROL_MAX_BYTES as usize) });
        assert!(encode_current_control_v3(&large).is_err());
        assert!(
            store
                .decode_current_pointer_bytes(source.profile(), &encode_document(&large).unwrap())
                .is_err()
        );
        let mut old_path = coordinate.clone();
        old_path.path = old_path.path.replace("current-v3", "current-v2");
        assert!(store.current_base_path(&old_path).is_err());
    }

    #[test]
    fn rejected_base_falls_back_but_no_clobber_collision_does_not_claim_repair() {
        let (_root, store, mut lease) = fixture();
        append(&store, &mut lease, draft(&store, 1, 0));
        materialize(&store, &lease);
        append(&store, &mut lease, draft(&store, 2, BYTE_LIMIT as usize));
        materialize(&store, &lease);
        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        let pointer = source.pointer.as_ref().unwrap();
        let path = store.root.as_path().join(&pointer.current.path);
        let pointer_before = fs::read(store.current_pointer_path()).unwrap();
        fs::write(&path, b"damaged current base").unwrap();
        let recovered = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        assert!(recovered.used_previous_base());
        assert_eq!(recovered.cut(), source.cut());
        assert_eq!(recovered.roots(), source.roots());
        assert!(
            store
                .repair_current_base_v2(
                    &lease,
                    &recovered,
                    &[owner()],
                    std::slice::from_ref(&store.project.reference)
                )
                .is_err()
        );
        assert_eq!(fs::read(&path).unwrap(), b"damaged current base");
        assert_eq!(
            fs::read(store.current_pointer_path()).unwrap(),
            pointer_before
        );
        assert_eq!(
            store
                .lookup_current_operation_v2(
                    &recovered,
                    &CurrentEventPayload::from_payload(
                        &draft(&store, 2, BYTE_LIMIT as usize).payload
                    )
                    .unwrap()
                    .operation_address,
                )
                .unwrap()
                .map(|resolved| resolved.event().clone())
                .unwrap()
                .sequence,
            2
        );
    }

    #[test]
    fn current_checksum_valid_wrong_anchor_roots_fall_back_but_two_bad_bases_preserve_wip() {
        let (root, mut store, mut lease) = fixture();
        append(&store, &mut lease, draft(&store, 1, 0));
        materialize(&store, &lease);
        append(&store, &mut lease, draft(&store, 2, BYTE_LIMIT as usize));
        materialize(&store, &lease);
        let profile = CurrentProfile::bootstrap();
        let source = store.acquire_current_v2(&profile).unwrap();
        let mut pointer = source.pointer.clone().unwrap();
        let previous_path = root.path().join(&pointer.previous.as_ref().unwrap().path);
        let original_current_path = root.path().join(&pointer.current.path);
        let original_current = fs::read(&original_current_path).unwrap();
        let mut base: Base = decode_document(&original_current).unwrap();
        let mut wrong_owner = owner();
        wrong_owner.root = sha256(b"wrong anchor root");
        base.owners[0] = serde_json::to_value(
            store
                .publish_current_base_content_v3(
                    &lease,
                    &canonical_value(&wrong_owner).unwrap(),
                    &mut Vec::new(),
                )
                .unwrap(),
        )
        .unwrap();
        let wrong_bytes = encode_document(&base).unwrap();
        // Both canonical document checksum and pointer digest/path are valid.
        // Only the owner vector disagrees with the actual anchored event.
        let _: Base = decode_document(&wrong_bytes).unwrap();
        pointer.current.digest = sha256(&wrong_bytes).as_str().into();
        pointer.current.path = format!(
            ".keelume/current-v3/base-{}-{}.json",
            pointer.current.anchor.sequence,
            &pointer.current.digest[7..]
        );
        let wrong_path = root.path().join(&pointer.current.path);
        fs::write(&wrong_path, &wrong_bytes).unwrap();
        let error = store
            .decode_current_base_bytes(&pointer.current, &profile, &wrong_bytes)
            .err()
            .unwrap();
        assert_eq!(error.code, StoreErrorCode::RecoveryRequired);
        assert!(
            error
                .to_string()
                .contains("base owner vector differs from exact canonical anchor")
        );
        fs::write(
            store.current_pointer_path(),
            encode_document(&pointer).unwrap(),
        )
        .unwrap();
        let wip_path = root.path().join("work-in-progress.txt");
        fs::write(&wip_path, b"uncommitted user work").unwrap();
        let segments_before = segment_snapshot(&store);
        let pointer_bytes = fs::read(store.current_pointer_path()).unwrap();
        let control = instrument(&mut store);
        let recovered = store.acquire_current_v2(&profile).unwrap();
        assert!(recovered.used_previous_base());
        assert_eq!(recovered.cut(), source.cut());
        assert_eq!(recovered.roots(), source.roots());
        assert_eq!(recovered.base_event().unwrap().sequence, 1);
        assert_eq!(recovered.tail().len(), 1);
        assert_eq!(control.effects.load(Ordering::SeqCst), 0);

        fs::write(&previous_path, b"damaged necessary previous base").unwrap();
        for result in [
            store.acquire_current_v2(&profile),
            store.inspect_current_recovery_v2(&profile),
        ] {
            assert!(result.is_err());
        }
        assert_eq!(control.effects.load(Ordering::SeqCst), 0);
        assert_eq!(segment_snapshot(&store), segments_before);
        assert_eq!(
            fs::read(store.current_pointer_path()).unwrap(),
            pointer_bytes
        );
        assert_eq!(fs::read(&wrong_path).unwrap(), wrong_bytes);
        assert_eq!(fs::read(&original_current_path).unwrap(), original_current);
        assert_eq!(
            fs::read(&previous_path).unwrap(),
            b"damaged necessary previous base"
        );
        assert_eq!(fs::read(&wip_path).unwrap(), b"uncommitted user work");
    }

    #[test]
    fn current_project_dependency_drift_invalidates_retained_and_fresh_cuts_without_writes() {
        let (root, mut store, mut lease) = fixture();
        append(&store, &mut lease, draft(&store, 1, 0));
        materialize(&store, &lease);
        let profile = CurrentProfile::bootstrap();
        let source = store.acquire_current_v2(&profile).unwrap();
        let project_path = root.path().join(".keelume/project.md");
        let original = fs::read(&project_path).unwrap();
        let pointer = fs::read(store.current_pointer_path()).unwrap();
        let segments_before = segment_snapshot(&store);
        let mut drifted = original.clone();
        drifted.extend_from_slice(b"\nchanged current Project dependency");
        fs::write(&project_path, &drifted).unwrap();
        let control = instrument(&mut store);
        assert!(store.check_current_v2(&source).is_err());
        assert!(store.acquire_current_v2(&profile).is_err());
        assert!(store.inspect_current_recovery_v2(&profile).is_err());
        assert_eq!(control.effects.load(Ordering::SeqCst), 0);
        assert_eq!(fs::read(&project_path).unwrap(), drifted);
        assert_eq!(fs::read(store.current_pointer_path()).unwrap(), pointer);
        assert_eq!(segment_snapshot(&store), segments_before);
        fs::write(&project_path, original).unwrap();
        // Restoring bytes permits a fresh acquisition, not reuse of stale stamps.
        assert!(store.check_current_v2(&source).is_err());
        assert_eq!(
            store.acquire_current_v2(&profile).unwrap().cut(),
            source.cut()
        );
    }

    #[test]
    fn current_long_history_same_cut_reads_content_anchor_and_only_ledger_tail() {
        let (_root, mut store, mut lease) = fixture();
        append(&store, &mut lease, draft(&store, 1, 0));
        materialize(&store, &lease);
        // Physical common-provider history, not 4097 legal Bootstrap commands.
        seed_rows(&store, &lease, 2, 4097);
        materialize(&store, &lease);
        append(&store, &mut lease, draft(&store, 4098, 0));
        let profile = CurrentProfile::bootstrap();
        let source = store.acquire_current_v2(&profile).unwrap();
        let anchor = source.base.as_ref().unwrap().coordinate.anchor.clone();
        let resume = source.resume_position();
        assert_eq!(resume.ordinal, source.active_segment_ordinal());
        let expected_ranges = vec![(
            resume.ordinal,
            resume.byte_boundary,
            source.active_segment_byte_length() - resume.byte_boundary,
        )];
        assert!(anchor.range.byte_offset > 0);
        assert_eq!(source.tail().len(), 1);
        let directory = store.root.authority_path().join(CURRENT);
        let files_before: std::collections::BTreeMap<_, _> = fs::read_dir(&directory)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                let bytes = fs::read(&path).unwrap();
                (path, bytes)
            })
            .collect();
        let control = instrument(&mut store);
        for _ in 0..2 {
            control.segment_ranges.lock().unwrap().clear();
            let acquired = store.acquire_current_v2(&profile).unwrap();
            assert_eq!(acquired.cut(), source.cut());
            assert_eq!(acquired.checked_tail().count(), acquired.tail().len());
            for ((event, payload), original) in acquired.checked_tail().zip(acquired.tail()) {
                assert!(std::ptr::eq(event, original));
                assert_eq!(
                    payload,
                    &CurrentEventPayload::from_payload(
                        &draft(&store, original.sequence, 0).payload
                    )
                    .unwrap()
                );
            }
            assert!(!acquired.rollover_due());
            assert_eq!(*control.segment_ranges.lock().unwrap(), expected_ranges);
            assert!(
                !store
                    .rollover_current_v2(
                        &lease,
                        &acquired,
                        &[owner()],
                        std::slice::from_ref(&store.project.reference),
                    )
                    .unwrap()
            );
        }
        assert_eq!(control.segment_full_reads.load(Ordering::SeqCst), 0);
        assert_eq!(control.effects.load(Ordering::SeqCst), 0);
        let files_after: std::collections::BTreeMap<_, _> = fs::read_dir(&directory)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                let bytes = fs::read(&path).unwrap();
                (path, bytes)
            })
            .collect();
        assert_eq!(files_after, files_before);
        eprintln!(
            "current-v3 physical history={} tail={} segment_ranges_per_acquisition={:?} full_ledger_reads=0 writer_effects=0",
            source.cut().last_sequence,
            source.tail().len(),
            expected_ranges,
        );
    }

    #[test]
    fn current_missing_pointer_admits_one_large_genesis_not_arbitrary_history() {
        let (_root, store, mut lease) = fixture();
        let event = append(
            &store,
            &mut lease,
            draft(&store, 1, BYTE_LIMIT as usize + 1),
        );
        let single = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        assert!(single.base_event().is_none());
        assert_eq!(single.tail(), std::slice::from_ref(&event));
        // A second complete physical event cannot silently turn missing base into full replay.
        seed_rows(&store, &lease, 2, 2);
        let probe =
            crate::fsops::StoreIoProbe::start(&store.root.authority_path().join(".runtime"))
                .unwrap();
        assert!(
            store
                .acquire_current_v2(&CurrentProfile::bootstrap())
                .is_err()
        );
        assert!(probe.snapshot().completed_range_reads > 0);
        assert_eq!(probe.snapshot().current_acquisitions, 1);
    }

    #[test]
    fn current_locator_members_cover_real_append_and_rebuild() {
        use keelume_model::{OwnedDerivedCacheMemberV1 as M, RepoRelativePath};
        let (root, store, mut lease) = fixture();
        let canonical = fs::canonicalize(root.path()).unwrap();
        let event = append(&store, &mut lease, draft(&store, 1, 0));
        let directory = store.current_locator_directory();
        assert_eq!(
            fs::canonicalize(&directory).unwrap(),
            canonical.join(".keelume/.runtime/operations-v3")
        );
        // Independent literal layout oracle from each real published generation.
        // Rebuild may retain old generation pages; none become canonical authority.
        let mut expected =
            BTreeMap::from([("manifest.json".to_owned(), M::SegmentedOperationsManifest)]);
        let mut prior_generation = None;
        for rebuilt in [false, true] {
            if rebuilt {
                let source = store
                    .acquire_current_v2(&CurrentProfile::bootstrap())
                    .unwrap();
                store.rebuild_current_locator_v2(&lease, &source).unwrap();
            }
            let manifest = locator_manifest(&store);
            let generation = manifest["manifest"]["generation"].as_u64().unwrap();
            if let Some(prior) = prior_generation {
                assert!(generation > prior);
            }
            prior_generation = Some(generation);
            for (bucket, head) in manifest["manifest"]["buckets"]
                .as_array()
                .unwrap()
                .iter()
                .enumerate()
            {
                for ordinal in 0..head["page_count"].as_u64().unwrap() {
                    let bucket = u8::try_from(bucket).unwrap();
                    expected.insert(
                        format!("generation-{generation:020}/{bucket:02x}-{ordinal:020}.jsonl"),
                        M::SegmentedOperationsPage {
                            generation,
                            bucket,
                            ordinal,
                        },
                    );
                }
            }
            let mut produced = BTreeMap::new();
            for entry in fs::read_dir(&directory).unwrap() {
                let entry = entry.unwrap();
                let name = entry.file_name().into_string().unwrap();
                if entry.file_type().unwrap().is_dir() {
                    for page in fs::read_dir(entry.path()).unwrap() {
                        let page = page.unwrap();
                        assert!(page.file_type().unwrap().is_file());
                        let relative =
                            format!("{name}/{}", page.file_name().into_string().unwrap());
                        let path = RepoRelativePath::new(format!(
                            ".keelume/.runtime/operations-v3/{relative}"
                        ))
                        .unwrap();
                        assert!(produced.insert(relative, path).is_none());
                    }
                } else {
                    assert!(entry.file_type().unwrap().is_file());
                    let path =
                        RepoRelativePath::new(format!(".keelume/.runtime/operations-v3/{name}"))
                            .unwrap();
                    assert!(produced.insert(name, path).is_none());
                }
            }
            assert_eq!(
                produced.keys().collect::<Vec<_>>(),
                expected.keys().collect::<Vec<_>>()
            );
            let observed = store
                .owned_cache_observations(&canonical, &canonical, produced.values())
                .unwrap();
            assert_eq!(observed.len(), produced.len());
            assert!(
                observed
                    .values()
                    .any(|row| matches!(row.member, M::SegmentedOperationsPage { .. }))
            );
            for (name, path) in &produced {
                assert_eq!(observed[path].member, expected[name]);
                assert_eq!(
                    observed[path].member.canonical_relative_path(),
                    path.as_str()
                );
                assert_eq!(
                    observed[path].locator.as_str(),
                    canonical.join(path.as_str()).to_str().unwrap()
                );
            }
            let source = store
                .acquire_current_v2(&CurrentProfile::bootstrap())
                .unwrap();
            assert_eq!(
                store
                    .lookup_current_operation_v2(&source, &event_address(&event))
                    .unwrap()
                    .map(|resolved| resolved.event().clone()),
                Some(event.clone())
            );
        }
    }

    #[test]
    fn current_locator_lag_and_sparse_buckets_do_not_turn_commits_into_missing() {
        let (_root, store, mut lease) = fixture();
        let event = append(&store, &mut lease, draft(&store, 1, 0));
        materialize(&store, &lease);
        let directory = store.current_locator_directory();
        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        // Deliberately publish an older valid derived coverage head. The real canonical event stays put.
        locator::publish(
            &store,
            &locator::Manifest::empty(
                &store,
                &store.current_locator_binding(source.profile()).unwrap(),
                0,
            ),
        )
        .unwrap();
        assert_eq!(
            store
                .lookup_current_operation_v2(&source, &event_address(&event))
                .unwrap()
                .map(|resolved| resolved.event().clone()),
            Some(event.clone())
        );
        let unknown = fixture_address(&store, sha256(b"unknown operation"));
        assert_eq!(
            store
                .lookup_current_operation_v2(&source, &unknown)
                .unwrap()
                .map(|resolved| resolved.event().clone()),
            None
        );
        store.rebuild_current_locator_v2(&lease, &source).unwrap();
        let manifest: Value =
            serde_json::from_slice(&fs::read(directory.join("manifest.json")).unwrap()).unwrap();
        let key_digest = operation_key_digest(&event_address(&event));
        let bucket = usize::from_str_radix(&key_digest.as_str()[7..9], 16).unwrap();
        assert!(
            manifest["manifest"]["buckets"][bucket]["last_page_length"]
                .as_u64()
                .unwrap()
                > 0
        );
        let path = locator_page_path(&store, &manifest, bucket, 0);
        let original = fs::read(&path).unwrap();
        fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"unpublished suffix")
            .unwrap();
        assert_eq!(
            store
                .lookup_current_operation_v2(&source, &event_address(&event))
                .unwrap()
                .map(|resolved| resolved.event().clone()),
            Some(event.clone())
        );
        fs::write(&path, b"corrupt published prefix").unwrap();
        assert!(
            store
                .lookup_current_operation_v2(&source, &event_address(&event))
                .is_err()
        );
        fs::remove_file(&path).unwrap();
        assert!(
            store
                .lookup_current_operation_v2(&source, &event_address(&event))
                .is_err()
        );
        fs::write(&path, &original).unwrap();
        assert_eq!(
            store
                .lookup_current_operation_v2(&source, &event_address(&event))
                .unwrap()
                .map(|resolved| resolved.event().clone()),
            Some(event.clone())
        );

        // A missing bucket is valid only when the published head is genuinely empty.
        let (empty_operation, empty_bucket) = (0..10_000)
            .find_map(|nonce| {
                let operation = fixture_address(
                    &store,
                    sha256(format!("empty-bucket-operation-{nonce}").as_bytes()),
                );
                let digest = operation_key_digest(&operation);
                let bucket = usize::from_str_radix(&digest.as_str()[7..9], 16).unwrap();
                (manifest["manifest"]["buckets"][bucket]["page_count"].as_u64() == Some(0))
                    .then_some((operation, bucket))
            })
            .expect("fixture must expose an empty published bucket");
        let empty_path = locator_page_path(&store, &manifest, empty_bucket, 0);
        if empty_path.exists() {
            fs::remove_file(&empty_path).unwrap();
        }
        assert_eq!(
            store
                .lookup_current_operation_v2(&source, &empty_operation)
                .unwrap()
                .map(|resolved| resolved.event().clone()),
            None
        );

        // Same-length bytes cannot evade the published checksum.
        let mut damaged = original.clone();
        damaged[0] ^= 1;
        fs::write(&path, &damaged).unwrap();
        assert!(
            store
                .lookup_current_operation_v2(&source, &event_address(&event))
                .is_err()
        );
        fs::write(&path, &original).unwrap();

        // Publish duplicate exact operation rows with valid envelope checksums.
        let rows_start = original.iter().position(|byte| *byte == b'\n').unwrap() + 1;
        let mut duplicated = original.clone();
        duplicated.extend_from_slice(&original[rows_start..]);
        let manifest_path = directory.join("manifest.json");
        let manifest_before = fs::read(&manifest_path).unwrap();
        let mut duplicate_manifest = manifest.clone();
        duplicate_manifest["manifest"]["buckets"][bucket]["last_page_length"] =
            serde_json::json!(duplicated.len());
        duplicate_manifest["manifest"]["buckets"][bucket]["last_page_digest"] =
            serde_json::json!(sha256(&duplicated).as_str());
        for field in ["last_page_rows", "row_count"] {
            duplicate_manifest["manifest"]["buckets"][bucket][field] = serde_json::json!(
                2 * manifest["manifest"]["buckets"][bucket][field]
                    .as_u64()
                    .unwrap()
            );
        }
        duplicate_manifest["digest"] = serde_json::json!(
            sha256(&canonical_value(&duplicate_manifest["manifest"]).unwrap()).as_str()
        );
        fs::write(&path, duplicated).unwrap();
        fs::write(
            &manifest_path,
            canonical_value(&duplicate_manifest).unwrap(),
        )
        .unwrap();
        let duplicate = store
            .lookup_current_operation_v2(&source, &event_address(&event))
            .unwrap_err();
        assert_eq!(duplicate.code, StoreErrorCode::RecoveryRequired);
        assert_eq!(
            duplicate.detail,
            "operation has multiple canonical occurrences"
        );
        fs::write(&path, original).unwrap();
        fs::write(&manifest_path, manifest_before).unwrap();
        assert_eq!(
            store
                .lookup_current_operation_v2(&source, &event_address(&event))
                .unwrap()
                .map(|resolved| resolved.event().clone()),
            Some(event)
        );
    }

    #[test]
    fn current_operation_batch_shares_coverage_and_preserves_order_absence_and_guards() {
        let (_root, mut store, mut lease) = fixture();
        let first = append(&store, &mut lease, draft(&store, 1, 0));
        materialize(&store, &lease);
        let ledger = active_segment_path(&store);
        let directory = store.current_locator_directory();
        let manifest_path = directory.join("manifest.json");
        let first_coverage = fs::read(&manifest_path).unwrap();
        let covered_boundary = fs::metadata(&ledger).unwrap().len();
        let second = append(&store, &mut lease, draft(&store, 2, 0));
        // A real committed second event lies beyond this valid published head.
        fs::write(&manifest_path, &first_coverage).unwrap();
        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        let before_ledger = fs::read(&ledger).unwrap();
        let before_pointer = fs::read(store.current_pointer_path()).unwrap();
        let key = operation_key_digest(&event_address(&first));
        let bucket = usize::from_str_radix(&key.as_str()[7..9], 16).unwrap();
        // Only the first event is covered. Pick a genuinely empty different
        // bucket so a later corruption cannot also corrupt the absent query.
        let absent = (0..10_000)
            .find_map(|nonce| {
                let operation =
                    fixture_address(&store, sha256(format!("batch-absent-{nonce}").as_bytes()));
                let key = operation_key_digest(&operation);
                let candidate = usize::from_str_radix(&key.as_str()[7..9], 16).unwrap();
                (candidate != bucket).then_some(operation)
            })
            .unwrap();
        assert_ne!(absent, event_address(&second));
        let control = instrument(&mut store);
        let operations = vec![
            event_address(&second),
            absent.clone(),
            event_address(&first),
            event_address(&second),
        ];
        let events = store
            .lookup_current_operations_v2(&source, &operations)
            .unwrap()
            .into_iter()
            .map(|slot| slot.map(|event| event.map(|resolved| resolved.event().clone())))
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(
            events,
            vec![
                Some(second.clone()),
                None,
                Some(first.clone()),
                Some(second.clone())
            ]
        );
        assert_eq!(
            control
                .read_paths
                .lock()
                .unwrap()
                .iter()
                .filter(|path| path.as_path() == manifest_path.as_path())
                .count(),
            1,
            "the batch reads one published coverage manifest"
        );
        assert_eq!(
            control
                .segment_ranges
                .lock()
                .unwrap()
                .iter()
                .filter(|(ordinal, offset, length)| {
                    *ordinal == source.active_segment_ordinal()
                        && *offset == covered_boundary
                        && *length == source.active_segment_byte_length() - covered_boundary
                })
                .count(),
            1,
            "the batch reads the same-cut coverage suffix once"
        );
        for (operation, expected) in operations.iter().zip(&events) {
            assert_eq!(
                store
                    .lookup_current_operation_v2(&source, operation)
                    .unwrap()
                    .map(|resolved| resolved.event().clone())
                    .as_ref(),
                expected.as_ref()
            );
        }
        assert!(
            store
                .lookup_current_operations_v2(&source, &[])
                .unwrap()
                .is_empty()
        );
        assert_eq!(control.effects.load(Ordering::SeqCst), 0);
        assert_eq!(control.segment_full_reads.load(Ordering::SeqCst), 0);
        assert_eq!(fs::read(&ledger).unwrap(), before_ledger);
        assert_eq!(
            fs::read(store.current_pointer_path()).unwrap(),
            before_pointer
        );
        assert_eq!(fs::read(&manifest_path).unwrap(), first_coverage);

        // A later per-operation error must not replace an earlier absence.
        // Conversely, callers that encounter the error first must retain it.
        let bucket_path = locator_page_path(&store, &locator_manifest(&store), bucket, 0);
        let bucket_before = fs::read(&bucket_path).unwrap();
        fs::write(&bucket_path, b"corrupt published operation bucket").unwrap();
        let mixed = [absent.clone(), event_address(&first), absent.clone()];
        let mut outcomes = store
            .lookup_current_operations_v2(&source, &mixed)
            .unwrap()
            .into_iter();
        assert!(matches!(outcomes.next().unwrap(), Ok(None)));
        let later_error = outcomes.next().unwrap().unwrap_err();
        assert_eq!(later_error.code, StoreErrorCode::RecoveryRequired);
        assert!(matches!(outcomes.next().unwrap(), Ok(None)));
        assert!(outcomes.next().is_none());
        let mut reversed = store
            .lookup_current_operations_v2(&source, &[event_address(&first), absent.clone()])
            .unwrap()
            .into_iter();
        let first_error = reversed.next().unwrap().unwrap_err();
        assert_eq!(first_error.code, later_error.code);
        assert_eq!(first_error.detail, later_error.detail);
        assert!(matches!(reversed.next().unwrap(), Ok(None)));
        let single_error = store
            .lookup_current_operation_v2(&source, &event_address(&first))
            .unwrap_err();
        assert_eq!(single_error.code, first_error.code);
        assert_eq!(single_error.detail, first_error.detail);

        // The reader receives the original manifest bytes while its file
        // changes underneath it. Even with a retained per-operation error,
        // the outer guard must reject the entire batch.
        let mut changed_manifest = first_coverage.clone();
        changed_manifest.push(b'\n');
        *control.replace_after_read.lock().unwrap() =
            Some((manifest_path.clone(), changed_manifest.clone()));
        assert_eq!(
            store
                .lookup_current_operations_v2(&source, &mixed)
                .unwrap_err()
                .code,
            StoreErrorCode::ReadSourceChanged
        );
        assert_eq!(fs::read(&manifest_path).unwrap(), changed_manifest);
        fs::write(&manifest_path, &first_coverage).unwrap();

        let mut changed_ledger = before_ledger.clone();
        changed_ledger.extend_from_slice(b"external partial suffix");
        *control.replace_after_read.lock().unwrap() =
            Some((ledger.clone(), changed_ledger.clone()));
        assert_eq!(
            store
                .lookup_current_operations_v2(&source, &mixed)
                .unwrap_err()
                .code,
            StoreErrorCode::ReadSourceChanged
        );
        fs::write(&bucket_path, bucket_before).unwrap();
        let partial = store
            .inspect_current_recovery_v2(&CurrentProfile::bootstrap())
            .unwrap();
        assert!(partial.partial_tail().is_some());
        assert_eq!(
            store
                .lookup_current_operations_v2(&partial, &operations)
                .unwrap_err()
                .code,
            StoreErrorCode::RecoveryRequired
        );
        assert_eq!(control.effects.load(Ordering::SeqCst), 0);
        assert_eq!(fs::read(&ledger).unwrap(), changed_ledger);
        assert_eq!(
            fs::read(store.current_pointer_path()).unwrap(),
            before_pointer
        );
    }

    #[test]
    fn current_operation_batch_rejects_index_tail_and_repeated_tail_occurrences() {
        for repeated_tail in [false, true] {
            let (_root, mut store, mut lease) = fixture();
            let first = append(&store, &mut lease, draft(&store, 1, 0));
            materialize(&store, &lease);
            let operation = if repeated_tail {
                CurrentEventPayload::from_payload(&draft(&store, 2, 0).payload)
                    .unwrap()
                    .operation_address
            } else {
                event_address(&first)
            };
            let last = if repeated_tail { 3 } else { 2 };
            let mut previous = Some(first.event_digest.clone());
            let mut suffix = Vec::new();
            for sequence in 2..=last {
                let mut value = draft(&store, sequence, 0);
                value.operation_id = operation.operation().operation_id.clone();
                let mut payload = CurrentEventPayload::from_payload(&value.payload).unwrap();
                payload.operation_address = operation.clone();
                value.payload = payload.to_payload().unwrap();
                let (wire, body, envelope) =
                    Store::prepare_current_wire_draft_v1(&value, &payload).unwrap();
                store
                    .publish_content_v1(&lease, &envelope.body, &mut body.as_bytes())
                    .unwrap();
                let digest = wire.draft_digest().unwrap();
                let (event, bytes) = encode_event(wire, digest, sequence, previous).unwrap();
                previous = Some(event.event_digest);
                suffix.extend(bytes);
            }
            // These typed physical rows are deliberate corruption witnesses,
            // not additional legal Bootstrap operations.
            let ledger = active_segment_path(&store);
            let mut file = fs::OpenOptions::new().append(true).open(&ledger).unwrap();
            file.write_all(&suffix).unwrap();
            file.sync_all().unwrap();
            let source = store
                .acquire_current_v2(&CurrentProfile::bootstrap())
                .unwrap();
            let before = fs::read(&ledger).unwrap();
            let control = instrument(&mut store);
            let mut outcomes = store
                .lookup_current_operations_v2(
                    &source,
                    &[
                        fixture_address(&store, sha256(b"unrelated absent batch operation")),
                        operation,
                    ],
                )
                .unwrap()
                .into_iter();
            assert!(matches!(outcomes.next().unwrap(), Ok(None)));
            let error = outcomes.next().unwrap().unwrap_err();
            assert_eq!(error.code, StoreErrorCode::RecoveryRequired);
            assert_eq!(error.detail, "operation has multiple canonical occurrences");
            assert_eq!(control.effects.load(Ordering::SeqCst), 0);
            assert_eq!(fs::read(&ledger).unwrap(), before);
        }
    }

    use crate::fsops::{FileOps, IoScope, NoClobber};
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    #[derive(Default)]
    struct CurrentFaultState {
        target: Mutex<Option<FaultPoint>>,
        hit: AtomicBool,
        fail_sync: AtomicBool,
        short_range: AtomicUsize,
        range_reads: AtomicUsize,
        segment_full_reads: AtomicUsize,
        segment_ranges: Mutex<Vec<(u64, u64, u64)>>,
        read_paths: Mutex<Vec<PathBuf>>,
        fail_read: Mutex<Option<PathBuf>>,
        fail_read_after_append: Mutex<Option<PathBuf>>,
        fail_replace: Mutex<Option<PathBuf>>,
        fail_no_clobber: Mutex<Option<PathBuf>>,
        effects: AtomicUsize,
        after_artifact_publication: Mutex<Option<PathBuf>>,
        replace_after_artifact_publication: Mutex<Option<(PathBuf, Vec<u8>)>>,
        replace_after_read: Mutex<Option<(PathBuf, Vec<u8>)>>,
        replace_before_pointer: Mutex<Option<(PathBuf, Vec<u8>)>>,
        exchange_before_base: Mutex<Option<PathBuf>>,
        exchange_before_cleanup: Mutex<Option<(PathBuf, bool)>>,
        namespace_after_cleanup_unlink: Mutex<Option<(PathBuf, bool)>>,
        recreate_after_cleanup_sync: Mutex<Option<(PathBuf, Vec<u8>)>>,
        recreate_later_in_cleanup: Mutex<Option<(PathBuf, Vec<u8>)>>,
    }
    struct CurrentFaultOps {
        inner: StdFileOps,
        state: Arc<CurrentFaultState>,
    }
    impl CurrentFaultOps {
        fn replace_read_source(&self, path: &Path) -> Result<(), StoreError> {
            let replacement = {
                let mut pending = self.state.replace_after_read.lock().unwrap();
                if pending.as_ref().is_some_and(|(target, _)| target == path) {
                    pending.take()
                } else {
                    None
                }
            };
            if let Some((target, bytes)) = replacement {
                // An injected external change, not an effect of the read API.
                fs::write(&target, bytes).map_err(|error| StoreError::io(target, error))?;
            }
            Ok(())
        }
    }
    impl FileOps for CurrentFaultOps {
        fn fault(&self, point: FaultPoint) -> Result<(), StoreError> {
            if point == FaultPoint::BeforeEventAppend {
                self.state.effects.fetch_add(1, Ordering::SeqCst);
            }
            if point == FaultPoint::AfterEventSync
                && let Some(path) = self.state.fail_read_after_append.lock().unwrap().take()
            {
                *self.state.fail_read.lock().unwrap() = Some(path);
            }
            if point == FaultPoint::BeforeCurrentPointerPublish
                && let Some((path, bytes)) =
                    self.state.replace_before_pointer.lock().unwrap().take()
            {
                fs::write(&path, bytes).map_err(|error| StoreError::io(path, error))?;
            }
            if point == FaultPoint::BeforeCurrentBasePublish
                && let Some(path) = self.state.exchange_before_base.lock().unwrap().take()
            {
                let bytes = fs::read(&path).map_err(|error| StoreError::io(&path, error))?;
                let replacement = path.with_extension("replacement");
                fs::write(&replacement, bytes)
                    .map_err(|error| StoreError::io(&replacement, error))?;
                fs::rename(&replacement, &path).map_err(|error| StoreError::io(&path, error))?;
            }
            if point == FaultPoint::BeforeCurrentCleanupUnlink(0)
                && let Some((path, symlink)) =
                    self.state.exchange_before_cleanup.lock().unwrap().take()
            {
                let original = path.with_extension("cleanup-original");
                fs::rename(&path, &original).map_err(|error| StoreError::io(&path, error))?;
                if symlink {
                    std::os::unix::fs::symlink(&original, &path)
                        .map_err(|error| StoreError::io(&path, error))?;
                } else {
                    fs::copy(&original, &path).map_err(|error| StoreError::io(&path, error))?;
                }
            }
            if point == FaultPoint::AfterCurrentCleanupUnlink(0)
                && let Some((path, replace)) = self
                    .state
                    .namespace_after_cleanup_unlink
                    .lock()
                    .unwrap()
                    .take()
            {
                if replace {
                    let replacement = path.with_extension("external-replacement");
                    fs::write(&replacement, b"opaque replacement sibling")
                        .map_err(|error| StoreError::io(&replacement, error))?;
                    fs::rename(&replacement, &path)
                        .map_err(|error| StoreError::io(&path, error))?;
                } else {
                    fs::write(&path, b"opaque foreign sibling")
                        .map_err(|error| StoreError::io(&path, error))?;
                }
            }
            if point == FaultPoint::AfterCurrentCleanupParentSync(0)
                && let Some((path, bytes)) = self
                    .state
                    .recreate_after_cleanup_sync
                    .lock()
                    .unwrap()
                    .take()
            {
                fs::write(&path, bytes).map_err(|error| StoreError::io(&path, error))?;
            }
            if point == FaultPoint::BeforeCurrentCleanupUnlink(1)
                && let Some((path, bytes)) =
                    self.state.recreate_later_in_cleanup.lock().unwrap().take()
            {
                fs::write(&path, bytes).map_err(|error| StoreError::io(&path, error))?;
            }
            let mut target = self.state.target.lock().unwrap();
            if target.as_ref() == Some(&point) {
                *target = None;
                self.state.hit.store(true, Ordering::SeqCst);
                return Err(StoreError::new(
                    StoreErrorCode::Io,
                    "injected current boundary",
                ));
            }
            Ok(())
        }
        fn create_dir(&self, scope: &IoScope, path: &Path) -> Result<(), StoreError> {
            self.state.effects.fetch_add(1, Ordering::SeqCst);
            self.inner.create_dir(scope, path)
        }
        fn sync_dir(&self, scope: &IoScope, path: &Path) -> Result<(), StoreError> {
            self.state.effects.fetch_add(1, Ordering::SeqCst);
            self.inner.sync_dir(scope, path)
        }
        fn sync_file(&self, scope: &IoScope, path: &Path) -> Result<(), StoreError> {
            self.state.effects.fetch_add(1, Ordering::SeqCst);
            if self.state.fail_sync.swap(false, Ordering::SeqCst) {
                return Err(StoreError::new(
                    StoreErrorCode::Io,
                    "injected durability confirmation failure",
                ));
            }
            self.inner.sync_file(scope, path)
        }
        fn read(&self, scope: &IoScope, path: &Path) -> Result<Vec<u8>, StoreError> {
            self.state.read_paths.lock().unwrap().push(path.to_owned());
            if self.state.fail_read.lock().unwrap().as_deref() == Some(path) {
                return Err(StoreError::io(
                    path,
                    std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "injected read failure",
                    ),
                ));
            }
            if physical_segment_ordinal(path).is_some() {
                self.state.segment_full_reads.fetch_add(1, Ordering::SeqCst);
            }
            let bytes = self.inner.read(scope, path)?;
            self.replace_read_source(path)?;
            Ok(bytes)
        }
        fn read_bounded_exact(
            &self,
            scope: &IoScope,
            path: &Path,
            length: u64,
        ) -> Result<crate::fsops::BoundedFileRead, StoreError> {
            self.state.read_paths.lock().unwrap().push(path.to_owned());
            if self.state.fail_read.lock().unwrap().as_deref() == Some(path) {
                return Err(StoreError::io(
                    path,
                    std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "injected read failure",
                    ),
                ));
            }
            if physical_segment_ordinal(path).is_some() {
                self.state.segment_full_reads.fetch_add(1, Ordering::SeqCst);
            }
            let read = self.inner.read_bounded_exact(scope, path, length)?;
            self.replace_read_source(path)?;
            Ok(read)
        }
        fn read_range(
            &self,
            scope: &IoScope,
            path: &Path,
            offset: u64,
            length: u64,
        ) -> Result<Vec<u8>, StoreError> {
            self.state.read_paths.lock().unwrap().push(path.to_owned());
            self.state.range_reads.fetch_add(1, Ordering::SeqCst);
            if let Some(ordinal) = physical_segment_ordinal(path) {
                self.state
                    .segment_ranges
                    .lock()
                    .unwrap()
                    .push((ordinal, offset, length));
            }
            let mut bytes = self.inner.read_range(scope, path, offset, length)?;
            self.replace_read_source(path)?;
            match self.state.short_range.load(Ordering::SeqCst) {
                1 => bytes.clear(),
                2 => {
                    bytes.pop();
                }
                _ => {}
            }
            Ok(bytes)
        }
        fn write_no_clobber(
            &self,
            scope: &IoScope,
            directory: &Path,
            path: &Path,
            bytes: &[u8],
            bootstrap: bool,
        ) -> Result<NoClobber, StoreError> {
            self.state.effects.fetch_add(1, Ordering::SeqCst);
            if self.state.fail_no_clobber.lock().unwrap().as_deref() == Some(path) {
                self.state.hit.store(true, Ordering::SeqCst);
                return Err(StoreError::io(
                    path,
                    std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "injected named no-clobber write failure",
                    ),
                ));
            }
            let outcome = self
                .inner
                .write_no_clobber(scope, directory, path, bytes, bootstrap)?;
            if path.extension().is_some_and(|extension| extension == "md")
                && let Some(extra_root) =
                    self.state.after_artifact_publication.lock().unwrap().take()
            {
                fs::create_dir(&extra_root).map_err(|error| StoreError::io(extra_root, error))?;
            }
            if path.extension().is_some_and(|extension| extension == "md")
                && let Some((target, replacement)) = self
                    .state
                    .replace_after_artifact_publication
                    .lock()
                    .unwrap()
                    .take()
            {
                fs::write(&target, replacement).map_err(|error| StoreError::io(target, error))?;
            }
            Ok(outcome)
        }
        fn atomic_replace(
            &self,
            scope: &IoScope,
            directory: &Path,
            path: &Path,
            bytes: &[u8],
        ) -> Result<(), StoreError> {
            self.state.effects.fetch_add(1, Ordering::SeqCst);
            if self.state.fail_replace.lock().unwrap().as_deref() == Some(path) {
                return Err(StoreError::io(
                    path,
                    std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "injected current publication failure",
                    ),
                ));
            }
            self.inner.atomic_replace(scope, directory, path, bytes)
        }
        fn append(&self, scope: &IoScope, path: &Path, bytes: &[u8]) -> Result<(), AppendError> {
            self.state.effects.fetch_add(1, Ordering::SeqCst);
            self.inner.append(scope, path, bytes)
        }
        fn truncate(&self, scope: &IoScope, path: &Path, length: u64) -> Result<(), StoreError> {
            self.state.effects.fetch_add(1, Ordering::SeqCst);
            self.inner.truncate(scope, path, length)
        }
    }
    fn instrument(store: &mut Store) -> Arc<CurrentFaultState> {
        let state = Arc::new(CurrentFaultState::default());
        store.ops = Box::new(CurrentFaultOps {
            inner: StdFileOps,
            state: state.clone(),
        });
        state
    }

    #[test]
    fn pointer_publication_cuts_keep_the_same_ledger_and_operation_result() {
        for point in [
            FaultPoint::BeforeCurrentBasePublish,
            FaultPoint::AfterCurrentBaseSync,
            FaultPoint::BeforeCurrentPointerPublish,
            FaultPoint::AfterCurrentPointerRename,
            FaultPoint::AfterCurrentPointerSync,
        ] {
            let (_root, mut store, mut lease) = fixture();
            append(&store, &mut lease, draft(&store, 1, 0));
            materialize(&store, &lease);
            let event = append(&store, &mut lease, draft(&store, 2, BYTE_LIMIT as usize));
            let sealed_path = active_segment_path(&store);
            let before_ledger = fs::read(&sealed_path).unwrap();
            let before_pointer = fs::read(store.current_pointer_path()).unwrap();
            let control = instrument(&mut store);
            *control.target.lock().unwrap() = Some(point);
            let source = store
                .acquire_current_v2(&CurrentProfile::bootstrap())
                .unwrap();
            assert!(
                store
                    .rollover_current_v2(
                        &lease,
                        &source,
                        &[owner()],
                        std::slice::from_ref(&store.project.reference)
                    )
                    .is_err()
            );
            assert!(control.hit.load(Ordering::SeqCst), "{point:?}");
            assert_eq!(fs::read(&sealed_path).unwrap(), before_ledger);
            let reopened = store
                .acquire_current_v2(&CurrentProfile::bootstrap())
                .unwrap();
            assert_eq!(reopened.cut.last_sequence, 2);
            assert_eq!(
                store
                    .lookup_current_operation_v2(&reopened, &event_address(&event))
                    .unwrap()
                    .map(|resolved| resolved.event().clone()),
                Some(event.clone())
            );
            let after_rename = matches!(
                point,
                FaultPoint::AfterCurrentPointerRename | FaultPoint::AfterCurrentPointerSync
            );
            assert_eq!(
                reopened.pointer.as_ref().unwrap().current.anchor.sequence,
                if after_rename { 2 } else { 1 }
            );
            if !after_rename {
                assert_eq!(
                    fs::read(store.current_pointer_path()).unwrap(),
                    before_pointer
                );
            }
            if reopened.rollover_due() {
                materialize(&store, &lease);
            }
            let settled = store
                .acquire_current_v2(&CurrentProfile::bootstrap())
                .unwrap();
            assert_eq!(settled.pointer.as_ref().unwrap().current.anchor.sequence, 2);
            assert_eq!(
                settled
                    .pointer
                    .as_ref()
                    .unwrap()
                    .previous
                    .as_ref()
                    .unwrap()
                    .anchor
                    .sequence,
                1
            );
            assert_eq!(fs::read(&sealed_path).unwrap(), before_ledger);
        }
    }

    #[test]
    fn current_lookup_has_no_writer_effect_and_unknown_full_append_needs_confirmation() {
        let (_root, mut store, mut lease) = fixture();
        append(&store, &mut lease, draft(&store, 1, 0));
        materialize(&store, &lease);
        let control = instrument(&mut store);
        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        let wanted = draft(&store, 2, 0);
        let address = CurrentEventPayload::from_payload(&wanted.payload)
            .unwrap()
            .operation_address;
        let logical = CurrentEventPayload::from_payload(&wanted.payload).unwrap();
        let (wire, _, _) = Store::prepare_current_wire_draft_v1(&wanted, &logical).unwrap();
        let (_, encoded) = encode_event(
            wire.clone(),
            wire.draft_digest().unwrap(),
            2,
            source.cut.last_digest.clone(),
        )
        .unwrap();
        *control.target.lock().unwrap() = Some(FaultPoint::AfterEventPartialWrite(encoded.len()));
        let failure = match store.append_current_v2(&mut lease, &source, wanted.clone(), None) {
            Err(error) => error,
            Ok(_) => panic!("injected full-write failure returned success"),
        };
        assert_eq!(failure.observation(), AppendObservation::MayHaveWritten);
        assert!(control.hit.load(Ordering::SeqCst));
        let bytes = fs::read(active_segment_path(&store)).unwrap();
        let visible = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        control.effects.store(0, Ordering::SeqCst);
        // Holding the independent writer lease must not prevent this read.
        let event = store
            .lookup_current_operation_v2(&visible, &address)
            .unwrap()
            .map(|resolved| resolved.event().clone())
            .unwrap();
        assert_eq!(event.sequence, 2);
        assert_eq!(
            store
                .lookup_current_operation_v2(&visible, &fixture_address(&store, sha256(b"absent")))
                .unwrap()
                .map(|resolved| resolved.event().clone()),
            None
        );
        assert_eq!(control.effects.load(Ordering::SeqCst), 0);
        let receipt = EventReceipt::from(&event);
        control.fail_sync.store(true, Ordering::SeqCst);
        assert!(
            store
                .confirm_current_event_v2(&lease, &visible, &address, &receipt)
                .is_err()
        );
        assert_eq!(fs::read(active_segment_path(&store)).unwrap(), bytes);
        store
            .confirm_current_event_v2(&lease, &visible, &address, &receipt)
            .unwrap();
        assert_eq!(fs::read(active_segment_path(&store)).unwrap(), bytes);
        let exact = store
            .append_current_v2(&mut lease, &visible, wanted, None)
            .unwrap();
        assert!(!exact.is_new());
        assert_eq!(exact.event(), &event);
        assert_eq!(fs::read(active_segment_path(&store)).unwrap(), bytes);
    }

    #[test]
    fn initial_current_zero_or_short_range_is_an_error_not_a_read_loop() {
        for short in [1, 2] {
            let (_root, mut store, mut lease) = fixture();
            append(&store, &mut lease, draft(&store, 1, 0));
            let control = instrument(&mut store);
            control.short_range.store(short, Ordering::SeqCst);
            assert!(
                store
                    .acquire_current_v2(&CurrentProfile::bootstrap())
                    .is_err()
            );
            assert_eq!(control.range_reads.load(Ordering::SeqCst), 1);
            assert_eq!(control.effects.load(Ordering::SeqCst), 0);
        }
    }

    #[test]
    fn current_pointer_requires_its_complete_shape_and_ordered_previous_coordinate() {
        let (_root, store, mut lease) = fixture();
        append(&store, &mut lease, draft(&store, 1, 0));
        materialize(&store, &lease);
        let bytes = fs::read(store.current_pointer_path()).unwrap();
        let pointer: Pointer = decode_document(&bytes).unwrap();
        let mut missing = serde_json::to_value(&pointer).unwrap();
        missing.as_object_mut().unwrap().remove("previous");
        fs::write(
            store.current_pointer_path(),
            encode_document(&missing).unwrap(),
        )
        .unwrap();
        assert!(
            store
                .acquire_current_v2(&CurrentProfile::bootstrap())
                .is_err()
        );
        let mut unordered = pointer;
        unordered.previous = Some(unordered.current.clone());
        fs::write(
            store.current_pointer_path(),
            encode_document(&unordered).unwrap(),
        )
        .unwrap();
        assert!(
            store
                .acquire_current_v2(&CurrentProfile::bootstrap())
                .is_err()
        );
        fs::write(store.current_pointer_path(), &bytes).unwrap();
        assert_eq!(
            store
                .acquire_current_v2(&CurrentProfile::bootstrap())
                .unwrap()
                .cut
                .last_sequence,
            1
        );
    }
    #[test]
    fn retained_current_original_checks_codec_body_and_identity_without_membership() {
        let (_root, store, _lease) = fixture();
        let logical_draft = draft(&store, 17, 0);
        let logical = CurrentEventPayload::from_payload(&logical_draft.payload).unwrap();
        let (wire, body, envelope) =
            Store::prepare_current_wire_draft_v1(&logical_draft, &logical).unwrap();
        let digest = wire.draft_digest().unwrap();
        // Encode a detached original without appending it. Successful decoding
        // is intentionally not a claim that this event belongs to the ledger.
        let (event, _) = encode_event(wire, digest, 17, Some(sha256(b"previous"))).unwrap();
        let raw = canonical_value(&event).unwrap();
        let decode = |raw: &[u8]| {
            RetainedCurrentEventReadV1::from_bytes(
                store.generation_id(),
                &CurrentProfile::bootstrap(),
                raw,
            )
        };
        let read = decode(&raw).unwrap();
        assert_eq!(read.body_reference(), &envelope.body);
        let (decoded, payload) = read.resolve_body(body.as_bytes()).unwrap();
        assert_eq!(decoded, event);
        assert_eq!(payload, logical);
        let mut with_lf = raw.clone();
        with_lf.push(b'\n');
        assert!(decode(&with_lf).is_err());
        for field in ["draft_digest", "event_digest"] {
            let mut changed = serde_json::to_value(&event).unwrap();
            changed[field] = serde_json::json!(sha256(b"wrong digest"));
            assert!(decode(&canonical_value(&changed).unwrap()).is_err());
        }
        let foreign = GenerationId::new(sha256(b"other generation").as_str()).unwrap();
        assert!(
            RetainedCurrentEventReadV1::from_bytes(&foreign, &CurrentProfile::bootstrap(), &raw,)
                .is_err()
        );
        let other_profile = CurrentProfile {
            state_format: 3,
            enabled_owners: vec![CurrentOwner::Bootstrap, CurrentOwner::Planning],
        };
        assert!(
            RetainedCurrentEventReadV1::from_bytes(store.generation_id(), &other_profile, &raw,)
                .is_err()
        );
        let mut wrong_body = body.as_bytes().to_vec();
        let last = wrong_body.len() - 1;
        wrong_body[last] ^= 1;
        assert!(decode(&raw).unwrap().resolve_body(&wrong_body).is_err());
        assert!(decode(&raw).unwrap().resolve_body(b"{}").is_err());
        let mut noncanonical = body.as_bytes().to_vec();
        noncanonical.push(b'\n');
        let mut extra = body.as_value().clone();
        extra["unknown"] = serde_json::json!(true);
        for invalid_body in [
            noncanonical,
            b"{}".to_vec(),
            canonical_value(&extra).unwrap(),
        ] {
            // Repair the descriptor and both event digests to exercise the
            // body codec itself, rather than only an earlier digest refusal.
            let mut changed_envelope = envelope.clone();
            changed_envelope.body =
                ContentRefV1::new(sha256(&invalid_body), invalid_body.len() as u64).unwrap();
            let changed = EventDraft {
                protocol: event.protocol.clone(),
                generation_id: event.generation_id.clone(),
                operation_id: event.operation_id.clone(),
                actor: event.actor.clone(),
                action: event.action.clone(),
                subjects: event.subjects.clone(),
                artifacts: event.artifacts.clone(),
                payload: changed_envelope.to_payload().unwrap(),
            };
            let digest = changed.draft_digest().unwrap();
            let (changed, _) = encode_event(
                changed,
                digest,
                event.sequence,
                event.previous_digest.clone(),
            )
            .unwrap();
            let read = decode(&canonical_value(&changed).unwrap()).unwrap();
            assert!(read.resolve_body(&invalid_body).is_err());
        }
        assert_eq!(
            store
                .acquire_current_v2(&CurrentProfile::bootstrap())
                .unwrap()
                .cut()
                .last_sequence,
            0
        );
    }

    #[test]
    fn current_event_bodies_keep_wire_receipts_exact_and_logical_rollover() {
        for padding in [
            0,
            keelume_model::canonical::CONTENT_CHUNK_BYTES as usize + 1,
        ] {
            let (_root, mut store, mut lease) = fixture();
            assert!(!store.root.authority_path().join("content-v1").exists());
            let genesis = append(&store, &mut lease, draft(&store, 1, 0));
            assert!(CurrentEventEnvelopeV1::from_payload(&genesis.payload).is_ok());
            materialize(&store, &lease);
            let logical_draft = draft(&store, 2, padding);
            let logical = CurrentEventPayload::from_payload(&logical_draft.payload).unwrap();
            let source = store
                .acquire_current_v2(&CurrentProfile::bootstrap())
                .unwrap();
            let mut outcome = store
                .append_current_v2(&mut lease, &source, logical_draft.clone(), None)
                .unwrap();
            let event = outcome.event().clone();
            let receipt = outcome.receipt();
            let resolved = outcome.resolved_event().clone();
            let post = outcome.take_post_current().unwrap();
            assert_eq!(resolved.payload(), &logical);
            store
                .check_resolved_current_event_v1(&post, &resolved)
                .unwrap();
            let wire = canonical_value(&event).unwrap();
            assert!(wire.len() as u64 + 1 <= CANONICAL_CONTROL_MAX_BYTES);
            assert_eq!(checked_event(&wire).unwrap(), event);
            assert_eq!(receipt, EventReceipt::from(&event));
            let envelope = CurrentEventEnvelopeV1::from_payload(&event.payload).unwrap();
            assert!(event.payload.as_value().get("deltas").is_none());
            assert!(event.payload.as_value().get("first_result").is_none());
            let expected_body = canonical_value(&serde_json::json!({
                "deltas": logical.deltas,
                "first_result": logical.first_result,
            }))
            .unwrap();
            let mut actual = Vec::new();
            for ordinal in 0..envelope.body.chunk_count() {
                actual.extend(
                    fs::read(
                        store
                            .content_chunk_path_v1(&envelope.body, ordinal)
                            .unwrap(),
                    )
                    .unwrap(),
                );
            }
            assert_eq!(actual, expected_body);
            assert_ne!(actual.last(), Some(&b'\n'));
            assert_eq!(envelope.body.digest(), &sha256(&actual));
            assert_eq!(envelope.body.byte_length(), actual.len() as u64);
            assert_eq!(post.tail_body_bytes, envelope.body.byte_length());
            assert_eq!(post.rollover_due(), padding > 0);
            if padding > 0 {
                assert_eq!(envelope.body.chunk_count(), 2);
                assert!(post.cut.byte_boundary - source.cut.byte_boundary < BYTE_LIMIT);
            }
            let before_ledger = fs::read(active_segment_path(&store)).unwrap();
            let control = instrument(&mut store);
            let exact = store
                .append_current_v2(&mut lease, &post, logical_draft.clone(), None)
                .unwrap();
            assert!(!exact.is_new());
            assert_eq!(exact.receipt(), receipt);
            assert_eq!(exact.event(), &event);
            for result_change in [true, false] {
                let mut changed = logical.clone();
                if result_change {
                    changed.first_result =
                        CanonicalPayload::new(b"{\"changed\":true}".to_vec()).unwrap();
                } else {
                    changed.deltas[0].payload =
                        CanonicalPayload::new(b"{\"changed\":true}".to_vec()).unwrap();
                }
                let mut conflicting = logical_draft.clone();
                conflicting.payload = changed.to_payload().unwrap();
                let error = store
                    .append_current_v2(&mut lease, &post, conflicting, None)
                    .err()
                    .unwrap();
                assert_eq!(error.store_error().code, StoreErrorCode::OperationConflict);
                assert_eq!(error.observation(), AppendObservation::NotStarted);
            }
            if padding == 0 {
                let mut oversized = draft(&store, 3, 0);
                oversized.artifacts = vec![store.project.reference.clone(); 10_000];
                let error = store
                    .append_current_v2(&mut lease, &post, oversized, None)
                    .err()
                    .unwrap();
                assert_eq!(error.stage(), AppendStage::EncodeEvent);
                assert_eq!(error.observation(), AppendObservation::NotStarted);
            }
            assert_eq!(control.effects.load(Ordering::SeqCst), 0);
            assert_eq!(
                fs::read(active_segment_path(&store)).unwrap(),
                before_ledger
            );
        }
        let (_root, store, _lease) = fixture();
        let logical = CurrentEventPayload::from_payload(&draft(&store, 1, 0).payload).unwrap();
        let maximum = CurrentEventEnvelopeV1::new(
            &logical,
            ContentRefV1::new(sha256(b"max"), u64::MAX).unwrap(),
        )
        .unwrap();
        let one =
            CurrentEventEnvelopeV1::new(&logical, ContentRefV1::new(sha256(b"one"), 1).unwrap())
                .unwrap();
        assert_eq!(
            checked_tail_body_bytes_v1(std::slice::from_ref(&maximum)).unwrap(),
            u64::MAX
        );
        assert!(checked_tail_body_bytes_v1(&[maximum, one]).is_err());
    }

    #[test]
    fn current_git_batch_extra_content_is_deduplicated_and_keeps_original_source() {
        let (_root, mut store, mut lease) = fixture();
        let first = append(&store, &mut lease, draft(&store, 1, 0));
        materialize(&store, &lease);
        let payload = keelume_model::canonical::CanonicalPayload::new(
            br#"{"original":"extra owner content outside the physical base"}"#.to_vec(),
        )
        .unwrap();
        let reference =
            ContentRefV1::new(sha256(payload.as_bytes()), payload.as_bytes().len() as u64).unwrap();
        store
            .publish_content_v1(&lease, &reference, &mut payload.as_bytes())
            .unwrap();
        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        let control = instrument(&mut store);
        let mut batch = store.begin_current_git_segment_batch_v1(&source).unwrap();
        let canonical = store
            .read_current_git_segment_file_v1(
                &source,
                &mut batch,
                &keelume_model::RepoRelativePath::new(
                    ".keelume/segments-v1/00000000000000000000.jsonl",
                )
                .unwrap(),
            )
            .unwrap();
        let prefix = store
            .current_git_segment_prefix_in_batch_v1(
                &source,
                &mut batch,
                &canonical,
                canonical.bytes(),
            )
            .unwrap()
            .unwrap();
        let (boundary, envelope) = store
            .read_current_git_event_envelope_in_batch_v1(&source, &batch, &canonical, 0)
            .unwrap();
        assert_eq!(boundary as u64, prefix.byte_length);
        assert_eq!(
            envelope,
            CurrentEventEnvelopeV1::from_payload(&first.payload).unwrap()
        );
        let (logical, _) = store
            .read_current_git_event_payload_in_batch_v1(&source, &mut batch, &envelope)
            .unwrap();
        assert_eq!(
            logical,
            CurrentEventPayload::from_payload(&draft(&store, 1, 0).payload).unwrap()
        );
        assert!(
            store
                .read_current_git_event_envelope_in_batch_v1(&source, &batch, &canonical, 1,)
                .is_err()
        );
        let (observed, chunks) = store
            .read_current_git_content_payload_in_batch_v1(&source, &mut batch, &reference)
            .unwrap();
        assert_eq!(observed, payload);
        assert_eq!(
            store
                .inspect_current_git_content_in_batch_v1(&source, &mut batch, &reference,)
                .unwrap(),
            chunks
        );
        assert_eq!(chunks.len(), 1);
        let path = store.root.as_path().join(chunks[0].path().as_str());
        assert_eq!(
            control
                .read_paths
                .lock()
                .unwrap()
                .iter()
                .filter(|read| **read == path)
                .count(),
            1
        );
        store
            .finish_current_git_segment_batch_v1(&source, &batch)
            .unwrap();

        // A same-byte replacement cannot become a new guard for an earlier read.
        // The current acquisition does not retain this owner-selected original.
        let moved = path.with_extension("replaced-source");
        fs::rename(&path, &moved).unwrap();
        fs::write(&path, payload.as_bytes()).unwrap();
        store.check_current_v2(&source).unwrap();
        let error = store
            .read_current_git_content_payload_in_batch_v1(&source, &mut batch, &reference)
            .unwrap_err();
        assert_eq!(error.code, StoreErrorCode::ReadSourceChanged);
        let error = store
            .finish_current_git_segment_batch_v1(&source, &batch)
            .unwrap_err();
        assert_eq!(error.code, StoreErrorCode::ReadSourceChanged);
        assert_eq!(fs::read(&path).unwrap(), payload.as_bytes());
        assert_eq!(control.effects.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn current_git_segment_batch_finish_rejects_historical_source_drift() {
        for changed_source in ["segment", "seal", "body"] {
            let (_root, mut store, mut lease) = fixture();
            let first = append(&store, &mut lease, draft(&store, 1, 0));
            let first_envelope = CurrentEventEnvelopeV1::from_payload(&first.payload).unwrap();
            materialize(&store, &lease);
            // The new base has a different body. Segment zero, its seal and its
            // event body are historical dependencies of this Git batch only.
            seed_rows(&store, &lease, 2, 1025);
            materialize(&store, &lease);
            let source = store
                .acquire_current_v2(&CurrentProfile::bootstrap())
                .unwrap();
            assert_eq!(source.active_segment_ordinal(), 2);
            assert_eq!(source.base_event().unwrap().sequence, 1025);
            assert!(source.tail().is_empty());
            assert_ne!(
                CurrentEventEnvelopeV1::from_payload(&source.base_event().unwrap().payload)
                    .unwrap()
                    .body,
                first_envelope.body
            );
            let control = instrument(&mut store);
            let mut batch = store.begin_current_git_segment_batch_v1(&source).unwrap();
            let data_path = keelume_model::RepoRelativePath::new(
                ".keelume/segments-v1/00000000000000000000.jsonl",
            )
            .unwrap();
            let seal_path = keelume_model::RepoRelativePath::new(
                ".keelume/segments-v1/00000000000000000000.seal.json",
            )
            .unwrap();
            let canonical = store
                .read_current_git_segment_file_v1(&source, &mut batch, &data_path)
                .unwrap();
            let seal = store
                .read_current_git_segment_file_v1(&source, &mut batch, &seal_path)
                .unwrap();
            store
                .inspect_current_git_segment_seal_in_batch_v1(&source, &mut batch, 0, seal.bytes())
                .unwrap();
            let closures = store
                .inspect_current_git_event_closures_in_batch_v1(
                    &source,
                    &mut batch,
                    &canonical,
                    &[canonical.bytes()],
                )
                .unwrap();
            assert_eq!(closures[0].prefix().through.sequence, first.sequence);
            assert_eq!(
                closures[0].prefix().through.event_digest.as_ref(),
                Some(&first.event_digest)
            );
            assert_eq!(
                closures[0].chunks().len() as u64,
                first_envelope.body.chunk_count()
            );
            store
                .finish_current_git_segment_batch_v1(&source, &batch)
                .unwrap();

            let changed_path = match changed_source {
                "segment" => store.root.as_path().join(data_path.as_str()),
                "seal" => store.root.as_path().join(seal_path.as_str()),
                "body" => store
                    .content_chunk_path_v1(&first_envelope.body, 0)
                    .unwrap(),
                _ => unreachable!(),
            };
            let pointer_before = fs::read(store.current_pointer_path()).unwrap();
            let head_path = store.root.authority_path().join("segments-v1/head.json");
            let head_before = fs::read(&head_path).unwrap();
            let mut changed = fs::read(&changed_path).unwrap();
            changed[0] ^= 1;
            fs::write(&changed_path, &changed).unwrap();
            // The narrower current cut remains valid; finishing must also
            // guard the historical sources actually consumed by this batch.
            store.check_current_v2(&source).unwrap();
            let error = store
                .finish_current_git_segment_batch_v1(&source, &batch)
                .unwrap_err();
            assert_eq!(
                error.code,
                StoreErrorCode::ReadSourceChanged,
                "{changed_source}"
            );
            assert_eq!(fs::read(&changed_path).unwrap(), changed);
            assert_eq!(
                fs::read(store.current_pointer_path()).unwrap(),
                pointer_before
            );
            assert_eq!(fs::read(&head_path).unwrap(), head_before);
            assert_eq!(control.effects.load(Ordering::SeqCst), 0);
        }
    }

    #[test]
    fn current_historical_body_sources_and_git_prefix_closures_remain_required() {
        let (_root, mut store, mut lease) = fixture();
        let first = append(&store, &mut lease, draft(&store, 1, 0));
        let first_logical =
            CurrentEventPayload::from_payload(&draft(&store, 1, 0).payload).unwrap();
        let first_envelope = CurrentEventEnvelopeV1::from_payload(&first.payload).unwrap();
        materialize(&store, &lease);
        // Two real wire events deliberately share the same complete logical body.
        let mut second = draft(&store, 2, 0);
        let mut second_payload = CurrentEventPayload::from_payload(&second.payload).unwrap();
        second_payload.first_result = first_logical.first_result.clone();
        second.payload = second_payload.to_payload().unwrap();
        let second = append(&store, &mut lease, second);
        assert_eq!(
            CurrentEventEnvelopeV1::from_payload(&second.payload)
                .unwrap()
                .body,
            first_envelope.body
        );
        let third = append(&store, &mut lease, draft(&store, 3, BYTE_LIMIT as usize));
        let third_envelope = CurrentEventEnvelopeV1::from_payload(&third.payload).unwrap();
        materialize(&store, &lease);
        let source = store
            .acquire_current_v2(&CurrentProfile::bootstrap())
            .unwrap();
        assert_eq!(source.base_event(), Some(&third));
        assert!(source.tail().is_empty());
        let control = instrument(&mut store);
        let operations = [event_address(&first), event_address(&first)];
        let resolved = store
            .lookup_current_operations_v2(&source, &operations)
            .unwrap()
            .into_iter()
            .map(|slot| slot.unwrap().unwrap())
            .collect::<Vec<_>>();
        assert!(Arc::ptr_eq(&resolved[0].0, &resolved[1].0));
        assert_eq!(resolved[0].event(), &first);
        assert_eq!(resolved[0].payload(), &first_logical);
        assert_eq!(resolved[0].0.cut, *source.cut());
        store
            .check_resolved_current_events_v1(&source, &resolved)
            .unwrap();
        let first_path = store
            .content_chunk_path_v1(&first_envelope.body, 0)
            .unwrap();
        assert_eq!(
            control
                .read_paths
                .lock()
                .unwrap()
                .iter()
                .filter(|path| **path == first_path)
                .count(),
            1
        );
        let canonical = store
            .read_current_git_file_v2(
                &source,
                &keelume_model::RepoRelativePath::new(
                    ".keelume/segments-v1/00000000000000000001.jsonl",
                )
                .unwrap(),
            )
            .unwrap();
        let first_end = canonical
            .bytes()
            .iter()
            .position(|byte| *byte == b'\n')
            .unwrap()
            + 1;
        control.read_paths.lock().unwrap().clear();
        let closures = store
            .inspect_current_git_event_closures_v1(
                &source,
                &canonical,
                &[
                    &canonical.bytes()[..first_end],
                    canonical.bytes(),
                    canonical.bytes(),
                    &[],
                ],
            )
            .unwrap();
        assert_eq!(closures[0].prefix().through.sequence, 2);
        assert_eq!(closures[1].prefix().through.sequence, 3);
        assert_eq!(closures[3].prefix().through.sequence, 1);
        assert_eq!(closures[0].chunks().len(), 1);
        assert_eq!(
            closures[1].chunks().len() as u64,
            first_envelope.body.chunk_count() + third_envelope.body.chunk_count()
        );
        assert_eq!(closures[1].chunks(), closures[2].chunks());
        assert!(closures[3].chunks().is_empty());
        for chunk in closures[1].chunks() {
            let full = store.root.as_path().join(chunk.path().as_str());
            assert_eq!(
                control
                    .read_paths
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|path| **path == full)
                    .count(),
                1
            );
            let bytes = fs::read(full).unwrap();
            assert_eq!(sha256(&bytes), *chunk.raw_digest());
        }
        let coordinate = store
            .current_git_coordinate_v2(&source, &source.pointer.as_ref().unwrap().current)
            .unwrap();
        let base_bytes = fs::read(store.root.as_path().join(coordinate.path.as_str())).unwrap();
        let base_closures = store
            .inspect_current_git_base_closures_v3(&source, &[(&coordinate, base_bytes.as_slice())])
            .unwrap();
        for ordinal in 0..third_envelope.body.chunk_count() {
            let full = store
                .content_chunk_path_v1(&third_envelope.body, ordinal)
                .unwrap();
            let relative = full
                .strip_prefix(store.root.as_path())
                .unwrap()
                .to_str()
                .unwrap();
            assert!(
                base_closures[0]
                    .chunks()
                    .iter()
                    .any(|chunk| chunk.path().as_str() == relative)
            );
        }
        let original = fs::read(&first_path).unwrap();
        let mut changed = original.clone();
        changed[0] ^= 1;
        fs::write(&first_path, &changed).unwrap();
        store.check_current_v2(&source).unwrap();
        assert!(
            store
                .check_resolved_current_events_v1(&source, &resolved)
                .is_err()
        );
        assert!(
            store
                .check_current_git_event_closure_v1(&source, &closures[1])
                .is_err()
        );
        assert!(
            store
                .lookup_current_operation_v2(&source, &operations[0])
                .is_err()
        );
        assert!(
            store
                .read_current_history_page_v2(&source, None, 1)
                .is_err()
        );
        fs::remove_file(&first_path).unwrap();
        assert!(
            store
                .lookup_current_operation_v2(&source, &operations[0])
                .is_err()
        );
        fs::write(&first_path, original).unwrap();
        let third_path = store
            .content_chunk_path_v1(&third_envelope.body, 0)
            .unwrap();
        let mut changed = fs::read(&third_path).unwrap();
        changed[0] ^= 1;
        fs::write(third_path, changed).unwrap();
        assert!(
            store
                .check_current_git_base_closure_v3(&source, &base_closures[0])
                .is_err()
        );
        assert!(
            store
                .decode_current_base_bytes(
                    &source.pointer.as_ref().unwrap().current,
                    source.profile(),
                    &base_bytes
                )
                .is_err()
        );
        assert_eq!(control.effects.load(Ordering::SeqCst), 0);
    }
}
