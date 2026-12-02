//! Bounded current event segments. This is physical chain storage only: owner
//! bodies, operation admission, retirement and Git policy stay with their owners.
use crate::{
    Store, StoreError, StoreErrorCode,
    digest::sha256,
    error::{AppendError, AppendObservation, AppendStage},
    event_codec::{canonical_value, decode_stored_event, draft_preimage, stored_preimage},
    lock::WriterLease,
    replay_candidate::{AuthorityFileKindV1, AuthorityFileStampV1},
};
use keelume_model::{
    CanonicalEventCutV1 as Cut, CanonicalSegmentEventRangeV1 as Range,
    CanonicalSegmentHeadV1 as Head, CanonicalSegmentPositionV1 as Position,
    CanonicalSegmentPrefixV1 as Prefix, CanonicalSegmentSealV1 as Seal,
    CanonicalSegmentStartV1 as Start, NG_PROTOCOL, Sha256Digest,
    canonical::{
        CANONICAL_CONTROL_MAX_BYTES, CANONICAL_SEGMENT_MAX_BYTES, canonical_json_value_matches_v1,
        parse_json_strict,
    },
    event::StoredEvent,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub(crate) const DIRECTORY: &str = "segments-v1";
const READ_CHUNK: u64 = 64 * 1024;

#[derive(Clone, Debug)]
pub(crate) struct SegmentSourceV1 {
    pub head: Head,
    pub head_stamp: AuthorityFileStampV1,
    pub active_stamp: AuthorityFileStampV1,
    pub pending_seal: Option<Seal>,
}

#[derive(Clone, Debug)]
pub(crate) struct SegmentEventV1 {
    pub event: StoredEvent,
    pub range: Range,
    pub through: Cut,
}

#[derive(Clone, Debug)]
pub(crate) struct SegmentPartialV1 {
    pub ordinal: u64,
    pub original_length: u64,
    pub truncate_to: u64,
    pub prefix_cut: Cut,
    pub suffix_digest: Sha256Digest,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct SegmentReadSetV1 {
    pub stamps: BTreeMap<String, AuthorityFileStampV1>,
    pub seals: BTreeMap<u64, Seal>,
    pub prefixes: BTreeMap<u64, Prefix>,
}
impl SegmentReadSetV1 {
    pub(crate) fn insert(&mut self, stamp: AuthorityFileStampV1) -> Result<(), StoreError> {
        if let Some(prior) = self
            .stamps
            .insert(stamp.relative_path.clone(), stamp.clone())
            && prior != stamp
        {
            return Err(changed("segment source changed within the read set"));
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCut {
    sequence: u64,
    event_digest: Option<String>,
    encoded_byte_count: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStart {
    ordinal: u64,
    before: RawCut,
    previous_seal_digest: Option<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPrefix {
    start: RawStart,
    through: RawCut,
    byte_length: u64,
    bytes_digest: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HeadWire {
    schema_version: u64,
    protocol: String,
    generation_id: String,
    active: RawStart,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealWire {
    schema_version: u64,
    protocol: String,
    generation_id: String,
    prefix: RawPrefix,
}

fn failure(detail: impl std::fmt::Display) -> StoreError {
    StoreError::new(StoreErrorCode::RecoveryRequired, detail.to_string())
}
fn changed(detail: impl Into<String>) -> StoreError {
    StoreError::new(StoreErrorCode::ReadSourceChanged, detail)
}
fn digest(value: Option<String>) -> Result<Option<Sha256Digest>, StoreError> {
    value.map(Sha256Digest::new).transpose().map_err(failure)
}
impl RawCut {
    fn checked(self) -> Result<Cut, StoreError> {
        let event_digest = digest(self.event_digest)?;
        if (self.sequence == 0) != event_digest.is_none()
            || (self.sequence == 0) != (self.encoded_byte_count == 0)
        {
            return Err(failure("invalid segment logical cut"));
        }
        Ok(Cut {
            sequence: self.sequence,
            event_digest,
            encoded_byte_count: self.encoded_byte_count,
        })
    }
}
impl From<&Cut> for RawCut {
    fn from(c: &Cut) -> Self {
        Self {
            sequence: c.sequence,
            event_digest: c.event_digest.as_ref().map(|x| x.as_str().into()),
            encoded_byte_count: c.encoded_byte_count,
        }
    }
}
impl RawStart {
    fn checked(self) -> Result<Start, StoreError> {
        let before = self.before.checked()?;
        let previous_seal_digest = digest(self.previous_seal_digest)?;
        if (self.ordinal == 0) != (before.sequence == 0)
            || (self.ordinal == 0) != previous_seal_digest.is_none()
        {
            return Err(failure("invalid segment start origin"));
        }
        Ok(Start {
            ordinal: self.ordinal,
            before,
            previous_seal_digest,
        })
    }
}
impl From<&Start> for RawStart {
    fn from(s: &Start) -> Self {
        Self {
            ordinal: s.ordinal,
            before: RawCut::from(&s.before),
            previous_seal_digest: s.previous_seal_digest.as_ref().map(|d| d.as_str().into()),
        }
    }
}
impl RawPrefix {
    fn checked(self) -> Result<Prefix, StoreError> {
        let start = self.start.checked()?;
        let through = self.through.checked()?;
        if self.byte_length > CANONICAL_SEGMENT_MAX_BYTES
            || start.before.sequence > through.sequence
            || start
                .before
                .encoded_byte_count
                .checked_add(self.byte_length)
                != Some(through.encoded_byte_count)
            || (self.byte_length == 0) != (through == start.before)
        {
            return Err(failure("invalid segment prefix coordinates"));
        }
        Ok(Prefix {
            start,
            through,
            byte_length: self.byte_length,
            bytes_digest: Sha256Digest::new(self.bytes_digest).map_err(failure)?,
        })
    }
}
impl From<&Prefix> for RawPrefix {
    fn from(p: &Prefix) -> Self {
        Self {
            start: RawStart::from(&p.start),
            through: RawCut::from(&p.through),
            byte_length: p.byte_length,
            bytes_digest: p.bytes_digest.as_str().into(),
        }
    }
}

fn decode<T: serde::de::DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T, StoreError> {
    if bytes.len() as u64 > CANONICAL_CONTROL_MAX_BYTES {
        return Err(failure("segment control exceeds 1 MiB"));
    }
    let value = parse_json_strict(bytes).map_err(failure)?;
    if !value.is_object() || !canonical_json_value_matches_v1(&value, bytes).map_err(failure)? {
        return Err(failure("segment control is not canonical object bytes"));
    }
    let result: T = serde_json::from_value(value.clone()).map_err(failure)?;
    if serde_json::to_value(&result).map_err(failure)? != value {
        return Err(failure("segment control omits required fields"));
    }
    Ok(result)
}

pub(crate) fn check_supplied_start_v1(start: &Start) -> Result<(), StoreError> {
    RawStart::from(start).checked().map(|_| ())
}

pub(crate) fn decode_head_bytes_v1(
    generation: &keelume_model::GenerationId,
    bytes: &[u8],
) -> Result<Head, StoreError> {
    let raw: HeadWire = decode(bytes)?;
    let actual_generation = keelume_model::GenerationId::new(raw.generation_id).map_err(failure)?;
    if raw.protocol != NG_PROTOCOL || &actual_generation != generation {
        return Err(failure("segment head protocol/generation differs"));
    }
    if raw.schema_version != 1 {
        return Err(failure("unsupported segment head version"));
    }
    Ok(Head {
        active: raw.active.checked()?,
        raw_digest: sha256(bytes),
    })
}

pub(crate) fn decode_seal_bytes_v1(
    generation: &keelume_model::GenerationId,
    ordinal: u64,
    bytes: &[u8],
) -> Result<Seal, StoreError> {
    let raw: SealWire = decode(bytes)?;
    let actual_generation = keelume_model::GenerationId::new(raw.generation_id).map_err(failure)?;
    if raw.protocol != NG_PROTOCOL || &actual_generation != generation {
        return Err(failure("segment seal protocol/generation differs"));
    }
    let prefix = raw.prefix.checked()?;
    if raw.schema_version != 1 || prefix.start.ordinal != ordinal || prefix.byte_length == 0 {
        return Err(failure("invalid segment seal"));
    }
    Ok(Seal {
        prefix,
        raw_digest: sha256(bytes),
    })
}

pub(crate) fn checked_event(bytes: &[u8]) -> Result<StoredEvent, StoreError> {
    if bytes.len() as u64 >= CANONICAL_CONTROL_MAX_BYTES {
        return Err(failure("current event including LF exceeds 1 MiB"));
    }
    let event = decode_stored_event(bytes)?;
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
        return Err(failure("current event digest or draft digest mismatch"));
    }
    Ok(event)
}

pub(crate) fn data_relative(ordinal: u64) -> String {
    format!(".keelume/{DIRECTORY}/{ordinal:020}.jsonl")
}
pub(crate) fn seal_relative(ordinal: u64) -> String {
    format!(".keelume/{DIRECTORY}/{ordinal:020}.seal.json")
}
pub(crate) fn parse_data_path(path: &str) -> Option<u64> {
    let name = path
        .strip_prefix(".keelume/segments-v1/")?
        .strip_suffix(".jsonl")?;
    let n = name.parse::<u64>().ok()?;
    (name == format!("{n:020}")).then_some(n)
}

pub(crate) fn parse_seal_path(path: &str) -> Option<u64> {
    let name = path
        .strip_prefix(".keelume/segments-v1/")?
        .strip_suffix(".seal.json")?;
    let n = name.parse::<u64>().ok()?;
    (name == format!("{n:020}")).then_some(n)
}

impl Store {
    pub(crate) fn segment_data_path_v1(&self, ordinal: u64) -> PathBuf {
        self.root.as_path().join(data_relative(ordinal))
    }
    pub(crate) fn segment_head_path_v1(&self) -> PathBuf {
        self.root.authority_path().join(DIRECTORY).join("head.json")
    }
    fn segment_control_bytes_v1(
        &self,
        path: &Path,
    ) -> Result<(Vec<u8>, AuthorityFileStampV1), StoreError> {
        let stamp = self.io_scope.file_stamp(path)?;
        if stamp.length > CANONICAL_CONTROL_MAX_BYTES {
            return Err(failure("segment control exceeds 1 MiB"));
        }
        let read = self
            .ops
            .read_bounded_exact(&self.io_scope, path, stamp.length)?;
        if read.stamp != stamp {
            return Err(changed("segment control changed while read"));
        }
        Ok((read.bytes, stamp))
    }
    pub(crate) fn decode_segment_head_v1(&self, bytes: &[u8]) -> Result<Head, StoreError> {
        decode_head_bytes_v1(self.generation_id(), bytes)
    }
    pub(crate) fn decode_segment_seal_v1(
        &self,
        ordinal: u64,
        bytes: &[u8],
    ) -> Result<Seal, StoreError> {
        decode_seal_bytes_v1(self.generation_id(), ordinal, bytes)
    }
    pub(crate) fn initialize_segments_v1(&self, lease: &WriterLease) -> Result<(), StoreError> {
        self.validate_writer_root(lease)?;
        let directory = self.root.authority_path().join(DIRECTORY);
        self.create_dir_durable(&directory, 0)?;
        let start = Start {
            ordinal: 0,
            before: Cut {
                sequence: 0,
                event_digest: None,
                encoded_byte_count: 0,
            },
            previous_seal_digest: None,
        };
        self.ensure_bootstrap_file(&directory, &self.segment_data_path_v1(0), b"")?;
        self.publish_segment_head_v1(&directory, &start, true)?;
        Ok(())
    }
    fn publish_segment_head_v1(
        &self,
        directory: &Path,
        start: &Start,
        initial: bool,
    ) -> Result<(), StoreError> {
        let bytes = canonical_value(&HeadWire {
            schema_version: 1,
            protocol: NG_PROTOCOL.into(),
            generation_id: self.generation_id().as_str().into(),
            active: RawStart::from(start),
        })?;
        if bytes.len() as u64 > CANONICAL_CONTROL_MAX_BYTES {
            return Err(failure("segment head exceeds bound"));
        }
        if initial {
            self.ensure_bootstrap_file(directory, &self.segment_head_path_v1(), &bytes)?;
        } else {
            self.ops.atomic_replace(
                &self.io_scope,
                directory,
                &self.segment_head_path_v1(),
                &bytes,
            )?;
        }
        self.ops.sync_dir(&self.io_scope, directory)
    }
    pub(crate) fn acquire_segment_source_v1(&self) -> Result<SegmentSourceV1, StoreError> {
        let (bytes, head_stamp) = self.segment_control_bytes_v1(&self.segment_head_path_v1())?;
        let head = self.decode_segment_head_v1(&bytes)?;
        let active_stamp = self
            .io_scope
            .file_stamp(&self.segment_data_path_v1(head.active.ordinal))?;
        if active_stamp.length > CANONICAL_SEGMENT_MAX_BYTES {
            return Err(failure("active segment exceeds 16 MiB"));
        }
        let seal_path = self.root.as_path().join(seal_relative(head.active.ordinal));
        let pending_seal = match crate::identity::observed_metadata(&seal_path) {
            Ok(_) => {
                let (bytes, _) = self.segment_control_bytes_v1(&seal_path)?;
                let seal = self.decode_segment_seal_v1(head.active.ordinal, &bytes)?;
                if seal.prefix.start != head.active
                    || seal.prefix.byte_length != active_stamp.length
                {
                    return Err(failure("pending seal differs from active segment"));
                }
                Some(seal)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(StoreError::io(seal_path, e)),
        };
        let source = SegmentSourceV1 {
            head,
            head_stamp,
            active_stamp,
            pending_seal,
        };
        self.check_segment_source_v1(&source)?;
        Ok(source)
    }
    pub(crate) fn check_segment_source_v1(
        &self,
        source: &SegmentSourceV1,
    ) -> Result<(), StoreError> {
        for stamp in [&source.head_stamp, &source.active_stamp] {
            if self
                .io_scope
                .file_stamp(&self.root.as_path().join(&stamp.relative_path))?
                != *stamp
            {
                return Err(changed("segment head or active file changed"));
            }
        }
        let path = self
            .root
            .as_path()
            .join(seal_relative(source.head.active.ordinal));
        match (
            &source.pending_seal,
            crate::identity::observed_metadata(&path),
        ) {
            (None, Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
            (Some(expected), Ok(_)) => {
                let (bytes, _) = self.segment_control_bytes_v1(&path)?;
                if self.decode_segment_seal_v1(source.head.active.ordinal, &bytes)? != *expected {
                    return Err(changed("pending segment seal changed"));
                }
            }
            (_, Err(e)) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(StoreError::io(path, e));
            }
            _ => return Err(changed("segment sealing state changed")),
        }
        Ok(())
    }
    pub(crate) fn check_segment_read_set_v1(
        &self,
        set: &SegmentReadSetV1,
    ) -> Result<(), StoreError> {
        for stamp in set.stamps.values() {
            if self
                .io_scope
                .file_stamp(&self.root.as_path().join(&stamp.relative_path))?
                != *stamp
            {
                return Err(changed("observed segment member changed"));
            }
        }
        Ok(())
    }
    /// Walk only small descriptors. The returned start is actual membership in
    /// the retained live chain, never inference from an ordinal or a cache row.
    pub(crate) fn segment_start_v1(
        &self,
        source: &SegmentSourceV1,
        ordinal: u64,
        set: &mut SegmentReadSetV1,
    ) -> Result<(Start, Option<Seal>), StoreError> {
        if ordinal > source.head.active.ordinal {
            return Err(failure("segment ordinal is ahead of current head"));
        }
        if ordinal == source.head.active.ordinal {
            set.insert(source.active_stamp.clone())?;
            return Ok((source.head.active.clone(), source.pending_seal.clone()));
        }
        if let Some(seal) = set.seals.get(&ordinal) {
            return Ok((seal.prefix.start.clone(), Some(seal.clone())));
        }
        let mut expected = source
            .head
            .active
            .previous_seal_digest
            .clone()
            .ok_or_else(|| failure("segment head lacks predecessor seal"))?;
        let mut next_before = source.head.active.before.clone();
        for current in (ordinal..source.head.active.ordinal).rev() {
            let path = self.root.as_path().join(seal_relative(current));
            let (bytes, stamp) = self.segment_control_bytes_v1(&path)?;
            set.insert(stamp)?;
            let seal = self.decode_segment_seal_v1(current, &bytes)?;
            if seal.raw_digest != expected || seal.prefix.through != next_before {
                return Err(failure(
                    "segment seal chain does not reach the current head",
                ));
            }
            set.seals.insert(current, seal.clone());
            if current == ordinal {
                return Ok((seal.prefix.start.clone(), Some(seal)));
            }
            expected = seal
                .prefix
                .start
                .previous_seal_digest
                .clone()
                .ok_or_else(|| failure("segment seal chain has no predecessor"))?;
            next_before = seal.prefix.start.before;
        }
        Err(failure("segment membership did not reach its target"))
    }
    pub(crate) fn segment_reader_v1<'a>(
        &'a self,
        source: &SegmentSourceV1,
        from: Position,
        through: Position,
        allow_partial: bool,
    ) -> Result<SegmentEventReaderV1<'a>, StoreError> {
        self.check_segment_source_v1(source)?;
        if from.ordinal > through.ordinal
            || through.ordinal > source.head.active.ordinal
            || (from.ordinal == through.ordinal && from.byte_boundary > through.byte_boundary)
        {
            return Err(failure("invalid physical segment read range"));
        }
        Ok(SegmentEventReaderV1 {
            store: self,
            source: source.clone(),
            from,
            through,
            allow_partial,
            ordinal: None,
            current: None,
            set: SegmentReadSetV1::default(),
            partial: None,
            finished: false,
            last_returned: None,
        })
    }
    pub(crate) fn segment_reader_with_set_v1<'a>(
        &'a self,
        source: &SegmentSourceV1,
        from: Position,
        through: Position,
        allow_partial: bool,
        set: SegmentReadSetV1,
    ) -> Result<SegmentEventReaderV1<'a>, StoreError> {
        self.check_segment_read_set_v1(&set)?;
        let mut reader = self.segment_reader_v1(source, from, through, allow_partial)?;
        reader.set = set;
        Ok(reader)
    }
    /// The one seal encoder used by retirement layout and actual rotation.
    /// The caller separately proves that this prefix belongs to its source.
    pub(crate) fn encode_segment_seal_v1(
        &self,
        prefix: &Prefix,
    ) -> Result<(Seal, Vec<u8>), StoreError> {
        let bytes = canonical_value(&SealWire {
            schema_version: 1,
            protocol: NG_PROTOCOL.into(),
            generation_id: self.generation_id().as_str().into(),
            prefix: RawPrefix::from(prefix),
        })?;
        Ok((
            Seal {
                prefix: prefix.clone(),
                raw_digest: sha256(&bytes),
            },
            bytes,
        ))
    }

    /// Rotation changes only the physical source. Empty active is idempotent.
    /// A stale caller never bypasses its old guard; the returned source is read
    /// and checked from the new durable head before the caller may append.
    pub(crate) fn start_fresh_segment_v1(
        &self,
        lease: &WriterLease,
        source: &SegmentSourceV1,
        cut: &Cut,
    ) -> Result<SegmentSourceV1, StoreError> {
        self.validate_writer_lease(lease)?;
        self.check_segment_source_v1(source)?;
        if source.active_stamp.length == 0 {
            if source.head.active.before != *cut || source.pending_seal.is_some() {
                return Err(failure("empty active start differs from current cut"));
            }
            return Ok(source.clone());
        }
        let from = Position {
            ordinal: source.head.active.ordinal,
            byte_boundary: 0,
        };
        let through = Position {
            ordinal: source.head.active.ordinal,
            byte_boundary: source.active_stamp.length,
        };
        let mut reader = self.segment_reader_v1(source, from, through, false)?;
        let mut last = None;
        while let Some(row) = reader.next_event()? {
            last = Some(row.through);
        }
        let (read_set, partial) = reader.finish()?;
        if partial.is_some() || last.as_ref() != Some(cut) {
            return Err(failure("rotation cut differs from actual active segment"));
        }
        let prefix = read_set
            .prefixes
            .get(&source.head.active.ordinal)
            .ok_or_else(|| failure("complete active segment proof is absent"))?
            .clone();
        let (seal, bytes) = self.encode_segment_seal_v1(&prefix)?;
        if source
            .pending_seal
            .as_ref()
            .is_some_and(|prior| prior != &seal)
        {
            return Err(failure("existing seal conflicts with actual active bytes"));
        }
        self.check_segment_source_v1(source)?;
        let directory = self.root.authority_path().join(DIRECTORY);
        self.ensure_bootstrap_file(
            &directory,
            &self
                .root
                .as_path()
                .join(seal_relative(source.head.active.ordinal)),
            &bytes,
        )?;
        self.ops.sync_dir(&self.io_scope, &directory)?;
        let next = Start {
            ordinal: source
                .head
                .active
                .ordinal
                .checked_add(1)
                .ok_or_else(|| failure("segment ordinal overflow"))?,
            before: cut.clone(),
            previous_seal_digest: Some(seal.raw_digest),
        };
        self.ensure_bootstrap_file(&directory, &self.segment_data_path_v1(next.ordinal), b"")?;
        for stamp in [&source.head_stamp, &source.active_stamp] {
            if self
                .io_scope
                .file_stamp(&self.root.as_path().join(&stamp.relative_path))?
                != *stamp
            {
                return Err(changed("rotation source changed before head publication"));
            }
        }
        self.check_segment_read_set_v1(&read_set)?;
        self.publish_segment_head_v1(&directory, &next, false)?;
        let advanced = self.acquire_segment_source_v1()?;
        if advanced.head.active != next
            || advanced.active_stamp.length != 0
            || advanced.pending_seal.is_some()
        {
            return Err(changed(
                "new segment source differs from completed rotation",
            ));
        }
        Ok(advanced)
    }
    pub(crate) fn append_segment_line_v1(
        &self,
        lease: &WriterLease,
        source: &SegmentSourceV1,
        cut: &Cut,
        line: &[u8],
    ) -> Result<(SegmentSourceV1, Range), AppendError> {
        let rejected =
            |e| AppendError::new(AppendObservation::NotStarted, AppendStage::BeforeAppend, e);
        self.validate_writer_lease(lease).map_err(rejected)?;
        self.check_segment_source_v1(source).map_err(rejected)?;
        if line.len() as u64 > CANONICAL_CONTROL_MAX_BYTES || line.last() != Some(&b'\n') {
            return Err(rejected(failure("event line violates canonical bound")));
        }
        let rotated;
        let target = if source.pending_seal.is_some()
            || source
                .active_stamp
                .length
                .checked_add(line.len() as u64)
                .is_none_or(|size| size > CANONICAL_SEGMENT_MAX_BYTES)
        {
            rotated = self
                .start_fresh_segment_v1(lease, source, cut)
                .map_err(rejected)?;
            &rotated
        } else {
            source
        };
        self.validate_writer_lease(lease).map_err(rejected)?;
        self.check_segment_source_v1(target).map_err(rejected)?;
        let range = Range {
            ordinal: target.head.active.ordinal,
            byte_offset: target.active_stamp.length,
            byte_boundary: target.active_stamp.length + line.len() as u64,
        };
        self.ops.append_checked(
            &self.io_scope,
            &self.segment_data_path_v1(range.ordinal),
            line,
            &target.active_stamp,
        )?;
        self.ops
            .sync_dir(&self.io_scope, &self.root.authority_path().join(DIRECTORY))
            .map_err(|e| {
                AppendError::new(
                    AppendObservation::DataSyncConfirmed,
                    AppendStage::SyncAuthorityDirectory,
                    e,
                )
            })?;
        Ok((target.clone(), range))
    }
}

struct CurrentSegmentRead {
    ordinal: u64,
    start: Start,
    seal: Option<Seal>,
    stamp: AuthorityFileStampV1,
    offset: u64,
    buffer: Vec<u8>,
    buffer_start: u64,
    cut: Cut,
    hash: sha2::Sha256,
}
/// One bounded physical stream. It validates skipped prefix bytes in a target
/// segment too; selected event bodies remain opaque and are resolved elsewhere.
pub(crate) struct SegmentEventReaderV1<'a> {
    store: &'a Store,
    source: SegmentSourceV1,
    from: Position,
    through: Position,
    allow_partial: bool,
    ordinal: Option<u64>,
    current: Option<CurrentSegmentRead>,
    set: SegmentReadSetV1,
    partial: Option<SegmentPartialV1>,
    finished: bool,
    last_returned: Option<Position>,
}
impl SegmentEventReaderV1<'_> {
    pub(crate) fn next_event(&mut self) -> Result<Option<SegmentEventV1>, StoreError> {
        use sha2::Digest;
        loop {
            if self.finished {
                return Ok(None);
            }
            if self.current.is_none() {
                let ordinal = self.ordinal.map_or(self.from.ordinal, |n| n + 1);
                if ordinal > self.through.ordinal {
                    self.finished = true;
                    return Ok(None);
                }
                let (start, seal) =
                    self.store
                        .segment_start_v1(&self.source, ordinal, &mut self.set)?;
                let path = self.store.segment_data_path_v1(ordinal);
                let stamp = self.store.io_scope.file_stamp(&path)?;
                if stamp.file_kind != AuthorityFileKindV1::File
                    || stamp.length > CANONICAL_SEGMENT_MAX_BYTES
                    || seal
                        .as_ref()
                        .is_some_and(|s| s.prefix.byte_length != stamp.length)
                {
                    return Err(failure(
                        "segment physical length differs from its seal/bound",
                    ));
                }
                if (ordinal == self.through.ordinal && self.through.byte_boundary > stamp.length)
                    || (ordinal == self.from.ordinal && self.from.byte_boundary > stamp.length)
                {
                    return Err(failure("segment endpoint exceeds actual file"));
                }
                self.set.insert(stamp.clone())?;
                self.current = Some(CurrentSegmentRead {
                    ordinal,
                    cut: start.before.clone(),
                    start,
                    seal,
                    stamp,
                    offset: 0,
                    buffer: Vec::new(),
                    buffer_start: 0,
                    hash: sha2::Sha256::new(),
                });
                self.ordinal = Some(ordinal);
            }
            let current = self.current.as_mut().expect("opened above");
            if let Some(lf) = current.buffer.iter().position(|b| *b == b'\n') {
                let line = current.buffer.drain(..=lf).collect::<Vec<_>>();
                let range = Range {
                    ordinal: current.ordinal,
                    byte_offset: current.buffer_start,
                    byte_boundary: current.buffer_start + line.len() as u64,
                };
                current.buffer_start = range.byte_boundary;
                let event = checked_event(&line[..line.len() - 1])?;
                if event.protocol != NG_PROTOCOL
                    || event.generation_id != *self.store.generation_id()
                    || event.sequence
                        != current
                            .cut
                            .sequence
                            .checked_add(1)
                            .ok_or_else(|| failure("event sequence overflow"))?
                    || event.previous_digest != current.cut.event_digest
                {
                    return Err(failure(
                        "segment event does not continue its physical chain",
                    ));
                }
                current.cut = Cut {
                    sequence: event.sequence,
                    event_digest: Some(event.event_digest.clone()),
                    encoded_byte_count: current
                        .cut
                        .encoded_byte_count
                        .checked_add(line.len() as u64)
                        .ok_or_else(|| failure("cumulative encoded byte count overflow"))?,
                };
                if (range.ordinal == self.from.ordinal
                    && range.byte_offset < self.from.byte_boundary
                    && range.byte_boundary > self.from.byte_boundary)
                    || (range.ordinal == self.through.ordinal
                        && range.byte_offset < self.through.byte_boundary
                        && range.byte_boundary > self.through.byte_boundary)
                {
                    return Err(failure("physical cursor is not an event LF boundary"));
                }
                let selected = (range.ordinal > self.from.ordinal
                    || range.byte_offset >= self.from.byte_boundary)
                    && (range.ordinal < self.through.ordinal
                        || range.byte_boundary <= self.through.byte_boundary);
                if selected {
                    self.last_returned = Some(Position {
                        ordinal: range.ordinal,
                        byte_boundary: range.byte_boundary,
                    });
                    return Ok(Some(SegmentEventV1 {
                        event,
                        range,
                        through: current.cut.clone(),
                    }));
                }
                continue;
            }
            if current.offset < current.stamp.length {
                let length = (current.stamp.length - current.offset).min(READ_CHUNK);
                let bytes = self.store.ops.read_range(
                    &self.store.io_scope,
                    &self.store.segment_data_path_v1(current.ordinal),
                    current.offset,
                    length,
                )?;
                if bytes.len() as u64 != length {
                    return Err(changed("short segment read"));
                }
                current.hash.update(&bytes);
                current.buffer.extend(bytes);
                current.offset += length;
                if current.buffer.len() as u64 > CANONICAL_CONTROL_MAX_BYTES
                    && !current.buffer.contains(&b'\n')
                {
                    return Err(failure("event line exceeds wire bound"));
                }
                continue;
            }
            let current = self.current.take().expect("active read");
            if !current.buffer.is_empty() {
                if !self.allow_partial
                    || current.ordinal != self.source.head.active.ordinal
                    || current.seal.is_some()
                {
                    return Err(failure("canonical segment has a partial suffix"));
                }
                if (current.ordinal == self.from.ordinal
                    && self.from.byte_boundary > current.buffer_start)
                    || (current.ordinal == self.through.ordinal
                        && self.through.byte_boundary > current.buffer_start
                        && self.through.byte_boundary != current.stamp.length)
                {
                    return Err(failure("physical cursor points into a partial suffix"));
                }
                self.partial = Some(SegmentPartialV1 {
                    ordinal: current.ordinal,
                    original_length: current.stamp.length,
                    truncate_to: current.buffer_start,
                    prefix_cut: current.cut.clone(),
                    suffix_digest: sha256(&current.buffer),
                });
            }
            let actual = Sha256Digest::new(format!("sha256:{:x}", current.hash.finalize()))
                .map_err(failure)?;
            let prefix = Prefix {
                start: current.start.clone(),
                through: current.cut.clone(),
                byte_length: current.stamp.length,
                bytes_digest: actual,
            };
            if let Some(seal) = &current.seal {
                if prefix != seal.prefix {
                    return Err(failure(
                        "sealed segment bytes differ from its complete proof",
                    ));
                }
            }
            if current.buffer.is_empty() {
                self.set.prefixes.insert(current.ordinal, prefix);
            }
            // The complete set is checked once by finish. Each completed
            // segment checks its own source here, avoiding cumulative rechecks
            // for every segment in an explicit streaming rebuild or lag read.
            if self
                .store
                .io_scope
                .file_stamp(&self.store.segment_data_path_v1(current.ordinal))?
                != current.stamp
            {
                return Err(changed("segment changed while its bytes were consumed"));
            }
            if current.ordinal == self.through.ordinal {
                self.finished = true;
                return Ok(None);
            }
        }
    }
    /// Stop a bounded page after its last returned event, while completing the
    /// final segment's physical hash and checking every observed source.
    pub(crate) fn finish_prefix(
        mut self,
    ) -> Result<(SegmentReadSetV1, Option<SegmentPartialV1>), StoreError> {
        self.through = self
            .last_returned
            .clone()
            .ok_or_else(|| failure("cannot stop an empty event page"))?;
        self.finish()
    }
    pub(crate) fn finish(
        mut self,
    ) -> Result<(SegmentReadSetV1, Option<SegmentPartialV1>), StoreError> {
        if self.next_event()?.is_some() {
            return Err(failure("segment stream was not fully consumed"));
        }
        self.store.check_segment_read_set_v1(&self.set)?;
        self.store.check_segment_source_v1(&self.source)?;
        Ok((self.set, self.partial))
    }
}

/// Source observations for explicitly selected history ranges. This type has
/// no prefix accessor and never claims that unread segment bytes passed the
/// seal's whole-file digest. The complete reader retains that separate duty.
#[derive(Clone, Debug, Default)]
pub(crate) struct SegmentHistoryReadSetV1 {
    observed: SegmentReadSetV1,
}
impl SegmentHistoryReadSetV1 {
    pub(crate) fn file_stamps(&self) -> impl Iterator<Item = &AuthorityFileStampV1> {
        self.observed.stamps.values()
    }
}
struct HistorySegmentReadV1 {
    ordinal: u64,
    start: Start,
    seal: Option<Seal>,
    stamp: AuthorityFileStampV1,
    stop: u64,
    offset: u64,
    buffer_start: u64,
    buffer: Vec<u8>,
    cut: Option<Cut>,
}
/// Reads actual LF-delimited history ranges, not a complete segment proof.
/// Generation/event hashes, physical boundaries, selected-event continuity,
/// crossed seals, and source stability are checked without draining a page's
/// unread suffix. Its caller qualifies the cursor and owner/profile roots.
pub(crate) struct SegmentHistoryReaderV1<'a> {
    store: &'a Store,
    source: SegmentSourceV1,
    from: Position,
    through: Position,
    ordinal: Option<u64>,
    current: Option<HistorySegmentReadV1>,
    previous_end: Option<Cut>,
    set: SegmentHistoryReadSetV1,
    finished: bool,
}
impl Store {
    pub(crate) fn check_segment_history_read_set_v1(
        &self,
        set: &SegmentHistoryReadSetV1,
    ) -> Result<(), StoreError> {
        self.check_segment_read_set_v1(&set.observed)
    }
    pub(crate) fn segment_history_reader_v1<'a>(
        &'a self,
        source: &SegmentSourceV1,
        from: Position,
        through: Position,
        set: SegmentHistoryReadSetV1,
    ) -> Result<SegmentHistoryReaderV1<'a>, StoreError> {
        self.check_segment_source_v1(source)?;
        self.check_segment_history_read_set_v1(&set)?;
        if from.ordinal > through.ordinal
            || through.ordinal > source.head.active.ordinal
            || (from.ordinal == through.ordinal && from.byte_boundary > through.byte_boundary)
        {
            return Err(failure("invalid physical history range"));
        }
        Ok(SegmentHistoryReaderV1 {
            store: self,
            source: source.clone(),
            from,
            through,
            ordinal: None,
            current: None,
            previous_end: None,
            set,
            finished: false,
        })
    }
}
impl SegmentHistoryReaderV1<'_> {
    pub(crate) fn next_event(&mut self) -> Result<Option<SegmentEventV1>, StoreError> {
        loop {
            if self.finished {
                return Ok(None);
            }
            if self.current.is_none() {
                let ordinal = match self.ordinal {
                    Some(n) => n
                        .checked_add(1)
                        .ok_or_else(|| failure("history segment ordinal overflow"))?,
                    None => self.from.ordinal,
                };
                if ordinal > self.through.ordinal {
                    self.finished = true;
                    return Ok(None);
                }
                let (start, seal) =
                    self.store
                        .segment_start_v1(&self.source, ordinal, &mut self.set.observed)?;
                if self
                    .previous_end
                    .as_ref()
                    .is_some_and(|cut| cut != &start.before)
                {
                    return Err(failure(
                        "history segment does not continue the selected predecessor cut",
                    ));
                }
                let path = self.store.segment_data_path_v1(ordinal);
                let stamp = self.store.io_scope.file_stamp(&path)?;
                if stamp.file_kind != AuthorityFileKindV1::File
                    || stamp.length > CANONICAL_SEGMENT_MAX_BYTES
                    || seal
                        .as_ref()
                        .is_some_and(|s| s.prefix.byte_length != stamp.length)
                {
                    return Err(failure(
                        "history segment length differs from retained descriptor",
                    ));
                }
                let offset = if ordinal == self.from.ordinal {
                    self.from.byte_boundary
                } else {
                    0
                };
                let stop = if ordinal == self.through.ordinal {
                    self.through.byte_boundary
                } else {
                    stamp.length
                };
                if offset > stop || stop > stamp.length {
                    return Err(failure("history cursor is outside its actual segment"));
                }
                if offset > 0 {
                    let previous =
                        self.store
                            .ops
                            .read_range(&self.store.io_scope, &path, offset - 1, 1)?;
                    crate::history_index::record_canonical_range(previous.len() as u64);
                    if previous != b"\n" {
                        return Err(failure(
                            "history range does not begin at an actual LF boundary",
                        ));
                    }
                }
                self.set.observed.insert(stamp.clone())?;
                let cut = if offset == 0 {
                    Some(start.before.clone())
                } else if offset == stamp.length {
                    seal.as_ref().map(|s| s.prefix.through.clone())
                } else {
                    None
                };
                self.current = Some(HistorySegmentReadV1 {
                    ordinal,
                    start,
                    seal,
                    stamp,
                    stop,
                    offset,
                    buffer_start: offset,
                    buffer: Vec::new(),
                    cut,
                });
                self.ordinal = Some(ordinal);
            }
            let current = self.current.as_mut().expect("opened history segment");
            if let Some(lf) = current.buffer.iter().position(|b| *b == b'\n') {
                let line = current.buffer.drain(..=lf).collect::<Vec<_>>();
                let range = Range {
                    ordinal: current.ordinal,
                    byte_offset: current.buffer_start,
                    byte_boundary: current.buffer_start + line.len() as u64,
                };
                current.buffer_start = range.byte_boundary;
                let event = checked_event(&line[..line.len() - 1])?;
                if event.protocol != NG_PROTOCOL
                    || event.generation_id != *self.store.generation_id()
                    || event.sequence <= current.start.before.sequence
                    || (event.previous_digest.is_none() != (event.sequence == 1))
                    || current
                        .seal
                        .as_ref()
                        .is_some_and(|s| event.sequence > s.prefix.through.sequence)
                {
                    return Err(failure(
                        "history event identity is outside its retained segment",
                    ));
                }
                if let Some(before) = &current.cut {
                    if before.sequence.checked_add(1) != Some(event.sequence)
                        || event.previous_digest != before.event_digest
                    {
                        return Err(failure("selected history events are not consecutive"));
                    }
                }
                let through = Cut {
                    sequence: event.sequence,
                    event_digest: Some(event.event_digest.clone()),
                    encoded_byte_count: current
                        .start
                        .before
                        .encoded_byte_count
                        .checked_add(range.byte_boundary)
                        .ok_or_else(|| failure("history encoded byte count overflow"))?,
                };
                // At an observed closed-segment endpoint, the last real event
                // must agree with the seal before crossing to the next segment.
                if range.byte_boundary == current.stamp.length
                    && current
                        .seal
                        .as_ref()
                        .is_some_and(|s| s.prefix.through != through)
                {
                    return Err(failure("history segment endpoint differs from its seal"));
                }
                current.cut = Some(through.clone());
                return Ok(Some(SegmentEventV1 {
                    event,
                    range,
                    through,
                }));
            }
            if current.offset < current.stop {
                let length = (current.stop - current.offset).min(READ_CHUNK);
                let bytes = self.store.ops.read_range(
                    &self.store.io_scope,
                    &self.store.segment_data_path_v1(current.ordinal),
                    current.offset,
                    length,
                )?;
                crate::history_index::record_canonical_range(bytes.len() as u64);
                if bytes.len() as u64 != length {
                    return Err(changed("short history segment range read"));
                }
                current.buffer.extend(bytes);
                current.offset += length;
                if current.buffer.len() as u64 > CANONICAL_CONTROL_MAX_BYTES
                    && !current.buffer.contains(&b'\n')
                {
                    return Err(failure("history event exceeds wire bound"));
                }
                continue;
            }
            let current = self.current.take().expect("finished history range");
            if !current.buffer.is_empty() {
                return Err(failure("history range ends in a partial canonical line"));
            }
            if self
                .store
                .io_scope
                .file_stamp(&self.store.segment_data_path_v1(current.ordinal))?
                != current.stamp
            {
                return Err(changed("history segment changed while read"));
            }
            if current.ordinal == self.through.ordinal {
                self.finished = true;
                return Ok(None);
            }
            let seal = current
                .seal
                .as_ref()
                .ok_or_else(|| failure("history cannot cross an unsealed segment"))?;
            if current.cut.as_ref() != Some(&seal.prefix.through) {
                return Err(failure("history crossing lacks its exact sealed endpoint"));
            }
            self.previous_end = Some(seal.prefix.through.clone());
        }
    }
    /// Finish the selected page only. Unread bytes are not a complete-prefix
    /// observation; the distinct return type cannot be passed as such a proof.
    pub(crate) fn finish(self) -> Result<SegmentHistoryReadSetV1, StoreError> {
        self.store.check_segment_history_read_set_v1(&self.set)?;
        self.store.check_segment_source_v1(&self.source)?;
        Ok(self.set)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        StoreRoot,
        artifact::ArtifactDraft,
        fsops::StdFileOps,
        ledger::{EventDraft, encode_event},
    };
    use keelume_model::{
        DeclaredRef, GenerationId, ModelSchemaVersion, Project, ProjectId, ValidatedText,
        artifact::ProjectInitBinding,
        canonical::{CanonicalJson, CanonicalPayload},
        declaration::DeclarationPayload,
    };
    use std::{fs, io::Write};

    pub(crate) fn fixture() -> (tempfile::TempDir, Store, WriterLease) {
        let root = tempfile::tempdir().unwrap();
        let initial = ArtifactDraft {
            protocol: NG_PROTOCOL.into(),
            generation_id: GenerationId::new(sha256(b"segment-boundary-fixture").as_str()).unwrap(),
            work_package_candidate_publication: None,
            plan_candidate_publication: None,
            project_init: Some(ProjectInitBinding {
                operation_id: sha256(b"initialize"),
                actor_reference: DeclaredRef::new("fixture/author").unwrap(),
                provenance: vec![],
            }),
            payload: DeclarationPayload::Project(Project {
                schema_version: ModelSchemaVersion::V1,
                id: ProjectId::new("SEG").unwrap(),
                name: ValidatedText::new("Segments").unwrap(),
            }),
            semantic_json: CanonicalJson::new(b"{}".to_vec()).unwrap(),
            markdown_body: "# Segments".into(),
        };
        let (store, lease) = Store::initialize_root_with_layout(
            StoreRoot::new(root.path().to_owned()),
            initial,
            Box::<StdFileOps>::default(),
            true,
        )
        .unwrap();
        (root, store, lease)
    }
    fn origin() -> Cut {
        Cut {
            sequence: 0,
            event_digest: None,
            encoded_byte_count: 0,
        }
    }
    fn line(store: &Store, cut: &Cut, padding: usize) -> (StoredEvent, Vec<u8>) {
        let draft = EventDraft {
            protocol: NG_PROTOCOL.into(),
            generation_id: store.generation_id().clone(),
            operation_id: sha256(format!("operation-{}", cut.sequence + 1).as_bytes()),
            actor: DeclaredRef::new("fixture/author").unwrap(),
            action: ValidatedText::new("fixture.segment").unwrap(),
            subjects: vec![],
            artifacts: vec![],
            payload: CanonicalPayload::new(
                canonical_value(&serde_json::json!({"padding":"x".repeat(padding)})).unwrap(),
            )
            .unwrap(),
        };
        let digest = draft.draft_digest().unwrap();
        encode_event(draft, digest, cut.sequence + 1, cut.event_digest.clone()).unwrap()
    }
    fn append(
        store: &Store,
        lease: &WriterLease,
        cut: &mut Cut,
        requested: Option<usize>,
    ) -> Range {
        let source = store.acquire_segment_source_v1().unwrap();
        let (event, bytes) = if let Some(length) = requested {
            let (_, empty) = line(store, cut, 0);
            let result = line(store, cut, length - empty.len());
            assert_eq!(result.1.len(), length);
            result
        } else {
            line(store, cut, 0)
        };
        let (_, range) = store
            .append_segment_line_v1(lease, &source, cut, &bytes)
            .unwrap();
        *cut = Cut {
            sequence: event.sequence,
            event_digest: Some(event.event_digest),
            encoded_byte_count: cut.encoded_byte_count + bytes.len() as u64,
        };
        range
    }
    fn drain(
        store: &Store,
        source: &SegmentSourceV1,
        from: Position,
        partial: bool,
    ) -> Result<
        (
            Vec<SegmentEventV1>,
            SegmentReadSetV1,
            Option<SegmentPartialV1>,
        ),
        StoreError,
    > {
        let mut reader = store.segment_reader_v1(
            source,
            from,
            Position {
                ordinal: source.head.active.ordinal,
                byte_boundary: source.active_stamp.length,
            },
            partial,
        )?;
        let mut events = Vec::new();
        while let Some(event) = reader.next_event()? {
            events.push(event);
        }
        let (set, partial) = reader.finish()?;
        Ok((events, set, partial))
    }
    #[test]
    fn exact_wire_and_segment_bounds_rotate_without_reusing_logical_counter_as_offset() {
        let (_root, store, lease) = fixture();
        let mut cut = origin();
        for sequence in 1..=16 {
            let range = append(
                &store,
                &lease,
                &mut cut,
                Some(CANONICAL_CONTROL_MAX_BYTES as usize),
            );
            assert_eq!(range.ordinal, 0);
            assert_eq!(range.byte_boundary, sequence * CANONICAL_CONTROL_MAX_BYTES);
        }
        let full = store.acquire_segment_source_v1().unwrap();
        assert_eq!(full.active_stamp.length, CANONICAL_SEGMENT_MAX_BYTES);
        let (events, _, partial) = drain(
            &store,
            &full,
            Position {
                ordinal: 0,
                byte_boundary: 0,
            },
            false,
        )
        .unwrap();
        assert_eq!(events.len(), 16);
        assert!(partial.is_none());
        assert_eq!(events.last().unwrap().through, cut);
        drop(events);
        let (oversized, bytes) = line(&store, &cut, CANONICAL_CONTROL_MAX_BYTES as usize);
        assert!(bytes.len() as u64 > CANONICAL_CONTROL_MAX_BYTES);
        let rejected = store
            .append_segment_line_v1(&lease, &full, &cut, &bytes)
            .unwrap_err();
        assert_eq!(rejected.observation(), AppendObservation::NotStarted);
        assert_eq!(store.acquire_segment_source_v1().unwrap().head, full.head);
        drop(oversized);
        let range = append(&store, &lease, &mut cut, None);
        assert_eq!(range.ordinal, 1);
        assert_eq!(range.byte_offset, 0);
        assert_eq!(
            cut.encoded_byte_count,
            CANONICAL_SEGMENT_MAX_BYTES + range.byte_boundary
        );
        assert!(store.check_segment_source_v1(&full).is_err());
        let source = store.acquire_segment_source_v1().unwrap();
        let (events, _, _) = drain(
            &store,
            &source,
            Position {
                ordinal: 0,
                byte_boundary: 0,
            },
            false,
        )
        .unwrap();
        assert_eq!(events.len(), 17);
        assert_eq!(events.last().unwrap().through, cut);
    }
    #[test]
    fn pending_rotation_reuses_durable_seal_and_next_empty_segment() {
        let (_root, store, lease) = fixture();
        let mut cut = origin();
        append(&store, &lease, &mut cut, None);
        let old = store.acquire_segment_source_v1().unwrap();
        let old_head = fs::read(store.segment_head_path_v1()).unwrap();
        let advanced = store.start_fresh_segment_v1(&lease, &old, &cut).unwrap();
        assert_eq!(advanced.head.active.ordinal, 1);
        assert_eq!(advanced.head.active.before, cut);
        let stable = store
            .start_fresh_segment_v1(&lease, &advanced, &cut)
            .unwrap();
        assert_eq!(stable.head, advanced.head);
        assert_eq!(stable.head_stamp, advanced.head_stamp);
        // Synthetic crash image: the real producer's seal and empty next file
        // survived, while the previous durable head remained authoritative.
        fs::write(store.segment_head_path_v1(), old_head).unwrap();
        let pending = store.acquire_segment_source_v1().unwrap();
        assert!(pending.pending_seal.is_some());
        assert!(store.check_segment_source_v1(&old).is_err());
        let seal_before = fs::read(store.root.as_path().join(seal_relative(0))).unwrap();
        let resumed = store
            .start_fresh_segment_v1(&lease, &pending, &cut)
            .unwrap();
        assert_eq!(resumed.head, advanced.head);
        assert_eq!(
            fs::read(store.root.as_path().join(seal_relative(0))).unwrap(),
            seal_before
        );
        let range = append(&store, &lease, &mut cut, None);
        assert_eq!(range.ordinal, 1);
        assert_eq!(range.byte_offset, 0);
    }
    #[test]
    fn bounded_page_finishes_hash_and_retains_source_guard_for_unread_suffix() {
        let (_root, store, lease) = fixture();
        let mut cut = origin();
        append(&store, &lease, &mut cut, None);
        append(&store, &lease, &mut cut, None);
        let source = store.acquire_segment_source_v1().unwrap();
        store.start_fresh_segment_v1(&lease, &source, &cut).unwrap();
        let source = store.acquire_segment_source_v1().unwrap();
        let mut reader = store
            .segment_reader_v1(
                &source,
                Position {
                    ordinal: 0,
                    byte_boundary: 0,
                },
                Position {
                    ordinal: 1,
                    byte_boundary: 0,
                },
                false,
            )
            .unwrap();
        let first = reader.next_event().unwrap().unwrap();
        assert_eq!(first.event.sequence, 1);
        let (set, partial) = reader.finish_prefix().unwrap();
        assert!(partial.is_none());
        assert_eq!(set.prefixes[&0].through.sequence, 2);
        let path = store.segment_data_path_v1(0);
        let mut bytes = fs::read(&path).unwrap();
        let at = first.range.byte_boundary as usize + 10;
        bytes[at] ^= 1;
        fs::write(&path, bytes).unwrap();
        assert!(store.check_segment_read_set_v1(&set).is_err());
        assert!(
            drain(
                &store,
                &source,
                Position {
                    ordinal: 0,
                    byte_boundary: 0
                },
                false
            )
            .is_err()
        );
    }
    #[test]
    fn partial_tail_is_active_local_and_never_a_sealed_repair_candidate() {
        let (_root, store, lease) = fixture();
        let mut cut = origin();
        append(&store, &lease, &mut cut, None);
        let source = store.acquire_segment_source_v1().unwrap();
        store.start_fresh_segment_v1(&lease, &source, &cut).unwrap();
        let range = append(&store, &lease, &mut cut, None);
        let active = store.segment_data_path_v1(1);
        fs::OpenOptions::new()
            .append(true)
            .open(&active)
            .unwrap()
            .write_all(b"partial")
            .unwrap();
        let source = store.acquire_segment_source_v1().unwrap();
        let (events, _, partial) = drain(
            &store,
            &source,
            Position {
                ordinal: 1,
                byte_boundary: 0,
            },
            true,
        )
        .unwrap();
        assert_eq!(events.len(), 1);
        let partial = partial.unwrap();
        assert_eq!(partial.ordinal, 1);
        assert_eq!(partial.truncate_to, range.byte_boundary);
        assert_ne!(partial.truncate_to, cut.encoded_byte_count);
        assert_eq!(partial.suffix_digest, sha256(b"partial"));
        assert!(
            drain(
                &store,
                &source,
                Position {
                    ordinal: 1,
                    byte_boundary: 0
                },
                false
            )
            .is_err()
        );
        fs::OpenOptions::new()
            .append(true)
            .open(store.segment_data_path_v1(0))
            .unwrap()
            .write_all(b"partial")
            .unwrap();
        assert!(
            drain(
                &store,
                &source,
                Position {
                    ordinal: 0,
                    byte_boundary: 0
                },
                true
            )
            .is_err()
        );
    }
    #[test]
    fn physical_resume_cannot_skip_past_the_end_of_an_earlier_segment() {
        let (_root, store, lease) = fixture();
        let mut cut = origin();
        let range = append(&store, &lease, &mut cut, None);
        let source = store.acquire_segment_source_v1().unwrap();
        store.start_fresh_segment_v1(&lease, &source, &cut).unwrap();
        let source = store.acquire_segment_source_v1().unwrap();
        let mut reader = store
            .segment_reader_v1(
                &source,
                Position {
                    ordinal: 0,
                    byte_boundary: range.byte_boundary + 1,
                },
                Position {
                    ordinal: 1,
                    byte_boundary: 0,
                },
                false,
            )
            .unwrap();
        assert!(reader.next_event().is_err());
    }
}
