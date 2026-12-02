//! Rebuildable event locators. No domain eligibility, receipt or owner policy.

use std::{collections::BTreeMap, path::Path};

use keelume_model::{
    AttemptId, EvidenceId, FindingId, ObjectRef, PlanId, Revision, Sha256Digest, SurveyId,
    WorkPackageId, artifact::ArtifactRef, canonical::CanonicalPayload, event::StoredEvent,
};
use serde::{Deserialize, Serialize};

use crate::{
    digest::sha256,
    error::{StoreError, StoreErrorCode},
    event_codec::{canonical_value, decode_stored_event, draft_preimage, stored_preimage},
    fsops::{FileOps, IoScope},
};

const BUCKET_COUNT: usize = 256;

/// Opt-in, thread-local diagnostic work, not physical disk I/O or authority.
/// The scope may include multiple Store handles used by one synchronous request.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct HistoryReadWork {
    pub summary_scans: u64,
    pub checked_bucket_reads: u64,
    pub checked_bucket_bytes: u64,
    pub decoded_rows: u64,
    pub decoded_locator_rows: u64,
    pub generation_source_checks: u64,
    pub current_summary_bucket_reads: u64,
    pub current_summary_bucket_bytes: u64,
    pub canonical_range_reads: u64,
    pub canonical_range_bytes: u64,
}

thread_local! {
    static READ_WORK: std::cell::Cell<Option<HistoryReadWork>> = const { std::cell::Cell::new(None) };
}

/// No files, global configuration, or retained history. Not Send: a probe must
/// finish on the thread whose synchronous work it observes. Nested probes are
/// refused so a helper cannot silently reset the caller's measurement.
pub struct HistoryReadProbe(std::marker::PhantomData<std::rc::Rc<()>>);

impl HistoryReadProbe {
    pub fn start() -> Option<Self> {
        READ_WORK.with(|work| {
            if work.get().is_some() {
                return None;
            }
            work.set(Some(HistoryReadWork::default()));
            Some(Self(std::marker::PhantomData))
        })
    }

    pub fn snapshot(&self) -> HistoryReadWork {
        READ_WORK.with(|work| work.get().expect("probe owns this thread's measurement"))
    }
}

impl Drop for HistoryReadProbe {
    fn drop(&mut self) {
        READ_WORK.with(|work| work.set(None));
    }
}

fn record_read_work(delta: HistoryReadWork) {
    READ_WORK.with(|work| {
        if let Some(mut current) = work.get() {
            current.summary_scans += delta.summary_scans;
            current.checked_bucket_reads += delta.checked_bucket_reads;
            current.checked_bucket_bytes += delta.checked_bucket_bytes;
            current.decoded_rows += delta.decoded_rows;
            current.decoded_locator_rows += delta.decoded_locator_rows;
            current.generation_source_checks += delta.generation_source_checks;
            current.current_summary_bucket_reads += delta.current_summary_bucket_reads;
            current.current_summary_bucket_bytes += delta.current_summary_bucket_bytes;
            current.canonical_range_reads += delta.canonical_range_reads;
            current.canonical_range_bytes += delta.canonical_range_bytes;
            work.set(Some(current));
        }
    });
}

pub(crate) fn record_generation_source_check() {
    record_read_work(HistoryReadWork {
        generation_source_checks: 1,
        ..HistoryReadWork::default()
    });
}

pub(crate) fn record_canonical_range(bytes: u64) {
    record_read_work(HistoryReadWork {
        canonical_range_reads: 1,
        canonical_range_bytes: bytes,
        ..HistoryReadWork::default()
    });
}

/// Engine-produced rebuild inputs. Store checks source coordinates and subject,
/// not the meaning or completeness of an owner's opaque summary payload.
pub struct AttemptSummarySeedEntry {
    /// App renderer units; None means this producer did not observe pagination.
    pub history_units: Option<u64>,
    pub attempt_id: AttemptId,
    pub event_sequence: u64,
    pub payload: CanonicalPayload,
}

/// None at the publication boundary means the owner was not observed; it is
/// different from an explicit checked Unchanged result.
pub enum AttemptSummaryDelta {
    Unchanged,
    Changed {
        history_units: Option<u64>,
        attempt_id: AttemptId,
        payload: CanonicalPayload,
    },
}

/// Full revision identity, including category. Surveys intentionally have no
/// event subject; their source is the exact artifact-bearing event instead.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum PlanningRevisionKey {
    Plan {
        plan_id: PlanId,
        revision: Revision,
    },
    Survey {
        survey_id: SurveyId,
        revision: Revision,
    },
}

#[derive(Clone, Debug)]
pub struct PlanningRevisionSummary {
    pub key: PlanningRevisionKey,
    pub event_sequence: u64,
    pub artifact: ArtifactRef,
    pub payload: CanonicalPayload,
}

/// Some(empty rows, no last event) explicitly certifies an observed empty
/// owner. None never does. The last owner event may be a row-free selection.
pub struct PlanningSummarySeed<'a> {
    pub revisions: &'a [PlanningRevisionSummary],
    pub last_event_sequence: Option<u64>,
}

pub enum PlanningSummaryDelta<'a> {
    Unchanged,
    Observed {
        revision: Option<&'a PlanningRevisionSummary>,
    },
}

/// Root-only WorkPackageSpec inputs. Revision roots are immutable; Review keys select
/// their latest result at the requested cut. Neither carries domain authority.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum WorkPackageSpecSummaryKey {
    Revision {
        work_package_id: WorkPackageId,
        revision: Revision,
    },
    Review {
        candidate_root: Sha256Digest,
        packet_root: Sha256Digest,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkPackageSpecRootSummary {
    pub key: WorkPackageSpecSummaryKey,
    pub event_sequence: u64,
    pub root: Sha256Digest,
}

/// The checked owner supplies every revision root and current Review tip.
/// Some(empty, None) is known-empty; absence is never an empty-owner proof.
pub struct WorkPackageSpecSummarySeed<'a> {
    pub roots: &'a [WorkPackageSpecRootSummary],
    pub last_event_sequence: Option<u64>,
}

pub enum WorkPackageSpecSummaryDelta<'a> {
    Unchanged,
    Observed(&'a WorkPackageSpecRootSummary),
}

#[derive(Debug)]
pub struct WorkPackageSpecSummaryAnchor {
    pub sequence: u64,
    pub event_digest: Sha256Digest,
    pub operation_id: Sha256Digest,
}

#[derive(Debug)]
pub struct WorkPackageSpecSummaryRows {
    pub roots: Vec<WorkPackageSpecRootSummary>,
    pub last_event: Option<WorkPackageSpecSummaryAnchor>,
    locators: BTreeMap<WorkPackageSpecSummaryKey, Locator>,
    anchor_locator: Option<Locator>,
}

/// Concrete owner observations, not an extensible policy/cache registry.
/// Finding payloads remain opaque here: active classification and roots are
/// checked by the Engine owner, not inferred from index presence.
pub struct FindingSummarySeedEntry {
    pub finding_id: FindingId,
    pub event_sequence: u64,
    pub payload: CanonicalPayload,
}

pub struct FindingSummarySeed<'a> {
    pub tips: &'a [FindingSummarySeedEntry],
    pub last_event_sequence: Option<u64>,
}

pub enum FindingSummaryDelta<'a> {
    Unchanged,
    Observed(&'a FindingSummarySeedEntry),
}

#[derive(Debug)]
pub struct FindingSummaryTip {
    locator: Locator,
    finding_id: FindingId,
    event_sequence: u64,
    event_digest: Sha256Digest,
    payload: CanonicalPayload,
}

impl FindingSummaryTip {
    pub fn finding_id(&self) -> &FindingId {
        &self.finding_id
    }
    pub fn event_sequence(&self) -> u64 {
        self.event_sequence
    }
    pub fn event_digest(&self) -> &Sha256Digest {
        &self.event_digest
    }
    pub fn payload(&self) -> &CanonicalPayload {
        &self.payload
    }
}

/// Immutable Evidence descriptors, not proof eligibility or record bodies.
pub struct EvidenceSummarySeedEntry {
    pub evidence_id: EvidenceId,
    pub event_sequence: u64,
    pub payload: CanonicalPayload,
    pub history_units: u64,
}
pub struct EvidenceSummarySeed<'a> {
    pub records: &'a [EvidenceSummarySeedEntry],
}
pub enum EvidenceSummaryDelta<'a> {
    Unchanged,
    Observed(&'a EvidenceSummarySeedEntry),
}
#[derive(Debug)]
pub struct EvidenceSummaryRow {
    locator: Locator,
    evidence_id: EvidenceId,
    event_digest: Sha256Digest,
    payload: CanonicalPayload,
    history_units: u64,
}
impl EvidenceSummaryRow {
    pub fn history_units(&self) -> u64 {
        self.history_units
    }
    pub fn evidence_id(&self) -> &EvidenceId {
        &self.evidence_id
    }
    pub fn event_sequence(&self) -> u64 {
        self.locator.sequence
    }
    pub fn event_digest(&self) -> &Sha256Digest {
        &self.event_digest
    }
    pub fn payload(&self) -> &CanonicalPayload {
        &self.payload
    }
}

#[derive(Default)]
pub struct CurrentSummarySeed<'a> {
    /// Complete Engine-produced roots, one per canonical selection occurrence.
    /// Absence is unknown coverage, not an observed empty selection history.
    pub effective_folds: Option<&'a [EffectiveFoldSummary]>,
    pub attempts: Option<&'a [AttemptSummarySeedEntry]>,
    pub planning: Option<PlanningSummarySeed<'a>>,
    pub work_package_spec: Option<WorkPackageSpecSummarySeed<'a>>,
    pub findings: Option<FindingSummarySeed<'a>>,
    pub evidence: Option<EvidenceSummarySeed<'a>>,
    pub release: Option<&'a [ReleaseSummarySeedEntry]>,
}

#[derive(Default)]
pub struct CurrentSummaryDelta<'a> {
    pub effective_fold: Option<&'a EffectiveFoldDelta<'a>>,
    pub attempt: Option<&'a AttemptSummaryDelta>,
    pub planning: Option<&'a PlanningSummaryDelta<'a>>,
    pub work_package_spec: Option<&'a WorkPackageSpecSummaryDelta<'a>>,
    pub finding: Option<&'a FindingSummaryDelta<'a>>,
    pub evidence: Option<&'a EvidenceSummaryDelta<'a>>,
    pub release: Option<&'a ReleaseSummaryDelta<'a>>,
}

/// Opaque pure-owner result. Store checks coordinates and coverage, not carry
/// policy. These rows live in the existing history generation, never Current.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EffectiveFoldSummary {
    pub selection_sequence: u64,
    pub fold_root: Sha256Digest,
}

pub enum EffectiveFoldDelta<'a> {
    Unchanged,
    Observed(&'a EffectiveFoldSummary),
}

/// Release root descriptors: Store binds coordinates and complete namespace
/// coverage; only Engine validates reconciliation and record roots.
pub struct ReleaseSummarySeedEntry {
    pub event_sequence: u64,
    pub record_root: Sha256Digest,
    /// Opaque producer projection work count, not Store domain policy.
    pub history_units: u64,
}
pub enum ReleaseSummaryDelta<'a> {
    Unchanged,
    Observed(&'a ReleaseSummarySeedEntry),
}
#[derive(Debug)]
pub struct ReleaseSummaryRow {
    locator: Locator,
    event_digest: Sha256Digest,
    record_root: Sha256Digest,
    history_units: u64,
}
impl ReleaseSummaryRow {
    pub fn history_units(&self) -> u64 {
        self.history_units
    }
    pub fn event_sequence(&self) -> u64 {
        self.locator.sequence
    }
    pub fn event_digest(&self) -> &Sha256Digest {
        &self.event_digest
    }
    pub fn record_root(&self) -> &Sha256Digest {
        &self.record_root
    }
}

#[derive(Debug)]
pub struct PlanningSummaryAnchor {
    pub sequence: u64,
    pub event_digest: Sha256Digest,
    pub operation_id: Sha256Digest,
}

#[derive(Debug)]
pub struct PlanningSummaryRows {
    pub revisions: Vec<PlanningRevisionSummary>,
    pub last_event: Option<PlanningSummaryAnchor>,
    pub effective_folds: Option<Vec<EffectiveFoldSummary>>,
    selection_locators: BTreeMap<u64, Locator>,
    anchor_locator: Option<Locator>,
}

pub enum SummaryCut {
    Checkpoint,
    Latest,
}

#[derive(Debug)]
pub struct AttemptSummaryTip {
    history_units: Option<u64>,
    attempt_id: AttemptId,
    event_sequence: u64,
    event_digest: Sha256Digest,
    payload: CanonicalPayload,
}

impl AttemptSummaryTip {
    pub fn history_units(&self) -> Option<u64> {
        self.history_units
    }
    pub fn attempt_id(&self) -> &AttemptId {
        &self.attempt_id
    }
    pub fn event_sequence(&self) -> u64 {
        self.event_sequence
    }
    pub fn event_digest(&self) -> &Sha256Digest {
        &self.event_digest
    }
    pub fn payload(&self) -> &CanonicalPayload {
        &self.payload
    }
}

/// Exact lookup keys, not a general-purpose cache key language.
pub enum HistoryKey<'a> {
    Operation(&'a Sha256Digest),
    CurrentOperation(&'a keelume_model::event::OperationAddress),
    Subject(&'a ObjectRef),
    FindingEvent(&'a FindingId),
}

impl HistoryKey<'_> {
    fn encoded(&self) -> Result<String, StoreError> {
        match self {
            Self::Operation(id) => Ok(format!("operation:{}", id.as_str())),
            Self::CurrentOperation(address) => Ok(format!(
                "operation-v3:{}",
                String::from_utf8(canonical_value(address)?).expect("canonical JSON is UTF-8")
            )),
            Self::FindingEvent(id) => Ok(format!("finding-event:{}", id.as_str())),
            Self::Subject(subject) => Ok(format!(
                "subject:{}",
                String::from_utf8(canonical_value(subject)?).expect("canonical JSON is UTF-8")
            )),
        }
    }

    fn matches(&self, event: &StoredEvent) -> bool {
        match self {
            Self::Operation(id) => event.operation_id == **id,
            Self::CurrentOperation(address) => {
                keelume_model::current::CurrentEventEnvelopeV1::from_payload(&event.payload)
                    .is_ok_and(|payload| {
                        payload.validate_event_identity(event).is_ok()
                            && payload.operation_address == **address
                    })
            }
            Self::FindingEvent(id) => {
                is_finding_event(event)
                    && event.subjects.contains(&ObjectRef::Finding {
                        finding_id: (*id).clone(),
                    })
            }
            Self::Subject(subject) => event.subjects.contains(subject),
        }
    }
}

// Untrusted disk data remains separate from the read module's sealed handle.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HistoryAnchor {
    pub generation_id: String,
    pub last_sequence: u64,
    pub last_digest: Option<String>,
    pub byte_boundary: u64,
    // Cache format v2: complete source metadata binding, not raw prefix SHA.
    pub source_inputs_digest: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct BucketHead {
    length: u64,
    digest: String,
}

impl BucketHead {
    fn for_bytes(bytes: &[u8]) -> Self {
        Self {
            length: bytes.len() as u64,
            digest: sha256(bytes).as_str().to_owned(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HistoryManifest {
    version: u64,
    anchor: HistoryAnchor,
    buckets: Vec<BucketHead>,
    membership: Vec<BucketHead>,
    // Complete latest summary rows, without standalone operation/subject
    // locator rows or superseded tips; each summary keeps its exact location.
    // Same history generation; not another authority or checkpoint history.
    summaries: Vec<BucketHead>,
    attempt_summary_base: Option<u64>,
    planning_summary_base: Option<u64>,
    effective_fold_base: Option<u64>,
    work_package_spec_summary_base: Option<u64>,
    finding_summary_base: Option<u64>,
    evidence_summary_base: Option<u64>,
    release_summary_base: Option<u64>,
}

impl HistoryManifest {
    /// Optional co-owner coverage is explicit in the bound manifest. A missing
    /// marker is unknown, never an empty summary set or a swallowed read error.
    pub(crate) fn observed_summary_cuts(&self) -> SummaryCuts {
        let cut = self.anchor.last_sequence;
        SummaryCuts {
            planning: self.planning_summary_base.map(|_| cut),
            work_package_spec: self.work_package_spec_summary_base.map(|_| cut),
            attempt: self.attempt_summary_base.map(|_| cut),
            finding: self.finding_summary_base.map(|_| cut),
            evidence: self.evidence_summary_base.map(|_| cut),
            release: self.release_summary_base.map(|_| cut),
        }
    }

    pub(crate) fn encoded_digest(&self) -> Result<Sha256Digest, StoreError> {
        Ok(sha256(&self.encode()?))
    }

    fn encode(&self) -> Result<Vec<u8>, StoreError> {
        canonical_value(&ManifestEnvelope {
            digest: sha256(&canonical_value(self)?).as_str().to_owned(),
            manifest: self.clone(),
        })
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ManifestEnvelope {
    manifest: HistoryManifest,
    digest: String,
}

// Dedicated reference membership, not event locators or domain summaries.
// Kept in the same history generation so current checkpoint rollover does not
// rewrite it and enumeration does not scan historical operation rows.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct MembershipRow {
    protocol: String,
    generation_id: String,
    path: String,
    raw_digest: String,
    content_digest: String,
    semantic_digest: String,
    first_sequence: u64,
}

#[derive(Clone, Serialize)]
struct MembershipEntry {
    #[serde(flatten)]
    reference: ArtifactRef,
    first_sequence: u64,
}

fn membership_candidates(
    directory: &Path,
    events: &[StoredEvent],
) -> Result<BTreeMap<usize, BTreeMap<String, MembershipEntry>>, StoreError> {
    let mut grouped = BTreeMap::<usize, BTreeMap<String, MembershipEntry>>::new();
    for (sequence, reference) in events.iter().flat_map(|event| {
        event
            .artifacts
            .iter()
            .map(move |reference| (event.sequence, reference))
    }) {
        let rows = grouped.entry(bucket(&reference.path)).or_default();
        match rows.get(&reference.path) {
            Some(old) if old.reference == *reference && old.first_sequence <= sequence => {}
            Some(_) => return Err(unavailable(directory, "conflicting artifact membership")),
            None => {
                rows.insert(
                    reference.path.clone(),
                    MembershipEntry {
                        reference: reference.clone(),
                        first_sequence: sequence,
                    },
                );
            }
        }
    }
    Ok(grouped)
}

fn decode_membership(
    path: &Path,
    index: usize,
    bytes: &[u8],
    expected_generation: &str,
) -> Result<BTreeMap<String, MembershipEntry>, StoreError> {
    let mut rows = BTreeMap::new();
    for line in bytes.split_inclusive(|byte| *byte == b'\n') {
        let body = line
            .strip_suffix(b"\n")
            .ok_or_else(|| unavailable(path, "partial membership row"))?;
        let row: MembershipRow =
            serde_json::from_slice(body).map_err(|error| unavailable(path, error.to_string()))?;
        let digest =
            |value| Sha256Digest::new(value).map_err(|error| unavailable(path, error.to_string()));
        if row.protocol != keelume_model::NG_PROTOCOL || row.generation_id != expected_generation {
            return Err(unavailable(
                path,
                "artifact membership protocol or generation differs",
            ));
        }
        let reference = ArtifactRef {
            protocol: row.protocol,
            generation_id: keelume_model::GenerationId::new(row.generation_id)
                .map_err(|error| unavailable(path, error.to_string()))?,
            path: row.path,
            raw_digest: digest(row.raw_digest)?,
            content_digest: digest(row.content_digest)?,
            semantic_digest: digest(row.semantic_digest)?,
        };
        let entry = MembershipEntry {
            reference,
            first_sequence: row.first_sequence,
        };
        if entry.first_sequence == 0
            || canonical_value(&entry)? != body
            || bucket(&entry.reference.path) != index
            || rows.insert(entry.reference.path.clone(), entry).is_some()
        {
            return Err(unavailable(path, "invalid or duplicate membership row"));
        }
    }
    Ok(rows)
}

fn membership_additions(
    path: &Path,
    previous: &BTreeMap<String, MembershipEntry>,
    candidates: &BTreeMap<String, MembershipEntry>,
) -> Result<Vec<u8>, StoreError> {
    let mut bytes = Vec::new();
    for (key, reference) in candidates {
        match previous.get(key) {
            Some(old)
                if old.reference == reference.reference
                    && old.first_sequence <= reference.first_sequence => {}
            Some(_) => return Err(unavailable(path, "conflicting artifact membership")),
            None => {
                bytes.extend(canonical_value(reference)?);
                bytes.push(b'\n');
            }
        }
    }
    Ok(bytes)
}

/// None enumerates the complete membership; Some reads only the owning bucket.
/// Both routes check the same bucket format/digest. The point caller must still
/// select the exact path: hash-bucket membership alone is not a match.
pub(crate) fn artifact_references(
    ops: &dyn FileOps,
    scope: &IoScope,
    directory: &Path,
    manifest: &HistoryManifest,
    selected_path: Option<&str>,
    as_of_sequence: u64,
) -> Result<BTreeMap<String, ArtifactRef>, StoreError> {
    if as_of_sequence > manifest.anchor.last_sequence {
        return Err(unavailable(
            directory,
            "membership cut is beyond generation",
        ));
    }
    let mut references = BTreeMap::new();
    let selected_bucket = selected_path.map(bucket);
    for (index, head) in manifest.membership.iter().enumerate() {
        if selected_bucket.is_some_and(|selected| index != selected) {
            continue;
        }
        let path = directory.join(format!("artifact-{index:02x}.jsonl"));
        let bytes = checked_bucket(ops, scope, &path, head)?;
        for (key, entry) in decode_membership(&path, index, &bytes, &manifest.anchor.generation_id)?
        {
            if entry.first_sequence > manifest.anchor.last_sequence {
                return Err(unavailable(&path, "membership is beyond generation"));
            }
            if entry.first_sequence <= as_of_sequence {
                references.insert(key, entry.reference);
            }
        }
    }
    Ok(references)
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Locator {
    key: String,
    sequence: u64,
    offset: u64,
    length: u64,
    previous_digest: Option<String>,
    event_digest: String,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum HistoryRow {
    Locator(Locator),
    ReleaseSummary {
        locator: Locator,
        record_root: String,
        history_units: u64,
    },
    EvidenceSummary {
        locator: Locator,
        evidence_id: String,
        payload: serde_json::Value,
        history_units: u64,
    },
    FindingSummary {
        locator: Locator,
        finding_id: String,
        payload: serde_json::Value,
    },
    AttemptSummary {
        history_units: Option<u64>,
        locator: Locator,
        attempt_id: String,
        payload: serde_json::Value,
    },
    PlanningRevision {
        locator: Locator,
        revision: PlanningRevisionWire,
        payload: serde_json::Value,
    },
    PlanningAnchor {
        locator: Locator,
        operation_id: String,
    },
    PlanningSelection {
        locator: Locator,
        effective_fold_root: Option<String>,
    },
    WorkPackageSpecRoot {
        locator: Locator,
        key: WorkPackageSpecKeyWire,
        root: String,
    },
    WorkPackageSpecAnchor {
        locator: Locator,
        operation_id: String,
    },
}

impl HistoryRow {
    fn locator(&self) -> &Locator {
        match self {
            Self::Locator(locator)
            | Self::ReleaseSummary { locator, .. }
            | Self::EvidenceSummary { locator, .. }
            | Self::FindingSummary { locator, .. }
            | Self::AttemptSummary { locator, .. }
            | Self::PlanningRevision { locator, .. }
            | Self::PlanningAnchor { locator, .. }
            | Self::PlanningSelection { locator, .. }
            | Self::WorkPackageSpecRoot { locator, .. }
            | Self::WorkPackageSpecAnchor { locator, .. } => locator,
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PlanningRevisionWire {
    protocol: String,
    generation_id: String,
    category: String,
    id: String,
    revision: u64,
    artifact_path: String,
    raw_digest: String,
    content_digest: String,
    semantic_digest: String,
}

impl PlanningRevisionWire {
    fn from_summary(summary: &PlanningRevisionSummary) -> Self {
        let (category, id, revision) = match &summary.key {
            PlanningRevisionKey::Plan { plan_id, revision } => ("plan", plan_id.as_str(), revision),
            PlanningRevisionKey::Survey {
                survey_id,
                revision,
            } => ("survey", survey_id.as_str(), revision),
        };
        Self {
            protocol: summary.artifact.protocol.clone(),
            generation_id: summary.artifact.generation_id.as_str().into(),
            category: category.into(),
            id: id.into(),
            revision: revision.get(),
            artifact_path: summary.artifact.path.clone(),
            raw_digest: summary.artifact.raw_digest.as_str().into(),
            content_digest: summary.artifact.content_digest.as_str().into(),
            semantic_digest: summary.artifact.semantic_digest.as_str().into(),
        }
    }

    fn key(&self, path: &Path) -> Result<PlanningRevisionKey, StoreError> {
        let revision =
            Revision::new(self.revision).map_err(|e| unavailable(path, e.to_string()))?;
        match self.category.as_str() {
            "plan" => Ok(PlanningRevisionKey::Plan {
                plan_id: PlanId::new(self.id.clone())
                    .map_err(|e| unavailable(path, e.to_string()))?,
                revision,
            }),
            "survey" => Ok(PlanningRevisionKey::Survey {
                survey_id: SurveyId::new(self.id.clone())
                    .map_err(|e| unavailable(path, e.to_string()))?,
                revision,
            }),
            _ => Err(unavailable(path, "unknown Planning revision category")),
        }
    }

    fn artifact(&self, path: &Path) -> Result<ArtifactRef, StoreError> {
        let digest =
            |value: &str| Sha256Digest::new(value).map_err(|e| unavailable(path, e.to_string()));
        if self.protocol != keelume_model::NG_PROTOCOL {
            return Err(unavailable(path, "unsupported Planning artifact protocol"));
        }
        Ok(ArtifactRef {
            protocol: self.protocol.clone(),
            generation_id: keelume_model::GenerationId::new(self.generation_id.clone())
                .map_err(|error| unavailable(path, error.to_string()))?,
            path: self.artifact_path.clone(),
            raw_digest: digest(&self.raw_digest)?,
            content_digest: digest(&self.content_digest)?,
            semantic_digest: digest(&self.semantic_digest)?,
        })
    }

    fn encoded_key(&self) -> String {
        format!(
            "planning-revision:{}:{}:{}",
            self.category, self.id, self.revision
        )
    }
}

const PLANNING_ANCHOR_KEY: &str = "planning-last-event";
const PLANNING_SELECTION_ACTION: &str = "keelume.planning.plan.selected.v1";
fn planning_selection_key(sequence: u64) -> String {
    format!("planning-selection:{sequence}")
}
const TASK_SPEC_ANCHOR_KEY: &str = "work_package-spec-last-event";

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum WorkPackageSpecKeyWire {
    Revision {
        work_package_id: String,
        revision: u64,
    },
    Review {
        candidate_root: String,
        packet_root: String,
    },
}

impl WorkPackageSpecKeyWire {
    fn from_key(key: &WorkPackageSpecSummaryKey) -> Self {
        match key {
            WorkPackageSpecSummaryKey::Revision {
                work_package_id,
                revision,
            } => Self::Revision {
                work_package_id: work_package_id.as_str().into(),
                revision: revision.get(),
            },
            WorkPackageSpecSummaryKey::Review {
                candidate_root,
                packet_root,
            } => Self::Review {
                candidate_root: candidate_root.as_str().into(),
                packet_root: packet_root.as_str().into(),
            },
        }
    }

    fn key(&self, path: &Path) -> Result<WorkPackageSpecSummaryKey, StoreError> {
        match self {
            Self::Revision {
                work_package_id,
                revision,
            } => Ok(WorkPackageSpecSummaryKey::Revision {
                work_package_id: WorkPackageId::new(work_package_id.clone())
                    .map_err(|e| unavailable(path, e.to_string()))?,
                revision: Revision::new(*revision).map_err(|e| unavailable(path, e.to_string()))?,
            }),
            Self::Review {
                candidate_root,
                packet_root,
            } => Ok(WorkPackageSpecSummaryKey::Review {
                candidate_root: Sha256Digest::new(candidate_root)
                    .map_err(|e| unavailable(path, e.to_string()))?,
                packet_root: Sha256Digest::new(packet_root)
                    .map_err(|e| unavailable(path, e.to_string()))?,
            }),
        }
    }

    fn encoded_key(&self) -> String {
        match self {
            Self::Revision {
                work_package_id,
                revision,
            } => {
                format!("work_package-spec-revision:{work_package_id}:{revision}")
            }
            Self::Review {
                candidate_root,
                packet_root,
            } => format!("work_package-spec-review:{candidate_root}:{packet_root}"),
        }
    }
}

fn summary_key(attempt_id: &AttemptId) -> String {
    format!("attempt-summary:{}", attempt_id.as_str())
}

fn finding_summary_key(finding_id: &FindingId) -> String {
    format!("finding-summary:{}", finding_id.as_str())
}

fn evidence_summary_key(id: &EvidenceId) -> String {
    format!("evidence-summary:{}", id.as_str())
}

fn bucket(key: &str) -> usize {
    let digest = sha256(key.as_bytes());
    usize::from_str_radix(&digest.as_str()[7..9], 16).expect("SHA256 hex prefix")
}

fn unavailable(path: &Path, detail: impl Into<String>) -> StoreError {
    StoreError::at_path(StoreErrorCode::RecoveryRequired, path, detail)
}

/// Full rebuild only. Normal append must extend bucket prefixes, not call this
/// producer or rewrite the complete operation map.
pub(crate) fn rebuild_with_summaries(
    ops: &dyn FileOps,
    scope: &IoScope,
    directory: &Path,
    anchor: HistoryAnchor,
    events: &[StoredEvent],
    ledger_bytes: &[u8],
    summaries: &CurrentSummarySeed<'_>,
) -> Result<HistoryManifest, StoreError> {
    if keelume_model::GenerationId::new(anchor.generation_id.clone()).is_err()
        || events.iter().any(|event| {
            event.protocol != keelume_model::NG_PROTOCOL
                || event.generation_id.as_str() != anchor.generation_id
        })
    {
        return Err(unavailable(
            directory,
            "history rebuild crosses governance generations",
        ));
    }
    let mut buckets = encode_buckets(
        directory,
        0,
        events,
        ledger_bytes,
        summaries.attempts.unwrap_or_default(),
        summaries.planning.as_ref(),
        summaries.work_package_spec.as_ref(),
        summaries.findings.as_ref(),
        summaries.evidence.as_ref(),
        summaries.release,
        summaries.effective_folds,
    )?;
    if ledger_bytes.len() as u64 != anchor.byte_boundary {
        return Err(unavailable(
            directory,
            "history rebuild prefix is incomplete",
        ));
    }
    let mut heads = Vec::with_capacity(BUCKET_COUNT);
    let candidates = membership_candidates(directory, events)?;
    let mut membership = Vec::with_capacity(BUCKET_COUNT);
    let mut summary_heads = Vec::with_capacity(BUCKET_COUNT);
    for index in 0..BUCKET_COUNT {
        let bytes = buckets.remove(&index).unwrap_or_default();
        let path = directory.join(format!("{index:02x}.jsonl"));
        let compact = encode_summary_rows(&collect_summary_rows(&path, index, &anchor, &bytes)?)?;
        ops.atomic_replace(
            scope,
            directory,
            &directory.join(format!("summary-{index:02x}.jsonl")),
            &compact,
        )?;
        summary_heads.push(BucketHead::for_bytes(&compact));
        ops.atomic_replace(scope, directory, &path, &bytes)?;
        heads.push(BucketHead {
            length: bytes.len() as u64,
            digest: sha256(&bytes).as_str().to_owned(),
        });
        let path = directory.join(format!("artifact-{index:02x}.jsonl"));
        let bytes = match candidates.get(&index) {
            Some(rows) => membership_additions(&path, &BTreeMap::new(), rows)?,
            None => Vec::new(),
        };
        ops.atomic_replace(scope, directory, &path, &bytes)?;
        membership.push(BucketHead {
            length: bytes.len() as u64,
            digest: sha256(&bytes).as_str().to_owned(),
        });
    }
    ops.sync_dir(scope, directory)?;
    let manifest = HistoryManifest {
        version: 19,
        attempt_summary_base: summaries.attempts.map(|_| anchor.last_sequence),
        planning_summary_base: summaries.planning.as_ref().map(|_| anchor.last_sequence),
        effective_fold_base: summaries.effective_folds.map(|_| anchor.last_sequence),
        work_package_spec_summary_base: summaries
            .work_package_spec
            .as_ref()
            .map(|_| anchor.last_sequence),
        finding_summary_base: summaries.findings.as_ref().map(|_| anchor.last_sequence),
        evidence_summary_base: summaries.evidence.as_ref().map(|_| anchor.last_sequence),
        release_summary_base: summaries.release.map(|_| anchor.last_sequence),
        anchor,
        buckets: heads,
        membership,
        summaries: summary_heads,
    };
    publish(ops, scope, directory, &manifest)?;
    Ok(manifest)
}

fn encode_buckets(
    directory: &Path,
    mut offset: u64,
    events: &[StoredEvent],
    ledger_bytes: &[u8],
    summaries: &[AttemptSummarySeedEntry],
    planning: Option<&PlanningSummarySeed<'_>>,
    work_package_spec: Option<&WorkPackageSpecSummarySeed<'_>>,
    findings: Option<&FindingSummarySeed<'_>>,
    evidence: Option<&EvidenceSummarySeed<'_>>,
    release: Option<&[ReleaseSummarySeedEntry]>,
    effective_folds: Option<&[EffectiveFoldSummary]>,
) -> Result<BTreeMap<usize, Vec<u8>>, StoreError> {
    let mut buckets: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
    let mut fold_roots = BTreeMap::new();
    for row in effective_folds.unwrap_or_default() {
        if row.selection_sequence == 0
            || fold_roots
                .insert(row.selection_sequence, &row.fold_root)
                .is_some()
        {
            return Err(unavailable(
                directory,
                "duplicate or unbound effective fold",
            ));
        }
    }
    let mut by_sequence = BTreeMap::<u64, Vec<&AttemptSummarySeedEntry>>::new();
    let mut ids = std::collections::BTreeSet::new();
    for summary in summaries {
        if !ids.insert(&summary.attempt_id)
            || summary.event_sequence == 0
            || summary.history_units == Some(0)
        {
            return Err(unavailable(
                directory,
                "duplicate or unbound Attempt summary seed",
            ));
        }
        by_sequence
            .entry(summary.event_sequence)
            .or_default()
            .push(summary);
    }
    let mut planning_rows = BTreeMap::new();
    let mut planning_keys = std::collections::BTreeSet::new();
    let mut planning_anchor = planning.and_then(|seed| seed.last_event_sequence);
    if let Some(seed) = planning {
        let last = events
            .iter()
            .rev()
            .find(|event| event.action.as_str().starts_with("keelume.planning."));
        if seed.last_event_sequence != last.map(|event| event.sequence) {
            return Err(unavailable(
                directory,
                "Planning anchor is not the last owner event",
            ));
        }
    }
    if planning_anchor == Some(0) {
        return Err(unavailable(directory, "unbound Planning anchor"));
    }
    for row in planning.map(|seed| seed.revisions).unwrap_or_default() {
        if row.event_sequence == 0
            || planning_anchor.is_none_or(|anchor| row.event_sequence > anchor)
            || !planning_keys.insert(&row.key)
            || planning_rows.insert(row.event_sequence, row).is_some()
        {
            return Err(unavailable(
                directory,
                "duplicate or unbound Planning revision seed",
            ));
        }
    }
    let mut work_package_spec_rows = BTreeMap::new();
    let mut work_package_spec_keys = std::collections::BTreeSet::new();
    let mut work_package_spec_anchor = work_package_spec.and_then(|seed| seed.last_event_sequence);
    if let Some(seed) = work_package_spec {
        // Namespace routing, not domain policy. A caller cannot certify an
        // empty owner or choose an earlier/non-owner anchor in this source.
        let last = events.iter().rev().find(|event| {
            event
                .action
                .as_str()
                .starts_with("keelume.work_package_spec.")
        });
        if seed.last_event_sequence != last.map(|event| event.sequence)
            || seed
                .last_event_sequence
                .is_some_and(|last| !seed.roots.iter().any(|row| row.event_sequence == last))
        {
            return Err(unavailable(
                directory,
                "WorkPackageSpec anchor is not the last owner event",
            ));
        }
        for row in seed.roots {
            if row.event_sequence == 0
                || work_package_spec_anchor.is_none_or(|last| row.event_sequence > last)
                || !work_package_spec_keys.insert(&row.key)
                || work_package_spec_rows
                    .insert(row.event_sequence, row)
                    .is_some()
            {
                return Err(unavailable(
                    directory,
                    "duplicate or unbound WorkPackageSpec root seed",
                ));
            }
        }
    }
    let mut finding_rows = BTreeMap::new();
    if let Some(seed) = findings {
        let last = events.iter().rev().find(|event| is_finding_event(event));
        if seed.last_event_sequence != last.map(|event| event.sequence)
            || seed.tips.iter().map(|row| row.event_sequence).max() != seed.last_event_sequence
        {
            return Err(unavailable(
                directory,
                "Finding tips do not cover the last owner event",
            ));
        }
        let mut ids = std::collections::BTreeSet::new();
        for row in seed.tips {
            if row.event_sequence == 0
                || !ids.insert(&row.finding_id)
                || finding_rows.insert(row.event_sequence, row).is_some()
            {
                return Err(unavailable(
                    directory,
                    "duplicate or unbound Finding summary seed",
                ));
            }
        }
    }
    let mut evidence_rows = BTreeMap::new();
    if let Some(seed) = evidence {
        let mut ids = std::collections::BTreeSet::new();
        for row in seed.records {
            if row.event_sequence == 0
                || row.history_units == 0
                || !ids.insert(&row.evidence_id)
                || evidence_rows.insert(row.event_sequence, row).is_some()
            {
                return Err(unavailable(
                    directory,
                    "duplicate or unbound Evidence summary seed",
                ));
            }
        }
        // Coverage includes every Evidence event in this verified prefix/suffix.
        if events
            .iter()
            .filter(|event| is_evidence_event(event))
            .map(|event| event.sequence)
            .collect::<Vec<_>>()
            != evidence_rows.keys().copied().collect::<Vec<_>>()
        {
            return Err(unavailable(
                directory,
                "Evidence descriptors do not cover every owner event",
            ));
        }
    }
    let mut release_rows = BTreeMap::new();
    if let Some(rows) = release {
        for row in rows {
            if row.event_sequence == 0
                || row.history_units == 0
                || release_rows.insert(row.event_sequence, row).is_some()
            {
                return Err(unavailable(
                    directory,
                    "duplicate or unbound Release summary",
                ));
            }
        }
        // Namespace coverage must not depend on valid subjects or known actions.
        if events
            .iter()
            .filter(|event| is_release_event(event))
            .map(|event| event.sequence)
            .collect::<Vec<_>>()
            != release_rows.keys().copied().collect::<Vec<_>>()
        {
            return Err(unavailable(
                directory,
                "Release summaries do not cover every owner event",
            ));
        }
    }
    let mut lines = ledger_bytes.split_inclusive(|byte| *byte == b'\n');
    for event in events {
        let line = lines.next().ok_or_else(|| {
            unavailable(directory, "checked event has no corresponding ledger line")
        })?;
        if line.strip_suffix(b"\n") != Some(canonical_value(event)?.as_slice()) {
            return Err(unavailable(
                directory,
                "history event and byte range differ",
            ));
        }
        let operation_key = if event.payload.as_value().get("payload_version").is_some() {
            let payload =
                keelume_model::current::CurrentEventEnvelopeV1::from_payload(&event.payload)
                    .map_err(|error| unavailable(directory, error.to_string()))?;
            payload
                .validate_event_identity(event)
                .map_err(|error| unavailable(directory, error.to_string()))?;
            HistoryKey::CurrentOperation(&payload.operation_address).encoded()?
        } else {
            HistoryKey::Operation(&event.operation_id).encoded()?
        };
        let mut keys = vec![operation_key];
        for subject in &event.subjects {
            keys.push(HistoryKey::Subject(subject).encoded()?);
            if is_finding_event(event)
                && let ObjectRef::Finding { finding_id } = subject
            {
                keys.push(HistoryKey::FindingEvent(finding_id).encoded()?);
            }
        }
        keys.sort();
        keys.dedup();
        for key in keys {
            let row = Locator {
                key,
                sequence: event.sequence,
                offset,
                length: line.len() as u64,
                previous_digest: event
                    .previous_digest
                    .as_ref()
                    .map(|id| id.as_str().to_owned()),
                event_digest: event.event_digest.as_str().to_owned(),
            };
            let bytes = buckets.entry(bucket(&row.key)).or_default();
            bytes.extend(canonical_value(&HistoryRow::Locator(row))?);
            bytes.push(b'\n');
        }
        for summary in by_sequence.remove(&event.sequence).unwrap_or_default() {
            if !event.subjects.contains(&ObjectRef::Attempt {
                attempt_id: summary.attempt_id.clone(),
            }) {
                return Err(unavailable(
                    directory,
                    "Attempt summary does not match the checked event subject",
                ));
            }
            let key = summary_key(&summary.attempt_id);
            let bucket_id = bucket(&key);
            let row = HistoryRow::AttemptSummary {
                history_units: summary.history_units,
                locator: Locator {
                    key,
                    sequence: event.sequence,
                    offset,
                    length: line.len() as u64,
                    previous_digest: event
                        .previous_digest
                        .as_ref()
                        .map(|id| id.as_str().to_owned()),
                    event_digest: event.event_digest.as_str().to_owned(),
                },
                attempt_id: summary.attempt_id.as_str().to_owned(),
                payload: summary.payload.value(),
            };
            let bytes = buckets.entry(bucket_id).or_default();
            bytes.extend(canonical_value(&row)?);
            bytes.push(b'\n');
        }
        let locator = |key| Locator {
            key,
            sequence: event.sequence,
            offset,
            length: line.len() as u64,
            previous_digest: event
                .previous_digest
                .as_ref()
                .map(|id| id.as_str().to_owned()),
            event_digest: event.event_digest.as_str().to_owned(),
        };
        if let Some(summary) = release_rows.remove(&event.sequence) {
            let key = release_summary_key(event.sequence);
            let bytes = buckets.entry(bucket(&key)).or_default();
            bytes.extend(canonical_value(&HistoryRow::ReleaseSummary {
                locator: locator(key),
                record_root: summary.record_root.as_str().into(),
                history_units: summary.history_units,
            })?);
            bytes.push(b'\n');
        }
        if let Some(summary) = evidence_rows.remove(&event.sequence) {
            if !is_evidence_event(event)
                || !event.subjects.contains(&ObjectRef::Evidence {
                    evidence_id: summary.evidence_id.clone(),
                })
            {
                return Err(unavailable(
                    directory,
                    "Evidence summary differs from event or subject",
                ));
            }
            let key = evidence_summary_key(&summary.evidence_id);
            let bytes = buckets.entry(bucket(&key)).or_default();
            bytes.extend(canonical_value(&HistoryRow::EvidenceSummary {
                locator: locator(key),
                evidence_id: summary.evidence_id.as_str().into(),
                payload: summary.payload.value(),
                history_units: summary.history_units,
            })?);
            bytes.push(b'\n');
        }
        if let Some(summary) = finding_rows.remove(&event.sequence) {
            if !is_finding_event(event)
                || !event.subjects.contains(&ObjectRef::Finding {
                    finding_id: summary.finding_id.clone(),
                })
            {
                return Err(unavailable(
                    directory,
                    "Finding summary differs from owner event or subject",
                ));
            }
            let key = finding_summary_key(&summary.finding_id);
            let bytes = buckets.entry(bucket(&key)).or_default();
            bytes.extend(canonical_value(&HistoryRow::FindingSummary {
                locator: locator(key),
                finding_id: summary.finding_id.as_str().into(),
                payload: summary.payload.value(),
            })?);
            bytes.push(b'\n');
        }
        if let Some(summary) = planning_rows.remove(&event.sequence) {
            if event.artifacts.as_slice() != std::slice::from_ref(&summary.artifact) {
                return Err(unavailable(
                    directory,
                    "Planning summary does not match the exact event artifact",
                ));
            }
            let revision = PlanningRevisionWire::from_summary(summary);
            let key = revision.encoded_key();
            let bytes = buckets.entry(bucket(&key)).or_default();
            bytes.extend(canonical_value(&HistoryRow::PlanningRevision {
                locator: locator(key),
                revision,
                payload: summary.payload.value(),
            })?);
            bytes.push(b'\n');
        }
        if planning_anchor == Some(event.sequence) {
            let bytes = buckets.entry(bucket(PLANNING_ANCHOR_KEY)).or_default();
            bytes.extend(canonical_value(&HistoryRow::PlanningAnchor {
                locator: locator(PLANNING_ANCHOR_KEY.into()),
                operation_id: event.operation_id.as_str().into(),
            })?);
            bytes.push(b'\n');
            planning_anchor = None;
        }
        // Structural occurrence inventory, not selection/approval policy.
        // Full rebuild and every observed successor use this same producer.
        if (planning.is_some() || effective_folds.is_some())
            && event.action.as_str() == PLANNING_SELECTION_ACTION
        {
            let root = fold_roots.remove(&event.sequence);
            if effective_folds.is_some() && root.is_none() {
                return Err(unavailable(
                    directory,
                    "effective fold occurrence is missing",
                ));
            }
            let key = planning_selection_key(event.sequence);
            let bytes = buckets.entry(bucket(&key)).or_default();
            bytes.extend(canonical_value(&HistoryRow::PlanningSelection {
                locator: locator(key),
                effective_fold_root: root.map(|root| root.as_str().to_owned()),
            })?);
            bytes.push(b'\n');
        }
        if let Some(summary) = work_package_spec_rows.remove(&event.sequence) {
            if !event
                .action
                .as_str()
                .starts_with("keelume.work_package_spec.")
            {
                return Err(unavailable(
                    directory,
                    "WorkPackageSpec root is not bound to its owner event",
                ));
            }
            if let WorkPackageSpecSummaryKey::Revision {
                work_package_id,
                revision,
            } = &summary.key
                && !event
                    .subjects
                    .contains(&ObjectRef::WorkPackageSpecRevision {
                        work_package_id: work_package_id.clone(),
                        revision: *revision,
                    })
            {
                return Err(unavailable(
                    directory,
                    "WorkPackageSpec revision differs from event subject",
                ));
            }
            let key = WorkPackageSpecKeyWire::from_key(&summary.key);
            let encoded_key = key.encoded_key();
            let bytes = buckets.entry(bucket(&encoded_key)).or_default();
            bytes.extend(canonical_value(&HistoryRow::WorkPackageSpecRoot {
                locator: locator(encoded_key),
                key,
                root: summary.root.as_str().into(),
            })?);
            bytes.push(b'\n');
        }
        // Every owner occurrence is retained in the existing history key.
        // Compact summaries still retain only its final tip. Rebuild must not
        // discard intermediate Review/correction anchors that normal append
        // already records; historical root-before reads depend on them.
        if work_package_spec.is_some()
            && event
                .action
                .as_str()
                .starts_with("keelume.work_package_spec.")
        {
            let bytes = buckets.entry(bucket(TASK_SPEC_ANCHOR_KEY)).or_default();
            bytes.extend(canonical_value(&HistoryRow::WorkPackageSpecAnchor {
                locator: locator(TASK_SPEC_ANCHOR_KEY.into()),
                operation_id: event.operation_id.as_str().into(),
            })?);
            bytes.push(b'\n');
            if work_package_spec_anchor == Some(event.sequence) {
                work_package_spec_anchor = None;
            }
        }
        offset = offset
            .checked_add(line.len() as u64)
            .ok_or_else(|| unavailable(directory, "history byte boundary overflow"))?;
    }
    if lines.next().is_some()
        || !by_sequence.is_empty()
        || !planning_rows.is_empty()
        || planning_anchor.is_some()
        || !work_package_spec_rows.is_empty()
        || work_package_spec_anchor.is_some()
        || !finding_rows.is_empty()
        || !evidence_rows.is_empty()
        || !fold_roots.is_empty()
    {
        return Err(unavailable(
            directory,
            "history rebuild prefix is incomplete",
        ));
    }
    Ok(buckets)
}

fn publish(
    ops: &dyn FileOps,
    scope: &IoScope,
    directory: &Path,
    manifest: &HistoryManifest,
) -> Result<(), StoreError> {
    ops.atomic_replace(
        scope,
        directory,
        &directory.join("manifest.json"),
        &manifest.encode()?,
    )?;
    ops.sync_dir(scope, directory)
}

pub(crate) fn open(
    ops: &dyn FileOps,
    scope: &IoScope,
    directory: &Path,
    expected: &HistoryAnchor,
) -> Result<HistoryManifest, StoreError> {
    let manifest = load(ops, scope, directory)?;
    if manifest.anchor != *expected {
        return Err(unavailable(
            directory,
            "history manifest does not match the checked prefix",
        ));
    }
    Ok(manifest)
}

fn load(
    ops: &dyn FileOps,
    scope: &IoScope,
    directory: &Path,
) -> Result<HistoryManifest, StoreError> {
    let path = directory.join("manifest.json");
    let bytes = ops
        .read(scope, &path)
        .map_err(|error| unavailable(&path, error.detail))?;
    let envelope: ManifestEnvelope =
        serde_json::from_slice(&bytes).map_err(|error| unavailable(&path, error.to_string()))?;
    if canonical_value(&envelope)? != bytes
        || sha256(&canonical_value(&envelope.manifest)?).as_str() != envelope.digest
    {
        return Err(unavailable(&path, "history manifest checksum is invalid"));
    }
    let manifest = envelope.manifest;
    if manifest.version != 19
        || keelume_model::GenerationId::new(manifest.anchor.generation_id.clone()).is_err()
        || manifest.buckets.len() != BUCKET_COUNT
        || manifest.membership.len() != BUCKET_COUNT
        || manifest.summaries.len() != BUCKET_COUNT
        || manifest
            .attempt_summary_base
            .is_some_and(|base| base > manifest.anchor.last_sequence)
        || manifest
            .planning_summary_base
            .is_some_and(|base| base > manifest.anchor.last_sequence)
        || manifest
            .effective_fold_base
            .is_some_and(|base| base > manifest.anchor.last_sequence)
        || manifest
            .work_package_spec_summary_base
            .is_some_and(|base| base > manifest.anchor.last_sequence)
        || manifest
            .finding_summary_base
            .is_some_and(|base| base > manifest.anchor.last_sequence)
        || manifest
            .evidence_summary_base
            .is_some_and(|base| base > manifest.anchor.last_sequence)
        || manifest
            .release_summary_base
            .is_some_and(|base| base > manifest.anchor.last_sequence)
    {
        return Err(unavailable(
            &path,
            "history manifest does not match the checked prefix",
        ));
    }
    Ok(manifest)
}

/// Extends only affected append-only buckets, publishing the new manifest last.
/// Both anchors and the suffix come from the caller's checked acquisition.
/// Unpublished bytes require explicit rebuild, never read-side truncation.
pub(crate) fn extend(
    ops: &dyn FileOps,
    scope: &IoScope,
    directory: &Path,
    previous: &HistoryManifest,
    anchor: HistoryAnchor,
    events: &[StoredEvent],
    ledger_bytes: &[u8],
) -> Result<HistoryManifest, StoreError> {
    extend_with_attempt_summary(
        ops,
        scope,
        directory,
        previous,
        anchor,
        events,
        ledger_bytes,
        None,
    )
}

pub(crate) fn extend_with_attempt_summary(
    ops: &dyn FileOps,
    scope: &IoScope,
    directory: &Path,
    previous: &HistoryManifest,
    anchor: HistoryAnchor,
    events: &[StoredEvent],
    ledger_bytes: &[u8],
    summary: Option<&AttemptSummaryDelta>,
) -> Result<HistoryManifest, StoreError> {
    extend_with_summaries(
        ops,
        scope,
        directory,
        previous,
        anchor,
        events,
        ledger_bytes,
        &CurrentSummaryDelta {
            effective_fold: None,
            attempt: summary,
            planning: None,
            work_package_spec: None,
            finding: None,
            evidence: None,
            release: None,
        },
    )
}

pub(crate) fn extend_with_summaries(
    ops: &dyn FileOps,
    scope: &IoScope,
    directory: &Path,
    previous: &HistoryManifest,
    anchor: HistoryAnchor,
    events: &[StoredEvent],
    ledger_bytes: &[u8],
    summaries: &CurrentSummaryDelta<'_>,
) -> Result<HistoryManifest, StoreError> {
    let summary = summaries.attempt;
    if previous.anchor.generation_id != anchor.generation_id
        || events.iter().any(|event| {
            event.protocol != keelume_model::NG_PROTOCOL
                || event.generation_id.as_str() != anchor.generation_id
        })
        || previous
            .anchor
            .last_sequence
            .checked_add(events.len() as u64)
            != Some(anchor.last_sequence)
        || previous
            .anchor
            .byte_boundary
            .checked_add(ledger_bytes.len() as u64)
            != Some(anchor.byte_boundary)
        || events.first().is_some_and(|event| {
            event.previous_digest.as_ref().map(|id| id.as_str())
                != previous.anchor.last_digest.as_deref()
        })
        || events
            .last()
            .is_some_and(|event| Some(event.event_digest.as_str()) != anchor.last_digest.as_deref())
    {
        return Err(unavailable(
            directory,
            "history delta is not the expected successor",
        ));
    }
    if (summary.is_some()
        || summaries.planning.is_some()
        || summaries.work_package_spec.is_some()
        || summaries.finding.is_some()
        || summaries.evidence.is_some()
        || summaries.release.is_some()
        || summaries.effective_fold.is_some())
        && events.len() != 1
    {
        return Err(unavailable(
            directory,
            "summary observation requires one checked successor",
        ));
    }
    let rows = match summary {
        Some(AttemptSummaryDelta::Changed {
            history_units,
            attempt_id,
            payload,
        }) => vec![AttemptSummarySeedEntry {
            history_units: *history_units,
            attempt_id: attempt_id.clone(),
            event_sequence: events[0].sequence,
            payload: payload.clone(),
        }],
        _ => vec![],
    };
    let next_summary_base = if events.is_empty() || summary.is_some() {
        previous.attempt_summary_base
    } else {
        None
    };
    if let Some(delta) = summaries.planning {
        let owns = events[0].action.as_str().starts_with("keelume.planning.");
        if matches!(delta, PlanningSummaryDelta::Observed { .. }) != owns {
            return Err(unavailable(
                directory,
                "Planning observation does not match successor owner",
            ));
        }
    }
    let planning_rows = match summaries.planning {
        Some(PlanningSummaryDelta::Observed {
            revision: Some(row),
        }) => std::slice::from_ref(*row),
        _ => &[],
    };
    let planning_seed = match summaries.planning {
        Some(PlanningSummaryDelta::Observed { .. }) => Some(PlanningSummarySeed {
            revisions: planning_rows,
            last_event_sequence: Some(events[0].sequence),
        }),
        _ => None,
    };
    let next_planning_base = if events.is_empty() || summaries.planning.is_some() {
        previous.planning_summary_base
    } else {
        None
    };
    let work_package_spec_seed = match summaries.work_package_spec {
        Some(WorkPackageSpecSummaryDelta::Observed(row)) => Some(WorkPackageSpecSummarySeed {
            roots: std::slice::from_ref(*row),
            last_event_sequence: Some(events[0].sequence),
        }),
        Some(WorkPackageSpecSummaryDelta::Unchanged) => Some(WorkPackageSpecSummarySeed {
            roots: &[],
            last_event_sequence: None,
        }),
        None => None,
    };
    let next_work_package_spec_base = if events.is_empty() || summaries.work_package_spec.is_some()
    {
        previous.work_package_spec_summary_base
    } else {
        None
    };
    let finding_seed = match summaries.finding {
        Some(FindingSummaryDelta::Observed(row)) => Some(FindingSummarySeed {
            tips: std::slice::from_ref(*row),
            last_event_sequence: Some(events[0].sequence),
        }),
        Some(FindingSummaryDelta::Unchanged) => Some(FindingSummarySeed {
            tips: &[],
            last_event_sequence: None,
        }),
        None => None,
    };
    // Neither an explicit Unchanged nor an observed successor can recreate
    // coverage that a previous unobserved append lost. Only a rebuild can.
    let next_finding_base = if events.is_empty() || summaries.finding.is_some() {
        previous.finding_summary_base
    } else {
        None
    };
    let evidence_seed = match summaries.evidence {
        Some(EvidenceSummaryDelta::Observed(row)) => Some(EvidenceSummarySeed {
            records: std::slice::from_ref(*row),
        }),
        Some(EvidenceSummaryDelta::Unchanged) => Some(EvidenceSummarySeed { records: &[] }),
        None => None,
    };
    let next_evidence_base = if events.is_empty() || summaries.evidence.is_some() {
        previous.evidence_summary_base
    } else {
        None
    };
    let release_seed = match summaries.release {
        Some(ReleaseSummaryDelta::Observed(row)) => Some(std::slice::from_ref(*row)),
        Some(ReleaseSummaryDelta::Unchanged) => Some(&[][..]),
        None => None,
    };
    let next_release_base = if events.is_empty() || summaries.release.is_some() {
        previous.release_summary_base
    } else {
        None
    };
    let fold_seed = match summaries.effective_fold {
        Some(EffectiveFoldDelta::Observed(row)) => {
            if events[0].action.as_str() != PLANNING_SELECTION_ACTION
                || row.selection_sequence != events[0].sequence
            {
                return Err(unavailable(
                    directory,
                    "effective fold differs from selection event",
                ));
            }
            Some(std::slice::from_ref(*row))
        }
        Some(EffectiveFoldDelta::Unchanged) => {
            if events[0].action.as_str() == PLANNING_SELECTION_ACTION {
                return Err(unavailable(
                    directory,
                    "selection requires an observed effective fold",
                ));
            }
            Some(&[][..])
        }
        None => None,
    };
    let next_fold_base = if events.is_empty() || summaries.effective_fold.is_some() {
        previous.effective_fold_base
    } else {
        None
    };
    let additions = encode_buckets(
        directory,
        previous.anchor.byte_boundary,
        events,
        ledger_bytes,
        &rows,
        planning_seed.as_ref(),
        work_package_spec_seed.as_ref(),
        finding_seed.as_ref(),
        evidence_seed.as_ref(),
        release_seed,
        fold_seed,
    )?;
    let current = load(ops, scope, directory)?;
    let published = current.anchor == anchor;
    if !published && current != *previous {
        return Err(unavailable(
            directory,
            "history generation changed before append",
        ));
    }
    let mut summary_heads = previous.summaries.clone();
    let mut summary_writes = Vec::new();
    let mut changed_summaries = std::collections::BTreeSet::new();
    for (index, addition) in &additions {
        let path = directory.join(format!("summary-{index:02x}.jsonl"));
        let delta = collect_summary_rows(&path, *index, &anchor, addition)?;
        if delta.is_empty() {
            continue;
        }
        changed_summaries.insert(*index);
        if published {
            // The old compact file has been replaced. The retry branch below
            // reconstructs and checks BOTH compact states from checked history.
            continue;
        }
        let bytes = checked_current_summary_bytes(ops, scope, &path, &previous.summaries[*index])?;
        let mut rows = decode_current_summary_rows(&path, *index, &previous.anchor, &bytes)?;
        for row in delta.into_values() {
            insert_summary_row(&path, &mut rows, row)?;
        }
        let bytes = encode_summary_rows(&rows)?;
        summary_heads[*index] = BucketHead::for_bytes(&bytes);
        summary_writes.push((path, bytes));
    }
    let candidates = membership_candidates(directory, events)?;
    let mut membership = previous.membership.clone();
    let mut membership_writes = Vec::new();
    for (index, prior) in previous.membership.iter().enumerate() {
        let Some(rows) = candidates.get(&index) else {
            if published && current.membership[index] != *prior {
                return Err(unavailable(
                    directory,
                    "unaffected membership differs from retry",
                ));
            }
            continue;
        };
        let path = directory.join(format!("artifact-{index:02x}.jsonl"));
        let bytes = checked_bucket(
            ops,
            scope,
            &path,
            if published {
                &current.membership[index]
            } else {
                prior
            },
        )?;
        let split = usize::try_from(prior.length)
            .map_err(|_| unavailable(&path, "membership prefix overflow"))?;
        let prefix = bytes
            .get(..split)
            .filter(|prefix| sha256(prefix).as_str() == prior.digest)
            .ok_or_else(|| unavailable(&path, "membership old prefix differs"))?;
        // Retry must deduplicate against the old prefix, not newly published
        // rows; otherwise a real addition would turn into an empty suffix.
        let old = decode_membership(&path, index, prefix, &previous.anchor.generation_id)?;
        let addition = membership_additions(&path, &old, rows)?;
        if published {
            if bytes.get(split..) != Some(addition.as_slice()) {
                return Err(unavailable(
                    &path,
                    "published membership differs from retry",
                ));
            }
        } else if !addition.is_empty() {
            let mut complete = bytes;
            complete.extend_from_slice(&addition);
            membership[index] = BucketHead {
                length: complete.len() as u64,
                digest: sha256(&complete).as_str().to_owned(),
            };
            membership_writes.push((path, addition));
        }
    }
    if current.anchor == anchor {
        // A prior publication may have reached rename before its directory
        // sync failed. Explicit retry confirms durability without re-appending.
        // A matching manifest alone must not certify a corrupted affected bucket.
        if current.attempt_summary_base != next_summary_base
            || current.effective_fold_base != next_fold_base
            || current.planning_summary_base != next_planning_base
            || current.work_package_spec_summary_base != next_work_package_spec_base
            || current.finding_summary_base != next_finding_base
            || current.evidence_summary_base != next_evidence_base
            || current.release_summary_base != next_release_base
        {
            return Err(unavailable(
                directory,
                "published summary coverage differs from retry",
            ));
        }
        for (index, head) in current.summaries.iter().enumerate() {
            if !changed_summaries.contains(&index) && *head != previous.summaries[index] {
                return Err(unavailable(
                    directory,
                    "unaffected summary bucket differs from retry",
                ));
            }
        }
        for (index, head) in current.buckets.iter().enumerate() {
            let Some(addition) = additions.get(&index) else {
                if *head != previous.buckets[index] {
                    return Err(unavailable(
                        directory,
                        "unaffected history bucket differs from retry",
                    ));
                }
                continue;
            };
            let bytes = checked_bucket(
                ops,
                scope,
                &directory.join(format!("{index:02x}.jsonl")),
                head,
            )?;
            let prior = &previous.buckets[index];
            let split = usize::try_from(prior.length)
                .map_err(|_| unavailable(directory, "history retry prefix overflow"))?;
            if bytes.get(split..) != Some(addition.as_slice())
                || bytes
                    .get(..split)
                    .is_none_or(|prefix| sha256(prefix).as_str() != prior.digest)
            {
                return Err(unavailable(
                    directory,
                    "published history rows differ from retry",
                ));
            }
            if changed_summaries.contains(&index) {
                let path = directory.join(format!("summary-{index:02x}.jsonl"));
                let mut rows =
                    collect_summary_rows(&path, index, &previous.anchor, &bytes[..split])?;
                let before = encode_summary_rows(&rows)?;
                if BucketHead::for_bytes(&before) != previous.summaries[index] {
                    return Err(unavailable(&path, "retry summary predecessor differs"));
                }
                for row in collect_summary_rows(&path, index, &anchor, addition)?.into_values() {
                    insert_summary_row(&path, &mut rows, row)?;
                }
                let expected = encode_summary_rows(&rows)?;
                let actual =
                    checked_current_summary_bytes(ops, scope, &path, &current.summaries[index])?;
                if actual != expected {
                    return Err(unavailable(&path, "published summaries differ from retry"));
                }
            }
        }
        ops.sync_dir(scope, directory)?;
        return Ok(current);
    }
    let mut manifest = previous.clone();
    let mut writes = Vec::with_capacity(additions.len());
    // Check every affected old prefix before the first cache write. The amount
    // read/hashed is the affected buckets, not all buckets or the canonical log.
    for (index, addition) in additions {
        let path = directory.join(format!("{index:02x}.jsonl"));
        let head = &previous.buckets[index];
        let mut bytes = checked_bucket(ops, scope, &path, head)?;
        bytes.extend_from_slice(&addition);
        manifest.buckets[index] = BucketHead {
            length: bytes.len() as u64,
            digest: sha256(&bytes).as_str().to_owned(),
        };
        writes.push((path, addition));
    }
    // No cache write until both locator and membership prefixes are checked.
    writes.extend(membership_writes);
    for (path, bytes) in writes {
        // Sparse empty heads become physical only on their first addition.
        // Every old prefix was checked above. No-clobber cannot erase an
        // unexpected file which appeared after that check.
        if matches!(crate::identity::observed_metadata(&path), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
        {
            match ops.write_no_clobber(scope, directory, &path, &[], false)? {
                crate::fsops::NoClobber::Published => {}
                crate::fsops::NoClobber::Exists => {
                    return Err(unavailable(
                        &path,
                        "locator bucket appeared during materialization",
                    ));
                }
            }
        }
        ops.append(scope, &path, &bytes)
            .map_err(|error| error.into_store_error())?;
    }
    for (path, bytes) in summary_writes {
        ops.atomic_replace(scope, directory, &path, &bytes)?;
    }
    // Covers new append-only files and compact replacements before publishing
    // the single history manifest. A partial update remains unavailable.
    ops.sync_dir(scope, directory)?;
    manifest.anchor = anchor;
    manifest.membership = membership;
    manifest.summaries = summary_heads;
    manifest.attempt_summary_base = next_summary_base;
    manifest.planning_summary_base = next_planning_base;
    manifest.effective_fold_base = next_fold_base;
    manifest.work_package_spec_summary_base = next_work_package_spec_base;
    manifest.finding_summary_base = next_finding_base;
    manifest.evidence_summary_base = next_evidence_base;
    manifest.release_summary_base = next_release_base;
    publish(ops, scope, directory, &manifest)?;
    Ok(manifest)
}

fn checked_bucket(
    ops: &dyn FileOps,
    scope: &IoScope,
    path: &Path,
    head: &BucketHead,
) -> Result<Vec<u8>, StoreError> {
    let metadata = match crate::identity::observed_metadata(path) {
        Ok(metadata) => metadata,
        Err(error)
            if error.kind() == std::io::ErrorKind::NotFound
                && head.length == 0
                && head.digest == sha256(&[]).as_str() =>
        {
            return Ok(Vec::new());
        }
        Err(error) => return Err(unavailable(path, error.to_string())),
    };
    if !metadata.is_file() || metadata.len() != head.length {
        return Err(unavailable(
            path,
            "history bucket has missing or unpublished bytes",
        ));
    }
    let bytes = ops
        .read_range(scope, path, 0, head.length)
        .map_err(|error| unavailable(path, error.detail))?;
    record_read_work(HistoryReadWork {
        checked_bucket_reads: 1,
        checked_bucket_bytes: bytes.len() as u64,
        ..HistoryReadWork::default()
    });
    if sha256(&bytes).as_str() != head.digest {
        return Err(unavailable(path, "history bucket prefix digest differs"));
    }
    Ok(bytes)
}

fn decode_row(
    line: &[u8],
    path: &Path,
    bucket_id: usize,
    anchor: &HistoryAnchor,
    previous_sequence: &mut u64,
) -> Result<HistoryRow, StoreError> {
    let body = line
        .strip_suffix(b"\n")
        .ok_or_else(|| unavailable(path, "history bucket ends in a partial row"))?;
    let row: HistoryRow =
        serde_json::from_slice(body).map_err(|error| unavailable(path, error.to_string()))?;
    record_read_work(HistoryReadWork {
        decoded_rows: 1,
        decoded_locator_rows: u64::from(matches!(row, HistoryRow::Locator { .. })),
        ..HistoryReadWork::default()
    });
    let locator = row.locator();
    if canonical_value(&row)? != body
        || bucket(&locator.key) != bucket_id
        || locator.sequence == 0
        || locator.sequence > anchor.last_sequence
        || locator.sequence < *previous_sequence
        || locator.length == 0
        || locator
            .offset
            .checked_add(locator.length)
            .is_none_or(|end| end > anchor.byte_boundary)
    {
        return Err(unavailable(
            path,
            "history locator is outside its prefix or bucket",
        ));
    }
    if let HistoryRow::AttemptSummary {
        history_units,
        attempt_id,
        payload,
        ..
    } = &row
    {
        let id = AttemptId::new(attempt_id.clone())
            .map_err(|error| unavailable(path, error.to_string()))?;
        if locator.key != summary_key(&id) || !payload.is_object() || *history_units == Some(0) {
            return Err(unavailable(
                path,
                "Attempt summary has an invalid key or payload",
            ));
        }
    }
    match &row {
        HistoryRow::ReleaseSummary {
            record_root,
            history_units,
            ..
        } => {
            Sha256Digest::new(record_root).map_err(|e| unavailable(path, e.to_string()))?;
            if locator.key != release_summary_key(locator.sequence) || *history_units == 0 {
                return Err(unavailable(path, "invalid Release summary key"));
            }
        }
        HistoryRow::EvidenceSummary {
            evidence_id,
            payload,
            history_units,
            ..
        } => {
            let id = EvidenceId::new(evidence_id.clone())
                .map_err(|e| unavailable(path, e.to_string()))?;
            if locator.key != evidence_summary_key(&id)
                || !payload.is_object()
                || *history_units == 0
            {
                return Err(unavailable(path, "invalid Evidence summary key or payload"));
            }
        }
        HistoryRow::FindingSummary {
            finding_id,
            payload,
            ..
        } => {
            let id =
                FindingId::new(finding_id.clone()).map_err(|e| unavailable(path, e.to_string()))?;
            if locator.key != finding_summary_key(&id) || !payload.is_object() {
                return Err(unavailable(path, "invalid Finding summary key or payload"));
            }
        }
        HistoryRow::PlanningRevision {
            revision, payload, ..
        } => {
            revision.key(path)?;
            let artifact = revision.artifact(path)?;
            if artifact.generation_id.as_str() != anchor.generation_id {
                return Err(unavailable(
                    path,
                    "Planning artifact generation differs from history",
                ));
            }
            if locator.key != revision.encoded_key() || !payload.is_object() {
                return Err(unavailable(
                    path,
                    "invalid Planning revision key or payload",
                ));
            }
        }
        HistoryRow::WorkPackageSpecRoot { key, root, .. } => {
            key.key(path)?;
            Sha256Digest::new(root).map_err(|e| unavailable(path, e.to_string()))?;
            if locator.key != key.encoded_key() {
                return Err(unavailable(path, "invalid WorkPackageSpec root key"));
            }
        }
        HistoryRow::WorkPackageSpecAnchor { operation_id, .. } => {
            Sha256Digest::new(operation_id).map_err(|e| unavailable(path, e.to_string()))?;
            Sha256Digest::new(&locator.event_digest)
                .map_err(|e| unavailable(path, e.to_string()))?;
            if locator.key != TASK_SPEC_ANCHOR_KEY {
                return Err(unavailable(path, "invalid WorkPackageSpec anchor key"));
            }
        }
        HistoryRow::PlanningAnchor { operation_id, .. } => {
            Sha256Digest::new(operation_id).map_err(|e| unavailable(path, e.to_string()))?;
            Sha256Digest::new(&locator.event_digest)
                .map_err(|e| unavailable(path, e.to_string()))?;
            if locator.key != PLANNING_ANCHOR_KEY {
                return Err(unavailable(path, "invalid Planning anchor key"));
            }
        }
        HistoryRow::PlanningSelection {
            effective_fold_root,
            ..
        } => {
            if let Some(root) = effective_fold_root {
                Sha256Digest::new(root).map_err(|e| unavailable(path, e.to_string()))?;
            }
            Sha256Digest::new(&locator.event_digest)
                .map_err(|e| unavailable(path, e.to_string()))?;
            if locator.key != planning_selection_key(locator.sequence) {
                return Err(unavailable(path, "invalid Planning selection key"));
            }
        }
        _ => {}
    }
    *previous_sequence = locator.sequence;
    Ok(row)
}

/// Storage-key transition, not an Engine policy. Immutable revision rows
/// cannot repeat; tips and owner anchors may advance but never fork.
fn check_summary_successor(
    path: &Path,
    row: &HistoryRow,
    previous: Option<u64>,
) -> Result<(), StoreError> {
    let immutable = matches!(
        row,
        HistoryRow::PlanningRevision { .. }
            | HistoryRow::ReleaseSummary { .. }
            | HistoryRow::EvidenceSummary { .. }
            | HistoryRow::PlanningSelection { .. }
            | HistoryRow::WorkPackageSpecRoot {
                key: WorkPackageSpecKeyWire::Revision { .. },
                ..
            }
    );
    if previous.is_some_and(|sequence| immutable || sequence >= row.locator().sequence) {
        return Err(unavailable(path, "duplicate or unordered summary key"));
    }
    Ok(())
}

fn insert_summary_row(
    path: &Path,
    rows: &mut BTreeMap<String, HistoryRow>,
    row: HistoryRow,
) -> Result<(), StoreError> {
    if matches!(row, HistoryRow::Locator(_)) {
        return Ok(());
    }
    let key = &row.locator().key;
    check_summary_successor(path, &row, rows.get(key).map(|old| old.locator().sequence))?;
    rows.insert(key.clone(), row);
    Ok(())
}

fn collect_summary_rows(
    path: &Path,
    bucket_id: usize,
    anchor: &HistoryAnchor,
    bytes: &[u8],
) -> Result<BTreeMap<String, HistoryRow>, StoreError> {
    let mut rows = BTreeMap::new();
    let mut sequence = 0;
    for line in bytes.split_inclusive(|byte| *byte == b'\n') {
        let row = decode_row(line, path, bucket_id, anchor, &mut sequence)?;
        insert_summary_row(path, &mut rows, row)?;
    }
    Ok(rows)
}

fn encode_summary_rows(rows: &BTreeMap<String, HistoryRow>) -> Result<Vec<u8>, StoreError> {
    let mut ordered: Vec<_> = rows.values().collect();
    ordered.sort_by_key(|row| (row.locator().sequence, &row.locator().key));
    let mut bytes = Vec::new();
    for row in ordered {
        bytes.extend(canonical_value(row)?);
        bytes.push(b'\n');
    }
    Ok(bytes)
}

fn checked_current_summary_bytes(
    ops: &dyn FileOps,
    scope: &IoScope,
    path: &Path,
    head: &BucketHead,
) -> Result<Vec<u8>, StoreError> {
    let bytes = checked_bucket(ops, scope, path, head)?;
    record_read_work(HistoryReadWork {
        current_summary_bucket_reads: 1,
        current_summary_bucket_bytes: bytes.len() as u64,
        ..HistoryReadWork::default()
    });
    Ok(bytes)
}

fn decode_current_summary_rows(
    path: &Path,
    bucket_id: usize,
    anchor: &HistoryAnchor,
    bytes: &[u8],
) -> Result<BTreeMap<String, HistoryRow>, StoreError> {
    let mut rows = BTreeMap::new();
    let mut sequence = 0;
    for line in bytes.split_inclusive(|byte| *byte == b'\n') {
        let row = decode_row(line, path, bucket_id, anchor, &mut sequence)?;
        if matches!(row, HistoryRow::Locator(_)) || rows.contains_key(&row.locator().key) {
            return Err(unavailable(
                path,
                "current summaries contain a locator or duplicate key",
            ));
        }
        insert_summary_row(path, &mut rows, row)?;
    }
    if encode_summary_rows(&rows)? != bytes {
        return Err(unavailable(
            path,
            "current summaries are not canonically ordered",
        ));
    }
    Ok(rows)
}

#[test]
fn compact_summary_rows_share_transitions_but_reject_duplicate_keys() {
    // Tiny storage-format witness; no fabricated domain approval or lifecycle.
    let path = Path::new("summary-fixture");
    let anchor = HistoryAnchor {
        generation_id: format!("sha256:{}", "0".repeat(64)),
        last_sequence: 8,
        last_digest: Some(sha256(b"event").as_str().into()),
        byte_boundary: 800,
        source_inputs_digest: sha256(b"source").as_str().into(),
    };
    let row = |sequence| HistoryRow::AttemptSummary {
        history_units: None,
        locator: Locator {
            key: "attempt-summary:T-A01".into(),
            sequence,
            offset: sequence * 10,
            length: 10,
            previous_digest: None,
            event_digest: sha256(b"event").as_str().into(),
        },
        attempt_id: "T-A01".into(),
        payload: serde_json::json!({"at": sequence}),
    };
    let encode = |row: &HistoryRow| [canonical_value(row).unwrap(), b"\n".to_vec()].concat();
    let history = [encode(&row(4)), encode(&row(8))].concat();
    let index = bucket("attempt-summary:T-A01");
    let current = collect_summary_rows(path, index, &anchor, &history).unwrap();
    assert_eq!(current.len(), 1);
    assert_eq!(current.values().next().unwrap().locator().sequence, 8);
    assert!(
        decode_current_summary_rows(path, index, &anchor, &history).is_err(),
        "a legal mutable history is not a legal compact file with duplicate keys"
    );
    let compact = encode_summary_rows(&current).unwrap();
    assert_eq!(
        decode_current_summary_rows(path, index, &anchor, &compact)
            .unwrap()
            .len(),
        1
    );
    assert!(
        collect_summary_rows(
            path,
            index,
            &anchor,
            &[encode(&row(4)), encode(&row(4))].concat()
        )
        .is_err()
    );
    let mut rows = BTreeMap::new();
    let revision = |sequence| HistoryRow::WorkPackageSpecRoot {
        locator: Locator {
            key: "work_package-spec-revision:T:1".into(),
            sequence,
            offset: sequence * 10,
            length: 10,
            previous_digest: None,
            event_digest: sha256(b"event").as_str().into(),
        },
        key: WorkPackageSpecKeyWire::Revision {
            work_package_id: "T".into(),
            revision: 1,
        },
        root: sha256(b"root").as_str().into(),
    };
    insert_summary_row(path, &mut rows, revision(4)).unwrap();
    assert!(
        insert_summary_row(path, &mut rows, revision(8)).is_err(),
        "immutable revision cannot be overwritten even at a later event"
    );
}

/// Requested owner cuts share one checked bucket traversal. Unrequested owners
/// are not certified empty and cannot supply a summary to a caller.
#[derive(Default)]
pub(crate) struct SummaryCuts {
    pub planning: Option<u64>,
    pub work_package_spec: Option<u64>,
    pub attempt: Option<u64>,
    pub finding: Option<u64>,
    pub evidence: Option<u64>,
    pub release: Option<u64>,
}

pub(crate) struct SummaryRows {
    pub planning: Option<PlanningSummaryRows>,
    pub work_package_spec: Option<WorkPackageSpecSummaryRows>,
    pub attempt: Option<Vec<AttemptSummaryTip>>,
    pub finding: Option<Vec<FindingSummaryTip>>,
    pub evidence: Option<Vec<EvidenceSummaryRow>>,
    pub release: Option<Vec<ReleaseSummaryRow>>,
}

#[derive(Default)]
struct PlanningRows {
    revisions: BTreeMap<PlanningRevisionKey, PlanningRevisionSummary>,
    last_event: Option<PlanningSummaryAnchor>,
    selection_locators: BTreeMap<u64, Locator>,
    effective_folds: BTreeMap<u64, EffectiveFoldSummary>,
    anchor_locator: Option<Locator>,
}

#[derive(Default)]
struct WorkPackageSpecRows {
    roots: BTreeMap<WorkPackageSpecSummaryKey, WorkPackageSpecRootSummary>,
    last_event: Option<WorkPackageSpecSummaryAnchor>,
    locators: BTreeMap<WorkPackageSpecSummaryKey, Locator>,
    anchor_locator: Option<Locator>,
}

/// Complete summaries at explicit cuts, decoded once from one bound manifest.
/// Latest reads the complete compact set; old cuts retain history validation.
/// Neither route certifies domain roots, eligibility or unread historical bytes.
pub(crate) fn summary_rows(
    ops: &dyn FileOps,
    scope: &IoScope,
    directory: &Path,
    manifest: &HistoryManifest,
    cuts: SummaryCuts,
) -> Result<SummaryRows, StoreError> {
    for (cut, base, owner) in [
        (cuts.planning, manifest.planning_summary_base, "Planning"),
        (
            cuts.work_package_spec,
            manifest.work_package_spec_summary_base,
            "WorkPackageSpec",
        ),
        (cuts.attempt, manifest.attempt_summary_base, "Attempt"),
        (cuts.finding, manifest.finding_summary_base, "Finding"),
        (cuts.evidence, manifest.evidence_summary_base, "Evidence"),
        (cuts.release, manifest.release_summary_base, "Release"),
    ] {
        if let Some(cut) = cut
            && (base.is_none_or(|base| base > cut) || cut > manifest.anchor.last_sequence)
        {
            return Err(unavailable(
                directory,
                format!("{owner} summaries do not cover the requested cut"),
            ));
        }
    }
    record_read_work(HistoryReadWork {
        summary_scans: 1,
        ..HistoryReadWork::default()
    });
    let mut planning = PlanningRows::default();
    let mut work_packages = WorkPackageSpecRows::default();
    let mut tips = BTreeMap::new();
    let mut findings = BTreeMap::new();
    let mut evidence = BTreeMap::new();
    let mut release = BTreeMap::new();
    let mut evidence_ids = std::collections::BTreeSet::new();
    let latest = [
        cuts.planning,
        cuts.work_package_spec,
        cuts.attempt,
        cuts.finding,
        cuts.evidence,
        cuts.release,
    ]
    .into_iter()
    .flatten()
    .all(|cut| cut == manifest.anchor.last_sequence);
    let heads = if latest {
        &manifest.summaries
    } else {
        &manifest.buckets
    };
    for (bucket_id, head) in heads.iter().enumerate() {
        let name = if latest {
            format!("summary-{bucket_id:02x}.jsonl")
        } else {
            format!("{bucket_id:02x}.jsonl")
        };
        let path = directory.join(name);
        let rows = if latest {
            let bytes = checked_current_summary_bytes(ops, scope, &path, head)?;
            decode_current_summary_rows(&path, bucket_id, &manifest.anchor, &bytes)?
                .into_values()
                .collect::<Vec<_>>()
        } else {
            let bytes = checked_bucket(ops, scope, &path, head)?;
            let mut previous_sequence = 0;
            let mut seen = BTreeMap::new();
            let mut rows = Vec::new();
            for line in bytes.split_inclusive(|byte| *byte == b'\n') {
                let row = decode_row(
                    line,
                    &path,
                    bucket_id,
                    &manifest.anchor,
                    &mut previous_sequence,
                )?;
                if !matches!(row, HistoryRow::Locator(_)) {
                    let previous = seen.insert(row.locator().key.clone(), row.locator().sequence);
                    check_summary_successor(&path, &row, previous)?;
                    rows.push(row);
                }
            }
            rows
        };
        for row in rows {
            match row {
                HistoryRow::PlanningRevision {
                    locator,
                    revision,
                    payload,
                } => {
                    let Some(cut) = cuts.planning else { continue };
                    let key = revision.key(&path)?;
                    let artifact = revision.artifact(&path)?;
                    if locator.sequence <= cut {
                        planning.revisions.insert(
                            key.clone(),
                            PlanningRevisionSummary {
                                key,
                                event_sequence: locator.sequence,
                                artifact,
                                payload: CanonicalPayload::new(canonical_value(&payload)?)
                                    .map_err(|e| unavailable(&path, e.to_string()))?,
                            },
                        );
                    }
                }
                HistoryRow::PlanningAnchor {
                    locator,
                    operation_id,
                } => {
                    let Some(cut) = cuts.planning else { continue };
                    if locator.sequence <= cut {
                        planning.anchor_locator = Some(locator.clone());
                    }
                    let anchor = PlanningSummaryAnchor {
                        sequence: locator.sequence,
                        event_digest: Sha256Digest::new(locator.event_digest)
                            .map_err(|e| unavailable(&path, e.to_string()))?,
                        operation_id: Sha256Digest::new(operation_id)
                            .map_err(|e| unavailable(&path, e.to_string()))?,
                    };
                    if anchor.sequence <= cut {
                        planning.last_event = Some(anchor);
                    }
                }
                HistoryRow::PlanningSelection {
                    locator,
                    effective_fold_root,
                } => {
                    let Some(cut) = cuts.planning else { continue };
                    if locator.sequence <= cut
                        && let Some(root) = effective_fold_root
                    {
                        planning.effective_folds.insert(
                            locator.sequence,
                            EffectiveFoldSummary {
                                selection_sequence: locator.sequence,
                                fold_root: Sha256Digest::new(root)
                                    .map_err(|e| unavailable(&path, e.to_string()))?,
                            },
                        );
                    }
                    if locator.sequence <= cut
                        && planning
                            .selection_locators
                            .insert(locator.sequence, locator)
                            .is_some()
                    {
                        return Err(unavailable(&path, "duplicate Planning occurrence"));
                    }
                }
                HistoryRow::WorkPackageSpecRoot { locator, key, root } => {
                    let Some(cut) = cuts.work_package_spec else {
                        continue;
                    };
                    let key = key.key(&path)?;
                    if locator.sequence <= cut {
                        work_packages.locators.insert(key.clone(), locator.clone());
                        work_packages.roots.insert(
                            key.clone(),
                            WorkPackageSpecRootSummary {
                                key,
                                event_sequence: locator.sequence,
                                root: Sha256Digest::new(root)
                                    .map_err(|e| unavailable(&path, e.to_string()))?,
                            },
                        );
                    }
                }
                HistoryRow::WorkPackageSpecAnchor {
                    locator,
                    operation_id,
                } => {
                    let Some(cut) = cuts.work_package_spec else {
                        continue;
                    };
                    if locator.sequence <= cut {
                        work_packages.anchor_locator = Some(locator.clone());
                        work_packages.last_event = Some(WorkPackageSpecSummaryAnchor {
                            sequence: locator.sequence,
                            event_digest: Sha256Digest::new(locator.event_digest)
                                .map_err(|e| unavailable(&path, e.to_string()))?,
                            operation_id: Sha256Digest::new(operation_id)
                                .map_err(|e| unavailable(&path, e.to_string()))?,
                        });
                    }
                }
                HistoryRow::AttemptSummary {
                    history_units,
                    locator,
                    attempt_id,
                    payload,
                } => {
                    let Some(cut) = cuts.attempt else { continue };
                    let id = AttemptId::new(attempt_id)
                        .map_err(|error| unavailable(&path, error.to_string()))?;
                    if locator.sequence <= cut {
                        tips.insert(
                            id.clone(),
                            AttemptSummaryTip {
                                history_units,
                                attempt_id: id,
                                event_sequence: locator.sequence,
                                event_digest: Sha256Digest::new(locator.event_digest)
                                    .map_err(|error| unavailable(&path, error.to_string()))?,
                                payload: CanonicalPayload::new(canonical_value(&payload)?)
                                    .map_err(|error| unavailable(&path, error.to_string()))?,
                            },
                        );
                    }
                }
                HistoryRow::FindingSummary {
                    locator,
                    finding_id,
                    payload,
                } => {
                    let Some(cut) = cuts.finding else { continue };
                    let id = FindingId::new(finding_id)
                        .map_err(|e| unavailable(&path, e.to_string()))?;
                    if locator.sequence <= cut {
                        findings.insert(
                            id.clone(),
                            FindingSummaryTip {
                                locator: locator.clone(),
                                finding_id: id,
                                event_sequence: locator.sequence,
                                event_digest: Sha256Digest::new(locator.event_digest)
                                    .map_err(|e| unavailable(&path, e.to_string()))?,
                                payload: CanonicalPayload::new(canonical_value(&payload)?)
                                    .map_err(|e| unavailable(&path, e.to_string()))?,
                            },
                        );
                    }
                }
                HistoryRow::EvidenceSummary {
                    locator,
                    evidence_id,
                    payload,
                    history_units,
                } => {
                    let Some(cut) = cuts.evidence else { continue };
                    if locator.sequence <= cut {
                        let id = EvidenceId::new(evidence_id)
                            .map_err(|e| unavailable(&path, e.to_string()))?;
                        if !evidence_ids.insert(id.clone())
                            || evidence.contains_key(&locator.sequence)
                        {
                            return Err(unavailable(&path, "duplicate Evidence descriptor"));
                        }
                        evidence.insert(
                            locator.sequence,
                            EvidenceSummaryRow {
                                event_digest: Sha256Digest::new(&locator.event_digest)
                                    .map_err(|e| unavailable(&path, e.to_string()))?,
                                locator,
                                evidence_id: id,
                                payload: CanonicalPayload::new(canonical_value(&payload)?)
                                    .map_err(|e| unavailable(&path, e.to_string()))?,
                                history_units,
                            },
                        );
                    }
                }
                HistoryRow::ReleaseSummary {
                    locator,
                    record_root,
                    history_units,
                } => {
                    let Some(cut) = cuts.release else { continue };
                    if locator.sequence <= cut {
                        let row = ReleaseSummaryRow {
                            history_units,
                            event_digest: Sha256Digest::new(&locator.event_digest)
                                .map_err(|e| unavailable(&path, e.to_string()))?,
                            record_root: Sha256Digest::new(record_root)
                                .map_err(|e| unavailable(&path, e.to_string()))?,
                            locator,
                        };
                        if release.insert(row.locator.sequence, row).is_some() {
                            return Err(unavailable(&path, "duplicate Release summary"));
                        }
                    }
                }
                HistoryRow::Locator(_) => {}
            }
        }
    }
    if planning.selection_locators.keys().any(|sequence| {
        planning
            .last_event
            .as_ref()
            .is_none_or(|anchor| *sequence > anchor.sequence)
    }) || planning.revisions.values().any(|row| {
        planning
            .last_event
            .as_ref()
            .is_none_or(|anchor| row.event_sequence > anchor.sequence)
    }) {
        return Err(unavailable(
            directory,
            "Planning revision has no covering owner anchor",
        ));
    }
    if work_packages.roots.values().any(|row| {
        work_packages
            .last_event
            .as_ref()
            .is_none_or(|anchor| row.event_sequence > anchor.sequence)
    }) || work_packages.last_event.as_ref().is_some_and(|anchor| {
        !work_packages
            .roots
            .values()
            .any(|row| row.event_sequence == anchor.sequence)
    }) {
        return Err(unavailable(
            directory,
            "WorkPackageSpec roots do not cover their owner anchor",
        ));
    }
    let effective_folds = match (cuts.planning, manifest.effective_fold_base) {
        (Some(cut), Some(base)) if base <= cut => {
            if !planning
                .selection_locators
                .keys()
                .eq(planning.effective_folds.keys())
            {
                return Err(unavailable(
                    directory,
                    "effective fold coverage is incomplete",
                ));
            }
            Some(planning.effective_folds.into_values().collect())
        }
        _ => None,
    };
    Ok(SummaryRows {
        planning: cuts.planning.map(|_| PlanningSummaryRows {
            revisions: planning.revisions.into_values().collect(),
            last_event: planning.last_event,
            effective_folds,
            selection_locators: planning.selection_locators,
            anchor_locator: planning.anchor_locator,
        }),
        work_package_spec: cuts.work_package_spec.map(|_| WorkPackageSpecSummaryRows {
            roots: work_packages.roots.into_values().collect(),
            last_event: work_packages.last_event,
            locators: work_packages.locators,
            anchor_locator: work_packages.anchor_locator,
        }),
        attempt: cuts.attempt.map(|_| tips.into_values().collect()),
        finding: cuts.finding.map(|_| findings.into_values().collect()),
        evidence: cuts.evidence.map(|_| evidence.into_values().collect()),
        release: cuts.release.map(|_| release.into_values().collect()),
    })
}

pub(crate) fn planning_summary_rows(
    ops: &dyn FileOps,
    scope: &IoScope,
    directory: &Path,
    manifest: &HistoryManifest,
    cut: u64,
) -> Result<PlanningSummaryRows, StoreError> {
    Ok(summary_rows(
        ops,
        scope,
        directory,
        manifest,
        SummaryCuts {
            planning: Some(cut),
            ..SummaryCuts::default()
        },
    )?
    .planning
    .expect("requested Planning rows"))
}

pub(crate) fn work_package_spec_summary_rows(
    ops: &dyn FileOps,
    scope: &IoScope,
    directory: &Path,
    manifest: &HistoryManifest,
    cut: u64,
) -> Result<WorkPackageSpecSummaryRows, StoreError> {
    Ok(summary_rows(
        ops,
        scope,
        directory,
        manifest,
        SummaryCuts {
            work_package_spec: Some(cut),
            ..SummaryCuts::default()
        },
    )?
    .work_package_spec
    .expect("requested WorkPackageSpec rows"))
}

/// Acquire only predecessor events requested by a historical consumer. The
/// existing anchor key is complete only while WorkPackageSpec coverage is observed.
/// One checked bucket scan selects distinct ranges; no domain payload is
/// interpreted here and unrequested event bodies are never read.
pub(crate) fn work_package_spec_events_before(
    ops: &dyn FileOps,
    scope: &IoScope,
    directory: &Path,
    ledger: &Path,
    manifest: &HistoryManifest,
    before_sequences: &[u64],
) -> Result<Vec<StoredEvent>, StoreError> {
    if manifest.work_package_spec_summary_base.is_none()
        || before_sequences
            .iter()
            .any(|before| *before == 0 || before - 1 > manifest.anchor.last_sequence)
    {
        return Err(unavailable(
            directory,
            "WorkPackageSpec history cut or coverage is unavailable",
        ));
    }
    let bucket_id = bucket(TASK_SPEC_ANCHOR_KEY);
    let path = directory.join(format!("{bucket_id:02x}.jsonl"));
    let bytes = checked_bucket(ops, scope, &path, &manifest.buckets[bucket_id])?;
    let mut previous = 0;
    let mut before = before_sequences
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .peekable();
    let mut previous_anchor: Option<(Locator, String)> = None;
    let mut selected = BTreeMap::new();
    for line in bytes.split_inclusive(|byte| *byte == b'\n') {
        let row = decode_row(line, &path, bucket_id, &manifest.anchor, &mut previous)?;
        if let HistoryRow::WorkPackageSpecAnchor {
            locator,
            operation_id,
        } = row
        {
            if previous_anchor
                .as_ref()
                .is_some_and(|(old, _)| old.sequence >= locator.sequence)
            {
                return Err(unavailable(
                    &path,
                    "duplicate WorkPackageSpec history anchor",
                ));
            }
            while before
                .peek()
                .is_some_and(|boundary| *boundary <= locator.sequence)
            {
                if let Some((old, operation)) = &previous_anchor {
                    selected.insert(old.sequence, (old.clone(), operation.clone()));
                }
                before.next();
            }
            previous_anchor = Some((locator, operation_id));
        }
    }
    if before.peek().is_some()
        && let Some((locator, operation)) = previous_anchor
    {
        selected.insert(locator.sequence, (locator, operation));
    }
    selected
        .into_values()
        .map(|(locator, operation_id)| {
            let event = read_locator_event(ops, scope, ledger, &locator)?;
            if !event
                .action
                .as_str()
                .starts_with("keelume.work_package_spec.")
                || event.operation_id.as_str() != operation_id
            {
                return Err(unavailable(
                    ledger,
                    "WorkPackageSpec history anchor does not match its event",
                ));
            }
            Ok(event)
        })
        .collect()
}

pub(crate) fn attempt_summary_tips(
    ops: &dyn FileOps,
    scope: &IoScope,
    directory: &Path,
    manifest: &HistoryManifest,
    cut: u64,
) -> Result<Vec<AttemptSummaryTip>, StoreError> {
    Ok(summary_rows(
        ops,
        scope,
        directory,
        manifest,
        SummaryCuts {
            attempt: Some(cut),
            ..SummaryCuts::default()
        },
    )?
    .attempt
    .expect("requested Attempt rows"))
}

/// Reads one committed bucket prefix, then only matching event ranges. Caller
/// guards source identity before and after and supplies a checked prefix.
/// A current writer additionally requires the whole selected bucket to match;
/// the prefix-only reader intentionally permits later committed history.
pub(crate) fn lookup_current(
    ops: &dyn FileOps,
    scope: &IoScope,
    directory: &Path,
    ledger: &Path,
    manifest: &HistoryManifest,
    key: HistoryKey<'_>,
    after_sequence: u64,
    limit: usize,
) -> Result<Vec<StoredEvent>, StoreError> {
    lookup_current_selected(
        ops,
        scope,
        directory,
        ledger,
        manifest,
        key,
        HistorySelection::Page {
            after_sequence,
            limit,
        },
    )
}

/// Sparse coordinates share the normal bucket decoder and exact-key checks.
pub(crate) fn lookup_current_at(
    ops: &dyn FileOps,
    scope: &IoScope,
    directory: &Path,
    ledger: &Path,
    manifest: &HistoryManifest,
    key: HistoryKey<'_>,
    sequences: &[u64],
) -> Result<Vec<StoredEvent>, StoreError> {
    if sequences.len() > 256
        || sequences
            .iter()
            .any(|sequence| *sequence == 0 || *sequence > manifest.anchor.last_sequence)
    {
        return Err(unavailable(
            directory,
            "exact history coordinates are outside the checked prefix or limit",
        ));
    }
    lookup_current_selected(
        ops,
        scope,
        directory,
        ledger,
        manifest,
        key,
        HistorySelection::Exact(sequences.iter().copied().collect()),
    )
}

/// Reverse paging selects locator rows before hydrating canonical bytes. The
/// page is returned in ascending ledger order, and the upper bound is exclusive.
pub(crate) fn lookup_current_before(
    ops: &dyn FileOps,
    scope: &IoScope,
    directory: &Path,
    ledger: &Path,
    manifest: &HistoryManifest,
    key: HistoryKey<'_>,
    before_sequence: u64,
    limit: usize,
) -> Result<Vec<StoredEvent>, StoreError> {
    if before_sequence == 0
        || before_sequence.saturating_sub(1) > manifest.anchor.last_sequence
        || limit == 0
        || limit > 256
    {
        return Err(unavailable(
            directory,
            "history upper bound or limit is invalid",
        ));
    }
    lookup_current_selected(
        ops,
        scope,
        directory,
        ledger,
        manifest,
        key,
        HistorySelection::Before {
            before_sequence,
            limit,
        },
    )
}

enum HistorySelection {
    Page { after_sequence: u64, limit: usize },
    Before { before_sequence: u64, limit: usize },
    Exact(std::collections::BTreeSet<u64>),
}

fn lookup_current_selected(
    ops: &dyn FileOps,
    scope: &IoScope,
    directory: &Path,
    ledger: &Path,
    manifest: &HistoryManifest,
    key: HistoryKey<'_>,
    selection: HistorySelection,
) -> Result<Vec<StoredEvent>, StoreError> {
    Ok(
        lookup_current_located(ops, scope, directory, ledger, manifest, key, selection)?
            .into_iter()
            .map(|(event, _)| event)
            .collect(),
    )
}

/// Exact operation and its canonical starting boundary share the ordinary
/// locator decoder, duplicate checks and complete committed bucket guard.
pub(crate) fn lookup_current_operation(
    ops: &dyn FileOps,
    scope: &IoScope,
    directory: &Path,
    ledger: &Path,
    manifest: &HistoryManifest,
    operation: &Sha256Digest,
) -> Result<Option<(StoredEvent, u64)>, StoreError> {
    Ok(lookup_current_located(
        ops,
        scope,
        directory,
        ledger,
        manifest,
        HistoryKey::Operation(operation),
        HistorySelection::Page {
            after_sequence: 0,
            limit: 1,
        },
    )?
    .pop())
}

fn lookup_current_located(
    ops: &dyn FileOps,
    scope: &IoScope,
    directory: &Path,
    ledger: &Path,
    manifest: &HistoryManifest,
    key: HistoryKey<'_>,
    selection: HistorySelection,
) -> Result<Vec<(StoredEvent, u64)>, StoreError> {
    let bucket_id = bucket(&key.encoded()?);
    let path = directory.join(format!("{bucket_id:02x}.jsonl"));
    let check = || {
        let metadata = std::fs::symlink_metadata(&path)
            .map_err(|error| unavailable(&path, error.to_string()))?;
        if !metadata.is_file() || metadata.len() != manifest.buckets[bucket_id].length {
            return Err(unavailable(
                &path,
                "current bucket has missing or unpublished bytes",
            ));
        }
        Ok(())
    };
    check()?;
    let result = lookup_located(ops, scope, directory, ledger, manifest, key, selection)?;
    check()?;
    Ok(result)
}

pub(crate) fn lookup(
    ops: &dyn FileOps,
    scope: &IoScope,
    directory: &Path,
    ledger: &Path,
    manifest: &HistoryManifest,
    key: HistoryKey<'_>,
    after_sequence: u64,
    limit: usize,
) -> Result<Vec<StoredEvent>, StoreError> {
    lookup_selected(
        ops,
        scope,
        directory,
        ledger,
        manifest,
        key,
        HistorySelection::Page {
            after_sequence,
            limit,
        },
    )
}

fn lookup_selected(
    ops: &dyn FileOps,
    scope: &IoScope,
    directory: &Path,
    ledger: &Path,
    manifest: &HistoryManifest,
    key: HistoryKey<'_>,
    selection: HistorySelection,
) -> Result<Vec<StoredEvent>, StoreError> {
    Ok(
        lookup_located(ops, scope, directory, ledger, manifest, key, selection)?
            .into_iter()
            .map(|(event, _)| event)
            .collect(),
    )
}

fn lookup_located(
    ops: &dyn FileOps,
    scope: &IoScope,
    directory: &Path,
    ledger: &Path,
    manifest: &HistoryManifest,
    key: HistoryKey<'_>,
    selection: HistorySelection,
) -> Result<Vec<(StoredEvent, u64)>, StoreError> {
    if matches!(&selection, HistorySelection::Page { after_sequence, limit }
        if *limit == 0 || *limit > 256 || *after_sequence > manifest.anchor.last_sequence)
    {
        return Err(unavailable(
            directory,
            "history page is outside the checked prefix or limit",
        ));
    }
    let encoded_key = key.encoded()?;
    let bucket_id = bucket(&encoded_key);
    let head = &manifest.buckets[bucket_id];
    let path = directory.join(format!("{bucket_id:02x}.jsonl"));
    let bytes = ops
        .read_range(scope, &path, 0, head.length)
        .map_err(|error| unavailable(&path, error.detail))?;
    if sha256(&bytes).as_str() != head.digest {
        return Err(unavailable(
            &path,
            "history bucket digest differs from its generation",
        ));
    }
    record_read_work(HistoryReadWork {
        checked_bucket_reads: 1,
        checked_bucket_bytes: bytes.len() as u64,
        ..HistoryReadWork::default()
    });
    let mut selected = std::collections::VecDeque::new();
    let mut previous_sequence = 0;
    let mut last_matching = None;
    for line in bytes.split_inclusive(|byte| *byte == b'\n') {
        let HistoryRow::Locator(row) = decode_row(
            line,
            &path,
            bucket_id,
            &manifest.anchor,
            &mut previous_sequence,
        )?
        else {
            continue;
        };
        if row.key == encoded_key {
            if last_matching == Some(row.sequence)
                || (matches!(
                    key,
                    HistoryKey::Operation(_) | HistoryKey::CurrentOperation(_)
                ) && last_matching.is_some())
            {
                return Err(unavailable(&path, "duplicate exact history locator"));
            }
            last_matching = Some(row.sequence);
            let wanted = match &selection {
                HistorySelection::Page {
                    after_sequence,
                    limit,
                } => row.sequence > *after_sequence && selected.len() < *limit,
                HistorySelection::Exact(sequences) => sequences.contains(&row.sequence),
                HistorySelection::Before {
                    before_sequence, ..
                } => row.sequence < *before_sequence,
            };
            if wanted {
                selected.push_back(row);
                if let HistorySelection::Before { limit, .. } = &selection
                    && selected.len() > *limit
                {
                    selected.pop_front();
                }
            }
        }
    }
    if matches!(&selection, HistorySelection::Exact(sequences) if selected.len() != sequences.len())
    {
        return Err(unavailable(&path, "exact history coordinate is missing"));
    }
    selected
        .into_iter()
        .map(|row| {
            let event = read_locator_event(ops, scope, ledger, &row)?;
            if !key.matches(&event) {
                return Err(StoreError::at_offset(
                    StoreErrorCode::CorruptLedger,
                    ledger,
                    row.offset,
                    "indexed event does not match its exact key, locator or canonical digests",
                ));
            }
            Ok((event, row.offset))
        })
        .collect()
}

/// Exact revision/tip or owner anchor from the already acquired summary.
/// No second traversal of append-only operation/object history buckets.
pub(crate) fn work_package_spec_event(
    ops: &dyn FileOps,
    scope: &IoScope,
    ledger: &Path,
    rows: &WorkPackageSpecSummaryRows,
    key: Option<&WorkPackageSpecSummaryKey>,
) -> Result<Option<StoredEvent>, StoreError> {
    let locator = match key {
        Some(key) => rows.locators.get(key),
        None => rows.anchor_locator.as_ref(),
    };
    let Some(locator) = locator else {
        return Ok(None);
    };
    let event = read_locator_event(ops, scope, ledger, locator)?;
    if !event
        .action
        .as_str()
        .starts_with("keelume.work_package_spec.")
        || matches!(key, Some(WorkPackageSpecSummaryKey::Revision { work_package_id, revision })
        if !event.subjects.contains(&ObjectRef::WorkPackageSpecRevision {
            work_package_id: work_package_id.clone(), revision: *revision,
        }))
    {
        return Err(unavailable(
            ledger,
            "WorkPackageSpec locator does not match event identity",
        ));
    }
    if key.is_none()
        && rows.last_event.as_ref().is_none_or(|anchor| {
            anchor.sequence != event.sequence
                || anchor.event_digest != event.event_digest
                || anchor.operation_id != event.operation_id
        })
    {
        return Err(unavailable(
            ledger,
            "WorkPackageSpec anchor does not match canonical event",
        ));
    }
    Ok(Some(event))
}

fn is_finding_event(event: &StoredEvent) -> bool {
    // Canonical Finding actions use finding.*.v1, unlike cpb.* owners.
    // Only namespace routing belongs here; Engine validates the action policy.
    event.action.as_str().starts_with("finding.")
}

fn is_evidence_event(event: &StoredEvent) -> bool {
    event.action.as_str() == "record_evidence_v1"
}

fn is_release_event(event: &StoredEvent) -> bool {
    event.action.as_str().starts_with("keelume.release.")
}
fn release_summary_key(sequence: u64) -> String {
    format!("release-summary:{sequence}")
}
pub(crate) fn latest_release_event(
    ops: &dyn FileOps,
    scope: &IoScope,
    ledger: &Path,
    rows: &[ReleaseSummaryRow],
) -> Result<Option<StoredEvent>, StoreError> {
    rows.last()
        .map(|row| release_event(ops, scope, ledger, row))
        .transpose()
}

fn release_event(
    ops: &dyn FileOps,
    scope: &IoScope,
    ledger: &Path,
    row: &ReleaseSummaryRow,
) -> Result<StoredEvent, StoreError> {
    let event = read_locator_event(ops, scope, ledger, &row.locator)?;
    if !is_release_event(&event) {
        return Err(unavailable(
            ledger,
            "Release locator differs from owner event",
        ));
    }
    Ok(event)
}

/// Hydrate only selected records using the complete qualified summary's locators.
pub(crate) fn release_events(
    ops: &dyn FileOps,
    scope: &IoScope,
    ledger: &Path,
    rows: &[ReleaseSummaryRow],
    sequences: &[u64],
) -> Result<Vec<StoredEvent>, StoreError> {
    let mut seen = std::collections::BTreeSet::new();
    sequences
        .iter()
        .map(|sequence| {
            if !seen.insert(sequence) {
                return Err(unavailable(ledger, "duplicate Release event request"));
            }
            let index = rows
                .binary_search_by_key(sequence, ReleaseSummaryRow::event_sequence)
                .map_err(|_| unavailable(ledger, "Release descriptor is absent"))?;
            release_event(ops, scope, ledger, &rows[index])
        })
        .collect()
}

/// Exact requested bodies using already checked private locators; no bucket scan.
pub(crate) fn evidence_events(
    ops: &dyn FileOps,
    scope: &IoScope,
    ledger: &Path,
    rows: &[EvidenceSummaryRow],
    sequences: &[u64],
) -> Result<Vec<StoredEvent>, StoreError> {
    let mut seen = std::collections::BTreeSet::new();
    sequences
        .iter()
        .map(|sequence| {
            if !seen.insert(sequence) {
                return Err(unavailable(ledger, "duplicate Evidence event request"));
            }
            let index = rows
                .binary_search_by_key(sequence, EvidenceSummaryRow::event_sequence)
                .map_err(|_| unavailable(ledger, "Evidence descriptor is absent"))?;
            let row = &rows[index];
            let event = read_locator_event(ops, scope, ledger, &row.locator)?;
            if !is_evidence_event(&event)
                || !event.subjects.contains(&ObjectRef::Evidence {
                    evidence_id: row.evidence_id.clone(),
                })
            {
                return Err(unavailable(
                    ledger,
                    "Evidence locator differs from event or subject",
                ));
            }
            Ok(event)
        })
        .collect()
}

/// Complete selected Finding digest streams from namespace-specific locators.
/// Each affected bucket is checked once; no canonical payload is parsed here.
pub(crate) fn finding_event_digests(
    ops: &dyn FileOps,
    scope: &IoScope,
    directory: &Path,
    manifest: &HistoryManifest,
    tips: &[FindingSummaryTip],
    ids: &[FindingId],
    cut: u64,
) -> Result<Vec<Sha256Digest>, StoreError> {
    let mut groups = BTreeMap::<usize, BTreeMap<String, &FindingSummaryTip>>::new();
    for id in ids {
        let index = tips
            .binary_search_by(|tip| tip.finding_id.cmp(id))
            .map_err(|_| unavailable(directory, "Finding digest request has no tip"))?;
        let key = HistoryKey::FindingEvent(id).encoded()?;
        if groups
            .entry(bucket(&key))
            .or_default()
            .insert(key, &tips[index])
            .is_some()
        {
            return Err(unavailable(directory, "duplicate Finding digest request"));
        }
    }
    let mut events = BTreeMap::new();
    for (index, selected) in groups {
        let path = directory.join(format!("{index:02x}.jsonl"));
        let bytes = checked_bucket(ops, scope, &path, &manifest.buckets[index])?;
        let mut previous_sequence = 0;
        let mut latest = BTreeMap::new();
        for line in bytes.split_inclusive(|byte| *byte == b'\n') {
            let HistoryRow::Locator(row) =
                decode_row(line, &path, index, &manifest.anchor, &mut previous_sequence)?
            else {
                continue;
            };
            if row.sequence <= cut && selected.contains_key(&row.key) {
                let digest = Sha256Digest::new(row.event_digest)
                    .map_err(|e| unavailable(&path, e.to_string()))?;
                if events.insert(row.sequence, digest.clone()).is_some() {
                    return Err(unavailable(&path, "duplicate Finding digest coordinate"));
                }
                latest.insert(row.key, (row.sequence, digest));
            }
        }
        for (key, tip) in selected {
            if latest.get(&key) != Some(&(tip.event_sequence, tip.event_digest.clone())) {
                return Err(unavailable(
                    &path,
                    "Finding timeline is missing its qualified tip",
                ));
            }
        }
    }
    Ok(events.into_values().collect())
}

/// Reuse the checked summary's private locators; no history-bucket rescan.
pub(crate) fn finding_events(
    ops: &dyn FileOps,
    scope: &IoScope,
    ledger: &Path,
    tips: &[FindingSummaryTip],
    ids: &[FindingId],
) -> Result<Vec<StoredEvent>, StoreError> {
    let mut seen = std::collections::BTreeSet::new();
    ids.iter()
        .map(|id| {
            if !seen.insert(id) {
                return Err(unavailable(ledger, "duplicate Finding event request"));
            }
            // summary_rows seals this vector in ID order; point reads do not
            // rebuild a second map of every (including closed) Finding.
            let index = tips
                .binary_search_by(|tip| tip.finding_id.cmp(id))
                .map_err(|_| unavailable(ledger, "Finding tip is absent"))?;
            let tip = &tips[index];
            let event = read_locator_event(ops, scope, ledger, &tip.locator)?;
            if !is_finding_event(&event)
                || !event.subjects.contains(&ObjectRef::Finding {
                    finding_id: id.clone(),
                })
            {
                return Err(unavailable(
                    ledger,
                    "Finding locator differs from owner event or subject",
                ));
            }
            Ok(event)
        })
        .collect()
}

fn read_locator_event(
    ops: &dyn FileOps,
    scope: &IoScope,
    ledger: &Path,
    row: &Locator,
) -> Result<StoredEvent, StoreError> {
    let bytes = ops.read_range(scope, ledger, row.offset, row.length)?;
    record_read_work(HistoryReadWork {
        canonical_range_reads: 1,
        canonical_range_bytes: bytes.len() as u64,
        ..HistoryReadWork::default()
    });
    let body = bytes.strip_suffix(b"\n").ok_or_else(|| {
        StoreError::at_offset(
            StoreErrorCode::CorruptLedger,
            ledger,
            row.offset,
            "indexed event has no newline",
        )
    })?;
    let event = decode_stored_event(body)
        .map_err(|error| StoreError::at_offset(error.code, ledger, row.offset, error.detail))?;
    if event.sequence != row.sequence
        || event.event_digest.as_str() != row.event_digest
        || event.previous_digest.as_ref().map(|id| id.as_str()) != row.previous_digest.as_deref()
        || sha256(&stored_preimage(&event)?) != event.event_digest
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
            ledger,
            row.offset,
            "indexed event does not match its locator or canonical digests",
        ));
    }
    Ok(event)
}

/// Read the already acquired complete occurrence locators and owner anchor.
/// No second bucket scan or per-occurrence operation lookup. The read facade
/// binds this inventory to one live generation before and after these ranges.
pub(crate) fn planning_events(
    ops: &dyn FileOps,
    scope: &IoScope,
    ledger: &Path,
    rows: &PlanningSummaryRows,
) -> Result<(Vec<StoredEvent>, Option<StoredEvent>), StoreError> {
    let mut events = Vec::with_capacity(rows.selection_locators.len());
    for row in rows.selection_locators.values() {
        let event = read_locator_event(ops, scope, ledger, row)?;
        if event.action.as_str() != PLANNING_SELECTION_ACTION {
            return Err(unavailable(
                ledger,
                "Planning occurrence locator points outside selection events",
            ));
        }
        events.push(event);
    }
    let anchor = rows
        .anchor_locator
        .as_ref()
        .map(|row| {
            let event = if let Some(selection) = rows.selection_locators.get(&row.sequence) {
                // Different index keys can name the same event, never different ranges.
                if selection.offset != row.offset
                    || selection.length != row.length
                    || selection.event_digest != row.event_digest
                    || selection.previous_digest != row.previous_digest
                {
                    return Err(unavailable(
                        ledger,
                        "Planning anchor conflicts with occurrence locator",
                    ));
                }
                events
                    .iter()
                    .find(|event| event.sequence == row.sequence)
                    .expect("acquired occurrence")
                    .clone()
            } else {
                read_locator_event(ops, scope, ledger, row)?
            };
            check_planning_anchor(ledger, rows, event)
        })
        .transpose()?;
    Ok((events, anchor))
}

/// Raw current consumers need only the owner anchor, not historical selections.
pub(crate) fn planning_anchor_event(
    ops: &dyn FileOps,
    scope: &IoScope,
    ledger: &Path,
    rows: &PlanningSummaryRows,
) -> Result<Option<StoredEvent>, StoreError> {
    rows.anchor_locator
        .as_ref()
        .map(|row| {
            let event = read_locator_event(ops, scope, ledger, row)?;
            check_planning_anchor(ledger, rows, event)
        })
        .transpose()
}

fn check_planning_anchor(
    ledger: &Path,
    rows: &PlanningSummaryRows,
    event: StoredEvent,
) -> Result<StoredEvent, StoreError> {
    let expected = rows
        .last_event
        .as_ref()
        .ok_or_else(|| unavailable(ledger, "missing Planning anchor"))?;
    if !event.action.as_str().starts_with("keelume.planning.")
        || event.sequence != expected.sequence
        || event.event_digest != expected.event_digest
        || event.operation_id != expected.operation_id
    {
        return Err(unavailable(
            ledger,
            "Planning anchor differs from canonical event",
        ));
    }
    Ok(event)
}

/// Segmented current locators have their own wire format. The retained legacy
/// history reader above keeps its full-file contract and never consumes these.
pub(crate) mod segmented {
    use super::*;
    use crate::{
        Store, lock::WriterLease, replay_candidate::AuthorityFileStampV1, segments::SegmentEventV1,
    };
    use keelume_model::{
        CanonicalEventCutV1, CanonicalSegmentEventRangeV1, CanonicalSegmentPositionV1,
        canonical::{CANONICAL_CONTROL_MAX_BYTES, CANONICAL_PAGE_MAX_BYTES, parse_json_strict},
        current::CurrentEventEnvelopeV1,
    };
    use sha2::{Digest, Sha256};
    use std::{collections::BTreeSet, path::PathBuf};
    const BUFFER_BYTES: usize = 64 * 1024;
    #[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct Position {
        pub ordinal: u64,
        pub byte_boundary: u64,
    }
    impl From<&CanonicalSegmentPositionV1> for Position {
        fn from(p: &CanonicalSegmentPositionV1) -> Self {
            Self {
                ordinal: p.ordinal,
                byte_boundary: p.byte_boundary,
            }
        }
    }
    impl Position {
        pub fn physical(&self) -> CanonicalSegmentPositionV1 {
            CanonicalSegmentPositionV1 {
                ordinal: self.ordinal,
                byte_boundary: self.byte_boundary,
            }
        }
    }
    #[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct Range {
        pub ordinal: u64,
        pub byte_offset: u64,
        pub byte_boundary: u64,
    }
    impl From<&CanonicalSegmentEventRangeV1> for Range {
        fn from(r: &CanonicalSegmentEventRangeV1) -> Self {
            Self {
                ordinal: r.ordinal,
                byte_offset: r.byte_offset,
                byte_boundary: r.byte_boundary,
            }
        }
    }
    impl Range {
        pub fn physical(&self) -> CanonicalSegmentEventRangeV1 {
            CanonicalSegmentEventRangeV1 {
                ordinal: self.ordinal,
                byte_offset: self.byte_offset,
                byte_boundary: self.byte_boundary,
            }
        }
    }
    #[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct Cut {
        pub sequence: u64,
        pub event_digest: Option<String>,
        pub encoded_byte_count: u64,
    }
    impl From<&CanonicalEventCutV1> for Cut {
        fn from(c: &CanonicalEventCutV1) -> Self {
            Self {
                sequence: c.sequence,
                event_digest: c.event_digest.as_ref().map(|d| d.as_str().into()),
                encoded_byte_count: c.encoded_byte_count,
            }
        }
    }
    impl Cut {
        pub fn logical(&self) -> Result<CanonicalEventCutV1, StoreError> {
            let digest = self
                .event_digest
                .as_ref()
                .map(Sha256Digest::new)
                .transpose()
                .map_err(bad)?;
            if (self.sequence == 0) != digest.is_none()
                || (self.sequence == 0) != (self.encoded_byte_count == 0)
            {
                return Err(bad("invalid current index cut"));
            }
            Ok(CanonicalEventCutV1 {
                sequence: self.sequence,
                event_digest: digest,
                encoded_byte_count: self.encoded_byte_count,
            })
        }
    }
    /// Stable origin of the retained contiguous segment interval, not the
    /// latest current base. The caller binds the checked predecessor anchor,
    /// roots and first segment start in source_binding and retains their guards.
    #[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct RetentionSeed {
        pub before: Cut,
        pub position: Position,
        binding: Option<String>,
    }
    impl RetentionSeed {
        pub(crate) fn genesis() -> Self {
            Self {
                before: Cut {
                    sequence: 0,
                    event_digest: None,
                    encoded_byte_count: 0,
                },
                position: Position {
                    ordinal: 0,
                    byte_boundary: 0,
                },
                binding: None,
            }
        }
        pub(crate) fn retained(
            before: &CanonicalEventCutV1,
            position: &CanonicalSegmentPositionV1,
            source_binding: &Sha256Digest,
        ) -> Result<Self, StoreError> {
            let result = Self {
                before: Cut::from(before),
                position: Position::from(position),
                binding: Some(source_binding.as_str().into()),
            };
            result.validate()?;
            Ok(result)
        }
        fn validate(&self) -> Result<(), StoreError> {
            self.before.logical()?;
            if self.before.sequence == 0 {
                if self != &Self::genesis() {
                    return Err(bad("genesis locator seed has retained coordinates"));
                }
            } else {
                let binding = self
                    .binding
                    .as_ref()
                    .ok_or_else(|| bad("retained locator seed lacks its source binding"))?;
                Sha256Digest::new(binding).map_err(bad)?;
                if self.position.ordinal == 0 || self.position.byte_boundary != 0 {
                    return Err(bad(
                        "retained locator seed must start a later complete segment",
                    ));
                }
            }
            Ok(())
        }
    }
    #[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct Row {
        pub key: String,
        pub through: Cut,
        pub range: Range,
        pub previous_digest: Option<String>,
    }
    #[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
    #[serde(deny_unknown_fields)]
    struct Head {
        page_count: u64,
        row_count: u64,
        last_page_length: u64,
        last_page_rows: u64,
        last_page_digest: String,
    }
    impl Head {
        fn empty() -> Self {
            Self {
                page_count: 0,
                row_count: 0,
                last_page_length: 0,
                last_page_rows: 0,
                last_page_digest: sha256(&[]).as_str().into(),
            }
        }
    }
    #[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
    #[serde(deny_unknown_fields)]
    struct Previous {
        length: u64,
        rows: u64,
        digest: String,
    }
    #[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
    #[serde(deny_unknown_fields)]
    struct Header {
        schema_version: u64,
        bucket: u8,
        ordinal: u64,
        previous: Option<Previous>,
    }
    #[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct Manifest {
        schema_version: u64,
        pub generation_id: String,
        binding: String,
        pub generation: u64,
        pub seed: RetentionSeed,
        pub through: Cut,
        pub position: Position,
        pub anchor: Option<Row>,
        buckets: Vec<Head>,
    }
    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Envelope {
        manifest: Manifest,
        digest: String,
    }
    fn bad(detail: impl ToString) -> StoreError {
        StoreError::new(StoreErrorCode::RecoveryRequired, detail.to_string())
    }
    pub(crate) fn directory(store: &Store) -> PathBuf {
        store.root.authority_path().join(".runtime/operations-v3")
    }
    fn page_path(store: &Store, generation: u64, bucket: u8, ordinal: u64) -> PathBuf {
        directory(store)
            .join(format!("generation-{generation:020}"))
            .join(format!("{bucket:02x}-{ordinal:020}.jsonl"))
    }
    pub(crate) fn operation_key(
        address: &keelume_model::event::OperationAddress,
    ) -> Result<String, StoreError> {
        super::HistoryKey::CurrentOperation(address).encoded()
    }
    fn decode<T: serde::de::DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T, StoreError> {
        let v = parse_json_strict(bytes).map_err(bad)?;
        let result: T = serde_json::from_value(v.clone()).map_err(bad)?;
        if canonical_value(&result)? != bytes || serde_json::to_value(&result).map_err(bad)? != v {
            return Err(bad("current locator row is not complete canonical bytes"));
        }
        Ok(result)
    }
    impl Manifest {
        pub(crate) fn empty(store: &Store, binding: &Sha256Digest, generation: u64) -> Self {
            let seed = RetentionSeed::genesis();
            Self {
                schema_version: 2,
                generation_id: store.generation_id().as_str().into(),
                binding: binding.as_str().into(),
                generation,
                through: seed.before.clone(),
                position: seed.position.clone(),
                seed,
                anchor: None,
                buckets: vec![Head::empty(); 256],
            }
        }
        fn seeded(
            store: &Store,
            binding: &Sha256Digest,
            generation: u64,
            seed: &RetentionSeed,
        ) -> Result<Self, StoreError> {
            seed.validate()?;
            let mut manifest = Self::empty(store, binding, generation);
            manifest.seed = seed.clone();
            manifest.through = seed.before.clone();
            manifest.position = seed.position.clone();
            Ok(manifest)
        }
        fn encode(&self) -> Result<Vec<u8>, StoreError> {
            let bytes = canonical_value(&Envelope {
                manifest: self.clone(),
                digest: sha256(&canonical_value(self)?).as_str().into(),
            })?;
            if bytes.len() as u64 > CANONICAL_CONTROL_MAX_BYTES {
                return Err(bad("current locator manifest exceeds control bound"));
            }
            Ok(bytes)
        }
    }
    pub(crate) struct ObservedManifest {
        pub manifest: Manifest,
        pub stamp: AuthorityFileStampV1,
    }
    impl ObservedManifest {
        pub(crate) fn check(&self, store: &Store) -> Result<(), StoreError> {
            if store
                .io_scope
                .file_stamp(&directory(store).join("manifest.json"))?
                != self.stamp
            {
                return Err(StoreError::new(
                    StoreErrorCode::ReadSourceChanged,
                    "locator manifest changed",
                ));
            }
            Ok(())
        }
    }
    pub(crate) struct Lookup {
        pub rows: Vec<Vec<Row>>,
        errors: Vec<Option<std::sync::Arc<StoreError>>>,
        stamps: Vec<AuthorityFileStampV1>,
    }
    impl Lookup {
        pub(crate) fn rows_for(&self, index: usize) -> Result<&[Row], StoreError> {
            if let Some(error) = &self.errors[index] {
                return Err(StoreError {
                    code: error.code,
                    path: error.path.clone(),
                    offset: error.offset,
                    detail: error.detail.clone(),
                });
            }
            Ok(&self.rows[index])
        }
        pub(crate) fn check(&self, store: &Store) -> Result<(), StoreError> {
            for stamp in &self.stamps {
                if store
                    .io_scope
                    .file_stamp(&store.root.as_path().join(&stamp.relative_path))?
                    != *stamp
                {
                    return Err(StoreError::new(
                        StoreErrorCode::ReadSourceChanged,
                        "locator source changed",
                    ));
                }
            }
            Ok(())
        }
    }
    pub(crate) fn load(
        store: &Store,
        binding: &Sha256Digest,
        seed: &RetentionSeed,
    ) -> Result<ObservedManifest, StoreError> {
        seed.validate()?;
        let path = directory(store).join("manifest.json");
        let stamp = store.io_scope.file_stamp(&path)?;
        if stamp.length > CANONICAL_CONTROL_MAX_BYTES {
            return Err(bad("current locator manifest exceeds bound"));
        }
        let read = store
            .ops
            .read_bounded_exact(&store.io_scope, &path, stamp.length)?;
        let raw: Envelope = decode(&read.bytes)?;
        let manifest = raw.manifest;
        if read.stamp != stamp
            || raw.digest != sha256(&canonical_value(&manifest)?).as_str()
            || manifest.schema_version != 2
            || &manifest.seed != seed
            || manifest.generation_id != store.generation_id().as_str()
            || manifest.binding != binding.as_str()
            || manifest.buckets.len() != 256
        {
            return Err(bad(
                "current locator manifest differs from its source/version",
            ));
        }
        manifest.seed.validate()?;
        manifest.through.logical()?;
        let at_seed = manifest.through == seed.before;
        if at_seed != manifest.anchor.is_none()
            || (!at_seed
                && (manifest.through.sequence <= seed.before.sequence
                    || manifest.through.encoded_byte_count <= seed.before.encoded_byte_count))
            || manifest.position.ordinal < seed.position.ordinal
            || (manifest.position.ordinal == seed.position.ordinal
                && manifest.position.byte_boundary < seed.position.byte_boundary)
        {
            return Err(bad(
                "current locator coverage does not continue its retention seed",
            ));
        }
        for h in &manifest.buckets {
            Sha256Digest::new(&h.last_page_digest).map_err(bad)?;
            if (h.page_count == 0) != (h.row_count == 0)
                || (h.page_count > 0
                    && (h.last_page_rows == 0
                        || h.last_page_length == 0
                        || h.last_page_rows > h.row_count
                        || h.page_count > h.row_count))
                || h.last_page_length > CANONICAL_PAGE_MAX_BYTES
                || (h.page_count == 0
                    && (h.last_page_length != 0
                        || h.last_page_rows != 0
                        || h.last_page_digest != sha256(&[]).as_str()))
            {
                return Err(bad("invalid current locator page head"));
            }
        }
        if let Some(anchor) = &manifest.anchor {
            if anchor.through != manifest.through
                || anchor.range.ordinal != manifest.position.ordinal
                || anchor.range.byte_boundary != manifest.position.byte_boundary
                || anchor.range.byte_offset >= anchor.range.byte_boundary
                || anchor.range.ordinal < seed.position.ordinal
                || anchor.through.sequence <= seed.before.sequence
            {
                return Err(bad("locator anchor differs from coverage"));
            }
        } else if manifest.position != seed.position
            || manifest.buckets.iter().any(|head| head.row_count != 0)
        {
            return Err(bad("seed-only locator has rows or another position"));
        }
        let result = ObservedManifest { manifest, stamp };
        result.check(store)?;
        Ok(result)
    }
    pub(crate) fn publish(store: &Store, manifest: &Manifest) -> Result<(), StoreError> {
        let dir = directory(store);
        store.ops.atomic_replace(
            &store.io_scope,
            &dir,
            &dir.join("manifest.json"),
            &manifest.encode()?,
        )?;
        store.ops.sync_dir(&store.io_scope, &dir)
    }
    pub(crate) fn initialize(
        store: &Store,
        lease: &WriterLease,
        binding: &Sha256Digest,
    ) -> Result<ObservedManifest, StoreError> {
        store.validate_writer_lease(lease)?;
        let dir = directory(store);
        store.create_dir_durable(&dir, 0)?;
        match crate::identity::observed_metadata(&dir.join("manifest.json")) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(StoreError::io(dir.join("manifest.json"), e)),
            Ok(_) => return Err(bad("current locator manifest already exists")),
        }
        let seed = RetentionSeed::genesis();
        let m = Manifest::empty(store, binding, 0);
        publish(store, &m)?;
        load(store, binding, &seed)
    }
    /// A finite batch scans each requested bucket once and retains only matching
    /// rows. Missing is returned only after every committed page was verified.
    pub(crate) fn lookup(
        store: &Store,
        observed: &ObservedManifest,
        keys: &[String],
    ) -> Result<Lookup, StoreError> {
        observed.check(store)?;
        let m = &observed.manifest;
        let mut stamps = vec![observed.stamp.clone()];
        let wanted: BTreeSet<_> = keys.iter().cloned().collect();
        let buckets: BTreeSet<_> = wanted.iter().map(|k| super::bucket(k) as u8).collect();
        let mut hits = BTreeMap::<String, Vec<Row>>::new();
        let mut errors = BTreeMap::<u8, std::sync::Arc<StoreError>>::new();
        for bucket in buckets {
            let result = (|| -> Result<(), StoreError> {
                let head = &m.buckets[bucket as usize];
                let mut previous = None;
                let mut count = 0_u64;
                for ordinal in 0..head.page_count {
                    let path = page_path(store, m.generation, bucket, ordinal);
                    let stamp = store.io_scope.file_stamp(&path)?;
                    let length = if ordinal + 1 == head.page_count {
                        head.last_page_length
                    } else {
                        stamp.length
                    };
                    if stamp.length > CANONICAL_PAGE_MAX_BYTES
                        || length == 0
                        || length > stamp.length
                    {
                        return Err(bad("missing/oversized current locator page"));
                    }
                    let bytes = store.ops.read_range(&store.io_scope, &path, 0, length)?;
                    if bytes.len() as u64 != length {
                        return Err(bad("short current locator page"));
                    }
                    let mut lines = bytes.split_inclusive(|b| *b == b'\n');
                    let header: Header = decode(
                        lines
                            .next()
                            .and_then(|line| line.strip_suffix(b"\n"))
                            .ok_or_else(|| bad("locator page lacks its header"))?,
                    )?;
                    if header.schema_version != 1
                        || header.bucket != bucket
                        || header.ordinal != ordinal
                        || header.previous != previous
                    {
                        return Err(bad("current locator page chain differs"));
                    }
                    let mut rows = 0_u64;
                    for line in lines {
                        let row: Row = decode(
                            line.strip_suffix(b"\n")
                                .ok_or_else(|| bad("partial committed locator row"))?,
                        )?;
                        if super::bucket(&row.key) != bucket as usize
                            || row.through.sequence <= m.seed.before.sequence
                            || row.through.sequence > m.through.sequence
                            || row.through.encoded_byte_count <= m.seed.before.encoded_byte_count
                            || row.range.ordinal < m.seed.position.ordinal
                            || (row.range.ordinal == m.seed.position.ordinal
                                && row.range.byte_offset < m.seed.position.byte_boundary)
                            || row.range.byte_offset >= row.range.byte_boundary
                            || row.range.byte_boundary
                                > keelume_model::canonical::CANONICAL_SEGMENT_MAX_BYTES
                        {
                            return Err(bad("invalid current locator row coordinates"));
                        }
                        row.through.logical()?;
                        if wanted.contains(&row.key) {
                            hits.entry(row.key.clone()).or_default().push(row);
                        }
                        rows = rows
                            .checked_add(1)
                            .ok_or_else(|| bad("locator row count overflow"))?;
                    }
                    count = count
                        .checked_add(rows)
                        .ok_or_else(|| bad("locator count overflow"))?;
                    let hash = sha256(&bytes);
                    if ordinal + 1 == head.page_count
                        && (hash.as_str() != head.last_page_digest || rows != head.last_page_rows)
                    {
                        return Err(bad("current locator tail page differs from manifest"));
                    }
                    if store.io_scope.file_stamp(&path)? != stamp {
                        return Err(bad("current locator page changed during read"));
                    }
                    stamps.push(stamp);
                    previous = Some(Previous {
                        length,
                        rows,
                        digest: hash.as_str().into(),
                    });
                    super::record_read_work(super::HistoryReadWork {
                        checked_bucket_reads: 1,
                        checked_bucket_bytes: length,
                        decoded_rows: rows,
                        decoded_locator_rows: rows,
                        ..Default::default()
                    });
                }
                if count != head.row_count {
                    return Err(bad("current locator page counts differ from manifest"));
                }
                Ok(())
            })();
            if let Err(error) = result {
                errors.insert(bucket, std::sync::Arc::new(error));
            }
        }
        let result = Lookup {
            rows: keys
                .iter()
                .map(|k| hits.get(k).cloned().unwrap_or_default())
                .collect(),
            errors: keys
                .iter()
                .map(|key| errors.get(&(super::bucket(key) as u8)).cloned())
                .collect(),
            stamps,
        };
        result.check(store)?;
        Ok(result)
    }
    struct PageWriter {
        ordinal: u64,
        length: u64,
        rows: u64,
        hash: Sha256,
        buffer: Vec<u8>,
        stamp: AuthorityFileStampV1,
    }
    /// At most 256 small flush buffers, plus one bounded old page read; no
    /// whole-ledger or all-history event collection is used by this builder.
    pub(crate) struct Writer<'a> {
        store: &'a Store,
        manifest: Manifest,
        pages: BTreeMap<u8, PageWriter>,
        initial_manifest: Option<AuthorityFileStampV1>,
    }
    impl<'a> Writer<'a> {
        pub(crate) fn extend(
            store: &'a Store,
            lease: &WriterLease,
            observed: &ObservedManifest,
        ) -> Result<Self, StoreError> {
            observed.check(store)?;
            let writer = Self::new(store, lease, observed.manifest.clone())?;
            if writer.initial_manifest.as_ref() != Some(&observed.stamp) {
                return Err(bad("locator manifest changed before extension"));
            }
            Ok(writer)
        }
        fn new(
            store: &'a Store,
            lease: &WriterLease,
            manifest: Manifest,
        ) -> Result<Self, StoreError> {
            store.validate_writer_lease(lease)?;
            let dir = directory(store);
            store.create_dir_durable(&dir, 0)?;
            store.create_dir_durable(
                &dir.join(format!("generation-{:020}", manifest.generation)),
                0,
            )?;
            let path = dir.join("manifest.json");
            let initial_manifest = match crate::identity::observed_metadata(&path) {
                Ok(_) => Some(store.io_scope.file_stamp(&path)?),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(StoreError::io(path, e)),
            };
            Ok(Self {
                store,
                manifest,
                pages: BTreeMap::new(),
                initial_manifest,
            })
        }
        fn open_page(&mut self, bucket: u8) -> Result<(), StoreError> {
            if self.pages.contains_key(&bucket) {
                return Ok(());
            }
            let head = self.manifest.buckets[bucket as usize].clone();
            if head.page_count == 0 {
                return self.new_page(bucket, None);
            }
            let ordinal = head.page_count - 1;
            let path = page_path(self.store, self.manifest.generation, bucket, ordinal);
            let before = self.store.io_scope.file_stamp(&path)?;
            if before.length > CANONICAL_PAGE_MAX_BYTES || before.length < head.last_page_length {
                return Err(bad("existing locator page is incomplete"));
            }
            let bytes =
                self.store
                    .ops
                    .read_range(&self.store.io_scope, &path, 0, head.last_page_length)?;
            if sha256(&bytes).as_str() != head.last_page_digest {
                return Err(bad("existing locator prefix differs from published head"));
            }
            if self.store.io_scope.file_stamp(&path)? != before {
                return Err(bad("locator page changed before extension"));
            }
            if before.length != head.last_page_length {
                self.store
                    .ops
                    .truncate(&self.store.io_scope, &path, head.last_page_length)?;
            }
            let mut hash = Sha256::new();
            hash.update(&bytes);
            self.pages.insert(
                bucket,
                PageWriter {
                    ordinal,
                    length: head.last_page_length,
                    rows: head.last_page_rows,
                    hash,
                    buffer: Vec::new(),
                    stamp: self.store.io_scope.file_stamp(&path)?,
                },
            );
            Ok(())
        }
        fn new_page(&mut self, bucket: u8, previous: Option<Previous>) -> Result<(), StoreError> {
            let head = &mut self.manifest.buckets[bucket as usize];
            let ordinal = head.page_count;
            let path = page_path(self.store, self.manifest.generation, bucket, ordinal);
            let dir = path.parent().unwrap();
            // These exact generation/bucket/ordinal paths are derived staging
            // until manifest publication. They never authorize canonical data.
            let mut bytes = canonical_value(&Header {
                schema_version: 1,
                bucket,
                ordinal,
                previous,
            })?;
            bytes.push(b'\n');
            self.store
                .ops
                .atomic_replace(&self.store.io_scope, dir, &path, &bytes)?;
            let mut hash = Sha256::new();
            hash.update(&bytes);
            self.pages.insert(
                bucket,
                PageWriter {
                    ordinal,
                    length: bytes.len() as u64,
                    rows: 0,
                    hash,
                    buffer: Vec::new(),
                    stamp: self.store.io_scope.file_stamp(&path)?,
                },
            );
            head.page_count = head
                .page_count
                .checked_add(1)
                .ok_or_else(|| bad("locator page ordinal overflow"))?;
            Ok(())
        }
        fn flush(&mut self, bucket: u8) -> Result<(), StoreError> {
            let page = self.pages.get_mut(&bucket).unwrap();
            if page.buffer.is_empty() {
                return Ok(());
            }
            let path = page_path(self.store, self.manifest.generation, bucket, page.ordinal);
            self.store.ops.append_derived_page_chunk(
                &self.store.io_scope,
                &path,
                &page.buffer,
                &page.stamp,
            )?;
            page.stamp = self.store.io_scope.file_stamp(&path)?;
            page.buffer.clear();
            Ok(())
        }
        fn finish_page(&mut self, bucket: u8) -> Result<Previous, StoreError> {
            self.flush(bucket)?;
            let page = self.pages.get(&bucket).unwrap();
            let path = page_path(self.store, self.manifest.generation, bucket, page.ordinal);
            self.store.ops.sync_file(&self.store.io_scope, &path)?;
            if self.store.io_scope.file_stamp(&path)? != page.stamp {
                return Err(bad("locator page changed before publication"));
            }
            let result = Previous {
                length: page.length,
                rows: page.rows,
                digest: format!("sha256:{:x}", page.hash.clone().finalize()),
            };
            let head = &mut self.manifest.buckets[bucket as usize];
            head.last_page_length = result.length;
            head.last_page_rows = result.rows;
            head.last_page_digest = result.digest.clone();
            Ok(result)
        }
        fn push_row(&mut self, row: Row) -> Result<(), StoreError> {
            let bucket = super::bucket(&row.key) as u8;
            self.open_page(bucket)?;
            let mut bytes = canonical_value(&row)?;
            bytes.push(b'\n');
            if bytes.len() as u64 > CANONICAL_CONTROL_MAX_BYTES {
                return Err(bad("locator row exceeds control bound"));
            }
            if self.pages[&bucket]
                .length
                .checked_add(bytes.len() as u64)
                .is_none_or(|n| n > CANONICAL_PAGE_MAX_BYTES)
            {
                let previous = self.finish_page(bucket)?;
                self.pages.remove(&bucket);
                self.new_page(bucket, Some(previous))?;
            }
            let page = self.pages.get_mut(&bucket).unwrap();
            if page.length + bytes.len() as u64 > CANONICAL_PAGE_MAX_BYTES {
                return Err(bad("locator header plus row exceeds page bound"));
            }
            page.hash.update(&bytes);
            page.length += bytes.len() as u64;
            page.rows += 1;
            page.buffer.extend(bytes);
            self.manifest.buckets[bucket as usize].row_count = self.manifest.buckets
                [bucket as usize]
                .row_count
                .checked_add(1)
                .ok_or_else(|| bad("locator count overflow"))?;
            if self.pages[&bucket].buffer.len() >= BUFFER_BYTES {
                self.flush(bucket)?;
            }
            Ok(())
        }
        pub(crate) fn push(&mut self, row: &SegmentEventV1) -> Result<(), StoreError> {
            if row.event.sequence
                != self
                    .manifest
                    .through
                    .sequence
                    .checked_add(1)
                    .ok_or_else(|| bad("locator sequence overflow"))?
                || row.event.previous_digest.as_ref().map(|d| d.as_str())
                    != self.manifest.through.event_digest.as_deref()
            {
                return Err(bad("locator stream does not continue its coverage"));
            }
            let length = row
                .range
                .byte_boundary
                .checked_sub(row.range.byte_offset)
                .filter(|n| *n > 0)
                .ok_or_else(|| bad("locator event has an empty/reversed physical range"))?;
            if self.manifest.through.encoded_byte_count.checked_add(length)
                != Some(row.through.encoded_byte_count)
                || row.through.sequence != row.event.sequence
                || row.through.event_digest.as_ref() != Some(&row.event.event_digest)
                || row.event.generation_id.as_str() != self.manifest.generation_id
                || row.event.protocol != keelume_model::NG_PROTOCOL
                || row.range.byte_boundary > keelume_model::canonical::CANONICAL_SEGMENT_MAX_BYTES
                || row.range.ordinal < self.manifest.position.ordinal
                || (row.range.ordinal == self.manifest.position.ordinal
                    && row.range.byte_offset != self.manifest.position.byte_boundary)
                || (row.range.ordinal > self.manifest.position.ordinal
                    && (row.range.ordinal
                        != self
                            .manifest
                            .position
                            .ordinal
                            .checked_add(1)
                            .ok_or_else(|| bad("segment ordinal overflow"))?
                        || row.range.byte_offset != 0))
            {
                return Err(bad(
                    "locator row does not continue its logical/physical coverage",
                ));
            }
            let payload = CurrentEventEnvelopeV1::from_payload(&row.event.payload).map_err(bad)?;
            payload.validate_event_identity(&row.event).map_err(bad)?;
            let anchor = Row {
                key: operation_key(&payload.operation_address)?,
                through: Cut::from(&row.through),
                range: Range::from(&row.range),
                previous_digest: row
                    .event
                    .previous_digest
                    .as_ref()
                    .map(|d| d.as_str().into()),
            };
            let mut keys = BTreeSet::from([anchor.key.clone()]);
            self.push_row(anchor.clone())?;
            for subject in &row.event.subjects {
                let mut locator = anchor.clone();
                locator.key = super::HistoryKey::Subject(subject).encoded()?;
                if keys.insert(locator.key.clone()) {
                    self.push_row(locator)?;
                }
            }
            for reference in &row.event.artifacts {
                let mut locator = anchor.clone();
                locator.key = format!("artifact-v3:{}", reference.path);
                if keys.insert(locator.key.clone()) {
                    self.push_row(locator)?;
                }
            }
            self.manifest.through = anchor.through.clone();
            self.manifest.position = Position {
                ordinal: row.range.ordinal,
                byte_boundary: row.range.byte_boundary,
            };
            self.manifest.anchor = Some(anchor);
            Ok(())
        }
        pub(crate) fn finish(mut self) -> Result<Manifest, StoreError> {
            let buckets = self.pages.keys().copied().collect::<Vec<_>>();
            for bucket in buckets {
                self.finish_page(bucket)?;
            }
            let dir = directory(self.store);
            self.store.ops.sync_dir(
                &self.store.io_scope,
                &dir.join(format!("generation-{:020}", self.manifest.generation)),
            )?;
            let path = dir.join("manifest.json");
            match &self.initial_manifest {
                Some(expected) if self.store.io_scope.file_stamp(&path)? != *expected => {
                    return Err(bad("locator manifest changed during publication"));
                }
                None if crate::identity::observed_metadata(&path).is_ok() => {
                    return Err(bad("locator manifest appeared during publication"));
                }
                _ => {}
            }
            publish(self.store, &self.manifest)?;
            Ok(self.manifest)
        }
    }
    impl<'a> Writer<'a> {
        pub(crate) fn rebuild(
            store: &'a Store,
            lease: &WriterLease,
            binding: &Sha256Digest,
            generation: u64,
            seed: &RetentionSeed,
        ) -> Result<Self, StoreError> {
            seed.validate()?;
            let generation_path = directory(store).join(format!("generation-{generation:020}"));
            match crate::identity::observed_metadata(&generation_path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(StoreError::io(&generation_path, e)),
                Ok(_) => return Err(bad("locator rebuild generation must be fresh")),
            }
            if let Ok(current) = load(store, binding, seed)
                && generation <= current.manifest.generation
            {
                return Err(bad("locator rebuild must advance generation"));
            }
            Self::new(
                store,
                lease,
                Manifest::seeded(store, binding, generation, seed)?,
            )
        }
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        use std::fs;
        fn row(key: &str, sequence: u64) -> Row {
            Row {
                key: key.into(),
                through: Cut {
                    sequence,
                    event_digest: Some(
                        sha256(format!("event-{sequence}").as_bytes())
                            .as_str()
                            .into(),
                    ),
                    encoded_byte_count: sequence * 128,
                },
                range: Range {
                    ordinal: 0,
                    byte_offset: (sequence - 1) * 128,
                    byte_boundary: sequence * 128,
                },
                previous_digest: (sequence > 1).then(|| {
                    sha256(format!("event-{}", sequence - 1).as_bytes())
                        .as_str()
                        .into()
                }),
            }
        }
        fn advance(writer: &mut Writer<'_>, value: Row) {
            writer.push_row(value.clone()).unwrap();
            writer.manifest.through = value.through.clone();
            writer.manifest.position = Position {
                ordinal: value.range.ordinal,
                byte_boundary: value.range.byte_boundary,
            };
            writer.manifest.anchor = Some(value);
        }
        #[test]
        fn bounded_pages_keep_committed_prefix_across_interrupted_extension_and_reject_missing_page()
         {
            let (_root, store, lease) = crate::segments::tests::fixture();
            let binding = sha256(b"locator page fixture");
            // Synthetic derived rows exercise page storage only. They cannot
            // establish event membership without the current consumer's stream.
            let key = format!("fixture:{}", "x".repeat(800 * 1024));
            let original = initialize(&store, &lease, &binding).unwrap();
            let mut writer = Writer::extend(&store, &lease, &original).unwrap();
            for sequence in 1..=6 {
                advance(&mut writer, row(&key, sequence));
            }
            let manifest = writer.finish().unwrap();
            let bucket = crate::history_index::bucket(&key) as u8;
            assert_eq!(manifest.buckets[bucket as usize].page_count, 2);
            for ordinal in 0..2 {
                assert!(
                    fs::metadata(page_path(&store, 0, bucket, ordinal))
                        .unwrap()
                        .len()
                        <= CANONICAL_PAGE_MAX_BYTES
                );
            }
            let observed = load(&store, &binding, &RetentionSeed::genesis()).unwrap();
            let before = lookup(&store, &observed, std::slice::from_ref(&key)).unwrap();
            assert_eq!(before.rows[0].len(), 6);
            let mut interrupted = Writer::extend(&store, &lease, &observed).unwrap();
            advance(&mut interrupted, row(&key, 7));
            drop(interrupted);
            assert!(before.check(&store).is_err());
            // Manifest did not publish: reads still verify only its old exact
            // last-page prefix. A retry truncates only the unpublished suffix.
            let unchanged = load(&store, &binding, &RetentionSeed::genesis()).unwrap();
            assert_eq!(unchanged.manifest.through.sequence, 6);
            assert_eq!(
                lookup(&store, &unchanged, std::slice::from_ref(&key))
                    .unwrap()
                    .rows[0]
                    .len(),
                6
            );
            let mut retry = Writer::extend(&store, &lease, &unchanged).unwrap();
            advance(&mut retry, row(&key, 7));
            retry.finish().unwrap();
            let published = load(&store, &binding, &RetentionSeed::genesis()).unwrap();
            assert_eq!(published.manifest.through.sequence, 7);
            let current = lookup(&store, &published, std::slice::from_ref(&key)).unwrap();
            assert_eq!(current.rows[0].len(), 7);
            fs::remove_file(page_path(&store, 0, bucket, 0)).unwrap();
            assert!(
                lookup(&store, &published, std::slice::from_ref(&key))
                    .unwrap()
                    .rows_for(0)
                    .is_err()
            );
            assert!(current.check(&store).is_err());
        }
        // These encoded events exercise locator continuity and page storage.
        // They do not certify canonical segment membership or owner admission.
        fn seeded_event(
            store: &Store,
            before: &Cut,
            position: &Position,
            operation: &Sha256Digest,
        ) -> SegmentEventV1 {
            use keelume_model::{DeclaredRef, ValidatedText};
            let owner_root = sha256(b"locator fixture owner root");
            let envelope = CurrentEventEnvelopeV1::from_payload(
                &CanonicalPayload::from_value(serde_json::json!({
                    "wire_version":1,"payload_version":3,
                    "profile":{"state_format":3,"enabled_owners":["bootstrap"]},
                    "operation_address":{"namespace":"public","operation":{
                        "generation_id":store.generation_id(),"operation_epoch":1,
                        "operation_id":operation}},
                    "route":"fixture.segment","request_fingerprint":sha256(b"fixture request"),
                    "before_roots":{"kind":"initialized","roots":[
                        {"owner":"bootstrap","root":owner_root}]},
                    "after_roots":[{"owner":"bootstrap","root":owner_root}],
                    "body":keelume_model::canonical::ContentRefV1::new(sha256(b"{}"),2).unwrap()
                }))
                .unwrap(),
            )
            .unwrap();
            let draft = crate::ledger::EventDraft {
                protocol: keelume_model::NG_PROTOCOL.into(),
                generation_id: store.generation_id().clone(),
                operation_id: operation.clone(),
                actor: DeclaredRef::new("fixture/author").unwrap(),
                action: ValidatedText::new("fixture.segment").unwrap(),
                subjects: vec![],
                artifacts: vec![],
                payload: envelope.to_payload().unwrap(),
            };
            let digest = draft.draft_digest().unwrap();
            let (event, bytes) = crate::ledger::encode_event(
                draft,
                digest,
                before.sequence + 1,
                before.logical().unwrap().event_digest,
            )
            .unwrap();
            SegmentEventV1 {
                through: CanonicalEventCutV1 {
                    sequence: event.sequence,
                    event_digest: Some(event.event_digest.clone()),
                    encoded_byte_count: before.encoded_byte_count + bytes.len() as u64,
                },
                range: CanonicalSegmentEventRangeV1 {
                    ordinal: position.ordinal,
                    byte_offset: position.byte_boundary,
                    byte_boundary: position.byte_boundary + bytes.len() as u64,
                },
                event,
            }
        }

        #[test]
        fn retained_seed_starts_without_fake_row_and_survives_contiguous_extension() {
            let (_root, store, lease) = crate::segments::tests::fixture();
            let binding = sha256(b"locator seeded fixture");
            let cut = CanonicalEventCutV1 {
                sequence: 7,
                event_digest: Some(sha256(b"checked predecessor")),
                encoded_byte_count: 1024,
            };
            let position = CanonicalSegmentPositionV1 {
                ordinal: 2,
                byte_boundary: 0,
            };
            let seed =
                RetentionSeed::retained(&cut, &position, &sha256(b"checked retained source"))
                    .unwrap();
            let writer = Writer::rebuild(&store, &lease, &binding, 0, &seed).unwrap();
            let empty = writer.finish().unwrap();
            assert_eq!(empty.seed, seed);
            assert_eq!(empty.through, seed.before);
            assert_eq!(empty.position, seed.position);
            assert!(empty.anchor.is_none());
            assert!(empty.buckets.iter().all(|head| head.row_count == 0));
            let original = load(&store, &binding, &seed).unwrap();
            let wrong_seed =
                RetentionSeed::retained(&cut, &position, &sha256(b"other retained source"))
                    .unwrap();
            assert!(load(&store, &binding, &wrong_seed).is_err());
            assert!(load(&store, &binding, &RetentionSeed::genesis()).is_err());
            assert!(
                RetentionSeed::retained(
                    &cut,
                    &CanonicalSegmentPositionV1 {
                        ordinal: 2,
                        byte_boundary: 1
                    },
                    &sha256(b"checked retained source"),
                )
                .is_err()
            );

            let operation = sha256(b"same retained operation");
            let first = seeded_event(&store, &seed.before, &seed.position, &operation);
            let mut writer = Writer::extend(&store, &lease, &original).unwrap();
            let mut wrong = first.clone();
            wrong.event.sequence += 1;
            assert!(writer.push(&wrong).is_err());
            let mut wrong = first.clone();
            wrong.event.previous_digest = Some(sha256(b"other predecessor"));
            assert!(writer.push(&wrong).is_err());
            let mut wrong = first.clone();
            wrong.range.ordinal += 2;
            assert!(writer.push(&wrong).is_err());
            writer.push(&first).unwrap();
            writer.finish().unwrap();
            assert!(original.check(&store).is_err());

            let observed = load(&store, &binding, &seed).unwrap();
            assert_eq!(observed.manifest.seed, seed);
            let next_position = Position {
                ordinal: position.ordinal + 1,
                byte_boundary: 0,
            };
            let second = seeded_event(
                &store,
                &Cut::from(&first.through),
                &next_position,
                &operation,
            );
            let mut writer = Writer::extend(&store, &lease, &observed).unwrap();
            writer.push(&second).unwrap();
            let extended = writer.finish().unwrap();
            assert_eq!(extended.seed, seed);
            let published = load(&store, &binding, &seed).unwrap();
            let key = operation_key(&keelume_model::event::OperationAddress::Public(
                keelume_model::event::OperationKey {
                    generation_id: store.generation_id().clone(),
                    operation_epoch: keelume_model::OperationEpoch::new(1).unwrap(),
                    operation_id: operation,
                },
            ))
            .unwrap();
            let hits = lookup(&store, &published, &[key]).unwrap();
            let rows = hits.rows_for(0).unwrap();
            assert_eq!(
                rows.len(),
                2,
                "duplicate occurrences must reach the consumer"
            );
            assert_eq!(rows[0].through.sequence, 8);
            assert_eq!(rows[1].through.sequence, 9);
            hits.check(&store).unwrap();
            let mut old_schema = published.manifest.clone();
            old_schema.schema_version = 1;
            publish(&store, &old_schema).unwrap();
            assert!(load(&store, &binding, &seed).is_err());
        }

        #[test]
        fn absent_requested_key_still_checks_the_committed_bucket_chain_and_post_read_sources() {
            let (_root, store, lease) = crate::segments::tests::fixture();
            let binding = sha256(b"locator missing fixture");
            let key = "present-key".to_string();
            let bucket = crate::history_index::bucket(&key);
            let missing = (0..10_000)
                .map(|n| format!("absent-{n}"))
                .find(|k| crate::history_index::bucket(k) == bucket)
                .unwrap();
            let original = initialize(&store, &lease, &binding).unwrap();
            let mut writer = Writer::extend(&store, &lease, &original).unwrap();
            advance(&mut writer, row(&key, 1));
            writer.finish().unwrap();
            let observed = load(&store, &binding, &RetentionSeed::genesis()).unwrap();
            let absent = lookup(&store, &observed, std::slice::from_ref(&missing)).unwrap();
            assert!(absent.rows[0].is_empty());
            let path = page_path(&store, 0, bucket as u8, 0);
            let mut bytes = fs::read(&path).unwrap();
            let position = bytes.len() - 3;
            bytes[position] ^= 1;
            fs::write(&path, &bytes).unwrap();
            assert!(absent.check(&store).is_err());
            assert!(
                lookup(&store, &observed, std::slice::from_ref(&missing))
                    .unwrap()
                    .rows_for(0)
                    .is_err()
            );
        }
        #[test]
        fn one_corrupt_requested_bucket_preserves_other_slots_and_request_order() {
            let (_root, store, lease) = crate::segments::tests::fixture();
            let binding = sha256(b"locator slot fixture");
            let good = "good-key".to_string();
            let bad_key = (0..1000)
                .map(|n| format!("bad-{n}"))
                .find(|key| {
                    crate::history_index::bucket(key) != crate::history_index::bucket(&good)
                })
                .unwrap();
            let original = initialize(&store, &lease, &binding).unwrap();
            let mut writer = Writer::extend(&store, &lease, &original).unwrap();
            advance(&mut writer, row(&good, 1));
            advance(&mut writer, row(&bad_key, 2));
            writer.finish().unwrap();
            let path = page_path(&store, 0, crate::history_index::bucket(&bad_key) as u8, 0);
            let mut bytes = fs::read(&path).unwrap();
            bytes.pop();
            fs::write(path, bytes).unwrap();
            let observed = load(&store, &binding, &RetentionSeed::genesis()).unwrap();
            let values = lookup(&store, &observed, &[good.clone(), bad_key, good]).unwrap();
            assert_eq!(values.rows_for(0).unwrap()[0].through.sequence, 1);
            assert!(values.rows_for(1).is_err());
            assert_eq!(values.rows_for(2).unwrap(), values.rows_for(0).unwrap());
            values.check(&store).unwrap();
        }
    }
}
