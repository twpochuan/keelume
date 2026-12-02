use super::policy::*;

pub(super) fn not_yet_migrated() -> FindingErrorV1 {
    FindingErrorV1 {
        schema_version: 1,
        code: super::FindingErrorCodeV1::CommandNotAllowed,
        object: None,
        detail: "not_yet_migrated: Finding event binding belongs to NG-004".to_owned(),
    }
}
use super::*;
use crate::Engine;
use keelume_model::{AttemptId, FindingId, FindingState, ObjectRef, ProjectId, Sha256Digest};
use keelume_model::{canonical::CanonicalPayload, event::StoredEvent};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Complete Finding owner replay. Store validates the event chain and supplies fresh observations.
/// Baselines and wire-derived state remain private; this is not a workspace lease.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FindingReplayV1 {
    pub(super) state: FindingStateV1,
    pub(super) baselines: BTreeMap<keelume_model::FindingId, Option<FindingAttemptBaselineV1>>,
    pub(super) events: Vec<keelume_model::event::StoredEvent>,
    pub(super) tips: BTreeMap<FindingId, FindingEventCoordinate>,
    // Same-snapshot authorization retains the head already checked against events.
    // General gate/quote observations deliberately keep their original read points.
    pub(super) attempt_head_root: keelume_model::Sha256Digest,
}

/// A source cut, not a history fingerprint or authority to write.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FindingSourceCut {
    pub sequence: u64,
    pub event_digest: Option<Sha256Digest>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FindingEventCoordinate {
    finding_id: FindingId,
    sequence: u64,
    event_digest: Sha256Digest,
}
impl FindingEventCoordinate {
    pub fn finding_id(&self) -> &FindingId {
        &self.finding_id
    }
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    pub fn event_digest(&self) -> &Sha256Digest {
        &self.event_digest
    }
}

/// Produced by the complete owner fold; persisted in the existing history
/// index, not the current checkpoint. State classification needs that index's
/// same-generation owner-completion/coverage contract: the canonical Finding
/// root commits ID/root pairs, not this metadata independently.
pub struct FindingSummaryRef<'a> {
    coordinate: &'a FindingEventCoordinate,
    record: &'a FindingRecordV1,
}
impl FindingSummaryRef<'_> {
    pub fn coordinate(&self) -> &FindingEventCoordinate {
        self.coordinate
    }
    pub fn encode_payload(&self) -> Result<CanonicalPayload, FindingErrorV1> {
        CanonicalPayload::new(roots::canonical_bytes(&serde_json::json!({
            "schema_version": 2,
            "record_root": self.record.record_root(),
            "state": self.record.state(),
            "plan_ref": self.record.plan_ref(),
            "acceptance_count": self.record.acceptance_ids().len(),
        }))?)
        .map_err(|_| FindingErrorV1::canonicalization())
    }
}

#[derive(Serialize)]
struct FindingCurrentCheckpoint {
    schema_version: u64,
    producer: String,
    project_id: ProjectId,
    source: FindingSourceCut,
    active: Vec<FindingEventCoordinate>,
    last_mutation: Option<FindingEventCoordinate>,
    state_root: Sha256Digest,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireFindingCoordinate {
    finding_id: String,
    sequence: u64,
    event_digest: String,
}
impl WireFindingCoordinate {
    fn checked(self) -> Result<FindingEventCoordinate, FindingErrorV1> {
        Ok(FindingEventCoordinate {
            finding_id: FindingId::new(self.finding_id)
                .map_err(|_| FindingErrorV1::canonicalization())?,
            sequence: self.sequence,
            event_digest: Sha256Digest::new(self.event_digest)
                .map_err(|_| FindingErrorV1::canonicalization())?,
        })
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireFindingSource {
    sequence: u64,
    event_digest: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireFindingCheckpoint {
    schema_version: u64,
    producer: String,
    project_id: String,
    source: WireFindingSource,
    active: Vec<WireFindingCoordinate>,
    last_mutation: Option<WireFindingCoordinate>,
    state_root: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireFindingSummary {
    schema_version: u64,
    record_root: String,
    state: String,
    plan_ref: WireFindingPlan,
    acceptance_count: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireFindingPlan {
    plan_id: String,
    revision: u64,
}

pub struct FindingSummaryInput<'a> {
    pub finding_id: &'a FindingId,
    pub event_sequence: u64,
    pub event_digest: &'a Sha256Digest,
    pub payload: &'a CanonicalPayload,
}

/// Active records only, sealed against complete summary coverage and canonical
/// tip events. This is deliberately not a partial FindingStateV1. Historical
/// replay and mutation still require their own event-time facts and gates.
pub struct FindingCurrentV1 {
    pub(super) project_id: ProjectId,
    pub(super) source: FindingSourceCut,
    pub(super) state_root: Sha256Digest,
    records: BTreeMap<FindingId, FindingRecordV1>,
    baselines: BTreeMap<FindingId, Option<FindingAttemptBaselineV1>>,
}
impl FindingCurrentV1 {
    pub fn active_records(&self) -> impl Iterator<Item = &FindingRecordV1> {
        self.records.values()
    }
    pub fn state_root(&self) -> &Sha256Digest {
        &self.state_root
    }
    pub fn source(&self) -> &FindingSourceCut {
        &self.source
    }
    pub fn origin_baseline(&self, id: &FindingId) -> Option<&Option<FindingAttemptBaselineV1>> {
        self.baselines.get(id)
    }

    pub fn advance_unrelated(&mut self, event: &StoredEvent) -> Result<bool, FindingErrorV1> {
        advance_unrelated_source(&mut self.source, event)
    }
}

pub struct FindingCurrentRestore {
    checkpoint: FindingCurrentCheckpoint,
    summary: FindingSummaryRestore,
}

/// Validated checkpoint coordinates only. This can preserve an unchanged
/// owner across unrelated appends, but grants no record or mutation authority.
pub struct FindingCheckpointBasis {
    checkpoint: FindingCurrentCheckpoint,
}

/// Complete ID/root summaries, current coordinates and canonical anchor, plus
/// at most one source-bound predecessor. Never a partial full replay/state.
pub struct FindingRecordWriteBasis {
    checkpoint: FindingCurrentCheckpoint,
    roots: BTreeMap<FindingId, Sha256Digest>,
    previous: Option<(FindingRecordV1, Option<FindingAttemptBaselineV1>)>,
}
/// Original Finding root inventory and just the requested predecessor. Unlike
/// Current, this has no checkpoint/publication API and cannot mint a new write.
pub struct FindingHistoricalBasis {
    pub(super) previous: Option<(FindingRecordV1, Option<FindingAttemptBaselineV1>)>,
}
pub struct FindingCurrentUpdate {
    checkpoint: CanonicalPayload,
    coordinate: FindingEventCoordinate,
    summary: CanonicalPayload,
}
impl FindingCurrentUpdate {
    pub fn checkpoint(&self) -> &CanonicalPayload {
        &self.checkpoint
    }
    pub fn coordinate(&self) -> &FindingEventCoordinate {
        &self.coordinate
    }
    pub fn summary(&self) -> &CanonicalPayload {
        &self.summary
    }
}
impl FindingRecordWriteBasis {
    pub fn finding_ids(&self) -> impl Iterator<Item = &FindingId> {
        self.roots.keys()
    }

    pub fn historical_before(
        &self,
        boundary: &StoredEvent,
        finding_id: &FindingId,
        tips: BTreeMap<FindingId, Option<StoredEvent>>,
    ) -> Result<FindingHistoricalBasis, FindingErrorV1> {
        if boundary.sequence == 0
            || boundary.sequence > self.source().sequence
            || (boundary.sequence == self.source().sequence
                && Some(&boundary.event_digest) != self.source().event_digest.as_ref())
            || !tips.keys().eq(self.roots.keys())
        {
            return Err(FindingErrorV1::upstream());
        }
        let mut roots = BTreeMap::new();
        let mut previous = None;
        let mut anchor = None;
        for (id, event) in tips {
            let Some(event) = event else { continue };
            if event.sequence == 0 || event.sequence >= boundary.sequence {
                return Err(FindingErrorV1::upstream());
            }
            let decoded = wire::decode_payload(event.payload.as_bytes())?;
            validate_event_binding(&event, &decoded, decoded.previous_record_root.as_ref())?;
            validate_confirmation(&decoded.request)?;
            if decoded.record.finding_id() != &id
                || decoded.request.mutation_quote.basis().project_id() != self.project_id()
                || roots::record_root(&decoded.record)? != *decoded.record.record_root()
            {
                return Err(FindingErrorV1::upstream());
            }
            roots.insert(id.clone(), decoded.record.record_root().clone());
            if &id == finding_id {
                previous = Some((
                    decoded.record,
                    decoded
                        .request
                        .mutation_quote
                        .basis()
                        .origin_attempt_baseline()
                        .clone(),
                ));
            }
            if anchor
                .as_ref()
                .is_none_or(|(sequence, _)| *sequence < event.sequence)
            {
                anchor = Some((event.sequence, decoded.resulting_state_root));
            }
        }
        let state_root = roots::state_root_from_summaries(self.project_id(), roots.iter())?;
        if anchor
            .as_ref()
            .is_some_and(|(_, expected)| expected != &state_root)
        {
            return Err(FindingErrorV1::upstream());
        }
        Ok(FindingHistoricalBasis { previous })
    }
    pub(super) fn previous(&self) -> Option<&FindingRecordV1> {
        self.previous.as_ref().map(|(record, _)| record)
    }
    pub(super) fn baseline(&self) -> Option<&FindingAttemptBaselineV1> {
        self.previous
            .as_ref()
            .and_then(|(_, baseline)| baseline.as_ref())
    }
    pub fn origin_attempt_id(&self) -> Option<&AttemptId> {
        self.previous()
            .and_then(|record| record.origin_attempt_id().as_ref())
    }
    pub fn project_id(&self) -> &ProjectId {
        &self.checkpoint.project_id
    }
    pub fn state_root(&self) -> &Sha256Digest {
        &self.checkpoint.state_root
    }
    pub fn source(&self) -> &FindingSourceCut {
        &self.checkpoint.source
    }
    pub fn advance_unrelated(&mut self, event: &StoredEvent) -> Result<bool, FindingErrorV1> {
        advance_unrelated_source(&mut self.checkpoint.source, event)
    }
    pub(super) fn require_absent(&self, id: &FindingId) -> Result<(), FindingErrorV1> {
        if self.roots.contains_key(id) {
            return Err(local(
                FindingErrorCodeV1::DuplicateFinding,
                FindingObjectKeyV1::Finding {
                    finding_id: Some(id.clone()),
                },
            ));
        }
        Ok(())
    }
    pub(super) fn root_with_record(
        &self,
        record: &FindingRecordV1,
    ) -> Result<Sha256Digest, FindingErrorV1> {
        match self.previous() {
            Some(previous)
                if previous.finding_id() == record.finding_id()
                    && self.roots.get(record.finding_id()) == Some(previous.record_root()) => {}
            Some(_) => return Err(FindingErrorV1::upstream()),
            None => self.require_absent(record.finding_id())?,
        }
        root_with_record(self.project_id(), &self.roots, record)
    }
    pub(super) fn complete_record(
        mut self,
        event: &StoredEvent,
        record: &FindingRecordV1,
        root: &Sha256Digest,
    ) -> Result<FindingCurrentUpdate, FindingErrorV1> {
        if self.source().sequence.checked_add(1) != Some(event.sequence)
            || self.source().event_digest != event.previous_digest
            || self.root_with_record(record)? != *root
        {
            return Err(FindingErrorV1::upstream());
        }
        let coordinate = FindingEventCoordinate {
            finding_id: record.finding_id().clone(),
            sequence: event.sequence,
            event_digest: event.event_digest.clone(),
        };
        self.checkpoint
            .active
            .retain(|old| old.finding_id != coordinate.finding_id);
        if retains_active(*record.state()) {
            self.checkpoint.active.push(coordinate.clone());
        }
        self.checkpoint
            .active
            .sort_by(|a, b| a.finding_id.cmp(&b.finding_id));
        self.checkpoint.last_mutation = Some(coordinate.clone());
        self.checkpoint.state_root = root.clone();
        self.checkpoint.source = FindingSourceCut {
            sequence: event.sequence,
            event_digest: Some(event.event_digest.clone()),
        };
        let summary = FindingSummaryRef {
            coordinate: &coordinate,
            record,
        }
        .encode_payload()?;
        Ok(FindingCurrentUpdate {
            coordinate,
            summary,
            checkpoint: CanonicalPayload::new(roots::canonical_bytes(&self.checkpoint)?)
                .map_err(|_| FindingErrorV1::canonicalization())?,
        })
    }
}
impl FindingCheckpointBasis {
    pub fn state_root(&self) -> &Sha256Digest {
        &self.checkpoint.state_root
    }

    pub fn source(&self) -> &FindingSourceCut {
        &self.checkpoint.source
    }

    pub fn current_checkpoint(&self) -> Result<CanonicalPayload, FindingErrorV1> {
        CanonicalPayload::new(roots::canonical_bytes(&self.checkpoint)?)
            .map_err(|_| FindingErrorV1::canonicalization())
    }

    pub fn advance_unrelated(&mut self, event: &StoredEvent) -> Result<bool, FindingErrorV1> {
        advance_unrelated_source(&mut self.checkpoint.source, event)
    }
}

// Preserve the original flat root; this summary work is not constant cost.
pub(super) fn root_with_record(
    project: &ProjectId,
    roots: &BTreeMap<FindingId, Sha256Digest>,
    record: &FindingRecordV1,
) -> Result<Sha256Digest, FindingErrorV1> {
    let mut roots = roots.clone();
    roots.insert(record.finding_id().clone(), record.record_root().clone());
    roots::state_root_from_summaries(project, roots.iter())
}

fn advance_unrelated_source(
    source: &mut FindingSourceCut,
    event: &StoredEvent,
) -> Result<bool, FindingErrorV1> {
    if event.sequence
        != source
            .sequence
            .checked_add(1)
            .ok_or_else(FindingErrorV1::canonicalization)?
        || event.previous_digest != source.event_digest
    {
        return Err(FindingErrorV1::canonicalization());
    }
    // Unknown actions inside this namespace are not unrelated events.
    if event.action.as_str().starts_with("finding.") {
        return Ok(false);
    }
    *source = FindingSourceCut {
        sequence: event.sequence,
        event_digest: Some(event.event_digest.clone()),
    };
    Ok(true)
}

impl FindingCurrentRestore {
    /// Callers supply complete latest summaries from the same checked generation.
    /// Missing owner coverage must be rejected by acquisition, not sent as [].
    pub fn prepare<'a>(
        project: &ProjectId,
        source: &FindingSourceCut,
        payload: &CanonicalPayload,
        summaries: impl IntoIterator<Item = FindingSummaryInput<'a>>,
    ) -> Result<Self, FindingErrorV1> {
        Self::prepare_selected(project, source, payload, summaries, true, None)
    }

    /// Mutation loads only the final anchor and the requested existing tip.
    /// The same complete summary/root validation also covers terminal records.
    pub fn prepare_mutation<'a>(
        project: &ProjectId,
        source: &FindingSourceCut,
        payload: &CanonicalPayload,
        summaries: impl IntoIterator<Item = FindingSummaryInput<'a>>,
        existing: Option<&FindingId>,
    ) -> Result<Self, FindingErrorV1> {
        Self::prepare_selected(project, source, payload, summaries, false, existing)
    }

    fn prepare_selected<'a>(
        project: &ProjectId,
        source: &FindingSourceCut,
        payload: &CanonicalPayload,
        summaries: impl IntoIterator<Item = FindingSummaryInput<'a>>,
        active_records: bool,
        existing: Option<&FindingId>,
    ) -> Result<Self, FindingErrorV1> {
        let raw: WireFindingCheckpoint = serde_json::from_slice(payload.as_bytes())
            .map_err(|_| FindingErrorV1::canonicalization())?;
        let checkpoint = FindingCurrentCheckpoint {
            schema_version: raw.schema_version,
            producer: raw.producer,
            project_id: ProjectId::new(raw.project_id)
                .map_err(|_| FindingErrorV1::canonicalization())?,
            source: FindingSourceCut {
                sequence: raw.source.sequence,
                event_digest: raw
                    .source
                    .event_digest
                    .map(Sha256Digest::new)
                    .transpose()
                    .map_err(|_| FindingErrorV1::canonicalization())?,
            },
            active: raw
                .active
                .into_iter()
                .map(WireFindingCoordinate::checked)
                .collect::<Result<_, _>>()?,
            last_mutation: raw
                .last_mutation
                .map(WireFindingCoordinate::checked)
                .transpose()?,
            state_root: Sha256Digest::new(raw.state_root)
                .map_err(|_| FindingErrorV1::canonicalization())?,
        };
        if checkpoint.schema_version != 1
            || checkpoint.producer != "keelume-finding-current-v1"
            || checkpoint.project_id != *project
            || checkpoint.source != *source
            || (source.sequence == 0) != source.event_digest.is_none()
        {
            return Err(FindingErrorV1::canonicalization());
        }
        let summary =
            FindingSummaryRestore::prepare(project, source, summaries, active_records, existing)?;
        if summary.active != checkpoint.active
            || summary.last != checkpoint.last_mutation
            || summary.root != checkpoint.state_root
        {
            return Err(FindingErrorV1::canonicalization());
        }
        Ok(Self {
            checkpoint,
            summary,
        })
    }

    pub fn required_events(&self) -> impl Iterator<Item = &FindingEventCoordinate> {
        self.summary.required_events()
    }

    pub fn anchor(&self) -> Option<&FindingEventCoordinate> {
        self.checkpoint.last_mutation.as_ref()
    }

    /// Validate only the final canonical mutation, after prepare checked the
    /// complete summary commitment and exact active set. No active bodies load.
    pub fn finish_checkpoint(
        self,
        anchor: Option<&StoredEvent>,
    ) -> Result<FindingCheckpointBasis, FindingErrorV1> {
        match (self.anchor(), anchor) {
            (Some(expected), Some(event))
                if expected.sequence == event.sequence
                    && expected.event_digest == event.event_digest =>
            {
                self.decode_required_event(event)?;
            }
            (None, None) => {}
            _ => return Err(FindingErrorV1::canonicalization()),
        }
        Ok(FindingCheckpointBasis {
            checkpoint: self.checkpoint,
        })
    }

    pub fn finish_mutation_basis(
        self,
        events: &[StoredEvent],
        existing: Option<&FindingId>,
    ) -> Result<FindingRecordWriteBasis, FindingErrorV1> {
        if events.len() != self.summary.required.len() {
            return Err(FindingErrorV1::canonicalization());
        }
        let mut previous = None;
        let mut seen = BTreeSet::new();
        for event in events {
            let decoded = self.decode_required_event(event)?;
            if !seen.insert(decoded.record.finding_id().clone()) {
                return Err(FindingErrorV1::canonicalization());
            }
            if existing == Some(decoded.record.finding_id()) {
                previous = Some((
                    decoded.record,
                    decoded
                        .request
                        .mutation_quote
                        .basis()
                        .origin_attempt_baseline()
                        .clone(),
                ));
            }
        }
        // UnknownFinding belongs to quote, after the expected-root check.
        // A committed summary without its requested body is instead corrupt.
        if existing.is_some_and(|id| self.summary.rows.contains_key(id)) && previous.is_none() {
            return Err(FindingErrorV1::canonicalization());
        }
        Ok(FindingRecordWriteBasis {
            checkpoint: self.checkpoint,
            roots: self
                .summary
                .rows
                .into_iter()
                .map(|(id, row)| (id, row.root))
                .collect(),
            previous,
        })
    }

    fn decode_required_event(
        &self,
        event: &StoredEvent,
    ) -> Result<wire::DecodedPayload, FindingErrorV1> {
        self.summary.decode_required_event(event)
    }
    pub fn restore(self, events: &[StoredEvent]) -> Result<FindingCurrentV1, FindingErrorV1> {
        self.summary.restore(events)
    }
}

/// Complete summary facts at a checked cut; no serialized checkpoint or write API.
struct FindingSummaryRestore {
    project: ProjectId,
    source: FindingSourceCut,
    rows: BTreeMap<FindingId, FindingHistoryDescriptor>,
    root: Sha256Digest,
    active: Vec<FindingEventCoordinate>,
    last: Option<FindingEventCoordinate>,
    required: BTreeSet<FindingId>,
}

/// Owner-checked metadata; canonical bodies are hydrated only for selected rows.
pub struct FindingHistoryDescriptor {
    coordinate: FindingEventCoordinate,
    root: Sha256Digest,
    state: FindingState,
    plan: keelume_model::PlanRef,
    acceptance_count: u64,
}
impl FindingHistoryDescriptor {
    pub fn coordinate(&self) -> &FindingEventCoordinate {
        &self.coordinate
    }
    pub fn acceptance_count(&self) -> u64 {
        self.acceptance_count
    }
}

impl FindingSummaryRestore {
    fn prepare<'a>(
        project: &ProjectId,
        source: &FindingSourceCut,
        summaries: impl IntoIterator<Item = FindingSummaryInput<'a>>,
        active_records: bool,
        existing: Option<&FindingId>,
    ) -> Result<Self, FindingErrorV1> {
        if (source.sequence == 0) != source.event_digest.is_none() {
            return Err(FindingErrorV1::canonicalization());
        }
        let mut rows = BTreeMap::new();
        let mut active = Vec::new();
        let mut last: Option<FindingEventCoordinate> = None;
        let mut required = BTreeSet::new();
        let mut sequences = BTreeSet::new();
        let mut previous = None;
        for row in summaries {
            if previous.is_some_and(|id| id >= row.finding_id)
                || row.event_sequence == 0
                || row.event_sequence > source.sequence
                || !sequences.insert(row.event_sequence)
                || (row.event_sequence == source.sequence
                    && Some(row.event_digest) != source.event_digest.as_ref())
            {
                return Err(FindingErrorV1::canonicalization());
            }
            previous = Some(row.finding_id);
            let summary: WireFindingSummary = serde_json::from_slice(row.payload.as_bytes())
                .map_err(|_| FindingErrorV1::canonicalization())?;
            if summary.schema_version != 2 {
                return Err(FindingErrorV1::canonicalization());
            }
            let state = match summary.state.as_str() {
                "open" => FindingState::Open,
                "deferred" => FindingState::Deferred,
                "resolved" => FindingState::Resolved,
                "invalidated" => FindingState::Invalidated,
                "promoted" => FindingState::Promoted,
                _ => return Err(FindingErrorV1::canonicalization()),
            };
            let root = Sha256Digest::new(summary.record_root)
                .map_err(|_| FindingErrorV1::canonicalization())?;
            let plan = keelume_model::PlanRef {
                plan_id: keelume_model::PlanId::new(summary.plan_ref.plan_id)
                    .map_err(|_| FindingErrorV1::canonicalization())?,
                revision: keelume_model::Revision::new(summary.plan_ref.revision)
                    .map_err(|_| FindingErrorV1::canonicalization())?,
            };
            let coordinate = FindingEventCoordinate {
                finding_id: row.finding_id.clone(),
                sequence: row.event_sequence,
                event_digest: row.event_digest.clone(),
            };
            if retains_active(state) {
                active.push(coordinate.clone());
            }
            if last
                .as_ref()
                .is_none_or(|old| old.sequence < coordinate.sequence)
            {
                last = Some(coordinate.clone());
            }
            if (active_records && retains_active(state)) || existing == Some(row.finding_id) {
                required.insert(row.finding_id.clone());
            }
            rows.insert(
                row.finding_id.clone(),
                FindingHistoryDescriptor {
                    coordinate,
                    root,
                    state,
                    plan,
                    acceptance_count: summary.acceptance_count,
                },
            );
        }
        if let Some(anchor) = &last {
            required.insert(anchor.finding_id.clone());
        }
        let root = roots::state_root_from_summaries(
            project,
            rows.iter().map(|(id, row)| (id, &row.root)),
        )?;
        Ok(Self {
            project: project.clone(),
            source: source.clone(),
            rows,
            root,
            active,
            last,
            required,
        })
    }
    fn required_events(&self) -> impl Iterator<Item = &FindingEventCoordinate> {
        self.required.iter().map(|id| &self.rows[id].coordinate)
    }
    fn decode_event(&self, event: &StoredEvent) -> Result<wire::DecodedPayload, FindingErrorV1> {
        let decoded = wire::decode_payload(event.payload.as_bytes())?;
        // Prior transitions were qualified by the complete owner producer.
        // Recheck envelope bindings, but do not invent predecessor bodies.
        validate_event_binding(event, &decoded, decoded.previous_record_root.as_ref())?;
        validate_confirmation(&decoded.request)?;
        let row = self
            .rows
            .get(decoded.record.finding_id())
            .ok_or_else(FindingErrorV1::canonicalization)?;
        if row.coordinate.sequence != event.sequence
            || row.coordinate.event_digest != event.event_digest
            || row.root != *decoded.record.record_root()
            || row.state != *decoded.record.state()
            || row.plan != *decoded.record.plan_ref()
            || usize::try_from(row.acceptance_count).ok()
                != Some(decoded.record.acceptance_ids().len())
            || decoded.request.mutation_quote.basis().project_id() != &self.project
            || (self.last.as_ref() == Some(&row.coordinate)
                && decoded.resulting_state_root != self.root)
        {
            return Err(FindingErrorV1::canonicalization());
        }
        Ok(decoded)
    }
    fn decode_required_event(
        &self,
        event: &StoredEvent,
    ) -> Result<wire::DecodedPayload, FindingErrorV1> {
        let decoded = self.decode_event(event)?;
        if !self.required.contains(decoded.record.finding_id()) {
            return Err(FindingErrorV1::canonicalization());
        }
        Ok(decoded)
    }
    fn restore(&self, events: &[StoredEvent]) -> Result<FindingCurrentV1, FindingErrorV1> {
        if events.len() != self.required.len() {
            return Err(FindingErrorV1::canonicalization());
        }
        let mut seen = BTreeSet::new();
        let mut records = BTreeMap::new();
        let mut baselines = BTreeMap::new();
        for event in events {
            let decoded = self.decode_required_event(event)?;
            let id = decoded.record.finding_id();
            if !seen.insert(id.clone()) {
                return Err(FindingErrorV1::canonicalization());
            }
            if retains_active(*decoded.record.state()) {
                // Baseline is not committed by record_root: obtain it from the
                // actual source-bound canonical envelope, never checkpoint JSON.
                baselines.insert(
                    id.clone(),
                    decoded
                        .request
                        .mutation_quote
                        .basis()
                        .origin_attempt_baseline()
                        .clone(),
                );
                records.insert(id.clone(), decoded.record);
            }
        }
        // A mutation-only acquisition must never masquerade as a complete
        // active query. Its selected bodies may omit unrelated active records.
        if records.len() != self.active.len()
            || self
                .active
                .iter()
                .any(|tip| !records.contains_key(&tip.finding_id))
        {
            return Err(FindingErrorV1::canonicalization());
        }
        Ok(FindingCurrentV1 {
            project_id: self.project.clone(),
            source: self.source.clone(),
            state_root: self.root.clone(),
            records,
            baselines,
        })
    }
}

/// Original-cut active inventory; no mutation, checkpoint or lease API.
pub struct FindingHistoryRestore {
    summary: FindingSummaryRestore,
}
impl FindingHistoryRestore {
    pub fn prepare<'a>(
        project: &ProjectId,
        source: &FindingSourceCut,
        summaries: impl IntoIterator<Item = FindingSummaryInput<'a>>,
    ) -> Result<Self, FindingErrorV1> {
        Ok(Self {
            summary: FindingSummaryRestore::prepare(project, source, summaries, true, None)?,
        })
    }
    pub fn required_events(&self) -> impl Iterator<Item = &FindingEventCoordinate> {
        self.summary.required_events()
    }
    pub fn restore_inventory(
        self,
        events: &[StoredEvent],
    ) -> Result<(FindingCurrentV1, FindingHistoryBasis), FindingErrorV1> {
        let current = self.summary.restore(events)?;
        Ok((
            current,
            FindingHistoryBasis {
                summary: self.summary,
            },
        ))
    }
}

/// Complete metadata, not a partial Full state. Selected bodies share Current checks.
pub struct FindingHistoryBasis {
    summary: FindingSummaryRestore,
}
impl FindingHistoryBasis {
    pub fn state_root(&self) -> &Sha256Digest {
        &self.summary.root
    }
    pub fn records<'a>(
        &'a self,
        plan: &'a keelume_model::PlanRef,
    ) -> impl Iterator<Item = &'a FindingHistoryDescriptor> {
        self.summary
            .rows
            .values()
            .filter(move |row| &row.plan == plan)
    }
    pub fn hydrate(&self, event: &StoredEvent) -> Result<FindingRecordV1, FindingErrorV1> {
        Ok(self.summary.decode_event(event)?.record)
    }
}

pub(super) fn retains_active(state: FindingState) -> bool {
    matches!(state, FindingState::Open | FindingState::Deferred)
}

pub(super) fn validate_event_binding(
    _event: &StoredEvent,
    _decoded: &wire::DecodedPayload,
    _previous_root: Option<&Sha256Digest>,
) -> Result<(), FindingErrorV1> {
    // Retired event binding is not a DeclaredRef conversion or an Exact path.
    Err(not_yet_migrated())
}
impl FindingReplayV1 {
    // Only PreparedFindingMutationV1 may consume its exact, already authorized
    // event. This is a complete replay continuation, never a partial Full state.
    pub(super) fn append_prepared_event(
        &mut self,
        event: &StoredEvent,
    ) -> Result<(), FindingErrorV1> {
        let decoded = wire::decode_payload(event.payload.as_bytes())?;
        let quote = &decoded.request.mutation_quote;
        let id = quote.finding_id();
        let previous = self.state.records.get(id);
        if quote.basis().project_id() != &self.state.project_id
            || quote.basis().attempt_state_root().as_ref() != Some(&self.attempt_head_root)
            || (previous.is_some()
                && self.baselines.get(id) != Some(quote.basis().origin_attempt_baseline()))
        {
            return Err(FindingErrorV1::upstream());
        }
        validate_event_binding(event, &decoded, previous.map(FindingRecordV1::record_root))?;
        self.baselines
            .insert(id.clone(), quote.basis().origin_attempt_baseline().clone());
        apply_checked_result(&mut self.state, &mut self.tips, event, decoded)?;
        self.events.push(event.clone());
        Ok(())
    }

    pub fn owns_action(action: &str) -> bool {
        wire::ACTIONS.contains(&action)
    }

    pub fn state(&self) -> &FindingStateV1 {
        &self.state
    }
    pub fn into_state(self) -> FindingStateV1 {
        self.state
    }

    pub fn current_summary_rows(&self) -> Result<Vec<FindingSummaryRef<'_>>, FindingErrorV1> {
        self.state
            .records
            .values()
            .map(|record| self.current_summary(record.finding_id()))
            .collect()
    }

    pub fn current_summary(&self, id: &FindingId) -> Result<FindingSummaryRef<'_>, FindingErrorV1> {
        Ok(FindingSummaryRef {
            coordinate: self
                .tips
                .get(id)
                .ok_or_else(FindingErrorV1::canonicalization)?,
            record: self
                .state
                .records
                .get(id)
                .ok_or_else(FindingErrorV1::canonicalization)?,
        })
    }

    pub fn encode_current_checkpoint(&self) -> Result<CanonicalPayload, FindingErrorV1> {
        let rows = self.current_summary_rows()?;
        let checkpoint = FindingCurrentCheckpoint {
            schema_version: 1,
            producer: "keelume-finding-current-v1".to_owned(),
            project_id: self.state.project_id.clone(),
            source: FindingSourceCut {
                sequence: self.events.last().map_or(0, |event| event.sequence),
                event_digest: self.events.last().map(|event| event.event_digest.clone()),
            },
            active: rows
                .iter()
                .filter(|row| retains_active(*row.record.state()))
                .map(|row| row.coordinate.clone())
                .collect(),
            last_mutation: self.tips.values().max_by_key(|tip| tip.sequence).cloned(),
            state_root: self.state.state_root.clone(),
        };
        CanonicalPayload::new(roots::canonical_bytes(&checkpoint)?)
            .map_err(|_| FindingErrorV1::canonicalization())
    }
}
impl FindingCompiler {
    /// Compose one complete Finding fold with an owner-created Attempt
    /// snapshot, without repeating its reducer. No raw-state constructor or
    /// mutation authority is introduced by this same-source observation check.
    pub fn replay_from_attempt_snapshot(
        engine: &Engine,
        project: &keelume_model::ProjectId,
        events: &[keelume_model::event::StoredEvent],
        work_package_state: &crate::WorkPackageSpecStateV1,
        attempts: &crate::attempt::AttemptSnapshot,
    ) -> Result<FindingReplayV1, FindingErrorV1> {
        let project_id = engine
            .current
            .input
            .project
            .as_ref()
            .ok_or_else(FindingErrorV1::upstream)?
            .id
            .clone();
        Self::replay_checked_attempt_snapshot(
            project_id,
            project,
            events,
            work_package_state,
            attempts,
        )
    }

    /// Raw selection never narrows the complete Finding replay source.
    pub fn replay_from_current_attempt_snapshot(
        current: &crate::CurrentCompilation,
        project: &keelume_model::ProjectId,
        events: &[keelume_model::event::StoredEvent],
        work_package_state: &crate::WorkPackageSpecStateV1,
        attempts: &crate::attempt::AttemptSnapshot,
    ) -> Result<FindingReplayV1, FindingErrorV1> {
        Self::replay_checked_attempt_snapshot(
            current.project().id.clone(),
            project,
            events,
            work_package_state,
            attempts,
        )
    }

    fn replay_checked_attempt_snapshot(
        project_id: keelume_model::ProjectId,
        project: &keelume_model::ProjectId,
        events: &[keelume_model::event::StoredEvent],
        work_package_state: &crate::WorkPackageSpecStateV1,
        attempts: &crate::attempt::AttemptSnapshot,
    ) -> Result<FindingReplayV1, FindingErrorV1> {
        if work_package_state.project_id() != &project_id
            || attempts.state().project_id() != &project_id
            || *project != project_id
        {
            return Err(FindingErrorV1::upstream());
        }
        attempts
            .validate_event_source(events)
            .map_err(|_| FindingErrorV1::upstream())?;
        Self::fold_history(project_id, events, attempts.state())
    }

    pub fn replay(
        engine: &Engine,
        project: &keelume_model::ProjectId,
        events: &[keelume_model::event::StoredEvent],
        work_package_state: &crate::WorkPackageSpecStateV1,
        attempt_head: &crate::AttemptStateV1,
    ) -> Result<FindingReplayV1, FindingErrorV1> {
        let project_id = engine
            .current
            .input
            .project
            .as_ref()
            .ok_or_else(FindingErrorV1::upstream)?
            .id
            .clone();
        if work_package_state.project_id() != &project_id
            || attempt_head.project_id() != &project_id
            || *project != project_id
        {
            return Err(FindingErrorV1::upstream());
        }
        // The original shell acquired both values from one snapshot. Public
        // callers can mix observations, so validate the exact event history
        // through its owner before using the supplied head. This transitional
        // seam adds a pure CPU fold, not a new Store/Git read or freshness proof.
        let checked_attempts =
            crate::attempt::replay::AttemptReplayV1::replay(project_id.clone(), events)
                .map_err(|_| FindingErrorV1::upstream())?;
        if checked_attempts.state().state_root() != attempt_head.state_root() {
            return Err(FindingErrorV1::upstream());
        }
        Self::fold_history(project_id, events, checked_attempts.state())
    }

    /// Complete history with checked facts from this exact source; each v2
    /// decision observes only facts preceding its event.
    pub fn replay_with_facts(
        project: &keelume_model::ProjectId,
        events: &[keelume_model::event::StoredEvent],
        facts: &FindingPolicyFactsV1,
    ) -> Result<FindingReplayV1, FindingErrorV1> {
        facts.validate_event_source(project, events)?;
        Self::fold_history_with_policy(
            project.clone(),
            events,
            &facts.attempt_head_root,
            Some(facts),
        )
    }

    // Without checked policy facts this legacy seam accepts only v1 history.
    pub(super) fn fold_history(
        project_id: keelume_model::ProjectId,
        events: &[keelume_model::event::StoredEvent],
        attempt_head: &crate::AttemptStateV1,
    ) -> Result<FindingReplayV1, FindingErrorV1> {
        Self::fold_history_with_policy(project_id, events, attempt_head.state_root(), None)
    }

    fn fold_history_with_policy(
        project_id: keelume_model::ProjectId,
        events: &[keelume_model::event::StoredEvent],
        attempt_head_root: &keelume_model::Sha256Digest,
        facts: Option<&FindingPolicyFactsV1>,
    ) -> Result<FindingReplayV1, FindingErrorV1> {
        let mut policy_cursor = facts.map(FindingPolicyCursorV1::new).transpose()?;
        let mut state = FindingStateV1 {
            project_id,
            records: BTreeMap::new(),
            state_root: Sha256Digest::zero(),
        };
        let mut baselines = BTreeMap::new();
        let mut tips = BTreeMap::new();
        let mut attempt_anchors = BTreeMap::<AttemptId, FindingAttemptBaselineV1>::new();
        let mut attempt_state_root = events
            .iter()
            .find(|event| event.action.as_str().starts_with("keelume.attempt."))
            .map(wire::decode_attempt_replay_anchor)
            .transpose()?
            .map_or_else(
                || attempt_head_root.clone(),
                |anchor| anchor.expected_state_root,
            );
        state.state_root = roots::state_root(&state.project_id, state.records.values())?;
        for event in events {
            if event.action.as_str().starts_with("keelume.attempt.") {
                let anchor = wire::decode_attempt_replay_anchor(event)?;
                attempt_state_root = anchor.state_root;
                attempt_anchors.insert(anchor.baseline.attempt_id().clone(), anchor.baseline);
                continue;
            }
            if event.action.as_str().starts_with("finding.")
                && !wire::is_finding_action(event.action.as_str())
            {
                return Err(FindingErrorV1::canonicalization());
            }
            if !wire::is_finding_action(event.action.as_str()) {
                continue;
            }
            let decoded = wire::decode_payload(event.payload.as_bytes())?;
            match decoded.request.mutation_quote.schema_version() {
                1 => {}
                2 if facts.is_some() => {}
                _ => return Err(FindingErrorV1::canonicalization()),
            }
            validate_confirmation(&decoded.request)?;
            let command = decoded.request.mutation_quote.command();
            let finding_id = command_finding_id(command);
            let previous = state.records.get(finding_id);
            let basis = decoded.request.mutation_quote.basis();
            if basis.project_id() != &state.project_id {
                return Err(FindingErrorV1::upstream());
            }
            if basis.attempt_state_root().as_ref() != Some(&attempt_state_root) {
                return Err(FindingErrorV1::canonicalization());
            }
            let baseline = decoded
                .request
                .mutation_quote
                .basis()
                .origin_attempt_baseline()
                .clone();
            match previous {
                None => {
                    let origin_attempt_id = match command {
                        FindingCommandV1::Record { draft, .. } => draft.origin_attempt_id.as_ref(),
                        _ => None,
                    };
                    if baseline.as_ref().map(FindingAttemptBaselineV1::attempt_id)
                        != origin_attempt_id
                    {
                        return Err(FindingErrorV1::canonicalization());
                    }
                    if let Some(value) = baseline.as_ref() {
                        let anchor = attempt_anchors
                            .get(value.attempt_id())
                            .ok_or_else(FindingErrorV1::canonicalization)?;
                        if value != anchor {
                            return Err(FindingErrorV1::canonicalization());
                        }
                    }
                    baselines.insert(finding_id.clone(), baseline.clone());
                }
                Some(_) => {
                    if baselines.get(finding_id) != Some(&baseline) {
                        return Err(FindingErrorV1::canonicalization());
                    }
                }
            }
            validate_event_binding(event, &decoded, previous.map(FindingRecordV1::record_root))?;
            if decoded.request.mutation_quote.schema_version() == 2 {
                let facts = facts.ok_or_else(FindingErrorV1::canonicalization)?;
                let cursor = policy_cursor
                    .as_mut()
                    .ok_or_else(FindingErrorV1::canonicalization)?;
                cursor.advance_before(event.sequence)?;
                let expected_record = cursor.view().validate_v2_quote(
                    &state,
                    previous.and(baseline.as_ref()),
                    &decoded.request.mutation_quote,
                    facts.active_root_before(event.sequence)?,
                )?;
                if matches!(command, FindingCommandV1::Record { .. })
                    && expected_record != decoded.record
                {
                    return Err(FindingErrorV1::canonicalization());
                }
            }
            apply_checked_result(&mut state, &mut tips, event, decoded)?;
        }
        Ok(FindingReplayV1 {
            state,
            baselines,
            events: events.to_vec(),
            tips,
            attempt_head_root: attempt_head_root.clone(),
        })
    }
}

/// Full history and a prepared successor share record transition, root and
/// latest-coordinate semantics. Their source/policy admission stays separate.
fn apply_checked_result(
    _state: &mut FindingStateV1,
    _tips: &mut BTreeMap<FindingId, FindingEventCoordinate>,
    _event: &StoredEvent,
    _decoded: wire::DecodedPayload,
) -> Result<(), FindingErrorV1> {
    // Retired event binding is not a DeclaredRef conversion or an Exact path.
    Err(not_yet_migrated())
}

#[cfg(test)]
mod retired_binding_contract {
    use super::*;
    #[test]
    fn retired_finding_binding_refuses_direct_replay_identity_and_result() {
        let (project, genesis) = crate::project_bootstrap::test_observation::genesis("CPBN");
        let original = [genesis.clone()];
        let attempts =
            crate::attempt::replay::AttemptReplayV1::replay(project.id.clone(), &original).unwrap();
        let mut empty =
            FindingCompiler::fold_history(project.id.clone(), &original, attempts.state()).unwrap();
        assert!(empty.state.records.is_empty());
        assert!(empty.tips.is_empty());
        assert!(
            FindingCompiler::recorded_operation(&project.id, &original, &Sha256Digest::zero())
                .unwrap()
                .is_none()
        );

        // Retained, fully decodable old Finding payload; only its plain policy
        // attempt-root observation is rebound to the real empty Attempt fold.
        let mut old = wire::decode_payload(
            include_str!("tests/finding_record_payload.json")
                .trim_end()
                .as_bytes(),
        )
        .unwrap();
        old.request.mutation_quote.basis.attempt_state_root =
            Some(attempts.state().state_root().clone());
        old.request.mutation_quote.expected_finding_state_root = empty.state.state_root.clone();
        old.request.mutation_quote.quote_root =
            roots::quote_root(&old.request.mutation_quote).unwrap();
        old.request_digest = roots::request_root(&old.request).unwrap();
        let payload = wire::encode_payload(
            &old.request,
            &old.request_digest,
            old.previous_record_root.as_ref(),
            &old.record,
            &old.resulting_state_root,
        )
        .unwrap();
        let mut event = genesis.clone();
        event.sequence = 2;
        event.previous_digest = Some(genesis.event_digest.clone());
        event.operation_id = old.request.operation_id.clone();
        // Explicit declared value, never converted from the retired ActorRef.
        event.actor = keelume_model::DeclaredRef::new("engine-retired-finding").unwrap();
        event.action = keelume_model::ValidatedText::new("finding.record.v1").unwrap();
        event.subjects = vec![ObjectRef::Finding {
            finding_id: old.record.finding_id.clone(),
        }];
        event.artifacts.clear();
        event.payload = payload;
        let reject = |error: FindingErrorV1| {
            assert_eq!(error.code, FindingErrorCodeV1::CommandNotAllowed);
            assert!(error.detail.starts_with("not_yet_migrated:"));
        };
        let plan_ref = old.record.plan_ref();
        let empty_history = FindingCompiler::history(empty.state(), &original, plan_ref).unwrap();
        assert!(empty_history.records().is_empty());
        assert!(empty_history.event_digests().is_empty());
        for action in ["finding.record.v1", "finding.unknown", "finding.record.v2"] {
            let mut owner_event = event.clone();
            owner_event.action = keelume_model::ValidatedText::new(action).unwrap();
            let history = [genesis.clone(), owner_event];
            reject(
                FindingCompiler::history(empty.state(), &history, plan_ref)
                    .err()
                    .expect("history must not skip owner events or decode retired binding"),
            );
        }
        let mut unrelated = event.clone();
        unrelated.action = keelume_model::ValidatedText::new("findings.unknown").unwrap();
        let history = [genesis.clone(), unrelated];
        let unrelated_history =
            FindingCompiler::history(empty.state(), &history, plan_ref).unwrap();
        assert!(unrelated_history.records().is_empty());
        assert!(unrelated_history.event_digests().is_empty());
        reject(
            FindingCompiler::recorded_identity(&event)
                .err()
                .expect("identity must refuse"),
        );
        let history = [genesis, event.clone()];
        assert_eq!(
            FindingCompiler::operation_presence(&history, &event.operation_id),
            FindingOperationPresenceV1::Owned
        );
        reject(
            FindingCompiler::recorded_operation(&project.id, &history, &event.operation_id)
                .err()
                .expect("present owner event is not Missing"),
        );
        reject(
            validate_event_binding(
                &event,
                &wire::decode_payload(event.payload.as_bytes()).unwrap(),
                None,
            )
            .unwrap_err(),
        );
        let before = empty.clone();
        reject(
            apply_checked_result(
                &mut empty.state,
                &mut empty.tips,
                &event,
                wire::decode_payload(event.payload.as_bytes()).unwrap(),
            )
            .unwrap_err(),
        );
        assert_eq!(
            empty, before,
            "refusal must not expose a changed state or tip"
        );
        reject(
            FindingCompiler::fold_history(project.id, &history, attempts.state())
                .err()
                .expect("unsupported payload must not become an empty Finding fold"),
        );
    }
}
