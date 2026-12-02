//! Full Release owner fold over caller-observed events; not physical Store proof.
use super::policy::{operation_conflict, validate_request_schema};
use super::{
    ReleaseCurrentV1, ReleaseErrorCodeV1, ReleaseErrorV1, ReleaseHistoryV1,
    ReleaseReconcileReceiptV1, ReleaseReconcileRequestV1, ReleaseRecordV1,
    ReleaseSnapshotContextV1, ReleaseSnapshotV1, ReleaseStateV1, ReleaseStatsV1, roots, wire,
};
use keelume_model::{ProjectId, Sha256Digest, event::StoredEvent};
use std::collections::{BTreeMap, BTreeSet};

pub struct ReleaseReplayV1<'a> {
    pub(super) state: ReleaseStateV1,
    pub(super) events: &'a [StoredEvent],
    receipts: BTreeMap<Sha256Digest, (Sha256Digest, ReleaseReconcileReceiptV1)>,
}
impl<'a> ReleaseReplayV1<'a> {
    pub fn replay(
        project_id: &ProjectId,
        events: &'a [StoredEvent],
    ) -> Result<Self, ReleaseErrorV1> {
        validate_headers(events)?;
        let mut stats = ReleaseStatsV1 {
            snapshot_replays: 1,
            ..ReleaseStatsV1::default()
        };
        let mut records = Vec::new();
        let mut record_roots = Vec::new();
        let mut state_root = roots::state(project_id, &record_roots)?;
        let mut receipts = BTreeMap::new();
        for event in events {
            ReleaseStatsV1::increment(&mut stats.ledger_events_seen)?;
            if event.action.as_str() != wire::ACTION {
                if event.action.as_str().starts_with("keelume.release.") {
                    return Err(ReleaseErrorV1::store(ReleaseErrorCodeV1::InvalidEvent));
                }
                continue;
            }
            ReleaseStatsV1::increment(&mut stats.release_events_seen)?;
            let (record, receipt) = checked_record(project_id, &state_root, &record_roots, event)?;
            record_roots.push(record.record_root.clone());
            state_root = receipt.resulting_state_root.clone();
            receipts.insert(
                event.operation_id.clone(),
                (record.request_digest.clone(), receipt),
            );
            records.push(record);
        }
        stats.finish()?;
        Ok(Self {
            state: ReleaseStateV1 {
                schema_version: 1,
                project_id: project_id.clone(),
                records,
                record_roots,
                state_root,
                stats,
            },
            events,
            receipts,
        })
    }
    pub fn state(&self) -> &ReleaseStateV1 {
        &self.state
    }
    pub fn into_state(self) -> ReleaseStateV1 {
        self.state
    }
    /// Rejection-only precheck at the original pre-workspace-I/O position.
    pub fn validate_request_schema(
        request: &ReleaseReconcileRequestV1,
    ) -> Result<(), ReleaseErrorV1> {
        validate_request_schema(request)
    }
    pub fn existing(
        &self,
        operation_id: &Sha256Digest,
        request: &ReleaseReconcileRequestV1,
    ) -> Result<Option<ReleaseReconcileReceiptV1>, ReleaseErrorV1> {
        existing_receipt(
            &self.state.project_id,
            operation_id,
            request,
            self.receipts.get(operation_id),
            self.receipts.contains_key(operation_id)
                || self
                    .events
                    .iter()
                    .any(|event| &event.operation_id == operation_id),
        )
    }
    pub fn history(self) -> Result<ReleaseHistoryV1, ReleaseErrorV1> {
        let history_root = roots::history(&self.state.project_id, &self.state.record_roots)?;
        Ok(ReleaseHistoryV1 {
            schema_version: 1,
            project_id: self.state.project_id,
            records: self.state.records,
            record_roots: self.state.record_roots,
            history_root,
            stats: self.state.stats,
        })
    }
    pub fn current(
        &self,
        context: ReleaseSnapshotContextV1,
    ) -> Result<ReleaseCurrentV1, ReleaseErrorV1> {
        self.validate_snapshot(context.snapshot())?;
        current_result(&self.state.project_id, self.state.records.last(), context)
    }
    pub(super) fn validate_snapshot(
        &self,
        snapshot: &ReleaseSnapshotV1,
    ) -> Result<(), ReleaseErrorV1> {
        require_same_authority_head(
            last_sequence(self.events),
            &last_digest(self.events),
            snapshot,
        )?;
        if self.state.project_id != snapshot.project_id {
            return Err(ReleaseErrorV1::workspace(
                ReleaseErrorCodeV1::WorkspaceMismatch,
            ));
        }
        Ok(())
    }
}

/// Acquisition may differ; request identity and Exact/Conflict semantics do not.
/// A receipt reaches this function only after the original record transition.
fn existing_receipt(
    project: &ProjectId,
    operation: &Sha256Digest,
    request: &ReleaseReconcileRequestV1,
    recorded: Option<&(Sha256Digest, ReleaseReconcileReceiptV1)>,
    occupied: bool,
) -> Result<Option<ReleaseReconcileReceiptV1>, ReleaseErrorV1> {
    validate_request_schema(request)?;
    if &request.project_id != project {
        return Err(ReleaseErrorV1::workspace(
            ReleaseErrorCodeV1::WorkspaceMismatch,
        ));
    }
    let digest = roots::request(request)?;
    match recorded {
        Some((expected, receipt)) if expected == &digest => Ok(Some(receipt.clone())),
        Some(_) => Err(operation_conflict(operation)),
        None if occupied => Err(operation_conflict(operation)),
        None => Ok(None),
    }
}
pub(super) fn last_sequence(events: &[StoredEvent]) -> u64 {
    events.last().map_or(0, |event| event.sequence)
}

/// One record transition for Full replay, Current hydration and successor
/// publication. The caller supplies the already checked ordered prefix roots.
fn checked_record(
    project: &ProjectId,
    previous_root: &Sha256Digest,
    previous_records: &[Sha256Digest],
    event: &StoredEvent,
) -> Result<(ReleaseRecordV1, ReleaseReconcileReceiptV1), ReleaseErrorV1> {
    let decoded = wire::decode_event(event)?;
    let record = decoded.record;
    if record.snapshot.project_id != *project || &decoded.previous_state_root != previous_root {
        return Err(invalid_current());
    }
    let inferred = wire::inferred_request(project.clone(), previous_root.clone(), &record);
    if roots::request(&inferred)? != record.request_digest {
        return Err(invalid_current());
    }
    let mut records = previous_records.to_vec();
    records.push(record.record_root.clone());
    let state_root = roots::state(project, &records)?;
    if state_root != decoded.resulting_state_root {
        return Err(invalid_current());
    }
    let receipt = ReleaseReconcileReceiptV1 {
        schema_version: 1,
        project_id: project.clone(),
        target_plan_ref: record.snapshot.target_plan_ref.clone(),
        event_sequence: event.sequence,
        event_digest: event.event_digest.clone(),
        snapshot_root: record.snapshot.snapshot_root.clone(),
        release_basis_root: record.snapshot.release_basis_root.clone(),
        review_confirmation_root: record.review_confirmation_root.clone(),
        human_approval_root: record.human_approval_root.clone(),
        record_root: record.record_root.clone(),
        request_digest: record.request_digest.clone(),
        resulting_state_root: state_root,
    };
    Ok((record, receipt))
}

fn current_result(
    project: &ProjectId,
    latest: Option<&ReleaseRecordV1>,
    context: ReleaseSnapshotContextV1,
) -> Result<ReleaseCurrentV1, ReleaseErrorV1> {
    let ready = context.ready_for_reconciliation();
    let snapshot = context.into_snapshot();
    let semantic_current = latest.is_some_and(|record| {
        ready && record.snapshot.release_basis_root == snapshot.release_basis_root
    });
    let mut current = ReleaseCurrentV1 {
        schema_version: 1,
        project_id: project.clone(),
        latest_record: latest.cloned(),
        current_snapshot: snapshot,
        semantic_current,
        current_root: Sha256Digest::zero(),
    };
    current.current_root = roots::current(&current)?;
    Ok(current)
}

fn invalid_current() -> ReleaseErrorV1 {
    ReleaseErrorV1::store(ReleaseErrorCodeV1::InvalidEvent)
}

impl ReleaseReconcileRequestV1 {
    /// Restore only the original admitted facts after complete caller-intent
    /// equality. The caller must still use existing()/existing_record() for the
    /// checked historical transition; this helper cannot issue a receipt.
    pub fn restore_review_origin(
        &self,
        event: &StoredEvent,
        intent: Option<&Sha256Digest>,
    ) -> Result<Self, ReleaseErrorV1> {
        let mut request = self.clone();
        let Some(intent) = intent else {
            return Ok(request);
        };
        if event.action.as_str() != wire::ACTION {
            return Err(if event.action.as_str().starts_with("keelume.release.") {
                invalid_current()
            } else {
                operation_conflict(&event.operation_id)
            });
        }
        let record = wire::decode_event(event)?.record;
        if request.schema_version != 3
            || request.command_intent_digest.is_some()
            || request.review.review_origin.is_some()
            || record.command_intent_digest.as_ref() != Some(intent)
        {
            return Err(operation_conflict(&event.operation_id));
        }
        request.command_intent_digest = Some(intent.clone());
        request.review.review_origin = record.review.review_origin;
        Ok(request)
    }
}

/// Observed authority cut, not a filesystem or domain validation certificate.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct ReleaseSourceCut {
    pub sequence: u64,
    pub event_digest: Option<Sha256Digest>,
}

/// Immutable root row. Historical record bodies and receipts are not cached.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct ReleaseRecordSummaryV1 {
    sequence: u64,
    event_digest: Sha256Digest,
    record_root: Sha256Digest,
}
impl ReleaseRecordSummaryV1 {
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    pub fn event_digest(&self) -> &Sha256Digest {
        &self.event_digest
    }
    pub fn record_root(&self) -> &Sha256Digest {
        &self.record_root
    }
}

/// Caller-observed root row; restore requires the complete, source-bound set.
pub struct ReleaseSummaryInput {
    pub sequence: u64,
    pub event_digest: Sha256Digest,
    pub record_root: Sha256Digest,
}

fn checked_summaries(
    source: &ReleaseSourceCut,
    rows: Vec<ReleaseSummaryInput>,
) -> Result<(Vec<ReleaseRecordSummaryV1>, Vec<Sha256Digest>), ReleaseErrorV1> {
    if (source.sequence == 0) != source.event_digest.is_none() {
        return Err(invalid_current());
    }
    let mut previous = 0;
    let mut summaries = Vec::with_capacity(rows.len());
    let mut record_roots = Vec::with_capacity(rows.len());
    for row in rows {
        if row.sequence <= previous || row.sequence > source.sequence {
            return Err(invalid_current());
        }
        previous = row.sequence;
        record_roots.push(row.record_root.clone());
        summaries.push(ReleaseRecordSummaryV1 {
            sequence: row.sequence,
            event_digest: row.event_digest,
            record_root: row.record_root,
        });
    }
    Ok((summaries, record_roots))
}

fn checked_summary_record(
    project: &ProjectId,
    previous_records: &[Sha256Digest],
    row: &ReleaseRecordSummaryV1,
    event: &StoredEvent,
) -> Result<(ReleaseRecordV1, ReleaseReconcileReceiptV1), ReleaseErrorV1> {
    if event.schema_version != 1
        || row.sequence != event.sequence
        || row.event_digest != event.event_digest
    {
        return Err(invalid_current());
    }
    let result = checked_record(
        project,
        &roots::state(project, previous_records)?,
        previous_records,
        event,
    )?;
    if result.0.record_root != row.record_root {
        return Err(invalid_current());
    }
    Ok(result)
}

/// Complete immutable descriptors at one checked historical cut. No current
/// reconciliation eligibility and no partial Full state or historical bodies.
pub struct ReleaseHistoryBasisV1 {
    project: ProjectId,
    summaries: Vec<ReleaseRecordSummaryV1>,
    record_roots: Vec<Sha256Digest>,
    state_root: Sha256Digest,
    history_root: Sha256Digest,
}
impl ReleaseHistoryBasisV1 {
    /// Requires Store-qualified complete namespace coverage from the same
    /// versioned Full producer as Current. Arbitrary sparse rows are not proof.
    pub fn prepare(
        project: &ProjectId,
        source: ReleaseSourceCut,
        rows: Vec<ReleaseSummaryInput>,
    ) -> Result<Self, ReleaseErrorV1> {
        let (summaries, record_roots) = checked_summaries(&source, rows)?;
        Ok(Self {
            project: project.clone(),
            state_root: roots::state(project, &record_roots)?,
            history_root: roots::history(project, &record_roots)?,
            summaries,
            record_roots,
        })
    }
    pub fn project_id(&self) -> &ProjectId {
        &self.project
    }
    pub fn record_roots(&self) -> &[Sha256Digest] {
        &self.record_roots
    }
    pub fn state_root(&self) -> &Sha256Digest {
        &self.state_root
    }
    pub fn history_root(&self) -> &Sha256Digest {
        &self.history_root
    }

    /// Use Full/Current's exact record transition, including inferred request
    /// and predecessor/result roots. A matching tuple alone is not a record.
    pub fn record(
        &self,
        index: usize,
        event: &StoredEvent,
    ) -> Result<ReleaseRecordV1, ReleaseErrorV1> {
        let row = self.summaries.get(index).ok_or_else(invalid_current)?;
        let prefix = &self.record_roots[..index];
        let (record, _) = checked_summary_record(&self.project, prefix, row, event)?;
        Ok(record)
    }
}

#[derive(serde::Serialize)]
struct ReleaseCheckpoint {
    schema_version: u64,
    project_id: ProjectId,
    source: ReleaseSourceCut,
    record_count: usize,
    state_root: Sha256Digest,
    latest_sequence: Option<u64>,
    latest_event_digest: Option<Sha256Digest>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReleaseCheckpoint {
    schema_version: u64,
    project_id: String,
    source: RawReleaseSource,
    record_count: usize,
    state_root: String,
    latest_sequence: Option<u64>,
    latest_event_digest: Option<String>,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReleaseSource {
    sequence: u64,
    event_digest: Option<String>,
}

/// Current Release authority: one latest body plus ordered root descriptors.
/// The descriptor collection is history-index data, never checkpoint contents.
pub struct ReleaseCurrentBasisV1 {
    pub(super) project: ProjectId,
    pub(super) source: ReleaseSourceCut,
    pub(super) record_roots: Vec<Sha256Digest>,
    summaries: Vec<ReleaseRecordSummaryV1>,
    latest: Option<ReleaseRecordV1>,
    pub(super) state_root: Sha256Digest,
}

impl ReleaseReplayV1<'_> {
    pub fn current_basis(&self) -> Result<ReleaseCurrentBasisV1, ReleaseErrorV1> {
        let summaries = self
            .events
            .iter()
            .filter(|event| event.action.as_str() == wire::ACTION)
            .zip(&self.state.record_roots)
            .map(|(event, root)| ReleaseRecordSummaryV1 {
                sequence: event.sequence,
                event_digest: event.event_digest.clone(),
                record_root: root.clone(),
            })
            .collect();
        Ok(ReleaseCurrentBasisV1 {
            project: self.state.project_id.clone(),
            source: ReleaseSourceCut {
                sequence: last_sequence(self.events),
                event_digest: last_digest(self.events),
            },
            record_roots: self.state.record_roots.clone(),
            summaries,
            latest: self.state.records.last().cloned(),
            state_root: self.state.state_root.clone(),
        })
    }
}

impl ReleaseCurrentBasisV1 {
    pub fn source(&self) -> &ReleaseSourceCut {
        &self.source
    }
    pub fn state_root(&self) -> &Sha256Digest {
        &self.state_root
    }
    pub fn summaries(&self) -> &[ReleaseRecordSummaryV1] {
        &self.summaries
    }
    pub fn latest_record(&self) -> Option<&ReleaseRecordV1> {
        self.latest.as_ref()
    }

    /// A source-bound operation event plus complete ordered summaries supplies
    /// the original before/result roots. Current eligibility is irrelevant to
    /// historical retry; never substitute the latest record for this event.
    pub fn existing_record(
        &self,
        event: &StoredEvent,
        request: &ReleaseReconcileRequestV1,
    ) -> Result<ReleaseReconcileReceiptV1, ReleaseErrorV1> {
        if event.schema_version != 1 || event.sequence == 0 || event.sequence > self.source.sequence
        {
            return Err(invalid_current());
        }
        let recorded = if event.action.as_str() == wire::ACTION {
            let index = self
                .summaries
                .binary_search_by_key(&event.sequence, |row| row.sequence)
                .map_err(|_| invalid_current())?;
            let row = &self.summaries[index];
            let prefix = &self.record_roots[..index];
            let (record, receipt) = checked_summary_record(&self.project, prefix, row, event)?;
            Some((record.request_digest, receipt))
        } else {
            if event.action.as_str().starts_with("keelume.release.") {
                return Err(invalid_current());
            }
            None
        };
        existing_receipt(
            &self.project,
            &event.operation_id,
            request,
            recorded.as_ref(),
            true,
        )?
        .ok_or_else(invalid_current)
    }
    pub fn current_checkpoint(
        &self,
    ) -> Result<keelume_model::canonical::CanonicalPayload, ReleaseErrorV1> {
        let checkpoint = ReleaseCheckpoint {
            schema_version: 1,
            project_id: self.project.clone(),
            source: self.source.clone(),
            record_count: self.summaries.len(),
            state_root: self.state_root.clone(),
            latest_sequence: self.summaries.last().map(|row| row.sequence),
            latest_event_digest: self.summaries.last().map(|row| row.event_digest.clone()),
        };
        let value = serde_json::to_value(checkpoint).map_err(|_| invalid_current())?;
        keelume_model::canonical::CanonicalPayload::new(
            keelume_model::canonicalize_json_value_v1(&value).map_err(|_| invalid_current())?,
        )
        .map_err(|_| invalid_current())
    }

    /// Physical completeness is supplied by Store's qualified owner coverage.
    /// The runtime producer/version binds that coverage to a prior Full fold.
    /// Recompute the original ordered root and hydrate the exact latest event;
    /// matching an arbitrary sparse tail is not sufficient qualification.
    pub fn restore(
        project: &ProjectId,
        checkpoint: &keelume_model::canonical::CanonicalPayload,
        source: ReleaseSourceCut,
        rows: Vec<ReleaseSummaryInput>,
        latest: Option<&StoredEvent>,
    ) -> Result<Self, ReleaseErrorV1> {
        let raw: RawReleaseCheckpoint =
            serde_json::from_slice(checkpoint.as_bytes()).map_err(|_| invalid_current())?;
        if raw.schema_version != 1
            || raw.project_id != project.as_str()
            || raw.source.sequence != source.sequence
            || raw.source.event_digest.as_deref()
                != source.event_digest.as_ref().map(Sha256Digest::as_str)
            || (source.sequence == 0) != source.event_digest.is_none()
            || raw.record_count != rows.len()
        {
            return Err(invalid_current());
        }
        let (summaries, record_roots) = checked_summaries(&source, rows)?;
        let state_root = roots::state(project, &record_roots)?;
        if raw.state_root != state_root.as_str()
            || raw.latest_sequence != summaries.last().map(|row| row.sequence)
            || raw.latest_event_digest.as_deref()
                != summaries.last().map(|row| row.event_digest.as_str())
        {
            return Err(invalid_current());
        }
        let latest = match (summaries.last(), latest) {
            (None, None) => None,
            (Some(row), Some(event)) => {
                let prefix = &record_roots[..record_roots.len() - 1];
                let (record, receipt) = checked_summary_record(project, prefix, row, event)?;
                if receipt.resulting_state_root != state_root {
                    return Err(invalid_current());
                }
                Some(record)
            }
            _ => return Err(invalid_current()),
        };
        let basis = Self {
            project: project.clone(),
            source,
            record_roots,
            summaries,
            latest,
            state_root,
        };
        if basis.current_checkpoint()?.as_bytes() != checkpoint.as_bytes() {
            return Err(invalid_current());
        }
        Ok(basis)
    }

    /// Consume exactly one checked successor, sharing Full's record rules.
    /// Unknown Release actions are rejected even with absent/wrong subjects.
    pub fn advance(&mut self, event: &StoredEvent) -> Result<(), ReleaseErrorV1> {
        if event.schema_version != 1
            || self.source.sequence.checked_add(1) != Some(event.sequence)
            || self.source.event_digest != event.previous_digest
        {
            return Err(invalid_current());
        }
        if event.action.as_str().starts_with("keelume.release.") {
            let (record, receipt) =
                checked_record(&self.project, &self.state_root, &self.record_roots, event)?;
            self.record_roots.push(record.record_root.clone());
            self.summaries.push(ReleaseRecordSummaryV1 {
                sequence: event.sequence,
                event_digest: event.event_digest.clone(),
                record_root: record.record_root.clone(),
            });
            self.state_root = receipt.resulting_state_root;
            self.latest = Some(record);
        }
        self.source = ReleaseSourceCut {
            sequence: event.sequence,
            event_digest: Some(event.event_digest.clone()),
        };
        Ok(())
    }

    pub fn current(
        &self,
        context: ReleaseSnapshotContextV1,
    ) -> Result<ReleaseCurrentV1, ReleaseErrorV1> {
        self.validate_snapshot(context.snapshot())?;
        current_result(&self.project, self.latest.as_ref(), context)
    }

    pub(super) fn validate_snapshot(
        &self,
        snapshot: &ReleaseSnapshotV1,
    ) -> Result<(), ReleaseErrorV1> {
        require_same_authority_head(self.source.sequence, &self.source.event_digest, snapshot)?;
        if self.project != snapshot.project_id {
            return Err(ReleaseErrorV1::workspace(
                ReleaseErrorCodeV1::WorkspaceMismatch,
            ));
        }
        Ok(())
    }
}
pub(super) fn last_digest(events: &[StoredEvent]) -> Option<Sha256Digest> {
    events.last().map(|event| event.event_digest.clone())
}
pub(super) fn require_same_authority_head(
    sequence: u64,
    digest: &Option<Sha256Digest>,
    snapshot: &ReleaseSnapshotV1,
) -> Result<(), ReleaseErrorV1> {
    if sequence != snapshot.authority_last_sequence
        || digest != &snapshot.authority_last_event_digest
    {
        Err(ReleaseErrorV1::store(ReleaseErrorCodeV1::SnapshotChanged))
    } else {
        Ok(())
    }
}
/// Model headers are observations. Validate their linkage, but leave physical
/// JSONL/hash verification and source freshness to the acquiring application.
pub(super) fn validate_headers(events: &[StoredEvent]) -> Result<(), ReleaseErrorV1> {
    let mut previous = None;
    let mut sequence = 0_u64;
    let mut operations = BTreeSet::new();
    for event in events {
        sequence = sequence
            .checked_add(1)
            .ok_or_else(ReleaseErrorV1::stats_overflow)?;
        if event.schema_version != 1
            || event.sequence != sequence
            || event.previous_digest != previous
            || !operations.insert(&event.operation_id)
        {
            return Err(ReleaseErrorV1::store(ReleaseErrorCodeV1::InvalidEvent));
        }
        previous = Some(event.event_digest.clone());
    }
    Ok(())
}
