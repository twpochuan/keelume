//! Complete pure Attempt replay and read projections.
//!
//! The caller supplies Store-validated events. This fold checks owner wire,
//! transitions and roots, not filesystem freshness or ledger-byte durability.
//! No raw decoded event or mutable snapshot constructor crosses this boundary.
//!
//! ```compile_fail
//! # fn alter(mut snapshot: keelume_engine::attempt::replay::AttemptSnapshot) {
//! snapshot.accepted.clear();
//! # }
//! ```

use super::{
    AttemptCurrentV1, AttemptErrorCodeV1, AttemptErrorV1, AttemptHistoryV1, AttemptObjectKeyV1,
    AttemptReadinessV1, AttemptRecordV1, AttemptStateV1, AttemptStatsV1, checked_inc, reducer,
    roots, wire,
};
use keelume_model::event::StoredEvent;
use keelume_model::{
    AttemptId, AttemptState, PlanRef, ProjectId, ReviewVerdict, Sha256Digest, WorkPackageId,
    WorkPackageSpecRef, canonical::CanonicalPayload, canonicalize_json_value_v1,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Borrowed selection from the complete checked owner, before presentation.
pub struct AttemptCurrentRefV1<'a> {
    record: Option<&'a AttemptRecordV1>,
    stats: AttemptStatsV1,
}

impl AttemptCurrentRefV1<'_> {
    pub fn record(&self) -> Option<&AttemptRecordV1> {
        self.record
    }
    pub fn stats(&self) -> &AttemptStatsV1 {
        &self.stats
    }
}

#[derive(Clone)]
pub struct AttemptAcceptedFact {
    pub(crate) sequence: u64,
    pub(crate) readiness: AttemptReadinessV1,
}
impl AttemptAcceptedFact {
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    pub fn readiness(&self) -> &AttemptReadinessV1 {
        &self.readiness
    }
}

/// A compact history-index row borrowed from a complete checked owner fold.
/// Its sequence is the last Attempt mutation, not the last event mentioning
/// this Attempt. It cannot reconstruct an owner or confer a write lease.
pub struct AttemptRootSummaryRef<'a> {
    attempt_id: &'a AttemptId,
    event_sequence: u64,
    record_root: &'a Sha256Digest,
}

/// Qualified only by successful snapshot completion, unlike root-only rows.
pub struct AttemptCompleteSummaryRef<'a> {
    root: AttemptRootSummaryRef<'a>,
    work_package_id: &'a WorkPackageId,
    state: AttemptState,
    accepted: Option<&'a AttemptReadinessV1>,
    progress: Option<&'a AttemptProgressCoordinates>,
}

impl AttemptCompleteSummaryRef<'_> {
    pub fn attempt_id(&self) -> &AttemptId {
        self.root.attempt_id()
    }
    pub fn event_sequence(&self) -> u64 {
        self.root.event_sequence()
    }
    pub fn encode_payload(&self) -> Result<CanonicalPayload, AttemptErrorV1> {
        let accepted = self.accepted.map(|fact| {
            serde_json::json!({
                "plan_ref": fact.plan_ref,
                "work_package_spec_ref": fact.work_package_spec_ref,
                "work_package_spec_readiness_root": fact.work_package_spec_readiness_root,
                "workspace_receipt_root": fact.workspace_receipt_root,
                "fixed_diff_root": fact.fixed_diff_root,
                "pass_review_root": fact.pass_review_root,
                "readiness_root": fact.readiness_root,
            })
        });
        let mut value = serde_json::json!({
            "schema_version": if self.progress.is_some() { 4 } else { 3 },
            "record_root": self.root.record_root,
            "work_package_id": self.work_package_id,
            "state": self.state,
            "accepted": accepted,
        });
        if let Some(progress) = self.progress {
            value["progress"] =
                serde_json::to_value(progress).map_err(|_| current_cache_error())?;
        }
        let bytes = canonicalize_json_value_v1(&value)
            .map_err(|error| AttemptErrorV1::canonicalization(error.to_string()))?;
        CanonicalPayload::new(bytes)
            .map_err(|error| AttemptErrorV1::canonicalization(error.to_string()))
    }
}

/// Read-cache output from a complete prepared transition and its exact event.
/// The transient checked record is moved for App rendering; it is never
/// serialized into the current checkpoint or compact summary.
pub struct AttemptCurrentUpdate {
    record: AttemptRecordV1,
    attempt_id: AttemptId,
    checkpoint: CanonicalPayload,
    summary: CanonicalPayload,
}

impl AttemptCurrentUpdate {
    pub fn record(&self) -> &AttemptRecordV1 {
        &self.record
    }
    pub fn attempt_id(&self) -> &AttemptId {
        &self.attempt_id
    }
    pub fn checkpoint(&self) -> &CanonicalPayload {
        &self.checkpoint
    }
    pub fn summary(&self) -> &CanonicalPayload {
        &self.summary
    }
}

pub(super) fn prepared_current_update(
    project_id: &ProjectId,
    state_root: &Sha256Digest,
    current_by_work_package: &BTreeMap<WorkPackageId, AttemptId>,
    event: &StoredEvent,
    record: AttemptRecordV1,
    progress: Option<&AttemptProgressCoordinates>,
) -> Result<AttemptCurrentUpdate, AttemptErrorV1> {
    let accepted = (record.attempt.state == AttemptState::Accepted)
        .then(|| readiness_from_record(&record, AttemptStatsV1::default()))
        .transpose()?;
    let summary = AttemptCompleteSummaryRef {
        root: AttemptRootSummaryRef {
            attempt_id: &record.attempt.id,
            event_sequence: event.sequence,
            record_root: &record.record_root,
        },
        work_package_id: &record.attempt.work_package_spec.work_package_id,
        state: record.attempt.state,
        accepted: accepted.as_ref(),
        progress,
    }
    .encode_payload()?;
    let checkpoint = encode_current_checkpoint(&AttemptCurrentCheckpoint {
        schema_version: if progress.is_some() { 4 } else { 3 },
        producer: if progress.is_some() {
            "keelume-attempt-current-v4"
        } else {
            "keelume-attempt-current-v3"
        }
        .to_owned(),
        project_id: project_id.clone(),
        source: AttemptSourceCut {
            sequence: event.sequence,
            event_digest: Some(event.event_digest.clone()),
        },
        current_by_work_package: current_by_work_package.clone(),
        last_mutation: Some(AttemptEventCoordinate {
            attempt_id: record.attempt.id.clone(),
            sequence: event.sequence,
            event_digest: event.event_digest.clone(),
        }),
        state_root: state_root.clone(),
    })?;
    Ok(AttemptCurrentUpdate {
        attempt_id: record.attempt.id.clone(),
        record,
        checkpoint,
        summary,
    })
}

impl AttemptRootSummaryRef<'_> {
    pub fn attempt_id(&self) -> &AttemptId {
        self.attempt_id
    }
    pub fn event_sequence(&self) -> u64 {
        self.event_sequence
    }
    pub fn record_root(&self) -> &Sha256Digest {
        self.record_root
    }
    /// Opaque to Store. No record body, receipt history or event bytes are
    /// serialized; the index separately binds the checked source coordinates.
    pub fn encode_payload(&self) -> Result<CanonicalPayload, AttemptErrorV1> {
        let bytes = canonicalize_json_value_v1(&serde_json::json!({
            "schema_version": 1,
            "record_root": self.record_root,
        }))
        .map_err(|error| AttemptErrorV1::canonicalization(error.to_string()))?;
        CanonicalPayload::new(bytes)
            .map_err(|error| AttemptErrorV1::canonicalization(error.to_string()))
    }
}

/// Narrow source facts supplied by the Application from one checked Store cut.
/// These values alone are not a completion proof or execution authority.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptSourceCut {
    pub sequence: u64,
    pub event_digest: Option<Sha256Digest>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptEventCoordinate {
    attempt_id: AttemptId,
    sequence: u64,
    event_digest: Sha256Digest,
}

impl AttemptEventCoordinate {
    pub fn attempt_id(&self) -> &AttemptId {
        &self.attempt_id
    }
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    pub fn event_digest(&self) -> &Sha256Digest {
        &self.event_digest
    }
}

/// Bounded references to actual owner events, never receipt ordinals or a
/// history body. Finding interprets the referenced events under its own rules.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub(crate) struct AttemptProgressCoordinates {
    last_submit: Option<AttemptEventCoordinate>,
    last_review: Option<AttemptEventCoordinate>,
    last_changes_requested: Option<AttemptEventCoordinate>,
    last_resume: Option<AttemptEventCoordinate>,
    last_abort: Option<AttemptEventCoordinate>,
}

impl AttemptProgressCoordinates {
    fn coordinates(&self) -> Vec<&AttemptEventCoordinate> {
        let mut coordinates = [
            self.last_submit.as_ref(),
            self.last_review.as_ref(),
            self.last_changes_requested.as_ref(),
            self.last_resume.as_ref(),
            self.last_abort.as_ref(),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
        coordinates.sort_by_key(|coordinate| coordinate.sequence);
        coordinates.dedup();
        coordinates
    }
    fn matches_record(&self, record: &AttemptRecordV1) -> bool {
        self.last_submit.is_some() == !record.historical_fixed_diff_roots.is_empty()
            && self.last_review.is_some() == !record.review_receipts.is_empty()
            && self.last_changes_requested.is_some()
                == record
                    .review_receipts
                    .iter()
                    .any(|review| review.verdict == ReviewVerdict::ChangesRequested)
            && self.last_resume.is_some()
                == record
                    .lifecycle_receipts
                    .iter()
                    .any(|receipt| receipt.action == super::AttemptLifecycleActionV1::Resume)
            && self.last_abort.is_some()
                == record
                    .lifecycle_receipts
                    .iter()
                    .any(|receipt| receipt.action == super::AttemptLifecycleActionV1::Abort)
    }

    fn observe(&mut self, event: &StoredEvent, decoded: &wire::DecodedAttemptEvent) {
        let coordinate = AttemptEventCoordinate {
            attempt_id: decoded.record.attempt.id.clone(),
            sequence: event.sequence,
            event_digest: event.event_digest.clone(),
        };
        match decoded.action {
            wire::AttemptEventAction::Submit => self.last_submit = Some(coordinate),
            wire::AttemptEventAction::Review => {
                if decoded
                    .review
                    .as_ref()
                    .expect("owner decoded review")
                    .verdict
                    == ReviewVerdict::ChangesRequested
                {
                    self.last_changes_requested = Some(coordinate.clone());
                }
                self.last_review = Some(coordinate);
            }
            wire::AttemptEventAction::Resume => self.last_resume = Some(coordinate),
            wire::AttemptEventAction::Abort => self.last_abort = Some(coordinate),
            wire::AttemptEventAction::Recover => {
                if decoded.lifecycle.is_some() {
                    self.last_abort = Some(coordinate);
                }
            }
            wire::AttemptEventAction::Start | wire::AttemptEventAction::Checkpoint => {}
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireProgressCoordinates {
    #[serde(deserialize_with = "Option::deserialize")]
    last_submit: Option<WireEventCoordinate>,
    #[serde(deserialize_with = "Option::deserialize")]
    last_review: Option<WireEventCoordinate>,
    #[serde(deserialize_with = "Option::deserialize")]
    last_changes_requested: Option<WireEventCoordinate>,
    #[serde(deserialize_with = "Option::deserialize")]
    last_resume: Option<WireEventCoordinate>,
    #[serde(deserialize_with = "Option::deserialize")]
    last_abort: Option<WireEventCoordinate>,
}

impl WireProgressCoordinates {
    fn checked(
        self,
        row: &AttemptSummaryInput<'_>,
    ) -> Result<AttemptProgressCoordinates, AttemptErrorV1> {
        let coordinate = |value: Option<WireEventCoordinate>| {
            value
                .map(|value| {
                    let value = value.checked()?;
                    if &value.attempt_id != row.attempt_id
                        || value.sequence == 0
                        || value.sequence > row.event_sequence
                        || (value.sequence == row.event_sequence
                            && &value.event_digest != row.event_digest)
                    {
                        return Err(current_cache_error());
                    }
                    Ok(value)
                })
                .transpose()
        };
        let progress = AttemptProgressCoordinates {
            last_submit: coordinate(self.last_submit)?,
            last_review: coordinate(self.last_review)?,
            last_changes_requested: coordinate(self.last_changes_requested)?,
            last_resume: coordinate(self.last_resume)?,
            last_abort: coordinate(self.last_abort)?,
        };
        if progress
            .last_changes_requested
            .as_ref()
            .is_some_and(|changes| {
                progress.last_review.as_ref().is_none_or(|review| {
                    changes.sequence > review.sequence
                        || (changes.sequence == review.sequence && changes != review)
                })
            })
        {
            return Err(current_cache_error());
        }
        Ok(progress)
    }
}

#[derive(Clone, Serialize)]
struct AttemptCurrentCheckpoint {
    schema_version: u64,
    producer: String,
    project_id: ProjectId,
    source: AttemptSourceCut,
    current_by_work_package: BTreeMap<WorkPackageId, AttemptId>,
    last_mutation: Option<AttemptEventCoordinate>,
    state_root: Sha256Digest,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireCurrentCheckpoint {
    schema_version: u64,
    producer: String,
    project_id: String,
    source: WireSourceCut,
    current_by_work_package: BTreeMap<String, String>,
    last_mutation: Option<WireEventCoordinate>,
    state_root: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireSourceCut {
    sequence: u64,
    event_digest: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireEventCoordinate {
    attempt_id: String,
    sequence: u64,
    event_digest: String,
}

impl WireEventCoordinate {
    fn checked(self) -> Result<AttemptEventCoordinate, AttemptErrorV1> {
        Ok(AttemptEventCoordinate {
            attempt_id: AttemptId::new(self.attempt_id).map_err(|_| current_cache_error())?,
            sequence: self.sequence,
            event_digest: Sha256Digest::new(self.event_digest)
                .map_err(|_| current_cache_error())?,
        })
    }
}

impl WireCurrentCheckpoint {
    fn checked(self) -> Result<AttemptCurrentCheckpoint, AttemptErrorV1> {
        let current_by_work_package = self
            .current_by_work_package
            .into_iter()
            .map(|(work_package, attempt)| {
                Ok((
                    WorkPackageId::new(work_package).map_err(|_| current_cache_error())?,
                    AttemptId::new(attempt).map_err(|_| current_cache_error())?,
                ))
            })
            .collect::<Result<_, AttemptErrorV1>>()?;
        let last_mutation = self
            .last_mutation
            .map(WireEventCoordinate::checked)
            .transpose()?;
        Ok(AttemptCurrentCheckpoint {
            schema_version: self.schema_version,
            producer: self.producer,
            project_id: ProjectId::new(self.project_id).map_err(|_| current_cache_error())?,
            source: AttemptSourceCut {
                sequence: self.source.sequence,
                event_digest: self
                    .source
                    .event_digest
                    .map(Sha256Digest::new)
                    .transpose()
                    .map_err(|_| current_cache_error())?,
            },
            current_by_work_package,
            last_mutation,
            state_root: Sha256Digest::new(self.state_root).map_err(|_| current_cache_error())?,
        })
    }
}

/// Untrusted index inputs; only restore's canonical anchor can seal their root.
pub struct AttemptSummaryInput<'a> {
    pub attempt_id: &'a AttemptId,
    pub event_sequence: u64,
    pub event_digest: &'a Sha256Digest,
    pub payload: &'a CanonicalPayload,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SummaryPayload {
    schema_version: u64,
    record_root: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CompleteSummaryPayload {
    schema_version: u64,
    record_root: String,
    #[serde(default)]
    work_package_id: Option<String>,
    #[serde(default)]
    state: Option<String>,
    // Missing is not None: explicit null is the qualified non-Accepted case.
    #[serde(deserialize_with = "Option::deserialize")]
    accepted: Option<WireAcceptedSummary>,
    #[serde(default)]
    progress: Option<WireProgressCoordinates>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireAcceptedSummary {
    plan_ref: serde_json::Value,
    work_package_spec_ref: serde_json::Value,
    work_package_spec_readiness_root: String,
    workspace_receipt_root: String,
    fixed_diff_root: String,
    pass_review_root: String,
    readiness_root: String,
}

impl WireAcceptedSummary {
    fn checked(
        self,
        project: &ProjectId,
        attempt: &AttemptId,
        record_root: &Sha256Digest,
    ) -> Result<AttemptReadinessV1, AttemptErrorV1> {
        let digest = |value| Sha256Digest::new(value).map_err(|_| current_cache_error());
        let readiness = AttemptReadinessV1 {
            attempt_id: attempt.clone(),
            project_id: project.clone(),
            plan_ref: PlanRef::from_json_v1(
                &serde_json::to_vec(&self.plan_ref).map_err(|_| current_cache_error())?,
            )
            .map_err(|_| current_cache_error())?,
            work_package_spec_ref: WorkPackageSpecRef::from_json_v1(
                &serde_json::to_vec(&self.work_package_spec_ref)
                    .map_err(|_| current_cache_error())?,
            )
            .map_err(|_| current_cache_error())?,
            work_package_spec_readiness_root: digest(self.work_package_spec_readiness_root)?,
            workspace_receipt_root: digest(self.workspace_receipt_root)?,
            fixed_diff_root: digest(self.fixed_diff_root)?,
            pass_review_root: digest(self.pass_review_root)?,
            accepted_record_root: record_root.clone(),
            readiness_root: digest(self.readiness_root)?,
            stats: AttemptStatsV1::default(),
        };
        if roots::readiness_root(&readiness)? != readiness.readiness_root {
            return Err(current_cache_error());
        }
        Ok(readiness)
    }
}

/// A lookup plan, not a restored owner. Store must return the exact canonical
/// events requested here from the same generation used to obtain the summaries.
pub struct AttemptCurrentRestore {
    core: AttemptSummaryRestore,
    requested: AttemptEventCoordinate,
}

// Shared root/source/anchor validation for requested-record and accepted reads.
// Neither caller can promote the result to a complete mutable AttemptState.
/// Checked summary facts, not a persisted checkpoint or command authority.
/// Current restoration compares them with its real checkpoint; historical
/// restoration independently seals them with the original canonical anchor.
struct AttemptSummaryFacts {
    schema_version: u64,
    project_id: ProjectId,
    source: AttemptSourceCut,
    current_by_work_package: BTreeMap<WorkPackageId, AttemptId>,
    last_mutation: Option<AttemptEventCoordinate>,
    state_root: Sha256Digest,
}
impl AttemptSummaryFacts {
    fn into_current_checkpoint(self) -> AttemptCurrentCheckpoint {
        AttemptCurrentCheckpoint {
            schema_version: self.schema_version,
            producer: format!("keelume-attempt-current-v{}", self.schema_version),
            project_id: self.project_id,
            source: self.source,
            current_by_work_package: self.current_by_work_package,
            last_mutation: self.last_mutation,
            state_root: self.state_root,
        }
    }
}

struct AttemptSummaryRestore {
    facts: AttemptSummaryFacts,
    coordinates: BTreeMap<AttemptId, AttemptEventCoordinate>,
    roots: BTreeMap<AttemptId, Sha256Digest>,
    accepted: Option<Vec<AttemptAcceptedFact>>,
    selected: BTreeMap<WorkPackageId, AttemptEventCoordinate>,
    metadata: BTreeMap<AttemptId, (WorkPackageId, AttemptState)>,
    progress: BTreeMap<AttemptId, AttemptProgressCoordinates>,
}

impl AttemptSummaryRestore {
    fn prepare<'a>(
        project_id: &ProjectId,
        source: &AttemptSourceCut,
        checkpoint: &CanonicalPayload,
        summaries: impl IntoIterator<Item = AttemptSummaryInput<'a>>,
        attempt_id: Option<&AttemptId>,
    ) -> Result<(Self, Option<AttemptEventCoordinate>), AttemptErrorV1> {
        let checkpoint: WireCurrentCheckpoint =
            serde_json::from_slice(checkpoint.as_bytes()).map_err(|_| current_cache_error())?;
        let checkpoint = checkpoint.checked()?;
        if !matches!(
            (checkpoint.schema_version, checkpoint.producer.as_str()),
            (1, "keelume-attempt-current-v1")
                | (2, "keelume-attempt-current-v2")
                | (3, "keelume-attempt-current-v3")
                | (4, "keelume-attempt-current-v4")
        ) || checkpoint.project_id != *project_id
            || checkpoint.source != *source
            || (source.sequence == 0) != source.event_digest.is_none()
        {
            return Err(current_cache_error());
        }
        let (core, requested) = Self::prepare_rows(
            project_id,
            source,
            checkpoint.schema_version,
            Some(&checkpoint.current_by_work_package),
            summaries,
            attempt_id,
        )?;
        if core.facts.last_mutation != checkpoint.last_mutation
            || core.facts.state_root != checkpoint.state_root
        {
            return Err(current_cache_error());
        }
        Ok((core, requested))
    }

    fn prepare_rows<'a>(
        project_id: &ProjectId,
        source: &AttemptSourceCut,
        schema_version: u64,
        expected_current: Option<&BTreeMap<WorkPackageId, AttemptId>>,
        summaries: impl IntoIterator<Item = AttemptSummaryInput<'a>>,
        attempt_id: Option<&AttemptId>,
    ) -> Result<(Self, Option<AttemptEventCoordinate>), AttemptErrorV1> {
        if (source.sequence == 0) != source.event_digest.is_none() {
            return Err(current_cache_error());
        }
        let mut current_by_work_package = expected_current.cloned().unwrap_or_default();
        let mut coordinates = BTreeMap::new();
        let mut roots = BTreeMap::new();
        let mut previous = None;
        let mut last = None::<AttemptEventCoordinate>;
        let mut requested = None;
        let mut accepted = Some(Vec::new());
        let mut selected = BTreeMap::<WorkPackageId, AttemptEventCoordinate>::new();
        let mut metadata = BTreeMap::new();
        let mut progress = BTreeMap::new();
        let mut sequences = std::collections::BTreeSet::new();
        let active_ids = current_by_work_package
            .values()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>();
        for row in summaries {
            if previous.is_some_and(|id| id >= row.attempt_id)
                || row.event_sequence == 0
                || row.event_sequence > source.sequence
                || !sequences.insert(row.event_sequence)
            {
                return Err(current_cache_error());
            }
            previous = Some(row.attempt_id);
            let root = match row.payload.value()["schema_version"].as_u64() {
                Some(1) => {
                    if schema_version >= 3 {
                        return Err(current_cache_error());
                    }
                    let payload: SummaryPayload = serde_json::from_slice(row.payload.as_bytes())
                        .map_err(|_| current_cache_error())?;
                    if payload.schema_version != 1 {
                        return Err(current_cache_error());
                    }
                    accepted = None;
                    Sha256Digest::new(payload.record_root).map_err(|_| current_cache_error())?
                }
                Some(2 | 3 | 4) => {
                    let payload: CompleteSummaryPayload =
                        serde_json::from_slice(row.payload.as_bytes())
                            .map_err(|_| current_cache_error())?;
                    // v2 originally denied these fields even when null. Keep
                    // its exact decoder boundary while v3 requires both values.
                    if payload.schema_version == 2
                        && (row.payload.value().get("work_package_id").is_some()
                            || row.payload.value().get("state").is_some())
                    {
                        return Err(current_cache_error());
                    }
                    if !matches!(
                        (schema_version, payload.schema_version),
                        (1 | 2, 2) | (3, 3) | (4, 4)
                    ) {
                        return Err(current_cache_error());
                    }
                    if payload.schema_version == 4 {
                        progress.insert(
                            row.attempt_id.clone(),
                            payload
                                .progress
                                .ok_or_else(current_cache_error)?
                                .checked(&row)?,
                        );
                    } else if row.payload.value().get("progress").is_some() {
                        return Err(current_cache_error());
                    }
                    let work_package_id = payload
                        .work_package_id
                        .map(WorkPackageId::new)
                        .transpose()
                        .map_err(|_| current_cache_error())?;
                    if (payload.schema_version >= 3) != work_package_id.is_some() {
                        return Err(current_cache_error());
                    }
                    if payload.schema_version >= 3 {
                        let state = match payload.state.as_deref() {
                            Some("in_progress") => AttemptState::InProgress,
                            Some("review_pending") => AttemptState::ReviewPending,
                            Some("changes_requested") => AttemptState::ChangesRequested,
                            Some("accepted") => AttemptState::Accepted,
                            Some("aborted") => AttemptState::Aborted,
                            _ => return Err(current_cache_error()),
                        };
                        let work_package =
                            work_package_id.as_ref().expect("v3 work_package checked");
                        if (state == AttemptState::Accepted) != payload.accepted.is_some() {
                            return Err(current_cache_error());
                        }
                        if expected_current.is_none()
                            && reducer::reserves_work_package(state)
                            && current_by_work_package
                                .insert(work_package.clone(), row.attempt_id.clone())
                                .is_some()
                        {
                            return Err(current_cache_error());
                        }
                        metadata.insert(row.attempt_id.clone(), (work_package.clone(), state));
                    } else if payload.state.is_some() {
                        return Err(current_cache_error());
                    }
                    let root = Sha256Digest::new(payload.record_root)
                        .map_err(|_| current_cache_error())?;
                    if let Some(value) = payload.accepted {
                        let readiness = value.checked(project_id, row.attempt_id, &root)?;
                        if active_ids.contains(row.attempt_id)
                            || work_package_id.as_ref().is_some_and(|id| {
                                *id != readiness.work_package_spec_ref.work_package_id
                            })
                        {
                            return Err(current_cache_error());
                        }
                        if let Some(facts) = &mut accepted {
                            facts.push(AttemptAcceptedFact {
                                sequence: row.event_sequence,
                                readiness,
                            });
                        }
                    }
                    root
                }
                _ => return Err(current_cache_error()),
            };
            let coordinate = AttemptEventCoordinate {
                attempt_id: row.attempt_id.clone(),
                sequence: row.event_sequence,
                event_digest: row.event_digest.clone(),
            };
            coordinates.insert(row.attempt_id.clone(), coordinate.clone());
            if last
                .as_ref()
                .is_none_or(|last| last.sequence < coordinate.sequence)
            {
                last = Some(coordinate.clone());
            }
            if Some(row.attempt_id) == attempt_id {
                requested = Some(coordinate);
            }
            roots.insert(row.attempt_id.clone(), root);
        }
        // One collection/selection rule serves both Current and original-cut
        // history. Legacy root-only summaries retain their explicit checkpoint.
        for (id, (work_package, state)) in &metadata {
            if reducer::reserves_work_package(*state)
                != (current_by_work_package.get(work_package) == Some(id))
            {
                return Err(current_cache_error());
            }
            let coordinate = &coordinates[id];
            let active = current_by_work_package.get(work_package);
            if active == Some(id)
                || (active.is_none()
                    && selected
                        .get(work_package)
                        .is_none_or(|old| old.sequence < coordinate.sequence))
            {
                selected.insert(work_package.clone(), coordinate.clone());
            }
        }
        if (last.is_none() && schema_version < 3)
            || current_by_work_package
                .values()
                .any(|id| !roots.contains_key(id))
        {
            return Err(current_cache_error());
        }
        let state_root =
            roots::state_root_from_summaries(project_id, &current_by_work_package, roots.iter())?;
        let facts = AttemptSummaryFacts {
            schema_version,
            project_id: project_id.clone(),
            source: source.clone(),
            current_by_work_package,
            last_mutation: last,
            state_root,
        };
        if let Some(facts) = &mut accepted {
            facts.sort_by_key(|fact| fact.sequence);
        }
        Ok((
            Self {
                facts,
                coordinates,
                roots,
                accepted,
                selected,
                metadata,
                progress,
            },
            requested,
        ))
    }

    pub fn anchor(&self) -> &AttemptEventCoordinate {
        self.facts
            .last_mutation
            .as_ref()
            .expect("nonempty checked summaries")
    }

    fn validate_anchor(
        &self,
        anchor: &StoredEvent,
    ) -> Result<wire::DecodedAttemptEvent, AttemptErrorV1> {
        let decoded = self.decode_at(anchor, self.anchor())?;
        if decoded.resulting_state_root != self.facts.state_root {
            return Err(current_cache_error());
        }
        Ok(decoded)
    }

    fn decode_at(
        &self,
        event: &StoredEvent,
        coordinate: &AttemptEventCoordinate,
    ) -> Result<wire::DecodedAttemptEvent, AttemptErrorV1> {
        if event.sequence != coordinate.sequence || event.event_digest != coordinate.event_digest {
            return Err(current_cache_error());
        }
        let decoded = wire::decode_event(event)?;
        if decoded.record.attempt.id != coordinate.attempt_id
            || decoded.record.attempt.project_id != self.facts.project_id
            || self.roots.get(&coordinate.attempt_id) != Some(&decoded.record.record_root)
            || self
                .progress
                .get(&coordinate.attempt_id)
                .is_some_and(|progress| !progress.matches_record(&decoded.record))
            || self
                .metadata
                .get(&coordinate.attempt_id)
                .is_some_and(|(work_package, state)| {
                    *work_package != decoded.record.attempt.work_package_spec.work_package_id
                        || *state != decoded.record.attempt.state
                })
        {
            return Err(current_cache_error());
        }
        Ok(decoded)
    }
}

/// Original-cut raw Attempt reads share all summary, selection and hydration
/// checks with Current. This cannot be used to issue a command or a lease.
pub struct AttemptHistoryRestore {
    core: AttemptSummaryRestore,
}
pub struct AttemptHistoryBasis {
    core: AttemptSummaryRestore,
}

/// One completed historical transition, not current admission or a write basis.
/// Only receipt matching is exposed; a locator or structural summary alone
/// cannot construct this value.
pub struct AttemptHistoricalOperation {
    pub(super) event: StoredEvent,
    pub(super) decoded: wire::DecodedAttemptEvent,
    pub(super) stats: AttemptStatsV1,
}
impl AttemptHistoryRestore {
    pub fn prepare<'a>(
        project: &ProjectId,
        source: &AttemptSourceCut,
        summaries: impl IntoIterator<Item = AttemptSummaryInput<'a>>,
    ) -> Result<Self, AttemptErrorV1> {
        let (core, _) =
            AttemptSummaryRestore::prepare_rows(project, source, 4, None, summaries, None)?;
        Ok(Self { core })
    }
    pub fn anchor(&self) -> Option<&AttemptEventCoordinate> {
        self.core.facts.last_mutation.as_ref()
    }
    pub fn finish(
        self,
        anchor: Option<&StoredEvent>,
    ) -> Result<AttemptHistoryBasis, AttemptErrorV1> {
        match (self.anchor(), anchor) {
            (Some(_), Some(event)) => {
                self.core.validate_anchor(event)?;
            }
            (None, None) => {}
            _ => return Err(current_cache_error()),
        }
        Ok(AttemptHistoryBasis { core: self.core })
    }
}
impl AttemptHistoryBasis {
    /// Select the predecessor from the original event, never the retry request.
    pub fn operation_predecessor(
        &self,
        event: &StoredEvent,
    ) -> Result<Option<&AttemptEventCoordinate>, AttemptErrorV1> {
        let decoded = wire::decode_event(event)?;
        if decoded.action == wire::AttemptEventAction::Start {
            Ok(
                if decoded
                    .record
                    .workset_policy
                    .as_ref()
                    .is_some_and(|policy| policy.canonical_projection.is_some())
                {
                    self.core
                        .selected
                        .get(&decoded.record.attempt.work_package_spec.work_package_id)
                } else {
                    None
                },
            )
        } else {
            self.coordinate(&decoded.record.attempt.id).map(Some)
        }
    }

    pub fn complete_operation(
        self,
        event: &StoredEvent,
        predecessor: Option<&StoredEvent>,
    ) -> Result<AttemptHistoricalOperation, AttemptErrorV1> {
        let decoded = wire::decode_event(event)?;
        if self.core.facts.source.sequence.checked_add(1) != Some(event.sequence)
            || self.core.facts.source.event_digest != event.previous_digest
            || self.state_root() != &decoded.expected_state_root
        {
            return Err(current_cache_error());
        }
        let stats = self.stats(usize::from(predecessor.is_some()) + 1)?;
        if decoded.action == wire::AttemptEventAction::Start {
            let latest = match (self.operation_predecessor(event)?, predecessor) {
                (Some(coordinate), Some(event)) => {
                    Some(self.hydrate(&coordinate.attempt_id, event)?)
                }
                (None, None) => None,
                _ => return Err(current_cache_error()),
            };
            let (_, root) = reducer::start_summary(
                &self.core.facts.project_id,
                &self.core.facts.current_by_work_package,
                self.core.roots.iter(),
                &decoded.record,
                decoded.start_quote.as_ref().expect("presence validated"),
                decoded
                    .capsule_authorization
                    .as_ref()
                    .expect("presence validated"),
                decoded.confirmation.as_ref().expect("presence validated"),
                &decoded.record.baseline_inventory,
                latest.as_ref(),
            )?;
            if root != decoded.resulting_state_root {
                return Err(current_cache_error());
            }
        } else {
            let id = &decoded.record.attempt.id;
            let record = self.hydrate(id, predecessor.ok_or_else(current_cache_error)?)?;
            let coordinate = self.coordinate(id)?.clone();
            // The existing one-record/full-root representation can validate
            // this original cut too. It stays internal and is consumed; no
            // historical checkpoint is published or Full state fabricated.
            let before = AttemptCurrentBasis {
                progress: self.core.progress.get(id).cloned(),
                record_coordinate: coordinate,
                checkpoint: self.core.facts.into_current_checkpoint(),
                roots: self.core.roots,
                record,
            };
            before.advance(event)?.ok_or_else(current_cache_error)?;
        }
        Ok(AttemptHistoricalOperation {
            event: event.clone(),
            decoded,
            stats,
        })
    }

    pub(crate) fn query_work_package<'a>(
        &'a self,
        work_package: &WorkPackageId,
        record: Option<&'a AttemptRecordV1>,
    ) -> Result<AttemptQueryFacts<'a>, AttemptErrorV1> {
        let selected = self.core.selected.get(work_package);
        match (selected, record) {
            (Some(coordinate), Some(record))
                if record.attempt().id == coordinate.attempt_id
                    && self.core.roots.get(&coordinate.attempt_id)
                        == Some(record.record_root()) => {}
            (None, None) => {}
            _ => return Err(current_cache_error()),
        }
        Ok(AttemptQueryFacts {
            project: &self.core.facts.project_id,
            source: &self.core.facts.source,
            record,
            accepted: self
                .core
                .accepted
                .as_deref()
                .ok_or_else(current_cache_error)?,
        })
    }

    pub fn state_root(&self) -> &Sha256Digest {
        &self.core.facts.state_root
    }
    pub fn selected_ids(
        &self,
        work_package: &WorkPackageId,
        current_only: bool,
    ) -> Vec<&AttemptId> {
        if current_only {
            self.core
                .selected
                .get(work_package)
                .map(|coordinate| &coordinate.attempt_id)
                .into_iter()
                .collect()
        } else {
            self.core
                .metadata
                .iter()
                .filter_map(|(id, (owner, _))| (owner == work_package).then_some(id))
                .collect()
        }
    }
    pub fn coordinate(&self, id: &AttemptId) -> Result<&AttemptEventCoordinate, AttemptErrorV1> {
        self.core
            .coordinates
            .get(id)
            .ok_or_else(current_cache_error)
    }
    pub fn record_root(&self, id: &AttemptId) -> Result<&Sha256Digest, AttemptErrorV1> {
        self.core.roots.get(id).ok_or_else(current_cache_error)
    }
    pub fn hydrate(
        &self,
        id: &AttemptId,
        event: &StoredEvent,
    ) -> Result<AttemptRecordV1, AttemptErrorV1> {
        self.core
            .decode_at(event, self.coordinate(id)?)
            .map(|decoded| decoded.record)
    }
    pub fn stats(&self, hydrated: usize) -> Result<AttemptStatsV1, AttemptErrorV1> {
        let mut stats = AttemptStatsV1 {
            records_visited: (self.core.roots.len() as u64)
                .checked_add(hydrated as u64)
                .and_then(|count| {
                    count.checked_add(u64::from(self.core.facts.last_mutation.is_some()))
                })
                .ok_or_else(current_cache_error)?,
            ..AttemptStatsV1::default()
        };
        stats.finish()?;
        Ok(stats)
    }
}

impl AttemptCurrentRestore {
    pub fn prepare<'a>(
        project_id: &ProjectId,
        source: &AttemptSourceCut,
        checkpoint: &CanonicalPayload,
        summaries: impl IntoIterator<Item = AttemptSummaryInput<'a>>,
        attempt_id: &AttemptId,
    ) -> Result<Self, AttemptErrorV1> {
        let (core, requested) = AttemptSummaryRestore::prepare(
            project_id,
            source,
            checkpoint,
            summaries,
            Some(attempt_id),
        )?;
        Ok(Self {
            core,
            requested: requested.ok_or_else(current_cache_error)?,
        })
    }
    pub fn anchor(&self) -> &AttemptEventCoordinate {
        self.core.anchor()
    }
    pub fn requested(&self) -> &AttemptEventCoordinate {
        &self.requested
    }

    /// Reuses complete-fold transition validation only under the matching
    /// producer/source generation. Decoding these two bodies is NOT a fresh
    /// audit of all historical transitions or accepted-readiness selection.
    pub fn finish(
        self,
        anchor: &StoredEvent,
        requested: &StoredEvent,
    ) -> Result<AttemptCurrentBasis, AttemptErrorV1> {
        let anchor_record = self.core.validate_anchor(anchor)?;
        let decoded = if self.requested == *self.anchor() {
            if requested != anchor {
                return Err(current_cache_error());
            }
            anchor_record
        } else {
            self.core.decode_at(requested, &self.requested)?
        };
        let record = decoded.record;
        let active = reducer::reserves_work_package(record.attempt.state);
        if active
            != (self
                .core
                .facts
                .current_by_work_package
                .get(&record.attempt.work_package_spec.work_package_id)
                == Some(&record.attempt.id))
        {
            return Err(current_cache_error());
        }
        Ok(AttemptCurrentBasis {
            record_coordinate: self.requested,
            progress: self.core.progress.get(&record.attempt.id).cloned(),
            checkpoint: self.core.facts.into_current_checkpoint(),
            roots: self.core.roots,
            record,
        })
    }
}

/// Complete accepted timeline restored at checkpoint C, never a full snapshot
/// or a claim to have re-audited every terminal event. Application must obtain
/// checkpoint, summaries and anchor from one expected-producer Store generation.
pub struct AttemptAcceptedRestore {
    core: AttemptSummaryRestore,
}

impl AttemptAcceptedRestore {
    pub fn prepare<'a>(
        project_id: &ProjectId,
        source: &AttemptSourceCut,
        checkpoint: &CanonicalPayload,
        summaries: impl IntoIterator<Item = AttemptSummaryInput<'a>>,
    ) -> Result<Self, AttemptErrorV1> {
        let (core, _) =
            AttemptSummaryRestore::prepare(project_id, source, checkpoint, summaries, None)?;
        if !matches!(core.facts.schema_version, 2 | 3 | 4)
            || core.accepted.is_none()
            || core.facts.last_mutation.is_none()
        {
            return Err(current_cache_error());
        }
        Ok(Self { core })
    }
    pub fn anchor(&self) -> &AttemptEventCoordinate {
        self.core.anchor()
    }
    pub fn finish(
        self,
        anchor: &StoredEvent,
    ) -> Result<AttemptAcceptedCurrentBasis, AttemptErrorV1> {
        self.core.validate_anchor(anchor)?;
        Ok(AttemptAcceptedCurrentBasis {
            project_id: self.core.facts.project_id,
            state_root: self.core.facts.state_root,
            source: self.core.facts.source,
            accepted: self.core.accepted.expect("complete summaries checked"),
        })
    }
}

pub struct AttemptAcceptedCurrentBasis {
    project_id: ProjectId,
    state_root: Sha256Digest,
    source: AttemptSourceCut,
    accepted: Vec<AttemptAcceptedFact>,
}

impl AttemptAcceptedCurrentBasis {
    /// Advance both projections through the existing requested-record reducer.
    /// Neither a mismatched pair nor an unsupported transition can expose a
    /// half-advanced result. This does not confer command/write authority.
    pub fn advance_with_current(
        mut self,
        current: AttemptCurrentBasis,
        event: &StoredEvent,
    ) -> Result<Option<(Self, AttemptCurrentBasis)>, AttemptErrorV1> {
        if self.project_id() != current.project_id()
            || self.state_root() != current.state_root()
            || self.source() != current.source()
        {
            return Err(current_cache_error());
        }
        let was_accepted = current.record.attempt.state == AttemptState::Accepted;
        let Some(current) = current.advance(event)? else {
            return Ok(None);
        };
        // Keep the qualified actions explicit if record support later expands.
        if wire::is_attempt_action(event.action.as_str())
            && !matches!(
                event.action.as_str(),
                wire::CHECKPOINT_ACTION
                    | wire::SUBMIT_ACTION
                    | wire::REVIEW_ACTION
                    | wire::RESUME_ACTION
                    | wire::ABORT_ACTION
                    | wire::RECOVER_ACTION
            )
        {
            return Ok(None);
        }
        if !was_accepted && current.record.attempt.state == AttemptState::Accepted {
            let Ok(readiness) = readiness_from_record(&current.record, AttemptStatsV1::default())
            else {
                // Full replay defers readiness errors until its reducer pass
                // completes. Do not replace a later reducer error with this one.
                return Ok(None);
            };
            self.accepted.push(AttemptAcceptedFact {
                sequence: event.sequence,
                readiness,
            });
        }
        self.state_root = current.state_root().clone();
        self.source = current.source().clone();
        Ok(Some((self, current)))
    }
    pub fn project_id(&self) -> &ProjectId {
        &self.project_id
    }
    pub fn state_root(&self) -> &Sha256Digest {
        &self.state_root
    }
    pub fn source(&self) -> &AttemptSourceCut {
        &self.source
    }
    pub fn accepted(&self) -> &[AttemptAcceptedFact] {
        &self.accepted
    }
}

/// One complete record and a canonically anchored complete root preimage.
/// No conversion to AttemptState/Snapshot, unloaded-as-absent lookup, accepted
/// timeline, last-terminal selection or Start/collision authority is exposed.
pub struct AttemptCurrentBasis {
    checkpoint: AttemptCurrentCheckpoint,
    roots: BTreeMap<AttemptId, Sha256Digest>,
    record: AttemptRecordV1,
    record_coordinate: AttemptEventCoordinate,
    progress: Option<AttemptProgressCoordinates>,
}

impl AttemptCurrentBasis {
    pub(super) fn command_source(&self) -> Option<AttemptEventSource> {
        // v3 and later require complete state/accepted metadata for every summary.
        // v3 remains explicitly without progress qualification, never empty v4.
        // A failed producer cannot be promoted through the older read format.
        (self.checkpoint.schema_version >= 3).then(|| AttemptEventSource {
            full_prefix: None,
            head: self
                .checkpoint
                .source
                .event_digest
                .clone()
                .map(|digest| (self.checkpoint.source.sequence, digest)),
            accepted_error: None,
            progress: self.progress.clone(),
        })
    }

    pub(super) fn command_read_stats(&self) -> Result<AttemptStatsV1, AttemptErrorV1> {
        let records_visited = u64::try_from(self.roots.len())
            .ok()
            .and_then(|rows| {
                rows.checked_add(
                    if self
                        .checkpoint
                        .last_mutation
                        .as_ref()
                        .is_some_and(|coordinate| coordinate.attempt_id == self.record.attempt.id)
                    {
                        1
                    } else {
                        2
                    },
                )
            })
            .ok_or_else(current_cache_error)?;
        Ok(AttemptStatsV1 {
            records_visited,
            ..AttemptStatsV1::default()
        })
    }

    pub(super) fn current_by_work_package(&self) -> &BTreeMap<WorkPackageId, AttemptId> {
        &self.checkpoint.current_by_work_package
    }

    /// Called only after an owner-local transition has produced the complete
    /// next record. Retain full reducer nested validation and complete roots.
    pub(super) fn replace_prepared_record(
        mut self,
        record: AttemptRecordV1,
    ) -> Result<Self, AttemptErrorV1> {
        reducer::validate_record(&record)?;
        if record.attempt.id != self.record.attempt.id
            || record.attempt.project_id != self.checkpoint.project_id
            || record.attempt.work_package_spec.work_package_id
                != self.record.attempt.work_package_spec.work_package_id
            || self
                .checkpoint
                .current_by_work_package
                .get(&self.record.attempt.work_package_spec.work_package_id)
                != Some(&self.record.attempt.id)
        {
            return Err(current_cache_error());
        }
        let (next_current, root) = reducer::replacement_summary(
            &self.checkpoint.project_id,
            &self.checkpoint.current_by_work_package,
            &self.checkpoint.state_root,
            self.roots.iter(),
            &self.record,
            &record,
        )?;
        self.roots
            .insert(self.record.attempt.id.clone(), record.record_root.clone());
        self.checkpoint.current_by_work_package = next_current;
        self.checkpoint.state_root = root;
        self.record = record;
        Ok(self)
    }

    pub fn record(&self) -> &AttemptRecordV1 {
        &self.record
    }
    /// The same accepted/fixed-diff policy as Full replay, over the exact
    /// qualified record. Callers retain their own normative error ordering.
    pub fn readiness(&self) -> Result<AttemptReadinessV1, AttemptErrorV1> {
        readiness_from_record(&self.record, self.command_read_stats()?)
    }
    pub fn record_coordinate(&self) -> &AttemptEventCoordinate {
        &self.record_coordinate
    }
    pub(crate) fn validate_record_event(&self, event: &StoredEvent) -> Result<(), AttemptErrorV1> {
        if event.sequence != self.record_coordinate.sequence
            || event.event_digest != self.record_coordinate.event_digest
            || wire::decode_event(event)?.record != self.record
        {
            return Err(current_cache_error());
        }
        Ok(())
    }

    /// A bounded exact read set, not an arbitrary historical cursor. Missing
    /// v4 qualification is unavailable, never an empty progress history.
    pub fn progress_coordinates(&self) -> Result<Vec<&AttemptEventCoordinate>, AttemptErrorV1> {
        let progress = self.progress.as_ref().ok_or_else(current_cache_error)?;
        Ok(progress.coordinates())
    }

    /// Validate exact referenced events against the checked current record's
    /// actual last receipts. This is not a replay of historical transitions.
    pub(crate) fn validate_progress_events(
        &self,
        events: &[StoredEvent],
    ) -> Result<(), AttemptErrorV1> {
        validate_progress_events(
            &self.record,
            self.progress.as_ref().ok_or_else(current_cache_error)?,
            events,
        )
    }
    pub fn state_root(&self) -> &Sha256Digest {
        &self.checkpoint.state_root
    }
    pub fn project_id(&self) -> &ProjectId {
        &self.checkpoint.project_id
    }
    pub fn source(&self) -> &AttemptSourceCut {
        &self.checkpoint.source
    }

    /// Consume a checked contiguous Store suffix. Unsupported owner transitions
    /// return None, requiring the caller's one common full fallback; no partial
    /// owner escapes. Existing-record actions reuse the full-replay reducer;
    /// Start and actions on other records still require complete owner facts.
    pub fn advance(mut self, event: &StoredEvent) -> Result<Option<Self>, AttemptErrorV1> {
        if self.source().sequence.checked_add(1) != Some(event.sequence)
            || self.source().event_digest != event.previous_digest
        {
            return Err(current_cache_error());
        }
        if event.action.as_str().starts_with("keelume.attempt.") {
            let decoded = wire::decode_event(event)?;
            if decoded.expected_state_root != self.checkpoint.state_root {
                return Err(current_cache_error());
            }
            if decoded.action == wire::AttemptEventAction::Start
                || decoded.record.attempt.id != self.record.attempt.id
            {
                return Ok(None);
            }
            let expected = match decoded.action {
                wire::AttemptEventAction::Recover => reducer::recovery_record(
                    self.record.clone(),
                    decoded.recovery.as_ref().expect("presence validated"),
                    decoded.lifecycle.as_ref(),
                ),
                wire::AttemptEventAction::Checkpoint => reducer::checkpoint_record(
                    &self.record,
                    decoded.checkpoint.as_ref().expect("presence validated"),
                ),
                wire::AttemptEventAction::Submit => reducer::submit_record(
                    self.record.clone(),
                    decoded.fixed_diff.clone().expect("presence validated"),
                ),
                wire::AttemptEventAction::Review => reducer::review_record(
                    self.record.clone(),
                    decoded.review.clone().expect("presence validated"),
                ),
                wire::AttemptEventAction::Resume | wire::AttemptEventAction::Abort => {
                    reducer::lifecycle_record(
                        self.record.clone(),
                        decoded.lifecycle.clone().expect("presence validated"),
                    )
                }
                wire::AttemptEventAction::Start => unreachable!("unsupported above"),
            }?;
            if expected != decoded.record
                || self
                    .checkpoint
                    .current_by_work_package
                    .get(&self.record.attempt.work_package_spec.work_package_id)
                    != Some(&self.record.attempt.id)
            {
                return Err(current_cache_error());
            }
            if let Some(progress) = &mut self.progress {
                progress.observe(event, &decoded);
            }
            self = self.replace_prepared_record(decoded.record)?;
            if self.checkpoint.state_root != decoded.resulting_state_root {
                return Err(current_cache_error());
            }
            self.checkpoint.last_mutation = Some(AttemptEventCoordinate {
                attempt_id: self.record.attempt.id.clone(),
                sequence: event.sequence,
                event_digest: event.event_digest.clone(),
            });
            self.record_coordinate = self.checkpoint.last_mutation.clone().expect("just set");
        }
        self.checkpoint.source = AttemptSourceCut {
            sequence: event.sequence,
            event_digest: Some(event.event_digest.clone()),
        };
        Ok(Some(self))
    }
}

fn current_cache_error() -> AttemptErrorV1 {
    AttemptErrorV1::upstream("attempt_current_cache")
}

/// Restore the complete nonterminal inventory and an optional exact origin
/// from complete summaries and canonical tip events, without historical progress.
pub struct AttemptCurrentInventoryRestore {
    core: AttemptSummaryRestore,
    required: BTreeMap<AttemptId, AttemptEventCoordinate>,
}

/// Complete nonterminal inventory plus the explicitly requested origin, at
/// one cut. It is not a partial AttemptState or a historical progress proof.
pub struct AttemptCurrentInventory {
    basis: AttemptRawReadBasis,
    selected: BTreeMap<WorkPackageId, AttemptEventCoordinate>,
    events: Vec<StoredEvent>,
    records: BTreeMap<AttemptId, AttemptRecordV1>,
}
impl AttemptCurrentInventory {
    pub(super) fn latest_start_record(
        &self,
        work_package: &WorkPackageId,
    ) -> Result<Option<&AttemptRecordV1>, AttemptErrorV1> {
        self.selected
            .get(work_package)
            .map(|coordinate| {
                self.records
                    .get(&coordinate.attempt_id)
                    .ok_or_else(|| AttemptErrorV1::upstream("attempt_continuation_full_required"))
            })
            .transpose()
    }
    pub(super) fn start_stats(&self) -> AttemptStatsV1 {
        self.basis.stats.clone()
    }
    pub(super) fn contains_attempt(&self, id: &AttemptId) -> bool {
        self.basis.roots.contains_key(id)
    }
    pub(super) fn start_source(&self) -> AttemptEventSource {
        AttemptEventSource {
            full_prefix: None,
            head: self
                .source()
                .event_digest
                .clone()
                .map(|digest| (self.source().sequence, digest)),
            accepted_error: None,
            progress: Some(Default::default()),
        }
    }
    pub(super) fn prepare_start_summary(
        &self,
        bodies: &wire::EventBodies<'_>,
    ) -> Result<(BTreeMap<WorkPackageId, AttemptId>, Sha256Digest), AttemptErrorV1> {
        reducer::start_summary(
            self.project_id(),
            &self.basis.checkpoint.current_by_work_package,
            self.basis.roots.iter(),
            bodies.record,
            bodies.start_quote.ok_or_else(current_cache_error)?,
            bodies
                .capsule_authorization
                .ok_or_else(current_cache_error)?,
            bodies.confirmation.ok_or_else(current_cache_error)?,
            &bodies.record.baseline_inventory,
            if bodies
                .record
                .workset_policy
                .as_ref()
                .is_some_and(|policy| policy.canonical_projection.is_some())
            {
                self.latest_start_record(&bodies.record.attempt.work_package_spec.work_package_id)?
            } else {
                None
            },
        )
    }
    pub fn publication_basis(&self) -> &AttemptRawReadBasis {
        &self.basis
    }
    /// Complete nonterminal set, even when an extra terminal origin was requested.
    pub fn nonterminal_records(&self) -> impl Iterator<Item = &AttemptRecordV1> {
        self.records.values().filter(|record| {
            self.basis
                .checkpoint
                .current_by_work_package
                .get(&record.attempt.work_package_spec.work_package_id)
                == Some(&record.attempt.id)
        })
    }
    pub fn current_record(&self, id: &AttemptId) -> Option<&AttemptRecordV1> {
        self.nonterminal_records()
            .find(|record| &record.attempt.id == id)
    }
    pub fn project_id(&self) -> &ProjectId {
        self.basis.project_id()
    }
    pub fn source(&self) -> &AttemptSourceCut {
        self.basis.source()
    }
    pub fn state_root(&self) -> &Sha256Digest {
        self.basis.state_root()
    }
    pub fn into_publication_basis(self) -> AttemptRawReadBasis {
        self.basis
    }
    pub(crate) fn events(&self) -> &[StoredEvent] {
        &self.events
    }
    pub fn advance_unrelated(mut self, event: &StoredEvent) -> Result<Self, AttemptErrorV1> {
        if event.action.as_str().starts_with("keelume.attempt.") {
            return Err(current_cache_error());
        }
        self.basis = self.basis.advance(event)?.ok_or_else(current_cache_error)?;
        Ok(self)
    }
}
impl AttemptCurrentInventoryRestore {
    pub fn prepare<'a>(
        project: &ProjectId,
        source: &AttemptSourceCut,
        checkpoint: &CanonicalPayload,
        summaries: impl IntoIterator<Item = AttemptSummaryInput<'a>>,
        origin: Option<&AttemptId>,
    ) -> Result<Self, AttemptErrorV1> {
        let (core, requested) =
            AttemptSummaryRestore::prepare(project, source, checkpoint, summaries, origin)?;
        if core.facts.schema_version < 3 || core.accepted.is_none() {
            return Err(current_cache_error());
        }
        let mut required = BTreeMap::new();
        for (work_package, id) in &core.facts.current_by_work_package {
            let coordinate = core
                .selected
                .get(work_package)
                .filter(|coordinate| &coordinate.attempt_id == id)
                .ok_or_else(current_cache_error)?;
            required.insert(id.clone(), coordinate.clone());
        }
        if let Some(coordinate) = requested {
            required.insert(coordinate.attempt_id.clone(), coordinate);
        }
        Ok(Self { core, required })
    }
    pub fn anchor(&self) -> Option<&AttemptEventCoordinate> {
        self.core.facts.last_mutation.as_ref()
    }
    pub fn required_events(&self) -> impl Iterator<Item = &AttemptEventCoordinate> {
        self.required.values()
    }
    pub fn finish(
        self,
        anchor: Option<&StoredEvent>,
        events: Vec<StoredEvent>,
    ) -> Result<AttemptCurrentInventory, AttemptErrorV1> {
        match (self.anchor(), anchor) {
            (Some(_), Some(event)) => {
                self.core.validate_anchor(event)?;
            }
            (None, None) => {}
            _ => return Err(current_cache_error()),
        }
        if events.len() != self.required.len() {
            return Err(current_cache_error());
        }
        let records = self
            .required
            .values()
            .zip(&events)
            .map(|(coordinate, event)| {
                self.core
                    .decode_at(event, coordinate)
                    .map(|decoded| (coordinate.attempt_id.clone(), decoded.record))
            })
            .collect::<Result<_, _>>()?;
        Ok(AttemptCurrentInventory {
            selected: self.core.selected.clone(),
            basis: AttemptRawReadRestore {
                core: self.core,
                work_package: None,
            }
            .finish(anchor, None)?,
            events,
            records,
        })
    }
}

/// Raw WorkPackage-current and exact Attempt-readiness lookup from a complete v3/v4
/// producer. This plan cannot be used as a full owner or command authority.
pub struct AttemptRawReadRestore {
    core: AttemptSummaryRestore,
    work_package: Option<WorkPackageId>,
}

impl AttemptRawReadRestore {
    pub fn prepare<'a>(
        project: &ProjectId,
        source: &AttemptSourceCut,
        checkpoint: &CanonicalPayload,
        summaries: impl IntoIterator<Item = AttemptSummaryInput<'a>>,
        work_package: Option<&WorkPackageId>,
    ) -> Result<Self, AttemptErrorV1> {
        let (core, _) =
            AttemptSummaryRestore::prepare(project, source, checkpoint, summaries, None)?;
        if core.facts.schema_version < 3 || core.accepted.is_none() {
            return Err(current_cache_error());
        }
        Ok(Self {
            core,
            work_package: work_package.cloned(),
        })
    }
    pub fn anchor(&self) -> Option<&AttemptEventCoordinate> {
        self.core.facts.last_mutation.as_ref()
    }
    pub fn requested(&self) -> Option<&AttemptEventCoordinate> {
        self.work_package
            .as_ref()
            .and_then(|work_package| self.core.selected.get(work_package))
    }
    pub fn finish(
        self,
        anchor: Option<&StoredEvent>,
        requested: Option<&StoredEvent>,
    ) -> Result<AttemptRawReadBasis, AttemptErrorV1> {
        let anchor_record = match (self.anchor(), anchor) {
            (Some(_), Some(event)) => Some(self.core.validate_anchor(event)?),
            (None, None) => None,
            _ => return Err(current_cache_error()),
        };
        let record = match (self.requested(), requested) {
            (Some(coordinate), Some(event)) => {
                let decoded = if Some(coordinate) == self.anchor() {
                    if Some(event) != anchor {
                        return Err(current_cache_error());
                    }
                    anchor_record.expect("checked anchor")
                } else {
                    self.core.decode_at(event, coordinate)?
                };
                let record = decoded.record;
                let work_package = &record.attempt.work_package_spec.work_package_id;
                if Some(work_package) != self.work_package.as_ref()
                    || (reducer::reserves_work_package(record.attempt.state)
                        != (self.core.facts.current_by_work_package.get(work_package)
                            == Some(&record.attempt.id)))
                {
                    return Err(current_cache_error());
                }
                Some(record)
            }
            (None, None) => None,
            _ => return Err(current_cache_error()),
        };
        let stats = AttemptStatsV1 {
            // Summary rows are visited, not full historical records replayed.
            records_visited: (self.core.roots.len() as u64)
                .checked_add(u64::from(anchor.is_some()))
                .and_then(|count| {
                    count.checked_add(u64::from(requested.is_some() && requested != anchor))
                })
                .ok_or_else(current_cache_error)?,
            ..AttemptStatsV1::default()
        };
        Ok(AttemptRawReadBasis {
            record_coordinate: self.requested().cloned(),
            requested_work_package: self.work_package,
            progress: record
                .as_ref()
                .and_then(|record| self.core.progress.get(&record.attempt.id).cloned()),
            checkpoint: self.core.facts.into_current_checkpoint(),
            roots: self.core.roots,
            record,
            accepted: self.core.accepted.expect("qualified complete producer"),
            stats,
        })
    }
}

/// Read-only completion with absence distinguished from unavailable cache.
pub(crate) struct AttemptQueryFacts<'a> {
    pub project: &'a ProjectId,
    pub source: &'a AttemptSourceCut,
    pub record: Option<&'a AttemptRecordV1>,
    pub accepted: &'a [AttemptAcceptedFact],
}

/// Read-only completion with absence distinguished from unavailable cache.
pub struct AttemptRawReadBasis {
    checkpoint: AttemptCurrentCheckpoint,
    roots: BTreeMap<AttemptId, Sha256Digest>,
    requested_work_package: Option<WorkPackageId>,
    record: Option<AttemptRecordV1>,
    record_coordinate: Option<AttemptEventCoordinate>,
    accepted: Vec<AttemptAcceptedFact>,
    stats: AttemptStatsV1,
    progress: Option<AttemptProgressCoordinates>,
}

impl AttemptRawReadBasis {
    pub(crate) fn query_work_package(
        &self,
        work_package: &WorkPackageId,
    ) -> Result<AttemptQueryFacts<'_>, AttemptErrorV1> {
        self.current_for(work_package)?;
        Ok(AttemptQueryFacts {
            project: self.project_id(),
            source: self.source(),
            record: self.record.as_ref(),
            accepted: &self.accepted,
        })
    }
    /// Complete inventory, including terminal attempts. Historical reads must
    /// not start with only today's nonterminal set.
    pub fn attempt_ids(&self) -> impl Iterator<Item = &AttemptId> {
        self.roots.keys()
    }

    /// Restore original tips selected by Store's same-generation subject index.
    /// None means verified absence before the boundary, not a missing cache row.
    /// The original final owner event independently anchors the recomputed root.
    pub fn historical_before(
        &self,
        boundary: &StoredEvent,
        tips: BTreeMap<AttemptId, Option<StoredEvent>>,
    ) -> Result<AttemptHistoricalInventory, AttemptErrorV1> {
        if boundary.sequence == 0
            || boundary.sequence > self.source().sequence
            || (boundary.sequence == self.source().sequence
                && Some(&boundary.event_digest) != self.source().event_digest.as_ref())
            || !tips.keys().eq(self.roots.keys())
        {
            return Err(current_cache_error());
        }
        let mut records = BTreeMap::new();
        let mut events = BTreeMap::new();
        let mut current = BTreeMap::new();
        let mut roots = BTreeMap::new();
        let mut anchor = None;
        let mut accepted = BTreeMap::new();
        for (id, event) in tips {
            let Some(event) = event else { continue };
            if event.sequence == 0 || event.sequence >= boundary.sequence {
                return Err(current_cache_error());
            }
            let decoded = wire::decode_event(&event)?;
            let record = decoded.record;
            if record.attempt.id != id || &record.attempt.project_id != self.project_id() {
                return Err(current_cache_error());
            }
            if reducer::reserves_work_package(record.attempt.state)
                && current
                    .insert(
                        record.attempt.work_package_spec.work_package_id.clone(),
                        id.clone(),
                    )
                    .is_some()
            {
                return Err(current_cache_error());
            }
            if record.attempt.state == AttemptState::Accepted {
                let fact = self
                    .accepted
                    .iter()
                    .find(|fact| fact.readiness.attempt_id == id)
                    .filter(|fact| {
                        fact.sequence == event.sequence
                            && fact.readiness.accepted_record_root == record.record_root
                    })
                    .ok_or_else(current_cache_error)?;
                accepted.insert(id.clone(), fact.readiness.clone());
            }
            if anchor
                .as_ref()
                .is_none_or(|(sequence, _)| *sequence < event.sequence)
            {
                anchor = Some((event.sequence, decoded.resulting_state_root));
            }
            roots.insert(id.clone(), record.record_root.clone());
            records.insert(id.clone(), record);
            events.insert(id, event);
        }
        let root = roots::state_root_from_summaries(self.project_id(), &current, roots.iter())?;
        if anchor
            .as_ref()
            .is_some_and(|(_, expected)| expected != &root)
        {
            return Err(current_cache_error());
        }
        Ok(AttemptHistoricalInventory {
            project: self.project_id().clone(),
            source: AttemptSourceCut {
                sequence: boundary.sequence - 1,
                event_digest: boundary.previous_digest.clone(),
            },
            root,
            records,
            events,
            accepted,
        })
    }

    pub fn project_id(&self) -> &ProjectId {
        &self.checkpoint.project_id
    }
    pub fn accepted(&self) -> &[AttemptAcceptedFact] {
        &self.accepted
    }

    /// Current-only projection from this already checked source basis.
    pub fn current_checkpoint(&self) -> Result<CanonicalPayload, AttemptErrorV1> {
        encode_current_checkpoint(&self.checkpoint)
    }

    pub fn state_root(&self) -> &Sha256Digest {
        &self.checkpoint.state_root
    }
    pub fn source(&self) -> &AttemptSourceCut {
        &self.checkpoint.source
    }
    /// Absence is proven only for the WorkPackage demanded during restoration. A
    /// basis acquired for accepted facts alone cannot answer WorkPackage-current.
    pub fn current_for(
        &self,
        work_package: &WorkPackageId,
    ) -> Result<AttemptCurrentRefV1<'_>, AttemptErrorV1> {
        if self.requested_work_package.as_ref() != Some(work_package) {
            return Err(current_cache_error());
        }
        self.current_ref()
    }
    pub fn current_ref(&self) -> Result<AttemptCurrentRefV1<'_>, AttemptErrorV1> {
        let mut stats = self.stats.clone();
        stats.finish()?;
        Ok(AttemptCurrentRefV1 {
            record: self.record.as_ref(),
            stats,
        })
    }
    pub fn readiness(&self, id: &AttemptId) -> Result<AttemptReadinessV1, AttemptErrorV1> {
        let mut stats = self.stats.clone();
        for fact in &self.accepted {
            stats.records_visited = checked_inc(stats.records_visited)?;
            if fact.readiness.attempt_id == *id {
                let mut readiness = fact.readiness.clone();
                stats.finish()?;
                readiness.stats = stats;
                return Ok(readiness);
            }
        }
        Err(illegal(id))
    }
    pub fn advance(mut self, event: &StoredEvent) -> Result<Option<Self>, AttemptErrorV1> {
        if self.source().sequence.checked_add(1) != Some(event.sequence)
            || self.source().event_digest != event.previous_digest
        {
            return Err(current_cache_error());
        }
        if !event.action.as_str().starts_with("keelume.attempt.") {
            self.checkpoint.source = AttemptSourceCut {
                sequence: event.sequence,
                event_digest: Some(event.event_digest.clone()),
            };
            return Ok(Some(self));
        }
        let Some(record) = self.record else {
            return Ok(None);
        };
        let accepted = AttemptAcceptedCurrentBasis {
            project_id: self.checkpoint.project_id.clone(),
            state_root: self.checkpoint.state_root.clone(),
            source: self.checkpoint.source.clone(),
            accepted: self.accepted,
        };
        let current = AttemptCurrentBasis {
            checkpoint: self.checkpoint,
            roots: self.roots,
            record,
            record_coordinate: self.record_coordinate.ok_or_else(current_cache_error)?,
            progress: self.progress,
        };
        let Some((accepted, current)) = accepted.advance_with_current(current, event)? else {
            return Ok(None);
        };
        self.checkpoint = current.checkpoint;
        self.roots = current.roots;
        self.record = Some(current.record);
        self.record_coordinate = Some(current.record_coordinate);
        self.progress = current.progress;
        self.accepted = accepted.accepted;
        self.stats.replayed_events = checked_inc(self.stats.replayed_events)?;
        Ok(Some(self))
    }
}

/// Original-cut record inventory; no current checkpoint, lease or mutable state.
pub struct AttemptHistoricalInventory {
    project: ProjectId,
    source: AttemptSourceCut,
    root: Sha256Digest,
    records: BTreeMap<AttemptId, AttemptRecordV1>,
    events: BTreeMap<AttemptId, StoredEvent>,
    accepted: BTreeMap<AttemptId, AttemptReadinessV1>,
}
impl AttemptHistoricalInventory {
    pub fn tip_sequence(&self, id: &AttemptId) -> Result<u64, AttemptErrorV1> {
        self.events
            .get(id)
            .map(|event| event.sequence)
            .ok_or_else(current_cache_error)
    }
    /// Page acquisition can stop when all original last-receipt kinds are
    /// present. Returns at most five retained events and completeness, using
    /// Current's exact receipt checks. Feed older pages plus these retained
    /// events until complete; never accumulate all intermediate history bodies.
    pub fn progress_events(
        &self,
        id: &AttemptId,
        events: &[StoredEvent],
    ) -> Result<(Vec<StoredEvent>, bool), AttemptErrorV1> {
        let record = self.records.get(id).ok_or_else(current_cache_error)?;
        let tip = self.events.get(id).ok_or_else(current_cache_error)?;
        let mut progress = AttemptProgressCoordinates::default();
        let mut previous = 0;
        for event in events {
            if event.sequence <= previous || event.sequence > tip.sequence {
                return Err(current_cache_error());
            }
            previous = event.sequence;
            if !event.action.as_str().starts_with("keelume.attempt.") {
                continue;
            }
            let decoded = wire::decode_event(event)?;
            if &decoded.record.attempt.id != id || decoded.record.attempt.project_id != self.project
            {
                return Err(current_cache_error());
            }
            progress.observe(event, &decoded);
        }
        let complete = progress.matches_record(record);
        let selected = progress
            .coordinates()
            .into_iter()
            .map(|coordinate| {
                events
                    .binary_search_by_key(&coordinate.sequence, |event| event.sequence)
                    .map(|index| events[index].clone())
                    .map_err(|_| current_cache_error())
            })
            .collect::<Result<Vec<_>, _>>()?;
        validate_progress_events(record, &progress, &selected)?;
        Ok((selected, complete))
    }
    pub(crate) fn project_id(&self) -> &ProjectId {
        &self.project
    }
    pub(crate) fn source(&self) -> &AttemptSourceCut {
        &self.source
    }
    pub(crate) fn state_root(&self) -> &Sha256Digest {
        &self.root
    }
    pub(crate) fn events(&self) -> impl Iterator<Item = &StoredEvent> {
        self.events.values()
    }
    pub(crate) fn accepted(&self) -> &BTreeMap<AttemptId, AttemptReadinessV1> {
        &self.accepted
    }
}

fn validate_progress_events(
    record: &AttemptRecordV1,
    progress: &AttemptProgressCoordinates,
    events: &[StoredEvent],
) -> Result<(), AttemptErrorV1> {
    let coordinates = progress.coordinates();
    if coordinates.len() != events.len() {
        return Err(current_cache_error());
    }
    for (coordinate, event) in coordinates.into_iter().zip(events) {
        if event.sequence != coordinate.sequence || event.event_digest != coordinate.event_digest {
            return Err(current_cache_error());
        }
        let decoded = wire::decode_event(event)?;
        if decoded.record.attempt.id != record.attempt.id
            || decoded.record.attempt.project_id != record.attempt.project_id
            || decoded.record.attempt.plan != record.attempt.plan
            || decoded.record.attempt.work_package_spec != record.attempt.work_package_spec
            || decoded.record.implementer != record.implementer
        {
            return Err(current_cache_error());
        }
        if progress.last_submit.as_ref() == Some(coordinate)
            && (decoded.action != wire::AttemptEventAction::Submit
                || decoded.fixed_diff.as_ref().map(|fixed| &fixed.root)
                    != record.historical_fixed_diff_roots.last()
                || decoded.record.historical_fixed_diff_roots.len()
                    != record.historical_fixed_diff_roots.len())
        {
            return Err(current_cache_error());
        }
        for (expected_coordinate, receipt) in [
            (progress.last_review.as_ref(), record.review_receipts.last()),
            (
                progress.last_changes_requested.as_ref(),
                record
                    .review_receipts
                    .iter()
                    .rev()
                    .find(|review| review.verdict == ReviewVerdict::ChangesRequested),
            ),
        ] {
            if expected_coordinate == Some(coordinate)
                && (decoded.action != wire::AttemptEventAction::Review
                    || decoded.review.as_ref() != receipt)
            {
                return Err(current_cache_error());
            }
        }
        for (expected_coordinate, action, event_action) in [
            (
                progress.last_resume.as_ref(),
                super::AttemptLifecycleActionV1::Resume,
                wire::AttemptEventAction::Resume,
            ),
            (
                progress.last_abort.as_ref(),
                super::AttemptLifecycleActionV1::Abort,
                wire::AttemptEventAction::Abort,
            ),
        ] {
            if expected_coordinate == Some(coordinate) {
                let expected = record
                    .lifecycle_receipts
                    .iter()
                    .enumerate()
                    .rev()
                    .find(|(_, receipt)| receipt.action == action);
                let matching_action = decoded.action == event_action
                    || (action == super::AttemptLifecycleActionV1::Abort
                        && decoded.action == wire::AttemptEventAction::Recover
                        && decoded.lifecycle.is_some());
                if !matching_action
                    || decoded.lifecycle.as_ref() != expected.map(|(_, receipt)| receipt)
                    || Some(decoded.record.lifecycle_receipts.len())
                        != expected.map(|(index, _)| index + 1)
                {
                    return Err(current_cache_error());
                }
            }
        }
    }
    Ok(())
}

pub struct AttemptSnapshot {
    pub(crate) state: AttemptStateV1,
    accepted_facts: AttemptAcceptedSnapshot,
    record_sequences: BTreeMap<AttemptId, u64>,
    source: AttemptSourceCut,
    last_mutation: Option<AttemptEventCoordinate>,
    progress: BTreeMap<AttemptId, AttemptProgressCoordinates>,
}

/// Complete accepted timeline from a successful snapshot projection. This is
/// not a partial AttemptState: it has no record lookup or mutation authority.
/// Construction remains behind replay's deferred-readiness completion gate.
pub struct AttemptAcceptedSnapshot {
    project_id: ProjectId,
    state_root: Sha256Digest,
    accepted: Vec<AttemptAcceptedFact>,
    event_source_fingerprint: [u8; 32],
}
impl AttemptAcceptedSnapshot {
    pub fn project_id(&self) -> &ProjectId {
        &self.project_id
    }
    pub fn state_root(&self) -> &Sha256Digest {
        &self.state_root
    }
    pub fn accepted(&self) -> &[AttemptAcceptedFact] {
        &self.accepted
    }
    /// Same typed source, not filesystem freshness or a fresh historical audit.
    pub fn validate_event_source(&self, events: &[StoredEvent]) -> Result<(), AttemptErrorV1> {
        if self.event_source_fingerprint != event_source_fingerprint(events) {
            return Err(AttemptErrorV1::upstream("attempt_snapshot_event_source"));
        }
        Ok(())
    }
}

impl AttemptSnapshot {
    pub fn state(&self) -> &AttemptStateV1 {
        &self.state
    }
    pub fn accepted(&self) -> &[AttemptAcceptedFact] {
        self.accepted_facts.accepted()
    }
    pub fn accepted_facts(&self) -> &AttemptAcceptedSnapshot {
        &self.accepted_facts
    }
    /// Transfer the complete timeline, dropping all record/receipt history.
    /// No second replay, record scan or cloned accepted vector is required.
    pub fn into_accepted_facts(self) -> AttemptAcceptedSnapshot {
        self.accepted_facts
    }
    /// Complete AttemptId-ordered rows for explicit cache rebuild, not an
    /// active checkpoint payload or a deserialization/restore constructor.
    pub fn root_summaries(&self) -> impl Iterator<Item = AttemptRootSummaryRef<'_>> {
        root_summaries(&self.state, &self.record_sequences)
    }
    pub fn complete_summaries(&self) -> impl Iterator<Item = AttemptCompleteSummaryRef<'_>> {
        self.root_summaries().map(|root| {
            // Accepted is terminal and IDs are never reused. Its last actual
            // owner mutation is precisely its unique acceptance event.
            let accepted = self
                .accepted()
                .binary_search_by_key(&root.event_sequence(), |fact| fact.sequence)
                .ok()
                .map(|index| &self.accepted()[index].readiness);
            let work_package_id = &self.state.records[root.attempt_id()]
                .attempt
                .work_package_spec
                .work_package_id;
            let state = self.state.records[root.attempt_id()].attempt.state;
            AttemptCompleteSummaryRef {
                progress: Some(
                    self.progress
                        .get(root.attempt_id())
                        .expect("complete replay observed every record"),
                ),
                root,
                work_package_id,
                state,
                accepted,
            }
        })
    }
    pub fn current_checkpoint(&self) -> Result<CanonicalPayload, AttemptErrorV1> {
        encode_current_checkpoint(&AttemptCurrentCheckpoint {
            schema_version: 4,
            producer: "keelume-attempt-current-v4".to_owned(),
            project_id: self.state.project_id.clone(),
            source: self.source.clone(),
            current_by_work_package: self.state.current_by_work_package.clone(),
            last_mutation: self.last_mutation.clone(),
            state_root: self.state.state_root.clone(),
        })
    }
    pub fn current_ref(
        &self,
        work_package_id: &WorkPackageId,
    ) -> Result<AttemptCurrentRefV1<'_>, AttemptErrorV1> {
        current_ref(&self.state, work_package_id)
    }
    pub fn current(
        &self,
        work_package_id: &WorkPackageId,
    ) -> Result<AttemptCurrentV1, AttemptErrorV1> {
        current(&self.state, work_package_id)
    }
    /// Final-record projections are distinct from the historical accepted
    /// timeline. Eligibility must bind readiness to the requested final record.
    pub fn history(
        &self,
        work_package_id: &WorkPackageId,
    ) -> Result<AttemptHistoryV1, AttemptErrorV1> {
        history(&self.state, work_package_id)
    }
    pub fn readiness(&self, attempt_id: &AttemptId) -> Result<AttemptReadinessV1, AttemptErrorV1> {
        readiness(&self.state, attempt_id)
    }
    /// Same typed source only; this private fingerprint is neither a canonical
    /// root nor proof of Store bytes, freshness or mutation authority.
    pub fn validate_event_source(&self, events: &[StoredEvent]) -> Result<(), AttemptErrorV1> {
        self.accepted_facts.validate_event_source(events)
    }
}

/// Holds the complete checked state and borrows its exact source events. Query
/// methods cannot splice a state with unrelated history, and do not clone history.
#[derive(Clone)]
pub struct AttemptReplayV1<'a> {
    pub(super) state: AttemptStateV1,
    pub(super) events: &'a [StoredEvent],
    accepted: Vec<AttemptAcceptedFact>,
    pub(super) accepted_error: Option<AttemptErrorV1>,
    record_sequences: BTreeMap<AttemptId, u64>,
    last_mutation: Option<AttemptEventCoordinate>,
    pub(super) progress: BTreeMap<AttemptId, AttemptProgressCoordinates>,
}
impl<'a> AttemptReplayV1<'a> {
    /// Availability may be repaired only for this operation's still-active
    /// binding tip. Binding sequence is not a global event sequence.
    pub fn recovery_is_current_tip(
        &self,
        receipt: &super::AttemptCommandReceiptV1,
    ) -> Result<bool, AttemptErrorV1> {
        let event = self
            .events
            .iter()
            .find(|event| event.operation_id == receipt.event_receipt().operation_id)
            .ok_or_else(|| AttemptErrorV1::upstream("recovery_operation_missing"))?;
        if event.action.as_str() != wire::RECOVER_ACTION
            || keelume_model::event::EventReceipt::from(event) != *receipt.event_receipt()
        {
            return Err(AttemptErrorV1::upstream("recovery_receipt_mismatch"));
        }
        let decoded = wire::decode_event(event)?;
        if decoded.record.record_root() != receipt.attempt_record_root() {
            return Err(AttemptErrorV1::upstream("recovery_receipt_record_mismatch"));
        }
        let original = &decoded.record;
        let current = self
            .state
            .record(&original.attempt().id)
            .ok_or_else(|| AttemptErrorV1::upstream("recovery_record_missing"))?;
        Ok(original.effective_binding().is_some()
            && current.effective_binding() == original.effective_binding()
            && self
                .state
                .current_attempt_id(&current.attempt().work_package_spec.work_package_id)
                == Some(&current.attempt().id))
    }

    /// Closed owner action classification, without exposing wire decoding.
    pub fn owns_action(action: &str) -> bool {
        wire::is_attempt_action(action)
    }

    /// Header classification for projections of an already checked source.
    /// This is not proof that a raw payload or its transition is valid.
    pub(crate) fn supports_payload_schema(action: &str, version: u64) -> bool {
        wire::supports_payload_schema(action, version)
    }

    pub fn replay(
        project_id: ProjectId,
        events: &'a [StoredEvent],
    ) -> Result<Self, AttemptErrorV1> {
        let mut state = reducer::empty_state(project_id)?;
        let mut accepted = Vec::new();
        let mut accepted_error = None;
        let mut record_sequences = BTreeMap::new();
        let mut last_mutation = None;
        let mut progress = BTreeMap::<AttemptId, AttemptProgressCoordinates>::new();
        for event in events {
            state.stats.replayed_events = checked_inc(state.stats.replayed_events)?;
            if !event.action.as_str().starts_with("keelume.attempt.") {
                continue;
            }
            state.stats.records_visited = checked_inc(state.stats.records_visited)?;
            let decoded = wire::decode_event(event)?;
            if decoded.expected_state_root != state.state_root {
                return Err(reducer::corrupt(&decoded.record.attempt.id));
            }
            match decoded.action {
                wire::AttemptEventAction::Recover => reducer::apply_recovery(
                    &mut state,
                    decoded.recovery.as_ref().expect("presence validated"),
                    decoded.lifecycle.as_ref(),
                    &decoded.record,
                )?,
                wire::AttemptEventAction::Start => reducer::apply_start(
                    &mut state,
                    decoded.record.clone(),
                    decoded.start_quote.as_ref().expect("presence validated"),
                    decoded
                        .capsule_authorization
                        .as_ref()
                        .expect("presence validated"),
                    decoded.confirmation.as_ref().expect("presence validated"),
                    &decoded.record.baseline_inventory,
                )?,
                wire::AttemptEventAction::Checkpoint => reducer::apply_checkpoint(
                    &mut state,
                    decoded.checkpoint.clone().expect("presence validated"),
                    &decoded.record,
                )?,
                wire::AttemptEventAction::Submit => reducer::apply_submit(
                    &mut state,
                    decoded.fixed_diff.clone().expect("presence validated"),
                    &decoded.record,
                )?,
                wire::AttemptEventAction::Review => reducer::apply_review(
                    &mut state,
                    decoded.review.clone().expect("presence validated"),
                    &decoded.record,
                )?,
                wire::AttemptEventAction::Resume | wire::AttemptEventAction::Abort => {
                    reducer::apply_lifecycle(
                        &mut state,
                        decoded.lifecycle.clone().expect("presence validated"),
                        &decoded.record,
                    )?
                }
            }
            if decoded.resulting_state_root != state.state_root {
                return Err(reducer::corrupt(&decoded.record.attempt.id));
            }
            progress
                .entry(decoded.record.attempt.id.clone())
                .or_default()
                .observe(event, &decoded);
            record_sequences.insert(decoded.record.attempt.id.clone(), event.sequence);
            last_mutation = Some(AttemptEventCoordinate {
                attempt_id: decoded.record.attempt.id.clone(),
                sequence: event.sequence,
                event_digest: event.event_digest.clone(),
            });
            // Snapshot readiness used to run after the complete reducer pass.
            // Defer its first error so state/current consumers retain their
            // original behavior and a later reducer failure still wins.
            if decoded.action == wire::AttemptEventAction::Review
                && decoded.record.attempt.state == AttemptState::Accepted
                && accepted_error.is_none()
            {
                match readiness_from_record(&decoded.record, AttemptStatsV1::default()) {
                    Ok(readiness) => accepted.push(AttemptAcceptedFact {
                        sequence: event.sequence,
                        readiness,
                    }),
                    Err(error) => accepted_error = Some(error),
                }
            }
        }
        state.stats.finish()?;
        Ok(AttemptReplayV1 {
            state,
            events,
            accepted,
            accepted_error,
            record_sequences,
            last_mutation,
            progress,
        })
    }
    pub fn state(&self) -> &AttemptStateV1 {
        &self.state
    }
    pub fn root_summaries(&self) -> impl Iterator<Item = AttemptRootSummaryRef<'_>> {
        root_summaries(&self.state, &self.record_sequences)
    }
    pub fn into_state(self) -> AttemptStateV1 {
        self.state
    }
    /// Small complete-fold output for a source-bound rebuild. No historical
    /// event bodies, receipt lists or all-record root rows enter this payload.
    pub fn current_checkpoint(&self) -> Result<CanonicalPayload, AttemptErrorV1> {
        encode_current_checkpoint(&self.checked_current_checkpoint()?)
    }
    fn checked_current_checkpoint(&self) -> Result<AttemptCurrentCheckpoint, AttemptErrorV1> {
        if let Some(error) = &self.accepted_error {
            return Err(error.clone());
        }
        Ok(AttemptCurrentCheckpoint {
            schema_version: 1,
            producer: "keelume-attempt-current-v1".to_owned(),
            project_id: self.state.project_id.clone(),
            source: AttemptSourceCut {
                sequence: self.events.last().map_or(0, |event| event.sequence),
                event_digest: self.events.last().map(|event| event.event_digest.clone()),
            },
            current_by_work_package: self.state.current_by_work_package.clone(),
            last_mutation: self.last_mutation.clone(),
            state_root: self.state.state_root.clone(),
        })
    }
    pub fn current_ref(
        &self,
        work_package_id: &WorkPackageId,
    ) -> Result<AttemptCurrentRefV1<'_>, AttemptErrorV1> {
        current_ref(&self.state, work_package_id)
    }
    pub fn current(
        &self,
        work_package_id: &WorkPackageId,
    ) -> Result<AttemptCurrentV1, AttemptErrorV1> {
        current(&self.state, work_package_id)
    }

    pub fn history(
        &self,
        work_package_id: &WorkPackageId,
    ) -> Result<AttemptHistoryV1, AttemptErrorV1> {
        history(&self.state, work_package_id)
    }

    pub fn readiness(&self, attempt_id: &AttemptId) -> Result<AttemptReadinessV1, AttemptErrorV1> {
        readiness(&self.state, attempt_id)
    }

    /// Preserve the complete accepted timeline collected during replay without
    /// decoding the event source again. Deferred readiness errors surface here.
    pub fn snapshot(self) -> Result<AttemptSnapshot, AttemptErrorV1> {
        if let Some(error) = self.accepted_error {
            return Err(error);
        }
        let mut accepted = self.accepted;
        accepted.sort_by_key(|fact| fact.sequence);
        Ok(AttemptSnapshot {
            accepted_facts: AttemptAcceptedSnapshot {
                project_id: self.state.project_id.clone(),
                state_root: self.state.state_root.clone(),
                accepted,
                event_source_fingerprint: event_source_fingerprint(self.events),
            },
            state: self.state,
            record_sequences: self.record_sequences,
            source: AttemptSourceCut {
                sequence: self.events.last().map_or(0, |event| event.sequence),
                event_digest: self.events.last().map(|event| event.event_digest.clone()),
            },
            last_mutation: self.last_mutation,
            progress: self.progress,
        })
    }
}

fn encode_current_checkpoint(
    checkpoint: &AttemptCurrentCheckpoint,
) -> Result<CanonicalPayload, AttemptErrorV1> {
    let value = serde_json::to_value(checkpoint)
        .map_err(|error| AttemptErrorV1::canonicalization(error.to_string()))?;
    let bytes = canonicalize_json_value_v1(&value)
        .map_err(|error| AttemptErrorV1::canonicalization(error.to_string()))?;
    CanonicalPayload::new(bytes)
        .map_err(|error| AttemptErrorV1::canonicalization(error.to_string()))
}

fn root_summaries<'a>(
    state: &'a AttemptStateV1,
    sequences: &'a BTreeMap<AttemptId, u64>,
) -> impl Iterator<Item = AttemptRootSummaryRef<'a>> {
    state
        .records
        .iter()
        .map(|(id, record)| AttemptRootSummaryRef {
            attempt_id: id,
            // Only a successful complete fold constructs this map and the state.
            event_sequence: sequences[id],
            record_root: &record.record_root,
        })
}

fn history(
    state: &AttemptStateV1,
    work_package_id: &WorkPackageId,
) -> Result<AttemptHistoryV1, AttemptErrorV1> {
    let mut stats = state.stats.clone();
    let mut records = Vec::new();
    for record in state.records.values() {
        stats.records_visited = checked_inc(stats.records_visited)?;
        if record.attempt.work_package_spec.work_package_id == *work_package_id {
            records.push(record.clone());
        }
    }
    stats.finish()?;
    Ok(AttemptHistoryV1 { records, stats })
}

fn readiness(
    state: &AttemptStateV1,
    attempt_id: &AttemptId,
) -> Result<AttemptReadinessV1, AttemptErrorV1> {
    let mut stats = state.stats.clone();
    stats.records_visited = checked_inc(stats.records_visited)?;
    let record = state
        .records
        .get(attempt_id)
        .ok_or_else(|| illegal(attempt_id))?;
    readiness_from_record(record, stats)
}

fn current(
    state: &AttemptStateV1,
    work_package_id: &WorkPackageId,
) -> Result<AttemptCurrentV1, AttemptErrorV1> {
    let selected = current_ref(state, work_package_id)?;
    Ok(AttemptCurrentV1 {
        record: selected.record.cloned(),
        stats: selected.stats,
    })
}

fn current_ref<'a>(
    state: &'a AttemptStateV1,
    work_package_id: &WorkPackageId,
) -> Result<AttemptCurrentRefV1<'a>, AttemptErrorV1> {
    let record = if let Some(attempt_id) = state.current_by_work_package.get(work_package_id) {
        state.records.get(attempt_id)
    } else {
        state
            .last_terminal_by_work_package
            .get(work_package_id)
            .and_then(|id| state.records.get(id))
    };
    let mut stats = state.stats.clone();
    if record.is_some() {
        stats.records_visited = checked_inc(stats.records_visited)?;
    }
    stats.finish()?;
    Ok(AttemptCurrentRefV1 { record, stats })
}

/// Transient identity captured only from the complete replay's own source.
/// This is not a persistent root, a Store freshness seal or a restored owner.
pub(super) struct AttemptEventSource {
    full_prefix: Option<(usize, [u8; 32])>,
    head: Option<(u64, keelume_model::Sha256Digest)>,
    accepted_error: Option<AttemptErrorV1>,
    pub(super) progress: Option<AttemptProgressCoordinates>,
}

impl AttemptEventSource {
    pub(super) fn capture(events: &[StoredEvent], accepted_error: Option<AttemptErrorV1>) -> Self {
        Self {
            full_prefix: Some((events.len(), event_source_fingerprint(events))),
            head: events
                .last()
                .map(|event| (event.sequence, event.event_digest.clone())),
            accepted_error,
            progress: None,
        }
    }

    pub(super) fn cut(&self) -> AttemptSourceCut {
        AttemptSourceCut {
            sequence: self.head.as_ref().map_or(0, |(sequence, _)| *sequence),
            event_digest: self.head.as_ref().map(|(_, digest)| digest.clone()),
        }
    }

    pub(super) fn progress_after(
        &self,
        event: &StoredEvent,
        decoded: &wire::DecodedAttemptEvent,
    ) -> Option<AttemptProgressCoordinates> {
        self.progress.clone().map(|mut progress| {
            progress.observe(event, decoded);
            progress
        })
    }

    pub(super) fn validate_cache_successor(
        &self,
        event: &StoredEvent,
    ) -> Result<(), AttemptErrorV1> {
        // Original command semantics defer readiness errors. Cache completion
        // cannot suppress them or move their failure before the durable receipt.
        if let Some(error) = &self.accepted_error {
            return Err(error.clone());
        }
        self.validate_successor(event)
    }

    /// Receipt verification must not promote deferred accepted-readiness
    /// errors into a failure before the independent cache publication step.
    pub(super) fn validate_successor(&self, event: &StoredEvent) -> Result<(), AttemptErrorV1> {
        let cut = self.cut();
        if event.schema_version != 1
            || cut.sequence.checked_add(1) != Some(event.sequence)
            || cut.event_digest != event.previous_digest
        {
            return Err(AttemptErrorV1::upstream("attempt_cache_source_mismatch"));
        }
        Ok(())
    }

    /// Only the unchanged typed prefix plus one direct successor qualifies.
    /// Other legal histories remain the full replay caller's responsibility.
    pub(super) fn successor<'a>(&self, events: &'a [StoredEvent]) -> Option<&'a StoredEvent> {
        let (count, fingerprint) = self.full_prefix.as_ref()?;
        if count.checked_add(1) != Some(events.len()) {
            return None;
        }
        let event = events.last()?;
        let (sequence, previous) = match &self.head {
            Some((sequence, digest)) => (sequence.checked_add(1)?, Some(digest)),
            None => (1, None),
        };
        if event.schema_version != 1
            || event.sequence != sequence
            || event.previous_digest.as_ref() != previous
            || event_source_fingerprint(&events[..*count]) != *fingerprint
        {
            return None;
        }
        Some(event)
    }
}

fn event_source_fingerprint(events: &[StoredEvent]) -> [u8; 32] {
    let mut fingerprint = Sha256::new();
    fingerprint.update(b"keelume-attempt-transient-typed-source-v1");
    for event in events {
        // StoredEvent consists solely of serializable typed data. Hash every
        // field, not the caller-supplied digest header alone. Length framing
        // preserves event boundaries without retaining an event-array copy.
        let bytes = serde_json::to_vec(event).expect("StoredEvent serialization");
        fingerprint.update((bytes.len() as u64).to_le_bytes());
        fingerprint.update(bytes);
    }
    fingerprint.finalize().into()
}
pub(super) fn readiness_from_record(
    record: &AttemptRecordV1,
    stats: AttemptStatsV1,
) -> Result<AttemptReadinessV1, AttemptErrorV1> {
    let fixed = record
        .fixed_diff
        .as_ref()
        .ok_or_else(|| illegal(&record.attempt.id))?;
    let review = record
        .review_receipts
        .last()
        .ok_or_else(|| illegal(&record.attempt.id))?;
    if record.attempt.state != AttemptState::Accepted
        || review.verdict != ReviewVerdict::Pass
        || record.fixed_diff_root.as_ref() != Some(&review.fixed_diff_root)
    {
        return Err(illegal(&record.attempt.id));
    }
    let mut readiness = AttemptReadinessV1 {
        attempt_id: record.attempt.id.clone(),
        project_id: record.attempt.project_id.clone(),
        plan_ref: record.attempt.plan.clone(),
        work_package_spec_ref: record.attempt.work_package_spec.clone(),
        work_package_spec_readiness_root: record.work_package_spec_readiness_root.clone(),
        workspace_receipt_root: record.workspace_receipt_root.clone(),
        fixed_diff_root: fixed.root.clone(),
        pass_review_root: review.root.clone(),
        accepted_record_root: record.record_root.clone(),
        readiness_root: Sha256Digest::zero(),
        stats,
    };
    readiness.readiness_root = roots::readiness_root(&readiness)?;
    readiness.stats.finish()?;
    Ok(readiness)
}

fn illegal(attempt_id: &AttemptId) -> AttemptErrorV1 {
    AttemptErrorV1::local(
        AttemptErrorCodeV1::IllegalTransition,
        Some(AttemptObjectKeyV1::Attempt(Some(attempt_id.clone()))),
    )
}
