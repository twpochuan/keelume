use super::compiler::{build_obligation, validate_class};
use super::*;
use crate::work_package_spec::WorkPackageSpecSemanticWitnessSnapshot;
use keelume_model::artifact::{ArtifactRef, PublishedArtifact};
use keelume_model::canonical::CanonicalPayload;
use keelume_model::event::{EventReceipt, StoredEvent};
use keelume_model::{ProjectId, Sha256Digest};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// An observation of the common source, never an authorization receipt.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EvidenceSourceCut {
    pub sequence: u64,
    pub event_digest: Option<Sha256Digest>,
}

pub struct EvidenceSummaryInput<'a> {
    pub evidence_id: &'a keelume_model::EvidenceId,
    pub event_sequence: u64,
    pub event_digest: &'a Sha256Digest,
    pub payload: &'a CanonicalPayload,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EvidenceEventCoordinate {
    evidence_id: keelume_model::EvidenceId,
    sequence: u64,
    event_digest: Sha256Digest,
}
impl EvidenceEventCoordinate {
    pub fn evidence_id(&self) -> &keelume_model::EvidenceId {
        &self.evidence_id
    }
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    pub fn event_digest(&self) -> &Sha256Digest {
        &self.event_digest
    }
}

/// Constant-size checkpoint. The ordered descriptors stay in the history index.
#[derive(Clone, Debug, Serialize)]
struct EvidenceCheckpoint {
    schema_version: u64,
    producer: String,
    project_id: ProjectId,
    source: EvidenceSourceCut,
    count: usize,
    last_mutation: Option<EvidenceEventCoordinate>,
    state_root: Sha256Digest,
    summaries_root: Sha256Digest,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEvidenceCheckpoint {
    schema_version: u64,
    producer: String,
    project_id: String,
    source: RawEvidenceSource,
    count: usize,
    last_mutation: Option<RawEvidenceCoordinate>,
    state_root: String,
    summaries_root: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEvidenceSource {
    sequence: u64,
    event_digest: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEvidenceCoordinate {
    evidence_id: String,
    sequence: u64,
    event_digest: String,
}

/// Cache syntax and whole-universe bindings checked, dependencies not yet checked.
/// This type intentionally exposes no query/capture RecordSet.
pub struct EvidenceCurrentRestore {
    checkpoint: EvidenceCheckpoint,
    records: EvidenceRecordSetV1,
    coordinates: Vec<EvidenceEventCoordinate>,
}

/// Complete same-source descriptors with every dependency checked. Historical
/// record bodies are acquired only for the actual output/proof, not retained.
pub struct EvidenceCurrentV1 {
    checkpoint: EvidenceCheckpoint,
    records: EvidenceRecordSetV1,
    coordinates: Vec<EvidenceEventCoordinate>,
}

/// Root-only seal of complete dependency validation. It retains no descriptor
/// or historical WorkPackageSpec bodies. The caller must separately prove unchanged
/// declarations and source continuity, and repeat mutable Git observations.
#[derive(Debug)]
pub struct EvidenceDependencyBasisV1 {
    checkpoint: EvidenceCheckpoint,
}
impl EvidenceDependencyBasisV1 {
    pub fn source(&self) -> &EvidenceSourceCut {
        &self.checkpoint.source
    }
}

/// Checked descriptor checkpoint for unchanged-owner publication only. This
/// grants no Evidence query/capture authority and carries no historical bodies.
pub struct EvidenceCheckpointBasis {
    checkpoint: EvidenceCheckpoint,
}

pub struct EvidenceCurrentUpdate {
    checkpoint: CanonicalPayload,
    coordinate: EvidenceEventCoordinate,
    summary: CanonicalPayload,
    record: EvidenceRecordV1,
}
impl EvidenceCurrentUpdate {
    pub fn checkpoint(&self) -> &CanonicalPayload {
        &self.checkpoint
    }
    pub fn coordinate(&self) -> &EvidenceEventCoordinate {
        &self.coordinate
    }
    pub fn summary(&self) -> &CanonicalPayload {
        &self.summary
    }
    pub fn record(&self) -> &EvidenceRecordV1 {
        &self.record
    }
}

/// Complete immutable dependencies at a checked historical cut. This exposes
/// history hydration, never current capture or proof eligibility.
pub struct EvidenceHistoryBasisV1 {
    checked: EvidenceCurrentV1,
    record_roots: Vec<Sha256Digest>,
    history_root: Sha256Digest,
}
impl EvidenceHistoryBasisV1 {
    pub fn state_root(&self) -> &Sha256Digest {
        self.checked.records.state_root()
    }
    pub fn history_root(&self) -> &Sha256Digest {
        &self.history_root
    }
    pub fn record_roots(&self) -> &[Sha256Digest] {
        &self.record_roots
    }
    pub fn hydrate(&self, event: &StoredEvent) -> Result<EvidenceRecordV1, EvidenceErrorV1> {
        self.checked.hydrate(event)
    }
}

fn check_successor(source: &EvidenceSourceCut, event: &StoredEvent) -> Result<(), EvidenceErrorV1> {
    if source.sequence.checked_add(1) != Some(event.sequence)
        || source.event_digest != event.previous_digest
    {
        return Err(invalid());
    }
    Ok(())
}

fn advance_unrelated(
    source: &mut EvidenceSourceCut,
    event: &StoredEvent,
) -> Result<bool, EvidenceErrorV1> {
    check_successor(source, event)?;
    if event.action.as_str() == wire::ACTION {
        return Ok(false);
    }
    *source = EvidenceSourceCut {
        sequence: event.sequence,
        event_digest: Some(event.event_digest.clone()),
    };
    Ok(true)
}

impl EvidenceCheckpointBasis {
    pub fn source(&self) -> &EvidenceSourceCut {
        &self.checkpoint.source
    }
    pub fn state_root(&self) -> &Sha256Digest {
        &self.checkpoint.state_root
    }
    pub fn current_checkpoint(&self) -> Result<CanonicalPayload, EvidenceErrorV1> {
        checkpoint_payload(&self.checkpoint)
    }
    pub fn advance_unrelated(&mut self, event: &StoredEvent) -> Result<bool, EvidenceErrorV1> {
        advance_unrelated(&mut self.checkpoint.source, event)
    }
}

pub struct EvidenceDependencyObservation<'a> {
    pub artifact: &'a PublishedArtifact,
    pub revision: &'a crate::work_package_spec::WorkPackageSpecSemanticRevisionV1,
    pub read_entries: &'a [EvidenceInputEntryV1],
}

fn checkpoint_payload(
    checkpoint: &EvidenceCheckpoint,
) -> Result<CanonicalPayload, EvidenceErrorV1> {
    let value = serde_json::to_value(checkpoint).map_err(|_| invalid())?;
    CanonicalPayload::new(keelume_model::canonicalize_json_value_v1(&value).map_err(|_| invalid())?)
        .map_err(|_| invalid())
}

fn summaries_root(
    records: &EvidenceRecordSetV1,
    coordinates: &[EvidenceEventCoordinate],
) -> Result<Sha256Digest, EvidenceErrorV1> {
    roots::tagged_root(
        "keelume_evidence_descriptors_v1",
        &serde_json::json!({
            "schema_version": 1, "records": records.records, "coordinates": coordinates,
        }),
        &[],
    )
}

impl EvidenceCurrentRestore {
    pub fn prepare<'a>(
        project: &ProjectId,
        source: &EvidenceSourceCut,
        payload: &CanonicalPayload,
        summaries: impl IntoIterator<Item = EvidenceSummaryInput<'a>>,
    ) -> Result<Self, EvidenceErrorV1> {
        let raw: RawEvidenceCheckpoint =
            serde_json::from_slice(payload.as_bytes()).map_err(|_| invalid())?;
        let checkpoint = EvidenceCheckpoint {
            schema_version: raw.schema_version,
            producer: raw.producer,
            project_id: ProjectId::new(raw.project_id).map_err(|_| invalid())?,
            source: EvidenceSourceCut {
                sequence: raw.source.sequence,
                event_digest: raw
                    .source
                    .event_digest
                    .map(Sha256Digest::new)
                    .transpose()
                    .map_err(|_| invalid())?,
            },
            count: raw.count,
            last_mutation: raw
                .last_mutation
                .map(|row| {
                    Ok::<_, EvidenceErrorV1>(EvidenceEventCoordinate {
                        evidence_id: keelume_model::EvidenceId::new(row.evidence_id)
                            .map_err(|_| invalid())?,
                        sequence: row.sequence,
                        event_digest: Sha256Digest::new(row.event_digest).map_err(|_| invalid())?,
                    })
                })
                .transpose()?,
            state_root: Sha256Digest::new(raw.state_root).map_err(|_| invalid())?,
            summaries_root: Sha256Digest::new(raw.summaries_root).map_err(|_| invalid())?,
        };
        if checkpoint.schema_version != 1
            || checkpoint.producer != "keelume-evidence-current-v1"
            || checkpoint.project_id != *project
            || checkpoint.source != *source
            || (source.sequence == 0) != source.event_digest.is_none()
        {
            return Err(invalid());
        }
        let restored = Self::prepare_history(project, source, summaries)?;
        if checkpoint.count != restored.checkpoint.count
            || checkpoint.last_mutation != restored.checkpoint.last_mutation
            || checkpoint.state_root != restored.checkpoint.state_root
            || checkpoint.summaries_root != restored.checkpoint.summaries_root
        {
            return Err(invalid());
        }
        Ok(restored)
    }

    /// Complete Store-qualified descriptor inventory at the original cut.
    /// Dependencies and canonical anchor must still be checked by completion.
    pub fn prepare_history<'a>(
        project: &ProjectId,
        source: &EvidenceSourceCut,
        summaries: impl IntoIterator<Item = EvidenceSummaryInput<'a>>,
    ) -> Result<Self, EvidenceErrorV1> {
        if (source.sequence == 0) != source.event_digest.is_none() {
            return Err(invalid());
        }
        let mut records = Vec::new();
        let mut coordinates = Vec::new();
        let mut ids = std::collections::BTreeSet::new();
        let mut last_sequence = 0;
        for row in summaries {
            if row.event_sequence <= last_sequence
                || row.event_sequence > source.sequence
                || !ids.insert(row.evidence_id.clone())
                || (row.event_sequence == source.sequence
                    && Some(row.event_digest) != source.event_digest.as_ref())
            {
                return Err(invalid());
            }
            let summary = EvidenceRecordSummaryV1::decode_payload(row.payload)?;
            if summary.evidence_id() != row.evidence_id || summary.project_id() != project {
                return Err(invalid());
            }
            last_sequence = row.event_sequence;
            coordinates.push(EvidenceEventCoordinate {
                evidence_id: row.evidence_id.clone(),
                sequence: row.event_sequence,
                event_digest: row.event_digest.clone(),
            });
            records.push((row.event_sequence, summary));
        }
        let record_roots = records
            .iter()
            .map(|(_, record)| record.record_root.clone())
            .collect::<Vec<_>>();
        let records = EvidenceRecordSetV1 {
            records,
            state_root: roots::state(&record_roots)?,
        };
        let checkpoint = EvidenceCheckpoint {
            schema_version: 1,
            producer: "keelume-evidence-current-v1".into(),
            project_id: project.clone(),
            source: source.clone(),
            count: records.records.len(),
            last_mutation: coordinates.last().cloned(),
            state_root: records.state_root.clone(),
            summaries_root: summaries_root(&records, &coordinates)?,
        };
        Ok(Self {
            checkpoint,
            records,
            coordinates,
        })
    }

    pub fn records(&self) -> impl ExactSizeIterator<Item = (u64, &EvidenceRecordSummaryV1)> {
        self.records.records()
    }

    /// Raw checked record for rebuild-time indexing, not dependency authority.
    pub fn hydrate(&self, event: &StoredEvent) -> Result<EvidenceRecordV1, EvidenceErrorV1> {
        Ok(checked_summary_event(&self.records, &self.coordinates, event)?.record)
    }

    pub fn anchor(&self) -> Option<&EvidenceEventCoordinate> {
        self.coordinates.last()
    }

    pub fn source(&self) -> &EvidenceSourceCut {
        &self.checkpoint.source
    }

    pub fn advance_unrelated(&mut self, event: &StoredEvent) -> Result<bool, EvidenceErrorV1> {
        advance_unrelated(&mut self.checkpoint.source, event)
    }

    pub fn finish_checkpoint(
        self,
        anchor: Option<&StoredEvent>,
    ) -> Result<EvidenceCheckpointBasis, EvidenceErrorV1> {
        self.validate_anchor(anchor)?;
        Ok(EvidenceCheckpointBasis {
            checkpoint: self.checkpoint,
        })
    }

    fn validate_anchor(&self, anchor: Option<&StoredEvent>) -> Result<(), EvidenceErrorV1> {
        match (self.anchor(), anchor) {
            (None, None) => {}
            (Some(coordinate), Some(event)) => {
                let record = checked_summary_event(&self.records, &self.coordinates, event)?;
                if event.sequence != coordinate.sequence
                    || record.resulting_state_root != self.records.state_root
                {
                    return Err(invalid());
                }
            }
            _ => return Err(invalid()),
        }
        Ok(())
    }

    /// Persistable rebuild inputs, not current Evidence authority. Normal
    /// restoration must still complete all WorkPackageSpec/Git dependency checks.
    pub fn current_checkpoint(&self) -> Result<CanonicalPayload, EvidenceErrorV1> {
        checkpoint_payload(&self.checkpoint)
    }

    /// Historical Exact needs the durable artifact checks, not today's semantic
    /// witnesses, Git inputs or readiness. This returns only the original result;
    /// it never promotes descriptors to current query/capture authority.
    pub fn existing_record(
        &self,
        anchor: Option<&StoredEvent>,
        event: &StoredEvent,
        request: &EvidenceRecordRequestV1,
        artifacts: &BTreeMap<String, PublishedArtifact>,
    ) -> Result<EvidenceRecordResultV1, EvidenceErrorV1> {
        self.validate_anchor(anchor)?;
        let references = artifacts
            .iter()
            .map(|(path, artifact)| (path.clone(), artifact.reference.clone()))
            .collect();
        let mut stats = EvidenceStatsV1::default();
        for (_, summary) in self.records.records() {
            let reference = summary.artifact_reference(&references)?;
            let artifact = artifacts.get(&reference.path).ok_or_else(invalid)?;
            summary.validate_artifact(reference, artifact, &mut stats)?;
        }
        if event.schema_version != 1
            || event.sequence == 0
            || event.sequence > self.checkpoint.source.sequence
        {
            return Err(invalid());
        }
        let result = if event.action.as_str() == wire::ACTION {
            let decoded = checked_summary_event(&self.records, &self.coordinates, event)?;
            let prefix = self
                .records
                .records
                .iter()
                .take_while(|(sequence, _)| *sequence < event.sequence)
                .map(|(_, summary)| summary.record_root.clone())
                .collect::<Vec<_>>();
            let next = validate_record_append(
                &roots::state(&prefix)?,
                prefix.iter(),
                false, // prepare checked unique Evidence IDs in the complete set
                &decoded,
            )?;
            Some(record_result(event.sequence, &decoded.record, next))
        } else {
            None
        };
        let receipt = EventReceipt::from(event);
        existing_result(
            &event.operation_id,
            request,
            Some(&receipt),
            result.as_ref(),
            Some(&receipt),
        )?
        .ok_or_else(invalid)
    }

    /// Reacquire every immutable dependency before issuing a usable descriptor
    /// set. Callers may deduplicate I/O, never omit an unselected obligation.
    pub fn complete<'a>(
        self,
        anchor: Option<&StoredEvent>,
        dependencies: impl IntoIterator<Item = EvidenceDependencyObservation<'a>>,
        stats: &mut EvidenceStatsV1,
    ) -> Result<EvidenceCurrentV1, EvidenceErrorV1> {
        self.validate_anchor(anchor)?;
        let mut dependencies = dependencies.into_iter();
        for (_, summary) in self.records.records() {
            let observed = dependencies.next().ok_or_else(invalid)?;
            summary.validate_artifact(
                observed.revision.record().artifact_ref(),
                observed.artifact,
                stats,
            )?;
            summary.validate_witness(observed.revision)?;
            if observed.read_entries != summary.read_entries() {
                return Err(invalid());
            }
        }
        if dependencies.next().is_some() {
            return Err(invalid());
        }
        Ok(EvidenceCurrentV1 {
            checkpoint: self.checkpoint,
            records: self.records,
            coordinates: self.coordinates,
        })
    }

    /// Reuse only a complete, identical descriptor/coordinate universe. This
    /// seal grants no query decision or source freshness by itself.
    pub fn complete_reusing(
        self,
        anchor: Option<&StoredEvent>,
        basis: &EvidenceDependencyBasisV1,
    ) -> Result<(EvidenceCurrentV1, EvidenceDependencyBasisV1), EvidenceErrorV1> {
        let previous = &basis.checkpoint;
        if previous.project_id != self.checkpoint.project_id
            || previous.source.sequence > self.checkpoint.source.sequence
            || (previous.source.sequence == self.checkpoint.source.sequence
                && previous.source != self.checkpoint.source)
            || previous.count != self.checkpoint.count
            || previous.last_mutation != self.checkpoint.last_mutation
            || previous.state_root != self.checkpoint.state_root
            || previous.summaries_root != self.checkpoint.summaries_root
        {
            return Err(invalid());
        }
        self.validate_anchor(anchor)?;
        let basis = EvidenceDependencyBasisV1 {
            checkpoint: self.checkpoint.clone(),
        };
        Ok((
            EvidenceCurrentV1 {
                checkpoint: self.checkpoint,
                records: self.records,
                coordinates: self.coordinates,
            },
            basis,
        ))
    }
}

impl EvidenceCurrentV1 {
    /// Initial read reuse requires the complete same-cut semantic inventory,
    /// even when no Evidence descriptors reference a WorkPackageSpec revision.
    pub fn dependency_basis(
        &self,
        work_packages: &crate::work_package_spec::WorkPackageSpecSemanticRevisionsV1,
    ) -> Result<EvidenceDependencyBasisV1, EvidenceErrorV1> {
        if work_packages.project_id() != &self.checkpoint.project_id
            || work_packages.source().sequence != self.checkpoint.source.sequence
            || work_packages.source().event_digest != self.checkpoint.source.event_digest
        {
            return Err(invalid());
        }
        Ok(EvidenceDependencyBasisV1 {
            checkpoint: self.checkpoint.clone(),
        })
    }

    pub fn into_history(self) -> Result<EvidenceHistoryBasisV1, EvidenceErrorV1> {
        let checked = self;
        let record_roots = checked
            .records
            .records()
            .map(|(_, record)| record.record_root().clone())
            .collect::<Vec<_>>();
        let history_root = roots::history(&record_roots)?;
        Ok(EvidenceHistoryBasisV1 {
            checked,
            record_roots,
            history_root,
        })
    }
}

fn checked_summary_event(
    records: &EvidenceRecordSetV1,
    coordinates: &[EvidenceEventCoordinate],
    event: &StoredEvent,
) -> Result<wire::DecodedPayload, EvidenceErrorV1> {
    let index = coordinates
        .binary_search_by_key(&event.sequence, |row| row.sequence)
        .map_err(|_| invalid())?;
    if coordinates[index].event_digest != event.event_digest {
        return Err(invalid());
    }
    let decoded = wire::decode_event(event)?;
    if EvidenceRecordSummaryV1::from_record(&decoded.record) != records.records[index].1 {
        return Err(invalid());
    }
    Ok(decoded)
}

impl EvidenceCurrentV1 {
    pub fn current_sequences(&self) -> Vec<u64> {
        super::compiler::current_indices(
            self.records
                .records()
                .map(|(_, row)| (&row.work_package_id, &row.verification_id)),
        )
        .into_iter()
        .map(|index| self.records.records[index].0)
        .collect()
    }

    /// Accept only the complete selected output, hydrated from original events.
    /// No partial Full state is manufactured to reuse projection policy.
    pub fn current_projection(
        &self,
        records: Vec<EvidenceRecordV1>,
        stats: EvidenceStatsV1,
    ) -> Result<EvidenceCurrentProjectionV1, EvidenceErrorV1> {
        let selected = self.current_sequences();
        if selected.len() != records.len() {
            return Err(invalid());
        }
        for (sequence, record) in selected.into_iter().zip(&records) {
            let index = self
                .coordinates
                .binary_search_by_key(&sequence, |row| row.sequence)
                .map_err(|_| invalid())?;
            if EvidenceRecordSummaryV1::from_record(record) != self.records.records[index].1 {
                return Err(invalid());
            }
        }
        super::compiler::current_projection(records, stats)
    }

    pub fn records(&self) -> &EvidenceRecordSetV1 {
        &self.records
    }
    pub fn project_id(&self) -> &ProjectId {
        &self.checkpoint.project_id
    }
    pub fn source(&self) -> &EvidenceSourceCut {
        &self.checkpoint.source
    }
    pub fn coordinates(&self) -> &[EvidenceEventCoordinate] {
        &self.coordinates
    }
    pub fn current_checkpoint(&self) -> Result<CanonicalPayload, EvidenceErrorV1> {
        checkpoint_payload(&self.checkpoint)
    }

    /// Output/proof hydration rechecks the exact original wire and descriptor.
    pub fn hydrate(&self, event: &StoredEvent) -> Result<EvidenceRecordV1, EvidenceErrorV1> {
        Ok(checked_summary_event(&self.records, &self.coordinates, event)?.record)
    }

    /// Apply only the exact event produced by the existing capture policy.
    /// Source continuity and the original ordered root algorithm remain intact.
    pub fn complete_append(
        mut self,
        prepared: &PreparedEvidenceRecordV1,
        event: &StoredEvent,
    ) -> Result<EvidenceCurrentUpdate, EvidenceErrorV1> {
        check_successor(self.source(), event)?;
        if &event.operation_id != prepared.operation_id() || &event.payload != prepared.payload() {
            return Err(invalid());
        }
        let decoded = wire::decode_event(event)?;
        let summary = EvidenceRecordSummaryV1::from_record(&decoded.record);
        if summary.project_id() != &self.checkpoint.project_id {
            return Err(invalid());
        }
        let next_root = validate_record_append(
            &self.records.state_root,
            self.records.records().map(|(_, row)| row.record_root()),
            self.records
                .records()
                .any(|(_, row)| row.evidence_id() == summary.evidence_id()),
            &decoded,
        )?;
        let coordinate = EvidenceEventCoordinate {
            evidence_id: summary.evidence_id().clone(),
            sequence: event.sequence,
            event_digest: event.event_digest.clone(),
        };
        let payload = summary.encode_payload()?;
        self.records.records.push((event.sequence, summary));
        self.coordinates.push(coordinate.clone());
        self.records.state_root = next_root;
        self.checkpoint.source = EvidenceSourceCut {
            sequence: event.sequence,
            event_digest: Some(event.event_digest.clone()),
        };
        self.checkpoint.count = self.records.records.len();
        self.checkpoint.last_mutation = Some(coordinate.clone());
        self.checkpoint.state_root = self.records.state_root.clone();
        self.checkpoint.summaries_root = summaries_root(&self.records, &self.coordinates)?;
        Ok(EvidenceCurrentUpdate {
            checkpoint: self.current_checkpoint()?,
            coordinate,
            summary: payload,
            record: decoded.record,
        })
    }
}

impl EvidenceCompiler {
    /// Explicit rebuild only. Full source validation precedes this producer;
    /// canonical event bytes bind each descriptor to its history-index locator.
    pub fn current_from_full(
        project: &ProjectId,
        source: EvidenceSourceCut,
        state: &EvidenceStateV1,
        sequences: &[u64],
        events: &[StoredEvent],
    ) -> Result<EvidenceCurrentV1, EvidenceErrorV1> {
        let seed = Self::descriptor_seed_from_state(project, source, state, sequences, events)?;
        Ok(EvidenceCurrentV1 {
            checkpoint: seed.checkpoint,
            records: seed.records,
            coordinates: seed.coordinates,
        })
    }

    fn descriptor_seed_from_state(
        project: &ProjectId,
        source: EvidenceSourceCut,
        state: &EvidenceStateV1,
        sequences: &[u64],
        events: &[StoredEvent],
    ) -> Result<EvidenceCurrentRestore, EvidenceErrorV1> {
        if (source.sequence == 0) != source.event_digest.is_none()
            || events
                .last()
                .map(|event| (event.sequence, &event.event_digest))
                != source
                    .event_digest
                    .as_ref()
                    .map(|digest| (source.sequence, digest))
        {
            return Err(invalid());
        }
        let records = Self::record_summaries(state, sequences)?;
        let mut coordinates = Vec::new();
        for event in events
            .iter()
            .filter(|event| event.action.as_str() == wire::ACTION)
        {
            let index = coordinates.len();
            let (sequence, summary) = records.records.get(index).ok_or_else(invalid)?;
            let decoded = wire::decode_event(event)?;
            if *sequence != event.sequence
                || summary.project_id() != project
                || &EvidenceRecordSummaryV1::from_record(&decoded.record) != summary
            {
                return Err(invalid());
            }
            coordinates.push(EvidenceEventCoordinate {
                evidence_id: summary.evidence_id().clone(),
                sequence: *sequence,
                event_digest: event.event_digest.clone(),
            });
        }
        if coordinates.len() != records.records.len() {
            return Err(invalid());
        }
        let checkpoint = EvidenceCheckpoint {
            schema_version: 1,
            producer: "keelume-evidence-current-v1".into(),
            project_id: project.clone(),
            source,
            count: records.records.len(),
            last_mutation: coordinates.last().cloned(),
            state_root: records.state_root.clone(),
            summaries_root: summaries_root(&records, &coordinates)?,
        };
        Ok(EvidenceCurrentRestore {
            checkpoint,
            records,
            coordinates,
        })
    }
}

/// Structurally decoded ledger for selecting existing reads, not usable Evidence authority.
/// Completion validates every artifact; callers cannot construct or modify ledger records.
pub struct EvidenceLedgerV1 {
    pub(super) state: EvidenceStateV1,
    pub(super) sequences: Vec<u64>,
    results: BTreeMap<Sha256Digest, EvidenceRecordResultV1>,
    durable_receipts: BTreeMap<Sha256Digest, EventReceipt>,
}
/// Checked durable replay. Mutable source validation is still required for a current state.
pub struct EvidenceReplayV1 {
    pub(super) ledger: EvidenceLedgerV1,
}

/// Full replay and qualified append share chain, uniqueness and ordered-root
/// transition semantics. The source representations remain owner-local.
fn validate_record_append<'a>(
    previous: &Sha256Digest,
    roots: impl Iterator<Item = &'a Sha256Digest>,
    duplicate: bool,
    decoded: &wire::DecodedPayload,
) -> Result<Sha256Digest, EvidenceErrorV1> {
    if &decoded.previous_state_root != previous || duplicate {
        return Err(invalid());
    }
    let mut roots = roots.cloned().collect::<Vec<_>>();
    roots.push(decoded.record.record_root.clone());
    let next = roots::state(&roots)?;
    if next != decoded.resulting_state_root {
        return Err(invalid());
    }
    Ok(next)
}
impl EvidenceCompiler {
    pub fn read_ledger(events: &[StoredEvent]) -> Result<EvidenceLedgerV1, EvidenceErrorV1> {
        let mut stats = EvidenceStatsV1 {
            store_replays: 1,
            ..EvidenceStatsV1::default()
        };
        let mut records = Vec::new();
        let mut sequences = Vec::new();
        let mut results = BTreeMap::new();
        let mut durable_receipts = BTreeMap::new();
        let mut state_root = roots::state(&[])?;
        let mut evidence_ids = BTreeMap::new();
        for event in events {
            stats.ledger_events_seen = checked_inc(stats.ledger_events_seen)?;
            if durable_receipts
                .insert(event.operation_id.clone(), EventReceipt::from(event))
                .is_some()
            {
                return Err(invalid());
            }
            if event.action.as_str() != wire::ACTION {
                continue;
            }
            stats.evidence_records_seen = checked_inc(stats.evidence_records_seen)?;
            let decoded = wire::decode_event(event)?;
            let duplicate = evidence_ids
                .insert(decoded.record.manifest.evidence_id.clone(), event.sequence)
                .is_some();
            state_root = validate_record_append(
                &state_root,
                records
                    .iter()
                    .map(|record: &EvidenceRecordV1| &record.record_root),
                duplicate,
                &decoded,
            )?;
            results.insert(
                event.operation_id.clone(),
                record_result(event.sequence, &decoded.record, state_root.clone()),
            );
            sequences.push(event.sequence);
            records.push(decoded.record);
        }
        let state = EvidenceStateV1 {
            schema_version: 1,
            records,
            state_root,
            stats,
        };
        Ok(EvidenceLedgerV1 {
            state,
            sequences,
            results,
            durable_receipts,
        })
    }
}
impl EvidenceLedgerV1 {
    pub fn records(&self) -> &[EvidenceRecordV1] {
        &self.state.records
    }
    pub fn stats(&self) -> &EvidenceStatsV1 {
        self.state.stats()
    }
    pub fn artifact_reference<'a>(
        &self,
        index: usize,
        references: &'a BTreeMap<String, ArtifactRef>,
    ) -> Result<&'a ArtifactRef, EvidenceErrorV1> {
        let record = self.state.records.get(index).ok_or_else(invalid)?;
        EvidenceRecordSummaryV1::from_record(record).artifact_reference(references)
    }
    pub fn validate_artifact(
        &self,
        index: usize,
        references: &BTreeMap<String, ArtifactRef>,
        artifact: &PublishedArtifact,
        stats: &mut EvidenceStatsV1,
    ) -> Result<(), EvidenceErrorV1> {
        let record = self.state.records.get(index).ok_or_else(invalid)?;
        let summary = EvidenceRecordSummaryV1::from_record(record);
        summary.validate_artifact(summary.artifact_reference(references)?, artifact, stats)
    }
    pub fn complete(
        mut self,
        references: &BTreeMap<String, ArtifactRef>,
        artifacts: &[PublishedArtifact],
    ) -> Result<EvidenceReplayV1, EvidenceErrorV1> {
        if artifacts.len() != self.state.records.len() {
            return Err(invalid());
        }
        let mut stats = self.state.stats.clone();
        for (index, artifact) in artifacts.iter().enumerate() {
            self.validate_artifact(index, references, artifact, &mut stats)?;
        }
        self.state.stats = stats;
        Ok(EvidenceReplayV1 { ledger: self })
    }
}

impl EvidenceRecordSummaryV1 {
    fn artifact_reference<'a>(
        &self,
        references: &'a BTreeMap<String, ArtifactRef>,
    ) -> Result<&'a ArtifactRef, EvidenceErrorV1> {
        let path = format!(
            ".keelume/work_packages/{}/revisions/{}.md",
            self.work_package_spec_ref.work_package_id.as_str(),
            self.work_package_spec_ref.revision.get()
        );
        let reference = references
            .get(&path)
            .ok_or_else(|| EvidenceErrorV1::store(EvidenceErrorCodeV1::InvalidEvent))?;
        if reference.raw_digest != self.work_package_spec_artifact_raw_digest
            || reference.semantic_digest != self.work_package_spec_semantic_digest
        {
            return Err(EvidenceErrorV1::store(EvidenceErrorCodeV1::InvalidEvent));
        }
        Ok(reference)
    }
    pub fn validate_artifact(
        &self,
        reference: &ArtifactRef,
        artifact: &PublishedArtifact,
        stats: &mut EvidenceStatsV1,
    ) -> Result<(), EvidenceErrorV1> {
        if reference.raw_digest != self.work_package_spec_artifact_raw_digest
            || reference.semantic_digest != self.work_package_spec_semantic_digest
        {
            return Err(invalid());
        }
        let work_package_spec = super::compiler::checked_work_package_artifact(
            artifact,
            reference,
            &self.work_package_spec_ref,
        )?;
        let definition = work_package_spec
            .verifications
            .iter()
            .find(|definition| definition.id == self.verification_id)
            .ok_or_else(|| EvidenceErrorV1::store(EvidenceErrorCodeV1::InvalidEvent))?;
        validate_class(definition.tier, self.class, &definition.id)
            .map_err(|_| EvidenceErrorV1::store(EvidenceErrorCodeV1::InvalidEvent))?;
        let obligation = build_obligation(
            &self.work_package_id,
            definition,
            &work_package_spec.acceptance,
            &self.semantic_witness_roots,
            &model::PlanDependencyBasisV1::projection(self.dependency_basis.as_ref()),
            stats,
        )?;
        // The durable wire validator checks the original procedure text against
        // this digest. Both acquisition paths apply the same definition binding.
        if obligation.obligation_root() != &self.obligation_root
            || roots::procedure(obligation.procedure().as_str())? != self.procedure_digest
        {
            return Err(EvidenceErrorV1::store(EvidenceErrorCodeV1::InvalidEvent));
        }
        Ok(())
    }
    pub fn validate_witness(
        &self,
        revision: &crate::work_package_spec::WorkPackageSpecSemanticRevisionV1,
    ) -> Result<(), EvidenceErrorV1> {
        if revision.record().work_package_spec_ref() != &self.work_package_spec_ref
            || revision.project_id() != &self.project_id
        {
            return Err(invalid());
        }
        if revision.roots().get(&self.verification_id) != Some(&self.semantic_witness_roots)
            || revision.plan_dependencies().get(&self.verification_id)
                != Some(&model::PlanDependencyBasisV1::projection(
                    self.dependency_basis.as_ref(),
                ))
        {
            return Err(invalid());
        }
        Ok(())
    }
}
impl EvidenceReplayV1 {
    /// Historical rebuild has no dependency on today's implementation checkout.
    /// The complete artifact-checked replay produces only unqualified cache
    /// inputs. It cannot issue a RecordSet usable by query/capture.
    pub fn descriptor_seed(
        &self,
        project: &ProjectId,
        source: EvidenceSourceCut,
        events: &[StoredEvent],
    ) -> Result<EvidenceCurrentRestore, EvidenceErrorV1> {
        self.validate_project(project)?;
        EvidenceCompiler::descriptor_seed_from_state(
            project,
            source,
            &self.ledger.state,
            &self.ledger.sequences,
            events,
        )
    }

    pub fn records(&self) -> &[EvidenceRecordV1] {
        self.ledger.records()
    }
    pub fn stats(&self) -> &EvidenceStatsV1 {
        self.ledger.stats()
    }
    pub fn sequences(&self) -> &[u64] {
        &self.ledger.sequences
    }
    pub fn validate_project(&self, project: &ProjectId) -> Result<(), EvidenceErrorV1> {
        if self
            .records()
            .iter()
            .any(|record| record.manifest.project_id != *project)
        {
            return Err(EvidenceErrorV1::new(
                EvidenceErrorCodeV1::WorkspaceMismatch,
                Some(EvidenceErrorObjectV1::Workspace("canonical".to_owned())),
            ));
        }
        Ok(())
    }
    pub fn existing(
        &self,
        operation: &Sha256Digest,
        request: &EvidenceRecordRequestV1,
        previous: Option<&EventReceipt>,
    ) -> Result<Option<EvidenceRecordResultV1>, EvidenceErrorV1> {
        existing_result(
            operation,
            request,
            self.ledger.durable_receipts.get(operation),
            self.ledger.results.get(operation),
            previous,
        )
    }
    pub fn validate_witness(
        &self,
        index: usize,
        work_package_specs: &WorkPackageSpecSemanticWitnessSnapshot,
    ) -> Result<(), EvidenceErrorV1> {
        let summary =
            EvidenceRecordSummaryV1::from_record(self.records().get(index).ok_or_else(invalid)?);
        summary.validate_witness(
            &work_package_specs
                .revision(&summary.work_package_spec_ref)
                .ok_or_else(invalid)?,
        )
    }
    pub fn complete_current(
        mut self,
        work_package_specs: &WorkPackageSpecSemanticWitnessSnapshot,
        observed: &[Vec<EvidenceInputEntryV1>],
        io_stats: &EvidenceStatsV1,
    ) -> Result<EvidenceStateV1, EvidenceErrorV1> {
        if observed.len() != self.records().len() {
            return Err(invalid());
        }
        for (index, entries) in observed.iter().enumerate() {
            self.validate_witness(index, work_package_specs)?;
            if entries != &self.records()[index].manifest.read_entries {
                return Err(invalid());
            }
        }
        self.ledger.state.stats.git_paths_resolved = io_stats.git_paths_resolved;
        self.ledger.state.stats.git_blobs_hashed = io_stats.git_blobs_hashed;
        self.ledger.state.stats.input_bytes_hashed = io_stats.input_bytes_hashed;
        Ok(self.ledger.state)
    }
}
fn record_result(
    sequence: u64,
    record: &EvidenceRecordV1,
    resulting_state_root: Sha256Digest,
) -> EvidenceRecordResultV1 {
    EvidenceRecordResultV1 {
        schema_version: 1,
        evidence_id: record.manifest.evidence_id.clone(),
        event_sequence: sequence,
        record_root: record.record_root.clone(),
        request_digest: record.command.request_digest.clone(),
        resulting_state_root,
    }
}

/// Full and indexed acquisition share the complete request/receipt comparison.
fn existing_result(
    operation: &Sha256Digest,
    request: &EvidenceRecordRequestV1,
    recorded: Option<&EventReceipt>,
    result: Option<&EvidenceRecordResultV1>,
    previous: Option<&EventReceipt>,
) -> Result<Option<EvidenceRecordResultV1>, EvidenceErrorV1> {
    let request = super::compiler::normalize_request(request.clone())?;
    let digest = roots::request(&request)?;
    let Some(previous) = previous else {
        return if recorded.is_some() {
            Err(conflict(operation))
        } else {
            Ok(None)
        };
    };
    let result = result.ok_or_else(|| conflict(operation))?;
    if previous.operation_id != *operation
        || recorded != Some(previous)
        || result.request_digest != digest
        || previous.sequence != result.event_sequence
    {
        return Err(conflict(operation));
    }
    Ok(Some(result.clone()))
}
fn invalid() -> EvidenceErrorV1 {
    EvidenceErrorV1::store(EvidenceErrorCodeV1::InvalidEvent)
}
fn conflict(id: &Sha256Digest) -> EvidenceErrorV1 {
    EvidenceErrorV1::new(
        EvidenceErrorCodeV1::OperationConflict,
        Some(EvidenceErrorObjectV1::Operation(id.as_str().to_owned())),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use keelume_model::{
        ActorId, ActorRef, AttemptId, EvidenceId, EvidenceResult, VerificationId, WorkPackageId,
    };

    #[test]
    fn durable_retry_compares_the_full_recorded_receipt() {
        let operation = roots::digest(b"op");
        let actor = ActorRef {
            session_id: ActorId::new("actor").unwrap(),
            agent_id: None,
        };
        let request = EvidenceRecordRequestV1 {
            schema_version: 1,
            actor,
            project_id: ProjectId::new("P-1").unwrap(),
            work_package_id: WorkPackageId::new("T-1").unwrap(),
            verification_id: VerificationId::new("V-1").unwrap(),
            attempt_id: AttemptId::new("A-1").unwrap(),
            evidence_id: EvidenceId::new("E-1").unwrap(),
            expected_state_root: Sha256Digest::zero(),
            observation: EvidenceObservationInputV1 {
                schema_version: 1,
                result: EvidenceResult::Pass,
                exit_code: Some(0),
                output_digest: Sha256Digest::zero(),
                observation: None,
                declared_hermeticity: EvidenceHermeticityV1::Hermetic,
                input_declaration: EvidenceInputDeclarationV1 {
                    schema_version: 1,
                    verification_id: VerificationId::new("V-1").unwrap(),
                    class: EvidenceClassV1::Targeted,
                    read_paths: vec![],
                    external_inputs: vec![],
                },
            },
        };
        // Pure request/result/receipt comparison only. No successful owner event
        // or completed ledger is manufactured; live Evidence is NG-006.
        let receipt = EventReceipt {
            protocol: keelume_model::NG_PROTOCOL.to_owned(),
            generation_id: keelume_model::GenerationId::new(roots::digest(b"generation").as_str())
                .unwrap(),
            operation_id: operation.clone(),
            sequence: 7,
            draft_digest: roots::digest(b"draft"),
            event_digest: roots::digest(b"event"),
        };
        let result = EvidenceRecordResultV1 {
            schema_version: 1,
            evidence_id: request.evidence_id.clone(),
            event_sequence: 7,
            record_root: roots::digest(b"record"),
            request_digest: roots::request(&request).unwrap(),
            resulting_state_root: roots::digest(b"state"),
        };
        let existing = |request: &EvidenceRecordRequestV1, previous: Option<&EventReceipt>| {
            existing_result(&operation, request, Some(&receipt), Some(&result), previous)
        };
        assert_eq!(
            existing(&request, Some(&receipt)).unwrap(),
            Some(result.clone())
        );
        for field in 0..6 {
            let mut changed = receipt.clone();
            match field {
                0 => changed.operation_id = roots::digest(b"foreign"),
                1 => changed.sequence += 1,
                2 => changed.draft_digest = roots::digest(b"wrong draft"),
                3 => changed.event_digest = roots::digest(b"wrong event"),
                4 => changed.protocol = "keelume-ng/2".to_owned(),
                _ => {
                    changed.generation_id = keelume_model::GenerationId::new(
                        roots::digest(b"other generation").as_str(),
                    )
                    .unwrap()
                }
            }
            assert_eq!(
                existing(&request, Some(&changed)).unwrap_err().code,
                EvidenceErrorCodeV1::OperationConflict,
                "field {field}"
            );
        }
        let mut wrong_request = request.clone();
        wrong_request.expected_state_root = roots::digest(b"different request state");
        assert_eq!(
            existing(&wrong_request, Some(&receipt)).unwrap_err().code,
            EvidenceErrorCodeV1::OperationConflict
        );
        assert_eq!(
            existing_result(&operation, &request, None, None, None).unwrap(),
            None
        );
        assert_eq!(
            existing(&request, None).unwrap_err().code,
            EvidenceErrorCodeV1::OperationConflict
        );
    }
}
