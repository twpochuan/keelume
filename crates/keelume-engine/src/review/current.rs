//! Current Review: independently checked effective judgments and retained provenance.
//!
//! Semantic roots contain only facts available before append. A result's own
//! event receipt cannot enter its after-root without a digest cycle. Committed
//! application obtains that receipt from the checked event; base/content bytes
//! bind it durably. Cold restoration checks the receipt's identity/coordinate,
//! not historical event membership from an owner root alone.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use keelume_model::canonical::CanonicalPayload;
use keelume_model::current::{
    BeforeRoots, CurrentEventPayload, OwnerDelta, OwnerState, profile::CurrentOwner,
};
use keelume_model::event::{EventReceipt, OperationAddress, StoredEvent};
use keelume_model::{
    DeclaredRef, GenerationId, OperationEpoch, PlanId, PlanRef, ProjectId, ReviewVerdict,
    Sha256Digest, ValidatedText,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{
    PlanFindingDispositionV1, PlanReviewCarryV1, PlanReviewFindingDraftV1, PlanReviewOpenFindingV1,
    PlanReviewPassedObligationV1, PlanReviewRequestV2, PlanReviewRouteV1,
    PlanReviewSupportContextV2, ReviewErrorCodeV1, ReviewErrorV1, ReviewPacketV1, ReviewSlotKeyV1,
    compiler, result, roots,
};
use crate::planning::draft::{
    PlanCandidateRouteV1, PlanningCurrentOriginV2, PlanningCurrentRevisionAuthorizationV2,
    PlanningCurrentV2,
};

pub const CURRENT_REVIEW_STATE_VERSION: u64 = 3;
pub const CURRENT_REVIEW_DELTA_VERSION: u64 = 3;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct ResultCoordinate {
    operation_epoch: OperationEpoch,
    operation_id: Sha256Digest,
    sequence: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct ResultMetadata {
    coordinate: ResultCoordinate,
    candidate_ref: PlanRef,
    candidate_root: Sha256Digest,
    participant_basis_root: Sha256Digest,
    review_coverage_root: Sha256Digest,
    packet_root: Sha256Digest,
    slot: ReviewSlotKeyV1,
    reviewer_reference: DeclaredRef,
    route: PlanReviewRouteV1,
    previous_result_root: Option<Sha256Digest>,
    request_fingerprint: Sha256Digest,
}

/// The original semantic inputs absent from metadata/judgment. These are
/// provenance, not today's admission or an instruction to replay old policy.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct ResultSourceV3 {
    request_schema_version: u64,
    workspace_binding_digest: Sha256Digest,
    expected_planning_root: Sha256Digest,
    expected_review_state_root: Sha256Digest,
    predecessor_batch_root: Sha256Digest,
}

impl ResultSourceV3 {
    fn from_request(request: &PlanReviewRequestV2) -> Self {
        Self {
            request_schema_version: request.schema_version,
            workspace_binding_digest: request.workspace_binding_digest.clone(),
            expected_planning_root: request.expected_planning_root.clone(),
            expected_review_state_root: request.expected_review_state_root.clone(),
            predecessor_batch_root: request.predecessor_batch_root.clone(),
        }
    }
}

/// Necessary current judgment, without duplicate packet, origin, expected roots
/// or complete transport request. Support context never grants authority.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct CurrentJudgment {
    verdict: ReviewVerdict,
    summary: ValidatedText,
    passed_obligations: Vec<PlanReviewPassedObligationV1>,
    findings: Vec<PlanReviewFindingDraftV1>,
    predecessor_dispositions: Vec<PlanFindingDispositionV1>,
    supporting_context: Vec<PlanReviewSupportContextV2>,
    correction_reason: Option<ValidatedText>,
}

#[derive(Clone, Debug, Serialize)]
pub struct CurrentPlanReviewResultV2 {
    metadata: ResultMetadata,
    judgment: CurrentJudgment,
    source: ResultSourceV3,
    /// Unverified original transport provenance, excluded from semantic roots.
    source_courier_reference: DeclaredRef,
    predecessor_findings: Vec<PlanReviewOpenFindingV1>,
    open_findings: Vec<PlanReviewOpenFindingV1>,
    result_root: Sha256Digest,
    /// Present only after committed application. The checked base/content
    /// envelope binds these bytes; this is not a reconstructed event witness.
    receipt: Option<EventReceipt>,
}

impl CurrentPlanReviewResultV2 {
    pub fn result_root(&self) -> &Sha256Digest {
        &self.result_root
    }
    pub fn operation_epoch(&self) -> OperationEpoch {
        self.metadata.coordinate.operation_epoch
    }
    pub fn operation_id(&self) -> &Sha256Digest {
        &self.metadata.coordinate.operation_id
    }
    pub fn sequence(&self) -> u64 {
        self.metadata.coordinate.sequence
    }
    pub fn reviewer_reference(&self) -> &DeclaredRef {
        &self.metadata.reviewer_reference
    }
    pub fn open_findings(&self) -> &[PlanReviewOpenFindingV1] {
        &self.open_findings
    }
    pub fn receipt(&self) -> Option<&EventReceipt> {
        self.receipt.as_ref()
    }
}

#[derive(Clone, Debug)]
struct CurrentCandidate {
    origin: PlanningCurrentOriginV2,
    matrix: Arc<compiler::CompiledRecordedCoverageFacts>,
    results: BTreeMap<Sha256Digest, Arc<CurrentPlanReviewResultV2>>,
}

#[derive(Clone, Debug)]
pub struct ReviewCurrentV2 {
    project_id: ProjectId,
    generation_id: GenerationId,
    candidates: BTreeMap<PlanId, Arc<CurrentCandidate>>,
    root: Sha256Digest,
}

#[derive(Clone, Debug, Serialize)]
pub struct ReviewCurrentPacketFactsV2 {
    candidate_ref: PlanRef,
    candidate_root: Sha256Digest,
    participant_basis_root: Sha256Digest,
    review_coverage_root: Sha256Digest,
    packet: ReviewPacketV1,
    predecessor_findings: Vec<PlanReviewOpenFindingV1>,
    predecessor_batch_root: Sha256Digest,
    continuations: Vec<super::PlanReviewContinuationV1>,
    current_result: Option<CurrentPlanReviewResultV2>,
}

impl ReviewCurrentPacketFactsV2 {
    pub fn packet(&self) -> &ReviewPacketV1 {
        &self.packet
    }
    pub fn predecessor_findings(&self) -> &[PlanReviewOpenFindingV1] {
        &self.predecessor_findings
    }
    pub fn predecessor_batch_root(&self) -> &Sha256Digest {
        &self.predecessor_batch_root
    }
    pub fn current_result(&self) -> Option<&CurrentPlanReviewResultV2> {
        self.current_result.as_ref()
    }
    pub fn review_coverage_root(&self) -> &Sha256Digest {
        &self.review_coverage_root
    }
}

/// Readiness is sealed Review output; it is not Approved, selected or a lease.
#[derive(Clone, Debug, Serialize)]
pub struct ReviewCurrentReadinessV2 {
    candidate_ref: PlanRef,
    candidate_root: Sha256Digest,
    participant_basis_root: Sha256Digest,
    review_coverage_root: Sha256Digest,
    review_state_root: Sha256Digest,
    missing_packets: Vec<Sha256Digest>,
    unsatisfied_slots: Vec<ReviewSlotKeyV1>,
    open_findings: Vec<PlanReviewOpenFindingV1>,
    finding_batch_root: Sha256Digest,
    ready: bool,
}

impl ReviewCurrentReadinessV2 {
    pub fn is_ready(&self) -> bool {
        self.ready
    }
    pub fn missing_packets(&self) -> &[Sha256Digest] {
        &self.missing_packets
    }
    pub fn open_findings(&self) -> &[PlanReviewOpenFindingV1] {
        &self.open_findings
    }
    pub fn finding_batch_root(&self) -> &Sha256Digest {
        &self.finding_batch_root
    }
    pub fn review_state_root(&self) -> &Sha256Digest {
        &self.review_state_root
    }
}

impl ReviewCurrentV2 {
    /// Readable saved judgment, with typed source bindings checked but no
    /// historical candidate preparation or external supporting-output reread.
    pub fn history_conclusion(
        &self,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
    ) -> Result<Value, ReviewErrorV1> {
        payload
            .validate()
            .map_err(|error| result::declared_error(error.to_string()))?;
        let (request, result_root) = decode_result_source(event, &payload)?;
        if request.generation_id != self.generation_id || request.project_id != self.project_id {
            return Err(result::declared_error(
                "historical review belongs to another generation/Project",
            ));
        }
        Ok(
            json!({"kind":"plan_review","candidate_ref":request.candidate_ref,"slot":request.slot,
            "reviewer_reference":request.reviewer_reference,"verdict":request.verdict,"summary":request.summary,
            "findings":request.findings,"predecessor_dispositions":request.predecessor_dispositions,
            "passed_obligations":request.passed_obligations,"supporting_context":request.supporting_context,
            "previous_result_root":request.previous_result_root,"correction_reason":request.correction_reason,
            "result_root":result_root}),
        )
    }

    pub fn empty(
        project_id: ProjectId,
        generation_id: GenerationId,
    ) -> Result<Self, ReviewErrorV1> {
        let candidates = BTreeMap::new();
        let root = current_root(&project_id, &generation_id, &candidates)?;
        Ok(Self {
            project_id,
            generation_id,
            candidates,
            root,
        })
    }
    pub fn root(&self) -> &Sha256Digest {
        &self.root
    }
    pub fn generation_id(&self) -> &GenerationId {
        &self.generation_id
    }
    pub fn project_id(&self) -> &ProjectId {
        &self.project_id
    }

    fn require_origin(
        &self,
        origin: &PlanningCurrentOriginV2,
    ) -> Result<&CurrentCandidate, ReviewErrorV1> {
        let candidate = self.candidates.get(&origin.candidate().id).ok_or_else(|| {
            error(
                ReviewErrorCodeV1::CandidateOriginMismatch,
                "current Frozen matrix is absent",
            )
        })?;
        if origin.project().id != self.project_id
            || origin.generation_id() != &self.generation_id
            || candidate.origin.reference() != origin.reference()
            || candidate.origin.source_coordinate() != origin.source_coordinate()
            || candidate.origin.record().artifact().reference
                != origin.record().artifact().reference
            || candidate.origin.participant_basis().root() != origin.participant_basis().root()
        {
            return Err(error(
                ReviewErrorCodeV1::CandidateOriginMismatch,
                "Review matrix differs from the actual current Planning origin",
            ));
        }
        Ok(candidate)
    }

    pub fn packets(
        &self,
        origin: &PlanningCurrentOriginV2,
    ) -> Result<&[ReviewPacketV1], ReviewErrorV1> {
        Ok(&self.require_origin(origin)?.matrix.packets)
    }

    pub fn coverage_projection(
        &self,
        origin: &PlanningCurrentOriginV2,
    ) -> Result<CanonicalPayload, ReviewErrorV1> {
        result::declared_event_payload(&json!(self.require_origin(origin)?.matrix.as_ref()))
    }

    /// Stage the same-event Review change after a Planning Frozen stage. The
    /// matrix origin uses that event's allocated coordinate, never its digest.
    pub fn observe_frozen(
        &self,
        origin: &PlanningCurrentOriginV2,
    ) -> Result<(Self, OwnerDelta), ReviewErrorV1> {
        if origin.project().id != self.project_id || origin.generation_id() != &self.generation_id {
            return Err(error(
                ReviewErrorCodeV1::GenerationMismatch,
                "Frozen origin generation/Project differs",
            ));
        }
        let previous = self.candidates.get(&origin.candidate().id).map(Arc::as_ref);
        match (origin.record().route(), previous) {
            (PlanCandidateRouteV1::Freeze, None) if origin.review_predecessor().is_none() => {}
            (PlanCandidateRouteV1::Freeze, Some(previous))
                if origin.review_predecessor() == Some(&previous.origin.reference())
                    && previous.origin.source_coordinate().sequence()
                        < origin.source_coordinate().sequence() => {}
            (PlanCandidateRouteV1::ReviseFrozen, Some(previous))
                if origin.record().previous() == Some(&previous.origin.reference())
                    && previous.origin.source_coordinate().sequence()
                        < origin.source_coordinate().sequence() => {}
            _ => {
                return Err(error(
                    ReviewErrorCodeV1::CandidateOriginMismatch,
                    "Frozen observation does not extend the actual current Review candidate",
                ));
            }
        }
        let (satisfactions, open) = match previous {
            Some(previous) => (available_satisfactions(previous)?, open_findings(previous)),
            None => (Vec::new(), Vec::new()),
        };
        let matrix = compile_current_matrix(
            origin,
            previous.map(|candidate| compiler::PreviousRecordedCandidateFacts {
                project: candidate.origin.project(),
                candidate: candidate.origin.candidate(),
                obligations: &candidate.matrix.obligations,
            }),
            &satisfactions,
            &open,
        )?;
        let delta = OwnerDelta {
            owner: CurrentOwner::Review,
            delta_version: CURRENT_REVIEW_DELTA_VERSION,
            payload: result::declared_event_payload(&json!({
                "kind": "candidate", "candidate_ref": origin.reference(),
                "source_coordinate": origin.source_coordinate(), "review_coverage_root": matrix.review_coverage_root,
            }))?,
        };
        let mut next = self.clone();
        next.candidates.insert(
            origin.candidate().id.clone(),
            Arc::new(CurrentCandidate {
                origin: origin.clone(),
                matrix: Arc::new(matrix),
                results: BTreeMap::new(),
            }),
        );
        next.root = current_root(&next.project_id, &next.generation_id, &next.candidates)?;
        Ok((next, delta))
    }

    pub fn packet_facts(
        &self,
        origin: &PlanningCurrentOriginV2,
        packet_root: &Sha256Digest,
    ) -> Result<ReviewCurrentPacketFactsV2, ReviewErrorV1> {
        let candidate = self.require_origin(origin)?;
        let packet = candidate
            .matrix
            .packets
            .iter()
            .find(|packet| &packet.packet_root == packet_root)
            .ok_or_else(|| {
                error(
                    ReviewErrorCodeV1::ResultPacketMismatch,
                    "packet is not current",
                )
            })?;
        let predecessor_findings = predecessors_for_packet(candidate, packet);
        let predecessor_batch_root = predecessor_batch_root(
            &self.generation_id,
            &origin.reference(),
            origin.candidate_root(),
            packet,
            &predecessor_findings,
        )?;
        Ok(ReviewCurrentPacketFactsV2 {
            candidate_ref: origin.reference(),
            candidate_root: origin.candidate_root().clone(),
            participant_basis_root: origin.participant_basis().root().clone(),
            review_coverage_root: candidate.matrix.review_coverage_root.clone(),
            packet: packet.clone(),
            predecessor_findings,
            predecessor_batch_root,
            continuations: candidate
                .matrix
                .continuations
                .iter()
                .filter(|item| item.binding.disposition_slot == packet.slot)
                .cloned()
                .collect(),
            current_result: candidate
                .results
                .get(packet_root)
                .map(|row| row.as_ref().clone()),
        })
    }

    pub fn readiness(
        &self,
        origin: &PlanningCurrentOriginV2,
    ) -> Result<ReviewCurrentReadinessV2, ReviewErrorV1> {
        let candidate = self.require_origin(origin)?;
        let missing_packets = candidate
            .matrix
            .packets
            .iter()
            .filter(|packet| !candidate.results.contains_key(&packet.packet_root))
            .map(|packet| packet.packet_root.clone())
            .collect::<Vec<_>>();
        let slots = candidate
            .matrix
            .obligations
            .iter()
            .flat_map(|row| row.required_slots.iter().copied())
            .chain(candidate.matrix.packets.iter().map(|packet| packet.slot))
            .collect::<BTreeSet<_>>();
        let unsatisfied_slots = slots
            .into_iter()
            .filter(|slot| !slot_satisfied(candidate, *slot))
            .collect::<Vec<_>>();
        let open_findings = open_findings(candidate);
        let finding_batch_root = roots::declared_root(
            "keelume.plan.finding-batch.v1",
            json!({
                "generation_id": self.generation_id, "candidate_ref": origin.reference(),
                "candidate_root": origin.candidate_root(), "findings": open_findings,
            }),
        )?;
        let ready =
            missing_packets.is_empty() && unsatisfied_slots.is_empty() && open_findings.is_empty();
        Ok(ReviewCurrentReadinessV2 {
            candidate_ref: origin.reference(),
            candidate_root: origin.candidate_root().clone(),
            participant_basis_root: origin.participant_basis().root().clone(),
            review_coverage_root: candidate.matrix.review_coverage_root.clone(),
            review_state_root: self.root.clone(),
            missing_packets,
            unsatisfied_slots,
            open_findings,
            finding_batch_root,
            ready,
        })
    }

    pub fn authorize_revision(
        &self,
        origin: &PlanningCurrentOriginV2,
        replacement: &crate::planning::draft::PlanCandidateRequestV1,
    ) -> Result<PlanningCurrentRevisionAuthorizationV2, ReviewErrorV1> {
        let readiness = self.readiness(origin)?;
        let basis = replacement
            .revision_basis()
            .ok_or_else(|| result::declared_error("revision Review bindings are absent"))?;
        if !readiness.missing_packets.is_empty()
            || readiness.open_findings.is_empty()
            || basis.expected_review_state_root() != &self.root
            || basis.finding_batch_root() != &readiness.finding_batch_root
            || basis.participant_basis_root() != origin.participant_basis().root()
        {
            return Err(error(
                ReviewErrorCodeV1::InvalidPreviousEvaluation,
                "revision requires current complete review coverage, open Findings, and exact bindings",
            ));
        }
        PlanningCurrentRevisionAuthorizationV2::from_current_review(origin, replacement)
            .map_err(|error| result::declared_error(error.to_string()))
    }

    pub fn authorize_approval(
        &self,
        subject: &crate::planning::draft::CheckedCurrentPlanApprovalV2,
    ) -> Result<crate::planning::draft::PlanningCurrentApprovalAuthorizationV2, ReviewErrorV1> {
        let origin = subject.origin();
        let readiness = self.readiness(origin)?;
        if !readiness.is_ready() {
            return Err(error(
                ReviewErrorCodeV1::InvalidPreviousEvaluation,
                "approval requires actual complete current coverage and no open Findings",
            ));
        }
        let candidate = self.require_origin(origin)?;
        let roots = candidate
            .results
            .values()
            .map(|row| row.result_root().clone())
            .chain(
                candidate
                    .matrix
                    .carried
                    .iter()
                    .map(|row| row.source_result_root.clone()),
            )
            .collect();
        crate::planning::draft::PlanningCurrentApprovalAuthorizationV2::from_current_review(
            subject,
            &readiness.review_coverage_root,
            &self.root,
            &readiness.finding_batch_root,
            roots,
        )
        .map_err(|error| result::declared_error(error.to_string()))
    }
}

fn compile_current_matrix(
    origin: &PlanningCurrentOriginV2,
    previous: Option<compiler::PreviousRecordedCandidateFacts<'_>>,
    satisfactions: &[PlanReviewCarryV1],
    predecessor_findings: &[PlanReviewOpenFindingV1],
) -> Result<compiler::CompiledRecordedCoverageFacts, ReviewErrorV1> {
    let origin_root = roots::declared_root(
        "keelume/current/review-origin/v2",
        json!({
            "generation_id": origin.generation_id(), "candidate_ref": origin.reference(),
            "artifact": origin.record().artifact().reference, "candidate_root": origin.candidate_root(),
            "participant_basis_root": origin.participant_basis().root(), "author_reference": origin.author_reference(),
            "source_coordinate": origin.source_coordinate(), "event_workspace_binding_digest": origin.event_binding(),
        }),
    )?;
    let satisfactions = satisfactions
        .iter()
        .filter(|row| {
            !origin
                .changed_correspondence_obligations()
                .contains(&row.obligation_key)
        })
        .cloned()
        .collect::<Vec<_>>();
    compiler::compile_recorded_facts(
        compiler::RecordedOriginFacts {
            project: origin.project(),
            candidate: origin.candidate(),
            generation_id: origin.generation_id(),
            candidate_root: origin.candidate_root(),
            participant_basis: origin.participant_basis(),
            origin_root: &origin_root,
        },
        previous,
        &satisfactions,
        predecessor_findings,
    )
}

fn predecessors_for_packet(
    candidate: &CurrentCandidate,
    packet: &ReviewPacketV1,
) -> Vec<PlanReviewOpenFindingV1> {
    candidate
        .results
        .get(&packet.packet_root)
        .map(|row| row.open_findings.clone())
        .unwrap_or_else(|| {
            candidate
                .matrix
                .predecessor_findings
                .iter()
                .filter(|open| open.disposition_slot == packet.slot)
                .cloned()
                .collect()
        })
}

fn open_findings(candidate: &CurrentCandidate) -> Vec<PlanReviewOpenFindingV1> {
    let mut open = candidate
        .matrix
        .packets
        .iter()
        .flat_map(|packet| predecessors_for_packet(candidate, packet))
        .collect::<Vec<_>>();
    open.sort_by(|left, right| left.finding.finding_root.cmp(&right.finding.finding_root));
    open
}

fn slot_satisfied(candidate: &CurrentCandidate, slot: ReviewSlotKeyV1) -> bool {
    if candidate
        .matrix
        .packets
        .iter()
        .filter(|packet| packet.slot == slot)
        .any(|packet| {
            !candidate
                .results
                .get(&packet.packet_root)
                .is_some_and(|row| {
                    row.judgment.verdict == ReviewVerdict::Pass && row.open_findings.is_empty()
                })
        })
    {
        return false;
    }
    candidate
        .matrix
        .obligations
        .iter()
        .filter(|row| row.required_slots.contains(&slot))
        .all(|obligation| {
            candidate.matrix.carried.iter().any(|carry| {
                carry.slot == slot
                    && carry.obligation_key == obligation.key
                    && carry.obligation_root == obligation.obligation_root
            }) || candidate
                .matrix
                .packets
                .iter()
                .filter(|packet| packet.slot == slot)
                .any(|packet| {
                    candidate
                        .results
                        .get(&packet.packet_root)
                        .is_some_and(|row| {
                            row.judgment.passed_obligations.iter().any(|pass| {
                                pass.obligation_key == obligation.key
                                    && pass.obligation_root == obligation.obligation_root
                            })
                        })
                })
        })
}

fn available_satisfactions(
    candidate: &CurrentCandidate,
) -> Result<Vec<PlanReviewCarryV1>, ReviewErrorV1> {
    let mut rows = Vec::new();
    for obligation in &candidate.matrix.obligations {
        for slot in &obligation.required_slots {
            if let Some(carry) = candidate.matrix.carried.iter().find(|carry| {
                carry.slot == *slot
                    && carry.obligation_key == obligation.key
                    && carry.obligation_root == obligation.obligation_root
            }) {
                rows.push(carry.clone());
                continue;
            }
            let Some(source) = candidate
                .matrix
                .packets
                .iter()
                .filter(|packet| packet.slot == *slot)
                .filter_map(|packet| candidate.results.get(&packet.packet_root))
                .find(|row| {
                    row.judgment.passed_obligations.iter().any(|pass| {
                        pass.obligation_key == obligation.key
                            && pass.obligation_root == obligation.obligation_root
                    })
                })
            else {
                continue;
            };
            let source_event = source.receipt.as_ref().ok_or_else(|| {
                error(
                    ReviewErrorCodeV1::UpstreamContractViolation,
                    "carry requires its actual committed source receipt",
                )
            })?;
            rows.push(PlanReviewCarryV1 {
                obligation_key: obligation.key.clone(), obligation_root: obligation.obligation_root.clone(), slot: *slot,
                reviewer_reference: source.metadata.reviewer_reference.clone(),
                source_candidate_ref: source.metadata.candidate_ref.clone(), source_candidate_root: source.metadata.candidate_root.clone(),
                source_result_root: source.result_root.clone(),
                source_operation_epoch: Some(source.operation_epoch()), source_event: source_event.clone(),
                reason: "latest saved judgment explicitly passed this obligation; successor policy rechecks applicability".into(),
            });
        }
    }
    Ok(rows)
}

fn current_root(
    project_id: &ProjectId,
    generation_id: &GenerationId,
    candidates: &BTreeMap<PlanId, Arc<CurrentCandidate>>,
) -> Result<Sha256Digest, ReviewErrorV1> {
    let candidates = candidates.values().map(|candidate| json!({
        "candidate_ref": candidate.origin.reference(), "review_coverage_root": candidate.matrix.review_coverage_root,
        "results": candidate.results.values().map(|row| json!({
            "packet_root": row.metadata.packet_root, "result_root": row.result_root,
        })).collect::<Vec<_>>(),
    })).collect::<Vec<_>>();
    roots::declared_root(
        "keelume/current/review/v3",
        json!({
            "project_id": project_id, "generation_id": generation_id, "candidates": candidates,
        }),
    )
}

fn error(code: ReviewErrorCodeV1, detail: impl Into<String>) -> ReviewErrorV1 {
    ReviewErrorV1 {
        code,
        object: None,
        detail: detail.into(),
    }
}

#[derive(Clone, Debug)]
pub struct PreparedCurrentPlanReviewV2 {
    previous: ReviewCurrentV2,
    next: ReviewCurrentV2,
    request: PlanReviewRequestV2,
    result: Arc<CurrentPlanReviewResultV2>,
    delta: OwnerDelta,
    first_result: CanonicalPayload,
}

impl ReviewCurrentV2 {
    pub fn prepare_review(
        &self,
        origin: &PlanningCurrentOriginV2,
        request: &PlanReviewRequestV2,
        cut_sequence: u64,
    ) -> Result<PreparedCurrentPlanReviewV2, ReviewErrorV1> {
        self.check_request_cut(origin, request)?;
        let sequence = cut_sequence
            .checked_add(1)
            .ok_or_else(|| result::declared_error("event sequence overflow"))?;
        let (next, record) = self.stage_review(origin, request, sequence)?;
        let delta = OwnerDelta {
            owner: CurrentOwner::Review,
            delta_version: CURRENT_REVIEW_DELTA_VERSION,
            payload: result::declared_event_payload(&json!({
                "kind": "result", "request_semantics": request.semantic_projection()?,
                "sequence": sequence, "result_root": record.result_root,
            }))?,
        };
        let first_result = current_first_result(&next, &record)?;
        Ok(PreparedCurrentPlanReviewV2 {
            previous: self.clone(),
            next,
            request: request.clone(),
            result: record,
            delta,
            first_result,
        })
    }

    pub fn lookup_operation(
        &self,
        request: &PlanReviewRequestV2,
        event: Option<(&StoredEvent, &CurrentEventPayload)>,
    ) -> Result<Option<(CanonicalPayload, EventReceipt)>, ReviewErrorV1> {
        if request.generation_id != self.generation_id || request.project_id != self.project_id {
            return Err(error(
                ReviewErrorCodeV1::GenerationMismatch,
                "Review original belongs to another generation/Project",
            ));
        }
        let Some((event, payload)) = event else {
            return Ok(None);
        };
        payload
            .validate()
            .map_err(|e| result::declared_error(e.to_string()))?;
        require_current_profile(&payload.profile)?;
        if !matches!(&payload.operation_address, OperationAddress::Public(key)
                if key == &request.operation_key())
            || event.operation_id != request.operation_id
            || event.generation_id != request.generation_id
            || payload.request_fingerprint != request.request_digest()?
            || payload.route.as_str()
                != match request.route {
                    PlanReviewRouteV1::Record => "plan_review_record",
                    PlanReviewRouteV1::Correct => "plan_review_correct",
                }
        {
            return Err(error(
                ReviewErrorCodeV1::OperationConflict,
                "operation belongs to another complete original request",
            ));
        }
        let (original, result_root) = decode_result_source(event, &payload)?;
        if original.semantic_projection()? != request.semantic_projection()? {
            return Err(error(
                ReviewErrorCodeV1::OperationConflict,
                "Review complete original differs",
            ));
        }
        let review_root = &payload
            .after_roots
            .iter()
            .find(|row| row.owner == CurrentOwner::Review)
            .ok_or_else(|| result::declared_error("Review original after root is absent"))?
            .root;
        let expected = review_first_result(
            &self.project_id,
            &self.generation_id,
            review_root,
            &result_metadata(&original, event.sequence)?,
            &result_root,
        )?;
        if payload.first_result != expected {
            return Err(result::declared_error(
                "Review original first result differs from its actual event",
            ));
        }
        Ok(Some((
            payload.first_result.clone(),
            EventReceipt::from(event),
        )))
    }

    fn check_request_cut(
        &self,
        origin: &PlanningCurrentOriginV2,
        request: &PlanReviewRequestV2,
    ) -> Result<(), ReviewErrorV1> {
        self.require_origin(origin)?;
        if request.generation_id != self.generation_id || request.project_id != self.project_id {
            return Err(error(
                ReviewErrorCodeV1::GenerationMismatch,
                "Review request generation/Project differs",
            ));
        }
        if &request.expected_planning_root != origin.planning_root().as_digest()
            || &request.workspace_binding_digest != origin.current_binding()
        {
            return Err(error(
                ReviewErrorCodeV1::ResultCandidateMismatch,
                "Review request Planning/workspace bindings differ from this cut",
            ));
        }
        if request.expected_review_state_root != self.root {
            return Err(error(
                ReviewErrorCodeV1::StaleReviewRoot,
                "expected current Review root is stale",
            ));
        }
        Ok(())
    }

    /// Pure effective-state transition, shared by admission and actual delta
    /// continuation. External workspace freshness and Store rights are not here.
    fn stage_review(
        &self,
        origin: &PlanningCurrentOriginV2,
        request: &PlanReviewRequestV2,
        sequence: u64,
    ) -> Result<(Self, Arc<CurrentPlanReviewResultV2>), ReviewErrorV1> {
        let candidate = self.require_origin(origin)?;
        if request.candidate_ref != origin.reference()
            || &request.candidate_root != origin.candidate_root()
            || &request.participant_basis_root != origin.participant_basis().root()
            || request.review_coverage_root != candidate.matrix.review_coverage_root
        {
            return Err(error(
                ReviewErrorCodeV1::ResultCandidateMismatch,
                "Review request candidate/participation/coverage differs from current origin",
            ));
        }
        if sequence < 2
            || self.candidates.values().any(|candidate| {
                candidate.origin.source_coordinate().sequence() >= sequence
                    || (candidate.origin.source_coordinate().operation_epoch()
                        == request.operation_epoch
                        && candidate.origin.source_coordinate().operation_id()
                            == &request.operation_id)
                    || candidate.results.values().any(|row| {
                        row.sequence() >= sequence
                            || (row.operation_epoch() == request.operation_epoch
                                && row.operation_id() == &request.operation_id)
                    })
            })
        {
            return Err(error(
                ReviewErrorCodeV1::OperationConflict,
                "Review coordinate does not follow current cut or operation is already present",
            ));
        }
        let facts = self.packet_facts(origin, &request.packet_root)?;
        if request.slot != facts.packet.slot
            || request.predecessor_batch_root != facts.predecessor_batch_root
        {
            return Err(error(
                ReviewErrorCodeV1::ResultPacketMismatch,
                "Review request must bind the actual packet/slot and complete predecessor batch",
            ));
        }
        require_current_reviewer(candidate, request.slot, &request.reviewer_reference)?;
        match (request.route, facts.current_result.as_ref()) {
            (PlanReviewRouteV1::Record, None) => {}
            (PlanReviewRouteV1::Correct, Some(previous))
                if request.previous_result_root.as_ref() == Some(&previous.result_root)
                    && request.reviewer_reference == previous.metadata.reviewer_reference => {}
            _ => {
                return Err(error(
                    ReviewErrorCodeV1::ResultChainBroken,
                    "record needs an empty packet; correct needs its actual latest result and original reviewer",
                ));
            }
        }
        let record = Arc::new(build_current_record(
            request,
            sequence,
            &facts.packet,
            facts.predecessor_findings,
        )?);
        let mut changed = candidate.clone();
        changed
            .results
            .insert(request.packet_root.clone(), Arc::clone(&record));
        let mut next = self.clone();
        next.candidates
            .insert(request.candidate_ref.plan_id.clone(), Arc::new(changed));
        next.root = current_root(&next.project_id, &next.generation_id, &next.candidates)?;
        Ok((next, record))
    }

    /// The same reducer serves committed tail, postcommit and cold reopen. It
    /// checks the event's own before/after cut, not today's former admission.
    pub fn apply_committed_delta(
        &self,
        planning: &PlanningCurrentV2,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
    ) -> Result<Self, ReviewErrorV1> {
        payload
            .validate()
            .map_err(|e| result::declared_error(e.to_string()))?;
        require_current_profile(&payload.profile)?;
        let BeforeRoots::Initialized(before) = &payload.before_roots else {
            return Err(result::declared_error(
                "Review continuation cannot initialize the generation",
            ));
        };
        if event.protocol != keelume_model::NG_PROTOCOL
            || event.schema_version != 1
            || event.generation_id != self.generation_id
            || !matches!(&payload.operation_address, OperationAddress::Public(key)
                if key.generation_id == event.generation_id && key.operation_id == event.operation_id)
            || event.sequence < 2
            || event.previous_digest.is_none()
            || before
                .iter()
                .find(|row| row.owner == CurrentOwner::Review)
                .map(|row| &row.root)
                != Some(&self.root)
            || payload
                .after_roots
                .iter()
                .find(|row| row.owner == CurrentOwner::Planning)
                .map(|row| &row.root)
                != Some(planning.root().as_digest())
        {
            return Err(result::declared_error(
                "Review event header or source owner roots differ",
            ));
        }
        let delta = payload
            .deltas
            .iter()
            .find(|row| row.owner == CurrentOwner::Review)
            .ok_or_else(|| result::declared_error("Review delta is absent"))?;
        if delta.delta_version != CURRENT_REVIEW_DELTA_VERSION {
            return Err(result::declared_error("unsupported Review delta version"));
        }
        let object = result::declared_object(delta.payload.as_value())?;
        let get = |key| result::declared_required(object, key);
        let next = match result::declared_string(get("kind")?)? {
            "candidate" => {
                result::declared_keys(
                    object,
                    &[
                        "kind",
                        "candidate_ref",
                        "source_coordinate",
                        "review_coverage_root",
                    ],
                )?;
                if !matches!(payload.route.as_str(), "plan_freeze" | "plan_revise") {
                    return Err(result::declared_error(
                        "Review candidate delta has a non-Frozen route",
                    ));
                }
                let reference = result::declared_plan_ref(get("candidate_ref")?)?;
                let record = planning.record(&reference).ok_or_else(|| {
                    result::declared_error("actual Frozen Planning dependency is absent")
                })?;
                let origin = planning
                    .review_origin(&reference, record.workspace_binding_digest())
                    .map_err(|e| result::declared_error(e.to_string()))?;
                if origin.source_coordinate().operation_epoch()
                    != payload.operation_address.operation().operation_epoch
                    || origin.source_coordinate().operation_id() != &event.operation_id
                    || origin.source_coordinate().sequence() != event.sequence
                {
                    return Err(result::declared_error(
                        "Frozen Review source coordinate differs from actual event",
                    ));
                }
                let (next, expected_delta) = self.observe_frozen(&origin)?;
                if &expected_delta != delta {
                    return Err(result::declared_error(
                        "Frozen Review delta differs from actual continuation",
                    ));
                }
                next
            }
            "result" => {
                let (request, saved_result_root) = decode_result_source(event, &payload)?;
                let origin = planning
                    .review_origin(&request.candidate_ref, &request.workspace_binding_digest)
                    .map_err(|e| result::declared_error(e.to_string()))?;
                self.check_request_cut(&origin, &request)?;
                let (mut next, record) = self.stage_review(&origin, &request, event.sequence)?;
                if saved_result_root != record.result_root
                    || payload.first_result != current_first_result(&next, &record)?
                {
                    return Err(result::declared_error(
                        "Review committed result differs from reduced outcome",
                    ));
                }
                let changed = Arc::make_mut(
                    next.candidates
                        .get_mut(&request.candidate_ref.plan_id)
                        .expect("staged candidate"),
                );
                let stored = Arc::make_mut(
                    changed
                        .results
                        .get_mut(&request.packet_root)
                        .expect("staged result"),
                );
                stored.receipt = Some(EventReceipt::from(event));
                next
            }
            _ => return Err(result::declared_error("unsupported Review delta kind")),
        };
        if payload
            .after_roots
            .iter()
            .find(|row| row.owner == CurrentOwner::Review)
            .map(|row| &row.root)
            != Some(&next.root)
        {
            return Err(result::declared_error(
                "Review reduced root differs from actual after vector",
            ));
        }
        Ok(next)
    }
}

impl PreparedCurrentPlanReviewV2 {
    pub fn request(&self) -> &PlanReviewRequestV2 {
        &self.request
    }
    pub fn next(&self) -> &ReviewCurrentV2 {
        &self.next
    }
    pub fn delta(&self) -> &OwnerDelta {
        &self.delta
    }
    pub fn first_result(&self) -> &CanonicalPayload {
        &self.first_result
    }
    pub fn result(&self) -> &CurrentPlanReviewResultV2 {
        &self.result
    }
    pub fn event_subjects(&self) -> Vec<keelume_model::ObjectRef> {
        vec![keelume_model::ObjectRef::PlanRevision {
            plan_id: self.request.candidate_ref.plan_id.clone(),
            revision: self.request.candidate_ref.revision,
        }]
    }
    pub fn completed(
        &self,
        planning: &PlanningCurrentV2,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
    ) -> Result<(ReviewCurrentV2, EventReceipt), ReviewErrorV1> {
        let actual = self
            .previous
            .apply_committed_delta(planning, event, payload)?;
        if actual.root != self.next.root {
            return Err(result::declared_error(
                "actual Review state differs from staged result",
            ));
        }
        Ok((actual, EventReceipt::from(event)))
    }
}

fn result_root(
    project_id: &ProjectId,
    generation_id: &GenerationId,
    metadata: &ResultMetadata,
    judgment: &CurrentJudgment,
    source: &ResultSourceV3,
    predecessor_findings: &[PlanReviewOpenFindingV1],
    open_findings: &[PlanReviewOpenFindingV1],
) -> Result<Sha256Digest, ReviewErrorV1> {
    roots::declared_root(
        "keelume/current/review-result/v3",
        json!({
            "project_id": project_id, "generation_id": generation_id, "metadata": metadata,
            "judgment": judgment, "source": source,
            "predecessor_findings": predecessor_findings, "open_findings": open_findings,
        }),
    )
}

fn current_first_result(
    state: &ReviewCurrentV2,
    record: &CurrentPlanReviewResultV2,
) -> Result<CanonicalPayload, ReviewErrorV1> {
    first_result_for_root(&state.project_id, &state.generation_id, &state.root, record)
}

fn first_result_for_root(
    project_id: &ProjectId,
    generation_id: &GenerationId,
    review_root: &Sha256Digest,
    record: &CurrentPlanReviewResultV2,
) -> Result<CanonicalPayload, ReviewErrorV1> {
    review_first_result(
        project_id,
        generation_id,
        review_root,
        &record.metadata,
        &record.result_root,
    )
}

fn review_first_result(
    project_id: &ProjectId,
    generation_id: &GenerationId,
    review_root: &Sha256Digest,
    metadata: &ResultMetadata,
    result_root: &Sha256Digest,
) -> Result<CanonicalPayload, ReviewErrorV1> {
    result::declared_event_payload(&json!({
        "owner": "review", "protocol": keelume_model::NG_PROTOCOL, "schema_version": 3,
        "project_id": project_id, "generation_id": generation_id,
        "operation_epoch": metadata.coordinate.operation_epoch,
        "operation_id": metadata.coordinate.operation_id, "route": metadata.route,
        "candidate_ref": metadata.candidate_ref, "candidate_root": metadata.candidate_root,
        "participant_basis_root": metadata.participant_basis_root, "packet_root": metadata.packet_root,
        "slot": metadata.slot, "result_root": result_root, "resulting_review_state_root": review_root,
        "support_context_is_not_formal_evidence": true, "original_raw_output_retained": false,
    }))
}

fn predecessor_batch_root(
    generation_id: &GenerationId,
    candidate_ref: &PlanRef,
    candidate_root: &Sha256Digest,
    packet: &ReviewPacketV1,
    findings: &[PlanReviewOpenFindingV1],
) -> Result<Sha256Digest, ReviewErrorV1> {
    roots::declared_root(
        "keelume.plan.predecessor-batch.v1",
        json!({
            "generation_id": generation_id, "candidate_ref": candidate_ref,
            "candidate_root": candidate_root, "packet_root": packet.packet_root,
            "slot": packet.slot, "findings": findings,
        }),
    )
}

/// Complete content construction, without live-cut or previous-chain admission.
/// A checkpoint supplies its anchored predecessor batch; a live stage supplies
/// the actual current batch. Both check the same immutable Finding identities.
fn build_current_record(
    request: &PlanReviewRequestV2,
    sequence: u64,
    packet: &ReviewPacketV1,
    predecessor_findings: Vec<PlanReviewOpenFindingV1>,
) -> Result<CurrentPlanReviewResultV2, ReviewErrorV1> {
    if request.slot != packet.slot
        || request.packet_root != packet.packet_root
        || request.candidate_root != packet.candidate_root
        || request.predecessor_batch_root
            != predecessor_batch_root(
                &request.generation_id,
                &request.candidate_ref,
                &request.candidate_root,
                packet,
                &predecessor_findings,
            )?
    {
        return Err(error(
            ReviewErrorCodeV1::ResultPacketMismatch,
            "Review content differs from the packet or complete predecessor batch",
        ));
    }
    let open_findings = result::validate_recorded_result_content(
        result::RecordedResultFacts {
            generation_id: &request.generation_id,
            candidate_ref: &request.candidate_ref,
            candidate_root: &request.candidate_root,
            operation_epoch: Some(request.operation_epoch),
            operation_id: &request.operation_id,
            packet_root: &request.packet_root,
            slot: request.slot,
            reviewer_reference: &request.reviewer_reference,
            passed_obligations: &request.passed_obligations,
            findings: &request.findings,
            predecessor_dispositions: &request.predecessor_dispositions,
        },
        packet,
        &predecessor_findings,
    )?;
    let metadata = result_metadata(request, sequence)?;
    let judgment = CurrentJudgment {
        verdict: request.verdict,
        summary: request.summary.clone(),
        passed_obligations: request.passed_obligations.clone(),
        findings: request.findings.clone(),
        predecessor_dispositions: request.predecessor_dispositions.clone(),
        supporting_context: request.supporting_context.clone(),
        correction_reason: request.correction_reason.clone(),
    };
    let source = ResultSourceV3::from_request(request);
    let result_root = result_root(
        &request.project_id,
        &request.generation_id,
        &metadata,
        &judgment,
        &source,
        &predecessor_findings,
        &open_findings,
    )?;
    Ok(CurrentPlanReviewResultV2 {
        metadata,
        judgment,
        source,
        source_courier_reference: request.courier_reference.clone(),
        predecessor_findings,
        open_findings,
        result_root,
        receipt: None,
    })
}

fn result_metadata(
    request: &PlanReviewRequestV2,
    sequence: u64,
) -> Result<ResultMetadata, ReviewErrorV1> {
    Ok(ResultMetadata {
        coordinate: ResultCoordinate {
            operation_epoch: request.operation_epoch,
            operation_id: request.operation_id.clone(),
            sequence,
        },
        candidate_ref: request.candidate_ref.clone(),
        candidate_root: request.candidate_root.clone(),
        participant_basis_root: request.participant_basis_root.clone(),
        review_coverage_root: request.review_coverage_root.clone(),
        packet_root: request.packet_root.clone(),
        slot: request.slot,
        reviewer_reference: request.reviewer_reference.clone(),
        route: request.route,
        previous_result_root: request.previous_result_root.clone(),
        request_fingerprint: request.request_digest()?,
    })
}

fn require_current_profile(
    profile: &keelume_model::current::profile::CurrentProfile,
) -> Result<(), ReviewErrorV1> {
    if profile != &keelume_model::current::profile::CurrentProfile::product() {
        return Err(result::declared_error("unsupported current Review profile"));
    }
    Ok(())
}

/// The Store supplies the actual located event from the same source cut.
/// Validate its own declared bindings, not today's roots or retired raw output.
fn decode_result_source(
    event: &StoredEvent,
    payload: &CurrentEventPayload,
) -> Result<(PlanReviewRequestV2, Sha256Digest), ReviewErrorV1> {
    require_current_profile(&payload.profile)?;
    if payload.deltas.len() != 1
        || payload.deltas[0].owner != CurrentOwner::Review
        || payload.deltas[0].delta_version != CURRENT_REVIEW_DELTA_VERSION
    {
        return Err(result::declared_error(
            "Review source has a different owner delta set",
        ));
    }
    let object = result::declared_object(payload.deltas[0].payload.as_value())?;
    result::declared_keys(
        object,
        &["kind", "request_semantics", "sequence", "result_root"],
    )?;
    let get = |key| result::declared_required(object, key);
    let mut semantics = get("request_semantics")?.clone();
    let semantics_object = semantics
        .as_object_mut()
        .ok_or_else(|| result::declared_error("Review semantics must be an object"))?;
    if semantics_object
        .insert("courier_reference".into(), json!(event.actor))
        .is_some()
    {
        return Err(result::declared_error(
            "stored semantic request must exclude courier",
        ));
    }
    let request =
        PlanReviewRequestV2::from_json(result::declared_event_payload(&semantics)?.as_bytes())?;
    let BeforeRoots::Initialized(before) = &payload.before_roots else {
        return Err(result::declared_error(
            "Review result source cannot be genesis",
        ));
    };
    if event.protocol != keelume_model::NG_PROTOCOL
        || event.schema_version != 1
        || event.sequence < 2
        || event.previous_digest.is_none()
        || request.generation_id != event.generation_id
        || request.operation_id != event.operation_id
        || !matches!(&payload.operation_address, OperationAddress::Public(key)
            if key == &request.operation_key())
        || request.event_action() != event.action
        || event.subjects
            != [keelume_model::ObjectRef::PlanRevision {
                plan_id: request.candidate_ref.plan_id.clone(),
                revision: request.candidate_ref.revision,
            }]
        || !event.artifacts.is_empty()
        || result::declared_string(get("kind")?)? != "result"
        || result::declared_u64(get("sequence")?)? != event.sequence
        || request.request_digest()? != payload.request_fingerprint
        || payload.route.as_str()
            != match request.route {
                PlanReviewRouteV1::Record => "plan_review_record",
                PlanReviewRouteV1::Correct => "plan_review_correct",
            }
        || before
            .iter()
            .find(|row| row.owner == CurrentOwner::Planning)
            .map(|row| &row.root)
            != Some(&request.expected_planning_root)
        || before
            .iter()
            .find(|row| row.owner == CurrentOwner::Review)
            .map(|row| &row.root)
            != Some(&request.expected_review_state_root)
        || payload
            .after_roots
            .iter()
            .find(|row| row.owner == CurrentOwner::Planning)
            .map(|row| &row.root)
            != Some(&request.expected_planning_root)
    {
        return Err(result::declared_error(
            "Review source original, coordinate, header or declared cut differs",
        ));
    }
    Ok((request, result::declared_digest(get("result_root")?)?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReviewState {
    candidates: Vec<RawCurrentCandidate>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCurrentCandidate {
    candidate_ref: Value,
    source_coordinate: Value,
    review_coverage_root: String,
    carried: Vec<Value>,
    predecessor_findings: Vec<Value>,
    results: Vec<Value>,
}

fn decode_owner_state(state: &OwnerState) -> Result<RawReviewState, ReviewErrorV1> {
    if state.owner != CurrentOwner::Review || state.state_version != CURRENT_REVIEW_STATE_VERSION {
        return Err(result::declared_error("unsupported current Review base"));
    }
    serde_json::from_value(state.payload.as_value().clone())
        .map_err(|error| result::declared_error(error.to_string()))
}

fn require_current_reviewer(
    candidate: &CurrentCandidate,
    requested_slot: ReviewSlotKeyV1,
    requested_reviewer: &DeclaredRef,
) -> Result<(), ReviewErrorV1> {
    if crate::identity::declared_reference_is_excluded(
        candidate.origin.generation_id(),
        requested_reviewer,
        &[candidate.origin.participant_basis()],
        &[],
    )
    .map_err(result::declared_error)?
    {
        return Err(error(
            ReviewErrorCodeV1::ReviewerIsParticipant,
            "reviewer is an exact declared candidate-production participant",
        ));
    }
    for (slot, reviewer) in candidate
        .results
        .values()
        .map(|row| (row.metadata.slot, &row.metadata.reviewer_reference))
        .chain(
            candidate
                .matrix
                .carried
                .iter()
                .map(|carry| (carry.slot, &carry.reviewer_reference)),
        )
    {
        if slot == requested_slot && reviewer != requested_reviewer {
            return Err(error(
                ReviewErrorCodeV1::ResultChainBroken,
                "candidate slot cannot change reviewer",
            ));
        }
        if slot != requested_slot && reviewer == requested_reviewer {
            return Err(error(
                ReviewErrorCodeV1::ReviewerIdentityReuse,
                "one declared reviewer cannot occupy different slots",
            ));
        }
    }
    Ok(())
}

fn decode_findings(
    values: &[Value],
    generation_id: &GenerationId,
    current: &PlanRef,
) -> Result<Vec<PlanReviewOpenFindingV1>, ReviewErrorV1> {
    let findings = values.iter().map(|value| {
        let open = result::declared_object(value)?;
        result::declared_keys(open, &["finding", "disposition_slot"])?;
        let row = result::declared_object(result::declared_required(open, "finding")?)?;
        result::declared_keys(row, &["source_candidate_ref", "source_candidate_root", "source_operation_epoch", "source_operation_id",
            "source_packet_root", "reviewer_reference", "source_slot", "obligation_key", "obligation_root",
            "severity", "summary", "finding_root"])?;
        let get = |key| result::declared_required(row, key);
        let severity = match result::declared_string(get("severity")?)? {
            "minor" => keelume_model::FindingSeverity::Minor,
            "major" => keelume_model::FindingSeverity::Major,
            "blocking" => keelume_model::FindingSeverity::Blocking,
            _ => return Err(result::declared_error("unsupported retained Finding severity")),
        };
        let finding = super::RecordedPlanFindingV1 {
            source_candidate_ref: result::declared_plan_ref(get("source_candidate_ref")?)?,
            source_candidate_root: result::declared_digest(get("source_candidate_root")?)?,
            source_operation_epoch: Some(OperationEpoch::new(result::declared_u64(get("source_operation_epoch")?)?)
                .map_err(|error| result::declared_error(error.to_string()))?),
            source_operation_id: result::declared_digest(get("source_operation_id")?)?,
            source_packet_root: result::declared_digest(get("source_packet_root")?)?,
            reviewer_reference: DeclaredRef::new(result::declared_string(get("reviewer_reference")?)?)
                .map_err(|error| result::declared_error(error.to_string()))?,
            source_slot: result::declared_slot(get("source_slot")?)?,
            obligation_key: result::declared_obligation(get("obligation_key")?)?,
            obligation_root: result::declared_digest(get("obligation_root")?)?, severity,
            summary: result::declared_text(get("summary")?)?, finding_root: result::declared_digest(get("finding_root")?)?,
        };
        let draft = PlanReviewFindingDraftV1 { obligation_key: finding.obligation_key.clone(),
            obligation_root: finding.obligation_root.clone(), severity: finding.severity, summary: finding.summary.clone() };
        let expected = roots::declared_root("keelume/current/review-finding/v3", json!({
            "generation_id": generation_id, "candidate_ref": finding.source_candidate_ref,
            "candidate_root": finding.source_candidate_root, "operation_epoch": finding.source_operation_epoch,
            "operation_id": finding.source_operation_id,
            "packet_root": finding.source_packet_root, "slot": finding.source_slot,
            "reviewer_reference": finding.reviewer_reference, "finding": draft,
        }))?;
        let disposition_slot = result::declared_slot(result::declared_required(open, "disposition_slot")?)?;
        if finding.finding_root != expected || finding.source_candidate_ref.plan_id != current.plan_id
            || finding.source_candidate_ref.revision > current.revision
        { return Err(result::declared_error("retained Finding changed its original identity or source assignment")); }
        Ok(PlanReviewOpenFindingV1 { finding, disposition_slot })
    }).collect::<Result<Vec<_>, ReviewErrorV1>>()?;
    if !findings
        .windows(2)
        .all(|rows| rows[0].finding.finding_root < rows[1].finding.finding_root)
    {
        return Err(result::declared_error(
            "retained Findings must be unique and ordered",
        ));
    }
    Ok(findings)
}

fn decode_carry(
    value: &Value,
    origin: &PlanningCurrentOriginV2,
) -> Result<PlanReviewCarryV1, ReviewErrorV1> {
    let row = result::declared_object(value)?;
    result::declared_keys(
        row,
        &[
            "obligation_key",
            "obligation_root",
            "slot",
            "reviewer_reference",
            "source_candidate_ref",
            "source_candidate_root",
            "source_result_root",
            "source_operation_epoch",
            "source_event",
            "reason",
        ],
    )?;
    let get = |key| result::declared_required(row, key);
    let source_event = decode_receipt(get("source_event")?)?;
    let carry = PlanReviewCarryV1 {
        obligation_key: result::declared_obligation(get("obligation_key")?)?,
        obligation_root: result::declared_digest(get("obligation_root")?)?,
        slot: result::declared_slot(get("slot")?)?,
        reviewer_reference: DeclaredRef::new(result::declared_string(get("reviewer_reference")?)?)
            .map_err(|error| result::declared_error(error.to_string()))?,
        source_candidate_ref: result::declared_plan_ref(get("source_candidate_ref")?)?,
        source_candidate_root: result::declared_digest(get("source_candidate_root")?)?,
        source_result_root: result::declared_digest(get("source_result_root")?)?,
        source_operation_epoch: Some(
            OperationEpoch::new(result::declared_u64(get("source_operation_epoch")?)?)
                .map_err(|error| result::declared_error(error.to_string()))?,
        ),
        source_event,
        reason: result::declared_text(get("reason")?)?.as_str().to_owned(),
    };
    if carry.source_event.protocol != keelume_model::NG_PROTOCOL
        || &carry.source_event.generation_id != origin.generation_id()
        || carry.source_event.sequence < 2
        || carry.source_event.sequence >= origin.source_coordinate().sequence()
        || (carry.source_operation_epoch == Some(origin.source_coordinate().operation_epoch())
            && &carry.source_event.operation_id == origin.source_coordinate().operation_id())
        || carry.source_candidate_ref.plan_id != origin.candidate().id
        || carry.source_candidate_ref.revision >= origin.candidate().revision
    {
        return Err(result::declared_error(
            "retained carry is not a prior source in this candidate lineage",
        ));
    }
    Ok(carry)
}

fn decode_receipt(value: &Value) -> Result<EventReceipt, ReviewErrorV1> {
    let receipt = result::declared_object(value)?;
    result::declared_keys(
        receipt,
        &[
            "protocol",
            "generation_id",
            "operation_id",
            "sequence",
            "draft_digest",
            "event_digest",
        ],
    )?;
    let receipt_get = |key| result::declared_required(receipt, key);
    Ok(EventReceipt {
        protocol: result::declared_string(receipt_get("protocol")?)?.to_owned(),
        generation_id: GenerationId::new(result::declared_string(receipt_get("generation_id")?)?)
            .map_err(|error| result::declared_error(error.to_string()))?,
        operation_id: result::declared_digest(receipt_get("operation_id")?)?,
        sequence: result::declared_u64(receipt_get("sequence")?)?,
        draft_digest: result::declared_digest(receipt_get("draft_digest")?)?,
        event_digest: result::declared_digest(receipt_get("event_digest")?)?,
    })
}

/// Decode retained owner facts through the same strict semantic request and
/// result-content checks as the live producer. This does not read an event,
/// re-admit the historical request, or claim its receipt proves membership.
fn restore_current_record(
    saved: &Value,
    project_id: &ProjectId,
    generation_id: &GenerationId,
    packet: &ReviewPacketV1,
    base_sequence: u64,
) -> Result<CurrentPlanReviewResultV2, ReviewErrorV1> {
    let row = result::declared_object(saved)?;
    result::declared_keys(
        row,
        &[
            "metadata",
            "judgment",
            "source",
            "source_courier_reference",
            "predecessor_findings",
            "open_findings",
            "result_root",
            "receipt",
        ],
    )?;
    let get = |key| result::declared_required(row, key);
    let metadata = result::declared_object(get("metadata")?)?;
    let meta = |key| result::declared_required(metadata, key);
    let coordinate = result::declared_object(meta("coordinate")?)?;
    let at = |key| result::declared_required(coordinate, key);
    let judgment = result::declared_object(get("judgment")?)?;
    let judged = |key| result::declared_required(judgment, key);
    let source = result::declared_object(get("source")?)?;
    let original = |key| result::declared_required(source, key);
    let mut request_value = json!({
        "protocol": keelume_model::NG_PROTOCOL,
        "schema_version": original("request_schema_version")?,
        "project_id": project_id, "generation_id": generation_id,
        "operation_epoch": at("operation_epoch")?,
        "operation_id": at("operation_id")?, "route": meta("route")?,
        "candidate_ref": meta("candidate_ref")?, "candidate_root": meta("candidate_root")?,
        "participant_basis_root": meta("participant_basis_root")?,
        "review_coverage_root": meta("review_coverage_root")?,
        "packet_root": meta("packet_root")?, "slot": meta("slot")?,
        "reviewer_reference": meta("reviewer_reference")?,
        "workspace_binding_digest": original("workspace_binding_digest")?,
        "expected_planning_root": original("expected_planning_root")?,
        "expected_review_state_root": original("expected_review_state_root")?,
        "predecessor_batch_root": original("predecessor_batch_root")?,
        "verdict": judged("verdict")?, "summary": judged("summary")?,
        "passed_obligations": judged("passed_obligations")?, "findings": judged("findings")?,
        "predecessor_dispositions": judged("predecessor_dispositions")?,
        "supporting_context": judged("supporting_context")?,
        "courier_reference": get("source_courier_reference")?,
    });
    if result::declared_string(meta("route")?)? == "plan_review_correct" {
        request_value["previous_result_root"] = meta("previous_result_root")?.clone();
        request_value["correction_reason"] = judged("correction_reason")?.clone();
    }
    let request =
        PlanReviewRequestV2::from_json(result::declared_event_payload(&request_value)?.as_bytes())?;
    let sequence = result::declared_u64(at("sequence")?)?;
    let predecessors = decode_findings(
        result::declared_array(get("predecessor_findings")?)?,
        generation_id,
        &request.candidate_ref,
    )?;
    let mut record = build_current_record(&request, sequence, packet, predecessors)?;
    let receipt = decode_receipt(get("receipt")?)?;
    if receipt.protocol != keelume_model::NG_PROTOCOL
        || &receipt.generation_id != generation_id
        || receipt.operation_id != request.operation_id
        || receipt.sequence != sequence
        || sequence < 2
        || sequence > base_sequence
    {
        return Err(result::declared_error(
            "retained Review receipt differs from its result identity or base cut",
        ));
    }
    record.receipt = Some(receipt);
    // Also rejects unknown/omitted metadata, judgment and source fields, and
    // binds the supplied fingerprint, result root and resulting open findings
    // to their complete decoded content rather than trusting stored hashes.
    if saved != &json!(record) {
        return Err(result::declared_error(
            "retained Review result differs from its complete semantic facts",
        ));
    }
    Ok(record)
}

impl ReviewCurrentV2 {
    /// Retain complete effective result facts and their actual committed
    /// receipts. Store must bind the complete payload in its checked base (and
    /// retirement B content digest); receipt bytes are not semantic after-roots.
    pub fn owner_state(&self) -> Result<OwnerState, ReviewErrorV1> {
        if self
            .candidates
            .values()
            .any(|candidate| candidate.results.values().any(|row| row.receipt.is_none()))
        {
            return Err(result::declared_error(
                "uncommitted Review result cannot become retained owner facts",
            ));
        }
        let candidates = self
            .candidates
            .values()
            .map(|candidate| {
                json!({
                    "candidate_ref": candidate.origin.reference(),
                    "source_coordinate": candidate.origin.source_coordinate(),
                    "review_coverage_root": candidate.matrix.review_coverage_root,
                    "carried": candidate.matrix.carried,
                    "predecessor_findings": candidate.matrix.predecessor_findings,
                    "results": candidate.results.values().map(Arc::as_ref).collect::<Vec<_>>(),
                })
            })
            .collect::<Vec<_>>();
        Ok(OwnerState {
            owner: CurrentOwner::Review,
            state_version: CURRENT_REVIEW_STATE_VERSION,
            root: self.root.clone(),
            payload: result::declared_event_payload(&json!({"candidates": candidates}))?,
        })
    }

    /// Independently restore necessary facts from the checked base payload.
    /// Original result events, prior live roots and retired supporting outputs
    /// are not reacquired or re-admitted. Receipt identity is checked here;
    /// receipt digest integrity/membership relies on the Store-bound base bytes.
    pub fn from_owner_state(
        planning: &PlanningCurrentV2,
        base_sequence: u64,
        state: &OwnerState,
    ) -> Result<Self, ReviewErrorV1> {
        if base_sequence == 0 {
            return Err(result::declared_error(
                "Review base sequence must be positive",
            ));
        }
        let raw = decode_owner_state(state)?;
        let mut next = Self::empty(
            planning.project().id.clone(),
            planning.generation_id().clone(),
        )?;
        let mut last_plan = None;
        let mut result_sequences = BTreeSet::new();
        let mut result_operations = BTreeSet::new();
        for saved in raw.candidates {
            let reference = result::declared_plan_ref(&saved.candidate_ref)?;
            if last_plan
                .as_ref()
                .is_some_and(|previous| previous >= &reference.plan_id)
            {
                return Err(result::declared_error(
                    "current Review candidates must be unique and ordered",
                ));
            }
            last_plan = Some(reference.plan_id.clone());
            let planning_record = planning.record(&reference).ok_or_else(|| {
                result::declared_error(
                    "current Review candidate lacks its actual Planning artifact",
                )
            })?;
            let origin = planning
                .retained_review_origin(&reference, planning_record.workspace_binding_digest())
                .map_err(|error| result::declared_error(error.to_string()))?;
            if saved.source_coordinate != json!(origin.source_coordinate())
                || origin.source_coordinate().sequence() > base_sequence
            {
                return Err(result::declared_error(
                    "Review base source coordinate differs from Planning or exceeds its cut",
                ));
            }
            let carried = saved
                .carried
                .iter()
                .map(|value| decode_carry(value, &origin))
                .collect::<Result<Vec<_>, _>>()?;
            let incoming =
                decode_findings(&saved.predecessor_findings, &next.generation_id, &reference)?;
            let previous = planning
                .review_predecessor(&reference)
                .map_err(|error| result::declared_error(error.to_string()))?;
            if previous.is_none() && (!carried.is_empty() || !incoming.is_empty()) {
                return Err(result::declared_error(
                    "initial current Review source cannot have predecessor evidence",
                ));
            }
            let prior_obligations = previous
                .map(|record| {
                    compiler::recorded_obligation_rows(planning.project(), record.candidate())
                })
                .transpose()?;
            let previous_facts =
                previous
                    .zip(prior_obligations.as_ref())
                    .map(
                        |(record, obligations)| compiler::PreviousRecordedCandidateFacts {
                            project: planning.project(),
                            candidate: record.candidate(),
                            obligations,
                        },
                    );
            let matrix = compile_current_matrix(&origin, previous_facts, &carried, &incoming)?;
            if matrix.review_coverage_root
                != Sha256Digest::new(saved.review_coverage_root)
                    .map_err(|error| result::declared_error(error.to_string()))?
                || matrix.carried != carried
                || matrix.predecessor_findings != incoming
            {
                return Err(result::declared_error(
                    "Review base matrix is not its current content projection",
                ));
            }
            let mut candidate = CurrentCandidate {
                origin,
                matrix: Arc::new(matrix),
                results: BTreeMap::new(),
            };
            let mut last_packet = None;
            for saved_result in saved.results {
                let row = result::declared_object(&saved_result)?;
                let metadata =
                    result::declared_object(result::declared_required(row, "metadata")?)?;
                let packet_root =
                    result::declared_digest(result::declared_required(metadata, "packet_root")?)?;
                let packet = candidate
                    .matrix
                    .packets
                    .iter()
                    .find(|packet| packet.packet_root == packet_root)
                    .ok_or_else(|| {
                        result::declared_error(
                            "effective Review result targets an absent current packet",
                        )
                    })?;
                let record = restore_current_record(
                    &saved_result,
                    &next.project_id,
                    &next.generation_id,
                    packet,
                    base_sequence,
                )?;
                let metadata = &record.metadata;
                if metadata.candidate_ref != candidate.origin.reference()
                    || &metadata.candidate_root != candidate.origin.candidate_root()
                    || &metadata.participant_basis_root
                        != candidate.origin.participant_basis().root()
                    || metadata.review_coverage_root != candidate.matrix.review_coverage_root
                    || record.sequence() <= candidate.origin.source_coordinate().sequence()
                    || !result_sequences.insert(record.sequence())
                    || !result_operations
                        .insert((record.operation_epoch(), record.operation_id().clone()))
                    || last_packet
                        .as_ref()
                        .is_some_and(|previous| previous >= &packet_root)
                {
                    return Err(result::declared_error(
                        "effective Review facts differ from their current candidate or base cut",
                    ));
                }
                last_packet = Some(packet_root.clone());
                if metadata.route == PlanReviewRouteV1::Record {
                    let expected = candidate
                        .matrix
                        .predecessor_findings
                        .iter()
                        .filter(|finding| finding.disposition_slot == packet.slot)
                        .cloned()
                        .collect::<Vec<_>>();
                    if record.predecessor_findings != expected {
                        return Err(result::declared_error(
                            "record predecessor content differs from the candidate's initial batch",
                        ));
                    }
                }
                candidate.results.insert(packet_root, Arc::new(record));
            }
            for row in candidate.results.values() {
                require_current_reviewer(
                    &candidate,
                    row.metadata.slot,
                    &row.metadata.reviewer_reference,
                )?;
            }
            for carry in &candidate.matrix.carried {
                require_current_reviewer(&candidate, carry.slot, &carry.reviewer_reference)?;
            }
            next.candidates
                .insert(reference.plan_id, Arc::new(candidate));
        }
        if next.candidates.values().any(|candidate| {
            result_operations.contains(&(
                candidate.origin.source_coordinate().operation_epoch(),
                candidate.origin.source_coordinate().operation_id().clone(),
            )) || result_sequences.contains(&candidate.origin.source_coordinate().sequence())
        }) {
            return Err(result::declared_error(
                "retained Review result overlaps a Frozen source coordinate",
            ));
        }
        if !planning
            .latest_records()
            .filter(|record| record.candidate().state == keelume_model::DeclarationState::Frozen)
            .map(|record| &record.candidate().id)
            .eq(next.candidates.keys())
        {
            return Err(result::declared_error(
                "Review base must cover exactly the latest Frozen Planning candidates",
            ));
        }
        next.root = current_root(&next.project_id, &next.generation_id, &next.candidates)?;
        if next.root != state.root {
            return Err(result::declared_error(
                "current Review base root differs from content",
            ));
        }
        Ok(next)
    }
}

#[cfg(test)]
mod retained_contract {
    use super::*;

    fn retained_result_test_observation() -> (
        ProjectId,
        GenerationId,
        ReviewPacketV1,
        PlanReviewRequestV2,
        CurrentPlanReviewResultV2,
    ) {
        let project = crate::review::pure_test_support::project();
        let plan = crate::review::pure_test_support::plan_with_work_packages(1, None, Vec::new());
        let matrix = crate::review::pure_test_support::matrix_values(&project, &plan);
        let packet = matrix.packets()[0].clone();
        let digest = |digit| crate::review::pure_test_support::digest(digit);
        let generation = GenerationId::new(digest('a').as_str()).unwrap();
        let reference = PlanRef {
            plan_id: plan.id,
            revision: plan.revision,
        };
        let request = PlanReviewRequestV2::from_json(&serde_json::to_vec(&json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":3,"operation_epoch":2,
            "generation_id":generation,"project_id":project.id,"operation_id":digest('b'),
            "route":"plan_review_record","workspace_binding_digest":digest('1'),
            "candidate_ref":reference,"candidate_root":packet.candidate_root,
            "participant_basis_root":digest('2'),"review_coverage_root":digest('3'),
            "packet_root":packet.packet_root,"slot":packet.slot,
            "reviewer_reference":"independent-reviewer","courier_reference":"original-courier",
            "expected_planning_root":digest('4'),"expected_review_state_root":digest('5'),
            "predecessor_batch_root":predecessor_batch_root(&generation,&reference,&packet.candidate_root,&packet,&[]).unwrap(),
            "verdict":"pass","summary":"Complete assigned result-content observation",
            "passed_obligations":packet.obligations.iter().map(|row| json!({
                "obligation_key":row.key,"obligation_root":row.obligation_root,
            })).collect::<Vec<_>>(),
            "findings":[],"predecessor_dispositions":[],"supporting_context":[],
        })).unwrap()).unwrap();
        let mut record = build_current_record(&request, 4, &packet, Vec::new()).unwrap();
        // Caller-observed receipt for direct content checks only. No Store chain,
        // durability, admission or public-lifecycle result is asserted by this test.
        record.receipt = Some(EventReceipt {
            protocol: keelume_model::NG_PROTOCOL.into(),
            generation_id: generation.clone(),
            operation_id: request.operation_id.clone(),
            sequence: 4,
            draft_digest: digest('c'),
            event_digest: digest('d'),
        });
        (project.id, generation, packet, request, record)
    }

    #[test]
    fn retained_review_result_is_self_contained_and_rejects_damaged_facts() {
        let (project, generation, packet, _, original) = retained_result_test_observation();
        let saved = json!(original);
        let restore =
            |value: &Value| restore_current_record(value, &project, &generation, &packet, 7);
        let restored = restore(&saved).unwrap();
        assert_eq!(json!(restored), saved);
        assert_eq!(restored.receipt(), original.receipt());
        // No StoredEvent, historical locator or raw-output input exists here.
        for variant in 0..15 {
            let mut damaged = saved.clone();
            match variant {
                0 => {
                    damaged.as_object_mut().unwrap().remove("source");
                }
                1 => damaged["judgment"]["summary"] = json!("Changed conclusion with old root"),
                2 => {
                    damaged["metadata"]["request_fingerprint"] =
                        json!(crate::review::pure_test_support::digest('e'))
                }
                3 => {
                    damaged["source"]["expected_review_state_root"] =
                        json!(crate::review::pure_test_support::digest('e'))
                }
                4 => damaged["receipt"] = Value::Null,
                5 => {
                    damaged["receipt"]["operation_id"] =
                        json!(crate::review::pure_test_support::digest('e'))
                }
                6 => {
                    damaged["receipt"]["generation_id"] =
                        json!(crate::review::pure_test_support::digest('e'))
                }
                7 => damaged["receipt"]["sequence"] = json!(8),
                8 => damaged["receipt"]["protocol"] = json!("retired-protocol"),
                9 => {
                    damaged["judgment"]["passed_obligations"]
                        .as_array_mut()
                        .unwrap()
                        .pop();
                }
                10 => damaged["source"]["unknown"] = json!(true),
                11 => {
                    damaged["metadata"]["coordinate"]
                        .as_object_mut()
                        .unwrap()
                        .remove("operation_epoch");
                }
                12 => damaged["metadata"]["coordinate"]["operation_epoch"] = json!(0),
                13 => damaged["metadata"]["coordinate"]["operation_epoch"] = json!(3),
                14 => damaged["source"]["request_schema_version"] = json!(2),
                _ => unreachable!(),
            }
            assert!(restore(&damaged).is_err(), "retained fact damage {variant}");
        }
        assert!(restore_current_record(&saved, &project, &generation, &packet, 3).is_err());
    }

    #[test]
    fn retained_review_semantic_root_is_recomputed_but_receipt_membership_is_external() {
        let (project, generation, packet, _, original) = retained_result_test_observation();
        let mut changed = original.clone();
        changed.source.expected_review_state_root = crate::review::pure_test_support::digest('e');
        assert_ne!(
            result_root(
                &project,
                &generation,
                &changed.metadata,
                &changed.judgment,
                &changed.source,
                &changed.predecessor_findings,
                &changed.open_findings
            )
            .unwrap(),
            original.result_root
        );
        // A well-shaped digest replacement is deliberately not a historical
        // membership proof. Store's base/content binding must reject changed bytes.
        let mut altered_envelope = json!(original);
        altered_envelope["receipt"]["event_digest"] =
            json!(crate::review::pure_test_support::digest('f'));
        let decoded =
            restore_current_record(&altered_envelope, &project, &generation, &packet, 7).unwrap();
        assert_eq!(decoded.result_root(), original.result_root());
        assert_ne!(decoded.receipt(), original.receipt());
    }

    #[test]
    fn current_review_requires_explicit_epoch_and_binds_it_in_complete_semantics() {
        let (project, generation, packet, request, original) = retained_result_test_observation();
        let wire = json!(request);
        let decode =
            |value: &Value| PlanReviewRequestV2::from_json(&serde_json::to_vec(value).unwrap());
        for invalid in [
            Value::Null,
            json!(0),
            json!(-1),
            json!(1.5),
            json!("2"),
            json!(true),
        ] {
            let mut changed = wire.clone();
            changed["operation_epoch"] = invalid;
            assert!(decode(&changed).is_err());
        }
        let mut missing = wire.clone();
        missing.as_object_mut().unwrap().remove("operation_epoch");
        assert!(decode(&missing).is_err());
        let mut retired_schema = wire.clone();
        retired_schema["schema_version"] = json!(2);
        assert!(decode(&retired_schema).is_err());

        let mut another_epoch = wire;
        another_epoch["operation_epoch"] = json!(3);
        let changed = decode(&another_epoch).unwrap();
        assert_eq!(request.operation_id(), changed.operation_id());
        assert_ne!(request.operation_key(), changed.operation_key());
        assert_ne!(
            request.request_digest().unwrap(),
            changed.request_digest().unwrap()
        );
        let mut record =
            build_current_record(&changed, original.sequence(), &packet, Vec::new()).unwrap();
        record.receipt = original.receipt.clone();
        assert_ne!(record.result_root(), original.result_root());
        assert_eq!(record.operation_epoch().get(), 3);
        let restored =
            restore_current_record(&json!(record), &project, &generation, &packet, 7).unwrap();
        assert_eq!(restored.operation_epoch(), changed.operation_epoch());
        let first = first_result_for_root(
            &project,
            &generation,
            &crate::review::pure_test_support::digest('e'),
            &record,
        )
        .unwrap();
        assert_eq!(first.as_value()["operation_epoch"], json!(3));
    }

    #[test]
    fn current_review_finding_sources_remain_distinct_across_epochs() {
        let (project, generation, packet, mut request, _) = retained_result_test_observation();
        let obligation = request.passed_obligations.remove(0);
        request.verdict = ReviewVerdict::ChangesRequested;
        request.findings.push(PlanReviewFindingDraftV1 {
            obligation_key: obligation.obligation_key,
            obligation_root: obligation.obligation_root,
            severity: keelume_model::FindingSeverity::Major,
            summary: ValidatedText::new("Same finding text at a distinct operation epoch").unwrap(),
        });
        let original = build_current_record(&request, 4, &packet, Vec::new()).unwrap();
        request.operation_epoch = OperationEpoch::new(3).unwrap();
        let mut changed = build_current_record(&request, 4, &packet, Vec::new()).unwrap();
        assert_eq!(original.operation_id(), changed.operation_id());
        assert_ne!(
            original.open_findings[0].finding.finding_root,
            changed.open_findings[0].finding.finding_root
        );
        let encoded = json!(changed.open_findings);
        let restored = decode_findings(
            encoded.as_array().unwrap(),
            &generation,
            &request.candidate_ref,
        )
        .unwrap();
        assert_eq!(restored, changed.open_findings);
        for variant in 0..3 {
            let mut damaged = encoded.clone();
            match variant {
                0 => {
                    damaged[0]["finding"]
                        .as_object_mut()
                        .unwrap()
                        .remove("source_operation_epoch");
                }
                1 => damaged[0]["finding"]["source_operation_epoch"] = json!(0),
                2 => damaged[0]["finding"]["source_operation_epoch"] = json!(4),
                _ => unreachable!(),
            }
            assert!(
                decode_findings(
                    damaged.as_array().unwrap(),
                    &generation,
                    &request.candidate_ref
                )
                .is_err()
            );
        }
        // The retained receipt remains a synthetic content observation, not chain proof.
        changed.receipt = Some(EventReceipt {
            protocol: keelume_model::NG_PROTOCOL.into(),
            generation_id: generation.clone(),
            operation_id: request.operation_id.clone(),
            sequence: 4,
            draft_digest: crate::review::pure_test_support::digest('c'),
            event_digest: crate::review::pure_test_support::digest('d'),
        });
        let restored =
            restore_current_record(&json!(changed), &project, &generation, &packet, 7).unwrap();
        assert_eq!(restored.open_findings, changed.open_findings);
    }
}

impl ReviewCurrentV2 {
    /// Mechanical coordinates for an exact retained result/Finding selection.
    pub fn issue_reference_for_result(
        &self,
        planning: &PlanningCurrentV2,
        candidate: &keelume_model::PlanRef,
        result_root: &keelume_model::Sha256Digest,
        finding_root: &keelume_model::Sha256Digest,
    ) -> Result<Option<crate::planning::draft::IssueReferenceV1>, ReviewErrorV1> {
        use crate::planning::draft::{IssueReferenceCoordinateV1, IssueReferenceV1};
        let Some(current) = self.candidates.get(&candidate.plan_id) else {
            return Ok(None);
        };
        let Some(row) = current.results.values().find(|row| {
            row.metadata.candidate_ref == *candidate && row.result_root == *result_root
        }) else {
            return Ok(None);
        };
        let reference = IssueReferenceV1::PlanReviewFinding {
            candidate: candidate.clone(),
            candidate_root: row.metadata.candidate_root.clone(),
            result_root: result_root.clone(),
            finding_root: finding_root.clone(),
            result_coordinate: IssueReferenceCoordinateV1 {
                operation_epoch: row.metadata.coordinate.operation_epoch,
                operation_id: row.metadata.coordinate.operation_id.clone(),
                sequence: row.metadata.coordinate.sequence,
            },
        };
        Ok(self
            .issue_reference_facts(planning, &reference)?
            .map(|_| reference))
    }

    /// Only a genuinely retained original result can admit a new reference.
    /// An unavailable old result is not an inferred closed Finding.
    pub fn issue_reference_facts(
        &self,
        planning: &PlanningCurrentV2,
        reference: &crate::planning::draft::IssueReferenceV1,
    ) -> Result<Option<crate::planning::draft::IssueReferenceFactsV1>, ReviewErrorV1> {
        use crate::planning::draft::{IssueReferenceFactsV1, IssueReferenceV1};
        if planning.project().id != self.project_id
            || planning.generation_id() != &self.generation_id
        {
            return Err(result::declared_error(
                "Issue reference Review/Planning identities differ",
            ));
        }
        let IssueReferenceV1::PlanReviewFinding {
            candidate,
            candidate_root,
            result_coordinate,
            result_root,
            finding_root,
        } = reference
        else {
            return Ok(None);
        };
        let Some(current) = self.candidates.get(&candidate.plan_id) else {
            return Ok(None);
        };
        let original = current.results.values().find(|row| {
            row.metadata.candidate_ref == *candidate
                && row.metadata.candidate_root == *candidate_root
                && row.metadata.coordinate.operation_epoch == result_coordinate.operation_epoch
                && row.metadata.coordinate.operation_id == result_coordinate.operation_id
                && row.metadata.coordinate.sequence == result_coordinate.sequence
                && row.result_root == *result_root
                && row.receipt.is_some()
                && row.open_findings.iter().any(|open| {
                    open.finding.finding_root == *finding_root
                        && open.finding.source_candidate_ref == *candidate
                        && open.finding.source_candidate_root == *candidate_root
                        && open.finding.source_operation_epoch
                            == Some(result_coordinate.operation_epoch)
                        && open.finding.source_operation_id == result_coordinate.operation_id
                })
        });
        if original.is_none() {
            return Ok(None);
        }
        let status = result::declared_event_payload(&json!({
            "review_state_root":self.root,
            "finding_root":finding_root,
            "open":open_findings(current).iter().any(|row| row.finding.finding_root == *finding_root)
        }))?;
        Ok(Some(IssueReferenceFactsV1 {
            project_id: self.project_id.clone(),
            generation_id: self.generation_id.clone(),
            planning_root: planning.root().as_digest().clone(),
            owner_root: self.root.clone(),
            reference: reference.clone(),
            current_status: Some(status),
        }))
    }
}
