//! Pure WorkPackage review admission and Finding continuity on the one WorkPackage fold.
use super::live::*;
use super::live_basis::{WorkPackageFactOutputV2, local_reference};
use super::live_policy::digest;
use super::{
    WorkPackageSpecErrorCodeV1 as Code, WorkPackageSpecErrorV1 as Error,
    WorkPackageSpecReviewSlotV1 as Slot,
};
use keelume_model::event::{EventReceipt, OperationAddress, StoredEvent};
use keelume_model::{DeclarationState, ReviewVerdict, Sha256Digest, WorkPackageSpecRef};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

impl WorkPackageCurrentV2 {
    pub(super) fn validate_review_event_header(
        &self,
        event: &StoredEvent,
        payload: &keelume_model::current::CurrentEventPayload,
        review: &WorkPackageReviewRecordV1,
    ) -> Result<(), Error> {
        let saved = &review.conclusion;
        let action = match saved.route {
            WorkPackageReviewRouteV1::Record => "keelume.work_package.review.recorded.v1",
            WorkPackageReviewRouteV1::Correct => "keelume.work_package.review.corrected.v1",
        };
        if event.action.as_str() != action
            || !matches!(&payload.operation_address, OperationAddress::Public(key)
                if key == &saved.operation_key(&self.generation_id))
            || event.operation_id != saved.operation_id
            || event.sequence != saved.sequence
            || event.actor != saved.courier_reference
            || payload.request_fingerprint != saved.request_fingerprint
            || payload.route.as_str() != current_review_route(saved.route)
            || !payload
                .deltas
                .iter()
                .map(|row| row.owner)
                .eq([keelume_model::current::profile::CurrentOwner::WorkPackage])
            || !event.artifacts.is_empty()
            || event.subjects
                != [keelume_model::ObjectRef::WorkPackageSpecRevision {
                    work_package_id: saved.candidate_ref.work_package_id.clone(),
                    revision: saved.candidate_ref.revision,
                }]
        {
            return Err(error(
                Code::InvalidEvent,
                "committed WorkPackage review header, original coordinate or joined effects differ",
            ));
        }
        Ok(())
    }

    pub fn lookup_review_operation(
        &self,
        request: &WorkPackageReviewRequestV1,
        event: Option<(&StoredEvent, &keelume_model::current::CurrentEventPayload)>,
    ) -> Result<Option<(keelume_model::canonical::CanonicalPayload, EventReceipt)>, Error> {
        if request.generation_id != self.generation_id || request.project_id != self.project.id {
            return Err(error(
                Code::BasisMismatch,
                "WorkPackage review lookup generation or Project differs",
            ));
        }
        let Some((event, payload)) = event else {
            return Ok(None);
        };
        let payload = self.checked_current_payload(event, payload)?;
        // This fingerprint is the existing WorkPackage-owned semantic projection:
        // courier substitution is equivalent; the complete logical request is not.
        if !matches!(&payload.operation_address, OperationAddress::Public(key) if key == &request.operation_key())
            || event.operation_id != request.operation_id
            || payload.request_fingerprint != request.request_digest()?
            || payload.route.as_str() != current_review_route(request.route)
        {
            return Err(error(
                Code::OperationConflict,
                "operation belongs to different complete WorkPackage review semantics",
            ));
        }
        let delta = payload
            .deltas
            .iter()
            .find(|row| row.owner == keelume_model::current::profile::CurrentOwner::WorkPackage)
            .ok_or_else(|| {
                error(
                    Code::InvalidEvent,
                    "located WorkPackage review lacks its owner delta",
                )
            })?;
        if delta.delta_version != 8 {
            return Err(error(
                Code::InvalidEvent,
                "located WorkPackage review has unsupported delta version",
            ));
        }
        let value = delta.payload.as_value();
        super::live_replay::require_work_package_encoding(value)?;
        let row = super::live_codec::object(
            value,
            &["work_package_encoding", "kind", "record", "transition"],
        )?;
        if row["kind"] != "review" {
            return Err(error(
                Code::OperationConflict,
                "operation belongs to another WorkPackage route",
            ));
        }
        let review = super::live_review_wire::current_review(&row["record"])?;
        self.validate_review_event_header(event, &payload, &review)?;
        if review.conclusion.candidate_ref != request.candidate_ref
            || review.conclusion.candidate_root != request.candidate_root
            || review.conclusion.participant_basis_root != request.participant_basis_root
            || review.conclusion.coverage_root != request.coverage_root
            || review.conclusion.packet_root != request.packet_root
            || review.conclusion.slot != request.slot
            || review.conclusion.reviewer_reference != request.reviewer_reference
        {
            return Err(error(
                Code::InvalidEvent,
                "located WorkPackage review conclusion differs from the matching original fingerprint",
            ));
        }
        let root = &payload
            .after_roots
            .iter()
            .find(|row| row.owner == keelume_model::current::profile::CurrentOwner::WorkPackage)
            .ok_or_else(|| {
                error(
                    Code::InvalidEvent,
                    "located WorkPackage review result lacks its owner root",
                )
            })?
            .root;
        if payload.first_result
            != current_review_result_at(&self.generation_id, &self.project.id, root, &review)?
        {
            return Err(error(
                Code::InvalidEvent,
                "located WorkPackage review first result differs from its committed original",
            ));
        }
        Ok(Some((
            payload.first_result.clone(),
            EventReceipt::from(event),
        )))
    }
    pub fn prepare_review(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        request: &WorkPackageReviewRequestV1,
        observation: WorkPackageAdmissionObservationV1,
    ) -> Result<PreparedWorkPackageReviewCurrentV2, Error> {
        self.prepare_review_inner(planning, request, observation, None)
    }

    /// Only the public proposal producer consumes this one-shot value. Writer
    /// admission calls prepare_review and acquires its own current-cut facts.
    pub fn prepare_review_with_facts(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        request: &WorkPackageReviewRequestV1,
        observation: WorkPackageAdmissionObservationV1,
        facts: WorkPackageReviewAdmissionFactsV2,
    ) -> Result<PreparedWorkPackageReviewCurrentV2, Error> {
        self.prepare_review_inner(planning, request, observation, Some(facts))
    }

    fn prepare_review_inner(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        request: &WorkPackageReviewRequestV1,
        observation: WorkPackageAdmissionObservationV1,
        prepared_facts: Option<WorkPackageReviewAdmissionFactsV2>,
    ) -> Result<PreparedWorkPackageReviewCurrentV2, Error> {
        self.validate_selection(planning)?;
        if observation.observed_at_unix_ms.is_some() {
            return Err(error(
                Code::InvalidRequest,
                "WorkPackage review does not admit decision-time observations",
            ));
        }
        if request.expected_work_package_root != self.root
            || &request.expected_planning_root != planning.root().as_digest()
        {
            return Err(error(
                Code::StaleStateRoot,
                "WorkPackage review owner roots are stale",
            ));
        }
        if observation.workspace_binding.project_id != self.project.id
            || request.workspace_binding_digest
                != super::roots::workspace_binding_digest(&observation.workspace_binding)?
        {
            return Err(error(
                Code::WorkspaceAuthority,
                "WorkPackage review workspace binding differs",
            ));
        }
        if observation.prefix_sequence == 0
            || observation.prefix_sequence.checked_add(1).is_none()
            || self.work_packages.values().any(|track| {
                track.head().coordinate().sequence > observation.prefix_sequence
                    || (track.head().coordinate().operation_epoch == request.operation_epoch
                        && track.head().coordinate().operation_id == request.operation_id)
                    || track.head().reviews.iter().any(|review| {
                        review.conclusion.sequence > observation.prefix_sequence
                            || (review.conclusion.operation_epoch == request.operation_epoch
                                && review.conclusion.operation_id == request.operation_id)
                    })
            })
            || self.selection.as_ref().is_some_and(|selection| {
                selection.coordinate.sequence > observation.prefix_sequence
            })
        {
            return Err(error(
                Code::OperationConflict,
                "invalid WorkPackage review writer cut or retained operation; resolve the actual original first",
            ));
        }
        let row = self.record(&request.candidate_ref).ok_or_else(|| {
            error(
                Code::WorkPackageSpecOriginMismatch,
                "necessary WorkPackage review candidate is absent",
            )
        })?;
        let current_revision = self
            .latest(&request.candidate_ref.work_package_id)
            .is_some_and(|head| head.reference() == row.reference());
        let current_selection = self.selection.as_ref().is_some_and(|selection| {
            selection.selected_plan == row.metadata.plan_ref
                && selection.coordinate == row.metadata.selection_coordinate
                && selection.occurrence_root == row.metadata.selection_occurrence_root
        });
        let policy = row.review_policy(Some(request))?;
        // Missing admission needs this exact slot's packet, not a repeated all-slot read.
        // A producer's policy(None) is not retained: pending request Findings
        // above must contribute their actual interaction-blocked carry keys.
        let facts = if let Some(prepared) = prepared_facts {
            if prepared.generation_id != self.generation_id
                || prepared.project_id != self.project.id
                || prepared.work_package_root != self.root
                || prepared.candidate_ref != request.candidate_ref
                || prepared.slot != request.slot
            {
                return Err(error(
                    Code::ReviewPacketMismatch,
                    "prepared WorkPackage review facts differ from this exact owner/candidate/slot",
                ));
            }
            prepared
        } else {
            self.admission_facts_at_cut(row, &policy, request.slot)?
        };
        admit_review_subject(
            &self.review_subject(row),
            current_revision,
            current_selection,
            &facts.packet_root,
            &facts.predecessor_batch_root,
            request,
        )?;
        let carries = policy.submission_carries(request, &facts.predecessor_findings)?;
        admit_review_slot(
            &policy,
            &row.reviewer_occupancy,
            facts.current_result.as_ref(),
            request,
        )?;
        let record = WorkPackageReviewRecordV1 {
            conclusion: WorkPackageReviewConclusionV2::from_admitted(request, &observation)?,
            result: build_result(
                &facts.assigned,
                &facts.packet_root,
                &facts.predecessor_findings,
                request,
                &carries,
            )?,
        };
        let checked = super::live_review_wire::current_review(&json!(record))?;
        if checked != record {
            return Err(error(
                Code::InvalidEvent,
                "WorkPackage review conclusion decoding differs from complete admission",
            ));
        }
        let next = self.reduce_review(&record)?;
        let delta = keelume_model::current::OwnerDelta {
            owner: keelume_model::current::profile::CurrentOwner::WorkPackage,
            delta_version: 8,
            payload: super::live_codec::payload(
                &json!({"work_package_encoding":super::live_replay::WORK_PACKAGE_ENCODING,"kind":"review","record":record,"transition":next.transition_value(self)}),
            )?,
        };
        let first_result = current_review_result(&next, &record)?;
        Ok(PreparedWorkPackageReviewCurrentV2 {
            previous: self.clone(),
            next,
            request: request.clone(),
            observation,
            record,
            delta,
            first_result,
        })
    }

    pub(super) fn reduce_review(&self, review: &WorkPackageReviewRecordV1) -> Result<Self, Error> {
        let saved = &review.conclusion;
        let row = self
            .latest(&saved.candidate_ref.work_package_id)
            .ok_or_else(|| {
                error(
                    Code::WorkPackageSpecOriginMismatch,
                    "committed WorkPackage review candidate is absent",
                )
            })?;
        if row.reference() != &saved.candidate_ref
            || row.candidate().state != DeclarationState::Frozen
            || !row.coverage.required_slots.contains(&saved.slot)
            || &saved.candidate_root != row.candidate_content_root()
            || &saved.participant_basis_root != row.participant_basis.root()
            || &saved.coverage_root != row.coverage.root()
            || saved.sequence <= row.coordinate().sequence
            || self.selection.as_ref().is_none_or(|selection| {
                selection.selected_plan != row.metadata.plan_ref
                    || selection.coordinate != row.metadata.selection_coordinate
                    || selection.occurrence_root != row.metadata.selection_occurrence_root
                    || selection.coordinate.sequence >= saved.sequence
            })
            || self.work_packages.values().any(|track| {
                track.head().coordinate().sequence >= saved.sequence
                    || (track.head().coordinate().operation_epoch == saved.operation_epoch
                        && track.head().coordinate().operation_id == saved.operation_id)
                    || track.head().reviews.iter().any(|review| {
                        review.conclusion.sequence >= saved.sequence
                            || (review.conclusion.operation_epoch == saved.operation_epoch
                                && review.conclusion.operation_id == saved.operation_id)
                    })
            })
        {
            return Err(error(
                Code::InvalidEvent,
                "committed WorkPackage review does not continue its actual current Frozen candidate/selection",
            ));
        }
        let policy = row.review_policy(None)?;
        // The Store-verified committed conclusion is not a new admission.
        // Its immutable packet binding is retained; dynamic Findings must still
        // be derived from this exact preceding owner state.
        let (predecessor_findings, predecessor_batch_root) = predecessor_facts(
            &self.generation_id,
            row.reference(),
            &policy,
            saved.slot,
            &saved.packet_root,
        )?;
        if saved.predecessor_batch_root != predecessor_batch_root {
            return Err(error(
                Code::ReviewPacketMismatch,
                "committed WorkPackage conclusion changed its original packet/predecessor facts",
            ));
        }
        match (saved.route, row.current_review(saved.slot)) {
            (WorkPackageReviewRouteV1::Record, None) => {}
            (WorkPackageReviewRouteV1::Correct, Some(previous))
                if saved.previous_result_root.as_ref() == Some(&previous.result.result_root)
                    && saved.packet_root == previous.conclusion.packet_root => {}
            _ => {
                return Err(error(
                    Code::ReviewChainBroken,
                    "committed WorkPackage review does not continue the exact saved slot result",
                ));
            }
        }
        if crate::identity::declared_reference_is_excluded(
            &self.generation_id,
            &saved.reviewer_reference,
            &[&row.participant_basis],
            &[],
        )
        .map_err(|detail| Error::live(Code::ReviewerIsPreparer, detail))?
            || row.reviewer_occupancy.iter().any(|(slot, reviewer)| {
                *slot != saved.slot && reviewer == &saved.reviewer_reference
            })
        {
            return Err(error(
                Code::ReviewerIdentityReuse,
                "committed WorkPackage conclusion violates its cumulative participant/slot identity basis",
            ));
        }
        validate_saved_current_review(&self.generation_id, &row.coverage, review)?;
        let mut expected_open = Vec::new();
        let mut disposed = BTreeSet::new();
        for disposition in &saved.predecessor_dispositions {
            let binding = disposition.binding();
            let original = predecessor_findings
                .iter()
                .find(|row| row.finding.finding_root == binding.finding_root)
                .ok_or_else(|| {
                    error(
                        Code::ReviewDispositionMismatch,
                        "committed disposition has no actual original Finding",
                    )
                })?;
            if original.binding() != *binding || !disposed.insert(binding.finding_root.clone()) {
                return Err(error(
                    Code::ReviewDispositionMismatch,
                    "committed disposition changed or repeated its original Finding binding",
                ));
            }
            if matches!(disposition, WorkPackageFindingDispositionV1::Open { .. }) {
                expected_open.push(original.clone());
            }
        }
        if disposed.len() != predecessor_findings.len() {
            return Err(error(
                Code::ReviewDispositionMismatch,
                "committed conclusion omits an unresolved predecessor Finding",
            ));
        }
        expected_open.extend(
            review
                .result
                .open_findings
                .iter()
                .filter(|open| {
                    (open.finding.source_operation_epoch == saved.operation_epoch
                        && open.finding.source_operation_id == saved.operation_id)
                })
                .cloned(),
        );
        expected_open
            .sort_by(|left, right| left.finding.finding_root.cmp(&right.finding.finding_root));
        if expected_open != review.result.open_findings {
            return Err(error(
                Code::ReviewDispositionMismatch,
                "committed open Findings lack an exact retained or newly admitted source",
            ));
        }
        let track = self
            .work_packages
            .get(&saved.candidate_ref.work_package_id)
            .expect("current WorkPackage track checked");
        let mut record = track.head().clone();
        record
            .reviews
            .retain(|row| row.conclusion.slot != saved.slot);
        record.reviews.push(review.clone());
        record.reviews.sort_by_key(|row| row.conclusion.slot);
        record
            .reviewer_occupancy
            .push((saved.slot, saved.reviewer_reference.clone()));
        record.reviewer_occupancy.sort();
        record.reviewer_occupancy.dedup();
        record.projected_findings()?;
        let updated = track.with_head(record)?;
        let mut next = self.clone();
        next.work_packages
            .insert(saved.candidate_ref.work_package_id.clone(), updated);
        next.root = next.calculate_root()?;
        Ok(next)
    }
    pub(super) fn review_subject<'a>(
        &'a self,
        row: &'a CurrentWorkPackageRecordV2,
    ) -> WorkPackageReviewSubjectV2<'a> {
        WorkPackageReviewSubjectV2 {
            generation_id: &self.generation_id,
            project_id: &self.project.id,
            content: row.content(),
            candidate_root: row.candidate_content_root(),
            participants: &row.participant_basis,
            coverage: &row.coverage,
            evolution: row.evolution.as_ref(),
        }
    }
    pub fn review_packet_facts(
        &self,
        reference: &WorkPackageSpecRef,
        slot: Slot,
    ) -> Result<WorkPackageReviewPacketFactsV1, Error> {
        let row = self.record(reference).ok_or_else(|| {
            error(
                Code::WorkPackageSpecOriginMismatch,
                "necessary current WorkPackage candidate is absent",
            )
        })?;
        let policy = row.review_policy(None)?;
        let evolution = row
            .evolution
            .as_ref()
            .map(|_| policy.satisfaction_facts(reference, row.candidate_content_root()))
            .transpose()?;
        self.packet_facts_at_cut(row, &policy, slot, evolution)
    }
    pub fn review_admission_facts(
        &self,
        reference: &WorkPackageSpecRef,
        slot: Slot,
    ) -> Result<WorkPackageReviewAdmissionFactsV2, Error> {
        let row = self.record(reference).ok_or_else(|| {
            error(
                Code::WorkPackageSpecOriginMismatch,
                "necessary current WorkPackage candidate is absent",
            )
        })?;
        let policy = row.review_policy(None)?;
        self.admission_facts_at_cut(row, &policy, slot)
    }
    fn admission_facts_at_cut(
        &self,
        row: &CurrentWorkPackageRecordV2,
        policy: &super::live_satisfaction::WorkPackageReviewPolicyV2<'_>,
        slot: Slot,
    ) -> Result<WorkPackageReviewAdmissionFactsV2, Error> {
        let subject = self.review_subject(row);
        subject.require_packet_slot(slot)?;
        let assignments = super::live_evolution::assignments(&row.coverage);
        let roots = WorkPackagePacketRootFragmentsV2::new(&subject, &assignments)?;
        let selected = subject.packet_slot(slot, &assignments, &roots)?;
        let (predecessor_findings, predecessor_batch_root) = predecessor_facts(
            &self.generation_id,
            row.reference(),
            policy,
            slot,
            &selected.packet_root,
        )?;
        Ok(WorkPackageReviewAdmissionFactsV2 {
            generation_id: self.generation_id.clone(),
            project_id: self.project.id.clone(),
            work_package_root: self.root.clone(),
            candidate_ref: row.reference().clone(),
            candidate_root: row.candidate_content_root().clone(),
            participant_basis_root: row.participant_basis.root().clone(),
            coverage_root: row.coverage.root().clone(),
            slot,
            packet_root: selected.packet_root,
            assigned: selected
                .assigned
                .iter()
                .map(|index| WorkPackageReviewAssignedV2 {
                    key: assignments[*index].key.clone(),
                    obligation_root: assignments[*index].obligation_root.clone(),
                })
                .collect(),
            predecessor_findings,
            predecessor_batch_root,
            current_result: row.current_review(slot).cloned(),
        })
    }
    pub(super) fn packet_facts_at_cut(
        &self,
        row: &CurrentWorkPackageRecordV2,
        policy: &super::live_satisfaction::WorkPackageReviewPolicyV2<'_>,
        slot: Slot,
        evolution: Option<Value>,
    ) -> Result<WorkPackageReviewPacketFactsV1, Error> {
        let packet = self.review_subject(row).packet(slot)?;
        self.facts_for_packet(row, policy, packet, evolution)
    }
    fn facts_for_packet(
        &self,
        row: &CurrentWorkPackageRecordV2,
        policy: &super::live_satisfaction::WorkPackageReviewPolicyV2<'_>,
        packet: WorkPackageReviewPacketV1,
        evolution: Option<Value>,
    ) -> Result<WorkPackageReviewPacketFactsV1, Error> {
        let slot = packet.slot;
        let (predecessor_findings, predecessor_batch_root) = predecessor_facts(
            &self.generation_id,
            row.reference(),
            policy,
            slot,
            &packet.packet_root,
        )?;
        Ok(WorkPackageReviewPacketFactsV1 {
            packet,
            predecessor_findings,
            predecessor_batch_root,
            current_result: row.current_review(slot).cloned(),
            evolution,
        })
    }
    /// A finite response-local presentation over complete original WorkPackage facts.
    /// Only declared projection positions interpret references; original data
    /// remains opaque. Packet roots use the finite WorkPackage6 composed preimage.
    pub fn review_packet_bundle(&self, reference: &WorkPackageSpecRef) -> Result<Value, Error> {
        let mut output = WorkPackageFactOutputV2::default();
        self.collect_review_content(reference, &mut output)?;
        output.seal();
        let facts = self.review_packet_bundle_in(reference, &mut output)?;
        Ok(output.finish(facts))
    }
    pub fn review_packet_bundle_with_readiness(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        reference: &WorkPackageSpecRef,
    ) -> Result<Value, Error> {
        let mut output = WorkPackageFactOutputV2::default();
        self.collect_review_content(reference, &mut output)?;
        self.collect_applicability(&mut output)?;
        output.seal();
        let mut facts = self.review_packet_bundle_in(reference, &mut output)?;
        facts["readiness"] = self.readiness_presentation(planning, reference, &mut output)?;
        facts["revision_subject"] = facts["readiness"]["revision_subject"].clone();
        facts["current_applicability"] = self.current_applicability_in(planning, &output)?;
        Ok(output.finish(facts))
    }
    fn collect_review_content(
        &self,
        reference: &WorkPackageSpecRef,
        output: &mut WorkPackageFactOutputV2,
    ) -> Result<(), Error> {
        let row = self.record(reference).ok_or_else(|| {
            error(
                Code::WorkPackageSpecOriginMismatch,
                "necessary current WorkPackage candidate is absent",
            )
        })?;
        output.collect_coverage(&row.coverage)?;
        output.collect_sources(&row.sources)?;
        if let Some(evolution) = &row.evolution {
            output.collect_evolution(evolution)?;
        }
        Ok(())
    }

    fn review_packet_bundle_in(
        &self,
        reference: &WorkPackageSpecRef,
        output: &mut WorkPackageFactOutputV2,
    ) -> Result<Value, Error> {
        let row = self.record(reference).ok_or_else(|| {
            error(
                Code::WorkPackageSpecOriginMismatch,
                "necessary current WorkPackage candidate is absent",
            )
        })?;
        let policy = row.review_policy(None)?;
        let satisfaction = row
            .evolution
            .as_ref()
            .map(|_| policy.satisfaction_facts(reference, row.candidate_content_root()))
            .transpose()?;
        let subject = self.review_subject(row);
        // Preserve the Frozen/assigned gate before performing packet work.
        for slot in &row.coverage.required_slots {
            subject.require_packet_slot(*slot)?;
        }
        let assignments = super::live_evolution::assignments(&row.coverage);
        let originals = WorkPackagePacketRootFragmentsV2::new(&subject, &assignments)?;
        let obligations = super::live_evolution::obligation_presentation(&row.coverage, output)?;
        let common_evolution = row.evolution.as_ref().map(|evolution| -> Result<Value, Error> {
            Ok(json!({"lineage":evolution.lineage,"lineage_root":evolution.lineage_root,
                "commitment_delta":output.delta(&evolution.commitment_delta)?,
                "commitment_delta_root":evolution.commitment_delta.root,
                "correspondence":subject.content.evolution.expect("derived evolution declaration"),
                "interactions":evolution.interactions.iter().map(|row|
                    super::live_evolution::interaction_impact_presentation(row, output)).collect::<Result<Vec<_>, _>>()?}))
        }).transpose()?;
        let mut packets = Vec::new();
        for slot in &row.coverage.required_slots {
            let WorkPackagePacketSlotV2 {
                assigned,
                required_fresh,
                potential_carried,
                packet_root,
            } = subject.packet_slot(*slot, &assignments, &originals)?;
            let references = assigned
                .iter()
                .map(|index| local_reference(format!("/common/obligations/{index}")))
                .collect::<Vec<_>>();
            let mut packet = json!({"candidate_ref":row.reference(),"candidate_root":row.candidate_content_root(),
                "participant_basis_root":row.participant_basis.root(),"coverage_root":row.coverage.root(),
                "slot":slot,"obligations":references,"packet_root":packet_root});
            if common_evolution.is_some() {
                let mut evolution =
                    json!({"required_fresh":required_fresh,"potential_carried":potential_carried});
                for field in [
                    "lineage",
                    "lineage_root",
                    "commitment_delta",
                    "commitment_delta_root",
                    "correspondence",
                    "interactions",
                ] {
                    evolution[field] = local_reference(format!("/common/evolution/{field}"));
                }
                packet["evolution"] = evolution;
            }
            let (predecessor_findings, predecessor_batch_root) =
                predecessor_facts(&self.generation_id, reference, &policy, *slot, &packet_root)?;
            let mut facts = json!({"packet":packet,"predecessor_findings":predecessor_findings,
                "predecessor_batch_root":predecessor_batch_root,"current_result":row.current_review(*slot)});
            if satisfaction.is_some() {
                facts["evolution"] = local_reference("/common/satisfaction");
            }
            packets.push(facts);
        }
        Ok(
            json!({"packet_encoding":"work_package-packet-v2-with-bundle-json-pointers","reference_base":"this_bundle",
            "common":{"candidate_ref":row.reference(),"candidate_root":row.candidate_content_root(),
                "candidate":row.candidate(),"markdown_body":row.artifact.markdown_body,"participant_basis":row.participant_basis,
                "coverage":super::live_policy::coverage_presentation(&row.coverage, output)?,
                "sources":output.sources(&row.sources)?,"obligations":obligations,
                "evolution":common_evolution,"satisfaction":satisfaction},"packets":packets}),
        )
    }

    pub fn review_readiness(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        reference: &WorkPackageSpecRef,
    ) -> Result<WorkPackageReviewReadinessV1, Error> {
        self.validate_selection(planning)?;
        let row = self.record(reference).ok_or_else(|| {
            error(
                Code::WorkPackageSpecOriginMismatch,
                "necessary current WorkPackage candidate is absent",
            )
        })?;
        let policy = row.review_policy(None)?;
        let satisfactions = policy.effective_satisfactions()?;
        let current_revision = self
            .latest(&reference.work_package_id)
            .is_some_and(|head| head.reference() == reference);
        let current_selection = self.selection.as_ref().is_some_and(|selection| {
            selection.selected_plan == row.metadata.plan_ref
                && selection.coordinate == row.metadata.selection_coordinate
                && selection.occurrence_root == row.metadata.selection_occurrence_root
        });
        self.review_subject(row).readiness(
            &policy,
            &satisfactions,
            current_revision,
            current_selection,
            &self.root,
            planning.root().as_digest(),
        )
    }
    pub(super) fn revision_subject(
        &self,
        reference: &WorkPackageSpecRef,
        readiness: &WorkPackageReviewReadinessV1,
    ) -> Result<Value, Error> {
        let row = self.record(reference).ok_or_else(|| {
            error(
                Code::WorkPackageSpecOriginMismatch,
                "Frozen original is absent",
            )
        })?;
        Ok(
            json!({"work_package_spec_ref":reference,"work_package_root":self.root,
            "candidate_root":row.candidate_content_root(),
            "participant_basis_root":row.participant_basis.root(),
            "finding_batch_root":readiness.finding_batch_root}),
        )
    }
    pub fn readiness(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        reference: &WorkPackageSpecRef,
    ) -> Result<Value, Error> {
        let mut output = WorkPackageFactOutputV2::default();
        self.collect_review_content(reference, &mut output)?;
        self.collect_applicability(&mut output)?;
        output.seal();
        let mut facts = self.readiness_presentation(planning, reference, &mut output)?;
        facts["current_applicability"] = self.current_applicability_in(planning, &output)?;
        Ok(output.finish(facts))
    }
    fn readiness_presentation(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        reference: &WorkPackageSpecRef,
        output: &mut WorkPackageFactOutputV2,
    ) -> Result<Value, Error> {
        let row = self.record(reference).ok_or_else(|| {
            error(
                Code::WorkPackageSpecOriginMismatch,
                "necessary current WorkPackage candidate is absent",
            )
        })?;
        let readiness = self.review_readiness(planning, reference)?;
        let revision_subject = self.revision_subject(reference, &readiness)?;
        let mut facts = json!(readiness);
        facts["revision_subject"] = revision_subject;
        facts["coverage"] = super::live_policy::coverage_presentation(&row.coverage, output)?;
        facts["approval"] = json!(row.metadata.approval);
        facts["candidate_evolution"] = json!(
            row.evolution
                .as_ref()
                .map(|row| super::live_evolution::evolution_presentation(row, output))
                .transpose()?
        );
        facts["write_authorized"] = json!(false);
        facts["execution_ready"] = json!(false);
        // This WorkPackage projection neither evaluates Attempt admission nor issues a lease.
        facts["execution_blockers"] = json!(["attempt_eligibility_not_evaluated"]);
        Ok(facts)
    }
    pub fn query_facts(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        work_package: &keelume_model::WorkPackageId,
    ) -> Result<Value, Error> {
        let mut output = WorkPackageFactOutputV2::default();
        let candidate = self.latest(work_package);
        if let Some(row) = candidate {
            row.collect_presentation(&mut output)?;
        }
        if let Some(row) = self.latest_approved(work_package) {
            row.collect_presentation(&mut output)?;
        }
        self.collect_applicability(&mut output)?;
        output.seal();
        let facts = json!({"work_package_id":work_package,
            "candidate":candidate.map(|row| row.presentation(&mut output)).transpose()?,
            "latest_approval":self.latest_approved(work_package).map(|row| row.presentation(&mut output)).transpose()?,
            "readiness":candidate.map(|row| self.readiness_presentation(planning, row.reference(), &mut output)).transpose()?,
            "current_applicability":self.current_applicability_in(planning, &output)?});
        Ok(output.finish(facts))
    }
    pub fn preparation_context(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        plan: &keelume_model::artifact::PublishedArtifact,
        project: &keelume_model::artifact::PublishedArtifact,
        work_package: &keelume_model::WorkPackageId,
    ) -> Result<Value, Error> {
        self.validate_selection(planning)?;
        let selected = planning
            .selected_approved()
            .map_err(|error| Error::live(Code::PlanProvenanceMismatch, error.to_string()))?;
        let context =
            super::WorkPackageSpecPlanContextV1::from_selected_current(&selected, plan, project)?;
        let receipt = planning
            .retained_selection_receipt()
            .map_err(|error| Error::live(Code::PlanProvenanceMismatch, error.to_string()))?;
        let mut output = WorkPackageFactOutputV2::default();
        let target_facts = self.plan_facts.from_context(&context)?;
        if target_facts
            .work_package_ids
            .binary_search(work_package)
            .is_err()
        {
            return Err(error(
                Code::BehaviorContractIncomplete,
                "WorkPackage is absent from the approved Plan",
            ));
        }
        output.collect_plan(&target_facts)?;
        if let Some(row) = self.latest(work_package) {
            row.collect_presentation(&mut output)?;
        }
        if let Some(row) = self.latest_approved(work_package) {
            output.collect_sources(&row.sources)?;
        }
        self.collect_applicability(&mut output)?;
        output.seal();
        let required = super::live_plan_facts::WorkPackagePlanSourcesV4::new(
            std::sync::Arc::clone(&target_facts),
            work_package,
        )?;
        let required_sources = required
            .iter()
            .map(|source| output.plan_source_original(&target_facts, &source.id))
            .collect::<Result<Vec<_>, Error>>()?;
        // These lists describe WorkPackage preparation routes only. Other owners decide
        // their own availability and execution admission.
        let facts = json!({"work_package_id":work_package,"plan_ref":context.plan_ref(),"selection_event_digest":receipt.event_digest,
            "selection_coordinate":{"operation_epoch":selected.selection().coordinate().operation_epoch(),"operation_id":selected.selection().coordinate().operation_id(),"sequence":selected.selection().coordinate().sequence()},
            "planning_root":planning.root(),"work_package_root":self.root,"required_sources":required_sources,
            "formal_context":context.preparation_context(work_package)?,"latest":self.latest(work_package).map(|row| row.presentation(&mut output)).transpose()?,
            "approved_commitments":self.latest_approved(work_package).map(|row| output.sources(&row.sources)).transpose()?,
            "available_mutations":["work_package_save_draft","work_package_freeze","work_package_review_record","work_package_review_correct","work_package_revise_frozen","work_package_approve"],
            "unavailable_mutations":[],"baseline_change_route":"work_package_revise_frozen","write_authorized":false,
            "current_applicability":self.current_applicability_in(planning, &output)?});
        Ok(output.finish(facts))
    }
}

pub(super) fn current_review_route(route: WorkPackageReviewRouteV1) -> &'static str {
    match route {
        WorkPackageReviewRouteV1::Record => "work_package_review_record",
        WorkPackageReviewRouteV1::Correct => "work_package_review_correct",
    }
}
pub(super) fn current_review_result(
    state: &WorkPackageCurrentV2,
    record: &WorkPackageReviewRecordV1,
) -> Result<keelume_model::canonical::CanonicalPayload, Error> {
    current_review_result_at(&state.generation_id, &state.project.id, &state.root, record)
}
fn current_review_result_at(
    generation: &keelume_model::GenerationId,
    project: &keelume_model::ProjectId,
    work_package_root: &Sha256Digest,
    record: &WorkPackageReviewRecordV1,
) -> Result<keelume_model::canonical::CanonicalPayload, Error> {
    super::live_codec::payload(
        &json!({"owner":"work_package","protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
        "generation_id":generation,"project_id":project,"operation_epoch":record.conclusion.operation_epoch,"operation_id":record.conclusion.operation_id,
        "route":record.conclusion.route,"candidate_ref":record.conclusion.candidate_ref,"request_digest":record.conclusion.request_fingerprint,
        "result_root":record.result.result_root,"work_package_root":work_package_root}),
    )
}

/// Checks an admitted current result without rebuilding its historical packet.
/// Complete current content remains bound by the anchored WorkPackage owner root.
pub(super) fn validate_saved_current_review(
    generation: &keelume_model::GenerationId,
    coverage: &super::live_policy::WorkPackageCandidateCoverageV1,
    review: &WorkPackageReviewRecordV1,
) -> Result<(), Error> {
    let slot = review.conclusion.slot;
    let assignments = super::live_evolution::assignments(coverage)
        .into_iter()
        .filter(|row| row.required_slots.contains(&slot))
        .map(|row| (row.key, row.obligation_root))
        .collect::<Vec<_>>();
    validate_saved_review_assignments(generation, &assignments, review)
}

fn validate_saved_review_assignments(
    generation: &keelume_model::GenerationId,
    assignments: &[(Value, keelume_model::Sha256Digest)],
    review: &WorkPackageReviewRecordV1,
) -> Result<(), Error> {
    let saved = &review.conclusion;
    let mut passed = BTreeSet::new();
    for pass in &saved.passed_obligations {
        if !assignments
            .iter()
            .any(|(key, root)| key == &pass.obligation_key && root == &pass.obligation_root)
            || !passed.insert(key(&pass.obligation_key)?)
        {
            return Err(error(
                Code::ReviewCoverageMismatch,
                "saved WorkPackage PASS is duplicated or outside its exact packet obligation",
            ));
        }
    }
    for open in &review.result.open_findings {
        let finding = &open.finding;
        if open.disposition_slot != saved.slot
            || finding.source_candidate_ref.work_package_id != saved.candidate_ref.work_package_id
        {
            return Err(error(
                Code::ReviewDispositionMismatch,
                "saved WorkPackage Finding crosses WorkPackage or disposition slot",
            ));
        }
        if (finding.source_operation_epoch == saved.operation_epoch
            && finding.source_operation_id == saved.operation_id)
            && (finding.source_candidate_ref != saved.candidate_ref
                || finding.source_candidate_root != saved.candidate_root
                || finding.source_packet_root != saved.packet_root
                || finding.source_slot != saved.slot
                || finding.reviewer_reference != saved.reviewer_reference
                || !assignments.iter().any(|(key, root)| {
                    key == &finding.obligation_key && root == &finding.obligation_root
                })
                || passed.contains(&key(&finding.obligation_key)?))
        {
            return Err(error(
                Code::ReviewCoverageMismatch,
                "saved new WorkPackage Finding differs from its actual review obligation/source",
            ));
        }
        let expected = digest(
            &json!({"algorithm":"keelume.work_package.review-finding.v2","generation_id":generation,
            "candidate_ref":finding.source_candidate_ref,"candidate_root":finding.source_candidate_root,"operation_epoch":finding.source_operation_epoch,"operation_id":finding.source_operation_id,
            "packet_root":finding.source_packet_root,"slot":finding.source_slot,"reviewer_reference":finding.reviewer_reference,
            "finding":WorkPackageReviewFindingDraftV1 { obligation_key: finding.obligation_key.clone(), obligation_root: finding.obligation_root.clone(), severity: finding.severity,
                summary: finding.summary.clone(), required_risk_flags: finding.required_risk_flags.clone() }}),
        )?;
        if finding.finding_root != expected {
            return Err(error(
                Code::ReviewDispositionMismatch,
                "saved original WorkPackage Finding root differs",
            ));
        }
    }
    let mut used = BTreeSet::new();
    let mut seen = BTreeSet::new();
    for disposition in &saved.predecessor_dispositions {
        if let WorkPackageFindingDispositionV1::Resolved {
            binding,
            supporting_uses,
            ..
        } = disposition
        {
            for use_ in supporting_uses {
                let index = usize::try_from(use_.original_index).map_err(|_| {
                    error(
                        Code::ReviewDispositionMismatch,
                        "saved supporting index overflows",
                    )
                })?;
                if index >= saved.supporting_originals.len()
                    || use_.candidate_ref != saved.candidate_ref
                    || use_.candidate_root != saved.candidate_root
                    || &use_.binding != binding
                    || !seen.insert(super::live_codec::bytes(&json!(use_))?)
                {
                    return Err(error(
                        Code::ReviewDispositionMismatch,
                        "saved supporting descriptor use differs from its exact candidate/Finding",
                    ));
                }
                used.insert(index);
            }
        }
    }
    if used.len() != saved.supporting_originals.len() {
        return Err(error(
            Code::ReviewDispositionMismatch,
            "saved supporting descriptor has no actual disposition use",
        ));
    }
    Ok(())
}

impl WorkPackageReviewPacketV1 {
    pub fn legacy_expanded(&self) -> Result<Value, Error> {
        let mut value = json!({"candidate_ref":self.candidate_ref,"candidate_root":self.candidate_root,
            "participant_basis_root":self.participant_basis_root,"coverage_root":self.coverage_root,
            "slot":self.slot,"obligations":self.obligations,"packet_root":self.packet_root});
        if let Some(evolution) = &self.evolution {
            value["evolution"] = evolution.legacy_expanded()?;
        }
        Ok(value)
    }
}

impl WorkPackageReviewPacketFactsV1 {
    pub fn legacy_expanded(&self) -> Result<Value, Error> {
        let mut value = json!({"packet":self.packet.legacy_expanded()?,
            "predecessor_findings":self.predecessor_findings,"predecessor_batch_root":self.predecessor_batch_root,
            "current_result":self.current_result});
        if let Some(evolution) = &self.evolution {
            value["evolution"] = evolution.clone();
        }
        Ok(value)
    }
}

impl PreparedWorkPackageReviewCurrentV2 {
    pub fn submission_preparation_bundle(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
    ) -> Result<Value, Error> {
        if &self.request.expected_planning_root != planning.root().as_digest() {
            return Err(error(
                Code::InvalidEvent,
                "review preparation Planning cut differs from admitted staging",
            ));
        }
        let mut output = WorkPackageFactOutputV2::default();
        self.previous.collect_applicability(&mut output)?;
        output.seal();
        let facts = json!({"request":self.request,"prepared_result":self.record.result,
            "complete":true,"write_authorized":false,
            "current_applicability":self.previous.current_applicability_in(planning, &output)?});
        Ok(output.finish(facts))
    }

    pub fn request(&self) -> &WorkPackageReviewRequestV1 {
        &self.request
    }
    pub fn observation(&self) -> &WorkPackageAdmissionObservationV1 {
        &self.observation
    }
    pub fn next(&self) -> &WorkPackageCurrentV2 {
        &self.next
    }
    pub fn delta(&self) -> &keelume_model::current::OwnerDelta {
        &self.delta
    }
    pub fn first_result(&self) -> &keelume_model::canonical::CanonicalPayload {
        &self.first_result
    }
    pub fn result(&self) -> &WorkPackageReviewResultV1 {
        &self.record.result
    }
    pub fn event_action(&self) -> keelume_model::ValidatedText {
        self.request.event_action()
    }
    pub fn event_subjects(&self) -> Vec<keelume_model::ObjectRef> {
        self.request.event_subjects()
    }
    pub fn completed(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        event: &StoredEvent,
        payload: &keelume_model::current::CurrentEventPayload,
    ) -> Result<(WorkPackageCurrentV2, EventReceipt), Error> {
        if self.observation.prefix_sequence.checked_add(1) != Some(event.sequence)
            || event.previous_digest.as_ref() != Some(&self.observation.prefix_event_digest)
        {
            return Err(error(
                Code::InvalidEvent,
                "committed WorkPackage review differs from its prepared writer cut",
            ));
        }
        if planning.root().as_digest() != &self.request.expected_planning_root {
            return Err(error(
                Code::InvalidEvent,
                "WorkPackage review completion Planning endpoint differs from admitted staging",
            ));
        }
        self.previous.validate_selection(planning)?;
        self.next.validate_selection(planning)?;
        let payload = self.previous.checked_current_payload(event, payload)?;
        self.previous
            .validate_review_event_header(event, &payload, &self.record)?;
        if !self.previous.matches_staged_work_package_payload(
            planning,
            &self.next,
            &payload,
            &self.delta,
            &self.first_result,
        ) {
            // The existing reducer owns error classification, including the
            // immutable review-chain refusal. It cannot authorize a different
            // event as the completion of this prepared review.
            self.previous
                .apply_committed_delta(planning, planning, event, payload, None, None)?;
            return Err(error(
                Code::InvalidEvent,
                "committed WorkPackage review event differs from complete admitted staging",
            ));
        }
        Ok((self.next.clone(), EventReceipt::from(event)))
    }
}

fn error(code: Code, detail: &str) -> Error {
    Error::live(code, detail)
}
fn key(value: &Value) -> Result<Vec<u8>, Error> {
    super::live_codec::bytes(value)
}

fn predecessor_facts(
    generation: &keelume_model::GenerationId,
    reference: &WorkPackageSpecRef,
    policy: &super::live_satisfaction::WorkPackageReviewPolicyV2<'_>,
    slot: Slot,
    packet_root: &Sha256Digest,
) -> Result<(Vec<WorkPackageReviewOpenFindingV1>, Sha256Digest), Error> {
    let findings = policy
        .findings
        .iter()
        .filter(|finding| finding.disposition_slot == slot)
        .cloned()
        .collect::<Vec<_>>();
    let root = digest(&json!({
        "algorithm":"keelume.work_package.review-predecessors.v1", "generation_id":generation,
        "candidate_ref":reference, "packet_root":packet_root, "slot":slot, "findings":findings,
    }))?;
    Ok((findings, root))
}

fn admit_review_subject(
    subject: &WorkPackageReviewSubjectV2<'_>,
    current_revision: bool,
    current_selection: bool,
    packet_root: &Sha256Digest,
    predecessor_batch_root: &Sha256Digest,
    request: &WorkPackageReviewRequestV1,
) -> Result<(), Error> {
    if !current_revision
        || !current_selection
        || subject.content.candidate.state != DeclarationState::Frozen
        || &request.generation_id != subject.generation_id
        || &request.project_id != subject.project_id
    {
        return Err(error(
            Code::WorkPackageSpecOriginMismatch,
            "WorkPackage review requires the actual current Frozen candidate and selected Plan occurrence",
        ));
    }
    if &request.candidate_root != subject.candidate_root
        || &request.participant_basis_root != subject.participants.root()
        || &request.coverage_root != subject.coverage.root()
    {
        return Err(error(
            Code::ReviewCoverageMismatch,
            "WorkPackage review candidate, participant or coverage root differs",
        ));
    }
    if &request.packet_root != packet_root
        || &request.predecessor_batch_root != predecessor_batch_root
    {
        return Err(error(
            Code::ReviewPacketMismatch,
            "WorkPackage review packet or complete predecessor batch differs",
        ));
    }
    if crate::identity::declared_reference_is_excluded(
        subject.generation_id,
        &request.reviewer_reference,
        &[subject.participants],
        &[],
    )
    .map_err(|detail| Error::live(Code::ReviewerIsPreparer, detail))?
    {
        return Err(error(
            Code::ReviewerIsPreparer,
            "reviewer is an exact declared candidate-production participant",
        ));
    }
    Ok(())
}

fn admit_review_slot(
    policy: &super::live_satisfaction::WorkPackageReviewPolicyV2<'_>,
    occupancy: &[(Slot, keelume_model::DeclaredRef)],
    current_result: Option<&WorkPackageReviewRecordV1>,
    request: &WorkPackageReviewRequestV1,
) -> Result<(), Error> {
    let explicit_full = request
        .review_strategy
        .as_ref()
        .is_some_and(|strategy| strategy.mode == WorkPackageReviewModeV1::Full);
    if policy
        .evolution
        .iter()
        .flat_map(|evolution| &evolution.carried)
        .any(|carry| {
            carry.slot != request.slot
                && carry.reviewer_reference == request.reviewer_reference
                && policy.current_review(carry.slot).is_none_or(|current| {
                    current
                        .conclusion
                        .review_strategy
                        .as_ref()
                        .is_some_and(|strategy| strategy.mode == WorkPackageReviewModeV1::Delta)
                        && current.conclusion.reviewer_reference == carry.reviewer_reference
                })
        })
    {
        return Err(error(
            Code::ReviewerIdentityReuse,
            "reviewer belongs to another carried WorkPackage slot",
        ));
    }
    for (slot, reviewer) in occupancy {
        if *slot == request.slot && reviewer != &request.reviewer_reference && !explicit_full {
            return Err(error(
                Code::ReviewChainBroken,
                "reviewer replacement requires an explicit full fresh review; correction still binds the actual saved predecessor",
            ));
        }
        if *slot != request.slot && reviewer == &request.reviewer_reference {
            return Err(error(
                Code::ReviewerIdentityReuse,
                "one declared reviewer cannot occupy two WorkPackage slots",
            ));
        }
    }
    match (request.route, current_result) {
        (WorkPackageReviewRouteV1::Record, None) => Ok(()),
        (WorkPackageReviewRouteV1::Correct, Some(previous))
            if request.previous_result_root.as_ref() == Some(&previous.result.result_root) =>
        {
            Ok(())
        }
        (WorkPackageReviewRouteV1::Correct, Some(_)) => Err(error(
            Code::StaleReviewResult,
            "correction must bind the actually saved latest result",
        )),
        _ => Err(error(
            Code::ReviewChainBroken,
            "record requires an empty slot; correct requires its saved result",
        )),
    }
}

/// Response-local finite root fragments for this one fixed packet schema.
/// Behavior bases and evolution delta originals are not packet-root inputs.
struct WorkPackagePacketRootFragmentsV2 {
    prefix: Vec<u8>,
    middle: Vec<u8>,
    suffix: Vec<u8>,
    obligations: Vec<Vec<u8>>,
    evolution_prefix: Option<Vec<u8>>,
}

/// One slot's finite selection from the same owner-derived assignment order.
/// Presentation consumes its indices; admission retains only key/root rows.
struct WorkPackagePacketSlotV2 {
    assigned: Vec<usize>,
    required_fresh: Vec<Value>,
    potential_carried: Vec<WorkPackageLiveSatisfactionV1>,
    packet_root: Sha256Digest,
}

impl WorkPackagePacketRootFragmentsV2 {
    fn new(
        subject: &WorkPackageReviewSubjectV2<'_>,
        assignments: &[super::live_evolution::WorkPackageReviewAssignmentV2<'_>],
    ) -> Result<Self, Error> {
        use super::live_codec::bytes;
        #[cfg(test)]
        let _work = super::live_policy::WorkPackageRootWorkScope::enter(
            super::live_policy::WorkPackageRootWorkKind::Packet,
        );
        let prefix =
            b"{\"algorithm\":\"keelume.work_package.review-packet.v2\",\"assigned\":[".to_vec();
        let mut middle = b"],\"candidate_ref\":".to_vec();
        middle.extend(bytes(&json!(subject.content.reference()))?);
        middle.extend_from_slice(b",\"candidate_root\":");
        middle.extend(bytes(&json!(subject.candidate_root))?);
        middle.extend_from_slice(b",\"coverage_root\":");
        middle.extend(bytes(&json!(subject.coverage.root()))?);
        let mut suffix = b",\"generation_id\":".to_vec();
        suffix.extend(bytes(&json!(subject.generation_id))?);
        suffix.extend_from_slice(b",\"participant_basis_root\":");
        suffix.extend(bytes(&json!(subject.participants.root()))?);
        suffix.extend_from_slice(b",\"project_id\":");
        suffix.extend(bytes(&json!(subject.project_id))?);
        suffix.extend_from_slice(b",\"slot\":");
        let originals = assignments
            .iter()
            .map(|row| {
                let value = match row.formal_basis {
                    Some(basis) => json!({
                        "key":row.key,"basis":basis,"obligation_root":row.obligation_root
                    }),
                    None => json!({"key":row.key,"obligation_root":row.obligation_root}),
                };
                bytes(&value)
            })
            .collect::<Result<Vec<_>, Error>>()?;
        Ok(Self {
            prefix,
            middle,
            suffix,
            obligations: originals,
            evolution_prefix: subject
                .evolution
                .map(|row| {
                    Self::evolution_prefix(
                        row,
                        subject
                            .content
                            .evolution
                            .expect("derived evolution declaration"),
                    )
                })
                .transpose()?,
        })
    }
    fn evolution_prefix(
        evolution: &WorkPackageEvolutionV1,
        correspondence: &WorkPackageEvolutionRequestV1,
    ) -> Result<Vec<u8>, Error> {
        use super::live_codec::bytes;
        #[cfg(test)]
        let _work = super::live_policy::WorkPackageRootWorkScope::enter(
            super::live_policy::WorkPackageRootWorkKind::Packet,
        );
        let delta = &evolution.commitment_delta;
        let mut result = b",\"evolution\":{\"commitment_delta_root\":".to_vec();
        result.extend(bytes(&json!(delta.root))?);
        result.extend_from_slice(b",\"correspondence\":");
        result.extend(bytes(&json!(correspondence))?);
        result.extend_from_slice(b",\"interactions\":[");
        for (index, impact) in evolution.interactions.iter().enumerate() {
            if index != 0 {
                result.push(b',');
            }
            result.extend(bytes(&json!({
                "interaction_id":impact.interaction_id,
                "before":impact.before.as_ref().map(super::live_policy::interaction_value),
                "after":impact.after.as_ref().map(super::live_policy::interaction_value),
                "guarantee_equal":impact.guarantee_equal,
                "dependent_keys":impact.dependent_keys,"impact_root":impact.impact_root
            }))?);
        }
        result.extend_from_slice(b"],\"lineage\":");
        result.extend(bytes(&evolution.lineage)?);
        result.extend_from_slice(b",\"lineage_root\":");
        result.extend(bytes(&json!(evolution.lineage_root))?);
        result.extend_from_slice(b",\"potential_carried\":");
        Ok(result)
    }
    fn root(
        &self,
        slot: Slot,
        assigned: &[usize],
        required_fresh: &[Value],
        potential_carried: &[WorkPackageLiveSatisfactionV1],
    ) -> Result<Sha256Digest, Error> {
        use super::live_codec::bytes;
        #[cfg(test)]
        let _work = super::live_policy::WorkPackageRootWorkScope::enter(
            super::live_policy::WorkPackageRootWorkKind::Packet,
        );
        let mut hasher = Sha256::new();
        #[cfg(test)]
        super::live_policy::observe_work_package_hash(1, 0, 0);
        hasher.update(&self.prefix);
        #[cfg(test)]
        super::live_policy::observe_work_package_hash(0, 0, self.prefix.len());
        for (position, index) in assigned.iter().enumerate() {
            if position != 0 {
                hasher.update(b",");
                #[cfg(test)]
                super::live_policy::observe_work_package_hash(0, 0, 1);
            }
            hasher.update(&self.obligations[*index]);
            #[cfg(test)]
            super::live_policy::observe_work_package_hash(0, 0, self.obligations[*index].len());
        }
        hasher.update(&self.middle);
        #[cfg(test)]
        super::live_policy::observe_work_package_hash(0, 0, self.middle.len());
        if let Some(prefix) = &self.evolution_prefix {
            hasher.update(prefix);
            #[cfg(test)]
            super::live_policy::observe_work_package_hash(0, 0, prefix.len());
            {
                let encoded = bytes(&json!(potential_carried))?;
                hasher.update(&encoded);
                #[cfg(test)]
                super::live_policy::observe_work_package_hash(0, 0, encoded.len());
            }
            hasher.update(b",\"required_fresh\":");
            #[cfg(test)]
            super::live_policy::observe_work_package_hash(0, 0, b",\"required_fresh\":".len());
            {
                let encoded = bytes(&json!(required_fresh))?;
                hasher.update(&encoded);
                #[cfg(test)]
                super::live_policy::observe_work_package_hash(0, 0, encoded.len());
            }
            hasher.update(b"}");
            #[cfg(test)]
            super::live_policy::observe_work_package_hash(0, 0, 1);
        }
        hasher.update(&self.suffix);
        #[cfg(test)]
        super::live_policy::observe_work_package_hash(0, 0, self.suffix.len());
        {
            let encoded = bytes(&json!(slot))?;
            hasher.update(&encoded);
            #[cfg(test)]
            super::live_policy::observe_work_package_hash(0, 0, encoded.len());
        }
        hasher.update(b"}");
        #[cfg(test)]
        super::live_policy::observe_work_package_hash(0, 0, 1);
        let digest = hasher.finalize();
        #[cfg(test)]
        super::live_policy::observe_work_package_hash(0, 1, 0);
        Sha256Digest::new(format!("sha256:{digest:x}"))
            .map_err(|error| Error::live(Code::CanonicalizationFailure, error.to_string()))
    }
}

pub(super) struct WorkPackageReviewSubjectV2<'a> {
    pub(super) generation_id: &'a keelume_model::GenerationId,
    pub(super) project_id: &'a keelume_model::ProjectId,
    pub(super) content: WorkPackageCandidateContentV2<'a>,
    pub(super) candidate_root: &'a Sha256Digest,
    pub(super) participants: &'a crate::identity::DeclaredParticipantBasisV1,
    pub(super) coverage: &'a super::live_policy::WorkPackageCandidateCoverageV1,
    pub(super) evolution: Option<&'a WorkPackageEvolutionV1>,
}

#[cfg(test)]
pub(super) fn test_shared_packet_roots(
    subject: &WorkPackageReviewSubjectV2<'_>,
) -> Result<Vec<(Slot, Sha256Digest)>, Error> {
    for slot in &subject.coverage.required_slots {
        subject.require_packet_slot(*slot)?;
    }
    let assignments = super::live_evolution::assignments(subject.coverage);
    let roots = WorkPackagePacketRootFragmentsV2::new(subject, &assignments)?;
    subject
        .coverage
        .required_slots
        .iter()
        .map(|slot| {
            Ok((
                *slot,
                subject
                    .packet_slot(*slot, &assignments, &roots)?
                    .packet_root,
            ))
        })
        .collect()
}

impl WorkPackageReviewSubjectV2<'_> {
    pub(super) fn packet(&self, slot: Slot) -> Result<WorkPackageReviewPacketV1, Error> {
        self.require_packet_slot(slot)?;
        let obligations = super::live_evolution::legacy_expanded_obligations(self.coverage)?;
        self.packet_with_obligations(slot, &obligations)
    }
    fn require_packet_slot(&self, slot: Slot) -> Result<(), Error> {
        if self.content.candidate.state != DeclarationState::Frozen
            || !self.coverage.required_slots.contains(&slot)
        {
            return Err(error(
                Code::ReviewPacketMismatch,
                "WorkPackage review packet requires a Frozen candidate and an assigned slot",
            ));
        }
        Ok(())
    }
    fn packet_slot(
        &self,
        slot: Slot,
        assignments: &[super::live_evolution::WorkPackageReviewAssignmentV2<'_>],
        roots: &WorkPackagePacketRootFragmentsV2,
    ) -> Result<WorkPackagePacketSlotV2, Error> {
        self.require_packet_slot(slot)?;
        let assigned = assignments
            .iter()
            .enumerate()
            .filter(|(_, row)| row.required_slots.contains(&slot))
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        let (required_fresh, potential_carried) = self.evolution_assignments(
            slot,
            assigned.iter().map(|index| {
                (
                    &assignments[*index].key,
                    &assignments[*index].obligation_root,
                )
            }),
        );
        let packet_root = roots.root(slot, &assigned, &required_fresh, &potential_carried)?;
        Ok(WorkPackagePacketSlotV2 {
            assigned,
            required_fresh,
            potential_carried,
            packet_root,
        })
    }
    fn evolution_packet(&self) -> Option<WorkPackageReviewEvolutionPacketV1> {
        self.evolution
            .map(|evolution| WorkPackageReviewEvolutionPacketV1 {
                lineage: evolution.lineage.clone(),
                lineage_root: evolution.lineage_root.clone(),
                commitment_delta: evolution.commitment_delta.clone(),
                commitment_delta_root: evolution.commitment_delta.root.clone(),
                correspondence: self
                    .content
                    .evolution
                    .expect("derived evolution declaration")
                    .clone(),
                required_fresh: Vec::new(),
                potential_carried: Vec::new(),
                interactions: evolution.interactions.clone(),
            })
    }
    fn evolution_assignments<'a>(
        &self,
        slot: Slot,
        obligations: impl IntoIterator<Item = (&'a Value, &'a Sha256Digest)>,
    ) -> (Vec<Value>, Vec<WorkPackageLiveSatisfactionV1>) {
        let potential_carried = self
            .evolution
            .into_iter()
            .flat_map(|row| &row.carried)
            .filter(|carry| carry.slot == slot)
            .cloned()
            .collect::<Vec<_>>();
        let required_fresh = obligations
            .into_iter()
            .filter(|(key, root)| {
                !potential_carried
                    .iter()
                    .any(|carry| &carry.obligation_key == *key && &carry.obligation_root == *root)
            })
            .map(|(key, _)| key.clone())
            .collect();
        (required_fresh, potential_carried)
    }
    fn packet_with_obligations(
        &self,
        slot: Slot,
        all_obligations: &[WorkPackageReviewObligationV1],
    ) -> Result<WorkPackageReviewPacketV1, Error> {
        self.require_packet_slot(slot)?;
        let row = self;
        let assignments = super::live_evolution::assignments(row.coverage);
        if all_obligations.len() != assignments.len()
            || all_obligations
                .iter()
                .zip(&assignments)
                .any(|(original, assigned)| {
                    original.key != assigned.key
                        || original.obligation_root != assigned.obligation_root
                        || assigned
                            .formal_basis
                            .is_some_and(|basis| original.basis != json!(basis))
                })
        {
            return Err(error(
                Code::ReviewPacketMismatch,
                "expanded WorkPackage packet differs from its owner-derived assignment order or roots",
            ));
        }
        let roots = WorkPackagePacketRootFragmentsV2::new(self, &assignments)?;
        let selected = self.packet_slot(slot, &assignments, &roots)?;
        let mut evolution = self.evolution_packet();
        if let Some(evolution) = &mut evolution {
            evolution.required_fresh = selected.required_fresh;
            evolution.potential_carried = selected.potential_carried;
        }
        let obligations = selected
            .assigned
            .iter()
            .map(|index| all_obligations[*index].clone())
            .collect::<Vec<_>>();
        Ok(WorkPackageReviewPacketV1 {
            candidate_ref: row.content.reference(),
            candidate_root: row.candidate_root.clone(),
            participant_basis_root: row.participants.root().clone(),
            coverage_root: row.coverage.root().clone(),
            slot,
            obligations,
            evolution,
            packet_root: selected.packet_root,
        })
    }
}

impl WorkPackageReviewSubjectV2<'_> {
    pub(super) fn readiness(
        &self,
        policy: &super::live_satisfaction::WorkPackageReviewPolicyV2<'_>,
        satisfactions: &[WorkPackageLiveSatisfactionV1],
        current_revision: bool,
        current_selection: bool,
        work_package_root: &Sha256Digest,
        planning_root: &Sha256Digest,
    ) -> Result<WorkPackageReviewReadinessV1, Error> {
        let row = self;
        let reference = self.content.reference();
        let obligations = super::live_evolution::assignments(row.coverage);
        let mut missing_required_review_slots = Vec::new();
        let mut unsatisfied_slots = Vec::new();
        let mut open_findings = policy.findings.clone();
        for slot in &row.coverage.required_slots {
            let current = policy.current_review(*slot);
            let satisfied = obligations
                .iter()
                .filter(|obligation| obligation.required_slots.contains(slot))
                .all(|obligation| {
                    satisfactions.iter().any(|saved| {
                        saved.slot == *slot
                            && saved.obligation_key == obligation.key
                            && saved.obligation_root == obligation.obligation_root
                    })
                });
            if current.is_none() && !satisfied {
                missing_required_review_slots.push(*slot);
            }
            if !satisfied {
                unsatisfied_slots.push(*slot);
            }
        }
        open_findings
            .sort_by(|left, right| left.finding.finding_root.cmp(&right.finding.finding_root));
        let finding_batch_root = digest(
            &json!({"algorithm":"keelume.work_package.open-findings.v1", "generation_id":self.generation_id, "candidate_ref":reference, "findings":open_findings}),
        )?;
        let ready = row.content.candidate.state == DeclarationState::Frozen
            && current_revision
            && current_selection
            && missing_required_review_slots.is_empty()
            && unsatisfied_slots.is_empty()
            && open_findings.is_empty();
        Ok(WorkPackageReviewReadinessV1 {
            work_package_spec_ref: reference.clone(),
            work_package_root: work_package_root.clone(),
            planning_root: planning_root.clone(),
            state: row.content.candidate.state,
            current_revision,
            current_selection,
            missing_required_review_slots,
            unsatisfied_slots,
            open_findings,
            finding_batch_root,
            evolution: row
                .evolution
                .map(|_| {
                    policy.satisfaction_facts_for(&reference, row.candidate_root, satisfactions)
                })
                .transpose()?,
            ready,
        })
    }
}

pub(super) fn build_result(
    assignments: &[WorkPackageReviewAssignedV2],
    packet_root: &Sha256Digest,
    predecessor_findings: &[WorkPackageReviewOpenFindingV1],
    request: &WorkPackageReviewRequestV1,
    carries: &[WorkPackageLiveSatisfactionV1],
) -> Result<WorkPackageReviewResultV1, Error> {
    let assigned = assignments
        .iter()
        .map(|row| Ok((key(&row.key)?, row.obligation_root.clone())))
        .collect::<Result<BTreeMap<_, _>, Error>>()?;
    let mut passed = BTreeSet::new();
    for pass in &request.passed_obligations {
        let key = key(&pass.obligation_key)?;
        if assigned.get(&key) != Some(&pass.obligation_root) || !passed.insert(key) {
            return Err(error(
                Code::ReviewCoverageMismatch,
                "PASS obligation is unknown, duplicate or wrong-root",
            ));
        }
    }
    let mut finding_keys = BTreeSet::new();
    let mut finding_roots = BTreeSet::new();
    let mut new_findings = Vec::new();
    for draft in &request.findings {
        let key = key(&draft.obligation_key)?;
        if assigned.get(&key) != Some(&draft.obligation_root) {
            return Err(error(
                Code::ReviewCoverageMismatch,
                "Finding does not bind this exact packet obligation",
            ));
        }
        finding_keys.insert(key);
        let finding_root = digest(
            &json!({"algorithm":"keelume.work_package.review-finding.v2", "generation_id":request.generation_id,
            "candidate_ref":request.candidate_ref, "candidate_root":request.candidate_root, "operation_epoch":request.operation_epoch, "operation_id":request.operation_id,
            "packet_root":request.packet_root, "slot":request.slot, "reviewer_reference":request.reviewer_reference, "finding":draft}),
        )?;
        if !finding_roots.insert(finding_root.clone()) {
            return Err(error(
                Code::ReviewCoverageMismatch,
                "identical duplicate Finding",
            ));
        }
        new_findings.push(WorkPackageReviewOpenFindingV1 {
            finding: RecordedWorkPackageFindingV1 {
                source_candidate_ref: request.candidate_ref.clone(),
                source_candidate_root: request.candidate_root.clone(),
                source_operation_epoch: request.operation_epoch,
                source_operation_id: request.operation_id.clone(),
                source_packet_root: request.packet_root.clone(),
                reviewer_reference: request.reviewer_reference.clone(),
                source_slot: request.slot,
                obligation_key: draft.obligation_key.clone(),
                obligation_root: draft.obligation_root.clone(),
                severity: draft.severity,
                summary: draft.summary.clone(),
                required_risk_flags: draft.required_risk_flags.clone(),
                finding_root,
            },
            disposition_slot: request.slot,
        });
    }
    let carried = carries
        .iter()
        .map(|carry| key(&carry.obligation_key))
        .collect::<Result<BTreeSet<_>, _>>()?;
    if !passed.is_disjoint(&finding_keys)
        || assigned.keys().any(|key| {
            !passed.contains(key) && !finding_keys.contains(key) && !carried.contains(key)
        })
    {
        return Err(error(
            Code::ReviewCoverageMismatch,
            "every obligation needs fresh PASS/Findings or a currently permitted same-reviewer carry",
        ));
    }
    let expected = predecessor_findings
        .iter()
        .map(|finding| (finding.finding.finding_root.clone(), finding))
        .collect::<BTreeMap<_, _>>();
    let mut disposed = BTreeSet::new();
    let mut open_findings = Vec::new();
    for disposition in &request.predecessor_dispositions {
        let binding = disposition.binding();
        let original = expected.get(&binding.finding_root).ok_or_else(|| {
            error(
                Code::ReviewDispositionMismatch,
                "disposition is outside actual predecessor Findings",
            )
        })?;
        if !disposed.insert(binding.finding_root.clone()) || original.binding() != *binding {
            return Err(error(
                Code::ReviewDispositionMismatch,
                "disposition must preserve each original Finding/obligation/source/target slot exactly once",
            ));
        }
        if matches!(disposition, WorkPackageFindingDispositionV1::Open { .. }) {
            open_findings.push((*original).clone());
        }
    }
    if disposed.len() != expected.len() {
        return Err(error(
            Code::ReviewDispositionMismatch,
            "dispositions omit actual predecessor Findings",
        ));
    }
    open_findings.extend(new_findings);
    open_findings.sort_by(|left, right| left.finding.finding_root.cmp(&right.finding.finding_root));
    if (request.verdict == ReviewVerdict::Pass) != open_findings.is_empty() {
        return Err(error(
            Code::ReviewCoverageMismatch,
            "PASS requires no open Finding; changes_requested requires an actual open Finding",
        ));
    }
    let result_root = digest(
        &json!({"algorithm":"keelume.work_package.review-result.v2", "packet_root":packet_root,
        "request_semantics":request.semantic_projection()?, "open_findings":open_findings}),
    )?;
    Ok(WorkPackageReviewResultV1 {
        open_findings,
        result_root,
    })
}

impl WorkPackageCurrentV2 {
    /// Resolve the existing exact result coordinates without reselecting a
    /// newer review or taking over the review owner's Finding policy.
    pub fn issue_reference_for_result(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        candidate: &keelume_model::WorkPackageSpecRef,
        result_root: &keelume_model::Sha256Digest,
        finding_root: &keelume_model::Sha256Digest,
    ) -> Result<Option<crate::planning::draft::IssueReferenceV1>, Error> {
        use crate::planning::draft::{IssueReferenceCoordinateV1, IssueReferenceV1};
        let Some(record) = self.record(candidate) else {
            return Ok(None);
        };
        let Some(row) = record.reviews.iter().find(|row| {
            row.conclusion.candidate_ref == *candidate && row.result.result_root == *result_root
        }) else {
            return Ok(None);
        };
        let reference = IssueReferenceV1::WorkPackageReviewFinding {
            candidate: candidate.clone(),
            candidate_root: row.conclusion.candidate_root.clone(),
            result_root: result_root.clone(),
            finding_root: finding_root.clone(),
            result_coordinate: IssueReferenceCoordinateV1 {
                operation_epoch: row.conclusion.operation_epoch,
                operation_id: row.conclusion.operation_id.clone(),
                sequence: row.conclusion.sequence,
            },
        };
        Ok(self
            .issue_reference_facts(planning, &reference)?
            .map(|_| reference))
    }

    /// A current original review can establish a precise reference. Retired
    /// review originals remain unavailable, never synthesized from Issue history.
    pub fn issue_reference_facts(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        reference: &crate::planning::draft::IssueReferenceV1,
    ) -> Result<Option<crate::planning::draft::IssueReferenceFactsV1>, Error> {
        use crate::planning::draft::{IssueReferenceFactsV1, IssueReferenceV1};
        self.validate_selection(planning)?;
        let IssueReferenceV1::WorkPackageReviewFinding {
            candidate,
            candidate_root,
            result_coordinate,
            result_root,
            finding_root,
        } = reference
        else {
            return Ok(None);
        };
        let Some(record) = self.record(candidate) else {
            return Ok(None);
        };
        if record.candidate_content_root() != candidate_root {
            return Ok(None);
        }
        let original = record.reviews.iter().find(|row| {
            row.conclusion.candidate_ref == *candidate
                && row.conclusion.candidate_root == *candidate_root
                && row.conclusion.operation_epoch == result_coordinate.operation_epoch
                && row.conclusion.operation_id == result_coordinate.operation_id
                && row.conclusion.sequence == result_coordinate.sequence
                && row.result.result_root == *result_root
                && row.result.open_findings.iter().any(|open| {
                    open.finding.finding_root == *finding_root
                        && open.finding.source_candidate_ref == *candidate
                        && open.finding.source_candidate_root == *candidate_root
                        && open.finding.source_operation_epoch == result_coordinate.operation_epoch
                        && open.finding.source_operation_id == result_coordinate.operation_id
                })
        });
        if original.is_none() {
            return Ok(None);
        }
        let status = keelume_model::canonical::CanonicalPayload::from_value(json!({
            "work_package_root":self.root,
            "finding_root":finding_root,
            "open":record.projected_findings()?.iter().any(|row| row.open.finding.finding_root == *finding_root)
        })).map_err(|cause| error(Code::InvalidEvent, &cause.to_string()))?;
        Ok(Some(IssueReferenceFactsV1 {
            project_id: self.project.id.clone(),
            generation_id: self.generation_id.clone(),
            planning_root: planning.root().as_digest().clone(),
            owner_root: self.root.clone(),
            reference: reference.clone(),
            current_status: Some(status),
        }))
    }
}
