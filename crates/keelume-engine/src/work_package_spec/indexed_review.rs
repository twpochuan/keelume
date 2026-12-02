//! Indexed review requests retain complete checked acquisition. Their pure
//! reference and disposition rules do not require the replay container itself.
use super::{state::*, *};
use keelume_model::artifact::PublishedArtifact;
use keelume_model::{
    DeclarationState, FindingSeverity, PlanRef, ValidatedText, WorkPackageSpecRef,
};
use std::collections::BTreeSet;
#[derive(Clone)]
pub struct WorkPackageSpecIndexedFindingV1 {
    pub obligation_index: u64,
    pub severity: FindingSeverity,
    pub summary: ValidatedText,
    pub required_risk_flags: Vec<WorkPackageSpecRiskFlagV1>,
}
#[derive(Clone)]
pub struct WorkPackageSpecIndexedReviewV1 {
    pub approved_plan_ref: Option<PlanRef>,
    pub frozen_ref: WorkPackageSpecRef,
    pub previous_frozen_ref: Option<WorkPackageSpecRef>,
    pub packet_index: u64,
    pub findings: Vec<WorkPackageSpecIndexedFindingV1>,
}
impl WorkPackageSpecIndexedReviewV1 {
    /// A proposed owner statement for the checked packet, never source admission.
    pub fn review_statement(
        &self,
        replay: &WorkPackageSpecReplayV1,
        matrix: &WorkPackageSpecReviewCoverageV1,
        correction: Option<(&keelume_model::Sha256Digest, &ValidatedText)>,
        reviewer: &keelume_model::ActorRef,
        transmitter: &keelume_model::ActorRef,
    ) -> Result<serde_json::Value, WorkPackageSpecErrorV1> {
        self.admit_new(replay)?;
        let command = normalize_command(self.resolve_corrected_matrix(matrix, correction)?)?;
        mutation::review_statement(
            matrix,
            &replay.state.review_chains_by_candidate,
            reviewer,
            transmitter,
            &command,
        )
    }

    /// Admission for a new operation, never for historical request resolution.
    pub fn admit_new(
        &self,
        replay: &WorkPackageSpecReplayV1,
    ) -> Result<(), WorkPackageSpecErrorV1> {
        self.admit_new_from_record(
            replay.state.latest(&self.frozen_ref.work_package_id),
            record(&replay.state, &self.frozen_ref)?,
        )
    }

    pub(super) fn admit_new_from_record(
        &self,
        latest: Option<&WorkPackageSpecRef>,
        record: &WorkPackageSpecRevisionRecordV1,
    ) -> Result<(), WorkPackageSpecErrorV1> {
        self.context_reference_from_record(latest, record)?;
        if self.previous_frozen_ref.is_none()
            && record.revision_edge == WorkPackageSpecRevisionEdgeV1::CorrectFrozen
        {
            let mut error = work_package_error(
                WorkPackageSpecErrorCodeV1::ReviewMatrixMismatch,
                &self.frozen_ref,
            );
            error.detail =
                "CorrectFrozen review requires previous_frozen_ref; full mode is unsupported"
                    .into();
            return Err(error);
        }
        Ok(())
    }

    pub fn context_reference(
        &self,
        replay: &WorkPackageSpecReplayV1,
    ) -> Result<PlanRef, WorkPackageSpecErrorV1> {
        let record = record(&replay.state, &self.frozen_ref)?;
        self.context_reference_from_record(
            replay.state.latest(&self.frozen_ref.work_package_id),
            record,
        )
    }

    pub(super) fn context_reference_from_record(
        &self,
        latest: Option<&WorkPackageSpecRef>,
        record: &WorkPackageSpecRevisionRecordV1,
    ) -> Result<PlanRef, WorkPackageSpecErrorV1> {
        let frozen_ref = &self.frozen_ref;
        let approved_plan_ref = self.approved_plan_ref.as_ref();
        let previous_frozen_ref = self.previous_frozen_ref.as_ref();
        if latest != Some(frozen_ref)
            || &record.work_package_spec_ref != frozen_ref
            || record.state != DeclarationState::Frozen
        {
            return Err(work_package_error(
                WorkPackageSpecErrorCodeV1::WorkPackageSpecOriginMismatch,
                frozen_ref,
            ));
        }
        match previous_frozen_ref {
            None if approved_plan_ref == Some(&record.plan_ref) => {}
            Some(previous)
                if approved_plan_ref.is_none()
                    && record.revision_edge == WorkPackageSpecRevisionEdgeV1::CorrectFrozen
                    && record.previous.as_ref() == Some(previous) => {}
            _ => {
                return Err(work_package_error(
                    WorkPackageSpecErrorCodeV1::ReviewMatrixMismatch,
                    frozen_ref,
                ));
            }
        }
        Ok(record.plan_ref.clone())
    }
    pub fn resolve(
        &self,
        replay: &WorkPackageSpecReplayV1,
        context: &WorkPackageSpecPlanContextV1,
        previous_artifact: Option<&PublishedArtifact>,
        artifact: &PublishedArtifact,
    ) -> Result<WorkPackageSpecCommandV1, WorkPackageSpecErrorV1> {
        let reference = self.context_reference(replay)?;
        replay.validate_context(context)?;
        if context.plan_ref() != &reference || context.project.id != replay.state.project_id {
            return Err(plan_error(
                WorkPackageSpecErrorCodeV1::PlanProvenanceMismatch,
                &reference,
            ));
        }
        let matrix = compiler::matrix_from_observations(
            &replay.state,
            &replay.record_events,
            context,
            &self.frozen_ref,
            previous_artifact,
            artifact,
        )?;
        self.resolve_matrix(&matrix)
    }

    pub(super) fn resolve_corrected_matrix(
        &self,
        matrix: &WorkPackageSpecReviewCoverageV1,
        correction: Option<(&keelume_model::Sha256Digest, &ValidatedText)>,
    ) -> Result<WorkPackageSpecCommandV1, WorkPackageSpecErrorV1> {
        let command = self.resolve_matrix(matrix)?;
        let Some((previous_result_root, correction_reason)) = correction else {
            return Ok(command);
        };
        let WorkPackageSpecCommandV1::RecordReviewResult {
            frozen_ref,
            matrix_root,
            packet_root,
            draft,
        } = command
        else {
            unreachable!("indexed result")
        };
        Ok(WorkPackageSpecCommandV1::CorrectReviewResult {
            frozen_ref,
            matrix_root,
            packet_root,
            draft,
            previous_result_root: previous_result_root.clone(),
            correction_reason: correction_reason.clone(),
        })
    }

    /// Used only after the caller checks the request's context and constructs
    /// its matrix. Neither this conversion nor packet indexes admit a new
    /// operation; historical resolution deliberately does not call admit_new.
    pub(super) fn resolve_matrix(
        &self,
        matrix: &WorkPackageSpecReviewCoverageV1,
    ) -> Result<WorkPackageSpecCommandV1, WorkPackageSpecErrorV1> {
        let frozen_ref = &self.frozen_ref;
        let packet_index = self.packet_index;
        let findings = &self.findings;
        let packet_index = usize::try_from(packet_index).map_err(|_| {
            WorkPackageSpecErrorV1::local(
                WorkPackageSpecErrorCodeV1::ReviewPacketMismatch,
                Some(WorkPackageSpecObjectKeyV1::WorkPackageSpec(Some(
                    json_value(frozen_ref),
                ))),
            )
        })?;
        let packet = matrix.packets.get(packet_index).ok_or_else(|| {
            WorkPackageSpecErrorV1::local(
                WorkPackageSpecErrorCodeV1::ReviewPacketMismatch,
                Some(WorkPackageSpecObjectKeyV1::WorkPackageSpec(Some(
                    json_value(frozen_ref),
                ))),
            )
        })?;
        let indexes = findings
            .iter()
            .map(|finding| usize::try_from(finding.obligation_index))
            .collect::<Result<BTreeSet<_>, _>>()
            .map_err(|_| disposition_error(&packet.packet_root))?;
        if indexes.len() != findings.len()
            || indexes
                .iter()
                .any(|index| *index >= packet.obligations.len())
        {
            return Err(disposition_error(&packet.packet_root));
        }
        let draft = super::WorkPackageSpecReviewResultDraftV1 {
            review_identity: None,
            passed_obligations: packet
                .obligations
                .iter()
                .enumerate()
                .filter(|(index, _)| !indexes.contains(index))
                .map(|(_, obligation)| obligation.key.clone())
                .collect(),
            findings: findings
                .iter()
                .map(|finding| {
                    let index = usize::try_from(finding.obligation_index).expect("validated above");
                    let obligation = &packet.obligations[index];
                    super::WorkPackageReviewFindingDraftV1 {
                        obligation_key: obligation.key.clone(),
                        obligation_root: obligation.obligation_root.clone(),
                        severity: finding.severity,
                        summary: finding.summary.clone(),
                        required_risk_flags: finding.required_risk_flags.clone(),
                    }
                })
                .collect(),
        };
        Ok(WorkPackageSpecCommandV1::RecordReviewResult {
            frozen_ref: frozen_ref.clone(),
            matrix_root: matrix.review_coverage_root.clone(),
            packet_root: packet.packet_root.clone(),
            draft,
        })
    }
}
