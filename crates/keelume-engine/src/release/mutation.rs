//! Complete reconciliation preparation. The result is not an append receipt.
use super::policy::{
    operation_conflict, release_incomplete, validate_human, validate_request_schema,
    validate_review,
};
use super::{
    ReleaseCurrentBasisV1, ReleaseErrorCodeV1, ReleaseErrorObjectV1, ReleaseErrorV1,
    ReleaseReconcileReceiptV1, ReleaseReconcileRequestV1, ReleaseRecordV1, ReleaseReplayV1,
    ReleaseSnapshotContextV1, roots, wire,
};
use keelume_model::{
    ActorRef, ObjectRef, Sha256Digest, ValidatedText, artifact::ArtifactRef,
    canonical::CanonicalPayload, event::EventReceipt,
};

pub struct PreparedReleaseEventV1 {
    operation_id: Sha256Digest,
    expected_sequence: u64,
    record: ReleaseRecordV1,
    resulting_state_root: Sha256Digest,
    action: ValidatedText,
    subjects: Vec<ObjectRef>,
    payload: CanonicalPayload,
}
impl ReleaseReplayV1<'_> {
    /// Exact retries are served by existing(); preparation refuses an occupied ID.
    /// All gates are repeated here, so a successful precheck is never authority.
    pub fn prepare_reconcile(
        &self,
        operation_id: Sha256Digest,
        request: ReleaseReconcileRequestV1,
        context: &ReleaseSnapshotContextV1,
    ) -> Result<PreparedReleaseEventV1, ReleaseErrorV1> {
        if self.existing(&operation_id, &request)?.is_some() {
            return Err(operation_conflict(&operation_id));
        }
        self.validate_snapshot(&context.snapshot)?;
        prepare_reconcile(
            operation_id,
            request,
            context,
            &self.state.state_root,
            &self.state.record_roots,
            super::replay::last_sequence(self.events),
        )
    }
}

impl ReleaseCurrentBasisV1 {
    /// Missing-only preparation. Application must first perform complete
    /// operation lookup at this cut; historical retry does not use this gate.
    pub fn prepare_reconcile(
        &self,
        operation_id: Sha256Digest,
        request: ReleaseReconcileRequestV1,
        context: &ReleaseSnapshotContextV1,
    ) -> Result<PreparedReleaseEventV1, ReleaseErrorV1> {
        validate_request_schema(&request)?;
        if request.project_id != self.project {
            return Err(ReleaseErrorV1::workspace(
                ReleaseErrorCodeV1::WorkspaceMismatch,
            ));
        }
        self.validate_snapshot(&context.snapshot)?;
        prepare_reconcile(
            operation_id,
            request,
            context,
            &self.state_root,
            &self.record_roots,
            self.source.sequence,
        )
    }
}

/// Shared approval, eligibility, encoding and result semantics. Only source
/// acquisition and historical Exact lookup differ between Full and Current.
fn prepare_reconcile(
    operation_id: Sha256Digest,
    request: ReleaseReconcileRequestV1,
    context: &ReleaseSnapshotContextV1,
    state_root: &Sha256Digest,
    prior_record_roots: &[Sha256Digest],
    sequence: u64,
) -> Result<PreparedReleaseEventV1, ReleaseErrorV1> {
    let request_digest = roots::request(&request)?;
    let snapshot = &context.snapshot;
    if &request.expected_release_state_root != state_root {
        return Err(ReleaseErrorV1::new(
            ReleaseErrorCodeV1::StaleState,
            Some(ReleaseErrorObjectV1::Project {
                project_id: request.project_id,
            }),
        ));
    }
    if request.release_basis_root != snapshot.release_basis_root {
        return Err(ReleaseErrorV1::new(
            ReleaseErrorCodeV1::StaleBasis,
            Some(ReleaseErrorObjectV1::Snapshot {
                snapshot_root: snapshot.snapshot_root.clone(),
            }),
        ));
    }
    if !snapshot.ready_for_reconciliation {
        return Err(release_incomplete(&snapshot));
    }
    if let Some(blocker) = context.removed_work_package_blockers().first() {
        return Err(ReleaseErrorV1::new(
            ReleaseErrorCodeV1::ReleaseIncomplete,
            Some(ReleaseErrorObjectV1::WorkPackage {
                work_package_id: blocker.work_package_id().clone(),
            }),
        ));
    }

    let review_root = if request.schema_version == 3 {
        if request.command_intent_digest.is_none() {
            return Err(ReleaseErrorV1::canonicalization());
        }
        context.validate_review(&request.review)?
    } else {
        validate_review(
            &request.review,
            &request.human_approval.actor,
            &snapshot,
            &context.implementer_sessions,
            &context.pass_reviewer_sessions,
        )?
    };
    let human_root = if request.schema_version == 3 {
        super::policy::validate_modern_human(
            &request.human_approval,
            &request.review,
            &review_root,
            snapshot,
        )?
    } else {
        validate_human(
            &request.human_approval,
            &request.review.actor,
            &review_root,
            &snapshot,
        )?
    };
    let mut record = ReleaseRecordV1 {
        schema_version: request.schema_version,
        command_intent_digest: request.command_intent_digest,
        snapshot: snapshot.clone(),
        request_digest: request_digest.clone(),
        review: request.review,
        review_confirmation_root: review_root.clone(),
        human_approval: request.human_approval,
        human_approval_root: human_root.clone(),
        record_root: Sha256Digest::zero(),
    };
    record.record_root = roots::record(&record)?;
    let mut record_roots = prior_record_roots.to_vec();
    record_roots.push(record.record_root.clone());
    let resulting_state_root = roots::state(&record.snapshot.project_id, &record_roots)?;
    let payload = wire::encode_payload(&record, state_root, &resulting_state_root)?;

    let action =
        ValidatedText::new(wire::ACTION).map_err(|_| ReleaseErrorV1::canonicalization())?;
    let subjects = vec![
        ObjectRef::Project {
            project_id: record.snapshot.project_id.clone(),
        },
        ObjectRef::PlanRevision {
            plan_id: record.snapshot.target_plan_ref.plan_id.clone(),
            revision: record.snapshot.target_plan_ref.revision,
        },
    ];
    let expected_sequence = sequence
        .checked_add(1)
        .ok_or_else(ReleaseErrorV1::stats_overflow)?;
    Ok(PreparedReleaseEventV1 {
        operation_id,
        expected_sequence,
        record,
        resulting_state_root,
        action,
        subjects,
        payload,
    })
}
impl PreparedReleaseEventV1 {
    /// Shared post-policy, pre-durable admission. Legacy reconciliation remains
    /// readable/retriable but cannot be newly published without modern sources.
    pub fn require_live_admission(&self) -> Result<(), ReleaseErrorV1> {
        if self.record.schema_version != 3 {
            return Err(ReleaseErrorV1::new(
                ReleaseErrorCodeV1::ReviewerSourceRequired,
                Some(ReleaseErrorObjectV1::Project {
                    project_id: self.record.snapshot.project_id.clone(),
                }),
            ));
        }
        Ok(())
    }

    pub fn operation_id(&self) -> &Sha256Digest {
        &self.operation_id
    }
    pub fn actor(&self) -> &ActorRef {
        self.record
            .review
            .review_origin
            .as_ref()
            .map_or(&self.record.human_approval.actor, |origin| {
                origin.identity.transmitter()
            })
    }
    pub fn action(&self) -> &ValidatedText {
        &self.action
    }
    pub fn subjects(&self) -> &[ObjectRef] {
        &self.subjects
    }
    pub fn artifacts(&self) -> &[ArtifactRef] {
        &[]
    }
    pub fn payload(&self) -> &CanonicalPayload {
        &self.payload
    }
    /// Bind the observable receipt identity. Physical append/draft hash validity
    /// and durability remain Store responsibilities; no post-append read is added.
    pub fn complete(
        &self,
        event: &EventReceipt,
    ) -> Result<ReleaseReconcileReceiptV1, ReleaseErrorV1> {
        if event.operation_id != self.operation_id || event.sequence != self.expected_sequence {
            return Err(operation_conflict(&self.operation_id));
        }
        Ok(ReleaseReconcileReceiptV1 {
            schema_version: 1,
            project_id: self.record.snapshot.project_id.clone(),
            target_plan_ref: self.record.snapshot.target_plan_ref.clone(),
            event_sequence: event.sequence,
            event_digest: event.event_digest.clone(),
            snapshot_root: self.record.snapshot.snapshot_root.clone(),
            release_basis_root: self.record.snapshot.release_basis_root.clone(),
            review_confirmation_root: self.record.review_confirmation_root.clone(),
            human_approval_root: self.record.human_approval_root.clone(),
            record_root: self.record.record_root.clone(),
            request_digest: self.record.request_digest.clone(),
            resulting_state_root: self.resulting_state_root.clone(),
        })
    }
}
