//! Strict Attempt-owner wire decoding. No public authority constructors.

use super::live::*;
use super::{AttemptErrorV1 as Error, AttemptWorksetV1};
use keelume_model::canonical::{CanonicalPayload, canonicalize_json_value_v1};
use keelume_model::event::EventReceipt;
use keelume_model::path::PathClass;
use keelume_model::{
    AttemptId, AttemptState, DeclaredContributionV1, DeclaredRef, FindingId, GenerationId,
    GitCommitId, PlanRef, ProjectId, RepoRelativePath, Sha256Digest, ValidatedText, WorkPackageId,
    WorkPackageSpecRef, WorkspaceBinding,
};
use serde_json::{Map, Value};

pub(super) fn object<'a>(
    value: &'a Value,
    fields: &[&str],
) -> Result<&'a Map<String, Value>, Error> {
    let object = value
        .as_object()
        .ok_or_else(|| invalid("expected object"))?;
    if object.len() != fields.len() || fields.iter().any(|field| !object.contains_key(*field)) {
        return Err(invalid("unknown or missing Attempt wire field"));
    }
    Ok(object)
}

pub(super) fn array(value: &Value) -> Result<&[Value], Error> {
    value
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| invalid("expected array"))
}

pub(super) fn string(value: &Value) -> Result<&str, Error> {
    value.as_str().ok_or_else(|| invalid("expected string"))
}

pub(super) fn number(value: &Value) -> Result<u64, Error> {
    value
        .as_u64()
        .ok_or_else(|| invalid("expected unsigned integer"))
}

fn boolean(value: &Value) -> Result<bool, Error> {
    value.as_bool().ok_or_else(|| invalid("expected boolean"))
}

fn bytes(value: &Value) -> Result<Vec<u8>, Error> {
    canonicalize_json_value_v1(value).map_err(|error| invalid(error.to_string()))
}

pub(super) fn model<T>(
    value: &Value,
    decode: fn(&[u8]) -> Result<T, keelume_model::ModelError>,
) -> Result<T, Error> {
    decode(&bytes(value)?).map_err(|error| invalid(error.to_string()))
}

fn optional<T>(
    value: &Value,
    decode: impl FnOnce(&Value) -> Result<T, Error>,
) -> Result<Option<T>, Error> {
    if value.is_null() {
        Ok(None)
    } else {
        decode(value).map(Some)
    }
}

macro_rules! atom {
    ($value:expr, $kind:ty) => {
        <$kind>::new(string($value)?).map_err(|error| invalid(error.to_string()))?
    };
}

pub(super) fn digest(value: &Value) -> Result<Sha256Digest, Error> {
    Ok(atom!(value, Sha256Digest))
}

pub(super) fn paths(value: &Value) -> Result<Vec<RepoRelativePath>, Error> {
    let result = array(value)?
        .iter()
        .map(|item| Ok(atom!(item, RepoRelativePath)))
        .collect::<Result<Vec<_>, Error>>()?;
    if !ordered(&result) {
        return Err(invalid("paths are not sorted and unique"));
    }
    Ok(result)
}

pub(super) fn commits(value: &Value) -> Result<Vec<GitCommitId>, Error> {
    let result = array(value)?
        .iter()
        .map(|item| Ok(atom!(item, GitCommitId)))
        .collect::<Result<Vec<_>, Error>>()?;
    if !ordered(&result) {
        return Err(invalid("commits are not sorted and unique"));
    }
    Ok(result)
}

pub(super) fn cut(value: &Value) -> Result<AttemptCurrentCutV1, Error> {
    let fields = object(
        value,
        &[
            "sequence",
            "event_digest",
            "planning_root",
            "work_package_root",
            "attempt_root",
            "finding_root",
        ],
    )?;
    let sequence = number(&fields["sequence"])?;
    if sequence == 0 {
        return Err(invalid("Attempt cut is not initialized"));
    }
    Ok(AttemptCurrentCutV1 {
        sequence,
        event_digest: digest(&fields["event_digest"])?,
        planning_root: digest(&fields["planning_root"])?,
        work_package_root: digest(&fields["work_package_root"])?,
        attempt_root: digest(&fields["attempt_root"])?,
        finding_root: digest(&fields["finding_root"])?,
    })
}

fn continuation(value: &Value) -> Result<AttemptCurrentContinuationV1, Error> {
    let fields = object(value, &["predecessor_id", "predecessor_record_root"])?;
    Ok(AttemptCurrentContinuationV1 {
        predecessor_id: atom!(&fields["predecessor_id"], AttemptId),
        predecessor_record_root: digest(&fields["predecessor_record_root"])?,
    })
}

pub(super) fn request(value: &Value) -> Result<AttemptCurrentRequestV1, Error> {
    match value.get("action").and_then(Value::as_str) {
        Some("start") => start_request(value).map(AttemptCurrentRequestV1::Start),
        Some("abort") => abort_request(value).map(AttemptCurrentRequestV1::Abort),
        Some("review") => review_request(value).map(AttemptCurrentRequestV1::Review),
        Some("resume") => resume_request(value).map(AttemptCurrentRequestV1::Resume),
        Some("save") => save::request::AttemptSaveRequestV1::from_value(value)
            .map(AttemptCurrentRequestV1::Save),
        Some("checkpoint" | "submit" | "continue") => {
            progress_request(value).map(AttemptCurrentRequestV1::Progress)
        }
        _ => Err(invalid("unsupported Attempt action")),
    }
}

fn review_disposition(value: &Value) -> Result<AttemptReviewFindingDispositionV1, Error> {
    let f = object(
        value,
        &[
            "finding_id",
            "finding_record_root",
            "correction_lineage_root",
            "disposition",
        ],
    )?;
    Ok(AttemptReviewFindingDispositionV1 {
        finding_id: atom!(&f["finding_id"], FindingId),
        finding_record_root: digest(&f["finding_record_root"])?,
        correction_lineage_root: optional(&f["correction_lineage_root"], digest)?,
        disposition: match string(&f["disposition"])? {
            "open" => AttemptReviewDispositionV1::Open,
            "resolved" => AttemptReviewDispositionV1::Resolved,
            "not_applicable" => AttemptReviewDispositionV1::NotApplicable,
            _ => return Err(invalid("unsupported review disposition")),
        },
    })
}

fn review_request(value: &Value) -> Result<AttemptReviewRequestV1, Error> {
    let f = object(
        value,
        &[
            "protocol",
            "schema_version",
            "action",
            "project_id",
            "generation_id",
            "operation_id",
            "operation_epoch",
            "attempt_id",
            "actor_reference",
            "reviewer_reference",
            "expected",
            "expected_record_root",
            "expected_binding_root",
            "expected_submission_root",
            "expected_candidate_root",
            "expected_review_basis_root",
            "expected_evidence_root",
            "evidence_selector",
            "verdict",
            "findings",
            "statement",
        ],
    )?;
    if string(&f["protocol"])? != keelume_model::NG_PROTOCOL
        || number(&f["schema_version"])? != 3
        || string(&f["action"])? != "review"
    {
        return Err(invalid("unsupported Review protocol/version"));
    }
    let findings = array(&f["findings"])?
        .iter()
        .map(review_disposition)
        .collect::<Result<Vec<_>, _>>()?;
    if !findings
        .windows(2)
        .all(|pair| pair[0].finding_id < pair[1].finding_id)
    {
        return Err(invalid("Review Findings are not sorted and unique"));
    }
    Ok(AttemptReviewRequestV1 {
        protocol: keelume_model::NG_PROTOCOL.to_owned(),
        schema_version: 3,
        action: AttemptCurrentActionV1::Review,
        project_id: atom!(&f["project_id"], ProjectId),
        generation_id: atom!(&f["generation_id"], GenerationId),
        operation_id: digest(&f["operation_id"])?,
        operation_epoch: keelume_model::OperationEpoch::new(number(&f["operation_epoch"])?)
            .map_err(|e| invalid(e.to_string()))?,
        attempt_id: atom!(&f["attempt_id"], AttemptId),
        actor_reference: atom!(&f["actor_reference"], DeclaredRef),
        reviewer_reference: atom!(&f["reviewer_reference"], DeclaredRef),
        expected: cut(&f["expected"])?,
        expected_record_root: digest(&f["expected_record_root"])?,
        expected_binding_root: digest(&f["expected_binding_root"])?,
        expected_submission_root: digest(&f["expected_submission_root"])?,
        expected_candidate_root: digest(&f["expected_candidate_root"])?,
        expected_review_basis_root: digest(&f["expected_review_basis_root"])?,
        expected_evidence_root: optional(&f["expected_evidence_root"], digest)?,
        evidence_selector: optional(&f["evidence_selector"], |v| {
            let x = object(v, &["manifest_path", "manifest_digest"])?;
            Ok(AttemptReviewEvidenceSelectorV1 {
                manifest_path: atom!(&x["manifest_path"], RepoRelativePath),
                manifest_digest: digest(&x["manifest_digest"])?,
            })
        })?,
        verdict: match string(&f["verdict"])? {
            "pass" => keelume_model::ReviewVerdict::Pass,
            "changes_requested" => keelume_model::ReviewVerdict::ChangesRequested,
            _ => return Err(invalid("unsupported Review verdict")),
        },
        findings,
        statement: atom!(&f["statement"], ValidatedText),
    })
}

fn resume_request(value: &Value) -> Result<AttemptResumeRequestV1, Error> {
    let f = object(
        value,
        &[
            "protocol",
            "schema_version",
            "action",
            "project_id",
            "generation_id",
            "operation_id",
            "operation_epoch",
            "attempt_id",
            "actor_reference",
            "expected",
            "expected_record_root",
            "expected_binding_root",
            "expected_review_root",
            "statement",
        ],
    )?;
    if string(&f["protocol"])? != keelume_model::NG_PROTOCOL
        || number(&f["schema_version"])? != 2
        || string(&f["action"])? != "resume"
    {
        return Err(invalid("unsupported Resume protocol/version"));
    }
    Ok(AttemptResumeRequestV1 {
        protocol: keelume_model::NG_PROTOCOL.to_owned(),
        schema_version: 2,
        action: AttemptCurrentActionV1::Resume,
        project_id: atom!(&f["project_id"], ProjectId),
        generation_id: atom!(&f["generation_id"], GenerationId),
        operation_id: digest(&f["operation_id"])?,
        operation_epoch: keelume_model::OperationEpoch::new(number(&f["operation_epoch"])?)
            .map_err(|e| invalid(e.to_string()))?,
        attempt_id: atom!(&f["attempt_id"], AttemptId),
        actor_reference: atom!(&f["actor_reference"], DeclaredRef),
        expected: cut(&f["expected"])?,
        expected_record_root: digest(&f["expected_record_root"])?,
        expected_binding_root: digest(&f["expected_binding_root"])?,
        expected_review_root: digest(&f["expected_review_root"])?,
        statement: atom!(&f["statement"], ValidatedText),
    })
}

fn texts(value: &Value) -> Result<Vec<ValidatedText>, Error> {
    array(value)?
        .iter()
        .map(|value| Ok(atom!(value, ValidatedText)))
        .collect()
}

fn progress_request(value: &Value) -> Result<AttemptProgressRequestV1, Error> {
    let checkpoint = value.get("action").and_then(Value::as_str) == Some("checkpoint");
    let continuing = value.get("action").and_then(Value::as_str) == Some("continue");
    let mut names = vec![
        "protocol",
        "schema_version",
        "action",
        "project_id",
        "generation_id",
        "operation_id",
        "operation_epoch",
        "attempt_id",
        "actor_reference",
        "expected",
        "expected_record_root",
        "expected_binding_root",
        "workspace_binding",
    ];
    if checkpoint {
        names.extend([
            "summary",
            "unfinished_responsibilities",
            "evidence_limits",
            "contributions",
        ]);
    } else {
        names.push("statement");
        if continuing {
            names.extend(["target_work_package_spec_ref", "expected_successor_root"]);
        }
    }
    let fields = object(value, &names)?;
    if string(&fields["protocol"])? != keelume_model::NG_PROTOCOL
        || number(&fields["schema_version"])? != (if continuing { 3 } else { 2 })
        || (!checkpoint && !continuing && string(&fields["action"])? != "submit")
    {
        return Err(invalid("unsupported progress protocol/version/action"));
    }
    let content = if checkpoint {
        AttemptProgressContentV1::Checkpoint {
            summary: atom!(&fields["summary"], ValidatedText),
            unfinished_responsibilities: texts(&fields["unfinished_responsibilities"])?,
            evidence_limits: texts(&fields["evidence_limits"])?,
            contributions: array(&fields["contributions"])?
                .iter()
                .map(|row| model(row, keelume_model::DeclaredContributionV1::from_json_v1))
                .collect::<Result<_, _>>()?,
        }
    } else if continuing {
        AttemptProgressContentV1::Continue {
            target_work_package_spec_ref: model(
                &fields["target_work_package_spec_ref"],
                WorkPackageSpecRef::from_json_v1,
            )?,
            expected_successor_root: digest(&fields["expected_successor_root"])?,
            statement: atom!(&fields["statement"], ValidatedText),
        }
    } else {
        AttemptProgressContentV1::Submit {
            statement: atom!(&fields["statement"], ValidatedText),
        }
    };
    Ok(AttemptProgressRequestV1 {
        protocol: keelume_model::NG_PROTOCOL.to_owned(),
        schema_version: if continuing { 3 } else { 2 },
        project_id: atom!(&fields["project_id"], ProjectId),
        generation_id: atom!(&fields["generation_id"], GenerationId),
        operation_id: digest(&fields["operation_id"])?,
        operation_epoch: keelume_model::OperationEpoch::new(number(&fields["operation_epoch"])?)
            .map_err(|error| invalid(error.to_string()))?,
        attempt_id: atom!(&fields["attempt_id"], AttemptId),
        actor_reference: atom!(&fields["actor_reference"], DeclaredRef),
        expected: cut(&fields["expected"])?,
        expected_record_root: digest(&fields["expected_record_root"])?,
        expected_binding_root: digest(&fields["expected_binding_root"])?,
        workspace_binding: model(&fields["workspace_binding"], WorkspaceBinding::from_json_v1)?,
        content,
    })
}

pub(super) fn start_request(value: &Value) -> Result<AttemptStartRequestV1, Error> {
    let extended = value["schema_version"].as_u64() == Some(4);
    let mut names = [
        "protocol",
        "schema_version",
        "action",
        "project_id",
        "generation_id",
        "operation_id",
        "operation_epoch",
        "attempt_id",
        "work_package_spec_ref",
        "actor_reference",
        "implementer_reference",
        "expected",
        "workspace_binding",
        "expected_delivery_base",
        "continue_from",
        "implementation_successor_from",
        "statement",
    ]
    .to_vec();
    if extended {
        names.push("handoff");
    }
    let fields = object(value, &names)?;
    if string(&fields["protocol"])? != keelume_model::NG_PROTOCOL
        || !extended && number(&fields["schema_version"])? != 3
        || string(&fields["action"])? != "start"
    {
        return Err(invalid("unsupported Start request protocol/version"));
    }
    if !fields["continue_from"].is_null() && !fields["implementation_successor_from"].is_null() {
        return Err(invalid("Start predecessor modes are mutually exclusive"));
    }
    Ok(AttemptStartRequestV1 {
        handoff: if extended {
            let h = object(
                &fields["handoff"],
                &["recovery_appointment", "withdrawal_operation_id"],
            )?;
            let recovery_appointment = optional(&h["recovery_appointment"], |row| {
                let a = object(
                    row,
                    &["delegate_reference", "source_reference", "statement"],
                )?;
                Ok(RecoveryAppointment {
                    delegate_reference: atom!(&a["delegate_reference"], DeclaredRef),
                    source_reference: atom!(&a["source_reference"], ValidatedText),
                    statement: atom!(&a["statement"], ValidatedText),
                })
            })?;
            let withdrawal_operation_id = optional(&h["withdrawal_operation_id"], digest)?;
            if recovery_appointment.is_none() && withdrawal_operation_id.is_none()
                || withdrawal_operation_id.is_some() && fields["continue_from"].is_null()
            {
                return Err(invalid(
                    "handoff requires its appointment or an exact Aborted predecessor withdrawal",
                ));
            }
            Some(HandoffStart {
                recovery_appointment,
                withdrawal_operation_id,
            })
        } else {
            None
        },
        protocol: keelume_model::NG_PROTOCOL.to_owned(),
        schema_version: if extended { 4 } else { 3 },
        action: AttemptCurrentActionV1::Start,
        project_id: atom!(&fields["project_id"], ProjectId),
        generation_id: atom!(&fields["generation_id"], GenerationId),
        operation_id: digest(&fields["operation_id"])?,
        operation_epoch: keelume_model::OperationEpoch::new(number(&fields["operation_epoch"])?)
            .map_err(|error| invalid(error.to_string()))?,
        attempt_id: atom!(&fields["attempt_id"], AttemptId),
        work_package_spec_ref: model(
            &fields["work_package_spec_ref"],
            WorkPackageSpecRef::from_json_v1,
        )?,
        actor_reference: atom!(&fields["actor_reference"], DeclaredRef),
        implementer_reference: atom!(&fields["implementer_reference"], DeclaredRef),
        expected: cut(&fields["expected"])?,
        workspace_binding: model(&fields["workspace_binding"], WorkspaceBinding::from_json_v1)?,
        expected_delivery_base: atom!(&fields["expected_delivery_base"], GitCommitId),
        continue_from: optional(&fields["continue_from"], continuation)?,
        implementation_successor_from: optional(
            &fields["implementation_successor_from"],
            continuation,
        )?,
        statement: atom!(&fields["statement"], ValidatedText),
    })
}

fn abort_request(value: &Value) -> Result<AttemptAbortRequestV1, Error> {
    let extended = value["schema_version"].as_u64() == Some(3);
    let mut names = [
        "protocol",
        "schema_version",
        "action",
        "project_id",
        "generation_id",
        "operation_id",
        "operation_epoch",
        "attempt_id",
        "actor_reference",
        "expected",
        "expected_record_root",
        "mode",
        "reason",
    ]
    .to_vec();
    if extended {
        names.push("assignment");
    }
    let fields = object(value, &names)?;
    if string(&fields["protocol"])? != keelume_model::NG_PROTOCOL
        || !extended && number(&fields["schema_version"])? != 2
        || string(&fields["action"])? != "abort"
    {
        return Err(invalid("unsupported Abort request protocol/version"));
    }
    let mode = match string(&fields["mode"])? {
        "normal" => AttemptAbortModeV1::Normal,
        "canonical_only_recovery" => AttemptAbortModeV1::CanonicalOnlyRecovery,
        _ => return Err(invalid("unsupported Abort mode")),
    };
    Ok(AttemptAbortRequestV1 {
        assignment: if extended {
            let a = object(
                &fields["assignment"],
                &[
                    "receiver_reference",
                    "saved_commit",
                    "source_reference",
                    "statement",
                ],
            )?;
            Some(ReceiverAssignment {
                receiver_reference: atom!(&a["receiver_reference"], DeclaredRef),
                saved_commit: atom!(&a["saved_commit"], GitCommitId),
                source_reference: atom!(&a["source_reference"], ValidatedText),
                statement: atom!(&a["statement"], ValidatedText),
            })
        } else {
            None
        },
        protocol: keelume_model::NG_PROTOCOL.to_owned(),
        schema_version: if extended { 3 } else { 2 },
        action: AttemptCurrentActionV1::Abort,
        project_id: atom!(&fields["project_id"], ProjectId),
        generation_id: atom!(&fields["generation_id"], GenerationId),
        operation_id: digest(&fields["operation_id"])?,
        operation_epoch: keelume_model::OperationEpoch::new(number(&fields["operation_epoch"])?)
            .map_err(|error| invalid(error.to_string()))?,
        attempt_id: atom!(&fields["attempt_id"], AttemptId),
        actor_reference: atom!(&fields["actor_reference"], DeclaredRef),
        expected: cut(&fields["expected"])?,
        expected_record_root: digest(&fields["expected_record_root"])?,
        mode,
        reason: atom!(&fields["reason"], ValidatedText),
    })
}

pub(super) fn coordinate(value: &Value) -> Result<AttemptCurrentCoordinateV1, Error> {
    let fields = object(value, &["operation_epoch", "operation_id", "sequence"])?;
    let sequence = number(&fields["sequence"])?;
    if sequence == 0 {
        return Err(invalid("Attempt coordinate is zero"));
    }
    Ok(AttemptCurrentCoordinateV1 {
        operation_epoch: keelume_model::OperationEpoch::new(number(&fields["operation_epoch"])?)
            .map_err(|e| invalid(e.to_string()))?,
        operation_id: digest(&fields["operation_id"])?,
        sequence,
    })
}

fn work_package_coordinate(
    value: &Value,
) -> Result<crate::work_package_spec::live::WorkPackageCurrentCoordinateV2, Error> {
    crate::work_package_spec::live::WorkPackageCurrentCoordinateV2::from_json(&bytes(value)?)
        .map_err(|error| invalid(error.to_string()))
}

fn receipt(value: &Value) -> Result<EventReceipt, Error> {
    let fields = object(
        value,
        &[
            "protocol",
            "generation_id",
            "operation_id",
            "sequence",
            "draft_digest",
            "event_digest",
        ],
    )?;
    if string(&fields["protocol"])? != keelume_model::NG_PROTOCOL
        || number(&fields["sequence"])? == 0
    {
        return Err(invalid("invalid WorkPackage approval receipt"));
    }
    Ok(EventReceipt {
        protocol: keelume_model::NG_PROTOCOL.to_owned(),
        generation_id: atom!(&fields["generation_id"], GenerationId),
        operation_id: digest(&fields["operation_id"])?,
        sequence: number(&fields["sequence"])?,
        draft_digest: digest(&fields["draft_digest"])?,
        event_digest: digest(&fields["event_digest"])?,
    })
}

pub(super) fn source(value: &Value) -> Result<AttemptWorkPackageApprovalSourceV1, Error> {
    let fields = object(
        value,
        &[
            "project_id",
            "generation_id",
            "approved_ref",
            "artifact",
            "approval_coordinate",
            "approval_receipt",
            "origin_plan_ref",
            "selected_plan_ref",
            "selection_coordinate",
            "selection_occurrence_root",
            "qualification_kind",
            "qualification_root",
            "planning_root",
            "work_package_root",
            "work_package_participant_basis_root",
            "provenance",
            "source_cut",
            "source_root",
        ],
    )?;
    let qualification_kind = match string(&fields["qualification_kind"])? {
        "direct_approved" => {
            crate::work_package_spec::live::WorkPackageQualificationKindV1::DirectApproved
        }
        "carried_unchanged" => {
            crate::work_package_spec::live::WorkPackageQualificationKindV1::CarriedUnchanged
        }
        _ => return Err(invalid("unknown WorkPackage qualification kind")),
    };
    let source = AttemptWorkPackageApprovalSourceV1 {
        project_id: atom!(&fields["project_id"], ProjectId),
        generation_id: atom!(&fields["generation_id"], GenerationId),
        approved_ref: model(&fields["approved_ref"], WorkPackageSpecRef::from_json_v1)?,
        artifact: model(
            &fields["artifact"],
            keelume_model::artifact::ArtifactRef::from_json,
        )?,
        approval_coordinate: work_package_coordinate(&fields["approval_coordinate"])?,
        approval_receipt: receipt(&fields["approval_receipt"])?,
        origin_plan_ref: model(&fields["origin_plan_ref"], PlanRef::from_json_v1)?,
        selected_plan_ref: model(&fields["selected_plan_ref"], PlanRef::from_json_v1)?,
        selection_coordinate: work_package_coordinate(&fields["selection_coordinate"])?,
        selection_occurrence_root: digest(&fields["selection_occurrence_root"])?,
        qualification_kind,
        qualification_root: digest(&fields["qualification_root"])?,
        planning_root: digest(&fields["planning_root"])?,
        work_package_root: digest(&fields["work_package_root"])?,
        work_package_participant_basis_root: digest(
            &fields["work_package_participant_basis_root"],
        )?,
        provenance: CanonicalPayload::from_value(fields["provenance"].clone())
            .map_err(|error| invalid(error.to_string()))?,
        source_cut: number(&fields["source_cut"])?,
        source_root: digest(&fields["source_root"])?,
    };
    source.validate()?;
    Ok(source)
}

fn binding(value: &Value, id: &AttemptId) -> Result<AttemptCurrentBindingV1, Error> {
    let mut names = vec![
        "sequence",
        "introduced_at",
        "previous_binding_root",
        "work_package_source",
        "allowed_paths",
        "workset_policy",
        "workspace",
        "root",
    ];
    if value.get("continuation").is_some() {
        names.push("continuation");
    }
    let fields = object(value, &names)?;
    Ok(AttemptCurrentBindingV1 {
        sequence: number(&fields["sequence"])?,
        introduced_at: coordinate(&fields["introduced_at"])?,
        previous_binding_root: optional(&fields["previous_binding_root"], digest)?,
        work_package_source: source(&fields["work_package_source"])?,
        allowed_paths: paths(&fields["allowed_paths"])?,
        workset_policy: optional(&fields["workset_policy"], |value| {
            model(value, keelume_model::WorksetPolicyV1::from_json_v1)
        })?,
        workspace: super::wire::decode_workspace(fields["workspace"].clone(), id)?,
        continuation: fields
            .get("continuation")
            .map(|value| {
                let row = object(
                    value,
                    &[
                        "progress",
                        "work_package_participants",
                        "authority_originals",
                        "saved_candidate_count",
                    ],
                )?;
                Ok(AttemptBindingContinuationV1 {
                    progress: progress_record(&row["progress"], id)?,
                    work_package_participants: participant(&row["work_package_participants"])?,
                    authority_originals: CanonicalPayload::from_value(
                        row["authority_originals"].clone(),
                    )
                    .map_err(|error| invalid(error.to_string()))?,
                    saved_candidate_count: number(&row["saved_candidate_count"])?,
                })
            })
            .transpose()?,
        root: digest(&fields["root"])?,
    })
}

fn finding_action(value: &Value) -> Result<AttemptFindingActionV1, Error> {
    match string(value)? {
        "start" => Ok(AttemptFindingActionV1::Start),
        "checkpoint" => Ok(AttemptFindingActionV1::Checkpoint),
        "submit" => Ok(AttemptFindingActionV1::Submit),
        "continue" => Ok(AttemptFindingActionV1::Continue),
        "write_lease" => Ok(AttemptFindingActionV1::WriteLease),
        "evidence_native_claim" => Ok(AttemptFindingActionV1::EvidenceNativeClaim),
        "evidence_adapter_claim" => Ok(AttemptFindingActionV1::EvidenceAdapterClaim),
        "resume" => Ok(AttemptFindingActionV1::Resume),
        _ => Err(invalid("unknown Finding blocked action")),
    }
}

pub(super) fn findings(value: &Value) -> Result<AttemptFindingFactsV1, Error> {
    let fields = object(
        value,
        &[
            "schema_version",
            "project_id",
            "generation_id",
            "finding_root",
            "work_package_id",
            "attempt_id",
            "binding_root",
            "work_package_qualification_root",
            "applicable",
        ],
    )?;
    if number(&fields["schema_version"])? != 2 {
        return Err(invalid("unsupported Finding facts version"));
    }
    let applicable = array(&fields["applicable"])?
        .iter()
        .map(|value| {
            let row = object(
                value,
                &[
                    "finding_id",
                    "record_root",
                    "blocked_actions",
                    "reviewer_origin",
                    "review_reference_required",
                    "pass_disposition_required",
                    "correction_lineage_root",
                ],
            )?;
            let blocked_actions = array(&row["blocked_actions"])?
                .iter()
                .map(finding_action)
                .collect::<Result<Vec<_>, Error>>()?;
            if !ordered(&blocked_actions) {
                return Err(invalid("Finding actions are not sorted and unique"));
            }
            Ok(AttemptApplicableFindingV1 {
                finding_id: atom!(&row["finding_id"], FindingId),
                record_root: digest(&row["record_root"])?,
                blocked_actions,
                reviewer_origin: optional(&row["reviewer_origin"], reviewer_finding_origin)?,
                review_reference_required: boolean(&row["review_reference_required"])?,
                pass_disposition_required: boolean(&row["pass_disposition_required"])?,
                correction_lineage_root: optional(&row["correction_lineage_root"], digest)?,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    if !applicable
        .windows(2)
        .all(|pair| pair[0].finding_id < pair[1].finding_id)
    {
        return Err(invalid("Findings are not sorted and unique"));
    }
    Ok(AttemptFindingFactsV1 {
        schema_version: 2,
        project_id: atom!(&fields["project_id"], ProjectId),
        generation_id: atom!(&fields["generation_id"], GenerationId),
        finding_root: digest(&fields["finding_root"])?,
        work_package_id: atom!(&fields["work_package_id"], WorkPackageId),
        attempt_id: optional(&fields["attempt_id"], |value| Ok(atom!(value, AttemptId)))?,
        binding_root: optional(&fields["binding_root"], digest)?,
        work_package_qualification_root: digest(&fields["work_package_qualification_root"])?,
        applicable,
    })
}

pub(super) fn workset(value: &Value) -> Result<AttemptWorksetV1, Error> {
    let mut names = vec![
        "attempt_id",
        "head",
        "tracked_changes",
        "untracked_added",
        "ignored_added",
        "root",
    ];
    if value.get("workset_policy").is_some() {
        names.push("workset_policy");
    }
    let fields = object(value, &names)?;
    let workset_policy = fields
        .get("workset_policy")
        .map(|value| model(value, keelume_model::WorksetPolicyV1::from_json_v1))
        .transpose()?;
    let workset = AttemptWorksetV1 {
        attempt_id: atom!(&fields["attempt_id"], AttemptId),
        workset_policy,
        head: atom!(&fields["head"], GitCommitId),
        tracked_changes: paths(&fields["tracked_changes"])?,
        untracked_added: paths(&fields["untracked_added"])?,
        ignored_added: paths(&fields["ignored_added"])?,
        root: digest(&fields["root"])?,
    };
    if super::roots::workset_root(&workset)? != workset.root {
        return Err(invalid("workset root mismatch"));
    }
    Ok(workset)
}

fn path_kind(value: &Value) -> Result<RecordedPathKindV1, Error> {
    match string(value)? {
        "absent" => Ok(RecordedPathKindV1::Absent),
        "regular_file" => Ok(RecordedPathKindV1::RegularFile),
        "other" => Ok(RecordedPathKindV1::Other),
        _ => Err(invalid("unknown no-follow path observation")),
    }
}

fn path_class(value: &Value) -> Result<PathClass, Error> {
    match string(value)? {
        "tracked" => Ok(PathClass::Tracked),
        "untracked" => Ok(PathClass::Untracked),
        "ignored" => Ok(PathClass::Ignored),
        _ => Err(invalid("invalid inventory path class")),
    }
}

pub(super) fn recorded_path(value: &Value) -> Result<RecordedPathV1, Error> {
    let fields = object(
        value,
        &["path", "class", "initial", "currently_ignored", "boundary"],
    )?;
    Ok(RecordedPathV1 {
        path: atom!(&fields["path"], RepoRelativePath),
        class: optional(&fields["class"], path_class)?,
        initial: path_kind(&fields["initial"])?,
        currently_ignored: optional(&fields["currently_ignored"], boolean)?,
        boundary: path_kind(&fields["boundary"])?,
    })
}

fn evidence(value: &Value, id: &AttemptId) -> Result<AttemptStartEvidenceV1, Error> {
    let fields = object(
        value,
        &[
            "baseline",
            "workset",
            "generation_baseline",
            "saved_ancestry_commits",
            "raw_cumulative_paths",
            "predecessor_policy",
            "cumulative_paths",
            "cumulative_projection",
            "paths",
            "gitlink_roots",
        ],
    )?;
    Ok(AttemptStartEvidenceV1 {
        baseline: super::wire::decode_baseline(fields["baseline"].clone(), id)?,
        workset: workset(&fields["workset"])?,
        generation_baseline: super::wire::decode_canonical_facts(
            fields["generation_baseline"].clone(),
            id,
        )?,
        saved_ancestry_commits: commits(&fields["saved_ancestry_commits"])?,
        raw_cumulative_paths: paths(&fields["raw_cumulative_paths"])?,
        predecessor_policy: optional(&fields["predecessor_policy"], |value| {
            let old = object(
                value,
                &["workset", "cumulative_paths", "cumulative_projection"],
            )?;
            Ok(AttemptPredecessorPolicyEvidenceV1 {
                workset: workset(&old["workset"])?,
                cumulative_paths: paths(&old["cumulative_paths"])?,
                cumulative_projection: optional(&old["cumulative_projection"], |value| {
                    super::wire::decode_canonical_projection(value.clone(), id)
                })?,
            })
        })?,
        cumulative_paths: paths(&fields["cumulative_paths"])?,
        cumulative_projection: optional(&fields["cumulative_projection"], |value| {
            super::wire::decode_canonical_projection(value.clone(), id)
        })?,
        paths: array(&fields["paths"])?
            .iter()
            .map(recorded_path)
            .collect::<Result<Vec<_>, Error>>()?,
        gitlink_roots: paths(&fields["gitlink_roots"])?,
    })
}

pub(super) fn participant(
    value: &Value,
) -> Result<crate::identity::DeclaredParticipantBasisV1, Error> {
    crate::identity::DeclaredParticipantBasisV1::from_json(&bytes(value)?).map_err(invalid)
}

fn abort_record(value: &Value, id: &AttemptId) -> Result<AttemptAbortRecordV1, Error> {
    let fields = object(
        value,
        &[
            "request",
            "workspace",
            "previous_last_coordinate",
            "previous_state",
        ],
    )?;
    Ok(AttemptAbortRecordV1 {
        request: abort_request(&fields["request"])?,
        workspace: optional(&fields["workspace"], |value| {
            super::wire::decode_workspace(value.clone(), id)
        })?,
        previous_last_coordinate: coordinate(&fields["previous_last_coordinate"])?,
        previous_state: match string(&fields["previous_state"])? {
            "in_progress" => AttemptState::InProgress,
            "review_pending" => AttemptState::ReviewPending,
            _ => return Err(invalid("unsupported Abort predecessor state")),
        },
    })
}

fn progress_record(value: &Value, id: &AttemptId) -> Result<AttemptProgressRecordV1, Error> {
    let fields = object(
        value,
        &[
            "request",
            "previous_last_coordinate",
            "previous_participants",
            "work_package_source",
            "findings",
            "workspace",
            "workset",
            "ancestry_commits",
            "raw_cumulative_paths",
            "cumulative_paths",
            "cumulative_projection",
            "paths",
            "gitlink_roots",
            "root",
        ],
    )?;
    Ok(AttemptProgressRecordV1 {
        request: progress_request(&fields["request"])?,
        previous_last_coordinate: coordinate(&fields["previous_last_coordinate"])?,
        previous_participants: participant(&fields["previous_participants"])?,
        work_package_source: source(&fields["work_package_source"])?,
        findings: findings(&fields["findings"])?,
        workspace: super::wire::decode_workspace(fields["workspace"].clone(), id)?,
        workset: workset(&fields["workset"])?,
        ancestry_commits: commits(&fields["ancestry_commits"])?,
        raw_cumulative_paths: paths(&fields["raw_cumulative_paths"])?,
        cumulative_paths: paths(&fields["cumulative_paths"])?,
        cumulative_projection: optional(&fields["cumulative_projection"], |value| {
            super::wire::decode_canonical_projection(value.clone(), id)
        })?,
        paths: array(&fields["paths"])?
            .iter()
            .map(recorded_path)
            .collect::<Result<_, _>>()?,
        gitlink_roots: paths(&fields["gitlink_roots"])?,
        root: digest(&fields["root"])?,
    })
}

fn fixed_candidate(value: &Value, id: &AttemptId) -> Result<AttemptFixedCandidateV1, Error> {
    let fields = object(
        value,
        &[
            "base_commit",
            "commit",
            "changed_paths",
            "canonical_projection",
            "participant_basis_root",
            "findings",
            "root",
        ],
    )?;
    Ok(AttemptFixedCandidateV1 {
        base_commit: atom!(&fields["base_commit"], GitCommitId),
        commit: atom!(&fields["commit"], GitCommitId),
        changed_paths: paths(&fields["changed_paths"])?,
        canonical_projection: optional(&fields["canonical_projection"], |value| {
            super::wire::decode_canonical_projection(value.clone(), id)
        })?,
        participant_basis_root: digest(&fields["participant_basis_root"])?,
        findings: findings(&fields["findings"])?,
        root: digest(&fields["root"])?,
    })
}

fn reviewer_finding_origin(value: &Value) -> Result<AttemptReviewerFindingOriginV1, Error> {
    let f = object(
        value,
        &[
            "attempt_id",
            "binding_root",
            "submission_root",
            "candidate_root",
            "review_basis_root",
            "reviewer_reference",
        ],
    )?;
    Ok(AttemptReviewerFindingOriginV1 {
        attempt_id: atom!(&f["attempt_id"], AttemptId),
        binding_root: digest(&f["binding_root"])?,
        submission_root: digest(&f["submission_root"])?,
        candidate_root: digest(&f["candidate_root"])?,
        review_basis_root: digest(&f["review_basis_root"])?,
        reviewer_reference: atom!(&f["reviewer_reference"], DeclaredRef),
    })
}

fn review_record(value: &Value, id: &AttemptId) -> Result<AttemptReviewRecordV1, Error> {
    let f = object(
        value,
        &[
            "request",
            "previous_coordinate",
            "participant_basis_root",
            "work_package_source",
            "findings",
            "workspace",
            "workset",
            "evidence",
            "root",
        ],
    )?;
    let receipt = optional(&f["evidence"], |v| {
        let e = object(v, &["evaluation", "observation", "evaluation_root"])?;
        Ok(AttemptReviewEvidenceReceiptV1 {
            evaluation: CanonicalPayload::from_value(e["evaluation"].clone())
                .map_err(|e| invalid(e.to_string()))?,
            observation: CanonicalPayload::from_value(e["observation"].clone())
                .map_err(|e| invalid(e.to_string()))?,
            evaluation_root: digest(&e["evaluation_root"])?,
        })
    })?;
    Ok(AttemptReviewRecordV1 {
        request: review_request(&f["request"])?,
        previous_coordinate: coordinate(&f["previous_coordinate"])?,
        participant_basis_root: digest(&f["participant_basis_root"])?,
        work_package_source: source(&f["work_package_source"])?,
        findings: findings(&f["findings"])?,
        workspace: super::wire::decode_workspace(f["workspace"].clone(), id)?,
        workset: workset(&f["workset"])?,
        evidence: receipt,
        root: digest(&f["root"])?,
    })
}

fn resume_record(value: &Value, id: &AttemptId) -> Result<AttemptResumeRecordV1, Error> {
    let f = object(
        value,
        &[
            "request",
            "previous_coordinate",
            "participant_basis_root",
            "work_package_source",
            "findings",
            "workspace",
            "workset",
            "root",
        ],
    )?;
    Ok(AttemptResumeRecordV1 {
        request: resume_request(&f["request"])?,
        previous_coordinate: coordinate(&f["previous_coordinate"])?,
        participant_basis_root: digest(&f["participant_basis_root"])?,
        work_package_source: source(&f["work_package_source"])?,
        findings: findings(&f["findings"])?,
        workspace: super::wire::decode_workspace(f["workspace"].clone(), id)?,
        workset: workset(&f["workset"])?,
        root: digest(&f["root"])?,
    })
}

pub(super) fn review_transition(
    request: &AttemptReviewRequestV1,
    value: &Value,
) -> Result<AttemptReviewRecordV1, Error> {
    let f = object(value, &["action", "review"])?;
    if f["action"] != serde_json::json!("review") {
        return Err(invalid("Review transition action differs"));
    }
    let mut body = f["review"].clone();
    let fields = body
        .as_object_mut()
        .ok_or_else(|| invalid("Review body is not an object"))?;
    if fields
        .insert("request".into(), serde_json::json!(request))
        .is_some()
    {
        return Err(invalid("compact Review repeats request"));
    }
    review_record(&body, &request.attempt_id)
}

fn resume_transition(
    request: &AttemptResumeRequestV1,
    value: &Value,
) -> Result<AttemptResumeRecordV1, Error> {
    let f = object(value, &["action", "resume"])?;
    if f["action"] != serde_json::json!("resume") {
        return Err(invalid("Resume transition action differs"));
    }
    let mut body = f["resume"].clone();
    let fields = body
        .as_object_mut()
        .ok_or_else(|| invalid("Resume body is not an object"))?;
    if fields
        .insert("request".into(), serde_json::json!(request))
        .is_some()
    {
        return Err(invalid("compact Resume repeats request"));
    }
    resume_record(&body, &request.attempt_id)
}

fn progress_transition_content(proof: &AttemptProgressRecordV1) -> Result<AttemptContentV1, Error> {
    let mut value = super::live::value(proof)?;
    compact_progress(&mut value)?;
    AttemptContentV1::capture(serde_json::json!({"action":proof.request.action(),"progress":value}))
}

fn review_transition_content(proof: &AttemptReviewRecordV1) -> Result<AttemptContentV1, Error> {
    let mut value = super::live::value(proof)?;
    value
        .as_object_mut()
        .ok_or_else(|| invalid("Review body is not an object"))?
        .remove("request");
    AttemptContentV1::capture(serde_json::json!({"action":"review","review":value}))
}

fn resume_transition_content(proof: &AttemptResumeRecordV1) -> Result<AttemptContentV1, Error> {
    let mut value = super::live::value(proof)?;
    value
        .as_object_mut()
        .ok_or_else(|| invalid("Resume body is not an object"))?
        .remove("request");
    AttemptContentV1::capture(serde_json::json!({"action":"resume","resume":value}))
}

pub(super) fn close_review_cycle(
    submission: std::sync::Arc<AttemptProgressRecordV1>,
    candidate: std::sync::Arc<AttemptFixedCandidateV1>,
    review: std::sync::Arc<AttemptReviewRecordV1>,
    resume: std::sync::Arc<AttemptResumeRecordV1>,
) -> Result<AttemptClosedReviewCycleV1, Error> {
    let mut cycle = AttemptClosedReviewCycleV1 {
        submission_content: progress_transition_content(&submission)?,
        review_content: review_transition_content(&review)?,
        resume_content: resume_transition_content(&resume)?,
        submission,
        candidate,
        review,
        resume,
        root: Sha256Digest::zero(),
    };
    cycle.root = rooted(&cycle, "root", "keelume.attempt.closed-review-cycle.v1")?;
    Ok(cycle)
}

pub(super) fn record(
    value: &Value,
    closed_review_cycles: Vec<AttemptClosedReviewCycleV1>,
) -> Result<AttemptCurrentRecordV1, Error> {
    let fields = object(
        value,
        &[
            "start_request",
            "start_evidence",
            "start_findings",
            "state",
            "lineage_attempt_ids",
            "bindings",
            "work_package_participants",
            "starting_participants",
            "participant_basis",
            "saved_candidates",
            "controlled_saves",
            "contribution_steps",
            "latest_checkpoint",
            "submission",
            "current_candidate",
            "active_review",
            "closed_review_cycles",
            "abort",
            "last_coordinate",
            "root",
        ],
    )?;
    let start_request = start_request(&fields["start_request"])?;
    let id = &start_request.attempt_id;
    let state = match string(&fields["state"])? {
        "in_progress" => AttemptState::InProgress,
        "review_pending" => AttemptState::ReviewPending,
        "changes_requested" => AttemptState::ChangesRequested,
        "accepted" => AttemptState::Accepted,
        "aborted" => AttemptState::Aborted,
        _ => return Err(invalid("Attempt state has no delivered producer")),
    };
    let bindings = array(&fields["bindings"])?
        .iter()
        .map(|value| binding(value, id))
        .collect::<Result<Vec<_>, Error>>()?;
    if bindings.is_empty() {
        return Err(invalid("Attempt requires an initial binding"));
    }
    if fields["closed_review_cycles"] != super::live::value(&closed_review_cycles)? {
        return Err(invalid("expanded closed-cycle commitments differ"));
    }
    let result = AttemptCurrentRecordV1 {
        start_evidence: evidence(&fields["start_evidence"], id)?,
        start_findings: findings(&fields["start_findings"])?,
        state,
        lineage_attempt_ids: array(&fields["lineage_attempt_ids"])?
            .iter()
            .map(|value| Ok(atom!(value, AttemptId)))
            .collect::<Result<Vec<_>, Error>>()?,
        bindings,
        work_package_participants: participant(&fields["work_package_participants"])?,
        starting_participants: participant(&fields["starting_participants"])?,
        participant_basis: participant(&fields["participant_basis"])?,
        saved_candidates: array(&fields["saved_candidates"])?
            .iter()
            .map(|value| {
                let row = object(value, &["candidate_root", "commit"])?;
                Ok(AttemptSavedCandidateV1 {
                    candidate_root: digest(&row["candidate_root"])?,
                    commit: atom!(&row["commit"], GitCommitId),
                })
            })
            .collect::<Result<_, Error>>()?,
        contribution_steps: array(&fields["contribution_steps"])?
            .iter()
            .map(contribution_step)
            .collect::<Result<_, _>>()?,
        controlled_saves: array(&fields["controlled_saves"])?
            .iter()
            .map(|value| save::decode_record(value, id))
            .collect::<Result<_, _>>()?,
        latest_checkpoint: optional(&fields["latest_checkpoint"], |value| {
            progress_record(value, id)
        })?,
        submission: optional(&fields["submission"], |value| progress_record(value, id))?,
        current_candidate: optional(&fields["current_candidate"], |value| {
            fixed_candidate(value, id)
        })?,
        active_review: optional(&fields["active_review"], |value| review_record(value, id))?
            .map(std::sync::Arc::new),
        closed_review_cycles,
        abort: optional(&fields["abort"], |value| abort_record(value, id))?,
        last_coordinate: coordinate(&fields["last_coordinate"])?,
        root: digest(&fields["root"])?,
        start_request,
    };
    if rooted(&result, "root", "keelume.attempt.record.v1")? != result.root {
        return Err(invalid("Attempt record root mismatch"));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest_text() -> String {
        format!("sha256:{}", "1".repeat(64))
    }

    #[test]
    fn empty_owner_round_trips_without_synthetic_attempts() {
        let project = keelume_model::Project::from_json_v1(
            br#"{"schema_version":1,"id":"P","name":"Project"}"#,
        )
        .unwrap();
        let generation = GenerationId::new(digest_text()).unwrap();
        let profile = keelume_model::current::profile::CurrentProfile {
            state_format: 3,
            enabled_owners: vec![
                keelume_model::current::profile::CurrentOwner::Bootstrap,
                keelume_model::current::profile::CurrentOwner::Planning,
                keelume_model::current::profile::CurrentOwner::Review,
                keelume_model::current::profile::CurrentOwner::WorkPackage,
                keelume_model::current::profile::CurrentOwner::Attempt,
                keelume_model::current::profile::CurrentOwner::Finding,
                keelume_model::current::profile::CurrentOwner::Evidence,
                keelume_model::current::profile::CurrentOwner::Release,
            ],
        };
        let empty = AttemptCurrentV2::empty(&profile, project.clone(), generation.clone()).unwrap();
        let encoded = empty.owner_state().unwrap();
        let work_package = crate::work_package_spec::live::WorkPackageCurrentV2::empty(
            project.clone(),
            generation.clone(),
        )
        .unwrap();
        let history = AttemptHistoryFactsV1::new(&work_package);
        let restored = AttemptCurrentV2::from_owner_state(
            &profile,
            &project,
            &generation,
            1,
            &encoded,
            &[],
            history,
        )
        .unwrap();
        assert_eq!(encoded.state_version, 4);
        assert_eq!(
            encoded.payload.as_value()["encoding"],
            "attempt_current_facts_v4"
        );
        for owner_count in [4, 6, 7] {
            let mut old_profile = profile.clone();
            old_profile.enabled_owners.truncate(owner_count);
            assert!(
                AttemptCurrentV2::from_owner_state(
                    &old_profile,
                    &project,
                    &generation,
                    1,
                    &encoded,
                    &[],
                    history,
                )
                .is_err()
            );
        }
        assert!(
            AttemptCurrentV2::from_owner_state(
                &profile,
                &project,
                &generation,
                0,
                &encoded,
                &[],
                history
            )
            .is_err()
        );
        assert_eq!(restored.root(), empty.root());
        assert!(
            restored
                .current_for_work_package(&WorkPackageId::new("T").unwrap())
                .is_none()
        );
        assert!(
            restored
                .accepted_record(
                    &WorkPackageSpecRef::from_json_v1(br#"{"work_package_id":"T","revision":1}"#)
                        .unwrap()
                )
                .is_none()
        );
    }

    #[test]
    fn start3_requires_explicit_exclusive_predecessor_modes() {
        use serde_json::json;
        let digest = digest_text();
        let commit = "1".repeat(40);
        let initial = json!({"protocol":"keelume/1","schema_version":3,"action":"start",
            "project_id":"P","generation_id":digest,"operation_epoch":1,"operation_id":digest,
            "attempt_id":"A","work_package_spec_ref":{"work_package_id":"T","revision":2},
            "actor_reference":"worker","implementer_reference":"worker",
            "expected":{"sequence":5,"event_digest":digest,"planning_root":digest,
                "work_package_root":digest,"attempt_root":digest,"finding_root":digest},
            "workspace_binding":{"project_id":"P","canonical_root":"/repo","implementation_root":"/repo",
                "git_common_dir":"/repo/.git","head":{"kind":"branch","name":"main","commit":commit},"base_commit":commit},
            "expected_delivery_base":commit,"continue_from":null,"implementation_successor_from":null,
            "statement":"Start the complete approved work"});
        assert!(start_request(&initial).unwrap().predecessor().is_none());
        let requested = json!({"predecessor_id":"OLD","predecessor_record_root":digest});
        for mode in ["continue_from", "implementation_successor_from"] {
            let mut explicit = initial.clone();
            explicit[mode] = requested.clone();
            let parsed = start_request(&explicit).unwrap();
            assert_eq!(super::super::live::value(&parsed).unwrap(), explicit);
            assert_eq!(
                parsed.predecessor().unwrap().predecessor_id().as_str(),
                "OLD"
            );
        }
        let mut both = initial.clone();
        both["continue_from"] = requested.clone();
        both["implementation_successor_from"] = requested;
        assert!(start_request(&both).is_err());
        let mut missing = initial.clone();
        missing
            .as_object_mut()
            .unwrap()
            .remove("implementation_successor_from");
        assert!(start_request(&missing).is_err());
        let mut old = initial;
        old["schema_version"] = json!(2);
        assert!(start_request(&old).is_err());
    }

    #[test]
    fn finding_facts_require_v2_and_explicit_pass_disposition_classification() {
        use serde_json::json;
        let digest = digest_text();
        let complete = json!({"schema_version":2,"project_id":"P","generation_id":digest,
            "finding_root":digest,"work_package_id":"T","attempt_id":null,"binding_root":null,
            "work_package_qualification_root":digest,"applicable":[{"finding_id":"F1","record_root":digest,
                "blocked_actions":[],"reviewer_origin":null,"review_reference_required":false,
                "pass_disposition_required":false,"correction_lineage_root":null}]});
        let decoded = findings(&complete).unwrap();
        assert_eq!(decoded.applicable.len(), 1);
        assert!(!decoded.applicable[0].pass_disposition_required);
        assert_eq!(super::super::live::value(&decoded).unwrap(), complete);
        for bad in [Value::Null, json!("false"), json!(0)] {
            let mut input = complete.clone();
            input["applicable"][0]["pass_disposition_required"] = bad;
            assert!(findings(&input).is_err());
        }
        let mut missing = complete.clone();
        missing["applicable"][0]
            .as_object_mut()
            .unwrap()
            .remove("pass_disposition_required");
        assert!(findings(&missing).is_err());
        let mut old = complete.clone();
        old["schema_version"] = json!(1);
        assert!(findings(&old).is_err());
        old.as_object_mut().unwrap().remove("schema_version");
        assert!(findings(&old).is_err());
    }

    #[test]
    fn duplicate_request_keys_are_rejected_before_projection() {
        let input = br#"{"action":"start","action":"abort"}"#;
        assert!(AttemptCurrentRequestV1::from_json(input).is_err());
    }

    #[test]
    fn unknown_request_action_has_no_legacy_fallback() {
        assert!(AttemptCurrentRequestV1::from_json(br#"{"action":"resume"}"#).is_err());
    }

    #[test]
    fn checkpoint_and_submit_decode_exact_content_without_granting_authority() {
        use serde_json::json;
        let digest = digest_text();
        let commit = "1".repeat(40);
        let mut input = json!({"protocol":"keelume/1","schema_version":2,"action":"checkpoint",
            "project_id":"P","generation_id":digest,"operation_epoch":1,"operation_id":digest,"attempt_id":"A",
            "actor_reference":"implementer","expected_record_root":digest,"expected_binding_root":digest,
            "expected":{"sequence":5,"event_digest":digest,"planning_root":digest,"work_package_root":digest,
                "attempt_root":digest,"finding_root":digest},
            "workspace_binding":{"project_id":"P","canonical_root":"/repo","implementation_root":"/repo",
                "git_common_dir":"/repo/.git","head":{"kind":"branch","name":"main","commit":commit},"base_commit":commit},
            "summary":"Saved candidate; unfinished integration remains",
            "unfinished_responsibilities":["runtime publication"],"evidence_limits":["not a public-flow PASS"],
            "contributions":[{"declared_reference":"helper","role":"contributor","source_operation_epoch":1,"source_operation_id":digest,
                "target":{"kind":"attempt","attempt_id":"A"}}]});
        let parsed = request(&input).unwrap();
        assert_eq!(super::super::live::value(&parsed).unwrap(), input);
        let original = parsed.fingerprint().unwrap();
        for field in [
            "summary",
            "unfinished_responsibilities",
            "evidence_limits",
            "contributions",
        ] {
            let mut changed = input.clone();
            changed[field] = if field == "summary" {
                json!("Changed report")
            } else {
                json!([])
            };
            assert_ne!(
                request(&changed).unwrap().fingerprint().unwrap(),
                original,
                "{field}"
            );
        }
        let mut unknown = input.clone();
        unknown["lease"] = json!(true);
        assert!(request(&unknown).is_err());
        for key in [
            "summary",
            "unfinished_responsibilities",
            "evidence_limits",
            "contributions",
        ] {
            input.as_object_mut().unwrap().remove(key);
        }
        input["action"] = json!("submit");
        input["statement"] = json!("Submit the complete cumulative candidate");
        let parsed = request(&input).unwrap();
        assert_eq!(parsed.action(), AttemptCurrentActionV1::Submit);
        assert_eq!(super::super::live::value(&parsed).unwrap(), input);
        input["contributions"] = json!([]);
        assert!(
            request(&input).is_err(),
            "Submit cannot hide checkpoint additions"
        );
    }
    fn incremental_checkpoint_request() -> AttemptCurrentRequestV1 {
        let d = digest_text();
        let c = "1".repeat(40);
        request(&serde_json::json!({"protocol":"keelume/1","schema_version":2,"action":"checkpoint",
            "project_id":"P","generation_id":d,"operation_epoch":1,"operation_id":d,"attempt_id":"A",
            "actor_reference":"implementer","expected_record_root":d,"expected_binding_root":d,
            "expected":{"sequence":5,"event_digest":d,"planning_root":d,"work_package_root":d,"attempt_root":d,"finding_root":d},
            "workspace_binding":{"project_id":"P","canonical_root":"/repo","implementation_root":"/repo","git_common_dir":"/repo/.git",
                "head":{"kind":"branch","name":"main","commit":c},"base_commit":c},
            "summary":"Preserve the full checkpoint text","unfinished_responsibilities":["finish integration"],
            "evidence_limits":["no public behavior result"],"contributions":[{"declared_reference":"helper","role":"contributor",
                "source_operation_epoch":1,"source_operation_id":d,"target":{"kind":"attempt","attempt_id":"A"}}]})).unwrap()
    }

    fn incremental_payload(
        request: &AttemptCurrentRequestV1,
        delta: Value,
    ) -> keelume_model::current::CurrentEventPayload {
        use keelume_model::current::{
            BeforeRoots, CurrentEventPayload, OwnerDelta, OwnerRoot,
            profile::{CurrentOwner, CurrentProfile},
        };
        let profile = CurrentProfile {
            state_format: 3,
            enabled_owners: vec![
                CurrentOwner::Bootstrap,
                CurrentOwner::Planning,
                CurrentOwner::Review,
                CurrentOwner::WorkPackage,
                CurrentOwner::Attempt,
                CurrentOwner::Finding,
                CurrentOwner::Evidence,
                CurrentOwner::Release,
            ],
        };
        let roots = profile
            .enabled_owners
            .iter()
            .map(|owner| OwnerRoot {
                owner: *owner,
                root: Sha256Digest::new(digest_text()).unwrap(),
            })
            .collect::<Vec<_>>();
        CurrentEventPayload {
            payload_version: 3,
            profile,
            operation_address: keelume_model::event::OperationAddress::Public(
                request.operation_key(),
            ),
            route: ValidatedText::new(request.route()).unwrap(),
            request_fingerprint: request.fingerprint().unwrap(),
            before_roots: BeforeRoots::Initialized(roots.clone()),
            after_roots: roots,
            deltas: vec![OwnerDelta {
                owner: CurrentOwner::Attempt,
                delta_version: 4,
                payload: CanonicalPayload::from_value(delta).unwrap(),
            }],
            first_result: CanonicalPayload::from_value(serde_json::json!({})).unwrap(),
        }
    }

    #[test]
    fn external_attempt_request_preserves_complete_content_and_fingerprint() {
        let request = incremental_checkpoint_request();
        let metadata = AttemptContentV1::capture(serde_json::json!({"encoding":"attempt_request_v2","request":request,"save_originals":null})).unwrap();
        // This test qualifies original acquisition only; a transition is still
        // semantically unqualified until the record reducer consumes it.
        let transition =
            AttemptContentV1::capture(serde_json::json!({"action":"checkpoint","progress":{}}))
                .unwrap();
        let payload = incremental_payload(
            &request,
            serde_json::json!({"encoding":"attempt_transition_v4","request_ref":metadata.reference(),
            "transition_ref":transition.reference(),"predecessor":null,"record_root":digest_text()}),
        );
        let read = AttemptEventReadV1::from_payload(&payload.profile, &payload).unwrap();
        assert_eq!(read.content_references().len(), 2);
        assert!(
            read.request_content_references(metadata.payload())
                .unwrap()
                .is_empty()
        );
        let resolved = read
            .resolve(&[metadata.clone(), transition.clone()])
            .unwrap();
        assert_eq!(resolved.request(), &request);
        assert_eq!(
            resolved.request().fingerprint().unwrap(),
            request.fingerprint().unwrap()
        );
        assert!(
            read.resolve(&[transition]).is_err(),
            "a descriptor is not the missing original"
        );
        let mut altered = metadata.payload().as_value().clone();
        altered["request"]["summary"] = serde_json::json!("Altered checkpoint content");
        let altered = CanonicalPayload::from_value(altered).unwrap();
        assert!(read.request_content_references(&altered).is_err());
        assert!(AttemptContentV1::new(metadata.reference().clone(), altered).is_err());
    }

    #[test]
    fn save_originals_are_a_required_separate_content_not_an_inline_request_copy() {
        let originals =
            AttemptContentV1::capture(serde_json::json!({"raw_index":[1,2,3],"objects":[]}))
                .unwrap();
        // The read-set discriminator does not claim that this deliberately
        // incomplete metadata is an admissible Save request.
        let metadata = serde_json::json!({"encoding":"attempt_request_v2","request":{"action":"save"},"save_originals":originals.reference()});
        assert_eq!(
            request_content_references(&metadata).unwrap(),
            vec![originals.reference().clone()]
        );
        let mut absent = metadata.clone();
        absent["save_originals"] = Value::Null;
        assert!(request_content_references(&absent).is_err());
        let mut inline = metadata.clone();
        inline["request"]["originals"] = originals.payload().as_value().clone();
        assert!(request_content_references(&inline).is_err());
        let mut unrelated = metadata;
        unrelated["request"]["action"] = serde_json::json!("checkpoint");
        assert!(request_content_references(&unrelated).is_err());
    }

    #[test]
    fn attempt_lookup_reports_conflict_before_decoding_other_operation_content() {
        let request = incremental_checkpoint_request();
        let mut payload =
            incremental_payload(&request, serde_json::json!({"not":"an Attempt transition"}));
        payload.route = ValidatedText::new("other.owner.route").unwrap();
        let project = keelume_model::Project::from_json_v1(
            br#"{"schema_version":1,"id":"P","name":"Project"}"#,
        )
        .unwrap();
        let owner =
            AttemptCurrentV2::empty(&payload.profile, project, request.generation_id().clone())
                .unwrap();
        let d = Sha256Digest::new(digest_text()).unwrap();
        let event = keelume_model::event::StoredEvent {
            protocol: keelume_model::NG_PROTOCOL.into(),
            schema_version: 1,
            generation_id: request.generation_id().clone(),
            sequence: 6,
            previous_digest: Some(d.clone()),
            operation_id: request.operation_id().clone(),
            draft_digest: d.clone(),
            actor: request.actor_reference().clone(),
            action: ValidatedText::new("other.action").unwrap(),
            subjects: vec![],
            artifacts: vec![],
            payload: CanonicalPayload::from_value(serde_json::json!({})).unwrap(),
            event_digest: d,
        };
        assert_eq!(
            owner
                .requires_operation_originals(&payload.profile, &request, Some((&event, &payload)))
                .unwrap_err()
                .code,
            super::super::AttemptErrorCodeV1::OperationConflict
        );
        assert!(
            !owner
                .requires_operation_originals(&payload.profile, &request, None)
                .unwrap()
        );
        assert!(
            owner
                .lookup_operation(&payload.profile, &request, None)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn compact_progress_accepts_only_derived_predecessor_collections() {
        let AttemptCurrentRequestV1::Progress(request) = incremental_checkpoint_request() else {
            unreachable!()
        };
        let d = Sha256Digest::new(digest_text()).unwrap();
        let participants = crate::identity::DeclaredParticipantBasisV1::extend(
            request.generation_id.clone(),
            None,
            d,
            vec![],
        )
        .unwrap();
        let ancestry = vec![GitCommitId::new("1".repeat(40)).unwrap()];
        let full = serde_json::json!({"request":request,"previous_participants":participants,"ancestry_commits":ancestry,"independent_fact":"kept"});
        let mut compact = full.clone();
        compact_progress(&mut compact).unwrap();
        assert_eq!(
            expand_progress(&compact, &request, &participants, &ancestry).unwrap(),
            full
        );
        for field in ["request", "previous_participants", "ancestry_commits"] {
            let mut mixed = compact.clone();
            mixed[field] = Value::Null;
            assert!(
                expand_progress(&mixed, &request, &participants, &ancestry).is_err(),
                "{field}"
            );
        }
    }
}

pub(super) fn content_reference(
    value: &Value,
) -> Result<keelume_model::canonical::ContentRefV1, Error> {
    keelume_model::canonical::ContentRefV1::from_value(value.clone())
        .map_err(|e| invalid(e.to_string()))
}

pub(super) struct ContentMap<'a>(std::collections::BTreeMap<Sha256Digest, &'a AttemptContentV1>);
impl<'a> ContentMap<'a> {
    pub(super) fn new(contents: &'a [AttemptContentV1]) -> Result<Self, Error> {
        let mut map = std::collections::BTreeMap::<Sha256Digest, &AttemptContentV1>::new();
        for item in contents {
            if let Some(old) = map.insert(item.reference().digest().clone(), item) {
                if old.reference() != item.reference() || old.payload() != item.payload() {
                    return Err(invalid("conflicting Attempt content originals"));
                }
            }
        }
        Ok(Self(map))
    }
    fn item(
        &self,
        reference: &keelume_model::canonical::ContentRefV1,
    ) -> Result<&'a AttemptContentV1, Error> {
        self.0
            .get(reference.digest())
            .copied()
            .filter(|item| item.reference() == reference)
            .ok_or_else(|| invalid("necessary Attempt content is absent or has another descriptor"))
    }
}

pub(super) fn content<'a>(
    reference: &keelume_model::canonical::ContentRefV1,
    contents: &ContentMap<'a>,
) -> Result<&'a CanonicalPayload, Error> {
    Ok(contents.item(reference)?.payload())
}

pub(super) fn shared_content(
    reference: &keelume_model::canonical::ContentRefV1,
    contents: &ContentMap<'_>,
) -> Result<std::sync::Arc<CanonicalPayload>, Error> {
    Ok(contents.item(reference)?.shared_payload())
}

pub(super) fn record_link(value: &Value) -> Result<Option<AttemptRecordLinkV1>, Error> {
    if value.is_null() {
        return Ok(None);
    }
    let fields = object(value, &["attempt_id", "coordinate", "record_root"])?;
    Ok(Some(AttemptRecordLinkV1 {
        attempt_id: atom!(&fields["attempt_id"], AttemptId),
        coordinate: coordinate(&fields["coordinate"])?,
        record_root: digest(&fields["record_root"])?,
    }))
}

pub(super) fn request_content_references(
    value: &Value,
) -> Result<Vec<keelume_model::canonical::ContentRefV1>, Error> {
    let fields = object(value, &["encoding", "request", "save_originals"])?;
    if fields["encoding"] != serde_json::json!("attempt_request_v2")
        || !fields["request"].is_object()
    {
        return Err(invalid("unsupported Attempt request original"));
    }
    if fields["request"].get("action").and_then(Value::as_str) == Some("save") {
        if fields["request"].get("originals").is_some() {
            return Err(invalid("Save originals must be declared separately"));
        }
        Ok(vec![content_reference(&fields["save_originals"])?])
    } else {
        if !fields["save_originals"].is_null() {
            return Err(invalid("non-Save request has Save originals"));
        }
        Ok(Vec::new())
    }
}

pub(super) fn resolve_request(
    value: &Value,
    contents: &ContentMap<'_>,
) -> Result<AttemptCurrentRequestV1, Error> {
    let references = request_content_references(value)?;
    let mut full = value["request"].clone();
    if let Some(reference) = references.first() {
        full.as_object_mut()
            .ok_or_else(|| invalid("request is not an object"))?
            .insert(
                "originals".into(),
                content(reference, contents)?.as_value().clone(),
            );
    }
    request(&full)
}

fn compact_progress(value: &mut Value) -> Result<(), Error> {
    let fields = value
        .as_object_mut()
        .ok_or_else(|| invalid("progress is not an object"))?;
    for field in ["request", "previous_participants", "ancestry_commits"] {
        if fields.remove(field).is_none() {
            return Err(invalid("progress lacks a compacted field"));
        }
    }
    Ok(())
}

fn expand_progress(
    value: &Value,
    request: &AttemptProgressRequestV1,
    participants: &crate::identity::DeclaredParticipantBasisV1,
    ancestry: &[GitCommitId],
) -> Result<Value, Error> {
    let mut value = value.clone();
    let fields = value
        .as_object_mut()
        .ok_or_else(|| invalid("progress is not an object"))?;
    for field in ["request", "previous_participants", "ancestry_commits"] {
        if fields.contains_key(field) {
            return Err(invalid("incremental progress embeds accumulated facts"));
        }
    }
    fields.insert("request".into(), serde_json::json!(request));
    fields.insert(
        "previous_participants".into(),
        serde_json::json!(participants),
    );
    fields.insert("ancestry_commits".into(), serde_json::json!(ancestry));
    Ok(value)
}

fn compact_save(value: &mut Value) -> Result<(), Error> {
    let proof = value
        .get_mut("proof")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| invalid("Save lacks proof"))?;
    for field in ["previous_participants", "ancestry_commits"] {
        if proof.remove(field).is_none() {
            return Err(invalid("Save proof lacks a compacted field"));
        }
    }
    Ok(())
}

fn expand_save(
    value: &Value,
    participants: &crate::identity::DeclaredParticipantBasisV1,
    ancestry: &[GitCommitId],
) -> Result<Value, Error> {
    let mut value = value.clone();
    let proof = value
        .get_mut("proof")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| invalid("Save lacks proof"))?;
    if proof.contains_key("previous_participants") || proof.contains_key("ancestry_commits") {
        return Err(invalid("incremental Save embeds accumulated facts"));
    }
    proof.insert(
        "previous_participants".into(),
        serde_json::json!(participants),
    );
    proof.insert("ancestry_commits".into(), serde_json::json!(ancestry));
    Ok(value)
}

fn transition_content(
    request: &AttemptCurrentRequestV1,
    record: &AttemptCurrentRecordV1,
) -> Result<AttemptContentV1, Error> {
    let body = match request {
        AttemptCurrentRequestV1::Start(start) => {
            let mut evidence = super::live::value(&record.start_evidence)?;
            if start.predecessor().is_some() {
                let fields = evidence
                    .as_object_mut()
                    .ok_or_else(|| invalid("Start evidence is not an object"))?;
                fields.remove("baseline");
                fields.remove("saved_ancestry_commits");
            }
            serde_json::json!({"action":"start", "binding":record.bindings[0], "evidence":evidence,
                "findings":record.start_findings,"work_package_participants":record.work_package_participants})
        }
        AttemptCurrentRequestV1::Progress(request) => {
            if request.action() == AttemptCurrentActionV1::Continue {
                let binding = record
                    .bindings
                    .iter()
                    .find(|b| {
                        b.continuation
                            .as_ref()
                            .is_some_and(|c| &c.progress.request == request)
                    })
                    .ok_or_else(|| invalid("Continue lacks its new binding"))?;
                let mut binding = super::live::value(binding)?;
                compact_progress(&mut binding["continuation"]["progress"])?;
                serde_json::json!({"action":"continue", "binding":binding})
            } else {
                let progress = if request.action() == AttemptCurrentActionV1::Checkpoint {
                    record.latest_checkpoint.as_ref()
                } else {
                    record.submission_for_request(request)
                }
                .filter(|p| &p.request == request)
                .ok_or_else(|| invalid("progress lacks its original"))?;
                return progress_transition_content(progress);
            }
        }
        AttemptCurrentRequestV1::Save(request) => {
            let saved = record
                .controlled_saves
                .iter()
                .find(|s| {
                    s.operation_epoch() == request.operation_epoch()
                        && s.operation_id() == request.operation_id()
                })
                .ok_or_else(|| invalid("Save lacks its new fact"))?;
            let mut saved = super::live::value(saved)?;
            compact_save(&mut saved)?;
            serde_json::json!({"action":"save","saved":saved})
        }
        AttemptCurrentRequestV1::Review(request) => {
            return review_transition_content(
                record
                    .review_for_request(request)
                    .ok_or_else(|| invalid("Review lacks its original"))?,
            );
        }
        AttemptCurrentRequestV1::Resume(request) => {
            return resume_transition_content(
                record
                    .resume_for_request(request)
                    .ok_or_else(|| invalid("Resume lacks its original"))?,
            );
        }
        AttemptCurrentRequestV1::Abort(_) => {
            serde_json::json!({"action":"abort", "workspace":record.abort.as_ref().ok_or_else(|| invalid("Abort lacks original"))?.workspace})
        }
    };
    AttemptContentV1::capture(body)
}

/// A current exact seed skips transition reduction, so it must still match
/// the complete original transition produced by this same owner encoder.
pub(super) fn check_record_transition(
    originals: &ResolvedAttemptEventV1,
    record: &AttemptCurrentRecordV1,
) -> Result<(), Error> {
    let expected = transition_content(originals.request(), record)?;
    if expected.reference() != &originals.read.transition_reference
        || expected.payload() != originals.transition.as_ref()
    {
        return Err(invalid(
            "Attempt seed differs from its complete original transition",
        ));
    }
    Ok(())
}

pub(super) fn stage_transition(
    request: &AttemptCurrentRequestV1,
    record: &AttemptCurrentRecordV1,
    previous: Option<&AttemptCurrentRecordV1>,
) -> Result<
    (
        keelume_model::current::OwnerDelta,
        Vec<AttemptContentV1>,
        ResolvedAttemptEventV1,
    ),
    Error,
> {
    let mut contents = Vec::new();
    let mut metadata = super::live::value(request)?;
    let originals = if matches!(request, AttemptCurrentRequestV1::Save(_)) {
        let body = metadata
            .as_object_mut()
            .and_then(|m| m.remove("originals"))
            .ok_or_else(|| invalid("Save request lacks originals"))?;
        let content = AttemptContentV1::capture(body)?;
        let reference = Some(content.reference().clone());
        contents.push(content);
        reference
    } else {
        None
    };
    let request_content = AttemptContentV1::capture(
        serde_json::json!({"encoding":"attempt_request_v2", "request":metadata, "save_originals":originals}),
    )?;
    let transition = transition_content(request, record)?;
    let delta = keelume_model::current::OwnerDelta {
        owner: keelume_model::current::profile::CurrentOwner::Attempt,
        delta_version: AttemptCurrentV2::SUPPORTED_CURRENT_VERSION,
        payload: CanonicalPayload::from_value(
            serde_json::json!({"encoding":"attempt_transition_v4",
            "request_ref":request_content.reference(),"transition_ref":transition.reference(),
            "predecessor":previous.map(AttemptRecordLinkV1::of),"record_root":record.root}),
        )
        .map_err(|e| invalid(e.to_string()))?,
    };
    let read = AttemptEventReadV1 {
        delta: delta.clone(),
        request_reference: request_content.reference().clone(),
        transition_reference: transition.reference().clone(),
        predecessor: previous.map(AttemptRecordLinkV1::of),
        record_root: record.root.clone(),
    };
    let resolved = ResolvedAttemptEventV1 {
        read,
        request: request.clone(),
        transition: transition.shared_payload(),
    };
    contents.extend([request_content, transition]);
    Ok((delta, contents, resolved))
}

pub(super) fn transition(
    originals: &ResolvedAttemptEventV1,
    previous: Option<&AttemptCurrentRecordV1>,
) -> Result<AttemptTransitionFactsV1, Error> {
    transition_value(
        originals.request(),
        originals.transition.as_value(),
        previous,
    )
}

fn transition_value(
    request: &AttemptCurrentRequestV1,
    value: &Value,
    previous: Option<&AttemptCurrentRecordV1>,
) -> Result<AttemptTransitionFactsV1, Error> {
    if value.get("action") != Some(&serde_json::json!(request.action())) {
        return Err(invalid("transition action differs from complete request"));
    }
    match request {
        AttemptCurrentRequestV1::Start(start) => {
            let fields = object(
                value,
                &[
                    "action",
                    "binding",
                    "evidence",
                    "findings",
                    "work_package_participants",
                ],
            )?;
            let mut ev = fields["evidence"].clone();
            if start.predecessor().is_some() {
                let old = previous.ok_or_else(|| invalid("Start lacks exact predecessor"))?;
                let e = ev
                    .as_object_mut()
                    .ok_or_else(|| invalid("Start evidence is not an object"))?;
                if e.contains_key("baseline") || e.contains_key("saved_ancestry_commits") {
                    return Err(invalid("Start repeats inherited facts"));
                }
                e.insert(
                    "baseline".into(),
                    serde_json::json!(old.start_evidence.baseline),
                );
                e.insert(
                    "saved_ancestry_commits".into(),
                    serde_json::json!(old.required_ancestry_commits()),
                );
            }
            Ok(AttemptTransitionFactsV1::Start(
                binding(&fields["binding"], &start.attempt_id)?,
                evidence(&ev, &start.attempt_id)?,
                findings(&fields["findings"])?,
                participant(&fields["work_package_participants"])?,
            ))
        }
        AttemptCurrentRequestV1::Progress(request) => {
            let old = previous.ok_or_else(|| invalid("progress lacks exact predecessor"))?;
            let ancestry = old.required_ancestry_commits();
            if request.action() == AttemptCurrentActionV1::Continue {
                let fields = object(value, &["action", "binding"])?;
                let mut b = fields["binding"].clone();
                b["continuation"]["progress"] = expand_progress(
                    &b["continuation"]["progress"],
                    request,
                    &old.participant_basis,
                    &ancestry,
                )?;
                Ok(AttemptTransitionFactsV1::Continue(binding(
                    &b,
                    &request.attempt_id,
                )?))
            } else {
                let fields = object(value, &["action", "progress"])?;
                Ok(AttemptTransitionFactsV1::Progress(progress_record(
                    &expand_progress(
                        &fields["progress"],
                        request,
                        &old.participant_basis,
                        &ancestry,
                    )?,
                    &request.attempt_id,
                )?))
            }
        }
        AttemptCurrentRequestV1::Save(request) => {
            let fields = object(value, &["action", "saved"])?;
            let old = previous.ok_or_else(|| invalid("Save lacks exact predecessor"))?;
            let saved = save::decode_record(
                &expand_save(
                    &fields["saved"],
                    &old.participant_basis,
                    &old.required_ancestry_commits(),
                )?,
                request.proposal().attempt_id(),
            )?;
            saved.check_request(request)?;
            Ok(AttemptTransitionFactsV1::Save(saved))
        }
        AttemptCurrentRequestV1::Review(request) => Ok(AttemptTransitionFactsV1::Review(
            review_transition(request, value)?,
        )),
        AttemptCurrentRequestV1::Resume(request) => Ok(AttemptTransitionFactsV1::Resume(
            resume_transition(request, value)?,
        )),
        AttemptCurrentRequestV1::Abort(request) => {
            let fields = object(value, &["action", "workspace"])?;
            Ok(AttemptTransitionFactsV1::Abort(optional(
                &fields["workspace"],
                |v| super::wire::decode_workspace(v.clone(), &request.attempt_id),
            )?))
        }
    }
}

fn contribution_step(value: &Value) -> Result<AttemptContributionStepV1, Error> {
    let f = object(
        value,
        &[
            "action",
            "coordinate",
            "previous_coordinate",
            "previous_participant_root",
            "content_root",
            "additions",
            "participant_root",
            "saved_candidate_count",
            "saved_candidate",
        ],
    )?;
    let action = match string(&f["action"])? {
        "checkpoint" => AttemptCurrentActionV1::Checkpoint,
        "submit" => AttemptCurrentActionV1::Submit,
        "continue" => AttemptCurrentActionV1::Continue,
        "save" => AttemptCurrentActionV1::Save,
        _ => return Err(invalid("unsupported contribution producer")),
    };
    Ok(AttemptContributionStepV1 {
        action,
        coordinate: coordinate(&f["coordinate"])?,
        previous_coordinate: coordinate(&f["previous_coordinate"])?,
        previous_participant_root: digest(&f["previous_participant_root"])?,
        content_root: digest(&f["content_root"])?,
        additions: array(&f["additions"])?
            .iter()
            .map(|v| model(v, keelume_model::DeclaredContributionV1::from_json_v1))
            .collect::<Result<_, _>>()?,
        participant_root: digest(&f["participant_root"])?,
        saved_candidate_count: number(&f["saved_candidate_count"])?,
        saved_candidate: optional(&f["saved_candidate"], |v| {
            let c = object(v, &["candidate_root", "commit"])?;
            Ok(AttemptSavedCandidateV1 {
                candidate_root: digest(&c["candidate_root"])?,
                commit: atom!(&c["commit"], GitCommitId),
            })
        })?,
    })
}

fn slot(
    request: &AttemptCurrentRequestV1,
    record: &AttemptCurrentRecordV1,
    contents: &mut Vec<AttemptContentV1>,
) -> Result<Value, Error> {
    let original = transition_content(request, record)?;
    let result = serde_json::json!({"request":request,"transition":original.reference()});
    contents.push(original);
    Ok(result)
}

pub(super) fn current_record(
    record: &AttemptCurrentRecordV1,
    contents: &mut Vec<AttemptContentV1>,
) -> Result<Value, Error> {
    let mut value = super::live::value(record)?;
    let fields = value
        .as_object_mut()
        .ok_or_else(|| invalid("current record is not an object"))?;
    let start = transition_content(
        &AttemptCurrentRequestV1::Start(record.start_request.clone()),
        record,
    )?;
    fields.insert(
        "start_transition".into(),
        serde_json::json!(start.reference()),
    );
    contents.push(start);
    for name in [
        "start_evidence",
        "start_findings",
        "work_package_participants",
    ] {
        fields.remove(name);
    }
    let mut bindings = Vec::new();
    for binding in record.bindings.iter().skip(1) {
        let request = &binding
            .continuation
            .as_ref()
            .ok_or_else(|| invalid("binding lacks Continue"))?
            .progress
            .request;
        bindings.push(slot(
            &AttemptCurrentRequestV1::Progress(request.clone()),
            record,
            contents,
        )?);
    }
    fields.insert("bindings".into(), Value::Array(bindings));
    let mut saves = Vec::new();
    for saved in &record.controlled_saves {
        let original = saved_transition_content(saved)?;
        saves.push(serde_json::json!(original.reference()));
        contents.push(original);
    }
    fields.insert("controlled_saves".into(), Value::Array(saves));
    for (name, proof) in [
        ("latest_checkpoint", record.latest_checkpoint.as_ref()),
        ("submission", record.submission.as_ref()),
    ] {
        let value = proof
            .map(|p| {
                slot(
                    &AttemptCurrentRequestV1::Progress(p.request.clone()),
                    record,
                    contents,
                )
            })
            .transpose()?
            .unwrap_or(Value::Null);
        fields.insert(name.into(), value);
    }
    fields.insert(
        "active_review".into(),
        record
            .active_review
            .as_ref()
            .map(|review| {
                slot(
                    &AttemptCurrentRequestV1::Review(review.request.clone()),
                    record,
                    contents,
                )
            })
            .transpose()?
            .unwrap_or(Value::Null),
    );
    let mut closed = Vec::new();
    for cycle in &record.closed_review_cycles {
        closed.push(serde_json::json!({
            "submission":{"request":cycle.submission.request,"transition":cycle.submission_content.reference()},
            "candidate":cycle.candidate.as_ref(),
            "review":{"request":cycle.review.request,"transition":cycle.review_content.reference()},
            "resume":{"request":cycle.resume.request,"transition":cycle.resume_content.reference()},
            "root":cycle.root
        }));
        contents.extend([
            cycle.submission_content.clone(),
            cycle.review_content.clone(),
            cycle.resume_content.clone(),
        ]);
    }
    fields.insert("closed_review_cycles".into(), Value::Array(closed));
    fields.insert(
        "abort".into(),
        record
            .abort
            .as_ref()
            .map(|a| {
                slot(
                    &AttemptCurrentRequestV1::Abort(a.request.clone()),
                    record,
                    contents,
                )
            })
            .transpose()?
            .unwrap_or(Value::Null),
    );
    Ok(value)
}

fn saved_transition_content(saved: &save::AttemptSaveRecordV1) -> Result<AttemptContentV1, Error> {
    let mut value = super::live::value(saved)?;
    compact_save(&mut value)?;
    AttemptContentV1::capture(serde_json::json!({"action":"save","saved":value}))
}

fn current_record_fields(value: &Value) -> Result<&Map<String, Value>, Error> {
    object(
        value,
        &[
            "start_request",
            "start_transition",
            "state",
            "lineage_attempt_ids",
            "bindings",
            "starting_participants",
            "participant_basis",
            "saved_candidates",
            "controlled_saves",
            "contribution_steps",
            "latest_checkpoint",
            "submission",
            "current_candidate",
            "active_review",
            "closed_review_cycles",
            "abort",
            "last_coordinate",
            "root",
        ],
    )
}

fn slot_parts(
    value: &Value,
) -> Result<
    (
        AttemptCurrentRequestV1,
        keelume_model::canonical::ContentRefV1,
    ),
    Error,
> {
    let fields = object(value, &["request", "transition"])?;
    Ok((
        request(&fields["request"])?,
        content_reference(&fields["transition"])?,
    ))
}

pub(super) fn current_record_references(
    value: &Value,
) -> Result<Vec<keelume_model::canonical::ContentRefV1>, Error> {
    let fields = current_record_fields(value)?;
    let mut references = vec![content_reference(&fields["start_transition"])?];
    for binding in array(&fields["bindings"])? {
        references.push(slot_parts(binding)?.1);
    }
    for saved in array(&fields["controlled_saves"])? {
        references.push(content_reference(saved)?);
    }
    for field in ["latest_checkpoint", "submission", "active_review", "abort"] {
        if !fields[field].is_null() {
            references.push(slot_parts(&fields[field])?.1);
        }
    }
    for cycle in array(&fields["closed_review_cycles"])? {
        let c = object(
            cycle,
            &["submission", "candidate", "review", "resume", "root"],
        )?;
        for name in ["submission", "review", "resume"] {
            references.push(slot_parts(&c[name])?.1);
        }
    }
    Ok(references)
}

fn base_ancestry(
    start: &AttemptStartRequestV1,
    evidence: &AttemptStartEvidenceV1,
    bindings: &[AttemptCurrentBindingV1],
    saved: &[Value],
    closed_cycles: &[AttemptClosedReviewCycleV1],
    count: usize,
) -> Result<Vec<GitCommitId>, Error> {
    if count > saved.len() {
        return Err(invalid("base saved prefix is out of range"));
    }
    let mut result = vec![start.expected_delivery_base.clone()];
    result.extend(evidence.saved_ancestry_commits.iter().cloned());
    result.extend(
        bindings
            .iter()
            .skip(1)
            .map(|b| super::workspace::head_commit(&b.workspace.binding.head).clone()),
    );
    result.extend(
        closed_cycles
            .iter()
            .map(|cycle| cycle.candidate.commit.clone()),
    );
    for value in saved.iter().take(count) {
        let fields = object(value, &["candidate_root", "commit"])?;
        result.push(atom!(&fields["commit"], GitCommitId));
    }
    result.sort();
    result.dedup();
    Ok(result)
}

/// Materialize only the owner's retained facts, without reading any operation history.
#[inline(never)]
pub(super) fn restore_current_record(
    value: &Value,
    contents: &ContentMap<'_>,
    predecessor: Option<&AttemptCurrentRecordV1>,
) -> Result<AttemptCurrentRecordV1, Error> {
    let fields = current_record_fields(value)?;
    let start = start_request(&fields["start_request"])?;
    let original = content(&content_reference(&fields["start_transition"])?, contents)?;
    let transition = transition_value(
        &AttemptCurrentRequestV1::Start(start.clone()),
        original.as_value(),
        predecessor,
    )?;
    let (expanded, closed_review_cycles) =
        expand_current_record(value, fields, contents, start, transition)?;
    record(&expanded, closed_review_cycles)
}

// Keep Start decoding and final record validation outside the retained-proof
// reconstruction frame shared by current reads, Git stages and retirement seeds.
#[inline(never)]
fn expand_current_record(
    value: &Value,
    fields: &Map<String, Value>,
    contents: &ContentMap<'_>,
    start: AttemptStartRequestV1,
    transition: AttemptTransitionFactsV1,
) -> Result<(Value, Vec<AttemptClosedReviewCycleV1>), Error> {
    let AttemptTransitionFactsV1::Start(initial, evidence, findings, work_package_participants) =
        transition
    else {
        return Err(invalid("base Start has another transition kind"));
    };
    let starting = participant(&fields["starting_participants"])?;
    let mut additions = work_package_participants.participants().to_vec();
    additions.push(DeclaredContributionV1 {
        declared_reference: start.implementer_reference.clone(),
        role: keelume_model::DeclaredContributionRoleV1::Implementer,
        source_operation_epoch: start.operation_epoch,
        source_operation_id: start.operation_id.clone(),
        target: keelume_model::DeclaredContributionTargetV1::Attempt {
            attempt_id: start.attempt_id.clone(),
        },
    });
    let initial_root = super::roots::digest(
        &serde_json::json!({"domain":"keelume.attempt.start-content.v1","request":start,
        "binding_root":initial.root,"evidence":evidence,"findings":findings,"starting_participant_root":starting.root(),
        "target_work_package_participant_root":work_package_participants.root(),"lineage_attempt_ids":fields["lineage_attempt_ids"]}),
    )?;
    let mut participants = crate::identity::DeclaredParticipantBasisV1::extend(
        start.generation_id.clone(),
        Some(&starting),
        initial_root,
        additions,
    )
    .map_err(invalid)?;
    let mut expanded = value.clone();
    let out = expanded
        .as_object_mut()
        .ok_or_else(|| invalid("current record is not an object"))?;
    out.remove("start_transition");
    out.insert("start_evidence".into(), serde_json::json!(evidence));
    out.insert("start_findings".into(), serde_json::json!(findings));
    out.insert(
        "work_package_participants".into(),
        serde_json::json!(work_package_participants),
    );
    let slots = array(&fields["bindings"])?
        .iter()
        .map(slot_parts)
        .collect::<Result<Vec<_>, _>>()?;
    let saves = array(&fields["controlled_saves"])?
        .iter()
        .map(content_reference)
        .collect::<Result<Vec<_>, _>>()?;
    let mut saved_by_operation = std::collections::BTreeMap::new();
    for reference in &saves {
        let body = content(reference, contents)?.as_value();
        let fields = object(body, &["action", "saved"])?;
        if fields["action"] != serde_json::json!("save") {
            return Err(invalid("base Save has another action"));
        }
        let key = (
            number(&fields["saved"]["operation_epoch"])?,
            digest(&fields["saved"]["operation_id"])?,
        );
        if saved_by_operation.insert(key, &fields["saved"]).is_some() {
            return Err(invalid("duplicate base saved operation"));
        }
    }
    let mut used_bindings = std::collections::BTreeSet::new();
    let mut used_saves = std::collections::BTreeSet::new();
    let mut bindings = vec![initial];
    let mut saved_facts = Vec::new();
    let saved = array(&fields["saved_candidates"])?;
    let mut checkpoint = None;
    let mut submission = None;
    let cycle_slots = array(&fields["closed_review_cycles"])?;
    let mut cycles_by_submit = std::collections::BTreeMap::new();
    for (index, cycle) in cycle_slots.iter().enumerate() {
        let c = object(
            cycle,
            &["submission", "candidate", "review", "resume", "root"],
        )?;
        let (req, _) = slot_parts(&c["submission"])?;
        if req.action() != AttemptCurrentActionV1::Submit
            || cycles_by_submit
                .insert(
                    (req.operation_epoch(), req.operation_id().clone()),
                    (index, c),
                )
                .is_some()
        {
            return Err(invalid(
                "closed cycle has duplicated or non-Submit original",
            ));
        }
    }
    let mut closed_review_cycles = Vec::new();
    let mut reconstructed_state = AttemptState::InProgress;
    let mut previous_coordinate = super::live::start_coordinate(&start)?;
    for item in array(&fields["contribution_steps"])? {
        let step = contribution_step(item)?;
        if step.previous_coordinate != previous_coordinate
            || step.previous_participant_root != *participants.root()
        {
            return Err(invalid("base contribution chain omits its predecessor"));
        }
        let ancestry = base_ancestry(
            &start,
            &evidence,
            &bindings,
            saved,
            &closed_review_cycles,
            usize::try_from(step.saved_candidate_count)
                .map_err(|_| invalid("saved count overflow"))?,
        )?;
        match step.action {
            AttemptCurrentActionV1::Continue => {
                let (index, (req, reference)) = slots
                    .iter()
                    .enumerate()
                    .find(|(_, (r, _))| {
                        r.operation_epoch() == step.coordinate.operation_epoch
                            && r.operation_id() == &step.coordinate.operation_id
                    })
                    .ok_or_else(|| invalid("base Continue contribution lacks binding content"))?;
                if !used_bindings.insert(index) {
                    return Err(invalid("repeated base binding"));
                }
                let AttemptCurrentRequestV1::Progress(req) = req else {
                    return Err(invalid("base binding has another request"));
                };
                let body = content(reference, contents)?.as_value();
                let b = object(body, &["action", "binding"])?;
                if b["action"] != serde_json::json!("continue") {
                    return Err(invalid("base binding has another action"));
                }
                let mut encoded = b["binding"].clone();
                encoded["continuation"]["progress"] = expand_progress(
                    &encoded["continuation"]["progress"],
                    req,
                    &participants,
                    &ancestry,
                )?;
                bindings.push(binding(&encoded, &start.attempt_id)?);
            }
            AttemptCurrentActionV1::Save => {
                let key = (
                    step.coordinate.operation_epoch.get(),
                    step.coordinate.operation_id.clone(),
                );
                let saved = saved_by_operation
                    .get(&key)
                    .ok_or_else(|| invalid("base Save contribution lacks saved content"))?;
                if !used_saves.insert(key) {
                    return Err(invalid("repeated base saved fact"));
                }
                saved_facts.push(save::decode_record(
                    &expand_save(saved, &participants, &ancestry)?,
                    &start.attempt_id,
                )?);
            }
            AttemptCurrentActionV1::Checkpoint | AttemptCurrentActionV1::Submit => {
                let cycle_key = (
                    step.coordinate.operation_epoch,
                    step.coordinate.operation_id.clone(),
                );
                if step.action == AttemptCurrentActionV1::Submit
                    && let Some((index, c)) = cycles_by_submit.get(&cycle_key)
                {
                    if *index != closed_review_cycles.len() {
                        return Err(invalid(
                            "closed cycle transport is not chronologically ordered",
                        ));
                    }
                    let (request, reference) = slot_parts(&c["submission"])?;
                    let AttemptCurrentRequestV1::Progress(request) = request else {
                        return Err(invalid("closed Submit has another request"));
                    };
                    let p = object(
                        content(&reference, contents)?.as_value(),
                        &["action", "progress"],
                    )?;
                    if p["action"] != serde_json::json!("submit") {
                        return Err(invalid("closed Submit has another transition"));
                    }
                    let proof = progress_record(
                        &expand_progress(&p["progress"], &request, &participants, &ancestry)?,
                        &start.attempt_id,
                    )?;
                    let candidate = fixed_candidate(&c["candidate"], &start.attempt_id)?;
                    let (review_request, review_ref) = slot_parts(&c["review"])?;
                    let AttemptCurrentRequestV1::Review(review_request) = review_request else {
                        return Err(invalid("closed cycle has another Review request"));
                    };
                    let review = review_transition(
                        &review_request,
                        content(&review_ref, contents)?.as_value(),
                    )?;
                    let (resume_request, resume_ref) = slot_parts(&c["resume"])?;
                    let AttemptCurrentRequestV1::Resume(resume_request) = resume_request else {
                        return Err(invalid("closed cycle has another Resume request"));
                    };
                    let resume = resume_transition(
                        &resume_request,
                        content(&resume_ref, contents)?.as_value(),
                    )?;
                    closed_review_cycles.push(AttemptClosedReviewCycleV1 {
                        submission: std::sync::Arc::new(proof),
                        candidate: std::sync::Arc::new(candidate),
                        review: std::sync::Arc::new(review),
                        resume: std::sync::Arc::new(resume),
                        submission_content: contents.item(&reference)?.clone(),
                        review_content: contents.item(&review_ref)?.clone(),
                        resume_content: contents.item(&resume_ref)?.clone(),
                        root: digest(&c["root"])?,
                    });
                } else {
                    let name = if step.action == AttemptCurrentActionV1::Checkpoint {
                        "latest_checkpoint"
                    } else {
                        "submission"
                    };
                    if !fields[name].is_null() {
                        let (req, reference) = slot_parts(&fields[name])?;
                        if req.operation_epoch() == step.coordinate.operation_epoch
                            && req.operation_id() == &step.coordinate.operation_id
                        {
                            let AttemptCurrentRequestV1::Progress(req) = req else {
                                return Err(invalid("base progress has another request"));
                            };
                            let body = content(&reference, contents)?.as_value();
                            let p = object(body, &["action", "progress"])?;
                            if p["action"] != serde_json::json!(step.action) {
                                return Err(invalid("base progress action mismatch"));
                            }
                            let proof = progress_record(
                                &expand_progress(&p["progress"], &req, &participants, &ancestry)?,
                                &start.attempt_id,
                            )?;
                            if name == "latest_checkpoint" {
                                checkpoint = Some(proof);
                            } else {
                                submission = Some(proof);
                            }
                        }
                    }
                }
            }
            _ => return Err(invalid("base contains unsupported contribution action")),
        }
        participants = crate::identity::DeclaredParticipantBasisV1::extend(
            start.generation_id.clone(),
            Some(&participants),
            step.content_root,
            step.additions,
        )
        .map_err(invalid)?;
        if participants.root() != &step.participant_root {
            return Err(invalid("base contribution result mismatch"));
        }
        previous_coordinate = step.coordinate;
        if step.action == AttemptCurrentActionV1::Submit {
            reconstructed_state = AttemptState::ReviewPending;
            if let Some(cycle) = closed_review_cycles.last().filter(|cycle| {
                cycle.submission.request.operation_epoch == previous_coordinate.operation_epoch
                    && cycle.submission.request.operation_id == previous_coordinate.operation_id
            }) {
                if cycle.review.previous_coordinate != previous_coordinate
                    || cycle.review.participant_basis_root != *participants.root()
                    || cycle.resume.previous_coordinate != cycle.review.coordinate()?
                    || cycle.resume.participant_basis_root != *participants.root()
                {
                    return Err(invalid(
                        "base cycle omits lifecycle predecessor/participants",
                    ));
                }
                previous_coordinate = cycle.resume.coordinate()?;
                reconstructed_state = AttemptState::InProgress;
            }
        }
    }
    if used_bindings.len() != slots.len()
        || used_saves.len() != saves.len()
        || fields["latest_checkpoint"].is_null() != checkpoint.is_none()
        || fields["submission"].is_null() != submission.is_none()
        || closed_review_cycles.len() != cycle_slots.len()
    {
        return Err(invalid("base has unconsumed current proof slots"));
    }
    out.insert("bindings".into(), serde_json::json!(bindings));
    out.insert("controlled_saves".into(), serde_json::json!(saved_facts));
    out.insert("latest_checkpoint".into(), serde_json::json!(checkpoint));
    out.insert("submission".into(), serde_json::json!(submission));
    out.insert(
        "closed_review_cycles".into(),
        super::live::value(&closed_review_cycles)?,
    );
    let active_review = if fields["active_review"].is_null() {
        None
    } else {
        let (request, reference) = slot_parts(&fields["active_review"])?;
        let AttemptCurrentRequestV1::Review(request) = request else {
            return Err(invalid("active Review has another request"));
        };
        let review = review_transition(&request, content(&reference, contents)?.as_value())?;
        if reconstructed_state != AttemptState::ReviewPending
            || review.previous_coordinate != previous_coordinate
            || review.participant_basis_root != *participants.root()
        {
            return Err(invalid("active Review does not follow the retained Submit"));
        }
        previous_coordinate = review.coordinate()?;
        reconstructed_state = match review.request.verdict {
            keelume_model::ReviewVerdict::Pass => AttemptState::Accepted,
            keelume_model::ReviewVerdict::ChangesRequested => AttemptState::ChangesRequested,
        };
        Some(review)
    };
    out.insert("active_review".into(), serde_json::json!(active_review));
    if !fields["abort"].is_null() {
        let (request, reference) = slot_parts(&fields["abort"])?;
        let AttemptCurrentRequestV1::Abort(request) = request else {
            return Err(invalid("base Abort has another request"));
        };
        let body = content(&reference, contents)?.as_value();
        let a = object(body, &["action", "workspace"])?;
        if a["action"] != serde_json::json!("abort") {
            return Err(invalid("base Abort has another action"));
        }
        out.insert("abort".into(), serde_json::json!({"request":request,"workspace":a["workspace"],"previous_last_coordinate":previous_coordinate,
            "previous_state":reconstructed_state}));
    }
    Ok((expanded, closed_review_cycles))
}
