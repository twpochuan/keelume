use super::{
    CanonicalCommandIntentV1, CommandExecutionEnvelopeV1,
    CommandExecutionFacadeErrorCodeV1 as FacadeCode, CommandExecutionFacadeErrorV1,
    CommandExecutionObjectKeyV1 as ObjectKey, ReviewBasisIntentV1,
};
use keelume_model::{ActorRef, Sha256Digest, canonicalize_json_value_v1};
use serde::Serialize;
use sha2::{Digest, Sha256};
const REQUEST_ALGORITHM: &str = "keelume-command-execution-request-v1";

#[derive(Clone, Copy, Debug, Default)]
pub struct CommandExecutionService;

#[derive(Serialize)]
struct RequestPreimage<'a> {
    schema_version: u64,
    algorithm: &'static str,
    project_id: &'a keelume_model::ProjectId,
    workspace_binding_digest: &'a Sha256Digest,
    operation_id: &'a Sha256Digest,
    actor: &'a ActorRef,
    route: super::CanonicalCommandRouteV1,
    intent: &'a CanonicalCommandIntentV1,
}

impl CommandExecutionService {
    /// Rebuilds the V1 outer request digest without trusting the digest carried
    /// by the envelope.
    pub fn request_digest(
        envelope: &CommandExecutionEnvelopeV1,
    ) -> Result<Sha256Digest, CommandExecutionFacadeErrorV1> {
        let mut normalized = envelope.clone();
        normalize_and_validate_intent(&mut normalized.intent)?;
        digest_preimage(&normalized)
    }
}

fn digest_preimage(
    envelope: &CommandExecutionEnvelopeV1,
) -> Result<Sha256Digest, CommandExecutionFacadeErrorV1> {
    let value = serde_json::to_value(RequestPreimage {
        schema_version: envelope.schema_version,
        algorithm: if matches!(
            envelope.intent,
            CanonicalCommandIntentV1::AttemptRecover { .. }
        ) {
            "keelume-command-execution-recovery-request-v1"
        } else {
            REQUEST_ALGORITHM
        },
        project_id: &envelope.project_id,
        workspace_binding_digest: &envelope.workspace_binding_digest,
        operation_id: &envelope.operation_id,
        actor: &envelope.actor,
        route: envelope.route,
        intent: &envelope.intent,
    })
    .map_err(|_| facade(FacadeCode::CanonicalizationFailure, None))?;
    let bytes = canonicalize_json_value_v1(&value)
        .map_err(|_| facade(FacadeCode::CanonicalizationFailure, None))?;
    Ok(sha256(&bytes))
}

fn planning_participants(
    intent: &CanonicalCommandIntentV1,
) -> Option<&crate::review_source::ParticipantSourceClaimV3> {
    match intent {
        CanonicalCommandIntentV1::DraftPlanSave { participants, .. }
        | CanonicalCommandIntentV1::PlanFreeze { participants, .. }
        | CanonicalCommandIntentV1::PlanRevise { participants, .. }
        | CanonicalCommandIntentV1::PlanApprove { participants, .. } => participants.as_ref(),
        _ => None,
    }
}

fn attempt_source(
    intent: &CanonicalCommandIntentV1,
) -> Option<&crate::review_source::AttemptSourceClaimV3> {
    use CanonicalCommandIntentV1 as Intent;
    match intent {
        Intent::AttemptStart { source, .. }
        | Intent::AttemptCheckpoint { source, .. }
        | Intent::AttemptSubmit { source, .. }
        | Intent::AttemptReview { source, .. }
        | Intent::AttemptResume { source, .. }
        | Intent::AttemptAbort { source, .. }
        | Intent::AttemptRecover { source, .. } => source.as_ref(),
        _ => None,
    }
}

fn sha256(bytes: &[u8]) -> Sha256Digest {
    Sha256Digest::new(format!("sha256:{:x}", Sha256::digest(bytes)))
        .expect("SHA-256 formatting is a valid digest")
}

fn facade(code: FacadeCode, object: Option<ObjectKey>) -> CommandExecutionFacadeErrorV1 {
    CommandExecutionFacadeErrorV1::new(code, object)
}

fn normalize_and_validate_intent(
    intent: &mut CanonicalCommandIntentV1,
) -> Result<(), CommandExecutionFacadeErrorV1> {
    use CanonicalCommandIntentV1 as Intent;
    if let Intent::ReleaseReconcile {
        request,
        review_source,
    } = intent
    {
        if (request.schema_version == 3) != review_source.is_some()
            || request.review.review_origin.is_some()
            || request.command_intent_digest.is_some()
            || review_source
                .as_ref()
                .is_some_and(|source| source.schema_version != 3)
        {
            return Err(facade(FacadeCode::CanonicalizationFailure, None));
        }
    }
    if let Some(source) = attempt_source(intent) {
        use crate::review_source::AttemptSourceClaimV3 as Source;
        let valid_route = match (source, &*intent) {
            (
                Source::Participation { participants },
                Intent::AttemptStart { .. } | Intent::AttemptSubmit { .. },
            ) => participants.validate_version().is_ok(),
            (Source::Review { review }, Intent::AttemptReview { .. }) => {
                review.source.schema_version == 3
            }
            (
                Source::Continuation,
                Intent::AttemptCheckpoint { .. }
                | Intent::AttemptResume { .. }
                | Intent::AttemptAbort { .. }
                | Intent::AttemptRecover { .. },
            ) => true,
            _ => false,
        };
        if !valid_route {
            return Err(facade(FacadeCode::CanonicalizationFailure, None));
        }
    }
    if let Some(participants) = planning_participants(intent) {
        participants
            .validate_version()
            .map_err(|_| facade(FacadeCode::CanonicalizationFailure, None))?;
    }
    match &*intent {
        Intent::WorkPackageSave {
            participants: Some(claim),
            ..
        }
        | Intent::WorkPackageFreeze {
            participants: Some(claim),
            ..
        }
        | Intent::WorkPackageRevise {
            participants: Some(claim),
            ..
        }
        | Intent::WorkPackageApprove {
            participants: Some(claim),
            ..
        } => claim
            .validate_version()
            .map_err(|_| facade(FacadeCode::CanonicalizationFailure, None))?,
        Intent::WorkPackageReviewRecord {
            review_source: Some(claim),
            ..
        }
        | Intent::WorkPackageReviewCorrect {
            review_source: Some(claim),
            ..
        } if claim.source.schema_version != 3 => {
            return Err(facade(FacadeCode::CanonicalizationFailure, None));
        }
        _ => {}
    }
    match intent {
        Intent::DraftSurveySave { markdown_body, .. }
        | Intent::DraftPlanSave { markdown_body, .. }
        | Intent::PlanFreeze { markdown_body, .. }
        | Intent::PlanRevise { markdown_body, .. }
        | Intent::PlanApprove { markdown_body, .. }
        | Intent::WorkPackageSave { markdown_body, .. }
        | Intent::WorkPackageFreeze { markdown_body, .. }
        | Intent::WorkPackageRevise { markdown_body, .. }
        | Intent::WorkPackageApprove { markdown_body, .. } => normalize_markdown(markdown_body)?,
        _ => {}
    }

    match intent {
        Intent::PlanRevise { review, .. } | Intent::PlanApprove { review, .. } => {
            validate_review_basis(review)?;
        }
        Intent::WorkPackageReviewRecord {
            approved_plan_ref,
            previous_frozen_ref,
            findings,
            ..
        }
        | Intent::WorkPackageReviewCorrect {
            approved_plan_ref,
            previous_frozen_ref,
            findings,
            ..
        } => {
            if approved_plan_ref.is_some() == previous_frozen_ref.is_some() {
                return Err(facade(FacadeCode::CanonicalizationFailure, None));
            }
            strictly_increasing(findings.iter().map(|finding| finding.obligation_index))?;
            for finding in findings {
                if !is_strictly_sorted(&finding.required_risk_flags) {
                    return Err(facade(FacadeCode::CanonicalizationFailure, None));
                }
            }
        }
        Intent::WorkPackageSave {
            risk,
            milestone_bindings,
            ..
        }
        | Intent::WorkPackageFreeze {
            risk,
            milestone_bindings,
            ..
        }
        | Intent::WorkPackageRevise {
            risk,
            milestone_bindings,
            ..
        } if !is_strictly_sorted(&risk.flags)
            || !is_strictly_sorted_by(milestone_bindings, |item| &item.definition_id)
            || milestone_bindings
                .iter()
                .any(|item| !is_strictly_sorted(&item.verification_ids)) =>
        {
            return Err(facade(FacadeCode::CanonicalizationFailure, None));
        }
        _ => {}
    }
    Ok(())
}

fn normalize_markdown(markdown: &mut String) -> Result<(), CommandExecutionFacadeErrorV1> {
    if markdown.contains('\0') || markdown.chars().all(char::is_whitespace) {
        return Err(facade(FacadeCode::CanonicalizationFailure, None));
    }
    if !markdown.ends_with('\n') {
        markdown.push('\n');
    }
    Ok(())
}

fn validate_review_basis(basis: &ReviewBasisIntentV1) -> Result<(), CommandExecutionFacadeErrorV1> {
    strictly_increasing(basis.results.iter().map(|packet| packet.packet_index))?;
    for packet in &basis.results {
        strictly_increasing(
            packet
                .findings
                .iter()
                .map(|finding| finding.obligation_index),
        )?;
    }
    if let Some(previous) = &basis.previous {
        validate_review_basis(previous)?;
    }
    Ok(())
}

fn strictly_increasing(
    values: impl IntoIterator<Item = u64>,
) -> Result<(), CommandExecutionFacadeErrorV1> {
    let mut previous = None;
    for value in values {
        if previous.is_some_and(|previous| previous >= value) {
            return Err(facade(FacadeCode::CanonicalizationFailure, None));
        }
        previous = Some(value);
    }
    Ok(())
}

fn is_strictly_sorted<T: Ord>(values: &[T]) -> bool {
    values.windows(2).all(|pair| pair[0] < pair[1])
}

fn is_strictly_sorted_by<T, K: Ord>(values: &[T], key: impl Fn(&T) -> &K) -> bool {
    values.windows(2).all(|pair| key(&pair[0]) < key(&pair[1]))
}
