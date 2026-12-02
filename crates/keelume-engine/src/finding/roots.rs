use keelume_model::{FindingId, ProjectId, Sha256Digest, canonicalize_json_value_v1};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::{
    FindingActionAuthorizationV1, FindingAttemptAuthorizationV1, FindingAttemptReadinessV1,
    FindingCommandEnvelopeV1, FindingCommandV1, FindingEligibilityV1, FindingErrorV1,
    FindingGateV1, FindingHumanConfirmationV1, FindingMutationQuoteV1, FindingRecordV1,
};

pub(crate) fn canonical_bytes(value: &impl Serialize) -> Result<Vec<u8>, FindingErrorV1> {
    let value = serde_json::to_value(value).map_err(|_| FindingErrorV1::canonicalization())?;
    canonicalize_json_value_v1(&value).map_err(|_| FindingErrorV1::canonicalization())
}

pub(crate) fn digest(bytes: &[u8]) -> Sha256Digest {
    Sha256Digest::new(format!("sha256:{:x}", Sha256::digest(bytes))).expect("SHA-256 is valid")
}

pub(crate) fn root(
    algorithm: &str,
    value: &impl Serialize,
    omit: &[&str],
) -> Result<Sha256Digest, FindingErrorV1> {
    let mut value = serde_json::to_value(value).map_err(|_| FindingErrorV1::canonicalization())?;
    let object = value
        .as_object_mut()
        .ok_or_else(FindingErrorV1::canonicalization)?;
    for key in omit {
        object.remove(*key);
    }
    object.insert("algorithm".to_owned(), Value::String(algorithm.to_owned()));
    Ok(digest(
        &canonicalize_json_value_v1(&value).map_err(|_| FindingErrorV1::canonicalization())?,
    ))
}

fn digest_value(value: Value) -> Result<Sha256Digest, FindingErrorV1> {
    Ok(digest(
        &canonicalize_json_value_v1(&value).map_err(|_| FindingErrorV1::canonicalization())?,
    ))
}

pub(crate) fn record_root(record: &FindingRecordV1) -> Result<Sha256Digest, FindingErrorV1> {
    if record.schema_version() == 3 {
        return root("keelume-finding-record-root-v3", record, &["record_root"]);
    }
    root(
        "keelume-finding-record-root-v1",
        record,
        &["schema_version", "record_root"],
    )
}

pub(crate) fn state_root<'a>(
    project_id: &ProjectId,
    records: impl Iterator<Item = &'a FindingRecordV1>,
) -> Result<Sha256Digest, FindingErrorV1> {
    state_root_from_summaries(
        project_id,
        records.map(|record| (record.finding_id(), record.record_root())),
    )
}

/// Preserve the original ID-ordered canonical preimage without collecting
/// historical record bodies or a second JSON array. This is root arithmetic,
/// not a complete-summary/source validator or Finding mutation authority.
pub(super) fn state_root_from_summaries<'a>(
    project_id: &ProjectId,
    records: impl IntoIterator<Item = (&'a FindingId, &'a Sha256Digest)>,
) -> Result<Sha256Digest, FindingErrorV1> {
    let mut hash = Sha256::new();
    hash.update(b"{\"algorithm\":\"keelume-finding-state-root-v1\",\"project_id\":");
    hash.update(canonical_bytes(project_id)?);
    hash.update(b",\"records\":[");
    let mut previous = None;
    for (id, root) in records {
        if let Some(prior) = previous {
            if prior >= id {
                return Err(FindingErrorV1::canonicalization());
            }
            hash.update(b",");
        }
        hash.update(b"{\"finding_id\":");
        hash.update(canonical_bytes(id)?);
        hash.update(b",\"record_root\":");
        hash.update(canonical_bytes(root)?);
        hash.update(b"}");
        previous = Some(id);
    }
    hash.update(b"]}");
    Sha256Digest::new(format!("sha256:{:x}", hash.finalize()))
        .map_err(|_| FindingErrorV1::canonicalization())
}

pub(crate) fn command_root(command: &FindingCommandV1) -> Result<Sha256Digest, FindingErrorV1> {
    digest_value(serde_json::json!({
        "algorithm": if command.request_schema_version() == 3 { "keelume-finding-command-root-v3" } else { "keelume-finding-command-root-v1" },
        "command": command,
    }))
}

pub(crate) fn request_root(
    envelope: &FindingCommandEnvelopeV1,
) -> Result<Sha256Digest, FindingErrorV1> {
    if envelope.schema_version != envelope.mutation_quote.command().request_schema_version() {
        return Err(FindingErrorV1::canonicalization());
    }
    if envelope.schema_version == 3 {
        return root("keelume-finding-request-root-v3", envelope, &[]);
    }
    root(
        "keelume-finding-request-root-v1",
        envelope,
        &["schema_version"],
    )
}

pub(crate) fn quote_root(quote: &FindingMutationQuoteV1) -> Result<Sha256Digest, FindingErrorV1> {
    match quote.schema_version {
        // Preserve the original preimage for immutable v1 history and retries.
        1 => root(
            "keelume-finding-quote-root-v1",
            quote,
            &["schema_version", "quote_root"],
        ),
        // New policy quotes bind their version as well as a distinct domain.
        2 => root("keelume-finding-quote-root-v2", quote, &["quote_root"]),
        _ => Err(FindingErrorV1::canonicalization()),
    }
}

pub(crate) fn confirmation_root(
    confirmation: &FindingHumanConfirmationV1,
) -> Result<Sha256Digest, FindingErrorV1> {
    root(
        "keelume-finding-confirmation-root-v1",
        confirmation,
        &["schema_version", "confirmation_root"],
    )
}

pub(crate) fn gate_root(gate: &FindingGateV1) -> Result<Sha256Digest, FindingErrorV1> {
    root(
        "keelume-finding-gate-root-v1",
        gate,
        &["schema_version", "gate_root"],
    )
}

pub(crate) fn eligibility_root(
    eligibility: &FindingEligibilityV1,
) -> Result<Sha256Digest, FindingErrorV1> {
    root(
        "keelume-finding-eligibility-root-v1",
        eligibility,
        &["schema_version", "eligibility_root"],
    )
}

pub(crate) fn action_authorization_root(
    authorization: &FindingActionAuthorizationV1,
) -> Result<Sha256Digest, FindingErrorV1> {
    root(
        "keelume-finding-action-authorization-root-v1",
        authorization,
        &["authorization_root"],
    )
}

pub(crate) fn attempt_authorization_root(
    authorization: &FindingAttemptAuthorizationV1,
) -> Result<Sha256Digest, FindingErrorV1> {
    root(
        "keelume-finding-attempt-gate-authorization-root-v1",
        authorization,
        &["authorization_root"],
    )
}

pub(crate) fn readiness_root(
    readiness: &FindingAttemptReadinessV1,
) -> Result<Sha256Digest, FindingErrorV1> {
    digest_value(serde_json::json!({
        "algorithm": "keelume-attempt-readiness-root-v1",
        "attempt_id": readiness.attempt_id(),
        "project_id": readiness.project_id(),
        "plan_ref": readiness.plan_ref(),
        "work_package_spec_ref": readiness.work_package_spec_ref(),
        "work_package_spec_readiness_root": readiness.work_package_spec_readiness_root(),
        "workspace_receipt_root": readiness.workspace_receipt_root(),
        "fixed_diff_root": readiness.fixed_diff_root(),
        "pass_review_root": readiness.pass_review_root(),
        "accepted_record_root": readiness.accepted_record_root(),
    }))
}

pub(crate) fn verify_record(record: &FindingRecordV1) -> Result<(), FindingErrorV1> {
    let valid = match (record.schema_version(), record.review_origin()) {
        (1, None) => true,
        (3, Some(source)) => {
            source.schema_version == 3
                && record.origin_role() == &super::FindingOriginRoleV1::Reviewer
                && record.opened_by() == source.identity.reviewer()
        }
        _ => false,
    };
    if valid && record_root(record)? == *record.record_root() {
        Ok(())
    } else {
        Err(FindingErrorV1::canonicalization())
    }
}

pub(crate) fn verify_quote(quote: &FindingMutationQuoteV1) -> Result<(), FindingErrorV1> {
    let readiness_required = matches!(
        quote.command(),
        FindingCommandV1::Resolve {
            proof: super::FindingResolutionProofV1::AcceptedAttempt { .. },
            ..
        }
    );
    if matches!(quote.schema_version, 1 | 2)
        && (quote.command().request_schema_version() != 3 || quote.schema_version == 2)
        && command_root(quote.command())? == *quote.command_root()
        && quote_root(quote)? == *quote.quote_root()
        && readiness_required == quote.resolution_readiness().is_some()
        && quote
            .resolution_readiness()
            .as_ref()
            .is_none_or(|readiness| {
                readiness_root(readiness).is_ok_and(|root| root == *readiness.readiness_root())
            })
    {
        Ok(())
    } else {
        Err(FindingErrorV1::canonicalization())
    }
}
