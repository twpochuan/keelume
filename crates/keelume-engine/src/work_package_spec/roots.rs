use keelume_model::artifact::ArtifactRef;
use keelume_model::{
    ActorRef, ModelValue, PlanRef, Sha256Digest, WorkPackageId, WorkPackageSpecRef,
    WorkPackageSpecRevision, WorkspaceBinding, canonicalize_json_value_v1,
};
use serde::Serialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::{Compiler, compile::sha256};

use super::{
    ApprovedPlanProvenanceV1, ComponentChangeRowV1, ComponentRootRowV1, DefinitionCoverageRowV1,
    FrontierWorkPackageRowV1, ObligationAssignmentRowV1, ObligationChangeRowV1,
    ObligationRootRowV1, WorkPackageReviewFindingV1, WorkPackageSpecApprovalAuthorizationV1,
    WorkPackageSpecCandidateRevisionAuthorizationV1, WorkPackageSpecCandidateV1,
    WorkPackageSpecCommandV1, WorkPackageSpecComponentKeyV1, WorkPackageSpecDeltaV1,
    WorkPackageSpecErrorCodeV1, WorkPackageSpecErrorV1, WorkPackageSpecHumanConfirmationV1,
    WorkPackageSpecMilestoneBindingV1, WorkPackageSpecMutationQuoteV1,
    WorkPackageSpecReviewEvaluationV1, WorkPackageSpecReviewObligationKeyV1,
    WorkPackageSpecReviewObligationV1, WorkPackageSpecReviewPacketV1,
    WorkPackageSpecReviewResultV1, WorkPackageSpecReviewSatisfactionV1,
    WorkPackageSpecReviewSlotV1, WorkPackageSpecRevisionEdgeV1, WorkPackageSpecRevisionRecordV1,
    WorkPackageSpecRiskClassV1, WorkPackageSpecRiskDeclarationV1, WorkPackageSpecRiskFlagV1,
    WorkPackageSpecScopeDeltaV1, WorkPackageSpecStateV1,
};

fn canonical(value: &Value) -> Result<Vec<u8>, WorkPackageSpecErrorV1> {
    canonicalize_json_value_v1(value).map_err(|_| {
        WorkPackageSpecErrorV1::local(WorkPackageSpecErrorCodeV1::CanonicalizationFailure, None)
    })
}

fn digest(value: Value) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    Ok(sha256(&canonical(&value)?))
}

fn json_value(value: &impl Serialize) -> Result<Value, WorkPackageSpecErrorV1> {
    serde_json::to_value(value).map_err(|_| WorkPackageSpecErrorV1::upstream("serialization"))
}

fn algorithm_object(
    algorithm: &'static str,
    fields: impl IntoIterator<Item = (&'static str, Value)>,
) -> Value {
    let mut object = Map::new();
    object.insert("algorithm".into(), Value::String(algorithm.into()));
    for (key, value) in fields {
        object.insert(key.into(), value);
    }
    Value::Object(object)
}

pub(crate) fn workspace_binding_digest(
    binding: &WorkspaceBinding,
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    binding
        .to_canonical_json_v1()
        .map(|bytes| sha256(&bytes))
        .map_err(|_| WorkPackageSpecErrorV1::upstream("workspace_binding_canonicalization"))
}

pub(crate) fn semantic_digest(
    candidate: &WorkPackageSpecRevision,
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    let bytes = Compiler::semantic_projection(
        &keelume_model::declaration::DeclarationPayload::WorkPackageSpec(candidate.clone()),
    )
    .map_err(|_| WorkPackageSpecErrorV1::upstream("work_package_spec_semantic_projection"))?;
    Ok(sha256(&bytes))
}

pub(crate) fn plan_provenance_root(
    plan_ref: &PlanRef,
    artifact_ref: &ArtifactRef,
    plan_semantic_digest: &Sha256Digest,
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    digest(algorithm_object(
        "keelume-work_package-spec-plan-provenance-root-v1",
        [
            ("plan_ref", json_value(plan_ref)?),
            ("artifact_ref", json_value(artifact_ref)?),
            ("plan_semantic_digest", json_value(plan_semantic_digest)?),
        ],
    ))
}

pub(crate) fn scope_contract_root(
    candidate: &WorkPackageSpecRevision,
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    let mut in_scope = sorted_values(&candidate.in_scope)?;
    let mut out_of_scope = sorted_values(&candidate.out_of_scope)?;
    let mut allowed_paths = sorted_values(&candidate.allowed_paths)?;
    let mut value = algorithm_object(
        "keelume-work_package-spec-scope-contract-root-v1",
        [
            ("goal", json_value(&candidate.goal)?),
            (
                "integration_outcome",
                json_value(&candidate.integration_outcome)?,
            ),
            ("in_scope", Value::Array(std::mem::take(&mut in_scope))),
            (
                "out_of_scope",
                Value::Array(std::mem::take(&mut out_of_scope)),
            ),
            (
                "allowed_paths",
                Value::Array(std::mem::take(&mut allowed_paths)),
            ),
        ],
    );
    if let Some(policy) = &candidate.workset_policy {
        value["workset_policy"] = json_value(policy)?;
    }
    digest(value)
}

pub(crate) fn scope_delta_root(
    delta: &WorkPackageSpecScopeDeltaV1,
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    let mut value = algorithm_object(
        if delta.workset_policy_delta.is_some() {
            "keelume-work_package-spec-scope-delta-root-v1-workset-policy-v1"
        } else {
            "keelume-work_package-spec-scope-delta-root-v1"
        },
        [
            ("baseline", json_value(&delta.baseline)?),
            (
                "candidate_scope_contract_root",
                json_value(&delta.candidate_scope_contract_root)?,
            ),
            ("goal_changed", Value::Bool(delta.goal_changed)),
            (
                "integration_outcome_changed",
                Value::Bool(delta.integration_outcome_changed),
            ),
            ("added_in_scope", json_value(&delta.added_in_scope)?),
            (
                "removed_out_of_scope",
                json_value(&delta.removed_out_of_scope)?,
            ),
            (
                "added_allowed_paths",
                json_value(&delta.added_allowed_paths)?,
            ),
            ("expands_scope", Value::Bool(delta.expands_scope)),
        ],
    );
    if let Some(policy_delta) = &delta.workset_policy_delta {
        value["workset_policy_delta"] = json_value(policy_delta)?;
    }
    digest(value)
}

pub(crate) fn mutation_quote_root(
    quote: &WorkPackageSpecMutationQuoteV1,
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    digest(algorithm_object(
        "keelume-work_package-spec-mutation-quote-root-v1",
        [
            ("actor", json_value(&quote.actor)?),
            (
                "expected_state_root",
                json_value(&quote.expected_state_root)?,
            ),
            ("command_kind", Value::String(quote.command_kind.clone())),
            ("work_package_id", json_value(&quote.work_package_id)?),
            ("candidate_ref", json_value(&quote.candidate_ref)?),
            (
                "scope_delta_root",
                json_value(&quote.scope_delta.scope_delta_root)?,
            ),
            (
                "confirmation_status",
                json_value(&quote.confirmation_status)?,
            ),
        ],
    ))
}

pub(crate) fn human_confirmation_root(
    confirmation: &WorkPackageSpecHumanConfirmationV1,
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    digest(algorithm_object(
        "keelume-work_package-spec-human-confirmation-root-v1",
        [
            ("actor", json_value(&confirmation.actor)?),
            (
                "mutation_quote_root",
                json_value(&confirmation.mutation_quote_root)?,
            ),
            ("statement", json_value(&confirmation.statement)?),
        ],
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn request_digest(
    action: &str,
    operation_id: &Sha256Digest,
    actor: &ActorRef,
    expected_state_root: &Sha256Digest,
    mutation_quote_root: &Sha256Digest,
    human_confirmation_root: Option<&Sha256Digest>,
    command: &WorkPackageSpecCommandV1,
    current_workspace_binding_digest: &Sha256Digest,
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    digest(algorithm_object(
        "keelume-work_package-spec-request-digest-v1",
        [
            ("action", Value::String(action.to_owned())),
            ("operation_id", json_value(operation_id)?),
            ("actor", json_value(actor)?),
            ("expected_state_root", json_value(expected_state_root)?),
            ("mutation_quote_root", json_value(mutation_quote_root)?),
            (
                "human_confirmation_root",
                json_value(&human_confirmation_root)?,
            ),
            ("command", json_value(command)?),
            (
                "current_workspace_binding_digest",
                json_value(current_workspace_binding_digest)?,
            ),
        ],
    ))
}

pub(crate) fn event_payload_root(value: &Value) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    let object = value
        .as_object()
        .ok_or_else(|| WorkPackageSpecErrorV1::upstream("event_payload_shape"))?;
    let mut fields = Map::new();
    fields.insert(
        "algorithm".into(),
        Value::String("keelume-work_package-spec-event-payload-root-v1".into()),
    );
    for (key, value) in object {
        fields.insert(key.clone(), value.clone());
    }
    digest(Value::Object(fields))
}

pub(super) fn sealed_request_digest(
    legacy: &Sha256Digest,
    intent: Option<&Sha256Digest>,
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    match intent {
        None => Ok(legacy.clone()),
        Some(intent) => digest(algorithm_object(
            "keelume-work_package-spec-request-digest-v3",
            [
                ("legacy_request_digest", json_value(legacy)?),
                ("command_intent_digest", json_value(intent)?),
            ],
        )),
    }
}

/// Content is sealed before participants and candidate, never their own roots.
pub(super) fn participant_content_root(
    command: &WorkPackageSpecCommandV1,
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    digest(algorithm_object(
        "keelume-work_package-spec-participant-content-v3",
        [("command", json_value(command)?)],
    ))
}

fn participant_bound_root(
    algorithm: &'static str,
    legacy: Sha256Digest,
    basis: Option<&crate::identity::ParticipantBasisV3>,
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    match basis {
        None => Ok(legacy),
        Some(basis) => digest(algorithm_object(
            algorithm,
            [
                ("legacy_root", json_value(&legacy)?),
                ("participant_basis_root", json_value(basis.root())?),
            ],
        )),
    }
}

pub(crate) fn risk_root(
    declaration: &WorkPackageSpecRiskDeclarationV1,
    derived: &[WorkPackageSpecRiskFlagV1],
    risk_class: WorkPackageSpecRiskClassV1,
    required_slots: &[WorkPackageSpecReviewSlotV1],
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    digest(algorithm_object(
        "keelume-work_package-spec-risk-root-v1",
        [
            ("declared_flags", json_value(&declaration.flags)?),
            ("rationale", json_value(&declaration.rationale)?),
            ("derived_required_flags", json_value(&derived)?),
            ("risk_class", json_value(&risk_class)?),
            ("required_slots", json_value(&required_slots)?),
        ],
    ))
}

pub(crate) fn milestone_binding_root(
    definition_id: &Sha256Digest,
    definition_root: &Sha256Digest,
    work_package_id: &WorkPackageId,
    verification_ids: &[keelume_model::VerificationId],
    verification_component_roots: &[Sha256Digest],
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    digest(algorithm_object(
        "keelume-work_package-spec-milestone-binding-root-v2",
        [
            ("definition_id", json_value(definition_id)?),
            ("definition_root", json_value(definition_root)?),
            ("work_package_id", json_value(work_package_id)?),
            ("verification_ids", json_value(&verification_ids)?),
            (
                "verification_component_roots",
                json_value(&verification_component_roots)?,
            ),
        ],
    ))
}

pub(crate) fn record_root(
    record: &WorkPackageSpecRevisionRecordV1,
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    let legacy = digest(algorithm_object(
        "keelume-work_package-spec-record-root-v1",
        [
            ("plan_ref", json_value(&record.plan_ref)?),
            (
                "work_package_spec_ref",
                json_value(&record.work_package_spec_ref)?,
            ),
            ("state", json_value(&record.state)?),
            ("artifact_ref", json_value(&record.artifact_ref)?),
            ("semantic_digest", json_value(&record.semantic_digest)?),
            ("risk_root", json_value(&record.risk_root)?),
            ("binding_roots", json_value(&record.binding_roots)?),
            ("preparer", json_value(&record.preparer)?),
            (
                "correction_authorization_root",
                json_value(&record.correction_authorization_root)?,
            ),
            (
                "approval_authorization_root",
                json_value(&record.approval_authorization_root)?,
            ),
            (
                "event_workspace_binding_digest",
                json_value(&record.event_workspace_binding_digest)?,
            ),
            ("previous", json_value(&record.previous)?),
            ("revision_edge", revision_edge_value(record.revision_edge)),
            (
                "human_confirmation_root",
                json_value(&record.human_confirmation_root)?,
            ),
        ],
    ))?;
    participant_bound_root(
        "keelume-work_package-spec-record-root-v3",
        legacy,
        record.participant_basis.as_ref(),
    )
}

fn revision_edge_value(edge: WorkPackageSpecRevisionEdgeV1) -> Value {
    let kind = match edge {
        WorkPackageSpecRevisionEdgeV1::Create => "create",
        WorkPackageSpecRevisionEdgeV1::ReviseDraft => "revise_draft",
        WorkPackageSpecRevisionEdgeV1::PromoteDraft => "promote_draft",
        WorkPackageSpecRevisionEdgeV1::CorrectFrozen => "correct_frozen",
        WorkPackageSpecRevisionEdgeV1::ApproveFrozen => "approve_frozen",
        WorkPackageSpecRevisionEdgeV1::AmendApproved => "amend_approved",
    };
    json!({"kind": kind})
}

pub(crate) fn state_root(
    state: &WorkPackageSpecStateV1,
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    state_root_from_parts(
        &state.project_id,
        &state.latest_revision_by_work_package,
        &state.latest_approved_by_work_package,
        &state.latest_approved_by_work_package_and_plan,
        state
            .records_by_work_package
            .iter()
            .map(|(work_package, records)| {
                (
                    work_package,
                    records.iter().map(|record| &record.record_root),
                )
            }),
        state
            .review_chains_by_candidate
            .iter()
            .map(|((candidate, packet), result)| (candidate, packet, &result.result_root)),
    )
}

// Both complete replay and compact restoration hash the same preimage. The
// caller validates the ordering/completeness of untrusted summary rows first.
pub(super) fn state_root_from_parts<'a, R: IntoIterator<Item = &'a Sha256Digest>>(
    project: &keelume_model::ProjectId,
    latest: &std::collections::BTreeMap<WorkPackageId, WorkPackageSpecRef>,
    approved: &std::collections::BTreeMap<WorkPackageId, WorkPackageSpecRef>,
    by_plan: &[super::WorkPackagePlanRevisionRowV1],
    records: impl IntoIterator<Item = (&'a WorkPackageId, R)>,
    reviews: impl IntoIterator<Item = (&'a Sha256Digest, &'a Sha256Digest, &'a Sha256Digest)>,
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    // Stream the unchanged canonical preimage from the complete owner state.
    // No cloned all-revision root vectors, all-result sort or full JSON tree.
    // This still hashes every root; it is not an incremental checkpoint restore.
    let mut hash = Sha256::new();
    hash.update(b"{\"algorithm\":\"keelume-work_package-spec-state-root-v1\",\"latest_approved_by_work_package\":");
    hash_state_rows(
        &mut hash,
        approved
            .iter()
            .map(|(work_package, reference)| json!({"work_package_id": work_package, "work_package_spec_ref": reference})),
    )?;
    hash.update(b",\"latest_approved_by_work_package_and_plan\":");
    // This vector already has the canonical row order established by apply_record.
    hash_state_rows(
        &mut hash,
        by_plan.iter().map(|row| {
            json!({"work_package_id": row.work_package_id, "plan_ref": row.plan_ref, "work_package_spec_ref": row.work_package_spec_ref})
        }),
    )?;
    hash.update(b",\"latest_revision_by_work_package\":");
    hash_state_rows(
        &mut hash,
        latest
            .iter()
            .map(|(work_package, reference)| json!({"work_package_id": work_package, "work_package_spec_ref": reference})),
    )?;
    hash.update(b",\"project_id\":");
    hash.update(canonical(&json_value(project)?)?);
    hash.update(b",\"records_by_work_package\":[");
    for (index, (work_package, records)) in records.into_iter().enumerate() {
        if index != 0 {
            hash.update(b",");
        }
        hash.update(b"{\"record_roots\":[");
        for (index, root) in records.into_iter().enumerate() {
            if index != 0 {
                hash.update(b",");
            }
            hash.update(canonical(&json_value(root)?)?);
        }
        hash.update(b"],\"work_package_id\":");
        hash.update(canonical(&json_value(work_package)?)?);
        hash.update(b"}");
    }
    hash.update(b"],\"review_chains_by_candidate\":");
    // Canonical rows order candidate_root then packet_root then result_root.
    // The unique map key contains the first two fixed-format SHA256 strings,
    // so tuple order is identical to the old canonical-JSON row sort.
    hash_state_rows(
        &mut hash,
        reviews.into_iter().map(|(candidate, packet, result)| {
            json!({"candidate_root": candidate, "packet_root": packet, "result_root": result})
        }),
    )?;
    hash.update(b"}");
    Sha256Digest::new(format!("sha256:{:x}", hash.finalize())).map_err(|_| {
        WorkPackageSpecErrorV1::local(WorkPackageSpecErrorCodeV1::CanonicalizationFailure, None)
    })
}

fn hash_state_rows(
    hash: &mut Sha256,
    rows: impl IntoIterator<Item = Value>,
) -> Result<(), WorkPackageSpecErrorV1> {
    hash.update(b"[");
    for (index, row) in rows.into_iter().enumerate() {
        if index != 0 {
            hash.update(b",");
        }
        hash.update(canonical(&row)?);
    }
    hash.update(b"]");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn frozen_origin_root(
    provenance_root: &Sha256Digest,
    work_package_spec_ref: &WorkPackageSpecRef,
    artifact_ref: &ArtifactRef,
    semantic_digest: &Sha256Digest,
    preparer: &ActorRef,
    risk_root: &Sha256Digest,
    binding_roots: &[Sha256Digest],
    event_digest: &Sha256Digest,
    state_root: &Sha256Digest,
    event_workspace_binding_digest: &Sha256Digest,
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    digest(algorithm_object(
        "keelume-work_package-spec-frozen-origin-root-v1",
        [
            ("plan_provenance_root", json_value(provenance_root)?),
            ("work_package_spec_ref", json_value(work_package_spec_ref)?),
            ("artifact_ref", json_value(artifact_ref)?),
            (
                "work_package_spec_semantic_digest",
                json_value(semantic_digest)?,
            ),
            ("preparer", json_value(preparer)?),
            ("risk_root", json_value(risk_root)?),
            ("binding_roots", json_value(&binding_roots)?),
            ("event_digest", json_value(event_digest)?),
            ("work_package_spec_state_root", json_value(state_root)?),
            (
                "event_workspace_binding_digest",
                json_value(event_workspace_binding_digest)?,
            ),
        ],
    ))
}

pub(crate) fn candidate_root(
    candidate: &WorkPackageSpecCandidateV1,
    binding_roots: &[Sha256Digest],
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    let legacy = digest(algorithm_object(
        "keelume-work_package-spec-candidate-root-v1",
        [
            ("schema_version", Value::from(candidate.schema_version)),
            ("project_id", json_value(&candidate.project_id)?),
            ("work_package_id", json_value(&candidate.work_package_id)?),
            (
                "work_package_spec_ref",
                json_value(&candidate.work_package_spec_ref)?,
            ),
            ("plan_ref", json_value(&candidate.plan_ref)?),
            (
                "plan_semantic_digest",
                json_value(&candidate.plan_semantic_digest)?,
            ),
            (
                "plan_provenance_root",
                json_value(&candidate.plan_provenance_root)?,
            ),
            (
                "frozen_origin_root",
                json_value(&candidate.frozen_origin_root)?,
            ),
            ("preparer", json_value(&candidate.preparer)?),
            (
                "work_package_spec_semantic_digest",
                json_value(&candidate.work_package_spec_semantic_digest)?,
            ),
            ("risk_class", json_value(&candidate.risk_class)?),
            ("risk_flags", json_value(&candidate.risk_flags)?),
            ("binding_roots", json_value(&binding_roots)?),
        ],
    ))?;
    participant_bound_root(
        "keelume-work_package-spec-candidate-root-v3",
        legacy,
        candidate.participant_basis.as_ref(),
    )
}

pub(crate) fn component_root(
    key: &WorkPackageSpecComponentKeyV1,
    semantic_value: Value,
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    digest(algorithm_object(
        "keelume-work_package-spec-component-root-v1",
        [
            ("key", json_value(key)?),
            ("semantic_value", semantic_value),
        ],
    ))
}

pub(crate) fn obligation_root(
    key: &WorkPackageSpecReviewObligationKeyV1,
    component_root: &Sha256Digest,
    required_slots: &[WorkPackageSpecReviewSlotV1],
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    digest(algorithm_object(
        "keelume-work_package-spec-obligation-root-v1",
        [
            ("key", json_value(key)?),
            ("component_root", json_value(component_root)?),
            ("required_slots", json_value(&required_slots)?),
        ],
    ))
}

pub(crate) fn packet_root(
    candidate_root: &Sha256Digest,
    slot: WorkPackageSpecReviewSlotV1,
    obligations: &[WorkPackageSpecReviewObligationV1],
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    let rows = obligations
        .iter()
        .map(|item| ObligationRootRowV1 {
            obligation_key: item.key.clone(),
            obligation_root: item.obligation_root.clone(),
        })
        .collect::<Vec<_>>();
    digest(algorithm_object(
        "keelume-work_package-spec-packet-root-v1",
        [
            ("candidate_root", json_value(candidate_root)?),
            ("slot", json_value(&slot)?),
            ("obligations", json_value(&rows)?),
        ],
    ))
}

pub(crate) fn review_coverage_root(
    candidate_root: &Sha256Digest,
    components: &[ComponentRootRowV1],
    obligations: &[ObligationRootRowV1],
    packet_roots: &[Sha256Digest],
    binding_roots: &[Sha256Digest],
    carried_roots: &[Sha256Digest],
    delta_root: Option<&Sha256Digest>,
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    digest(algorithm_object(
        "keelume-work_package-spec-review-coverage-root-v1",
        [
            ("candidate_root", json_value(candidate_root)?),
            ("components", json_value(&components)?),
            ("obligations", json_value(&obligations)?),
            ("packet_roots", json_value(&packet_roots)?),
            ("binding_roots", json_value(&binding_roots)?),
            ("carried_satisfaction_roots", json_value(&carried_roots)?),
            ("delta_root", json_value(&delta_root)?),
        ],
    ))
}

pub(crate) fn delta_root(
    delta: &WorkPackageSpecDeltaV1,
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    digest(algorithm_object(
        "keelume-work_package-spec-delta-root-v1",
        [
            ("old_candidate_root", json_value(&delta.old_candidate_root)?),
            ("new_candidate_root", json_value(&delta.new_candidate_root)?),
            ("changed_components", json_value(&delta.changed_components)?),
            (
                "affected_obligations",
                json_value(&delta.affected_obligations)?,
            ),
            ("fresh", json_value(&delta.fresh)?),
            (
                "carried_satisfaction_roots",
                json_value(&delta.carried_satisfaction_roots)?,
            ),
            (
                "removed_obligations",
                json_value(&delta.removed_obligations)?,
            ),
        ],
    ))
}

pub(crate) fn finding_root(
    finding: &WorkPackageReviewFindingV1,
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    digest(algorithm_object(
        "keelume-work_package-spec-review-finding-root-v1",
        [
            ("candidate_root", json_value(&finding.candidate_root)?),
            (
                "review_coverage_root",
                json_value(&finding.review_coverage_root)?,
            ),
            ("packet_root", json_value(&finding.packet_root)?),
            ("slot", json_value(&finding.slot)?),
            ("reviewer", json_value(&finding.reviewer)?),
            ("obligation_key", json_value(&finding.obligation_key)?),
            ("obligation_root", json_value(&finding.obligation_root)?),
            ("severity", json_value(&finding.severity)?),
            ("summary", json_value(&finding.summary)?),
            (
                "required_risk_flags",
                json_value(&finding.required_risk_flags)?,
            ),
        ],
    ))
}

pub(super) fn review_disposition_digest(
    result: &WorkPackageSpecReviewResultV1,
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    let mut judgment = result.clone();
    judgment.review_source = None;
    judgment.review_identity = None;
    digest(
        json!({"algorithm":"keelume-work_package-spec-review-disposition-v3", "judgment_root":result_root(&judgment)?}),
    )
}

pub(crate) fn result_root(
    result: &WorkPackageSpecReviewResultV1,
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    if let Some(source) = &result.review_source {
        let mut legacy = result.clone();
        legacy.review_source = None;
        return digest(
            json!({"algorithm":"keelume-work_package-spec-review-result-root-v3",
            "legacy_result_root":result_root(&legacy)?, "review_source":source}),
        );
    }
    if let Some(identity) = &result.review_identity {
        let mut legacy = result.clone();
        legacy.review_identity = None;
        return digest(
            json!({"algorithm":"keelume-work_package-spec-review-result-root-v2", "legacy_result_root":result_root(&legacy)?, "review_identity":identity}),
        );
    }
    let finding_roots = result
        .findings
        .iter()
        .map(|item| item.finding_root.clone())
        .collect::<Vec<_>>();
    let base = digest(algorithm_object(
        "keelume-work_package-spec-review-result-root-v1",
        [
            ("candidate_root", json_value(&result.candidate_root)?),
            (
                "review_coverage_root",
                json_value(&result.review_coverage_root)?,
            ),
            ("packet_root", json_value(&result.packet_root)?),
            ("slot", json_value(&result.slot)?),
            ("reviewer", json_value(&result.reviewer)?),
            ("sequence", Value::from(result.sequence)),
            (
                "previous_result_root",
                json_value(&result.previous_result_root)?,
            ),
            (
                "passed_obligations",
                json_value(&result.passed_obligations)?,
            ),
            ("finding_roots", json_value(&finding_roots)?),
        ],
    ))?;
    match &result.correction_reason {
        None => Ok(base),
        Some(reason) => digest(algorithm_object(
            "keelume-work_package-spec-review-corrected-result-root-v1",
            [
                ("result", json_value(&base)?),
                ("correction_reason", json_value(reason)?),
            ],
        )),
    }
}

pub(crate) fn satisfaction_root(
    value: &WorkPackageSpecReviewSatisfactionV1,
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    if let Some(source) = &value.review_source {
        let mut legacy = value.clone();
        legacy.review_source = None;
        return digest(
            json!({"algorithm":"keelume-work_package-spec-satisfaction-root-v3",
            "legacy_satisfaction_root":satisfaction_root(&legacy)?, "review_source":source}),
        );
    }
    if let Some(identity) = &value.review_identity {
        let mut legacy = value.clone();
        legacy.review_identity = None;
        return digest(
            json!({"algorithm":"keelume-work_package-spec-satisfaction-root-v2", "legacy_satisfaction_root":satisfaction_root(&legacy)?, "review_identity":identity}),
        );
    }
    digest(algorithm_object(
        "keelume-work_package-spec-satisfaction-root-v1",
        [
            ("obligation_key", json_value(&value.obligation_key)?),
            ("obligation_root", json_value(&value.obligation_root)?),
            ("slot", json_value(&value.slot)?),
            ("reviewer", json_value(&value.reviewer)?),
            (
                "source_candidate_root",
                json_value(&value.source_candidate_root)?,
            ),
            ("source_result_root", json_value(&value.source_result_root)?),
            (
                "source_result_event_digest",
                json_value(&value.source_result_event_digest)?,
            ),
            ("mode", json_value(&value.mode)?),
        ],
    ))
}

pub(crate) fn evaluation_root(
    value: &WorkPackageSpecReviewEvaluationV1,
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    let satisfaction_roots = value
        .satisfactions
        .iter()
        .map(|item| item.satisfaction_root.clone())
        .collect::<Vec<_>>();
    let finding_roots = value
        .open_findings
        .iter()
        .map(|item| item.finding_root.clone())
        .collect::<Vec<_>>();
    digest(algorithm_object(
        "keelume-work_package-spec-evaluation-root-v1",
        [
            ("candidate_root", json_value(&value.candidate_root)?),
            (
                "review_coverage_root",
                json_value(&value.review_coverage_root)?,
            ),
            ("satisfaction_roots", json_value(&satisfaction_roots)?),
            ("open_finding_roots", json_value(&finding_roots)?),
            ("missing", json_value(&value.missing)?),
            ("ready_for_approval", Value::Bool(value.ready_for_approval)),
        ],
    ))
}

pub(crate) fn finding_batch_root(
    candidate_root: &Sha256Digest,
    evaluation_root: &Sha256Digest,
    finding_roots: &[Sha256Digest],
    required_flags: &[WorkPackageSpecRiskFlagV1],
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    digest(algorithm_object(
        "keelume-work_package-spec-finding-batch-root-v1",
        [
            ("candidate_root", json_value(candidate_root)?),
            ("evaluation_root", json_value(evaluation_root)?),
            ("open_finding_roots", json_value(&finding_roots)?),
            ("required_risk_flags", json_value(&required_flags)?),
        ],
    ))
}

pub(crate) fn correction_authorization_root(
    value: &WorkPackageSpecCandidateRevisionAuthorizationV1,
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    digest(algorithm_object(
        "keelume-work_package-spec-correction-authorization-root-v1",
        [
            (
                "previous_frozen_ref",
                json_value(&value.previous_frozen_ref)?,
            ),
            (
                "previous_candidate_root",
                json_value(&value.previous_candidate_root)?,
            ),
            ("evaluation_root", json_value(&value.evaluation_root)?),
            ("finding_batch_root", json_value(&value.finding_batch_root)?),
            (
                "replacement_semantic_digest",
                json_value(&value.replacement_semantic_digest)?,
            ),
            (
                "replacement_risk_root",
                json_value(&value.replacement_risk_root)?,
            ),
            (
                "replacement_binding_roots",
                json_value(&value.replacement_binding_roots)?,
            ),
            (
                "current_workspace_binding_digest",
                json_value(&value.current_workspace_binding_digest)?,
            ),
        ],
    ))
}

pub(crate) fn approval_authorization_root(
    value: &WorkPackageSpecApprovalAuthorizationV1,
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    digest(algorithm_object(
        "keelume-work_package-spec-approval-authorization-root-v1",
        [
            ("frozen_ref", json_value(&value.frozen_ref)?),
            ("frozen_origin_root", json_value(&value.frozen_origin_root)?),
            ("candidate_root", json_value(&value.candidate_root)?),
            (
                "review_coverage_root",
                json_value(&value.review_coverage_root)?,
            ),
            ("evaluation_root", json_value(&value.evaluation_root)?),
            ("satisfaction_roots", json_value(&value.satisfaction_roots)?),
            (
                "current_workspace_binding_digest",
                json_value(&value.current_workspace_binding_digest)?,
            ),
        ],
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn readiness_root(
    plan_ref: &PlanRef,
    plan_semantic_digest: &Sha256Digest,
    plan_provenance_root: &Sha256Digest,
    work_package_id: &WorkPackageId,
    work_package_spec_ref: &WorkPackageSpecRef,
    semantic_digest: &Sha256Digest,
    approved_record_root: &Sha256Digest,
    approval_authorization_root: &Sha256Digest,
    allowed_paths: &[keelume_model::RepoRelativePath],
    binding_roots: &[Sha256Digest],
    workset_policy: Option<&keelume_model::WorksetPolicyV1>,
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    let mut value = algorithm_object(
        if workset_policy.is_some() {
            "keelume-work_package-spec-readiness-root-v1-workset-policy-v1"
        } else {
            "keelume-work_package-spec-readiness-root-v1"
        },
        [
            ("plan_ref", json_value(plan_ref)?),
            ("plan_semantic_digest", json_value(plan_semantic_digest)?),
            ("plan_provenance_root", json_value(plan_provenance_root)?),
            ("work_package_id", json_value(work_package_id)?),
            ("work_package_spec_ref", json_value(work_package_spec_ref)?),
            (
                "work_package_spec_semantic_digest",
                json_value(semantic_digest)?,
            ),
            ("approved_record_root", json_value(approved_record_root)?),
            (
                "approval_authorization_root",
                json_value(approval_authorization_root)?,
            ),
            ("allowed_paths", json_value(&allowed_paths)?),
            ("milestone_binding_roots", json_value(&binding_roots)?),
        ],
    );
    if let Some(policy) = workset_policy {
        value["workset_policy"] = json_value(policy)?;
    }
    digest(value)
}

pub(crate) fn frontier_root(
    provenance: &ApprovedPlanProvenanceV1,
    current: &[FrontierWorkPackageRowV1],
    definitions: &[DefinitionCoverageRowV1],
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    digest(algorithm_object(
        "keelume-work_package-spec-frontier-root-v1",
        [
            ("plan_ref", json_value(&provenance.plan_ref)?),
            (
                "plan_semantic_digest",
                json_value(&provenance.plan_semantic_digest)?,
            ),
            ("plan_provenance_root", json_value(&provenance.root)?),
            ("current_work_package_specs", json_value(&current)?),
            ("covered_definition_bindings", json_value(&definitions)?),
        ],
    ))
}

fn sorted_values<T: Serialize>(values: &[T]) -> Result<Vec<Value>, WorkPackageSpecErrorV1> {
    let mut values = values
        .iter()
        .map(json_value)
        .collect::<Result<Vec<_>, _>>()?;
    values.sort_by_cached_key(|value| canonical(value).unwrap_or_default());
    Ok(values)
}

#[test]
fn streamed_work_package_spec_root_preserves_complete_preimage() {
    use super::{WorkPackagePlanRevisionRowV1, WorkPackageSpecStateV1, state};
    use keelume_model::{ActorId, DeclarationState, PlanId, ProjectId, Revision, ValidatedText};

    // Root arithmetic only: deliberately small synthetic owner records. Real
    // policy/replay behavior is exercised by the existing durable review family.
    let legacy = |state: &WorkPackageSpecStateV1| {
        let (records, latest, approved, by_plan, chains) = state.canonical_rows();
        digest(json!({
            "algorithm": "keelume-work_package-spec-state-root-v1",
            "project_id": state.project_id,
            "records_by_work_package": records,
            "latest_revision_by_work_package": latest,
            "latest_approved_by_work_package": approved,
            "latest_approved_by_work_package_and_plan": by_plan,
            "review_chains_by_candidate": chains,
        }))
        .unwrap()
    };
    let project = ProjectId::new("ROOT-TEST").unwrap();
    let mut observed = state::empty_state(project).unwrap();
    assert_eq!(state_root(&observed).unwrap(), legacy(&observed));
    let root = |value: &str| sha256(value.as_bytes());
    let actor = ActorRef {
        session_id: ActorId::new("root-reviewer").unwrap(),
        agent_id: None,
    };
    for work_package_name in ["T-2", "T-10"] {
        let work_package = WorkPackageId::new(work_package_name).unwrap();
        let mut records = Vec::new();
        for revision in 1..=12 {
            let reference = WorkPackageSpecRef {
                work_package_id: work_package.clone(),
                revision: Revision::new(revision).unwrap(),
            };
            let digest = root(&format!("{work_package_name}/{revision}"));
            let plan_ref = PlanRef {
                plan_id: PlanId::new("PLAN").unwrap(),
                revision: Revision::new(if revision < 10 { 2 } else { 10 }).unwrap(),
            };
            records.push(WorkPackageSpecRevisionRecordV1 {
                participant_basis: None,
                plan_ref: plan_ref.clone(),
                work_package_spec_ref: reference.clone(),
                state: DeclarationState::Approved,
                artifact_ref: ArtifactRef {
                    protocol: keelume_model::NG_PROTOCOL.to_owned(),
                    generation_id: keelume_model::GenerationId::new(format!(
                        "sha256:{}",
                        "1".repeat(64)
                    ))
                    .unwrap(),
                    path: format!(".keelume/work_packages/{work_package_name}/{revision}.md"),
                    raw_digest: digest.clone(),
                    content_digest: digest.clone(),
                    semantic_digest: digest.clone(),
                },
                semantic_digest: digest.clone(),
                risk: WorkPackageSpecRiskDeclarationV1 {
                    flags: Vec::new(),
                    rationale: ValidatedText::new("Root arithmetic fixture").unwrap(),
                },
                risk_root: digest.clone(),
                milestone_bindings: Vec::new(),
                binding_roots: Vec::new(),
                preparer: Some(actor.clone()),
                correction_authorization_root: None,
                approval_authorization_root: Some(digest.clone()),
                event_workspace_binding_digest: digest.clone(),
                previous: (revision > 1).then(|| WorkPackageSpecRef {
                    work_package_id: work_package.clone(),
                    revision: Revision::new(revision - 1).unwrap(),
                }),
                revision_edge: WorkPackageSpecRevisionEdgeV1::ApproveFrozen,
                human_confirmation_root: None,
                record_root: digest,
            });
            observed
                .latest_revision_by_work_package
                .insert(work_package.clone(), reference.clone());
            observed
                .latest_approved_by_work_package
                .insert(work_package.clone(), reference.clone());
            observed
                .latest_approved_by_work_package_and_plan
                .retain(|row| row.work_package_id != work_package || row.plan_ref != plan_ref);
            observed
                .latest_approved_by_work_package_and_plan
                .push(WorkPackagePlanRevisionRowV1 {
                    work_package_id: work_package.clone(),
                    plan_ref,
                    work_package_spec_ref: reference,
                });
        }
        observed
            .records_by_work_package
            .insert(work_package, records);
    }
    observed
        .latest_approved_by_work_package_and_plan
        .sort_by_cached_key(state::json_bytes);
    // Same candidate/different packets plus different candidates, inserted in a
    // deliberately unrelated order. Result roots do not decide packet ordering.
    for (candidate, packet, result) in [("z", "b", "a"), ("a", "z", "b"), ("z", "a", "z")] {
        let candidate = root(candidate);
        let packet = root(packet);
        observed.review_chains_by_candidate.insert(
            (candidate.clone(), packet.clone()),
            WorkPackageSpecReviewResultV1 {
                review_source: None,
                review_identity: None,
                candidate_root: candidate,
                review_coverage_root: root("coverage"),
                packet_root: packet,
                slot: WorkPackageSpecReviewSlotV1::VerificationPrimary,
                reviewer: actor.clone(),
                sequence: 2,
                previous_result_root: Some(root("old finding")),
                correction_reason: Some(
                    ValidatedText::new("Corrected source observation").unwrap(),
                ),
                passed_obligations: Vec::new(),
                findings: Vec::new(),
                result_root: root(result),
                event_digest: Some(root("event")),
            },
        );
    }
    let expected = legacy(&observed);
    assert_eq!(state_root(&observed).unwrap(), expected);
    state::recompute_state_root(&mut observed).unwrap();
    assert_eq!(observed.state_root, expected);

    // None of the old obligations or current maps may silently disappear. A
    // correction must bind the new result tip, not the predecessor's root.
    for change in 0..7 {
        let mut changed = observed.clone();
        match change {
            0 => changed.project_id = ProjectId::new("OTHER").unwrap(),
            1 => {
                changed.records_by_work_package.values_mut().next().unwrap()[0].record_root =
                    root("changed oldest revision")
            }
            2 => {
                changed
                    .records_by_work_package
                    .values_mut()
                    .next()
                    .unwrap()
                    .swap(1, 10);
            }
            3 => {
                changed.latest_revision_by_work_package.pop_first();
            }
            4 => {
                changed.latest_approved_by_work_package.pop_first();
            }
            5 => {
                changed.latest_approved_by_work_package_and_plan.pop();
            }
            6 => {
                let tip = changed
                    .review_chains_by_candidate
                    .values_mut()
                    .next()
                    .unwrap();
                tip.result_root = tip.previous_result_root.clone().unwrap();
            }
            _ => unreachable!(),
        }
        assert_eq!(
            state_root(&changed).unwrap(),
            legacy(&changed),
            "change {change}"
        );
        assert_ne!(
            state_root(&changed).unwrap(),
            expected,
            "change {change} lost a root input"
        );
    }
}

#[allow(dead_code)]
fn _closed_rows_compile(
    _a: &[ComponentChangeRowV1],
    _b: &[ObligationChangeRowV1],
    _c: &[ObligationAssignmentRowV1],
    _d: &[WorkPackageSpecMilestoneBindingV1],
    _e: &[WorkPackageSpecReviewPacketV1],
) {
}
