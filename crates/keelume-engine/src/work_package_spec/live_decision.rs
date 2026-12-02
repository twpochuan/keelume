//! WorkPackage-specific cooperative approval declarations and grant admission.
use super::live::*;
use super::live_codec::{array, bytes, digest, number, object, reference, string, text};
use super::{WorkPackageSpecErrorCodeV1 as Code, WorkPackageSpecErrorV1 as Error};
use keelume_model::{DeclaredRef, OperationEpoch, Sha256Digest};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize)]
pub(super) struct WorkPackageDecisionAuthorityV2 {
    grants: BTreeMap<Sha256Digest, WorkPackageDecisionGrantV1>,
    occurrences: BTreeMap<OperationEpoch, BTreeMap<Sha256Digest, WorkPackageGrantOccurrenceV2>>,
    revocations: Vec<WorkPackageGrantRevocationV1>,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
struct WorkPackageGrantOccurrenceV2 {
    sequence: u64,
    grant_root: Sha256Digest,
}

impl WorkPackageDecisionAuthorityV2 {
    pub(super) fn with_committed_facts(
        &self,
        operation_epoch: OperationEpoch,
        operation_id: &Sha256Digest,
        sequence: u64,
        resolved_grant: Option<&WorkPackageDecisionGrantV1>,
        revocations: &[WorkPackageGrantRevocationV1],
    ) -> Result<Self, Error> {
        if sequence < 2 {
            return Err(invalid(
                "WorkPackage authority needs an actual non-genesis event coordinate",
            ));
        }
        let mut next = self.clone();
        if let Some(grant) = resolved_grant {
            let root = grant.root()?;
            if self
                .occurrences
                .get(&operation_epoch)
                .is_some_and(|rows| rows.contains_key(operation_id))
                || self
                    .grants
                    .values()
                    .any(|old| old.grant_id == grant.grant_id && old != grant)
            {
                return Err(invalid(
                    "WorkPackage authority operation or exact grant original already differs",
                ));
            }
            next.grants
                .entry(root.clone())
                .or_insert_with(|| grant.clone());
            next.occurrences.entry(operation_epoch).or_default().insert(
                operation_id.clone(),
                WorkPackageGrantOccurrenceV2 {
                    sequence,
                    grant_root: root,
                },
            );
        }
        for revocation in revocations {
            let original = next.grants.get(&revocation.grant_root).ok_or_else(|| {
                invalid("committed WorkPackage revocation lacks its actual grant original")
            })?;
            if revocation.original.actor_reference != original.issuer_reference
                || revocation.original.subject_root != revocation.subject_root()?
            {
                return Err(invalid(
                    "committed WorkPackage revocation issuer or subject differs",
                ));
            }
            if !next.revocations.contains(revocation) {
                next.revocations.push(revocation.clone());
            }
        }
        Ok(next)
    }

    pub(super) fn from_current_value(
        value: &Value,
        project: &keelume_model::ProjectId,
        base_sequence: u64,
    ) -> Result<Self, Error> {
        let row = object(value, &["grants", "occurrences", "revocations"])?;
        let originals = row["grants"]
            .as_object()
            .ok_or_else(|| invalid("WorkPackage grants must be an exact root-keyed object"))?;
        let mut grants = BTreeMap::new();
        let mut ids = BTreeSet::new();
        for (key, value) in originals {
            let root = Sha256Digest::new(key.clone())
                .map_err(|_| invalid("invalid WorkPackage grant root key"))?;
            let original = grant(value)?;
            if original.root()? != root
                || &original.project_id != project
                || !ids.insert(original.grant_id.clone())
            {
                return Err(invalid(
                    "WorkPackage grant root, Project or unique original differs",
                ));
            }
            grants.insert(root, original);
        }
        let epochs = row["occurrences"].as_object().ok_or_else(|| {
            invalid("WorkPackage grant occurrences must be keyed by epoch and operation ID")
        })?;
        let mut occurrences = BTreeMap::new();
        let mut sequences = BTreeSet::new();
        let mut used = BTreeSet::new();
        for (epoch_key, values) in epochs {
            let epoch_number = epoch_key
                .parse::<u64>()
                .map_err(|_| invalid("invalid WorkPackage grant operation epoch key"))?;
            let epoch =
                OperationEpoch::new(epoch_number).map_err(|error| invalid(&error.to_string()))?;
            if epoch.get().to_string() != *epoch_key {
                return Err(invalid(
                    "noncanonical WorkPackage grant operation epoch key",
                ));
            }
            let rows = values
                .as_object()
                .ok_or_else(|| invalid("WorkPackage grant epoch must contain an operation map"))?;
            if rows.is_empty() {
                return Err(invalid(
                    "WorkPackage grant epoch has no admitted occurrence",
                ));
            }
            let mut at_epoch = BTreeMap::new();
            for (key, value) in rows {
                let operation_id = Sha256Digest::new(key.clone())
                    .map_err(|_| invalid("invalid WorkPackage grant operation key"))?;
                let row = object(value, &["sequence", "grant_root"])?;
                let sequence = number(&row["sequence"])?;
                let grant_root = digest(&row["grant_root"])?;
                if sequence < 2
                    || sequence > base_sequence
                    || !sequences.insert(sequence)
                    || !grants.contains_key(&grant_root)
                {
                    return Err(invalid(
                        "WorkPackage grant occurrence is outside its cut, duplicate or lacks its exact original",
                    ));
                }
                used.insert(grant_root.clone());
                at_epoch.insert(
                    operation_id,
                    WorkPackageGrantOccurrenceV2 {
                        sequence,
                        grant_root,
                    },
                );
            }
            occurrences.insert(epoch, at_epoch);
        }
        if used.len() != grants.len() {
            return Err(invalid(
                "WorkPackage grant original has no admitted occurrence",
            ));
        }
        let revocations = revocations(&row["revocations"])?;
        let mut seen = Vec::new();
        for revoked in &revocations {
            let original = grants
                .get(&revoked.grant_root)
                .ok_or_else(|| invalid("WorkPackage revocation lacks its exact grant original"))?;
            if revoked.original.actor_reference != original.issuer_reference
                || revoked.original.subject_root != revoked.subject_root()?
                || seen.contains(revoked)
            {
                return Err(invalid(
                    "WorkPackage revocation issuer, subject or unique original differs",
                ));
            }
            seen.push(revoked.clone());
        }
        Ok(Self {
            grants,
            occurrences,
            revocations,
        })
    }
}

fn invalid(detail: &str) -> Error {
    Error::live(Code::ApprovalMismatch, detail)
}
fn original_text(value: &Value) -> Result<String, Error> {
    let raw = string(value)?;
    if raw.is_empty() {
        return Err(invalid("decision or grant original is empty"));
    }
    Ok(raw.to_owned())
}
fn optional_number(value: &Value) -> Result<Option<u64>, Error> {
    if value.is_null() {
        Ok(None)
    } else {
        number(value).map(Some)
    }
}
fn couriers(value: &Value) -> Result<Option<Vec<DeclaredRef>>, Error> {
    if value.is_null() {
        return Ok(None);
    }
    let rows = array(value)?
        .iter()
        .map(reference)
        .collect::<Result<Vec<_>, _>>()?;
    if rows.iter().collect::<BTreeSet<_>>().len() != rows.len() {
        return Err(invalid("duplicate permitted courier"));
    }
    Ok(Some(rows))
}
fn transport(value: &Value) -> Result<WorkPackageDecisionTransportV1, Error> {
    match string(value)? {
        "direct" => Ok(WorkPackageDecisionTransportV1::Direct),
        "relayed" => Ok(WorkPackageDecisionTransportV1::Relayed),
        _ => Err(invalid("unknown WorkPackage decision transport")),
    }
}
fn human(value: &Value) -> Result<WorkPackageHumanDecisionV1, Error> {
    let map = object(
        value,
        &[
            "decision_id",
            "actor_reference",
            "subject_root",
            "statement",
            "source_reference",
            "original_text",
            "permitted_couriers",
        ],
    )?;
    Ok(WorkPackageHumanDecisionV1 {
        decision_id: digest(&map["decision_id"])?,
        actor_reference: reference(&map["actor_reference"])?,
        subject_root: digest(&map["subject_root"])?,
        statement: text(&map["statement"])?,
        source_reference: text(&map["source_reference"])?,
        original_text: original_text(&map["original_text"])?,
        permitted_couriers: couriers(&map["permitted_couriers"])?,
    })
}
pub(super) fn grant(value: &Value) -> Result<WorkPackageDecisionGrantV1, Error> {
    let map = object(
        value,
        &[
            "grant_id",
            "issuer_reference",
            "delegate_reference",
            "project_id",
            "plan_ref",
            "work_package_id",
            "allowed_operations",
            "maximum_revision",
            "not_before_unix_ms",
            "expires_at_unix_ms",
            "permitted_couriers",
            "statement",
            "source_reference",
            "original_text",
        ],
    )?;
    let operations = array(&map["allowed_operations"])?
        .iter()
        .map(|value| match string(value)? {
            "work_package_approve" => Ok(WorkPackageDecisionPurposeV1::Approve),
            "work_package_frozen_plan_rebase" => Ok(WorkPackageDecisionPurposeV1::FrozenPlanRebase),
            _ => Err(invalid("unknown WorkPackage decision purpose")),
        })
        .collect::<Result<Vec<_>, Error>>()?;
    if operations.is_empty()
        || operations
            .iter()
            .enumerate()
            .any(|(i, op)| operations[..i].contains(op))
    {
        return Err(invalid(
            "WorkPackage grant needs unique explicit decision purposes",
        ));
    }
    let not_before_unix_ms = optional_number(&map["not_before_unix_ms"])?;
    let expires_at_unix_ms = optional_number(&map["expires_at_unix_ms"])?;
    if not_before_unix_ms
        .zip(expires_at_unix_ms)
        .is_some_and(|(start, end)| start >= end)
    {
        return Err(invalid("WorkPackage grant validity interval is empty"));
    }
    Ok(WorkPackageDecisionGrantV1 {
        grant_id: digest(&map["grant_id"])?,
        issuer_reference: reference(&map["issuer_reference"])?,
        delegate_reference: reference(&map["delegate_reference"])?,
        project_id: keelume_model::ProjectId::new(string(&map["project_id"])?)
            .map_err(|e| Error::live(Code::InvalidRequest, e.to_string()))?,
        plan_ref: keelume_model::PlanRef::from_json_v1(&bytes(&map["plan_ref"])?)
            .map_err(|e| Error::live(Code::InvalidRequest, e.to_string()))?,
        work_package_id: keelume_model::WorkPackageId::new(string(&map["work_package_id"])?)
            .map_err(|e| Error::live(Code::InvalidRequest, e.to_string()))?,
        allowed_operations: operations,
        maximum_revision: optional_number(&map["maximum_revision"])?
            .map(keelume_model::Revision::new)
            .transpose()
            .map_err(|e| Error::live(Code::InvalidRequest, e.to_string()))?,
        not_before_unix_ms,
        expires_at_unix_ms,
        permitted_couriers: couriers(&map["permitted_couriers"])?,
        statement: text(&map["statement"])?,
        source_reference: text(&map["source_reference"])?,
        original_text: original_text(&map["original_text"])?,
    })
}
pub(super) fn decision(value: &Value) -> Result<DeclaredWorkPackageDecisionV1, Error> {
    match value.get("authority").and_then(Value::as_str) {
        Some("human") => {
            let map = object(value, &["authority", "transport", "original"])?;
            Ok(DeclaredWorkPackageDecisionV1::Human {
                transport: transport(&map["transport"])?,
                original: human(&map["original"])?,
            })
        }
        Some("delegated") => {
            let map = object(
                value,
                &[
                    "authority",
                    "transport",
                    "decision_id",
                    "decision_maker_reference",
                    "subject_root",
                    "statement",
                    "source_reference",
                    "original_text",
                    "grant",
                ],
            )?;
            let source = &map["grant"];
            let grant = match source.get("kind").and_then(Value::as_str) {
                Some("inline") => {
                    let map = object(source, &["kind", "grant"])?;
                    WorkPackageDecisionGrantSourceV1::Inline {
                        grant: grant(&map["grant"])?,
                    }
                }
                Some("recorded") => {
                    let map = object(
                        source,
                        &["kind", "operation_epoch", "operation_id", "grant_root"],
                    )?;
                    WorkPackageDecisionGrantSourceV1::Recorded {
                        operation_epoch: super::live_codec::operation_epoch(
                            &map["operation_epoch"],
                        )?,
                        operation_id: digest(&map["operation_id"])?,
                        grant_root: digest(&map["grant_root"])?,
                    }
                }
                _ => {
                    return Err(invalid(
                        "WorkPackage grant needs an inline original or an exact recorded source",
                    ));
                }
            };
            Ok(DeclaredWorkPackageDecisionV1::Delegated {
                transport: transport(&map["transport"])?,
                decision_id: digest(&map["decision_id"])?,
                decision_maker_reference: reference(&map["decision_maker_reference"])?,
                subject_root: digest(&map["subject_root"])?,
                statement: text(&map["statement"])?,
                source_reference: text(&map["source_reference"])?,
                original_text: original_text(&map["original_text"])?,
                grant,
            })
        }
        _ => Err(invalid(
            "WorkPackage approval needs a declared human or applicable delegated decision",
        )),
    }
}
pub(super) fn current_approval(value: &Value) -> Result<WorkPackageApprovalDecisionV1, Error> {
    let row = object(
        value,
        &[
            "reviewed_frozen_ref",
            "decision_subject_root",
            "review_result_roots",
            "finding_batch_root",
            "resolved_grant",
        ],
    )?;
    let review_result_roots = array(&row["review_result_roots"])?
        .iter()
        .map(digest)
        .collect::<Result<Vec<_>, _>>()?;
    if review_result_roots.is_empty()
        || review_result_roots.iter().collect::<BTreeSet<_>>().len() != review_result_roots.len()
    {
        return Err(invalid(
            "current WorkPackage approval requires exact nonempty unique review result roots",
        ));
    }
    Ok(WorkPackageApprovalDecisionV1 {
        reviewed_frozen_ref: super::live_review_wire::work_package_ref(
            &row["reviewed_frozen_ref"],
        )?,
        decision_subject_root: digest(&row["decision_subject_root"])?,
        review_result_roots,
        finding_batch_root: digest(&row["finding_batch_root"])?,
        resolved_grant: if row["resolved_grant"].is_null() {
            None
        } else {
            Some(grant(&row["resolved_grant"])?)
        },
    })
}
pub(super) fn current_baseline_change(
    value: &Value,
) -> Result<WorkPackageBaselineChangeDecisionV1, Error> {
    let row = object(
        value,
        &["bindings", "decision_subject_root", "resolved_grant"],
    )?;
    Ok(WorkPackageBaselineChangeDecisionV1 {
        bindings: super::live_wire::baseline_bindings(&row["bindings"])?,
        decision_subject_root: digest(&row["decision_subject_root"])?,
        resolved_grant: if row["resolved_grant"].is_null() {
            None
        } else {
            Some(grant(&row["resolved_grant"])?)
        },
    })
}
pub(super) fn approval(value: &Value) -> Result<WorkPackageApprovalV1, Error> {
    let mut keys = vec![
        "reviewed_frozen_ref",
        "reviewed_candidate_root",
        "reviewed_participant_basis_root",
        "reviewed_coverage_root",
        "finding_batch_root",
        "decision",
        "observed_revocations",
    ];
    if value.get("evolution_basis").is_some() {
        keys.push("evolution_basis");
    }
    let map = object(value, &keys)?;
    let observed_revocations = revocations(&map["observed_revocations"])?;
    Ok(WorkPackageApprovalV1 {
        reviewed_frozen_ref: keelume_model::WorkPackageSpecRef::from_json_v1(&bytes(
            &map["reviewed_frozen_ref"],
        )?)
        .map_err(|e| Error::live(Code::InvalidRequest, e.to_string()))?,
        reviewed_candidate_root: digest(&map["reviewed_candidate_root"])?,
        reviewed_participant_basis_root: digest(&map["reviewed_participant_basis_root"])?,
        reviewed_coverage_root: digest(&map["reviewed_coverage_root"])?,
        finding_batch_root: digest(&map["finding_batch_root"])?,
        decision: decision(&map["decision"])?,
        observed_revocations,
        evolution_basis: map
            .get("evolution_basis")
            .map(approval_evolution)
            .transpose()?,
    })
}
pub(super) fn revocations(value: &Value) -> Result<Vec<WorkPackageGrantRevocationV1>, Error> {
    array(value)?
        .iter()
        .map(|value| {
            let map = object(value, &["grant_root", "effective_at_unix_ms", "original"])?;
            Ok(WorkPackageGrantRevocationV1 {
                grant_root: digest(&map["grant_root"])?,
                effective_at_unix_ms: number(&map["effective_at_unix_ms"])?,
                original: human(&map["original"])?,
            })
        })
        .collect::<Result<Vec<_>, Error>>()
}
impl WorkPackageDecisionGrantV1 {
    pub fn root(&self) -> Result<Sha256Digest, Error> {
        super::live_policy::digest(
            &json!({"algorithm":"keelume.work_package.decision-grant.v1", "grant":self}),
        )
    }
}
impl WorkPackageGrantRevocationV1 {
    pub fn subject_root(&self) -> Result<Sha256Digest, Error> {
        super::live_policy::digest(
            &json!({"algorithm":"keelume.work_package.grant-revocation.v1", "grant_root":self.grant_root, "effective_at_unix_ms":self.effective_at_unix_ms}),
        )
    }
}
impl WorkPackageCandidateRequestV1 {
    /// Read-only digest preparation. The returned digest neither validates the
    /// full request nor creates the declared human decision or approval.
    pub fn approval_subject_from_json(value: &Value) -> Result<Sha256Digest, Error> {
        let mut subject = value.clone();
        let map = subject
            .as_object_mut()
            .ok_or_else(|| invalid("WorkPackage approval request must be an object"))?;
        if map.get("route") != Some(&json!("work_package_approve")) {
            return Err(invalid("subject requires work_package_approve"));
        }
        let approval = map
            .get_mut("approval")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| invalid("WorkPackage approval bindings are absent"))?;
        approval
            .remove("decision")
            .ok_or_else(|| invalid("WorkPackage approval decision is absent"))?;
        super::live_policy::digest(
            &json!({"algorithm":"keelume.work_package.approval-subject.v1", "request":subject}),
        )
    }
    pub fn approval_subject_root(&self) -> Result<Sha256Digest, Error> {
        Self::approval_subject_from_json(&json!(self))
    }
}

fn validate_transport(
    transport: WorkPackageDecisionTransportV1,
    maker: &DeclaredRef,
    courier: &DeclaredRef,
    permitted: Option<&[DeclaredRef]>,
) -> Result<(), Error> {
    let valid = match transport {
        WorkPackageDecisionTransportV1::Direct => maker == courier,
        WorkPackageDecisionTransportV1::Relayed => {
            maker != courier && permitted.is_none_or(|list| list.contains(courier))
        }
    };
    if !valid {
        return Err(invalid(
            "WorkPackage decision transport or original courier restriction differs",
        ));
    }
    Ok(())
}
fn validate_human(
    original: &WorkPackageHumanDecisionV1,
    subject: &Sha256Digest,
    courier: &DeclaredRef,
) -> Result<(), Error> {
    if &original.subject_root != subject
        || (&original.actor_reference != courier
            && original
                .permitted_couriers
                .as_deref()
                .is_some_and(|list| !list.contains(courier)))
    {
        return Err(invalid(
            "declared human decision has the wrong subject or forbids this courier",
        ));
    }
    Ok(())
}

pub(super) fn resolve_decision_facts(
    authority: &WorkPackageDecisionAuthorityV2,
    request: &WorkPackageCandidateRequestV1,
    observation: &WorkPackageAdmissionObservationV1,
) -> Result<Option<WorkPackageDecisionGrantV1>, Error> {
    let (purpose, declaration, observed_revocations, subject) =
        match (&request.approval, &request.baseline_change) {
            (Some(approval), None) => (
                WorkPackageDecisionPurposeV1::Approve,
                &approval.decision,
                &approval.observed_revocations,
                request.approval_subject_root()?,
            ),
            (None, Some(change)) => (
                WorkPackageDecisionPurposeV1::FrozenPlanRebase,
                &change.decision,
                &change.observed_revocations,
                request.baseline_change_subject_root()?,
            ),
            _ => {
                return Err(invalid(
                    "exactly one WorkPackage decision purpose is required",
                ));
            }
        };
    let at = observation
        .observed_at_unix_ms
        .ok_or_else(|| invalid("WorkPackage decision needs App-observed admission time"))?;
    let mut known = authority.grants.values().cloned().collect::<Vec<_>>();
    let resolved = match declaration {
        DeclaredWorkPackageDecisionV1::Human {
            transport,
            original,
        } => {
            validate_human(original, &subject, &request.actor_reference)?;
            validate_transport(
                *transport,
                &original.actor_reference,
                &request.actor_reference,
                original.permitted_couriers.as_deref(),
            )?;
            None
        }
        DeclaredWorkPackageDecisionV1::Delegated {
            transport,
            decision_maker_reference,
            subject_root,
            grant,
            ..
        } => {
            if subject_root != &subject {
                return Err(invalid(
                    "delegated decision has the wrong exact WorkPackage subject",
                ));
            }
            let grant = match grant {
                WorkPackageDecisionGrantSourceV1::Inline { grant } => grant.clone(),
                WorkPackageDecisionGrantSourceV1::Recorded {
                    operation_epoch,
                    operation_id,
                    grant_root,
                } => {
                    let occurrence = authority
                        .occurrences
                        .get(operation_epoch)
                        .and_then(|rows| rows.get(operation_id))
                        .ok_or_else(|| {
                            invalid(
                                "recorded WorkPackage grant operation is absent from the completed prefix",
                            )
                        })?;
                    let saved = authority
                        .grants
                        .get(&occurrence.grant_root)
                        .ok_or_else(|| invalid("recorded WorkPackage grant original is absent"))?;
                    if &occurrence.grant_root != grant_root
                        || &saved.root()? != grant_root
                        || occurrence.sequence > observation.prefix_sequence
                    {
                        return Err(invalid("recorded WorkPackage grant root differs"));
                    }
                    saved.clone()
                }
            };
            if known
                .iter()
                .any(|old| old.grant_id == grant.grant_id && old != &grant)
            {
                return Err(invalid(
                    "WorkPackage grant ID already has a different complete original",
                ));
            }
            if grant.project_id != request.project_id
                || grant.plan_ref != request.plan_ref
                || grant.work_package_id != request.candidate.work_package_id
                || &grant.delegate_reference != decision_maker_reference
                || !grant.allowed_operations.contains(&purpose)
                || grant
                    .maximum_revision
                    .is_some_and(|limit| request.candidate.revision > limit)
                || grant.not_before_unix_ms.is_some_and(|start| at < start)
                || grant.expires_at_unix_ms.is_some_and(|end| at >= end)
            {
                return Err(invalid(
                    "WorkPackage grant is not applicable to this exact Project/Plan/WorkPackage/operation/revision/delegate/time",
                ));
            }
            validate_transport(
                *transport,
                decision_maker_reference,
                &request.actor_reference,
                grant.permitted_couriers.as_deref(),
            )?;
            if !known.contains(&grant) {
                known.push(grant.clone());
            }
            Some(grant)
        }
    };
    let mut seen = BTreeSet::new();
    for revocation in observed_revocations {
        if !seen.insert(revocation.grant_root.clone()) {
            return Err(invalid("duplicate observed WorkPackage grant revocation"));
        }
        let mut issuer = None;
        for grant in &known {
            if grant.root()? == revocation.grant_root {
                issuer = Some(&grant.issuer_reference);
                break;
            }
        }
        if issuer != Some(&revocation.original.actor_reference) {
            return Err(invalid(
                "WorkPackage grant revocation lacks the retained exact grant issuer",
            ));
        }
        validate_human(
            &revocation.original,
            &revocation.subject_root()?,
            &request.actor_reference,
        )?;
    }
    if let Some(grant) = &resolved {
        let root = grant.root()?;
        let revoked = observed_revocations
            .iter()
            .chain(authority.revocations.iter())
            .any(|revocation| {
                revocation.grant_root == root && revocation.effective_at_unix_ms <= at
            });
        if revoked {
            return Err(invalid(
                "WorkPackage grant has an observed effective revocation",
            ));
        }
    }
    Ok(resolved)
}

fn approval_evolution(value: &Value) -> Result<WorkPackageApprovalEvolutionV1, Error> {
    let map = object(
        value,
        &[
            "lineage_root",
            "commitment_delta_root",
            "satisfaction_root",
            "commitment_dispositions",
        ],
    )?;
    let commitment_dispositions = array(&map["commitment_dispositions"])?
        .iter()
        .map(|value| {
            let row = object(
                value,
                &[
                    "before_sources",
                    "after_sources",
                    "relation",
                    "reason",
                    "human_decision",
                ],
            )?;
            Ok(WorkPackageCommitmentDispositionV1 {
                before_sources: array(&row["before_sources"])?
                    .iter()
                    .map(digest)
                    .collect::<Result<Vec<_>, _>>()?,
                after_sources: array(&row["after_sources"])?
                    .iter()
                    .map(digest)
                    .collect::<Result<Vec<_>, _>>()?,
                relation: match string(&row["relation"])? {
                    "equivalent" => WorkPackageCommitmentRelationV1::Equivalent,
                    "change" => WorkPackageCommitmentRelationV1::Change,
                    "remove" => WorkPackageCommitmentRelationV1::Remove,
                    "add" => WorkPackageCommitmentRelationV1::Add,
                    _ => {
                        return Err(invalid(
                            "unknown WorkPackage commitment disposition relation",
                        ));
                    }
                },
                reason: text(&row["reason"])?,
                human_decision: if row["human_decision"].is_null() {
                    None
                } else {
                    Some(human(&row["human_decision"])?)
                },
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(WorkPackageApprovalEvolutionV1 {
        lineage_root: digest(&map["lineage_root"])?,
        commitment_delta_root: digest(&map["commitment_delta_root"])?,
        satisfaction_root: digest(&map["satisfaction_root"])?,
        commitment_dispositions,
    })
}
fn disposition_subject(value: &Value, index: usize) -> Result<Sha256Digest, Error> {
    let basis = value
        .pointer("/approval/evolution_basis")
        .ok_or_else(|| invalid("evolution approval basis is absent"))?;
    let row = basis
        .get("commitment_dispositions")
        .and_then(Value::as_array)
        .and_then(|rows| rows.get(index))
        .ok_or_else(|| invalid("commitment disposition index is absent"))?;
    super::live_policy::digest(
        &json!({"algorithm":"keelume.work_package.commitment-decision.v2",
        "generation_id":value["generation_id"],"project_id":value["project_id"],"operation_epoch":value["operation_epoch"],"operation_id":value["operation_id"],
        "reviewed_frozen_ref":value["approval"]["reviewed_frozen_ref"],
        "reviewed_candidate_root":value["approval"]["reviewed_candidate_root"],
        "lineage_root":basis["lineage_root"],"commitment_delta_root":basis["commitment_delta_root"],
        "satisfaction_root":basis["satisfaction_root"],
        "before_sources":row["before_sources"],"after_sources":row["after_sources"],"relation":row["relation"],"reason":row["reason"]}),
    )
}
fn fill_subject(value: Option<&mut Value>, root: &Sha256Digest) -> Result<(), Error> {
    let value = value.ok_or_else(|| invalid("explicit decision subject_root slot is absent"))?;
    if value.is_null() {
        *value = json!(root)
    } else if *value != json!(root) {
        return Err(invalid(
            "supplied decision subject_root differs from the complete proposed input",
        ));
    }
    Ok(())
}

impl WorkPackageCandidateRequestV1 {
    pub fn baseline_change_subject_from_json(value: &Value) -> Result<Sha256Digest, Error> {
        let mut subject = value.clone();
        let map = subject
            .as_object_mut()
            .ok_or_else(|| invalid("rebase request must be an object"))?;
        if map.get("route") != Some(&json!("work_package_revise_frozen")) {
            return Err(invalid(
                "baseline change requires work_package_revise_frozen",
            ));
        }
        let change = map
            .get_mut("baseline_change")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| invalid("baseline change bindings are absent"))?;
        change
            .remove("decision")
            .ok_or_else(|| invalid("baseline change decision is absent"))?;
        super::live_policy::digest(
            &json!({"algorithm":"keelume.work_package.frozen-plan-rebase-subject.v1","request":subject}),
        )
    }
    pub fn baseline_change_subject_root(&self) -> Result<Sha256Digest, Error> {
        Self::baseline_change_subject_from_json(&json!(self))
    }
    /// Only null subject slots are filled; no decision original is invented.
    pub fn prepare_baseline_change_subjects_json(value: &Value) -> Result<Self, Error> {
        let mut value = value.clone();
        if let Some(rows) = value
            .pointer_mut("/baseline_change/observed_revocations")
            .and_then(Value::as_array_mut)
        {
            for row in rows {
                let root = super::live_policy::digest(
                    &json!({"algorithm":"keelume.work_package.grant-revocation.v1",
                    "grant_root":row["grant_root"],"effective_at_unix_ms":row["effective_at_unix_ms"]}),
                )?;
                fill_subject(row.pointer_mut("/original/subject_root"), &root)?;
            }
        }
        let root = Self::baseline_change_subject_from_json(&value)?;
        let path = match value
            .pointer("/baseline_change/decision/authority")
            .and_then(Value::as_str)
        {
            Some("human") => "/baseline_change/decision/original/subject_root",
            Some("delegated") => "/baseline_change/decision/subject_root",
            _ => {
                return Err(invalid(
                    "complete actual baseline change decision is required",
                ));
            }
        };
        fill_subject(value.pointer_mut(path), &root)?;
        let request = Self::from_json(&bytes(&value)?)?;
        if request.baseline_change_subject_root()? != root {
            return Err(invalid(
                "proposal differs from its typed baseline change subject",
            ));
        }
        Ok(request)
    }
}
impl WorkPackageCandidateRequestV1 {
    /// Fills only explicit null subject roots in complete actual declarations.
    /// It does not invent a human original, commitment relation, or judgment.
    pub fn prepare_approval_subjects_json(value: &Value) -> Result<Self, Error> {
        let mut value = value.clone();
        if let Some(rows) = value
            .pointer_mut("/approval/observed_revocations")
            .and_then(Value::as_array_mut)
        {
            for row in rows {
                let root = super::live_policy::digest(
                    &json!({"algorithm":"keelume.work_package.grant-revocation.v1",
                    "grant_root":row["grant_root"],"effective_at_unix_ms":row["effective_at_unix_ms"]}),
                )?;
                fill_subject(row.pointer_mut("/original/subject_root"), &root)?;
            }
        }
        let count = value
            .pointer("/approval/evolution_basis/commitment_dispositions")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        for index in 0..count {
            let root = disposition_subject(&value, index)?;
            let row = &mut value["approval"]["evolution_basis"]["commitment_dispositions"][index];
            if !row.get("human_decision").is_some_and(Value::is_null) {
                fill_subject(row.pointer_mut("/human_decision/subject_root"), &root)?;
            }
        }
        let root = Self::approval_subject_from_json(&value)?;
        let path = match value
            .pointer("/approval/decision/authority")
            .and_then(Value::as_str)
        {
            Some("human") => "/approval/decision/original/subject_root",
            Some("delegated") => "/approval/decision/subject_root",
            _ => return Err(invalid("complete actual WorkPackage decision is required")),
        };
        fill_subject(value.pointer_mut(path), &root)?;
        let request = Self::from_json(&bytes(&value)?)?;
        if request.approval_subject_root()? != root {
            return Err(invalid("proposal differs from its typed decision subject"));
        }
        Ok(request)
    }
}
pub(super) fn validate_evolution_approval_facts(
    request: &WorkPackageCandidateRequestV1,
    evolution: Option<&WorkPackageEvolutionV1>,
    correspondence: Option<&WorkPackageEvolutionRequestV1>,
    satisfaction_root: &Sha256Digest,
) -> Result<(), Error> {
    use WorkPackageCommitmentRelationV1 as Relation;
    let approval = request
        .approval
        .as_ref()
        .ok_or_else(|| invalid("approval is absent"))?;
    let (Some(evolution), Some(basis)) = (evolution, &approval.evolution_basis) else {
        if evolution.is_some() != approval.evolution_basis.is_some() {
            return Err(invalid(
                "evolution approval must bind the actual reviewed evolution, and cannot invent one",
            ));
        }
        return Ok(());
    };
    if basis.lineage_root != evolution.lineage_root
        || basis.commitment_delta_root != evolution.commitment_delta.root
        || &basis.satisfaction_root != satisfaction_root
    {
        return Err(invalid(
            "approval evolution lineage, cumulative commitment delta or effective satisfaction is stale",
        ));
    }
    let delta = &evolution.commitment_delta;
    let mut before = BTreeSet::new();
    let mut after = BTreeSet::new();
    for (index, row) in basis.commitment_dispositions.iter().enumerate() {
        for id in &row.before_sources {
            if !before.insert(id.clone())
                || !delta
                    .before_sources
                    .iter()
                    .any(|source| &source.id == id && source.relevant)
            {
                return Err(invalid(
                    "unknown, irrelevant or multiply disposed before source",
                ));
            }
        }
        for id in &row.after_sources {
            if !after.insert(id.clone())
                || !delta
                    .after_sources
                    .iter()
                    .any(|source| &source.id == id && source.relevant)
            {
                return Err(invalid(
                    "unknown, irrelevant or multiply disposed after source",
                ));
            }
        }
        let valid = match row.relation {
            Relation::Equivalent | Relation::Change => {
                !row.before_sources.is_empty() && !row.after_sources.is_empty()
            }
            Relation::Remove => !row.before_sources.is_empty() && row.after_sources.is_empty(),
            Relation::Add => row.before_sources.is_empty() && !row.after_sources.is_empty(),
        };
        if !valid
            || !(row
                .before_sources
                .iter()
                .any(|id| delta.changed_before.contains(id))
                || row
                    .after_sources
                    .iter()
                    .any(|id| delta.changed_after.contains(id)))
        {
            return Err(invalid(
                "disposition shape is invalid or has no actual changed commitment",
            ));
        }
        if row.relation == Relation::Equivalent
            && !correspondence.is_some_and(|declared| {
                declared.baseline_approved.is_some()
                    && declared.equivalences.iter().any(|group| {
                        group.before_sources == row.before_sources
                            && group.after_sources == row.after_sources
                            && group.reason == row.reason
                    })
            })
        {
            return Err(invalid(
                "equivalence members and reason were not present in the exact reviewed Frozen candidate",
            ));
        }
        if let Some(original) = &row.human_decision {
            validate_human(
                original,
                &disposition_subject(&json!(request), index)?,
                &request.actor_reference,
            )?;
        } else if matches!(row.relation, Relation::Change | Relation::Remove)
            && !matches!(
                &approval.decision,
                DeclaredWorkPackageDecisionV1::Human { .. }
            )
        {
            return Err(invalid(
                "changed or removed Approved commitments require an actual applicable human original; work_package_approve delegation alone is insufficient",
            ));
        }
    }
    if !delta.changed_before.iter().all(|id| before.contains(id))
        || !delta.changed_after.iter().all(|id| after.contains(id))
    {
        return Err(invalid(
            "approval omits part of the cumulative Approved commitment delta",
        ));
    }
    Ok(())
}
