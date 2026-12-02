//! Closed Issue wire. Duplicate keys are rejected before any typed decoding.
use super::issues::*;
use super::{
    DeclaredPlanConfirmationV1, PlanAdmissionObservationV1, PlanningCurrentCoordinateV2,
    PlanningError, PlanningStateRoot, codec,
};
use keelume_model::{
    AcceptanceId, AttemptId, AttemptState, DeclaredRef, FindingId, GenerationId, OperationEpoch,
    PlanRef, ProjectId, RequirementId, Revision, Sha256Digest, ValidatedText, WorkPackageId,
    WorkPackageSpecRef,
};
use serde_json::{Map, Value};
fn obj<'a>(v: &'a Value, keys: &[&str]) -> Result<&'a Map<String, Value>, PlanningError> {
    let o = v
        .as_object()
        .ok_or_else(|| invalid("Issue value must be an object"))?;
    if o.len() != keys.len() || keys.iter().any(|k| !o.contains_key(*k)) {
        return Err(invalid(format!(
            "Issue object requires exactly: {}",
            keys.join(", ")
        )));
    }
    Ok(o)
}
fn get<'a>(v: &'a Value, k: &str) -> Result<&'a Value, PlanningError> {
    v.get(k)
        .ok_or_else(|| invalid(format!("missing Issue field {k}")))
}
fn s(v: &Value) -> Result<&str, PlanningError> {
    v.as_str().ok_or_else(|| invalid("Issue string expected"))
}
fn n(v: &Value) -> Result<u64, PlanningError> {
    v.as_u64()
        .ok_or_else(|| invalid("Issue unsigned integer expected"))
}
fn a(v: &Value) -> Result<&[Value], PlanningError> {
    v.as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| invalid("Issue array expected"))
}
fn d(v: &Value) -> Result<Sha256Digest, PlanningError> {
    Sha256Digest::new(s(v)?).map_err(|e| invalid(e.to_string()))
}
fn actor(v: &Value) -> Result<DeclaredRef, PlanningError> {
    DeclaredRef::new(s(v)?).map_err(|e| invalid(e.to_string()))
}
fn text(v: &Value) -> Result<ValidatedText, PlanningError> {
    ValidatedText::new(s(v)?).map_err(|e| invalid(e.to_string()))
}
fn original(v: &Value) -> Result<String, PlanningError> {
    let v = s(v)?;
    if v.contains('\0') || v.trim().is_empty() {
        return Err(invalid("complete original text required"));
    }
    Ok(v.into())
}
fn plan(v: &Value) -> Result<PlanRef, PlanningError> {
    PlanRef::from_json_v1(&codec::declared_bytes(v)?).map_err(|e| invalid(e.to_string()))
}
fn work_package(v: &Value) -> Result<WorkPackageSpecRef, PlanningError> {
    WorkPackageSpecRef::from_json_v1(&codec::declared_bytes(v)?).map_err(|e| invalid(e.to_string()))
}
fn optional<T>(
    v: &Value,
    f: impl FnOnce(&Value) -> Result<T, PlanningError>,
) -> Result<Option<T>, PlanningError> {
    if v.is_null() {
        Ok(None)
    } else {
        f(v).map(Some)
    }
}
fn list<T>(
    v: &Value,
    f: impl Fn(&Value) -> Result<T, PlanningError>,
) -> Result<Vec<T>, PlanningError> {
    a(v)?.iter().map(f).collect()
}
fn unique<T: PartialEq>(items: &[T]) -> Result<(), PlanningError> {
    for (i, x) in items.iter().enumerate() {
        if items[..i].contains(x) {
            return Err(invalid("duplicate Issue array member"));
        }
    }
    Ok(())
}
fn protocol(v: &Value) -> Result<(), PlanningError> {
    if get(v, "protocol")? != keelume_model::NG_PROTOCOL || n(get(v, "schema_version")?)? != 1 {
        return Err(invalid("unsupported Issue protocol/schema"));
    }
    Ok(())
}
fn project(v: &Value) -> Result<ProjectId, PlanningError> {
    ProjectId::new(s(v)?).map_err(|e| invalid(e.to_string()))
}
fn generation(v: &Value) -> Result<GenerationId, PlanningError> {
    GenerationId::new(s(v)?).map_err(|e| invalid(e.to_string()))
}
fn epoch(v: &Value) -> Result<OperationEpoch, PlanningError> {
    OperationEpoch::new(n(v)?).map_err(|e| invalid(e.to_string()))
}
fn revision(v: &Value) -> Result<Revision, PlanningError> {
    Revision::new(n(v)?).map_err(|e| invalid(e.to_string()))
}
fn id(v: &Value) -> Result<IssueIdV1, PlanningError> {
    Ok(IssueIdV1(d(v)?))
}
fn requirement(v: &Value) -> Result<RequirementId, PlanningError> {
    RequirementId::new(s(v)?).map_err(|e| invalid(e.to_string()))
}
fn acceptance(v: &Value) -> Result<AcceptanceId, PlanningError> {
    AcceptanceId::new(s(v)?).map_err(|e| invalid(e.to_string()))
}
fn work_package_id(v: &Value) -> Result<WorkPackageId, PlanningError> {
    WorkPackageId::new(s(v)?).map_err(|e| invalid(e.to_string()))
}
fn attempt_id(v: &Value) -> Result<AttemptId, PlanningError> {
    AttemptId::new(s(v)?).map_err(|e| invalid(e.to_string()))
}
fn source(v: &Value) -> Result<IssueSourceV1, PlanningError> {
    let o = obj(
        v,
        &[
            "kind",
            "original_proposer",
            "registered_by",
            "relay",
            "source_reference",
        ],
    )?;
    let kind = match s(&o["kind"])? {
        "user" => IssueSourceKindV1::User,
        "implementer" => IssueSourceKindV1::Implementer,
        "reviewer" => IssueSourceKindV1::Reviewer,
        _ => return Err(invalid("unknown Issue source kind")),
    };
    let relay = list(&o["relay"], actor)?;
    unique(&relay)?;
    Ok(IssueSourceV1 {
        kind,
        original_proposer: actor(&o["original_proposer"])?,
        registered_by: actor(&o["registered_by"])?,
        relay,
        source_reference: text(&o["source_reference"])?,
    })
}
fn binding(v: &Value) -> Result<IssueImpactBindingV1, PlanningError> {
    Ok(match s(get(v, "kind")?)? {
        "goal" => {
            let o = obj(v, &["kind", "plan", "candidate_root", "source_id"])?;
            IssueImpactBindingV1::Goal {
                plan: plan(&o["plan"])?,
                candidate_root: d(&o["candidate_root"])?,
                source_id: d(&o["source_id"])?,
            }
        }
        "requirement" => {
            let o = obj(
                v,
                &[
                    "kind",
                    "plan",
                    "candidate_root",
                    "requirement_id",
                    "source_id",
                ],
            )?;
            IssueImpactBindingV1::Requirement {
                plan: plan(&o["plan"])?,
                candidate_root: d(&o["candidate_root"])?,
                requirement_id: requirement(&o["requirement_id"])?,
                source_id: d(&o["source_id"])?,
            }
        }
        "ac" => {
            let o = obj(
                v,
                &[
                    "kind",
                    "plan",
                    "work_package",
                    "candidate_root",
                    "acceptance_id",
                    "source_id",
                ],
            )?;
            IssueImpactBindingV1::Acceptance {
                plan: plan(&o["plan"])?,
                work_package: work_package(&o["work_package"])?,
                candidate_root: d(&o["candidate_root"])?,
                acceptance_id: acceptance(&o["acceptance_id"])?,
                source_id: d(&o["source_id"])?,
            }
        }
        _ => return Err(invalid("unknown Issue impact binding kind")),
    })
}
fn target(v: &Value) -> Result<IssueCommitmentTargetV1, PlanningError> {
    Ok(match s(get(v, "kind")?)? {
        "plan" => {
            let o = obj(v, &["kind", "reference", "candidate_root"])?;
            IssueCommitmentTargetV1::Plan {
                reference: plan(&o["reference"])?,
                candidate_root: d(&o["candidate_root"])?,
            }
        }
        "work_package_spec" => {
            let o = obj(v, &["kind", "plan", "reference", "candidate_root"])?;
            IssueCommitmentTargetV1::WorkPackageSpec {
                plan: plan(&o["plan"])?,
                reference: work_package(&o["reference"])?,
                candidate_root: d(&o["candidate_root"])?,
            }
        }
        "attempt" => {
            let o = obj(
                v,
                &["kind", "work_package", "attempt_id", "submission_root"],
            )?;
            IssueCommitmentTargetV1::Attempt {
                work_package: work_package(&o["work_package"])?,
                attempt_id: attempt_id(&o["attempt_id"])?,
                submission_root: d(&o["submission_root"])?,
            }
        }
        _ => return Err(invalid("unknown Issue commitment target kind")),
    })
}
fn link(v: &Value) -> Result<IssueCommitmentLinkV1, PlanningError> {
    let o = obj(v, &["binding", "target"])?;
    Ok(IssueCommitmentLinkV1 {
        binding: binding(&o["binding"])?,
        target: target(&o["target"])?,
    })
}
fn decision(v: &Value) -> Result<IssueDecisionV1, PlanningError> {
    match s(v)? {
        "pending" => Ok(IssueDecisionV1::Pending),
        "adopted" => Ok(IssueDecisionV1::Adopted),
        "deferred" => Ok(IssueDecisionV1::Deferred),
        "not_adopted" => Ok(IssueDecisionV1::NotAdopted),
        _ => Err(invalid("unknown general Issue decision")),
    }
}
fn fields(v: &Value) -> Result<IssueGeneralFieldsV1, PlanningError> {
    let o = obj(
        v,
        &[
            "content",
            "impact_bindings",
            "decision",
            "reason",
            "revisit_conditions",
            "links",
        ],
    )?;
    let f = IssueGeneralFieldsV1 {
        content: text(&o["content"])?,
        impact_bindings: list(&o["impact_bindings"], binding)?,
        decision: decision(&o["decision"])?,
        reason: optional(&o["reason"], text)?,
        revisit_conditions: list(&o["revisit_conditions"], text)?,
        links: list(&o["links"], link)?,
    };
    f.validate()?;
    Ok(f)
}
fn coordinate(v: &Value) -> Result<IssueReferenceCoordinateV1, PlanningError> {
    let o = obj(v, &["operation_epoch", "operation_id", "sequence"])?;
    let sequence = n(&o["sequence"])?;
    if sequence < 2 {
        return Err(invalid("Issue original coordinate must be non-genesis"));
    }
    Ok(IssueReferenceCoordinateV1 {
        operation_epoch: epoch(&o["operation_epoch"])?,
        operation_id: d(&o["operation_id"])?,
        sequence,
    })
}
fn reference(v: &Value) -> Result<IssueReferenceV1, PlanningError> {
    Ok(match s(get(v, "kind")?)? {
        "finding" => {
            let o = obj(
                v,
                &[
                    "kind",
                    "finding_id",
                    "original_root",
                    "version_root",
                    "coordinate",
                ],
            )?;
            IssueReferenceV1::Finding {
                finding_id: FindingId::new(s(&o["finding_id"])?)
                    .map_err(|e| invalid(e.to_string()))?,
                original_root: d(&o["original_root"])?,
                version_root: d(&o["version_root"])?,
                coordinate: coordinate(&o["coordinate"])?,
            }
        }
        "plan_review_finding" => {
            let o = obj(
                v,
                &[
                    "kind",
                    "candidate",
                    "candidate_root",
                    "result_coordinate",
                    "result_root",
                    "finding_root",
                ],
            )?;
            IssueReferenceV1::PlanReviewFinding {
                candidate: plan(&o["candidate"])?,
                candidate_root: d(&o["candidate_root"])?,
                result_coordinate: coordinate(&o["result_coordinate"])?,
                result_root: d(&o["result_root"])?,
                finding_root: d(&o["finding_root"])?,
            }
        }
        "work_package_review_finding" => {
            let o = obj(
                v,
                &[
                    "kind",
                    "candidate",
                    "candidate_root",
                    "result_coordinate",
                    "result_root",
                    "finding_root",
                ],
            )?;
            IssueReferenceV1::WorkPackageReviewFinding {
                candidate: work_package(&o["candidate"])?,
                candidate_root: d(&o["candidate_root"])?,
                result_coordinate: coordinate(&o["result_coordinate"])?,
                result_root: d(&o["result_root"])?,
                finding_root: d(&o["finding_root"])?,
            }
        }
        _ => return Err(invalid("unknown reference-only Issue original")),
    })
}
fn record(v: &Value) -> Result<IssueRecordV1, PlanningError> {
    Ok(match s(get(v, "kind")?)? {
        "general" => {
            let o = obj(
                v,
                &["kind", "source", "content", "impact_bindings", "links"],
            )?;
            let impact_bindings = list(&o["impact_bindings"], binding)?;
            unique(&impact_bindings)?;
            let links = list(&o["links"], link)?;
            unique(&links)?;
            IssueRecordV1::General {
                source: source(&o["source"])?,
                content: text(&o["content"])?,
                impact_bindings,
                links,
            }
        }
        "reference_only" => {
            let o = obj(v, &["kind", "source", "content", "references"])?;
            let references = list(&o["references"], reference)?;
            unique(&references)?;
            if references.is_empty() {
                return Err(invalid(
                    "reference-only registration requires at least one exact original",
                ));
            }
            IssueRecordV1::ReferenceOnly {
                source: source(&o["source"])?,
                content: text(&o["content"])?,
                references,
            }
        }
        _ => return Err(invalid("unknown Issue record variant")),
    })
}
fn change(v: &Value) -> Result<IssueChangeV1, PlanningError> {
    let o = obj(v, &["kind", "change"])?;
    Ok(match s(&o["kind"])? {
        "general" => {
            let c = obj(&o["change"], &["fields", "provenance_correction", "note"])?;
            IssueChangeV1::General {
                change: IssueGeneralChangeV1 {
                    fields: fields(&c["fields"])?,
                    provenance_correction: optional(&c["provenance_correction"], source)?,
                    note: optional(&c["note"], text)?,
                },
            }
        }
        "reference_only" => {
            let c = obj(
                &o["change"],
                &["content", "provenance_correction", "note", "add_references"],
            )?;
            let add_references = list(&c["add_references"], reference)?;
            unique(&add_references)?;
            IssueChangeV1::ReferenceOnly {
                change: IssueReferenceChangeV1 {
                    content: text(&c["content"])?,
                    provenance_correction: optional(&c["provenance_correction"], source)?,
                    note: optional(&c["note"], text)?,
                    add_references,
                },
            }
        }
        _ => return Err(invalid("unknown Issue change variant")),
    })
}
fn action(v: &Value) -> Result<IssueDecisionActionV1, PlanningError> {
    match s(v)? {
        "defer" => Ok(IssueDecisionActionV1::Defer),
        "not_adopt" => Ok(IssueDecisionActionV1::NotAdopt),
        "amend_protected" => Ok(IssueDecisionActionV1::AmendProtected),
        _ => Err(invalid("unknown Issue grant action")),
    }
}
fn grant(v: &Value) -> Result<IssueDecisionGrantV1, PlanningError> {
    let o = obj(
        v,
        &[
            "protocol",
            "schema_version",
            "grant_id",
            "issuer_reference",
            "delegate_reference",
            "project_id",
            "generation_id",
            "issue_id",
            "allowed_actions",
            "maximum_revision",
            "not_before_unix_ms",
            "expires_at_unix_ms",
            "permitted_couriers",
            "statement",
            "source_reference",
            "original_text",
        ],
    )?;
    protocol(v)?;
    let allowed_actions = list(&o["allowed_actions"], action)?;
    unique(&allowed_actions)?;
    if allowed_actions.is_empty() {
        return Err(invalid("empty Issue grant actions"));
    }
    let permitted_couriers = optional(&o["permitted_couriers"], |v| list(v, actor))?;
    if let Some(ref rows) = permitted_couriers {
        unique(rows)?;
    }
    let grant = IssueDecisionGrantV1 {
        protocol: keelume_model::NG_PROTOCOL.into(),
        schema_version: 1,
        grant_id: d(&o["grant_id"])?,
        issuer_reference: actor(&o["issuer_reference"])?,
        delegate_reference: actor(&o["delegate_reference"])?,
        project_id: project(&o["project_id"])?,
        generation_id: generation(&o["generation_id"])?,
        issue_id: id(&o["issue_id"])?,
        allowed_actions,
        maximum_revision: optional(&o["maximum_revision"], revision)?,
        not_before_unix_ms: optional(&o["not_before_unix_ms"], n)?,
        expires_at_unix_ms: optional(&o["expires_at_unix_ms"], n)?,
        permitted_couriers,
        statement: text(&o["statement"])?,
        source_reference: text(&o["source_reference"])?,
        original_text: original(&o["original_text"])?,
    };
    if grant
        .not_before_unix_ms
        .zip(grant.expires_at_unix_ms)
        .is_some_and(|(a, b)| a > b)
    {
        return Err(invalid("Issue grant time interval is reversed"));
    }
    Ok(grant)
}
fn grant_source(v: &Value) -> Result<IssueDecisionGrantSourceV1, PlanningError> {
    Ok(match s(get(v, "kind")?)? {
        "inline" => {
            let o = obj(v, &["kind", "grant"])?;
            IssueDecisionGrantSourceV1::Inline {
                grant: grant(&o["grant"])?,
            }
        }
        "recorded" => {
            let o = obj(
                v,
                &["kind", "operation_epoch", "operation_id", "grant_root"],
            )?;
            IssueDecisionGrantSourceV1::Recorded {
                operation_epoch: epoch(&o["operation_epoch"])?,
                operation_id: d(&o["operation_id"])?,
                grant_root: d(&o["grant_root"])?,
            }
        }
        _ => return Err(invalid("unknown Issue grant source")),
    })
}
fn authority(v: &Value) -> Result<DeclaredIssueDecisionV1, PlanningError> {
    Ok(match s(get(v, "authority")?)? {
        "human" => {
            let o = obj(v, &["authority", "transport", "original"])?;
            DeclaredIssueDecisionV1::Human {
                transport: codec::decision_transport(&o["transport"])?,
                original: codec::human_plan_decision(&o["original"])?,
            }
        }
        "delegated" => {
            let o = obj(
                v,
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
            DeclaredIssueDecisionV1::Delegated {
                transport: codec::decision_transport(&o["transport"])?,
                decision_id: d(&o["decision_id"])?,
                decision_maker_reference: actor(&o["decision_maker_reference"])?,
                subject_root: d(&o["subject_root"])?,
                statement: text(&o["statement"])?,
                source_reference: text(&o["source_reference"])?,
                original_text: original(&o["original_text"])?,
                grant: grant_source(&o["grant"])?,
            }
        }
        _ => return Err(invalid("unknown Issue decision authority")),
    })
}
fn revocation(v: &Value) -> Result<IssueGrantRevocationV1, PlanningError> {
    let o = obj(v, &["grant_root", "effective_at_unix_ms", "original"])?;
    Ok(IssueGrantRevocationV1 {
        grant_root: d(&o["grant_root"])?,
        effective_at_unix_ms: n(&o["effective_at_unix_ms"])?,
        original: codec::human_plan_decision(&o["original"])?,
    })
}
fn request_object(v: &Value) -> Result<&Map<String, Value>, PlanningError> {
    let mut keys = vec![
        "protocol",
        "schema_version",
        "project_id",
        "generation_id",
        "operation_epoch",
        "operation_id",
        "actor_reference",
        "confirmation",
        "expected_planning_root",
        "workspace_binding_digest",
        "route",
        "decision",
        "observed_revocations",
    ];
    match s(get(v, "route")?)? {
        "issue_record" => keys.push("record"),
        "issue_change" => keys.extend(["issue_id", "change"]),
        _ => return Err(invalid("unknown Issue route")),
    }
    obj(v, &keys)
}
pub(super) fn request(v: &Value) -> Result<IssueRequestV1, PlanningError> {
    let o = request_object(v)?;
    protocol(v)?;
    let confirmation = obj(&o["confirmation"], &["actor_reference", "statement"])?;
    let actor_reference = actor(&o["actor_reference"])?;
    let confirm_actor = actor(&confirmation["actor_reference"])?;
    if confirm_actor != actor_reference {
        return Err(invalid("Issue confirmation actor differs"));
    }
    let command = if o["route"] == "issue_record" {
        IssueCommandV1::IssueRecord {
            record: record(&o["record"])?,
        }
    } else {
        IssueCommandV1::IssueChange {
            issue_id: id(&o["issue_id"])?,
            change: change(&o["change"])?,
        }
    };
    let result = IssueRequestV1 {
        protocol: keelume_model::NG_PROTOCOL.into(),
        schema_version: 1,
        project_id: project(&o["project_id"])?,
        generation_id: generation(&o["generation_id"])?,
        operation_epoch: epoch(&o["operation_epoch"])?,
        operation_id: d(&o["operation_id"])?,
        actor_reference,
        confirmation: DeclaredPlanConfirmationV1 {
            actor_reference: confirm_actor,
            statement: text(&confirmation["statement"])?,
        },
        expected_planning_root: PlanningStateRoot(d(&o["expected_planning_root"])?),
        workspace_binding_digest: d(&o["workspace_binding_digest"])?,
        command,
        decision: optional(&o["decision"], authority)?,
        observed_revocations: list(&o["observed_revocations"], revocation)?,
    };
    if !matches!(
        &result.command,
        IssueCommandV1::IssueChange {
            change: IssueChangeV1::General { .. },
            ..
        }
    ) && result.decision.is_some()
    {
        return Err(invalid(
            "Issue intake/reference-only cannot carry a general decision",
        ));
    }
    unique(&result.observed_revocations)?;
    Ok(result)
}
impl IssueRequestV1 {
    pub fn from_json(bytes: &[u8]) -> Result<Self, PlanningError> {
        let v = keelume_model::canonical::parse_json_strict(bytes)
            .map_err(|e| invalid(e.to_string()))?;
        request(&v)
    }
}
fn preparation_human_original(v: &Value) -> Result<(), PlanningError> {
    let o = obj(
        v,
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
    d(&o["decision_id"])?;
    actor(&o["actor_reference"])?;
    optional(&o["subject_root"], d)?;
    text(&o["statement"])?;
    text(&o["source_reference"])?;
    original(&o["original_text"])?;
    if let Some(couriers) = optional(&o["permitted_couriers"], |v| list(v, actor))? {
        unique(&couriers)?;
    }
    Ok(())
}
impl IssueDecisionPreparationRequestV1 {
    pub fn from_json(bytes: &[u8]) -> Result<Self, PlanningError> {
        let value = keelume_model::canonical::parse_json_strict(bytes)
            .map_err(|e| invalid(e.to_string()))?;
        let o = request_object(&value)?;
        protocol(&value)?;
        if o["route"] != "issue_change" {
            return Err(invalid(
                "Issue decision preparation requires a general change request",
            ));
        }
        let has_proposed_subject = ["/decision/original/subject_root", "/decision/subject_root"]
            .iter()
            .any(|path| value.pointer(path).is_some_and(Value::is_null))
            || a(&o["observed_revocations"])?.iter().any(|row| {
                row.pointer("/original/subject_root")
                    .is_some_and(Value::is_null)
            });
        if !has_proposed_subject {
            let request = request(&value)?;
            let IssueCommandV1::IssueChange { issue_id, change } = &request.command else {
                return Err(invalid(
                    "Issue decision preparation requires a change request",
                ));
            };
            let (decision_subject_path, grant_source) = match &request.decision {
                Some(DeclaredIssueDecisionV1::Human { .. }) => {
                    (Some("/decision/original/subject_root"), None)
                }
                Some(DeclaredIssueDecisionV1::Delegated { grant, .. }) => {
                    (Some("/decision/subject_root"), Some(grant.clone()))
                }
                None => (None, None),
            };
            return Ok(Self {
                original: value,
                project_id: request.project_id.clone(),
                operation_key: request.operation_key(),
                issue_id: issue_id.clone(),
                change: change.clone(),
                decision_subject_path,
                grant_source,
                revocations: request
                    .observed_revocations
                    .iter()
                    .map(|row| (row.grant_root.clone(), row.effective_at_unix_ms))
                    .collect(),
                complete_request: Some(request),
            });
        }
        let project_id = project(&o["project_id"])?;
        let operation_key = keelume_model::event::OperationKey {
            generation_id: generation(&o["generation_id"])?,
            operation_epoch: epoch(&o["operation_epoch"])?,
            operation_id: d(&o["operation_id"])?,
        };
        let confirmation = obj(&o["confirmation"], &["actor_reference", "statement"])?;
        if actor(&o["actor_reference"])? != actor(&confirmation["actor_reference"])? {
            return Err(invalid("Issue confirmation actor differs"));
        }
        text(&confirmation["statement"])?;
        d(&o["expected_planning_root"])?;
        d(&o["workspace_binding_digest"])?;
        let issue_id = id(&o["issue_id"])?;
        let IssueChangeV1::General { change } = change(&o["change"])? else {
            return Err(invalid("reference-only Issue has no general decision"));
        };
        let mut decision_subject_path = None;
        let mut source = None;
        if !o["decision"].is_null() {
            let decision = &o["decision"];
            match s(get(decision, "authority")?)? {
                "human" => {
                    let decision = obj(decision, &["authority", "transport", "original"])?;
                    codec::decision_transport(&decision["transport"])?;
                    preparation_human_original(&decision["original"])?;
                    decision_subject_path = Some("/decision/original/subject_root");
                }
                "delegated" => {
                    let decision = obj(
                        decision,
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
                    codec::decision_transport(&decision["transport"])?;
                    d(&decision["decision_id"])?;
                    actor(&decision["decision_maker_reference"])?;
                    optional(&decision["subject_root"], d)?;
                    text(&decision["statement"])?;
                    text(&decision["source_reference"])?;
                    original(&decision["original_text"])?;
                    source = Some(grant_source(&decision["grant"])?);
                    decision_subject_path = Some("/decision/subject_root");
                }
                _ => return Err(invalid("unknown Issue decision authority")),
            }
        }
        let originals = a(&o["observed_revocations"])?;
        unique(originals)?;
        let mut revocations = Vec::with_capacity(originals.len());
        for value in originals {
            let row = obj(value, &["grant_root", "effective_at_unix_ms", "original"])?;
            preparation_human_original(&row["original"])?;
            revocations.push((d(&row["grant_root"])?, n(&row["effective_at_unix_ms"])?));
        }
        Ok(Self {
            original: value,
            project_id,
            operation_key,
            issue_id,
            change: IssueChangeV1::General { change },
            decision_subject_path,
            grant_source: source,
            revocations,
            complete_request: None,
        })
    }
}
impl IssueReadRequestV1 {
    pub fn from_json(bytes: &[u8]) -> Result<Self, PlanningError> {
        let v = keelume_model::canonical::parse_json_strict(bytes)
            .map_err(|e| invalid(e.to_string()))?;
        let o = obj(
            &v,
            &[
                "protocol",
                "schema_version",
                "kind",
                "project_id",
                "generation_id",
                "expected_planning_root",
                "selection",
            ],
        )?;
        protocol(&v)?;
        if o["kind"] != "issue_read" {
            return Err(invalid("Issue read kind expected"));
        }
        let selection = match s(get(&o["selection"], "mode")?)? {
            "current" => {
                let c = obj(&o["selection"], &["mode", "issue_id"])?;
                IssueReadSelectionV1::Current {
                    issue_id: id(&c["issue_id"])?,
                }
            }
            "list" => {
                let c = obj(&o["selection"], &["mode", "limit", "after"])?;
                IssueReadSelectionV1::List {
                    limit: usize::try_from(n(&c["limit"])?).map_err(|e| invalid(e.to_string()))?,
                    after: optional(&c["after"], id)?,
                }
            }
            "history" => {
                let c = obj(
                    &o["selection"],
                    &["mode", "issue_id", "limit", "after_sequence"],
                )?;
                IssueReadSelectionV1::History {
                    issue_id: id(&c["issue_id"])?,
                    limit: usize::try_from(n(&c["limit"])?).map_err(|e| invalid(e.to_string()))?,
                    after_sequence: optional(&c["after_sequence"], n)?,
                }
            }
            _ => return Err(invalid("unknown Issue read selection")),
        };
        if matches!(
            selection,
            IssueReadSelectionV1::List { limit: 0, .. }
                | IssueReadSelectionV1::History { limit: 0, .. }
        ) {
            return Err(invalid("Issue read limit must be positive"));
        }
        Ok(Self {
            project_id: project(&o["project_id"])?,
            generation_id: generation(&o["generation_id"])?,
            expected_planning_root: optional(&o["expected_planning_root"], d)?,
            selection,
        })
    }
}

fn attempt_state(v: &Value) -> Result<AttemptState, PlanningError> {
    match s(v)? {
        "in_progress" => Ok(AttemptState::InProgress),
        "review_pending" => Ok(AttemptState::ReviewPending),
        "changes_requested" => Ok(AttemptState::ChangesRequested),
        "accepted" => Ok(AttemptState::Accepted),
        "aborted" => Ok(AttemptState::Aborted),
        _ => Err(invalid("unknown Attempt state in Issue facts")),
    }
}
fn origin(v: &Value) -> Result<IssueCommitmentOriginV1, PlanningError> {
    Ok(match s(get(v, "kind")?)? {
        "committed" => {
            obj(v, &["kind"])?;
            IssueCommitmentOriginV1::Committed
        }
        "prepared_plan_approval" | "plan_approval_preview" => {
            let o = obj(v, &["kind", "frozen", "candidate", "candidate_root"])?;
            let frozen = plan(&o["frozen"])?;
            let candidate = plan(&o["candidate"])?;
            let candidate_root = d(&o["candidate_root"])?;
            if o["kind"] == "prepared_plan_approval" {
                IssueCommitmentOriginV1::PreparedPlanApproval {
                    frozen,
                    candidate,
                    candidate_root,
                }
            } else {
                IssueCommitmentOriginV1::PlanApprovalPreview {
                    frozen,
                    candidate,
                    candidate_root,
                }
            }
        }
        "prepared_work_package_approval" => {
            let o = obj(
                v,
                &[
                    "kind",
                    "previous_work_package_root",
                    "frozen",
                    "candidate",
                    "candidate_root",
                ],
            )?;
            IssueCommitmentOriginV1::PreparedWorkPackageApproval {
                previous_work_package_root: d(&o["previous_work_package_root"])?,
                frozen: work_package(&o["frozen"])?,
                candidate: work_package(&o["candidate"])?,
                candidate_root: d(&o["candidate_root"])?,
            }
        }
        "work_package_approval_preview" => {
            let o = obj(
                v,
                &[
                    "kind",
                    "previous_work_package_root",
                    "frozen",
                    "candidate",
                    "candidate_root",
                ],
            )?;
            IssueCommitmentOriginV1::WorkPackageApprovalPreview {
                previous_work_package_root: d(&o["previous_work_package_root"])?,
                frozen: work_package(&o["frozen"])?,
                candidate: work_package(&o["candidate"])?,
                candidate_root: d(&o["candidate_root"])?,
            }
        }
        "current_attempt" => {
            let o = obj(
                v,
                &[
                    "kind",
                    "record_root",
                    "binding_root",
                    "state",
                    "candidate_root",
                ],
            )?;
            IssueCommitmentOriginV1::CurrentAttempt {
                record_root: d(&o["record_root"])?,
                binding_root: d(&o["binding_root"])?,
                state: attempt_state(&o["state"])?,
                candidate_root: d(&o["candidate_root"])?,
            }
        }
        _ => return Err(invalid("unknown Issue owner origin")),
    })
}
fn member(v: &Value) -> Result<IssueCommitmentMemberV1, PlanningError> {
    let o = obj(v, &["id", "kind"])?;
    let k = &o["kind"];
    let kind = match s(get(k, "kind")?)? {
        "goal" => {
            obj(k, &["kind"])?;
            IssueCommitmentMemberKindV1::Goal
        }
        "other" => {
            obj(k, &["kind"])?;
            IssueCommitmentMemberKindV1::Other
        }
        "requirement" => {
            let r = obj(k, &["kind", "requirement_id", "owner_work_package_id"])?;
            IssueCommitmentMemberKindV1::Requirement {
                requirement_id: requirement(&r["requirement_id"])?,
                owner_work_package_id: work_package_id(&r["owner_work_package_id"])?,
            }
        }
        "acceptance" => {
            let r = obj(k, &["kind", "acceptance_id", "requirement_ids"])?;
            let requirement_ids = list(&r["requirement_ids"], requirement)?;
            unique(&requirement_ids)?;
            IssueCommitmentMemberKindV1::Acceptance {
                acceptance_id: acceptance(&r["acceptance_id"])?,
                requirement_ids,
            }
        }
        _ => return Err(invalid("unknown Issue source member")),
    };
    Ok(IssueCommitmentMemberV1 {
        id: d(&o["id"])?,
        kind,
    })
}
fn members(v: &Value) -> Result<Vec<IssueCommitmentMemberV1>, PlanningError> {
    let rows = list(v, member)?;
    unique(&rows.iter().map(|r| &r.id).collect::<Vec<_>>())?;
    Ok(rows)
}
fn correspondence(v: &Value) -> Result<IssueCommitmentCorrespondenceV1, PlanningError> {
    let o = obj(
        v,
        &[
            "before_target",
            "after_target",
            "before",
            "after",
            "relation",
        ],
    )?;
    let before = list(&o["before"], d)?;
    let after = list(&o["after"], d)?;
    unique(&before)?;
    unique(&after)?;
    let relation = match s(&o["relation"])? {
        "equivalent" => IssueCommitmentRelationV1::Equivalent,
        "change" => IssueCommitmentRelationV1::Change,
        "remove" => IssueCommitmentRelationV1::Remove,
        "add" => IssueCommitmentRelationV1::Add,
        _ => return Err(invalid("unknown Issue correspondence relation")),
    };
    if match relation {
        IssueCommitmentRelationV1::Equivalent | IssueCommitmentRelationV1::Change => {
            before.is_empty() || after.is_empty()
        }
        IssueCommitmentRelationV1::Remove => before.is_empty() || !after.is_empty(),
        IssueCommitmentRelationV1::Add => !before.is_empty() || after.is_empty(),
    } {
        return Err(invalid(
            "Issue correspondence relation has invalid endpoint sets",
        ));
    }
    let before_target = optional(&o["before_target"], target)?;
    let after_target = target(&o["after_target"])?;
    if before_target.is_none() && !before.is_empty() {
        return Err(invalid("Issue correspondence omits an existing baseline"));
    }
    let same_owner = match (&before_target, &after_target) {
        (
            None,
            IssueCommitmentTargetV1::Plan { .. } | IssueCommitmentTargetV1::WorkPackageSpec { .. },
        ) => relation == IssueCommitmentRelationV1::Add,
        (
            Some(IssueCommitmentTargetV1::Plan {
                reference: before, ..
            }),
            IssueCommitmentTargetV1::Plan {
                reference: after, ..
            },
        ) => before.plan_id == after.plan_id,
        (
            Some(IssueCommitmentTargetV1::WorkPackageSpec {
                reference: before, ..
            }),
            IssueCommitmentTargetV1::WorkPackageSpec {
                reference: after, ..
            },
        ) => before.work_package_id == after.work_package_id,
        _ => false,
    };
    if !same_owner {
        return Err(invalid("Issue correspondence crosses an unrelated owner"));
    }
    Ok(IssueCommitmentCorrespondenceV1 {
        before_target,
        after_target,
        before,
        after,
        relation,
    })
}
fn source_endpoint(v: &Value) -> Result<IssueCommitmentSourceEndpointV1, PlanningError> {
    let o = obj(v, &["target", "sources"])?;
    Ok(IssueCommitmentSourceEndpointV1 {
        target: target(&o["target"])?,
        sources: members(&o["sources"])?,
    })
}
fn commitment_facts(v: &Value) -> Result<IssueCommitmentFactsV1, PlanningError> {
    let o = obj(
        v,
        &[
            "project_id",
            "generation_id",
            "planning_root",
            "owner_root",
            "target",
            "origin",
            "plan",
            "plan_ancestry",
            "work_package_ancestry",
            "sources",
            "source_endpoints",
            "correspondence",
        ],
    )?;
    let plan_ancestry = list(&o["plan_ancestry"], plan)?;
    let work_package_ancestry = list(&o["work_package_ancestry"], work_package)?;
    unique(&plan_ancestry)?;
    unique(&work_package_ancestry)?;
    let source_endpoints = list(&o["source_endpoints"], source_endpoint)?;
    unique(
        &source_endpoints
            .iter()
            .map(|e| &e.target)
            .collect::<Vec<_>>(),
    )?;
    Ok(IssueCommitmentFactsV1 {
        project_id: project(&o["project_id"])?,
        generation_id: generation(&o["generation_id"])?,
        planning_root: d(&o["planning_root"])?,
        owner_root: d(&o["owner_root"])?,
        target: target(&o["target"])?,
        origin: origin(&o["origin"])?,
        plan: plan(&o["plan"])?,
        plan_ancestry,
        work_package_ancestry,
        sources: members(&o["sources"])?,
        source_endpoints,
        correspondence: list(&o["correspondence"], correspondence)?,
    })
}
fn reference_facts(v: &Value) -> Result<IssueReferenceFactsV1, PlanningError> {
    let o = obj(
        v,
        &[
            "project_id",
            "generation_id",
            "planning_root",
            "owner_root",
            "reference",
            "current_status",
        ],
    )?;
    if !o["current_status"].is_null() {
        return Err(invalid(
            "retained Issue history cannot duplicate the reference owner's current status",
        ));
    }
    Ok(IssueReferenceFactsV1 {
        project_id: project(&o["project_id"])?,
        generation_id: generation(&o["generation_id"])?,
        planning_root: d(&o["planning_root"])?,
        owner_root: d(&o["owner_root"])?,
        reference: reference(&o["reference"])?,
        current_status: None,
    })
}
fn mutation_facts(v: &Value) -> Result<IssueMutationFactsV1, PlanningError> {
    let o = obj(v, &["commitments", "references"])?;
    Ok(IssueMutationFactsV1 {
        commitments: list(&o["commitments"], commitment_facts)?,
        references: list(&o["references"], reference_facts)?,
    })
}
fn observation(v: &Value) -> Result<PlanAdmissionObservationV1, PlanningError> {
    let o = obj(
        v,
        &[
            "observed_at_unix_ms",
            "prefix_sequence",
            "prefix_event_digest",
        ],
    )?;
    Ok(PlanAdmissionObservationV1::new(
        n(&o["observed_at_unix_ms"])?,
        n(&o["prefix_sequence"])?,
        d(&o["prefix_event_digest"])?,
    ))
}
pub(super) fn occurrence(v: &Value) -> Result<IssueOccurrenceV1, PlanningError> {
    let o = obj(
        v,
        &[
            "coordinate",
            "request",
            "observation",
            "facts",
            "resolved_grant",
            "before_issue_root",
            "after_issue_root",
        ],
    )?;
    let c = coordinate(&o["coordinate"])?;
    Ok(IssueOccurrenceV1 {
        coordinate: PlanningCurrentCoordinateV2::issue_coordinate(
            c.operation_epoch,
            c.operation_id,
            c.sequence,
        ),
        request: request(&o["request"])?,
        observation: observation(&o["observation"])?,
        facts: mutation_facts(&o["facts"])?,
        resolved_grant: optional(&o["resolved_grant"], grant)?,
        before_issue_root: optional(&o["before_issue_root"], d)?,
        after_issue_root: d(&o["after_issue_root"])?,
    })
}
pub(super) fn history(v: &Value) -> Result<Vec<IssueOccurrenceV1>, PlanningError> {
    list(v, occurrence)
}
pub(super) fn gate_target(v: &Value) -> Result<IssueGateTargetV1, PlanningError> {
    Ok(match s(get(v, "kind")?)? {
        "plan_approve" => {
            let o = obj(v, &["kind", "plan"])?;
            IssueGateTargetV1::PlanApprove {
                plan: plan(&o["plan"])?,
            }
        }
        "work_package_approve" => {
            let o = obj(v, &["kind", "work_package", "plan"])?;
            IssueGateTargetV1::WorkPackageApprove {
                work_package: work_package(&o["work_package"])?,
                plan: plan(&o["plan"])?,
            }
        }
        "attempt_pass" => {
            let o = obj(v, &["kind", "work_package", "plan"])?;
            IssueGateTargetV1::AttemptPass {
                work_package: work_package(&o["work_package"])?,
                plan: plan(&o["plan"])?,
            }
        }
        "release" => {
            let o = obj(v, &["kind", "plan", "work_packages"])?;
            let work_packages = list(&o["work_packages"], work_package)?;
            unique(&work_packages)?;
            IssueGateTargetV1::Release {
                plan: plan(&o["plan"])?,
                work_packages,
            }
        }
        _ => return Err(invalid("unknown Issue gate target")),
    })
}
fn demand(v: &Value) -> Result<IssueReadDemandV1, PlanningError> {
    let o = obj(v, &["commitments", "references"])?;
    let commitments = list(&o["commitments"], target)?;
    let references = list(&o["references"], reference)?;
    unique(&commitments)?;
    unique(&references)?;
    Ok(IssueReadDemandV1 {
        commitments,
        references,
    })
}
fn blocker(v: &Value) -> Result<IssueGateBlockerV1, PlanningError> {
    let o = obj(v, &["issue_id", "binding", "reason"])?;
    Ok(IssueGateBlockerV1 {
        issue_id: id(&o["issue_id"])?,
        binding: binding(&o["binding"])?,
        reason: original(&o["reason"])?,
    })
}
pub(super) fn gate_outcome(v: &Value) -> Result<IssueGateOutcomeV1, PlanningError> {
    let o = obj(
        v,
        &[
            "protocol",
            "schema_version",
            "project_id",
            "generation_id",
            "planning_root",
            "target",
            "status",
            "blockers",
            "required",
            "reasons",
        ],
    )?;
    protocol(v)?;
    let status = match s(&o["status"])? {
        "clear" => IssueGateStatusV1::Clear,
        "blocked" => IssueGateStatusV1::Blocked,
        "not_evaluated" => IssueGateStatusV1::NotEvaluated,
        _ => return Err(invalid("unknown Issue gate status")),
    };
    let blockers = list(&o["blockers"], blocker)?;
    unique(&blockers)?;
    let required = demand(&o["required"])?;
    let reasons = list(&o["reasons"], original)?;
    let actual = if !required.commitments.is_empty()
        || !required.references.is_empty()
        || !reasons.is_empty()
    {
        IssueGateStatusV1::NotEvaluated
    } else if blockers.is_empty() {
        IssueGateStatusV1::Clear
    } else {
        IssueGateStatusV1::Blocked
    };
    if actual != status {
        return Err(invalid(
            "retained Issue gate summary contradicts its finite conclusions",
        ));
    }
    Ok(IssueGateOutcomeV1 {
        protocol: keelume_model::NG_PROTOCOL.into(),
        schema_version: 1,
        project_id: project(&o["project_id"])?,
        generation_id: generation(&o["generation_id"])?,
        planning_root: d(&o["planning_root"])?,
        target: gate_target(&o["target"])?,
        status,
        blockers,
        required,
        reasons,
    })
}
