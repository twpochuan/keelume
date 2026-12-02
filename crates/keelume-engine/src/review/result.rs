use std::collections::{BTreeMap, BTreeSet};

use keelume_model::{FindingSeverity, Sha256Digest, canonicalize_json_value_v1};

use crate::CoverageObligationKeyV1;

pub(super) const PLAN_REVIEW_RECORDED_ACTION: &str = "keelume.plan.review.recorded.v1";
pub(super) const PLAN_REVIEW_CORRECTED_ACTION: &str = "keelume.plan.review.corrected.v1";

pub(super) fn declared_error(detail: impl Into<String>) -> super::ReviewErrorV1 {
    super::ReviewErrorV1 {
        code: super::ReviewErrorCodeV1::InvalidRequest,
        object: None,
        detail: detail.into(),
    }
}

pub(super) fn declared_object(
    value: &serde_json::Value,
) -> Result<&serde_json::Map<String, serde_json::Value>, super::ReviewErrorV1> {
    value
        .as_object()
        .ok_or_else(|| declared_error("expected object"))
}

pub(super) fn declared_required<'a>(
    object: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<&'a serde_json::Value, super::ReviewErrorV1> {
    object
        .get(key)
        .ok_or_else(|| declared_error(format!("missing required field {key}")))
}

pub(super) fn declared_keys(
    object: &serde_json::Map<String, serde_json::Value>,
    keys: &[&str],
) -> Result<(), super::ReviewErrorV1> {
    let actual = object.keys().map(String::as_str).collect::<BTreeSet<_>>();
    let expected = keys.iter().copied().collect::<BTreeSet<_>>();
    if actual != expected {
        return Err(declared_error(format!(
            "request keys differ: expected {expected:?}, actual {actual:?}"
        )));
    }
    Ok(())
}

pub(super) fn declared_string(value: &serde_json::Value) -> Result<&str, super::ReviewErrorV1> {
    value
        .as_str()
        .ok_or_else(|| declared_error("expected string"))
}

pub(super) fn declared_text(
    value: &serde_json::Value,
) -> Result<keelume_model::ValidatedText, super::ReviewErrorV1> {
    keelume_model::ValidatedText::new(declared_string(value)?)
        .map_err(|error| declared_error(error.to_string()))
}

pub(super) fn declared_optional_text(
    value: &serde_json::Value,
) -> Result<Option<keelume_model::ValidatedText>, super::ReviewErrorV1> {
    if value.is_null() {
        Ok(None)
    } else {
        declared_text(value).map(Some)
    }
}

pub(super) fn declared_digest(
    value: &serde_json::Value,
) -> Result<Sha256Digest, super::ReviewErrorV1> {
    Sha256Digest::new(declared_string(value)?).map_err(|error| declared_error(error.to_string()))
}

pub(super) fn declared_u64(value: &serde_json::Value) -> Result<u64, super::ReviewErrorV1> {
    value
        .as_u64()
        .ok_or_else(|| declared_error("expected u64 integer"))
}

pub(super) fn declared_array(
    value: &serde_json::Value,
) -> Result<&[serde_json::Value], super::ReviewErrorV1> {
    value
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| declared_error("expected array"))
}

pub(super) fn declared_plan_ref(
    value: &serde_json::Value,
) -> Result<keelume_model::PlanRef, super::ReviewErrorV1> {
    keelume_model::PlanRef::from_json_v1(
        &canonicalize_json_value_v1(value).map_err(|error| declared_error(error.to_string()))?,
    )
    .map_err(|error| declared_error(error.to_string()))
}

pub(super) fn declared_slot(
    value: &serde_json::Value,
) -> Result<super::ReviewSlotKeyV1, super::ReviewErrorV1> {
    use super::{ReviewLensV1 as Lens, ReviewSlotRoleV1 as Role};
    let value = declared_object(value)?;
    declared_keys(value, &["lens", "role"])?;
    let lens = match declared_string(declared_required(value, "lens")?)? {
        "coverage" => Lens::Coverage,
        "decomposition" => Lens::Decomposition,
        "verification" => Lens::Verification,
        "adversarial" => Lens::Adversarial,
        _ => return Err(declared_error("unknown review lens")),
    };
    let role = match declared_string(declared_required(value, "role")?)? {
        "primary" => Role::Primary,
        "secondary" => Role::Secondary,
        _ => return Err(declared_error("unknown review role")),
    };
    Ok(super::ReviewSlotKeyV1 { lens, role })
}

pub(super) fn declared_obligation(
    value: &serde_json::Value,
) -> Result<CoverageObligationKeyV1, super::ReviewErrorV1> {
    use CoverageObligationKeyV1 as Key;
    let object = declared_object(value)?;
    let kind = declared_string(declared_required(object, "kind")?)?;
    let work_package = |name| {
        keelume_model::WorkPackageId::new(declared_string(declared_required(object, name)?)?)
            .map_err(|error| declared_error(error.to_string()))
    };
    let result = match kind {
        "review_goal_contract" => {
            declared_keys(object, &["kind"])?;
            Key::ReviewGoalContract
        }
        "responsibility_required" | "milestone_verification_required" => {
            declared_keys(object, &["kind", "definition_id"])?;
            let definition_id = declared_digest(declared_required(object, "definition_id")?)?;
            if kind == "responsibility_required" {
                Key::ResponsibilityRequired { definition_id }
            } else {
                Key::MilestoneVerificationRequired { definition_id }
            }
        }
        "review_requirement" => {
            declared_keys(object, &["kind", "requirement_id"])?;
            Key::ReviewRequirement {
                requirement_id: keelume_model::RequirementId::new(declared_string(
                    declared_required(object, "requirement_id")?,
                )?)
                .map_err(|error| declared_error(error.to_string()))?,
            }
        }
        "review_milestone" => {
            declared_keys(object, &["kind", "milestone_id"])?;
            Key::ReviewMilestone {
                milestone_id: keelume_model::MilestoneId::new(declared_string(declared_required(
                    object,
                    "milestone_id",
                )?)?)
                .map_err(|error| declared_error(error.to_string()))?,
            }
        }
        "review_dependency" => {
            declared_keys(
                object,
                &[
                    "kind",
                    "upstream_work_package_id",
                    "downstream_work_package_id",
                ],
            )?;
            Key::ReviewDependency {
                upstream_work_package_id: work_package("upstream_work_package_id")?,
                downstream_work_package_id: work_package("downstream_work_package_id")?,
            }
        }
        "review_work_package_basis"
        | "review_frontier_work_package"
        | "integration_outcome_required"
        | "work_package_spec_required" => {
            declared_keys(object, &["kind", "work_package_id"])?;
            let work_package_id = work_package("work_package_id")?;
            match kind {
                "review_work_package_basis" => Key::ReviewWorkPackageBasis { work_package_id },
                "review_frontier_work_package" => {
                    Key::ReviewFrontierWorkPackage { work_package_id }
                }
                "integration_outcome_required" => {
                    Key::IntegrationOutcomeRequired { work_package_id }
                }
                _ => Key::WorkPackageSpecRequired { work_package_id },
            }
        }
        _ => return Err(declared_error("unknown coverage obligation kind")),
    };
    Ok(result)
}

fn declared_finding_binding(
    object: &serde_json::Map<String, serde_json::Value>,
) -> Result<super::PlanFindingBindingV1, super::ReviewErrorV1> {
    Ok(super::PlanFindingBindingV1 {
        finding_root: declared_digest(declared_required(object, "finding_root")?)?,
        obligation_key: declared_obligation(declared_required(object, "obligation_key")?)?,
        source_slot: declared_slot(declared_required(object, "source_slot")?)?,
        disposition_slot: declared_slot(declared_required(object, "disposition_slot")?)?,
    })
}

fn declared_supporting_use(
    value: &serde_json::Value,
) -> Result<super::PlanReviewSupportingUseV1, super::ReviewErrorV1> {
    let object = declared_object(value)?;
    declared_keys(
        object,
        &[
            "original_index",
            "candidate_ref",
            "candidate_root",
            "finding_root",
            "obligation_key",
            "source_slot",
            "disposition_slot",
            "applicability_reason",
        ],
    )?;
    Ok(super::PlanReviewSupportingUseV1 {
        original_index: declared_u64(declared_required(object, "original_index")?)?,
        candidate_ref: declared_plan_ref(declared_required(object, "candidate_ref")?)?,
        candidate_root: declared_digest(declared_required(object, "candidate_root")?)?,
        binding: declared_finding_binding(object)?,
        applicability_reason: declared_text(declared_required(object, "applicability_reason")?)?,
    })
}

pub(super) fn declared_disposition(
    value: &serde_json::Value,
) -> Result<super::PlanFindingDispositionV1, super::ReviewErrorV1> {
    use super::PlanFindingDispositionV1 as Disposition;
    let object = declared_object(value)?;
    let decision = declared_string(declared_required(object, "decision")?)?;
    let mut keys = vec![
        "decision",
        "finding_root",
        "obligation_key",
        "source_slot",
        "disposition_slot",
    ];
    match decision {
        "open" => {}
        "resolved" => keys.extend(["resolution_reason", "supporting_uses"]),
        "not_applicable" => keys.push("applicability_reason"),
        _ => return Err(declared_error("unknown finding disposition")),
    }
    declared_keys(object, &keys)?;
    let binding = declared_finding_binding(object)?;
    Ok(match decision {
        "open" => Disposition::Open { binding },
        "resolved" => {
            let supporting_uses = declared_array(declared_required(object, "supporting_uses")?)?
                .iter()
                .map(declared_supporting_use)
                .collect::<Result<Vec<_>, _>>()?;
            if supporting_uses.is_empty() {
                return Err(declared_error(
                    "resolved requires at least one supporting use",
                ));
            }
            Disposition::Resolved {
                binding,
                resolution_reason: declared_text(declared_required(object, "resolution_reason")?)?,
                supporting_uses,
            }
        }
        _ => Disposition::NotApplicable {
            binding,
            applicability_reason: declared_text(declared_required(
                object,
                "applicability_reason",
            )?)?,
        },
    })
}

fn declared_original(
    value: &serde_json::Value,
    raw: &[u8],
) -> Result<super::PlanReviewOriginalV1, super::ReviewErrorV1> {
    let object = declared_object(value)?;
    declared_keys(
        object,
        &[
            "source",
            "encoding",
            "byte_length",
            "content_digest",
            "content_hex",
        ],
    )?;
    let source = declared_object(declared_required(object, "source")?)?;
    declared_keys(
        source,
        &["kind", "label", "declared_location", "declared_version"],
    )?;
    if declared_string(declared_required(source, "kind")?)? != "submitted_original"
        || declared_string(declared_required(object, "encoding")?)? != "hex"
    {
        return Err(declared_error(
            "only submitted_original with hex encoding is supported",
        ));
    }
    let byte_length = declared_u64(declared_required(object, "byte_length")?)?;
    let length = usize::try_from(byte_length)
        .map_err(|_| declared_error("original length does not fit usize"))?;
    let hex_length = length
        .checked_mul(2)
        .ok_or_else(|| declared_error("original hex length overflow"))?;
    let content_hex = declared_string(declared_required(object, "content_hex")?)?;
    let content_digest = declared_digest(declared_required(object, "content_digest")?)?;
    if raw.len() != length || content_hex.len() != hex_length {
        return Err(declared_error("original raw/hex length mismatch"));
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (byte, encoded) in raw.iter().zip(content_hex.as_bytes().chunks_exact(2)) {
        if encoded != [HEX[usize::from(*byte >> 4)], HEX[usize::from(*byte & 15)]] {
            return Err(declared_error(
                "original hex must exactly encode the raw bytes in lowercase",
            ));
        }
    }
    if crate::compile::sha256(raw) != content_digest {
        return Err(declared_error("original raw content digest mismatch"));
    }
    let mut raw_bytes = Vec::new();
    raw_bytes
        .try_reserve_exact(length)
        .map_err(|_| declared_error("original byte allocation failed"))?;
    raw_bytes.extend_from_slice(raw);
    Ok(super::PlanReviewOriginalV1 {
        source: super::PlanReviewOriginalSourceV1 {
            kind: "submitted_original".into(),
            label: declared_text(declared_required(source, "label")?)?,
            declared_location: declared_optional_text(declared_required(
                source,
                "declared_location",
            )?)?,
            declared_version: declared_optional_text(declared_required(
                source,
                "declared_version",
            )?)?,
        },
        encoding: "hex".into(),
        byte_length,
        content_digest,
        content_hex: content_hex.into(),
        raw_bytes,
    })
}

/// One binding/usage rule for submitted-original and compact-context formats.
/// Text explaining applicability cannot create a second use of one source for
/// the same Finding; its complete text remains part of the request fingerprint.
pub(super) fn validate_support_uses(
    candidate_ref: &keelume_model::PlanRef,
    candidate_root: &Sha256Digest,
    dispositions: &[super::PlanFindingDispositionV1],
    support_count: usize,
) -> Result<(), super::ReviewErrorV1> {
    let mut used = BTreeSet::new();
    let mut seen = BTreeSet::new();
    for disposition in dispositions {
        if let super::PlanFindingDispositionV1::Resolved {
            binding,
            supporting_uses,
            ..
        } = disposition
        {
            for use_ in supporting_uses {
                let index = usize::try_from(use_.original_index)
                    .map_err(|_| declared_error("support index overflow"))?;
                if index >= support_count
                    || &use_.candidate_ref != candidate_ref
                    || &use_.candidate_root != candidate_root
                    || &use_.binding != binding
                {
                    return Err(declared_error(
                        "support use has wrong source/candidate/finding/obligation/slot binding",
                    ));
                }
                let key = canonicalize_json_value_v1(&serde_json::json!({
                    "source_index": use_.original_index, "binding": use_.binding,
                }))
                .map_err(|error| declared_error(error.to_string()))?;
                if !seen.insert(key) {
                    return Err(declared_error("duplicate supporting use"));
                }
                used.insert(index);
            }
        }
    }
    if used.len() != support_count {
        return Err(declared_error(
            "support source is not used by a resolved disposition",
        ));
    }
    Ok(())
}

pub(super) fn declared_event_payload(
    value: &serde_json::Value,
) -> Result<keelume_model::canonical::CanonicalPayload, super::ReviewErrorV1> {
    keelume_model::canonical::CanonicalPayload::new(
        canonicalize_json_value_v1(value).map_err(|error| declared_error(error.to_string()))?,
    )
    .map_err(|error| declared_error(error.to_string()))
}

impl super::PlanReviewRequestV1 {
    /// `raw_originals` is the App's checked, same-order hex decoding. Engine
    /// independently binds all bytes; callers cannot substitute locators.
    pub fn from_json(
        bytes: &[u8],
        raw_originals: &[Vec<u8>],
    ) -> Result<Self, super::ReviewErrorV1> {
        let value = keelume_model::canonical::parse_json_strict(bytes)
            .map_err(|error| declared_error(error.to_string()))?;
        let object = declared_object(&value)?;
        let route = match declared_string(declared_required(object, "route")?)? {
            "plan_review_record" => super::PlanReviewRouteV1::Record,
            "plan_review_correct" => super::PlanReviewRouteV1::Correct,
            _ => return Err(declared_error("unsupported Plan review route")),
        };
        let mut keys = vec![
            "protocol",
            "schema_version",
            "generation_id",
            "project_id",
            "operation_id",
            "route",
            "workspace_binding_digest",
            "candidate_ref",
            "candidate_root",
            "participant_basis_root",
            "review_coverage_root",
            "packet_root",
            "slot",
            "reviewer_reference",
            "expected_planning_root",
            "expected_review_state_root",
            "predecessor_batch_root",
            "verdict",
            "summary",
            "passed_obligations",
            "findings",
            "predecessor_dispositions",
            "supporting_originals",
            "courier_reference",
        ];
        if route == super::PlanReviewRouteV1::Correct {
            keys.extend(["previous_result_root", "correction_reason"]);
        }
        declared_keys(object, &keys)?;
        if declared_string(declared_required(object, "protocol")?)? != keelume_model::NG_PROTOCOL
            || declared_u64(declared_required(object, "schema_version")?)? != 1
        {
            return Err(declared_error(
                "Plan review requires keelume/1 schema_version 1",
            ));
        }
        let originals = declared_array(declared_required(object, "supporting_originals")?)?;
        if originals.len() != raw_originals.len() {
            return Err(declared_error(
                "raw original facts do not cover the complete original array",
            ));
        }
        let supporting_originals = originals
            .iter()
            .zip(raw_originals)
            .map(|(value, raw)| declared_original(value, raw))
            .collect::<Result<Vec<_>, _>>()?;
        let passed_obligations = declared_array(declared_required(object, "passed_obligations")?)?
            .iter()
            .map(|value| {
                let object = declared_object(value)?;
                declared_keys(object, &["obligation_key", "obligation_root"])?;
                Ok(super::PlanReviewPassedObligationV1 {
                    obligation_key: declared_obligation(declared_required(
                        object,
                        "obligation_key",
                    )?)?,
                    obligation_root: declared_digest(declared_required(
                        object,
                        "obligation_root",
                    )?)?,
                })
            })
            .collect::<Result<Vec<_>, super::ReviewErrorV1>>()?;
        let findings = declared_array(declared_required(object, "findings")?)?
            .iter()
            .map(|value| {
                let object = declared_object(value)?;
                declared_keys(
                    object,
                    &["obligation_key", "obligation_root", "severity", "summary"],
                )?;
                let severity = match declared_string(declared_required(object, "severity")?)? {
                    "minor" => keelume_model::FindingSeverity::Minor,
                    "major" => keelume_model::FindingSeverity::Major,
                    "blocking" => keelume_model::FindingSeverity::Blocking,
                    _ => return Err(declared_error("unknown finding severity")),
                };
                Ok(super::PlanReviewFindingDraftV1 {
                    obligation_key: declared_obligation(declared_required(
                        object,
                        "obligation_key",
                    )?)?,
                    obligation_root: declared_digest(declared_required(
                        object,
                        "obligation_root",
                    )?)?,
                    severity,
                    summary: declared_text(declared_required(object, "summary")?)?,
                })
            })
            .collect::<Result<Vec<_>, super::ReviewErrorV1>>()?;
        let predecessor_dispositions =
            declared_array(declared_required(object, "predecessor_dispositions")?)?
                .iter()
                .map(declared_disposition)
                .collect::<Result<Vec<_>, _>>()?;
        let verdict = match declared_string(declared_required(object, "verdict")?)? {
            "pass" => keelume_model::ReviewVerdict::Pass,
            "changes_requested" => keelume_model::ReviewVerdict::ChangesRequested,
            _ => return Err(declared_error("unknown review verdict")),
        };
        let (previous_result_root, correction_reason) =
            if route == super::PlanReviewRouteV1::Correct {
                (
                    Some(declared_digest(declared_required(
                        object,
                        "previous_result_root",
                    )?)?),
                    Some(declared_text(declared_required(
                        object,
                        "correction_reason",
                    )?)?),
                )
            } else {
                (None, None)
            };
        let request = Self {
            protocol: keelume_model::NG_PROTOCOL.into(),
            schema_version: 1,
            generation_id: keelume_model::GenerationId::new(declared_string(declared_required(
                object,
                "generation_id",
            )?)?)
            .map_err(|error| declared_error(error.to_string()))?,
            project_id: keelume_model::ProjectId::new(declared_string(declared_required(
                object,
                "project_id",
            )?)?)
            .map_err(|error| declared_error(error.to_string()))?,
            operation_id: declared_digest(declared_required(object, "operation_id")?)?,
            route,
            workspace_binding_digest: declared_digest(declared_required(
                object,
                "workspace_binding_digest",
            )?)?,
            candidate_ref: declared_plan_ref(declared_required(object, "candidate_ref")?)?,
            candidate_root: declared_digest(declared_required(object, "candidate_root")?)?,
            participant_basis_root: declared_digest(declared_required(
                object,
                "participant_basis_root",
            )?)?,
            review_coverage_root: declared_digest(declared_required(
                object,
                "review_coverage_root",
            )?)?,
            packet_root: declared_digest(declared_required(object, "packet_root")?)?,
            slot: declared_slot(declared_required(object, "slot")?)?,
            reviewer_reference: keelume_model::DeclaredRef::new(declared_string(
                declared_required(object, "reviewer_reference")?,
            )?)
            .map_err(|error| declared_error(error.to_string()))?,
            expected_planning_root: declared_digest(declared_required(
                object,
                "expected_planning_root",
            )?)?,
            expected_review_state_root: declared_digest(declared_required(
                object,
                "expected_review_state_root",
            )?)?,
            predecessor_batch_root: declared_digest(declared_required(
                object,
                "predecessor_batch_root",
            )?)?,
            verdict,
            summary: declared_text(declared_required(object, "summary")?)?,
            passed_obligations,
            findings,
            predecessor_dispositions,
            supporting_originals,
            courier_reference: keelume_model::DeclaredRef::new(declared_string(
                declared_required(object, "courier_reference")?,
            )?)
            .map_err(|error| declared_error(error.to_string()))?,
            previous_result_root,
            correction_reason,
        };
        request.validate_submitted_uses()?;
        Ok(request)
    }

    fn validate_submitted_uses(&self) -> Result<(), super::ReviewErrorV1> {
        validate_support_uses(
            &self.candidate_ref,
            &self.candidate_root,
            &self.predecessor_dispositions,
            self.supporting_originals.len(),
        )
    }

    pub fn canonical_request(
        &self,
    ) -> Result<keelume_model::canonical::CanonicalPayload, super::ReviewErrorV1> {
        declared_event_payload(&serde_json::json!(self))
    }

    pub fn semantic_projection(
        &self,
    ) -> Result<keelume_model::canonical::CanonicalPayload, super::ReviewErrorV1> {
        let mut value = serde_json::json!(self);
        value
            .as_object_mut()
            .expect("closed request object")
            .remove("courier_reference");
        declared_event_payload(&value)
    }

    pub fn request_digest(&self) -> Result<Sha256Digest, super::ReviewErrorV1> {
        Ok(crate::compile::sha256(
            self.semantic_projection()?.as_bytes(),
        ))
    }

    pub fn event_action(&self) -> keelume_model::ValidatedText {
        keelume_model::ValidatedText::new(match self.route {
            super::PlanReviewRouteV1::Record => PLAN_REVIEW_RECORDED_ACTION,
            super::PlanReviewRouteV1::Correct => PLAN_REVIEW_CORRECTED_ACTION,
        })
        .expect("fixed Review action")
    }

    /// Select and decode the full original request. The complete owner replay
    /// must still verify result, previous/resulting roots and actual origins.
    pub fn from_stored_event(
        event: &keelume_model::event::StoredEvent,
        raw_originals: &[Vec<u8>],
    ) -> Result<Self, super::ReviewErrorV1> {
        if event.schema_version != 1
            || event.protocol != keelume_model::NG_PROTOCOL
            || event.sequence < 2
            || event.previous_digest.is_none()
            || !event.artifacts.is_empty()
            || !matches!(
                event.action.as_str(),
                PLAN_REVIEW_RECORDED_ACTION | PLAN_REVIEW_CORRECTED_ACTION
            )
        {
            return Err(declared_error("unsupported Review event header"));
        }
        let value = keelume_model::canonical::parse_json_strict(event.payload.as_bytes())
            .map_err(|error| declared_error(error.to_string()))?;
        let object = declared_object(&value)?;
        declared_keys(
            object,
            &[
                "request_semantics",
                "request_digest",
                "previous_review_state_root",
                "result",
                "result_root",
                "resulting_review_state_root",
            ],
        )?;
        let mut request = declared_required(object, "request_semantics")?.clone();
        let semantics = request
            .as_object_mut()
            .ok_or_else(|| declared_error("request_semantics must be an object"))?;
        if semantics.contains_key("courier_reference") {
            return Err(declared_error(
                "saved semantic projection must exclude only courier_reference",
            ));
        }
        semantics.insert("courier_reference".into(), serde_json::json!(event.actor));
        let request = Self::from_json(
            &canonicalize_json_value_v1(&request)
                .map_err(|error| declared_error(error.to_string()))?,
            raw_originals,
        )?;
        if request.generation_id != event.generation_id
            || request.operation_id != event.operation_id
            || request.event_action() != event.action
            || event.subjects
                != [keelume_model::ObjectRef::PlanRevision {
                    plan_id: request.candidate_ref.plan_id.clone(),
                    revision: request.candidate_ref.revision,
                }]
            || declared_digest(declared_required(object, "request_digest")?)?
                != request.request_digest()?
            || declared_digest(declared_required(object, "previous_review_state_root")?)?
                != request.expected_review_state_root
        {
            return Err(declared_error(
                "Review event request/header bindings differ",
            ));
        }
        Ok(request)
    }
}

use super::{
    ReviewCoverageV1, ReviewErrorCodeV1, ReviewErrorV1, ReviewObjectKeyV1,
    ReviewPacketObligationV1, ReviewPacketResultDraftV1, ReviewPacketResultV1, ReviewPacketV1,
    ReviewPassedObligationV1, ReviewResultChainV1, StructuredReviewFindingV1,
    error::{canonical_min, local_error},
    gate::validate_matrix,
    roots,
};

/// Pure fold over the qualified new-generation source. Application supplies
/// Planning origins and Store-validated events in their original ledger order.
#[derive(Clone, Debug)]
pub struct PlanReviewReplayV1 {
    generation_id: keelume_model::GenerationId,
    project_id: keelume_model::ProjectId,
    candidates: BTreeMap<
        (keelume_model::PlanId, keelume_model::Revision),
        super::RecordedPlanReviewCoverageV1,
    >,
    results: Vec<super::StoredPlanReviewResultV1>,
    root: Sha256Digest,
    last_sequence: u64,
}

fn declared_state_error(code: ReviewErrorCodeV1, detail: impl Into<String>) -> ReviewErrorV1 {
    ReviewErrorV1 {
        code,
        object: None,
        detail: detail.into(),
    }
}

fn declared_candidate_key(
    reference: &keelume_model::PlanRef,
) -> (keelume_model::PlanId, keelume_model::Revision) {
    (reference.plan_id.clone(), reference.revision)
}

impl PlanReviewReplayV1 {
    pub fn new(
        project_id: keelume_model::ProjectId,
        generation_id: keelume_model::GenerationId,
    ) -> Result<Self, ReviewErrorV1> {
        let mut replay = Self {
            generation_id,
            project_id,
            candidates: BTreeMap::new(),
            results: Vec::new(),
            root: Sha256Digest::zero(),
            last_sequence: 0,
        };
        replay.root = replay.next_root(None, None)?;
        Ok(replay)
    }

    pub fn owns_action(action: &str) -> bool {
        matches!(
            action,
            PLAN_REVIEW_RECORDED_ACTION | PLAN_REVIEW_CORRECTED_ACTION
        )
    }
    pub fn root(&self) -> &Sha256Digest {
        &self.root
    }
    pub fn history(&self) -> &[super::StoredPlanReviewResultV1] {
        &self.results
    }
    pub fn coverage(
        &self,
        reference: &keelume_model::PlanRef,
    ) -> Result<&super::RecordedPlanReviewCoverageV1, ReviewErrorV1> {
        self.candidates
            .get(&declared_candidate_key(reference))
            .ok_or_else(|| {
                declared_state_error(
                    ReviewErrorCodeV1::CandidateOriginMismatch,
                    "Frozen candidate has not completed its owner fold",
                )
            })
    }

    /// Called immediately after each successful Planning Frozen event. Review
    /// derives its matrix from the real prefix; no additional ledger is written.
    pub fn observe_frozen(
        &mut self,
        origin: &crate::planning::draft::DeclaredPlanningReviewOriginV1,
    ) -> Result<(), ReviewErrorV1> {
        self.observe_frozen_with_context(origin, None, None)
    }

    pub fn observe_frozen_with_context(
        &mut self,
        origin: &crate::planning::draft::DeclaredPlanningReviewOriginV1,
        lineage: Option<&crate::planning::draft::CheckedApprovedPlanLineageV1>,
        correspondence: Option<&crate::planning::draft::CheckedPlanCommitmentCorrespondenceV1>,
    ) -> Result<(), ReviewErrorV1> {
        if origin.generation_id() != &self.generation_id
            || origin.project().id != self.project_id
            || !origin.is_current()
            || origin.source_event().sequence <= self.last_sequence
            || self
                .candidates
                .contains_key(&declared_candidate_key(&origin.record().reference))
        {
            return Err(declared_state_error(
                ReviewErrorCodeV1::CandidateOriginMismatch,
                "Frozen observation does not extend this Review prefix",
            ));
        }
        let request = origin
            .record()
            .declared
            .as_ref()
            .ok_or_else(|| declared_error("declared origin is required"))?
            .request();
        let previous = if request.route()
            == crate::planning::draft::PlanCandidateRouteV1::ReviseFrozen
        {
            if lineage.is_some() {
                return Err(declared_error(
                    "normal revision does not use Approved lineage",
                ));
            }
            Some(
                self.coverage(
                    request
                        .previous()
                        .ok_or_else(|| declared_error("revision predecessor is absent"))?,
                )?,
            )
        } else if let Some(lineage) = lineage {
            if !lineage.matches_origin(origin) {
                return Err(declared_state_error(
                    ReviewErrorCodeV1::CandidateOriginMismatch,
                    "Approved successor lineage differs from this Frozen origin",
                ));
            }
            Some(self.coverage(lineage.previous_frozen())?)
        } else {
            if self
                .candidates
                .keys()
                .any(|(id, _)| id == &origin.record().reference.plan_id)
            {
                return Err(declared_state_error(
                    ReviewErrorCodeV1::CandidateOriginMismatch,
                    "later Frozen requires its actual normal-revision or Approved-successor lineage",
                ));
            }
            None
        };
        let needs_correspondence = request.commitment_correspondence().is_some()
            || previous.is_some_and(|old| {
                old.origin
                    .record()
                    .declared
                    .as_ref()
                    .is_some_and(|row| row.request().commitment_correspondence().is_some())
            });
        if needs_correspondence != correspondence.is_some()
            || correspondence.is_some_and(|proof| {
                !proof.matches_origin(origin)
                    || proof.previous_frozen() != previous.map(|old| &old.origin.record().reference)
            })
        {
            return Err(declared_state_error(
                ReviewErrorCodeV1::CandidateOriginMismatch,
                "Frozen correspondence requires exact Planning-derived current and predecessor context",
            ));
        }
        let (mut satisfactions, open) = match previous {
            Some(previous) => (
                self.available_satisfactions(previous)?,
                self.open_findings(previous),
            ),
            None => (Vec::new(), Vec::new()),
        };
        if let Some(proof) = correspondence {
            satisfactions.retain(|carry| {
                !proof
                    .changed_review_obligations()
                    .contains(&carry.obligation_key)
            });
        }
        let matrix = super::compiler::compile_recorded(origin, previous, &satisfactions, &open)?;
        let root = self.next_root(Some(&matrix), None)?;
        self.candidates
            .insert(declared_candidate_key(&origin.record().reference), matrix);
        self.root = root;
        self.last_sequence = origin.source_event().sequence;
        Ok(())
    }

    fn next_root(
        &self,
        candidate: Option<&super::RecordedPlanReviewCoverageV1>,
        result: Option<&super::RecordedPlanReviewResultV1>,
    ) -> Result<Sha256Digest, ReviewErrorV1> {
        let mut candidates = self
            .candidates
            .iter()
            .map(|(key, matrix)| (key.clone(), matrix.review_coverage_root.clone()))
            .collect::<Vec<_>>();
        if let Some(matrix) = candidate {
            candidates.push((
                declared_candidate_key(&matrix.origin.record().reference),
                matrix.review_coverage_root.clone(),
            ));
        }
        candidates.sort_by(|left, right| left.0.cmp(&right.0));
        let mut results = self
            .results
            .iter()
            .map(|row| row.result.result_root.clone())
            .collect::<Vec<_>>();
        if let Some(result) = result {
            results.push(result.result_root.clone());
        }
        // Current event receipt/digest is deliberately absent: including it
        // would create a cycle through the resulting owner root.
        roots::declared_root(
            "keelume.plan.review-state.v1",
            serde_json::json!({
                "protocol":keelume_model::NG_PROTOCOL, "generation_id":self.generation_id,
                "project_id":self.project_id, "candidates":candidates, "results":results,
            }),
        )
    }

    fn latest(
        &self,
        reference: &keelume_model::PlanRef,
        packet_root: &Sha256Digest,
    ) -> Option<&super::StoredPlanReviewResultV1> {
        self.results.iter().rev().find(|row| {
            row.request.candidate_ref == *reference && row.request.packet_root == *packet_root
        })
    }

    fn require_origin(
        &self,
        origin: &crate::planning::draft::DeclaredPlanningReviewOriginV1,
    ) -> Result<&super::RecordedPlanReviewCoverageV1, ReviewErrorV1> {
        if origin.generation_id() != &self.generation_id || origin.project().id != self.project_id {
            return Err(declared_state_error(
                ReviewErrorCodeV1::GenerationMismatch,
                "origin generation/Project differs",
            ));
        }
        let matrix = self.coverage(&origin.record().reference)?;
        if matrix.origin.record() != origin.record()
            || matrix.origin.source_event() != origin.source_event()
        {
            return Err(declared_state_error(
                ReviewErrorCodeV1::CandidateOriginMismatch,
                "origin differs from the completed candidate",
            ));
        }
        Ok(matrix)
    }

    fn is_latest_candidate(&self, reference: &keelume_model::PlanRef) -> bool {
        !self
            .candidates
            .keys()
            .any(|(id, revision)| id == &reference.plan_id && revision > &reference.revision)
    }

    fn predecessor_for_packet(
        &self,
        matrix: &super::RecordedPlanReviewCoverageV1,
        packet: &ReviewPacketV1,
    ) -> Vec<super::PlanReviewOpenFindingV1> {
        self.latest(&matrix.origin.record().reference, &packet.packet_root)
            .map(|row| row.result.open_findings.clone())
            .unwrap_or_else(|| {
                matrix
                    .predecessor_findings
                    .iter()
                    .filter(|finding| finding.disposition_slot == packet.slot)
                    .cloned()
                    .collect()
            })
    }

    pub fn packet_facts(
        &self,
        origin: &crate::planning::draft::DeclaredPlanningReviewOriginV1,
        packet_root: &Sha256Digest,
    ) -> Result<super::PlanReviewPacketFactsV1, ReviewErrorV1> {
        let matrix = self.require_origin(origin)?;
        let packet = matrix
            .packets
            .iter()
            .find(|packet| &packet.packet_root == packet_root)
            .ok_or_else(|| {
                declared_state_error(
                    ReviewErrorCodeV1::ResultPacketMismatch,
                    "unknown candidate packet",
                )
            })?;
        let predecessor_findings = self.predecessor_for_packet(matrix, packet);
        let predecessor_batch_root = roots::declared_root(
            "keelume.plan.predecessor-batch.v1",
            serde_json::json!({
                "generation_id":self.generation_id, "candidate_ref":origin.record().reference,
                "candidate_root":origin.candidate_root(), "packet_root":packet.packet_root,
                "slot":packet.slot, "findings":predecessor_findings,
            }),
        )?;
        Ok(super::PlanReviewPacketFactsV1 {
            candidate: origin.clone(),
            review_coverage_root: matrix.review_coverage_root.clone(),
            packet: packet.clone(),
            predecessor_findings,
            predecessor_batch_root,
            continuations: matrix
                .continuations
                .iter()
                .filter(|item| item.binding.disposition_slot == packet.slot)
                .cloned()
                .collect(),
            current_result: self
                .latest(&origin.record().reference, packet_root)
                .cloned(),
        })
    }

    fn open_findings(
        &self,
        matrix: &super::RecordedPlanReviewCoverageV1,
    ) -> Vec<super::PlanReviewOpenFindingV1> {
        let mut open = matrix
            .packets
            .iter()
            .flat_map(|packet| self.predecessor_for_packet(matrix, packet))
            .collect::<Vec<_>>();
        open.sort_by(|a, b| a.finding.finding_root.cmp(&b.finding.finding_root));
        open
    }

    fn slot_satisfied(
        &self,
        matrix: &super::RecordedPlanReviewCoverageV1,
        slot: super::ReviewSlotKeyV1,
    ) -> bool {
        if matrix
            .packets
            .iter()
            .filter(|packet| packet.slot == slot)
            .any(|packet| {
                !self
                    .latest(&matrix.origin.record().reference, &packet.packet_root)
                    .is_some_and(|row| {
                        row.request.verdict == keelume_model::ReviewVerdict::Pass
                            && row.result.open_findings.is_empty()
                    })
            })
        {
            return false;
        }
        matrix
            .obligations
            .iter()
            .filter(|row| row.required_slots.contains(&slot))
            .all(|obligation| {
                matrix.carried.iter().any(|carry| {
                    carry.slot == slot
                        && carry.obligation_key == obligation.key
                        && carry.obligation_root == obligation.obligation_root
                }) || matrix
                    .packets
                    .iter()
                    .filter(|packet| packet.slot == slot)
                    .any(|packet| {
                        self.latest(&matrix.origin.record().reference, &packet.packet_root)
                            .is_some_and(|row| {
                                row.request.passed_obligations.iter().any(|pass| {
                                    pass.obligation_key == obligation.key
                                        && pass.obligation_root == obligation.obligation_root
                                })
                            })
                    })
            })
    }

    fn available_satisfactions(
        &self,
        matrix: &super::RecordedPlanReviewCoverageV1,
    ) -> Result<Vec<super::PlanReviewCarryV1>, ReviewErrorV1> {
        let mut satisfactions = Vec::new();
        for obligation in &matrix.obligations {
            for slot in &obligation.required_slots {
                if !self.slot_satisfied(matrix, *slot) {
                    continue;
                }
                if let Some(carry) = matrix.carried.iter().find(|carry| {
                    carry.slot == *slot
                        && carry.obligation_key == obligation.key
                        && carry.obligation_root == obligation.obligation_root
                }) {
                    satisfactions.push(carry.clone());
                    continue;
                }
                let result = matrix
                    .packets
                    .iter()
                    .filter(|packet| packet.slot == *slot)
                    .filter_map(|packet| {
                        self.latest(&matrix.origin.record().reference, &packet.packet_root)
                    })
                    .find(|row| {
                        row.request.passed_obligations.iter().any(|pass| {
                            pass.obligation_key == obligation.key
                                && pass.obligation_root == obligation.obligation_root
                        })
                    })
                    .ok_or_else(|| {
                        declared_state_error(
                            ReviewErrorCodeV1::UpstreamContractViolation,
                            "satisfied slot lacks durable source",
                        )
                    })?;
                satisfactions.push(super::PlanReviewCarryV1 {
                    obligation_key: obligation.key.clone(),
                    obligation_root: obligation.obligation_root.clone(),
                    slot: *slot,
                    reviewer_reference: result.request.reviewer_reference.clone(),
                    source_candidate_ref: result.request.candidate_ref.clone(),
                    source_candidate_root: result.request.candidate_root.clone(),
                    source_result_root: result.result.result_root.clone(),
                    source_operation_epoch: None,
                    source_event: result.receipt.event.clone(),
                    reason: "latest saved PASS has no open finding".into(),
                });
            }
        }
        Ok(satisfactions)
    }

    pub fn readiness(
        &self,
        origin: &crate::planning::draft::DeclaredPlanningReviewOriginV1,
    ) -> Result<super::RecordedPlanReviewReadinessV1, ReviewErrorV1> {
        let matrix = self.require_origin(origin)?;
        let missing_packets = matrix
            .packets
            .iter()
            .filter(|packet| {
                self.latest(&origin.record().reference, &packet.packet_root)
                    .is_none()
            })
            .map(|packet| packet.packet_root.clone())
            .collect::<Vec<_>>();
        let slots = matrix
            .obligations
            .iter()
            .flat_map(|row| row.required_slots.iter().copied())
            .chain(matrix.packets.iter().map(|packet| packet.slot))
            .collect::<BTreeSet<_>>();
        let unsatisfied_slots = slots
            .into_iter()
            .filter(|slot| !self.slot_satisfied(matrix, *slot))
            .collect::<Vec<_>>();
        let open_findings = self.open_findings(matrix);
        let finding_batch_root = roots::declared_root(
            "keelume.plan.finding-batch.v1",
            serde_json::json!({
                "generation_id":self.generation_id, "candidate_ref":origin.record().reference,
                "candidate_root":origin.candidate_root(), "findings":open_findings,
            }),
        )?;
        let ready = origin.is_current()
            && self.is_latest_candidate(&origin.record().reference)
            && missing_packets.is_empty()
            && unsatisfied_slots.is_empty()
            && open_findings.is_empty();
        Ok(super::RecordedPlanReviewReadinessV1 {
            candidate: origin.clone(),
            review_coverage_root: matrix.review_coverage_root.clone(),
            review_state_root: self.root.clone(),
            missing_packets,
            unsatisfied_slots,
            open_findings,
            finding_batch_root,
            ready,
        })
    }

    pub fn qualify_approval(
        &self,
        subject: &crate::planning::draft::CheckedPlanApprovalV1,
    ) -> Result<crate::planning::draft::PlanApprovalReviewQualificationV1, ReviewErrorV1> {
        let readiness = self.readiness(subject.origin())?;
        if !readiness.ready {
            return Err(declared_state_error(
                ReviewErrorCodeV1::InvalidPreviousEvaluation,
                "approval requires the complete current durable Review prefix with every required slot satisfied and no open finding",
            ));
        }
        crate::planning::draft::PlanApprovalReviewQualificationV1::from_review(
            subject,
            &readiness.review_coverage_root,
            &self.root,
            &readiness.finding_batch_root,
        )
        .map_err(|error| {
            declared_state_error(
                ReviewErrorCodeV1::InvalidPreviousEvaluation,
                error.to_string(),
            )
        })
    }

    /// Full original operation semantics first. Courier-only retries return the
    /// original receipt/audit, not a newly manufactured Store draft.
    pub fn lookup_operation(
        &self,
        request: &super::PlanReviewRequestV1,
    ) -> Result<Option<super::PlanReviewReceiptV1>, ReviewErrorV1> {
        if request.generation_id != self.generation_id || request.project_id != self.project_id {
            return Err(declared_state_error(
                ReviewErrorCodeV1::GenerationMismatch,
                "request generation/Project differs",
            ));
        }
        let Some(stored) = self
            .results
            .iter()
            .find(|row| row.request.operation_id == request.operation_id)
        else {
            return Ok(None);
        };
        if stored.request.semantic_projection()? != request.semantic_projection()? {
            return Err(declared_state_error(
                ReviewErrorCodeV1::OperationConflict,
                "operation is bound to different complete Review semantics",
            ));
        }
        Ok(Some(stored.receipt.clone()))
    }

    /// Only a complete saved Review prefix can issue the Planning-owned sealed
    /// authorization. No caller evaluation, result bag, or ready bool is read.
    pub fn authorize_revision(
        &self,
        origin: &crate::planning::draft::DeclaredPlanningReviewOriginV1,
        replacement: &crate::planning::draft::PlanCandidateRequestV1,
    ) -> Result<crate::planning::draft::CandidateRevisionAuthorization, ReviewErrorV1> {
        let readiness = self.readiness(origin)?;
        let basis = replacement
            .revision_basis()
            .ok_or_else(|| declared_error("revision review bindings are absent"))?;
        if !origin.is_current()
            || !self.is_latest_candidate(&origin.record().reference)
            || !readiness.missing_packets.is_empty()
            || readiness.open_findings.is_empty()
            || basis.expected_review_state_root() != &self.root
            || basis.finding_batch_root() != &readiness.finding_batch_root
            || basis.participant_basis_root() != origin.participant_basis().root()
        {
            return Err(declared_state_error(
                ReviewErrorCodeV1::InvalidPreviousEvaluation,
                "revision requires complete saved review coverage, actual open findings and exact current bindings",
            ));
        }
        crate::planning::draft::CandidateRevisionAuthorization::from_declared_review(
            origin,
            replacement,
        )
        .map_err(|error| {
            declared_state_error(
                ReviewErrorCodeV1::InvalidPreviousEvaluation,
                error.to_string(),
            )
        })
    }
}

#[derive(Clone, Debug)]
pub struct PreparedPlanReviewV1 {
    request: super::PlanReviewRequestV1,
    result: super::RecordedPlanReviewResultV1,
    next_root: Sha256Digest,
    payload: keelume_model::canonical::CanonicalPayload,
}

impl PlanReviewReplayV1 {
    /// Missing-only pure admission shared by mutation and submission-prepare.
    /// Origins must come from the same acquired Planning/Review source cut.
    pub fn prepare_review(
        &self,
        origin: &crate::planning::draft::DeclaredPlanningReviewOriginV1,
        request: &super::PlanReviewRequestV1,
    ) -> Result<PreparedPlanReviewV1, ReviewErrorV1> {
        if self.lookup_operation(request)?.is_some() {
            return Err(declared_state_error(
                ReviewErrorCodeV1::OperationConflict,
                "operation already exists; return its original receipt before current admission",
            ));
        }
        let matrix = self.require_origin(origin)?;
        if !origin.is_current()
            || !self.is_latest_candidate(&origin.record().reference)
            || request.candidate_ref != origin.record().reference
            || &request.candidate_root != origin.candidate_root()
            || &request.participant_basis_root != origin.participant_basis().root()
            || request.review_coverage_root != matrix.review_coverage_root
            || &request.expected_planning_root != origin.planning_root().as_digest()
            || &request.workspace_binding_digest != origin.current_binding()
        {
            return Err(declared_state_error(
                ReviewErrorCodeV1::ResultCandidateMismatch,
                "request candidate/participation/coverage/Planning/workspace bindings differ from this cut",
            ));
        }
        if request.expected_review_state_root != self.root {
            return Err(declared_state_error(
                ReviewErrorCodeV1::StaleReviewRoot,
                "expected Review root is stale",
            ));
        }
        let facts = self.packet_facts(origin, &request.packet_root)?;
        if request.slot != facts.packet.slot
            || request.predecessor_batch_root != facts.predecessor_batch_root
        {
            return Err(declared_state_error(
                ReviewErrorCodeV1::ResultPacketMismatch,
                "request must bind this packet/slot and the complete actual predecessor batch",
            ));
        }
        if crate::identity::declared_reference_is_excluded(
            &self.generation_id,
            &request.reviewer_reference,
            &[origin.participant_basis()],
            &[],
        )
        .map_err(declared_error)?
        {
            return Err(declared_state_error(
                ReviewErrorCodeV1::ReviewerIsParticipant,
                "reviewer is an exact declared candidate-production participant",
            ));
        }
        let assignments = self
            .results
            .iter()
            .filter(|row| row.request.candidate_ref == request.candidate_ref)
            .map(|row| (row.request.slot, &row.request.reviewer_reference))
            .chain(
                matrix
                    .carried
                    .iter()
                    .map(|carry| (carry.slot, &carry.reviewer_reference)),
            );
        for (slot, reviewer) in assignments {
            if slot == request.slot && reviewer != &request.reviewer_reference {
                return Err(declared_state_error(
                    ReviewErrorCodeV1::ResultChainBroken,
                    "a candidate slot cannot be reassigned to another reviewer",
                ));
            }
            if slot != request.slot && reviewer == &request.reviewer_reference {
                return Err(declared_state_error(
                    ReviewErrorCodeV1::ReviewerIdentityReuse,
                    "one declared reviewer cannot occupy different required slots",
                ));
            }
        }
        match (request.route, facts.current_result.as_ref()) {
            (super::PlanReviewRouteV1::Record, None) => {}
            (super::PlanReviewRouteV1::Correct, Some(previous)) => {
                if request.previous_result_root.as_ref() != Some(&previous.result.result_root) {
                    return Err(declared_state_error(
                        ReviewErrorCodeV1::StaleResult,
                        "correct must reference the actually saved latest result",
                    ));
                }
                if request.reviewer_reference != previous.request.reviewer_reference {
                    return Err(declared_state_error(
                        ReviewErrorCodeV1::ResultChainBroken,
                        "correct belongs to the original reviewer",
                    ));
                }
            }
            _ => {
                return Err(declared_state_error(
                    ReviewErrorCodeV1::ResultChainBroken,
                    "record requires an empty chain; correct requires the saved chain",
                ));
            }
        }
        let result =
            build_declared_result(origin, &facts.packet, &facts.predecessor_findings, request)?;
        let next_root = self.next_root(None, Some(&result))?;
        let payload = declared_event_payload(&serde_json::json!({
            "request_semantics":request.semantic_projection()?, "request_digest":request.request_digest()?,
            "previous_review_state_root":self.root, "result":result,
            "result_root":result.result_root, "resulting_review_state_root":next_root,
        }))?;
        Ok(PreparedPlanReviewV1 {
            request: request.clone(),
            result,
            next_root,
            payload,
        })
    }

    /// Full original-prefix fold. No final-state or future correction is used
    /// to admit this event. Store owns durable bytes/chain; this owner checks
    /// every field, result and transition before changing its in-memory state.
    pub fn append_event(
        &mut self,
        origin: &crate::planning::draft::DeclaredPlanningReviewOriginV1,
        event: &keelume_model::event::StoredEvent,
        raw_originals: &[Vec<u8>],
    ) -> Result<super::PlanReviewReceiptV1, ReviewErrorV1> {
        if event.sequence <= self.last_sequence {
            return Err(declared_state_error(
                ReviewErrorCodeV1::ResultChainBroken,
                "Review events are out of ledger order",
            ));
        }
        let request = super::PlanReviewRequestV1::from_stored_event(event, raw_originals)?;
        let prepared = self.prepare_review(origin, &request)?;
        let receipt = prepared.completed_receipt(event)?;
        self.results.push(super::StoredPlanReviewResultV1 {
            request: prepared.request,
            result: prepared.result,
            receipt: receipt.clone(),
        });
        self.root = prepared.next_root;
        self.last_sequence = event.sequence;
        Ok(receipt)
    }
}

fn build_declared_result(
    origin: &crate::planning::draft::DeclaredPlanningReviewOriginV1,
    packet: &ReviewPacketV1,
    predecessors: &[super::PlanReviewOpenFindingV1],
    request: &super::PlanReviewRequestV1,
) -> Result<super::RecordedPlanReviewResultV1, ReviewErrorV1> {
    let open_findings = validate_recorded_result_content(
        RecordedResultFacts {
            generation_id: &request.generation_id,
            candidate_ref: &request.candidate_ref,
            candidate_root: &request.candidate_root,
            operation_epoch: None,
            operation_id: &request.operation_id,
            packet_root: &request.packet_root,
            slot: request.slot,
            reviewer_reference: &request.reviewer_reference,
            passed_obligations: &request.passed_obligations,
            findings: &request.findings,
            predecessor_dispositions: &request.predecessor_dispositions,
        },
        packet,
        predecessors,
    )?;
    let request_semantics = request.semantic_projection()?;
    let result_root = roots::declared_root(
        "keelume.plan.review-result.v1",
        serde_json::json!({
            "candidate":origin, "packet":packet, "request_semantics":request_semantics, "open_findings":open_findings,
        }),
    )?;
    Ok(super::RecordedPlanReviewResultV1 {
        candidate: origin.clone(),
        packet: packet.clone(),
        request_semantics,
        open_findings,
        result_root,
    })
}

pub(super) struct RecordedResultFacts<'a> {
    pub generation_id: &'a keelume_model::GenerationId,
    pub candidate_ref: &'a keelume_model::PlanRef,
    pub candidate_root: &'a Sha256Digest,
    pub operation_epoch: Option<keelume_model::OperationEpoch>,
    pub operation_id: &'a Sha256Digest,
    pub packet_root: &'a Sha256Digest,
    pub slot: super::ReviewSlotKeyV1,
    pub reviewer_reference: &'a keelume_model::DeclaredRef,
    pub passed_obligations: &'a [super::PlanReviewPassedObligationV1],
    pub findings: &'a [super::PlanReviewFindingDraftV1],
    pub predecessor_dispositions: &'a [super::PlanFindingDispositionV1],
}

pub(super) fn validate_recorded_result_content(
    request: RecordedResultFacts<'_>,
    packet: &ReviewPacketV1,
    predecessors: &[super::PlanReviewOpenFindingV1],
) -> Result<Vec<super::PlanReviewOpenFindingV1>, ReviewErrorV1> {
    let assigned = packet
        .obligations
        .iter()
        .map(|row| (row.key.clone(), row.obligation_root.clone()))
        .collect::<BTreeMap<_, _>>();
    let mut passed = BTreeSet::new();
    for pass in request.passed_obligations {
        if assigned.get(&pass.obligation_key) != Some(&pass.obligation_root)
            || !passed.insert(pass.obligation_key.clone())
        {
            return Err(declared_state_error(
                ReviewErrorCodeV1::ResultCoverageMismatch,
                "passed obligation is duplicate, unknown, or has a wrong root",
            ));
        }
    }
    let mut finding_keys = BTreeSet::new();
    let mut finding_roots = BTreeSet::new();
    let mut new_findings = Vec::new();
    for draft in request.findings {
        if assigned.get(&draft.obligation_key) != Some(&draft.obligation_root) {
            return Err(declared_state_error(
                ReviewErrorCodeV1::FindingTargetMismatch,
                "new finding must bind an obligation in this packet",
            ));
        }
        finding_keys.insert(draft.obligation_key.clone());
        let mut finding_identity = serde_json::json!({
            "generation_id":request.generation_id, "candidate_ref":request.candidate_ref,
            "candidate_root":request.candidate_root, "operation_id":request.operation_id,
            "packet_root":request.packet_root, "slot":request.slot,
            "reviewer_reference":request.reviewer_reference, "finding":draft,
        });
        let finding_domain = if let Some(epoch) = request.operation_epoch {
            finding_identity["operation_epoch"] = serde_json::json!(epoch);
            "keelume/current/review-finding/v3"
        } else {
            "keelume.plan.finding.v1"
        };
        let finding_root = roots::declared_root(finding_domain, finding_identity)?;
        if !finding_roots.insert(finding_root.clone()) {
            return Err(declared_state_error(
                ReviewErrorCodeV1::FindingTargetMismatch,
                "duplicate identical new finding",
            ));
        }
        new_findings.push(super::PlanReviewOpenFindingV1 {
            finding: super::RecordedPlanFindingV1 {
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
                finding_root,
            },
            disposition_slot: request.slot,
        });
    }
    if !passed.is_disjoint(&finding_keys)
        || assigned
            .keys()
            .any(|key| !passed.contains(key) && !finding_keys.contains(key))
    {
        return Err(declared_state_error(
            ReviewErrorCodeV1::ResultCoverageMismatch,
            "every assigned obligation needs exactly a PASS or one or more distinct new findings",
        ));
    }
    let expected = predecessors
        .iter()
        .map(|finding| (finding.finding.finding_root.clone(), finding))
        .collect::<BTreeMap<_, _>>();
    let mut disposed = BTreeSet::new();
    let mut open_findings = Vec::new();
    for disposition in request.predecessor_dispositions {
        let binding = disposition.binding();
        let original = expected.get(&binding.finding_root).ok_or_else(|| {
            declared_state_error(
                ReviewErrorCodeV1::FindingTargetMismatch,
                "disposition refers to a finding outside the actual predecessor batch",
            )
        })?;
        if !disposed.insert(binding.finding_root.clone()) || &original.binding() != binding {
            return Err(declared_state_error(
                ReviewErrorCodeV1::FindingTargetMismatch,
                "disposition must preserve the original finding/obligation/source/disposition slot exactly once",
            ));
        }
        if matches!(disposition, super::PlanFindingDispositionV1::Open { .. }) {
            // Preserve the complete original question, not a caller rewrite.
            open_findings.push((*original).clone());
        }
    }
    if disposed.len() != expected.len() {
        return Err(declared_state_error(
            ReviewErrorCodeV1::FindingTargetMismatch,
            "dispositions do not cover the complete predecessor batch",
        ));
    }
    open_findings.extend(new_findings);
    open_findings.sort_by(|a, b| a.finding.finding_root.cmp(&b.finding.finding_root));
    Ok(open_findings)
}

impl PreparedPlanReviewV1 {
    pub fn request(&self) -> &super::PlanReviewRequestV1 {
        &self.request
    }
    pub fn operation_id(&self) -> &Sha256Digest {
        &self.request.operation_id
    }
    pub fn courier_reference(&self) -> &keelume_model::DeclaredRef {
        &self.request.courier_reference
    }
    pub fn generation_id(&self) -> &keelume_model::GenerationId {
        &self.request.generation_id
    }
    pub fn event_action(&self) -> keelume_model::ValidatedText {
        self.request.event_action()
    }
    pub fn event_subjects(&self) -> Vec<keelume_model::ObjectRef> {
        vec![keelume_model::ObjectRef::PlanRevision {
            plan_id: self.request.candidate_ref.plan_id.clone(),
            revision: self.request.candidate_ref.revision,
        }]
    }
    pub fn event_payload(&self) -> &keelume_model::canonical::CanonicalPayload {
        &self.payload
    }
    pub fn result(&self) -> &super::RecordedPlanReviewResultV1 {
        &self.result
    }
    pub fn resulting_review_state_root(&self) -> &Sha256Digest {
        &self.next_root
    }

    pub fn completed_receipt(
        &self,
        event: &keelume_model::event::StoredEvent,
    ) -> Result<super::PlanReviewReceiptV1, ReviewErrorV1> {
        if event.schema_version != 1
            || event.protocol != keelume_model::NG_PROTOCOL
            || event.generation_id != self.request.generation_id
            || event.operation_id != self.request.operation_id
            || event.sequence < 2
            || event.previous_digest.is_none()
            || !event.artifacts.is_empty()
            || event.actor != self.request.courier_reference
            || event.action != self.event_action()
            || event.subjects != self.event_subjects()
            || event.payload != self.payload
        {
            return Err(declared_state_error(
                ReviewErrorCodeV1::ResultChainBroken,
                "durable Review event differs from complete admitted request/result/roots",
            ));
        }
        Ok(super::PlanReviewReceiptV1 {
            protocol: keelume_model::NG_PROTOCOL.into(),
            schema_version: 1,
            generation_id: self.request.generation_id.clone(),
            project_id: self.request.project_id.clone(),
            operation_id: self.request.operation_id.clone(),
            route: self.request.route,
            candidate_ref: self.request.candidate_ref.clone(),
            candidate_root: self.request.candidate_root.clone(),
            participant_basis_root: self.request.participant_basis_root.clone(),
            packet_root: self.request.packet_root.clone(),
            slot: self.request.slot,
            result_root: self.result.result_root.clone(),
            resulting_review_state_root: self.next_root.clone(),
            event: keelume_model::event::EventReceipt::from(event),
        })
    }
}

impl ReviewResultChainV1 {
    /// Read-only source statement preparation. Returns only a digest, never an
    /// unsigned result or a chain accepted by the gate. Publication repeats the
    /// same normalization after Missing source admission.
    pub(crate) fn disposition_digest(
        matrix: &ReviewCoverageV1,
        packet: &ReviewPacketV1,
        previous: Option<&Self>,
        draft: ReviewPacketResultDraftV1,
    ) -> Result<Sha256Digest, ReviewErrorV1> {
        if let Some(previous) = previous {
            validate_chain(matrix, previous)?;
        }
        let content =
            prepare_result_content(matrix, packet, previous.map(Self::latest_result), draft)?;
        roots::disposition_root(&content)
    }
    pub fn start(
        matrix: &ReviewCoverageV1,
        packet: &ReviewPacketV1,
        draft: ReviewPacketResultDraftV1,
    ) -> Result<Self, ReviewErrorV1> {
        Self::start_with_identity(matrix, packet, draft, None)
    }

    pub(crate) fn start_with_identity(
        matrix: &ReviewCoverageV1,
        packet: &ReviewPacketV1,
        draft: ReviewPacketResultDraftV1,
        identity: Option<crate::identity::ReviewIdentityV3>,
    ) -> Result<Self, ReviewErrorV1> {
        let result = build_result(matrix, packet, None, draft, identity)?;
        Ok(Self {
            packet_root: packet.packet_root.clone(),
            latest_result_root: result.result_root.clone(),
            results: vec![result],
        })
    }

    pub fn append(
        &self,
        matrix: &ReviewCoverageV1,
        draft: ReviewPacketResultDraftV1,
    ) -> Result<Self, ReviewErrorV1> {
        self.append_with_identity(matrix, draft, None)
    }

    pub(crate) fn append_with_identity(
        &self,
        matrix: &ReviewCoverageV1,
        draft: ReviewPacketResultDraftV1,
        identity: Option<crate::identity::ReviewIdentityV3>,
    ) -> Result<Self, ReviewErrorV1> {
        validate_matrix(matrix)?;
        validate_chain(matrix, self)?;
        let packet = matrix
            .packets
            .iter()
            .find(|packet| packet.packet_root == self.packet_root)
            .ok_or_else(|| {
                local_error(
                    ReviewErrorCodeV1::ResultPacketMismatch,
                    Some(ReviewObjectKeyV1::Packet {
                        packet_root: self.packet_root.clone(),
                    }),
                )
            })?;
        let result = build_result(matrix, packet, self.results.last(), draft, identity)?;
        let mut next = self.clone();
        next.latest_result_root = result.result_root.clone();
        next.results.push(result);
        Ok(next)
    }
}

fn build_result(
    matrix: &ReviewCoverageV1,
    packet: &ReviewPacketV1,
    previous: Option<&ReviewPacketResultV1>,
    draft: ReviewPacketResultDraftV1,
    identity: Option<crate::identity::ReviewIdentityV3>,
) -> Result<ReviewPacketResultV1, ReviewErrorV1> {
    let mut result = prepare_result_content(matrix, packet, previous, draft)?;
    if previous
        .is_some_and(|previous| !same_result_author(&result.reviewer, identity.as_ref(), previous))
    {
        return Err(packet_error(ReviewErrorCodeV1::ResultChainBroken, packet));
    }
    result.schema_version = if identity.is_some() { 3 } else { 1 };
    result.identity = identity;
    validate_result_identity(matrix, packet, &result)?;
    result.result_root = roots::result_root(&result)?;
    Ok(result)
}

fn prepare_result_content(
    matrix: &ReviewCoverageV1,
    packet: &ReviewPacketV1,
    previous: Option<&ReviewPacketResultV1>,
    draft: ReviewPacketResultDraftV1,
) -> Result<ReviewPacketResultV1, ReviewErrorV1> {
    validate_matrix(matrix)?;
    require_packet(matrix, packet)?;
    match previous {
        None => {
            if draft.sequence != 1 || draft.previous_result_root.is_some() {
                return Err(packet_error(ReviewErrorCodeV1::ResultChainBroken, packet));
            }
        }
        Some(previous) => {
            if draft.reviewer != previous.reviewer
                || draft.sequence != previous.sequence + 1
                || draft.previous_result_root.as_ref() != Some(&previous.result_root)
            {
                return Err(packet_error(ReviewErrorCodeV1::ResultChainBroken, packet));
            }
        }
    }

    let packet_index = packet
        .obligations
        .iter()
        .map(|item| (item.key.clone(), item))
        .collect::<BTreeMap<_, _>>();
    let mut pass_counts = BTreeMap::<CoverageObligationKeyV1, usize>::new();
    for key in draft.passed_obligations {
        *pass_counts.entry(key).or_default() += 1;
    }
    if pass_counts.values().any(|count| *count != 1)
        || pass_counts
            .keys()
            .any(|key| !packet_index.contains_key(key))
    {
        return Err(packet_error(
            ReviewErrorCodeV1::ResultCoverageMismatch,
            packet,
        ));
    }

    let mut finding_counts = BTreeMap::<CoverageObligationKeyV1, usize>::new();
    let mut findings = Vec::new();
    let mut bad_targets = Vec::new();
    let mut finding_roots = BTreeSet::new();
    for draft in draft.findings {
        let Some(obligation) = packet_index.get(&draft.obligation_key).copied() else {
            bad_targets.push(ReviewObjectKeyV1::Obligation {
                key: draft.obligation_key,
            });
            continue;
        };
        *finding_counts
            .entry(draft.obligation_key.clone())
            .or_default() += 1;
        let mut finding = StructuredReviewFindingV1 {
            obligation_key: draft.obligation_key,
            obligation_root: obligation.obligation_root.clone(),
            severity: draft.severity,
            summary: draft.summary,
            finding_root: Sha256Digest::zero(),
        };
        finding.finding_root = roots::finding_root(&finding)?;
        if !finding_roots.insert(finding.finding_root.clone()) {
            bad_targets.push(ReviewObjectKeyV1::Obligation {
                key: finding.obligation_key.clone(),
            });
        }
        findings.push(finding);
    }
    let mut coverage_invalid = false;
    for obligation in &packet.obligations {
        let passed = pass_counts.contains_key(&obligation.key);
        let found = finding_counts.contains_key(&obligation.key);
        if passed == found {
            coverage_invalid = true;
        }
    }
    if coverage_invalid {
        return Err(packet_error(
            ReviewErrorCodeV1::ResultCoverageMismatch,
            packet,
        ));
    }
    if !bad_targets.is_empty() {
        return Err(local_error(
            ReviewErrorCodeV1::FindingTargetMismatch,
            canonical_min(bad_targets),
        ));
    }
    let mut passed_obligations = pass_counts
        .into_keys()
        .map(|key| ReviewPassedObligationV1 {
            obligation_root: packet_index[&key].obligation_root.clone(),
            obligation_key: key,
        })
        .collect::<Vec<_>>();
    passed_obligations.sort_by_cached_key(|item| item.obligation_key.to_canonical_json_v1());
    sort_findings(&mut findings);
    Ok(ReviewPacketResultV1 {
        schema_version: 1,
        identity: None,
        candidate_root: matrix.candidate.candidate_root.clone(),
        review_coverage_root: matrix.review_coverage_root.clone(),
        packet_root: packet.packet_root.clone(),
        slot: packet.slot,
        reviewer: draft.reviewer,
        sequence: draft.sequence,
        previous_result_root: draft.previous_result_root,
        passed_obligations,
        findings,
        result_root: Sha256Digest::zero(),
    })
}

pub(crate) fn validate_chain(
    matrix: &ReviewCoverageV1,
    chain: &ReviewResultChainV1,
) -> Result<(), ReviewErrorV1> {
    let packet = matrix
        .packets
        .iter()
        .find(|packet| packet.packet_root == chain.packet_root)
        .ok_or_else(|| {
            packet_root_error(
                ReviewErrorCodeV1::ResultPacketMismatch,
                chain.packet_root.clone(),
            )
        })?;
    if chain.results.is_empty() {
        return Err(packet_error(ReviewErrorCodeV1::ResultChainBroken, packet));
    }
    let mut previous: Option<&ReviewPacketResultV1> = None;
    for result in &chain.results {
        if result.candidate_root != matrix.candidate.candidate_root {
            return Err(local_error(
                ReviewErrorCodeV1::ResultCandidateMismatch,
                Some(ReviewObjectKeyV1::Result {
                    result_root: result.result_root.clone(),
                }),
            ));
        }
        if result.review_coverage_root != matrix.review_coverage_root {
            return Err(local_error(
                ReviewErrorCodeV1::ResultMatrixMismatch,
                Some(ReviewObjectKeyV1::Result {
                    result_root: result.result_root.clone(),
                }),
            ));
        }
        if result.packet_root != packet.packet_root || result.slot != packet.slot {
            return Err(packet_error(
                ReviewErrorCodeV1::ResultPacketMismatch,
                packet,
            ));
        }
        match previous {
            None => {
                if result.sequence != 1 || result.previous_result_root.is_some() {
                    return Err(packet_error(ReviewErrorCodeV1::ResultChainBroken, packet));
                }
            }
            Some(previous) => {
                if !same_result_author(&result.reviewer, result.identity.as_ref(), previous)
                    || result.reviewer != previous.reviewer
                    || result.sequence != previous.sequence + 1
                    || result.previous_result_root.as_ref() != Some(&previous.result_root)
                {
                    return Err(packet_error(ReviewErrorCodeV1::ResultChainBroken, packet));
                }
            }
        }
        validate_result_dispositions(packet, result)?;
        validate_result_identity(matrix, packet, result)?;
        if roots::result_root(result)? != result.result_root {
            return Err(local_error(
                ReviewErrorCodeV1::StaleResult,
                Some(ReviewObjectKeyV1::Result {
                    result_root: result.result_root.clone(),
                }),
            ));
        }
        previous = Some(result);
    }
    if chain.latest_result_root != chain.results.last().expect("nonempty checked").result_root {
        return Err(local_error(
            ReviewErrorCodeV1::StaleResult,
            Some(ReviewObjectKeyV1::Result {
                result_root: chain.latest_result_root.clone(),
            }),
        ));
    }
    Ok(())
}

fn same_result_author(
    actor: &keelume_model::ActorRef,
    identity: Option<&crate::identity::ReviewIdentityV3>,
    previous: &ReviewPacketResultV1,
) -> bool {
    if actor != &previous.reviewer {
        return false;
    }
    match (identity, previous.identity.as_ref()) {
        (None, None) => true,
        (Some(a), Some(b)) => {
            a.reviewer() == actor
                && b.reviewer() == actor
                && crate::identity::executor_relation_v3(a.executor(), b.executor())
                    == crate::identity::ExecutorRelationV3::Same
        }
        _ => false,
    }
}

fn validate_result_identity(
    matrix: &ReviewCoverageV1,
    packet: &ReviewPacketV1,
    result: &ReviewPacketResultV1,
) -> Result<(), ReviewErrorV1> {
    super::gate::require_independent(
        &matrix.candidate,
        &result.reviewer,
        result.identity.as_ref(),
        packet.slot,
    )?;
    if result.schema_version != if result.identity.is_some() { 3 } else { 1 } {
        return Err(packet_error(
            ReviewErrorCodeV1::ReviewerIdentityUnproven,
            packet,
        ));
    }
    if let Some(identity) = &result.identity {
        let basis = matrix
            .candidate
            .participant_basis
            .as_ref()
            .ok_or_else(|| packet_error(ReviewErrorCodeV1::ReviewerIdentityUnproven, packet))?;
        let index = matrix
            .packets
            .iter()
            .position(|item| item == packet)
            .ok_or_else(|| packet_error(ReviewErrorCodeV1::ResultPacketMismatch, packet))?;
        if !identity.validates(
            "plan",
            &result.reviewer,
            &matrix.candidate.candidate_root,
            basis,
            &roots::disposition_root(result)?,
            Some(&matrix.review_coverage_root),
            Some(index as u64),
        ) {
            return Err(packet_error(
                ReviewErrorCodeV1::ReviewerIdentityUnproven,
                packet,
            ));
        }
    }
    Ok(())
}

fn validate_result_dispositions(
    packet: &ReviewPacketV1,
    result: &ReviewPacketResultV1,
) -> Result<(), ReviewErrorV1> {
    let packet_index = packet
        .obligations
        .iter()
        .map(|item| (item.key.clone(), item))
        .collect::<BTreeMap<_, _>>();
    let mut passes = BTreeSet::new();
    let mut coverage_invalid = false;
    for pass in &result.passed_obligations {
        if !passes.insert(pass.obligation_key.clone())
            || packet_index
                .get(&pass.obligation_key)
                .is_none_or(|item| item.obligation_root != pass.obligation_root)
        {
            coverage_invalid = true;
        }
    }
    let mut finding_keys = BTreeSet::new();
    let mut roots_seen = BTreeSet::new();
    let mut bad = Vec::new();
    for finding in &result.findings {
        let valid = packet_index
            .get(&finding.obligation_key)
            .is_some_and(|item| item.obligation_root == finding.obligation_root)
            && roots::finding_root(finding)? == finding.finding_root
            && roots_seen.insert(finding.finding_root.clone());
        if !valid {
            bad.push(ReviewObjectKeyV1::Obligation {
                key: finding.obligation_key.clone(),
            });
        }
        finding_keys.insert(finding.obligation_key.clone());
    }
    for obligation in &packet.obligations {
        if passes.contains(&obligation.key) == finding_keys.contains(&obligation.key) {
            coverage_invalid = true;
        }
    }
    if coverage_invalid {
        return Err(packet_error(
            ReviewErrorCodeV1::ResultCoverageMismatch,
            packet,
        ));
    }
    if !bad.is_empty() {
        return Err(local_error(
            ReviewErrorCodeV1::FindingTargetMismatch,
            canonical_min(bad),
        ));
    }
    Ok(())
}

fn require_packet(matrix: &ReviewCoverageV1, packet: &ReviewPacketV1) -> Result<(), ReviewErrorV1> {
    if packet.candidate_root != matrix.candidate.candidate_root
        || packet.origin_root != matrix.candidate.origin_root
        || roots::packet_root(packet)? != packet.packet_root
        || !matrix
            .packets
            .iter()
            .any(|item| item == packet && item.packet_root == packet.packet_root)
    {
        return Err(packet_error(
            ReviewErrorCodeV1::ResultPacketMismatch,
            packet,
        ));
    }
    Ok(())
}

fn packet_error(code: ReviewErrorCodeV1, packet: &ReviewPacketV1) -> ReviewErrorV1 {
    packet_root_error(code, packet.packet_root.clone())
}

fn packet_root_error(code: ReviewErrorCodeV1, packet_root: Sha256Digest) -> ReviewErrorV1 {
    local_error(code, Some(ReviewObjectKeyV1::Packet { packet_root }))
}

fn severity_rank(severity: FindingSeverity) -> u8 {
    match severity {
        FindingSeverity::Minor => 0,
        FindingSeverity::Major => 1,
        FindingSeverity::Blocking => 2,
    }
}

pub(crate) fn sort_findings(values: &mut [StructuredReviewFindingV1]) {
    values.sort_by_cached_key(|item| {
        (
            item.obligation_key.to_canonical_json_v1(),
            severity_rank(item.severity),
            canonicalize_json_value_v1(
                &serde_json::to_value(&item.summary)
                    .expect("validated finding summary serializes to JSON"),
            )
            .expect("validated finding summary has canonical JSON"),
            item.finding_root.clone(),
        )
    });
}

#[allow(dead_code)]
fn _packet_obligation_key(item: &ReviewPacketObligationV1) -> &CoverageObligationKeyV1 {
    &item.key
}
