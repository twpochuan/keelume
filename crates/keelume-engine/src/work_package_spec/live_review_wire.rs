//! WorkPackage review's one strict decoder for submitted and retained originals.
use super::live::*;
use super::live_codec::{array, bytes, digest, number, object, reference, string, text};
use super::{
    WorkPackageSpecErrorCodeV1 as Code, WorkPackageSpecErrorV1 as Error,
    WorkPackageSpecReviewSlotV1 as Slot,
};
use keelume_model::{Sha256Digest, ValidatedText, WorkPackageSpecRef};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;

fn invalid(detail: impl Into<String>) -> Error {
    Error::live(Code::InvalidRequest, detail)
}
pub(super) fn work_package_ref(value: &Value) -> Result<WorkPackageSpecRef, Error> {
    WorkPackageSpecRef::from_json_v1(&bytes(value)?).map_err(|error| invalid(error.to_string()))
}
pub(super) fn slot(value: &Value) -> Result<Slot, Error> {
    Ok(match string(value)? {
        "decomposition_primary" => Slot::DecompositionPrimary,
        "verification_primary" => Slot::VerificationPrimary,
        "adversarial_primary" => Slot::AdversarialPrimary,
        "adversarial_secondary" => Slot::AdversarialSecondary,
        _ => return Err(invalid("unknown WorkPackage review slot")),
    })
}
pub(super) fn key(value: &Value) -> Result<Value, Error> {
    let map = object(value, &["kind", "key"])?;
    if !matches!(string(&map["kind"])?, "formal" | "behavior") || !map["key"].is_object() {
        return Err(invalid(
            "WorkPackage obligation key needs a formal or behavior key",
        ));
    }
    // Membership and the complete nested key are compared to owner output at
    // admission. The client does not get to create an obligation by decoding it.
    Ok(value.clone())
}
fn binding(map: &Map<String, Value>) -> Result<WorkPackageFindingBindingV1, Error> {
    Ok(WorkPackageFindingBindingV1 {
        finding_root: digest(&map["finding_root"])?,
        obligation_key: key(&map["obligation_key"])?,
        source_slot: slot(&map["source_slot"])?,
        disposition_slot: slot(&map["disposition_slot"])?,
    })
}
fn supporting_use(value: &Value) -> Result<WorkPackageReviewSupportingUseV1, Error> {
    let map = object(
        value,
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
    Ok(WorkPackageReviewSupportingUseV1 {
        original_index: number(&map["original_index"])?,
        candidate_ref: work_package_ref(&map["candidate_ref"])?,
        candidate_root: digest(&map["candidate_root"])?,
        binding: binding(map)?,
        applicability_reason: text(&map["applicability_reason"])?,
    })
}
fn disposition(value: &Value) -> Result<WorkPackageFindingDispositionV1, Error> {
    let decision = string(
        value
            .get("decision")
            .ok_or_else(|| invalid("missing disposition decision"))?,
    )?;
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
        _ => return Err(invalid("unknown WorkPackage Finding disposition")),
    }
    let map = object(value, &keys)?;
    let binding = binding(map)?;
    Ok(match decision {
        "open" => WorkPackageFindingDispositionV1::Open { binding },
        "resolved" => {
            let supporting_uses = array(&map["supporting_uses"])?
                .iter()
                .map(supporting_use)
                .collect::<Result<Vec<_>, _>>()?;
            if supporting_uses.is_empty() {
                return Err(invalid("resolved Finding needs supporting original use"));
            }
            WorkPackageFindingDispositionV1::Resolved {
                binding,
                resolution_reason: text(&map["resolution_reason"])?,
                supporting_uses,
            }
        }
        _ => WorkPackageFindingDispositionV1::NotApplicable {
            binding,
            applicability_reason: text(&map["applicability_reason"])?,
        },
    })
}
fn optional_text(value: &Value) -> Result<Option<ValidatedText>, Error> {
    if value.is_null() {
        Ok(None)
    } else {
        text(value).map(Some)
    }
}
fn original(value: &Value, raw: &[u8]) -> Result<WorkPackageReviewOriginalV1, Error> {
    let map = object(
        value,
        &[
            "source",
            "encoding",
            "byte_length",
            "content_digest",
            "content_hex",
        ],
    )?;
    let source = object(
        &map["source"],
        &["kind", "label", "declared_location", "declared_version"],
    )?;
    if string(&source["kind"])? != "submitted_original" || string(&map["encoding"])? != "hex" {
        return Err(invalid(
            "WorkPackage review requires submitted_original with hex encoding",
        ));
    }
    let byte_length = number(&map["byte_length"])?;
    let length =
        usize::try_from(byte_length).map_err(|_| invalid("original byte length overflow"))?;
    let encoded = string(&map["content_hex"])?;
    let content_digest = digest(&map["content_digest"])?;
    if raw.len() != length || length.checked_mul(2) != Some(encoded.len()) {
        return Err(invalid("original raw and encoded byte lengths differ"));
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (byte, pair) in raw.iter().zip(encoded.as_bytes().chunks_exact(2)) {
        if pair != [HEX[usize::from(*byte >> 4)], HEX[usize::from(*byte & 15)]] {
            return Err(invalid(
                "original lowercase hex differs from supplied raw bytes",
            ));
        }
    }
    if crate::compile::sha256(raw) != content_digest {
        return Err(invalid("original digest differs from raw bytes"));
    }
    let mut raw_bytes = Vec::new();
    raw_bytes
        .try_reserve_exact(length)
        .map_err(|_| invalid("original allocation failed"))?;
    raw_bytes.extend_from_slice(raw);
    Ok(WorkPackageReviewOriginalV1 {
        source: WorkPackageReviewOriginalSourceV1 {
            kind: "submitted_original".into(),
            label: text(&source["label"])?,
            declared_location: optional_text(&source["declared_location"])?,
            declared_version: optional_text(&source["declared_version"])?,
        },
        encoding: "hex".into(),
        byte_length,
        content_digest,
        content_hex: encoded.into(),
        raw_bytes,
    })
}

impl WorkPackageReviewRequestV1 {
    pub fn from_json(input: &[u8], raw_originals: &[Vec<u8>]) -> Result<Self, Error> {
        let value = keelume_model::canonical::parse_json_strict(input)
            .map_err(|error| invalid(error.to_string()))?;
        let route = match string(
            value
                .get("route")
                .ok_or_else(|| invalid("missing WorkPackage review route"))?,
        )? {
            "work_package_review_record" => WorkPackageReviewRouteV1::Record,
            "work_package_review_correct" => WorkPackageReviewRouteV1::Correct,
            _ => return Err(invalid("unsupported WorkPackage review route")),
        };
        let mut keys = vec![
            "protocol",
            "schema_version",
            "generation_id",
            "project_id",
            "operation_epoch",
            "operation_id",
            "route",
            "workspace_binding_digest",
            "candidate_ref",
            "candidate_root",
            "participant_basis_root",
            "coverage_root",
            "packet_root",
            "slot",
            "reviewer_reference",
            "courier_reference",
            "expected_planning_root",
            "expected_work_package_root",
            "predecessor_batch_root",
            "verdict",
            "summary",
            "passed_obligations",
            "findings",
            "predecessor_dispositions",
            "supporting_originals",
        ];
        if route == WorkPackageReviewRouteV1::Correct {
            keys.extend(["previous_result_root", "correction_reason"]);
        }
        if value.get("review_strategy").is_some() {
            keys.push("review_strategy");
        }
        let map = object(&value, &keys)?;
        if map["protocol"] != keelume_model::NG_PROTOCOL || number(&map["schema_version"])? != 2 {
            return Err(invalid("WorkPackage review requires keelume/1 schema 2"));
        }
        let originals = array(&map["supporting_originals"])?;
        if originals.len() != raw_originals.len() {
            return Err(invalid(
                "raw originals do not cover complete submitted array",
            ));
        }
        let supporting_originals = originals
            .iter()
            .zip(raw_originals)
            .map(|(value, raw)| original(value, raw))
            .collect::<Result<Vec<_>, _>>()?;
        let passed_obligations = array(&map["passed_obligations"])?
            .iter()
            .map(|value| {
                let row = object(value, &["obligation_key", "obligation_root"])?;
                Ok(WorkPackageReviewPassedObligationV1 {
                    obligation_key: key(&row["obligation_key"])?,
                    obligation_root: digest(&row["obligation_root"])?,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let findings = array(&map["findings"])?
            .iter()
            .map(|value| {
                let row = object(
                    value,
                    &[
                        "obligation_key",
                        "obligation_root",
                        "severity",
                        "summary",
                        "required_risk_flags",
                    ],
                )?;
                let severity = match string(&row["severity"])? {
                    "minor" => keelume_model::FindingSeverity::Minor,
                    "major" => keelume_model::FindingSeverity::Major,
                    "blocking" => keelume_model::FindingSeverity::Blocking,
                    _ => return Err(invalid("unknown Finding severity")),
                };
                let mut required_risk_flags = array(&row["required_risk_flags"])?
                    .iter()
                    .map(super::live_codec::risk_flag)
                    .collect::<Result<Vec<_>, _>>()?;
                required_risk_flags.sort();
                if required_risk_flags
                    .windows(2)
                    .any(|pair| pair[0] == pair[1])
                {
                    return Err(invalid("duplicate required risk flag"));
                }
                Ok(WorkPackageReviewFindingDraftV1 {
                    obligation_key: key(&row["obligation_key"])?,
                    obligation_root: digest(&row["obligation_root"])?,
                    severity,
                    summary: text(&row["summary"])?,
                    required_risk_flags,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let request = Self {
            protocol: keelume_model::NG_PROTOCOL.into(),
            schema_version: 2,
            generation_id: keelume_model::GenerationId::new(string(&map["generation_id"])?)
                .map_err(|e| invalid(e.to_string()))?,
            project_id: keelume_model::ProjectId::new(string(&map["project_id"])?)
                .map_err(|e| invalid(e.to_string()))?,
            operation_epoch: super::live_codec::operation_epoch(&map["operation_epoch"])?,
            operation_id: digest(&map["operation_id"])?,
            route,
            workspace_binding_digest: digest(&map["workspace_binding_digest"])?,
            candidate_ref: work_package_ref(&map["candidate_ref"])?,
            candidate_root: digest(&map["candidate_root"])?,
            participant_basis_root: digest(&map["participant_basis_root"])?,
            coverage_root: digest(&map["coverage_root"])?,
            packet_root: digest(&map["packet_root"])?,
            slot: slot(&map["slot"])?,
            reviewer_reference: reference(&map["reviewer_reference"])?,
            courier_reference: reference(&map["courier_reference"])?,
            expected_planning_root: digest(&map["expected_planning_root"])?,
            expected_work_package_root: digest(&map["expected_work_package_root"])?,
            predecessor_batch_root: digest(&map["predecessor_batch_root"])?,
            verdict: match string(&map["verdict"])? {
                "pass" => keelume_model::ReviewVerdict::Pass,
                "changes_requested" => keelume_model::ReviewVerdict::ChangesRequested,
                _ => return Err(invalid("unknown WorkPackage review verdict")),
            },
            summary: text(&map["summary"])?,
            passed_obligations,
            findings,
            predecessor_dispositions: array(&map["predecessor_dispositions"])?
                .iter()
                .map(disposition)
                .collect::<Result<Vec<_>, _>>()?,
            supporting_originals,
            review_strategy: map
                .get("review_strategy")
                .map(review_strategy)
                .transpose()?,
            previous_result_root: if route == WorkPackageReviewRouteV1::Correct {
                Some(digest(&map["previous_result_root"])?)
            } else {
                None
            },
            correction_reason: if route == WorkPackageReviewRouteV1::Correct {
                Some(text(&map["correction_reason"])?)
            } else {
                None
            },
        };
        request.validate_original_uses()?;
        Ok(request)
    }
    fn validate_original_uses(&self) -> Result<(), Error> {
        let mut used = BTreeSet::new();
        let mut seen = BTreeSet::new();
        for disposition in &self.predecessor_dispositions {
            if let WorkPackageFindingDispositionV1::Resolved {
                binding,
                supporting_uses,
                ..
            } = disposition
            {
                for use_ in supporting_uses {
                    let index = usize::try_from(use_.original_index)
                        .map_err(|_| invalid("original index overflow"))?;
                    if index >= self.supporting_originals.len()
                        || use_.candidate_ref != self.candidate_ref
                        || use_.candidate_root != self.candidate_root
                        || &use_.binding != binding
                        || !seen.insert(bytes(&json!(use_))?)
                    {
                        return Err(invalid(
                            "supporting use has duplicate or wrong original/candidate/Finding/slot binding",
                        ));
                    }
                    used.insert(index);
                }
            }
        }
        if used.len() != self.supporting_originals.len() {
            return Err(invalid(
                "submitted original is not used by a resolved disposition",
            ));
        }
        Ok(())
    }
    pub fn semantic_projection(&self) -> Result<Value, Error> {
        let mut value = json!(self);
        value
            .as_object_mut()
            .ok_or_else(|| invalid("WorkPackage review serialization failed"))?
            .remove("courier_reference");
        Ok(value)
    }
    pub fn request_digest(&self) -> Result<Sha256Digest, Error> {
        super::live_policy::digest(
            &json!({"algorithm":"keelume.work_package.review-request.v2", "request":self.semantic_projection()?}),
        )
    }
    pub fn event_action(&self) -> ValidatedText {
        ValidatedText::new(match self.route {
            WorkPackageReviewRouteV1::Record => "keelume.work_package.review.recorded.v1",
            WorkPackageReviewRouteV1::Correct => "keelume.work_package.review.corrected.v1",
        })
        .expect("fixed WorkPackage review action")
    }
    pub fn event_subjects(&self) -> Vec<keelume_model::ObjectRef> {
        vec![keelume_model::ObjectRef::WorkPackageSpecRevision {
            work_package_id: self.candidate_ref.work_package_id.clone(),
            revision: self.candidate_ref.revision,
        }]
    }
}

pub(super) fn review_strategy(value: &Value) -> Result<WorkPackageReviewStrategyV1, Error> {
    let map = object(value, &["mode", "interaction_dispositions"])?;
    let mode = match string(&map["mode"])? {
        "full" => WorkPackageReviewModeV1::Full,
        "delta" => WorkPackageReviewModeV1::Delta,
        _ => return Err(invalid("unknown full/delta WorkPackage review strategy")),
    };
    let interaction_dispositions = array(&map["interaction_dispositions"])?
        .iter()
        .map(|value| {
            let row = object(value, &["impact_root", "judgment", "reason"])?;
            Ok(WorkPackageInteractionDispositionV1 {
                impact_root: digest(&row["impact_root"])?,
                judgment: match string(&row["judgment"])? {
                    "local" => WorkPackageInteractionJudgmentV1::Local,
                    "common" => WorkPackageInteractionJudgmentV1::Common,
                    "unknown" => WorkPackageInteractionJudgmentV1::Unknown,
                    _ => return Err(invalid("unknown interaction impact judgment")),
                },
                reason: text(&row["reason"])?,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(WorkPackageReviewStrategyV1 {
        mode,
        interaction_dispositions,
    })
}

pub(super) fn current_open_finding(value: &Value) -> Result<WorkPackageReviewOpenFindingV1, Error> {
    let row = object(value, &["finding", "disposition_slot"])?;
    let finding = object(
        &row["finding"],
        &[
            "source_candidate_ref",
            "source_candidate_root",
            "source_operation_epoch",
            "source_operation_id",
            "source_packet_root",
            "reviewer_reference",
            "source_slot",
            "obligation_key",
            "obligation_root",
            "severity",
            "summary",
            "required_risk_flags",
            "finding_root",
        ],
    )?;
    let required_risk_flags = array(&finding["required_risk_flags"])?
        .iter()
        .map(super::live_codec::risk_flag)
        .collect::<Result<Vec<_>, _>>()?;
    if required_risk_flags.iter().collect::<BTreeSet<_>>().len() != required_risk_flags.len() {
        return Err(invalid("duplicate current Finding risk flag"));
    }
    Ok(WorkPackageReviewOpenFindingV1 {
        finding: RecordedWorkPackageFindingV1 {
            source_candidate_ref: work_package_ref(&finding["source_candidate_ref"])?,
            source_candidate_root: digest(&finding["source_candidate_root"])?,
            source_operation_epoch: super::live_codec::operation_epoch(
                &finding["source_operation_epoch"],
            )?,
            source_operation_id: digest(&finding["source_operation_id"])?,
            source_packet_root: digest(&finding["source_packet_root"])?,
            reviewer_reference: reference(&finding["reviewer_reference"])?,
            source_slot: slot(&finding["source_slot"])?,
            obligation_key: key(&finding["obligation_key"])?,
            obligation_root: digest(&finding["obligation_root"])?,
            severity: match string(&finding["severity"])? {
                "minor" => keelume_model::FindingSeverity::Minor,
                "major" => keelume_model::FindingSeverity::Major,
                "blocking" => keelume_model::FindingSeverity::Blocking,
                _ => return Err(invalid("unknown current Finding severity")),
            },
            summary: text(&finding["summary"])?,
            required_risk_flags,
            finding_root: digest(&finding["finding_root"])?,
        },
        disposition_slot: slot(&row["disposition_slot"])?,
    })
}

pub(super) fn current_review(value: &Value) -> Result<WorkPackageReviewRecordV1, Error> {
    let value = object(value, &["conclusion", "result"])?;
    let mut keys = vec![
        "operation_epoch",
        "operation_id",
        "sequence",
        "route",
        "request_fingerprint",
        "candidate_ref",
        "candidate_root",
        "participant_basis_root",
        "coverage_root",
        "packet_root",
        "slot",
        "reviewer_reference",
        "courier_reference",
        "predecessor_batch_root",
        "verdict",
        "summary",
        "passed_obligations",
        "predecessor_dispositions",
        "supporting_originals",
    ];
    for name in [
        "review_strategy",
        "previous_result_root",
        "correction_reason",
    ] {
        if value["conclusion"].get(name).is_some() {
            keys.push(name);
        }
    }
    let row = object(&value["conclusion"], &keys)?;
    let route = match string(&row["route"])? {
        "work_package_review_record" => WorkPackageReviewRouteV1::Record,
        "work_package_review_correct" => WorkPackageReviewRouteV1::Correct,
        _ => return Err(invalid("unknown current WorkPackage review route")),
    };
    let previous_result_root = row.get("previous_result_root").map(digest).transpose()?;
    let correction_reason = row.get("correction_reason").map(text).transpose()?;
    if (route == WorkPackageReviewRouteV1::Correct)
        != (previous_result_root.is_some() && correction_reason.is_some())
        || (route == WorkPackageReviewRouteV1::Record
            && (previous_result_root.is_some() || correction_reason.is_some()))
    {
        return Err(invalid(
            "current WorkPackage review correction bindings differ",
        ));
    }
    let passed_obligations = array(&row["passed_obligations"])?
        .iter()
        .map(|value| {
            let pass = object(value, &["obligation_key", "obligation_root"])?;
            Ok(WorkPackageReviewPassedObligationV1 {
                obligation_key: key(&pass["obligation_key"])?,
                obligation_root: digest(&pass["obligation_root"])?,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let supporting_originals = array(&row["supporting_originals"])?
        .iter()
        .map(|value| {
            let original = object(
                value,
                &["source", "encoding", "byte_length", "content_digest"],
            )?;
            let source = object(
                &original["source"],
                &["kind", "label", "declared_location", "declared_version"],
            )?;
            if string(&source["kind"])? != "submitted_original"
                || string(&original["encoding"])? != "hex"
            {
                return Err(invalid("unsupported saved WorkPackage support descriptor"));
            }
            Ok(WorkPackageReviewSupportConclusionV2 {
                source: WorkPackageReviewOriginalSourceV1 {
                    kind: "submitted_original".into(),
                    label: text(&source["label"])?,
                    declared_location: optional_text(&source["declared_location"])?,
                    declared_version: optional_text(&source["declared_version"])?,
                },
                encoding: "hex".into(),
                byte_length: number(&original["byte_length"])?,
                content_digest: digest(&original["content_digest"])?,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let result = object(&value["result"], &["open_findings", "result_root"])?;
    let open_findings = array(&result["open_findings"])?
        .iter()
        .map(current_open_finding)
        .collect::<Result<Vec<_>, _>>()?;
    if !open_findings
        .windows(2)
        .all(|pair| pair[0].finding.finding_root < pair[1].finding.finding_root)
    {
        return Err(invalid(
            "current WorkPackage Findings are repeated or unordered",
        ));
    }
    let verdict = match string(&row["verdict"])? {
        "pass" => keelume_model::ReviewVerdict::Pass,
        "changes_requested" => keelume_model::ReviewVerdict::ChangesRequested,
        _ => return Err(invalid("unknown current WorkPackage verdict")),
    };
    if (verdict == keelume_model::ReviewVerdict::Pass) != open_findings.is_empty() {
        return Err(invalid(
            "current WorkPackage verdict does not match saved open Findings",
        ));
    }
    Ok(WorkPackageReviewRecordV1 {
        conclusion: WorkPackageReviewConclusionV2 {
            operation_epoch: super::live_codec::operation_epoch(&row["operation_epoch"])?,
            operation_id: digest(&row["operation_id"])?,
            sequence: number(&row["sequence"])?,
            route,
            request_fingerprint: digest(&row["request_fingerprint"])?,
            candidate_ref: work_package_ref(&row["candidate_ref"])?,
            candidate_root: digest(&row["candidate_root"])?,
            participant_basis_root: digest(&row["participant_basis_root"])?,
            coverage_root: digest(&row["coverage_root"])?,
            packet_root: digest(&row["packet_root"])?,
            slot: slot(&row["slot"])?,
            reviewer_reference: reference(&row["reviewer_reference"])?,
            courier_reference: reference(&row["courier_reference"])?,
            predecessor_batch_root: digest(&row["predecessor_batch_root"])?,
            verdict,
            summary: text(&row["summary"])?,
            passed_obligations,
            predecessor_dispositions: array(&row["predecessor_dispositions"])?
                .iter()
                .map(disposition)
                .collect::<Result<Vec<_>, _>>()?,
            supporting_originals,
            review_strategy: row
                .get("review_strategy")
                .map(review_strategy)
                .transpose()?,
            previous_result_root,
            correction_reason,
        },
        result: WorkPackageReviewResultV1 {
            open_findings,
            result_root: digest(&result["result_root"])?,
        },
    })
}
