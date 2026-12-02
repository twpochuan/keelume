use super::live::{
    WorkPackageBaselineChangeBindingsV1, WorkPackageBaselineChangeV1,
    WorkPackageCandidateRequestV1, WorkPackageCandidateRouteV1, WorkPackageCommitmentEquivalenceV1,
    WorkPackageConfirmationV1, WorkPackageEvolutionRequestV1,
};
use super::live_codec::{array, bytes, digest, number, object, payload, reference, string, text};
use super::{WorkPackageSpecErrorCodeV1 as Code, WorkPackageSpecErrorV1 as Error};
use keelume_model::Sha256Digest;
use keelume_model::canonical::CanonicalPayload;
use serde_json::{Value, json};

fn invalid(detail: impl Into<String>) -> Error {
    Error::live(Code::InvalidRequest, detail)
}

impl WorkPackageCandidateRequestV1 {
    pub fn from_json(input: &[u8]) -> Result<Self, Error> {
        let value = keelume_model::canonical::parse_json_strict(input)
            .map_err(|e| invalid(e.to_string()))?;
        let route = match value.get("route").and_then(serde_json::Value::as_str) {
            Some("work_package_save_draft") => WorkPackageCandidateRouteV1::SaveDraft,
            Some("work_package_freeze") => WorkPackageCandidateRouteV1::Freeze,
            Some("work_package_revise_frozen") => WorkPackageCandidateRouteV1::ReviseFrozen,
            Some("work_package_approve") => WorkPackageCandidateRouteV1::Approve,
            _ => return Err(invalid("unsupported live WorkPackage candidate route")),
        };
        let mut keys = vec![
            "protocol",
            "schema_version",
            "generation_id",
            "project_id",
            "operation_epoch",
            "operation_id",
            "route",
            "actor_reference",
            "author_reference",
            "confirmation",
            "expected_planning_root",
            "expected_work_package_root",
            "workspace_binding_digest",
            "plan_ref",
            "selection_event_digest",
            "previous",
            "candidate",
            "risk",
            "milestone_bindings",
            "markdown_body",
            "additional_contributions",
        ];
        if route == WorkPackageCandidateRouteV1::Approve {
            keys.push("approval");
        }
        if value.get("assessment_method").is_some() {
            keys.push("assessment_method");
        }
        if value.get("assessment_invocation").is_some() {
            keys.push("assessment_invocation");
        }
        if value.get("evolution").is_some() {
            keys.push("evolution");
        }
        if value.get("baseline_change").is_some() {
            if route != WorkPackageCandidateRouteV1::ReviseFrozen {
                return Err(invalid(
                    "baseline_change is only legal on work_package_revise_frozen",
                ));
            }
            keys.push("baseline_change");
        }
        let map = object(&value, &keys)?;
        if map["protocol"] != keelume_model::NG_PROTOCOL || number(&map["schema_version"])? != 2 {
            return Err(invalid("WorkPackage requires keelume/1 schema_version 2"));
        }
        let actor_reference = reference(&map["actor_reference"])?;
        let confirm = object(&map["confirmation"], &["actor_reference", "statement"])?;
        let confirmation = WorkPackageConfirmationV1 {
            actor_reference: reference(&confirm["actor_reference"])?,
            statement: text(&confirm["statement"])?,
        };
        if confirmation.actor_reference != actor_reference {
            return Err(invalid("confirmation actor differs from actor_reference"));
        }
        let risk = object(&map["risk"], &["flags", "rationale"])?;
        let flags = array(&risk["flags"])?
            .iter()
            .map(super::live_codec::risk_flag)
            .collect::<Result<Vec<_>, Error>>()?;
        let milestone_bindings = array(&map["milestone_bindings"])?
            .iter()
            .map(|value| {
                let row = object(value, &["definition_id", "verification_ids"])?;
                Ok(super::MilestoneVerificationBindingDraftV1 {
                    definition_id: digest(&row["definition_id"])?,
                    verification_ids: array(&row["verification_ids"])?
                        .iter()
                        .map(|id| {
                            keelume_model::VerificationId::new(string(id)?)
                                .map_err(|e| invalid(e.to_string()))
                        })
                        .collect::<Result<Vec<_>, Error>>()?,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let markdown_body = string(&map["markdown_body"])?.to_owned();
        if markdown_body.contains('\0') || markdown_body.chars().all(char::is_whitespace) {
            return Err(invalid(
                "WorkPackage Markdown must be nonblank and NUL-free",
            ));
        }
        let mut request = Self {
            protocol: keelume_model::NG_PROTOCOL.into(),
            schema_version: 2,
            generation_id: keelume_model::GenerationId::new(string(&map["generation_id"])?)
                .map_err(|e| invalid(e.to_string()))?,
            project_id: keelume_model::ProjectId::new(string(&map["project_id"])?)
                .map_err(|e| invalid(e.to_string()))?,
            operation_epoch: super::live_codec::operation_epoch(&map["operation_epoch"])?,
            operation_id: digest(&map["operation_id"])?,
            route,
            actor_reference,
            author_reference: reference(&map["author_reference"])?,
            confirmation,
            expected_planning_root: digest(&map["expected_planning_root"])?,
            expected_work_package_root: digest(&map["expected_work_package_root"])?,
            workspace_binding_digest: digest(&map["workspace_binding_digest"])?,
            plan_ref: keelume_model::PlanRef::from_json_v1(&bytes(&map["plan_ref"])?)
                .map_err(|e| invalid(e.to_string()))?,
            selection_event_digest: digest(&map["selection_event_digest"])?,
            previous: if map["previous"].is_null() {
                None
            } else {
                Some(
                    keelume_model::WorkPackageSpecRef::from_json_v1(&bytes(&map["previous"])?)
                        .map_err(|e| invalid(e.to_string()))?,
                )
            },
            candidate: keelume_model::WorkPackageSpecRevision::from_live_json_v1(&bytes(
                &map["candidate"],
            )?)
            .map_err(|e| invalid(e.to_string()))?,
            risk: super::WorkPackageSpecRiskDeclarationV1 {
                flags,
                rationale: text(&risk["rationale"])?,
            },
            milestone_bindings,
            markdown_body,
            additional_contributions: array(&map["additional_contributions"])?
                .iter()
                .map(|value| {
                    keelume_model::DeclaredContributionV1::from_json_v1(&bytes(value)?)
                        .map_err(|e| invalid(e.to_string()))
                })
                .collect::<Result<Vec<_>, Error>>()?,
            evolution: map.get("evolution").map(evolution).transpose()?,
            assessment_invocation: None,
            assessment_method: map
                .get("assessment_method")
                .map(|value| {
                    let method: keelume_model::AssessmentMethod =
                        serde::Deserialize::deserialize(value)
                            .map_err(|error: serde_json::Error| invalid(error.to_string()))?;
                    method
                        .validate()
                        .map_err(|error| invalid(error.to_string()))?;
                    Ok::<_, Error>(Box::new(method))
                })
                .transpose()?,
            baseline_change: map
                .get("baseline_change")
                .map(baseline_change)
                .transpose()?,
            approval: if route == WorkPackageCandidateRouteV1::Approve {
                Some(super::live_decision::approval(&map["approval"])?)
            } else {
                None
            },
        };
        if let Some(value) = map.get("assessment_invocation") {
            request.assessment_invocation = Some(Box::new(
                keelume_model::AssessmentInvocationV1::for_work(value, request.assessment_work())
                    .map_err(|error| invalid(error.to_string()))?,
            ));
        }
        request.declared_additions()?;
        Ok(request)
    }
    pub fn canonical_request(&self) -> Result<CanonicalPayload, Error> {
        payload(&json!(self))
    }
    pub fn request_digest(&self) -> Result<Sha256Digest, Error> {
        super::live_policy::digest(
            &json!({"algorithm":"keelume.work_package.request.v2","request":self}),
        )
    }
    pub fn candidate_content_root(&self) -> Result<Sha256Digest, Error> {
        content_root(
            &self.generation_id,
            &self.project_id,
            &self.plan_ref,
            super::live::WorkPackageCandidateContentV2::from_request(self),
        )
    }
    pub(super) fn declared_additions(
        &self,
    ) -> Result<Vec<keelume_model::DeclaredContributionV1>, Error> {
        if self.route == WorkPackageCandidateRouteV1::Approve {
            if !self.additional_contributions.is_empty() {
                return Err(invalid(
                    "approval cannot add unreviewed production contributions",
                ));
            }
            return Ok(Vec::new());
        }
        let target = keelume_model::DeclaredContributionTargetV1::CandidateContent {
            content_root: self.candidate_content_root()?,
        };
        for row in &self.additional_contributions {
            if row.source_operation_epoch != self.operation_epoch
                || row.source_operation_id != self.operation_id
                || row.target != target
            {
                return Err(invalid(
                    "contribution must bind this exact WorkPackage operation and content root",
                ));
            }
        }
        let mut additions = self.additional_contributions.clone();
        additions.push(keelume_model::DeclaredContributionV1 {
            declared_reference: self.author_reference.clone(),
            role: keelume_model::DeclaredContributionRoleV1::Preparer,
            source_operation_epoch: self.operation_epoch,
            source_operation_id: self.operation_id.clone(),
            target,
        });
        Ok(additions)
    }
}

pub(super) fn content_root(
    generation: &keelume_model::GenerationId,
    project: &keelume_model::ProjectId,
    plan: &keelume_model::PlanRef,
    content: super::live::WorkPackageCandidateContentV2<'_>,
) -> Result<Sha256Digest, Error> {
    let mut value = json!({"algorithm":"keelume.work_package.candidate-content.v1","generation_id":generation,"project_id":project,"plan_ref":plan,
        "candidate":content.candidate,"risk":content.risk,"milestone_bindings":content.milestone_bindings,"markdown_body":content.markdown_body});
    if let Some(evolution) = content.evolution {
        value["evolution"] = json!(evolution);
    }
    super::live_policy::digest(&value)
}

pub(super) fn current_metadata(
    value: &Value,
) -> Result<super::live::WorkPackageCurrentMetadataV2, Error> {
    let row = object(
        value,
        &[
            "artifact",
            "coordinate",
            "candidate_ref",
            "state",
            "route",
            "previous",
            "request_fingerprint",
            "actor_reference",
            "author_reference",
            "workspace_binding_digest",
            "plan_ref",
            "selection_coordinate",
            "selection_occurrence_root",
            "selection_event_digest",
            "risk",
            "milestone_bindings",
            "correspondence",
            "approval",
            "approval_declaration",
            "baseline_change",
        ],
    )?;
    let route = match string(&row["route"])? {
        "work_package_save_draft" => WorkPackageCandidateRouteV1::SaveDraft,
        "work_package_freeze" => WorkPackageCandidateRouteV1::Freeze,
        "work_package_revise_frozen" => WorkPackageCandidateRouteV1::ReviseFrozen,
        "work_package_approve" => WorkPackageCandidateRouteV1::Approve,
        _ => return Err(invalid("unknown current WorkPackage candidate route")),
    };
    let state = match string(&row["state"])? {
        "draft" => keelume_model::DeclarationState::Draft,
        "frozen" => keelume_model::DeclarationState::Frozen,
        "approved" => keelume_model::DeclarationState::Approved,
        _ => return Err(invalid("unsupported current WorkPackage declaration state")),
    };
    if (route == WorkPackageCandidateRouteV1::Approve)
        != (state == keelume_model::DeclarationState::Approved)
        || (route == WorkPackageCandidateRouteV1::SaveDraft)
            != (state == keelume_model::DeclarationState::Draft)
        || (route == WorkPackageCandidateRouteV1::Approve) != !row["approval"].is_null()
        || (route == WorkPackageCandidateRouteV1::Approve) != !row["approval_declaration"].is_null()
        || (!row["baseline_change"].is_null() && route != WorkPackageCandidateRouteV1::ReviseFrozen)
    {
        return Err(invalid(
            "current WorkPackage route, state or decision shape differs",
        ));
    }
    Ok(super::live::WorkPackageCurrentMetadataV2 {
        artifact: keelume_model::artifact::ArtifactRef::from_json(&bytes(&row["artifact"])?)
            .map_err(|error| invalid(error.to_string()))?,
        coordinate: super::live_codec::coordinate(&row["coordinate"])?,
        candidate_ref: super::live_review_wire::work_package_ref(&row["candidate_ref"])?,
        state,
        route,
        previous: if row["previous"].is_null() {
            None
        } else {
            Some(super::live_review_wire::work_package_ref(&row["previous"])?)
        },
        request_fingerprint: digest(&row["request_fingerprint"])?,
        actor_reference: reference(&row["actor_reference"])?,
        author_reference: reference(&row["author_reference"])?,
        workspace_binding_digest: digest(&row["workspace_binding_digest"])?,
        plan_ref: keelume_model::PlanRef::from_json_v1(&bytes(&row["plan_ref"])?)
            .map_err(|error| invalid(error.to_string()))?,
        selection_coordinate: super::live_codec::coordinate(&row["selection_coordinate"])?,
        selection_occurrence_root: digest(&row["selection_occurrence_root"])?,
        selection_event_digest: digest(&row["selection_event_digest"])?,
        risk: super::live_codec::risk(&row["risk"])?,
        milestone_bindings: super::live_codec::bindings(&row["milestone_bindings"])?,
        correspondence: if row["correspondence"].is_null() {
            None
        } else {
            Some(evolution(&row["correspondence"])?)
        },
        approval: if row["approval"].is_null() {
            None
        } else {
            Some(super::live_decision::current_approval(&row["approval"])?)
        },
        approval_declaration: if row["approval_declaration"].is_null() {
            None
        } else {
            Some(super::live_decision::approval(
                &row["approval_declaration"],
            )?)
        },
        baseline_change: if row["baseline_change"].is_null() {
            None
        } else {
            Some(super::live_decision::current_baseline_change(
                &row["baseline_change"],
            )?)
        },
    })
}

pub(super) fn evolution(value: &serde_json::Value) -> Result<WorkPackageEvolutionRequestV1, Error> {
    let map = object(value, &["baseline_approved", "equivalences"])?;
    let baseline_approved = if map["baseline_approved"].is_null() {
        None
    } else {
        Some(
            keelume_model::WorkPackageSpecRef::from_json_v1(&bytes(&map["baseline_approved"])?)
                .map_err(|e| invalid(e.to_string()))?,
        )
    };
    let equivalences = array(&map["equivalences"])?
        .iter()
        .map(|value| {
            let row = object(value, &["before_sources", "after_sources", "reason"])?;
            Ok(WorkPackageCommitmentEquivalenceV1 {
                before_sources: array(&row["before_sources"])?
                    .iter()
                    .map(digest)
                    .collect::<Result<Vec<_>, _>>()?,
                after_sources: array(&row["after_sources"])?
                    .iter()
                    .map(digest)
                    .collect::<Result<Vec<_>, _>>()?,
                reason: text(&row["reason"])?,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(WorkPackageEvolutionRequestV1 {
        baseline_approved,
        equivalences,
    })
}

fn baseline_change(value: &Value) -> Result<WorkPackageBaselineChangeV1, Error> {
    let map = object(value, &["bindings", "decision", "observed_revocations"])?;
    Ok(WorkPackageBaselineChangeV1 {
        bindings: baseline_bindings(&map["bindings"])?,
        decision: super::live_decision::decision(&map["decision"])?,
        observed_revocations: super::live_decision::revocations(&map["observed_revocations"])?,
    })
}
pub(super) fn baseline_bindings(
    value: &Value,
) -> Result<WorkPackageBaselineChangeBindingsV1, Error> {
    let b = object(
        value,
        &[
            "source_frozen_ref",
            "source_candidate_root",
            "source_plan_ref",
            "source_context_root",
            "target_plan_ref",
            "target_context_root",
            "source_selection_event_digest",
            "target_selection_event_digest",
            "selection_lineage_root",
            "target_candidate_root",
            "source_participant_basis_root",
            "target_participant_basis_root",
            "finding_batch_root",
            "responsibility_comparison_root",
        ],
    )?;
    let plan = |key: &str| {
        keelume_model::PlanRef::from_json_v1(&bytes(&b[key])?)
            .map_err(|e| Error::live(Code::InvalidRequest, e.to_string()))
    };
    Ok(WorkPackageBaselineChangeBindingsV1 {
        source_frozen_ref: keelume_model::WorkPackageSpecRef::from_json_v1(&bytes(
            &b["source_frozen_ref"],
        )?)
        .map_err(|e| Error::live(Code::InvalidRequest, e.to_string()))?,
        source_candidate_root: digest(&b["source_candidate_root"])?,
        source_plan_ref: plan("source_plan_ref")?,
        source_context_root: digest(&b["source_context_root"])?,
        target_plan_ref: plan("target_plan_ref")?,
        target_context_root: digest(&b["target_context_root"])?,
        source_selection_event_digest: digest(&b["source_selection_event_digest"])?,
        target_selection_event_digest: digest(&b["target_selection_event_digest"])?,
        selection_lineage_root: digest(&b["selection_lineage_root"])?,
        target_candidate_root: digest(&b["target_candidate_root"])?,
        source_participant_basis_root: digest(&b["source_participant_basis_root"])?,
        target_participant_basis_root: digest(&b["target_participant_basis_root"])?,
        finding_batch_root: digest(&b["finding_batch_root"])?,
        responsibility_comparison_root: digest(&b["responsibility_comparison_root"])?,
    })
}

impl super::live::WorkPackageCurrentV2 {
    /// Original public selection and Frozen review facts stay caller-selected.
    /// Only mechanical request fields are composed; original admission follows.
    pub fn candidate_intent_request(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        plan: &keelume_model::artifact::PublishedArtifact,
        project: &keelume_model::artifact::PublishedArtifact,
        value: &Value,
        epoch: keelume_model::OperationEpoch,
        workspace: &Sha256Digest,
        default_workset_policy: Option<&keelume_model::WorksetPolicyV1>,
    ) -> Result<WorkPackageCandidateRequestV1, Error> {
        let mut keys = vec![
            "protocol",
            "schema_version",
            "operation_id",
            "route",
            "actor_reference",
            "author_reference",
            "confirmation",
            "selected_plan",
            "previous",
            "candidate",
            "risk",
            "milestone_bindings",
            "markdown_body",
            "additional_contributions",
        ];
        let revise = value["route"] == "work_package_revise_frozen";
        if value["schema_version"] == 2 && value.get("assessment_method").is_some() {
            keys.push("assessment_method");
        }
        if value["schema_version"] == 2 && value.get("assessment_invocation").is_some() {
            keys.push("assessment_invocation");
        }
        if revise {
            keys.push("revision_basis");
        }
        if value.get("evolution").is_some() {
            keys.push("evolution");
        }
        if value.get("baseline_change").is_some() {
            keys.push("baseline_change");
        }
        object(value, &keys)?;
        if value["protocol"] != keelume_model::NG_PROTOCOL
            || !matches!(value["schema_version"].as_u64(), Some(1 | 2))
            || !matches!(
                value["route"].as_str(),
                Some(
                    "work_package_save_draft"
                        | "work_package_freeze"
                        | "work_package_revise_frozen"
                )
            )
        {
            return Err(invalid(
                "candidate intent requires keelume/1 schema 1 or 2 and a candidate route",
            ));
        }
        self.validate_selection(planning)?;
        let selected = planning
            .selected_approved()
            .map_err(|error| invalid(error.to_string()))?;
        // This is the exact public query plan facts.selection object, including
        // its occurrence. A re-selection of the same Plan is not substituted.
        let selection = json!({"selected_plan":selected.selection().selected_plan(),
            "coordinate":selected.selection().coordinate(),"occurrence_root":selected.selection().occurrence_root()});
        if value["selected_plan"] != selection {
            return Err(invalid(
                "selected Plan original differs from the current selection occurrence",
            ));
        }
        let mut request = value.clone();
        // The intention may explicitly select this work. A held work object
        // remains pinned. Complete requests always carry the resolved identity.
        if value.pointer("/assessment_invocation/work") == Some(&json!("this_work")) {
            request["assessment_invocation"]["work"] = json!({"kind":"work_package",
                "project_id":self.project.id,"generation_id":self.generation_id,
                "work_package_id":value["candidate"]["work_package_id"]});
        }
        if value["schema_version"] == 2 && value["candidate"].get("workset_policy").is_none() {
            let mut candidate = keelume_model::WorkPackageSpecRevision::from_live_json_v1(&bytes(
                &value["candidate"],
            )?)
            .map_err(|error| invalid(error.to_string()))?;
            if value["route"] == "work_package_freeze" {
                let previous =
                    keelume_model::WorkPackageSpecRef::from_json_v1(&bytes(&value["previous"])?)
                        .map_err(|error| invalid(error.to_string()))?;
                candidate.workset_policy = self
                    .record(&previous)
                    .ok_or_else(|| invalid("saved Draft predecessor is absent"))?
                    .candidate()
                    .workset_policy
                    .clone();
            } else {
                candidate.workset_policy = Some(
                    default_workset_policy
                        .ok_or_else(|| {
                            invalid("schema-2 omission requires observed workset defaults")
                        })?
                        .clone(),
                );
                super::state::normalize_workset_policy(&mut candidate)?;
            }
            // Fix the complete candidate before content and participant roots.
            // Explicit policy (including invalid null) bypasses this branch.
            request["candidate"] = json!(candidate);
        }
        request
            .as_object_mut()
            .expect("checked object")
            .remove("selected_plan");
        request
            .as_object_mut()
            .expect("checked object")
            .remove("revision_basis");
        request
            .as_object_mut()
            .expect("checked object")
            .remove("baseline_change");
        request["schema_version"] = json!(2);
        request["generation_id"] = json!(self.generation_id);
        request["project_id"] = json!(self.project.id);
        request["operation_epoch"] = json!(epoch);
        request["expected_planning_root"] = json!(planning.root());
        request["expected_work_package_root"] = json!(self.root);
        request["workspace_binding_digest"] = json!(workspace);
        request["plan_ref"] = json!(selected.selection().selected_plan());
        request["selection_event_digest"] = json!(
            planning
                .retained_selection_receipt()
                .map_err(|error| invalid(error.to_string()))?
                .event_digest
        );
        request["additional_contributions"] = json!([]);
        let provisional = WorkPackageCandidateRequestV1::from_json(&bytes(&request)?)?;
        if revise {
            let previous = provisional
                .previous()
                .ok_or_else(|| invalid("Frozen predecessor is absent"))?;
            let readiness = self.review_readiness(planning, previous)?;
            let expected = self.revision_subject(previous, &readiness)?;
            if value["revision_basis"] != expected {
                return Err(invalid(
                    "Frozen review/Finding original differs from selected predecessor",
                ));
            }
        }
        let target = json!({"kind":"candidate_content","content_root":provisional.candidate_content_root()?});
        let additions = array(&value["additional_contributions"])?
            .iter().map(|row| {
                object(row, &["declared_reference", "role"])?;
                Ok(json!({"declared_reference":row["declared_reference"],"role":row["role"],
                    "source_operation_epoch":epoch,"source_operation_id":provisional.operation_id(),"target":target}))
            }).collect::<Result<Vec<_>, Error>>()?;
        request["additional_contributions"] = json!(additions);
        if let Some(change) = value.get("baseline_change") {
            request["baseline_change"] = change.clone();
            let prepared = self.prepare_baseline_change_facts(planning, plan, project, &request)?;
            // Reuse the original rebase subject producer and its strict pin check.
            return WorkPackageCandidateRequestV1::prepare_baseline_change_subjects_json(
                prepared.request(),
            );
        }
        WorkPackageCandidateRequestV1::from_json(&bytes(&request)?)
    }
}
