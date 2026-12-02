//! Planning request decoding and application use cases; domain gates remain in Engine.
use crate::read_view::PlanReviewPacketRequest;
use crate::review::input::PlanReviewPacketInput;
use serde_json::Value;

use crate::{AppOutput, OpenRequest, error::AppError};

/// Decode only the read packet schema; reference gates remain after source open.
pub fn prepare_review_packet(bytes: &[u8]) -> Result<PlanReviewPacketRequest, AppError> {
    let raw: PlanReviewPacketInput = decode(bytes)?;
    raw.validate_version()?;
    Ok(PlanReviewPacketRequest(raw))
}

#[derive(Clone, Copy, Debug)]
pub enum PlanningActionV1 {
    CandidatePrepare,
    SaveSurvey,
    SavePlan,
    Freeze,
    ReviewPacket,
    Revise,
    Approve,
    Select,
    ApprovalPrepare,
    SelectionPrepare,
    CommitmentPrepare,
    ParticipantStatement,
    ReviewRecord,
    ReviewCorrect,
    SubmissionPrepare,
    Readiness,
    IssueRecord,
    IssueChange,
    IssueDecisionPrepare,
    IssueCurrent,
    IssueList,
    IssueHistory,
}

/// Opaque preparation preserves the original pre-open validation order.
pub struct PlanningRequestV1 {
    body: PlanningRequestBody,
}

enum PlanningRequestBody {
    CandidatePrepare(Value),
    DeclaredMutation(crate::mutation::CurrentPlanMutationRequestV2),
    DeclaredRead(crate::review::input::DeclaredPlanReadInput),
    IssueRead {
        action: PlanningActionV1,
        request: keelume_engine::planning::draft::IssueReadRequestV1,
    },
    IssueDecisionPrepare(keelume_engine::planning::draft::IssueDecisionPreparationRequestV1),
    DecisionPrepare {
        route: keelume_engine::planning::draft::PlanDecisionRouteV1,
        selector: crate::review::input::DeclaredPlanReadInput,
        request: Option<serde_json::Map<String, Value>>,
    },
    CommitmentPrepare(crate::review::input::DeclaredPlanReadInput),
    SubmissionPrepare(crate::review::input::PlanSubmissionPrepareInputV1),
}

impl PlanningRequestV1 {
    /// Only delivered new-generation routes accept their strict owner wire.
    pub fn from_json_v1(action: PlanningActionV1, bytes: &[u8]) -> Result<Self, AppError> {
        use crate::mutation::CurrentPlanMutationRequestV2;
        use keelume_engine::planning::draft::{PlanCandidateRequestV1, PlanCandidateRouteV1};
        use keelume_engine::review::PlanReviewRouteV1;
        let body = match action {
            PlanningActionV1::CandidatePrepare => PlanningRequestBody::CandidatePrepare(
                keelume_model::canonical::parse_json_strict(bytes)?,
            ),
            PlanningActionV1::IssueRecord | PlanningActionV1::IssueChange => {
                let request = keelume_engine::planning::draft::IssueRequestV1::from_json(bytes)?;
                let route = if matches!(action, PlanningActionV1::IssueRecord) {
                    "issue_record"
                } else {
                    "issue_change"
                };
                if request.route() != route {
                    return Err(AppError::cli(
                        "invalid_request",
                        "Issue route differs from command",
                    ));
                }
                PlanningRequestBody::DeclaredMutation(CurrentPlanMutationRequestV2::Issue(request))
            }
            PlanningActionV1::IssueDecisionPrepare => PlanningRequestBody::IssueDecisionPrepare(
                keelume_engine::planning::draft::IssueDecisionPreparationRequestV1::from_json(
                    bytes,
                )?,
            ),
            PlanningActionV1::IssueCurrent
            | PlanningActionV1::IssueList
            | PlanningActionV1::IssueHistory => PlanningRequestBody::IssueRead {
                action,
                request: keelume_engine::planning::draft::IssueReadRequestV1::from_json(bytes)?,
            },
            PlanningActionV1::SavePlan | PlanningActionV1::Freeze | PlanningActionV1::Revise => {
                let request = PlanCandidateRequestV1::from_json(bytes)?;
                let expected = match action {
                    PlanningActionV1::SavePlan => PlanCandidateRouteV1::SaveDraft,
                    PlanningActionV1::Freeze => PlanCandidateRouteV1::Freeze,
                    _ => PlanCandidateRouteV1::ReviseFrozen,
                };
                if request.route() != expected {
                    return Err(AppError::cli(
                        "invalid_request",
                        "Plan request route differs from command",
                    ));
                }
                PlanningRequestBody::DeclaredMutation(CurrentPlanMutationRequestV2::Candidate(
                    request,
                ))
            }
            PlanningActionV1::ReviewRecord | PlanningActionV1::ReviewCorrect => {
                let request = crate::review::input::current_review_request(bytes)?;
                let expected = match action {
                    PlanningActionV1::ReviewRecord => PlanReviewRouteV1::Record,
                    _ => PlanReviewRouteV1::Correct,
                };
                if request.route() != expected {
                    return Err(AppError::cli(
                        "invalid_request",
                        "Review request route differs from command",
                    ));
                }
                PlanningRequestBody::DeclaredMutation(CurrentPlanMutationRequestV2::Review(request))
            }
            PlanningActionV1::Approve | PlanningActionV1::Select => {
                let request =
                    keelume_engine::planning::draft::PlanDecisionRequestV1::from_json(bytes)?;
                let expected = if matches!(action, PlanningActionV1::Approve) {
                    keelume_engine::planning::draft::PlanDecisionRouteV1::PlanApprove
                } else {
                    keelume_engine::planning::draft::PlanDecisionRouteV1::PlanSelect
                };
                if request.route() != expected {
                    return Err(AppError::cli(
                        "invalid_request",
                        "Plan decision route differs from command",
                    ));
                }
                PlanningRequestBody::DeclaredMutation(CurrentPlanMutationRequestV2::Decision(
                    request,
                ))
            }
            PlanningActionV1::ApprovalPrepare | PlanningActionV1::SelectionPrepare => {
                let mut value = keelume_model::canonical::parse_json_strict(bytes)?;
                let object = value.as_object_mut().ok_or_else(|| {
                    AppError::cli("invalid_request", "decision preparation must be an object")
                })?;
                let request = match object.remove("request") {
                    None | Some(Value::Null) => None,
                    Some(Value::Object(request)) => Some(request),
                    Some(_) => {
                        return Err(AppError::cli(
                            "invalid_request",
                            "decision preparation request must be an object or null",
                        ));
                    }
                };
                let selector = crate::review::input::DeclaredPlanReadInput::from_json(
                    &keelume_model::canonicalize_json_value_v1(&value)?,
                )?;
                if selector.packet_root.is_some() {
                    return Err(AppError::cli(
                        "invalid_request",
                        "decision preparation requires the complete candidate",
                    ));
                }
                let route = if matches!(action, PlanningActionV1::ApprovalPrepare) {
                    keelume_engine::planning::draft::PlanDecisionRouteV1::PlanApprove
                } else {
                    keelume_engine::planning::draft::PlanDecisionRouteV1::PlanSelect
                };
                PlanningRequestBody::DecisionPrepare {
                    route,
                    selector,
                    request,
                }
            }
            PlanningActionV1::CommitmentPrepare => PlanningRequestBody::CommitmentPrepare(
                crate::review::input::DeclaredPlanReadInput::from_json(bytes)?,
            ),
            PlanningActionV1::ReviewPacket | PlanningActionV1::Readiness => {
                PlanningRequestBody::DeclaredRead(
                    crate::review::input::DeclaredPlanReadInput::from_json(bytes)?,
                )
            }
            PlanningActionV1::SubmissionPrepare => PlanningRequestBody::SubmissionPrepare(
                crate::review::input::PlanSubmissionPrepareInputV1::from_json(bytes)?,
            ),
            _ => return Err(AppError::not_yet_migrated("NG-003", "planning route")),
        };
        Ok(Self { body })
    }
}

pub fn execute(roots: OpenRequest, request: PlanningRequestV1) -> Result<AppOutput, AppError> {
    match request.body {
        PlanningRequestBody::CandidatePrepare(value) => {
            super::service::current_candidate_prepare(roots, value)
        }
        PlanningRequestBody::DeclaredMutation(request) => {
            crate::mutation::execute_current_plan(roots, request)
        }
        PlanningRequestBody::DeclaredRead(input) => super::service::current_plan_read(roots, input),
        PlanningRequestBody::IssueRead { action, request } => {
            let mode = match action {
                PlanningActionV1::IssueCurrent => "current",
                PlanningActionV1::IssueList => "list",
                PlanningActionV1::IssueHistory => "history",
                _ => unreachable!("closed Issue read action"),
            };
            super::service::issue_read(roots, mode, request)
        }
        PlanningRequestBody::IssueDecisionPrepare(request) => {
            crate::mutation::current_issue_decision_prepare(roots, request)
        }
        PlanningRequestBody::DecisionPrepare {
            route,
            selector,
            request,
        } => crate::mutation::current_decision_prepare(roots, route, selector, request),
        PlanningRequestBody::CommitmentPrepare(input) => {
            super::service::current_commitment_prepare(roots, input)
        }
        PlanningRequestBody::SubmissionPrepare(input) => {
            crate::review::service::submission_prepare(roots, input)
        }
    }
}

/// Read-only full-original lookup; bootstrap keeps its original wire contract.
pub fn query_operation_json(roots: OpenRequest, bytes: &[u8]) -> Result<AppOutput, AppError> {
    let value = keelume_model::canonical::parse_json_strict(bytes)
        .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
    // Issue's subject/action fields belong to its own strict owner wire.
    // Detect its closed identity before Retirement/Attempt shape dispatch.
    if matches!(
        value.get("kind").and_then(Value::as_str),
        Some("issue_record" | "issue_change")
    ) || matches!(
        value.get("route").and_then(Value::as_str),
        Some("issue_record" | "issue_change")
    ) {
        return crate::mutation::query_current_plan_operation(
            roots,
            crate::mutation::CurrentPlanMutationRequestV2::Issue(
                keelume_engine::planning::draft::IssueRequestV1::from_json(bytes)?,
            ),
        );
    }
    if value["kind"] == "release_reconcile" {
        return crate::mutation::query_current_plan_operation(
            roots,
            crate::mutation::CurrentPlanMutationRequestV2::Release(
                keelume_engine::release::live::ReleaseReconcileRequestV1::from_json(bytes)?,
            ),
        );
    }
    if value["kind"] == "evidence_run" {
        let request = if value.get("raw_output_directory").is_some() {
            crate::evidence::run::VerificationRunRequestV1::from_json_v1(bytes)?.run
        } else {
            keelume_engine::evidence::live_wire::VerificationRunRequestV1::from_value(value)?
        };
        return crate::mutation::query_evidence_run_operation(roots, request);
    }
    // These owners have their own complete strict wires, without `route`.
    // A malformed owner request must never fall through to Bootstrap.
    if value.get("subject").is_some() || value.get("declaration").is_some() {
        return crate::mutation::query_current_plan_operation(
            roots,
            crate::mutation::CurrentPlanMutationRequestV2::Retirement(
                keelume_engine::project_bootstrap::BootstrapRetirementRequestV1::from_json(bytes)?,
            ),
        );
    }
    if value.get("finding_id").is_some() && value.get("action").is_some() {
        return crate::mutation::query_current_plan_operation(
            roots,
            crate::mutation::CurrentPlanMutationRequestV2::FindingChange(
                keelume_engine::finding::live::FindingChangeRequestV1::from_json(bytes)?,
            ),
        );
    }
    if value.get("action").is_some() {
        return crate::mutation::query_current_plan_operation(
            roots,
            crate::mutation::CurrentPlanMutationRequestV2::Attempt(
                keelume_engine::attempt::live::AttemptCurrentRequestV1::from_json(bytes)?,
            ),
        );
    }
    if value.get("finding_id").is_some() {
        return crate::mutation::query_current_plan_operation(
            roots,
            crate::mutation::CurrentPlanMutationRequestV2::Finding(
                keelume_engine::finding::live::FindingRecordRequestV1::from_json(bytes)?,
            ),
        );
    }
    match value.as_object().and_then(|object| object.get("route")) {
        Some(Value::String(route)) => {
            use crate::mutation::CurrentPlanMutationRequestV2;
            use crate::read_view::acquisition::CurrentRouteV2;
            let route = CurrentRouteV2::from_wire(route).ok_or_else(|| {
                AppError::not_yet_migrated(
                    "NG-003/NG-004/NG-006",
                    "query operation owner outside the current public profile",
                )
            })?;
            let request = match route {
                CurrentRouteV2::PlanCandidate(_) => CurrentPlanMutationRequestV2::Candidate(
                    keelume_engine::planning::draft::PlanCandidateRequestV1::from_json(bytes)?,
                ),
                CurrentRouteV2::PlanReview(_) => CurrentPlanMutationRequestV2::Review(
                    crate::review::input::current_review_request(bytes)?,
                ),
                CurrentRouteV2::PlanDecision(_) => CurrentPlanMutationRequestV2::Decision(
                    keelume_engine::planning::draft::PlanDecisionRequestV1::from_json(bytes)?,
                ),
                CurrentRouteV2::IssueRecord | CurrentRouteV2::IssueChange => {
                    CurrentPlanMutationRequestV2::Issue(
                        keelume_engine::planning::draft::IssueRequestV1::from_json(bytes)?,
                    )
                }
                CurrentRouteV2::WorkPackageCandidate(_) => CurrentPlanMutationRequestV2::WorkPackageCandidate(
                    keelume_engine::work_package_spec::live::WorkPackageCandidateRequestV1::from_json(bytes)?,
                ),
                CurrentRouteV2::WorkPackageReview(_) => {
                    let originals = crate::review::input::original_bytes(&value)?;
                    CurrentPlanMutationRequestV2::WorkPackageReview(
                        keelume_engine::work_package_spec::live::WorkPackageReviewRequestV1::from_json(
                            bytes, &originals,
                        )?,
                    )
                }
                CurrentRouteV2::AttemptStart
                | CurrentRouteV2::AttemptSaveIntent
                | CurrentRouteV2::AttemptSave
                | CurrentRouteV2::AttemptContinue
                | CurrentRouteV2::AttemptCheckpoint
                | CurrentRouteV2::AttemptSubmit
                | CurrentRouteV2::AttemptReview
                | CurrentRouteV2::AttemptResume
                | CurrentRouteV2::AttemptAbort
                | CurrentRouteV2::FindingRecord
                | CurrentRouteV2::FindingLinkCorrective
                | CurrentRouteV2::FindingResolve
                | CurrentRouteV2::FindingInvalidate
                | CurrentRouteV2::FindingCloseByHuman
                | CurrentRouteV2::FindingReopenByHuman
                | CurrentRouteV2::EvidenceRun
                | CurrentRouteV2::ReleaseReconcile
                | CurrentRouteV2::HistoryRetire => {
                    return Err(AppError::not_yet_migrated(
                        "NG-004",
                        "query operation for Attempt/Finding",
                    ));
                }
            };
            crate::mutation::query_current_plan_operation(roots, request)
        }
        Some(_) => Err(AppError::cli(
            "invalid_request",
            "operation route must be text",
        )),
        None => crate::project_bootstrap::query_operation(
            roots,
            crate::project_bootstrap::BootstrapRequest::from_json(bytes)?,
        ),
    }
}

fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, AppError> {
    serde_json::from_slice(bytes)
        .map_err(|error| AppError::cli("invalid_request", error.to_string()))
}

pub(crate) fn prepare_review_packet_value(
    value: Value,
) -> Result<PlanReviewPacketRequest, AppError> {
    let raw: PlanReviewPacketInput = serde_json::from_value(value)
        .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
    raw.validate_version()?;
    Ok(PlanReviewPacketRequest(raw))
}

#[derive(serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum IssueImpactSelection {
    Goal {
        plan: serde_json::Value,
    },
    Requirement {
        plan: serde_json::Value,
        requirement_id: String,
    },
    #[serde(rename = "ac")]
    Acceptance {
        work_package: serde_json::Value,
        acceptance_id: String,
    },
}
#[derive(serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum IssueTargetSelection {
    Plan {
        reference: serde_json::Value,
    },
    WorkPackageSpec {
        reference: serde_json::Value,
    },
    Attempt {
        attempt_id: String,
        submission_root: String,
    },
}
#[derive(serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum IssueReferenceSelection {
    Finding {
        finding_id: String,
        version_root: String,
    },
    PlanReviewFinding {
        candidate: serde_json::Value,
        result_root: String,
        finding_root: String,
    },
    WorkPackageReviewFinding {
        candidate: serde_json::Value,
        result_root: String,
        finding_root: String,
    },
}

/// One operation's already-acquired commitment facts. Repeated impact/link
/// selections reuse this same cut; nothing is persisted or reused across calls.
#[derive(Default)]
struct IssuePreparationFacts {
    plans: Vec<(
        keelume_model::PlanRef,
        keelume_engine::planning::draft::IssueCommitmentFactsV1,
    )>,
    work_packages: Vec<(
        keelume_model::WorkPackageSpecRef,
        keelume_engine::planning::draft::IssueCommitmentFactsV1,
    )>,
}
impl IssuePreparationFacts {
    fn plan<'a>(
        &'a mut self,
        source: &mut super::service::CurrentPlanSourceV2,
        reference: &keelume_model::PlanRef,
    ) -> Result<&'a keelume_engine::planning::draft::IssueCommitmentFactsV1, AppError> {
        if let Some(index) = self
            .plans
            .iter()
            .position(|(selected, _)| selected == reference)
        {
            return Ok(&self.plans[index].1);
        }
        let planning = source.view.initialized()?.planning.clone();
        let projection = source.view.acquire_issue_projection(
            &source.store,
            &planning,
            reference,
            &Default::default(),
        )?;
        let facts = match projection.issue_plan_commitment_facts(reference) {
            Ok(facts) => facts,
            Err(original_error) => {
                let Some(approved) = planning.approved(reference) else {
                    return Err(original_error.into());
                };
                let artifact = source
                    .view
                    .acquire_dependency(&source.store, approved.artifact_reference())?;
                let original = planning.resolve_approved(reference, artifact)?;
                projection.issue_plan_commitment_facts_with_original(&original)?
            }
        };
        self.plans.push((reference.clone(), facts));
        Ok(&self.plans.last().expect("inserted exact Plan").1)
    }
    fn work_package<'a>(
        &'a mut self,
        source: &mut super::service::CurrentPlanSourceV2,
        reference: &keelume_model::WorkPackageSpecRef,
    ) -> Result<&'a keelume_engine::planning::draft::IssueCommitmentFactsV1, AppError> {
        if let Some(index) = self
            .work_packages
            .iter()
            .position(|(selected, _)| selected == reference)
        {
            return Ok(&self.work_packages[index].1);
        }
        let owners = source.view.initialized()?;
        let facts = owners
            .work_package
            .issue_facts_for_reference(&owners.planning, reference)?
            .ok_or_else(|| {
                AppError::cli(
                    "prepare_binding_mismatch",
                    "selected WorkPackage commitment original is unavailable",
                )
            })?;
        self.work_packages.push((reference.clone(), facts));
        Ok(&self
            .work_packages
            .last()
            .expect("inserted exact WorkPackage")
            .1)
    }
    fn impact(
        &mut self,
        source: &mut super::service::CurrentPlanSourceV2,
        value: serde_json::Value,
    ) -> Result<serde_json::Value, AppError> {
        use keelume_engine::planning::draft::IssueImpactBindingV1 as Binding;
        use keelume_model::{AcceptanceId, PlanRef, RequirementId, WorkPackageSpecRef};
        let selected: IssueImpactSelection = serde_json::from_value(value)
            .map_err(|e| AppError::cli("invalid_request", e.to_string()))?;
        let candidates = match selected {
            IssueImpactSelection::Goal { plan } => {
                let reference =
                    PlanRef::from_json_v1(&keelume_model::canonicalize_json_value_v1(&plan)?)?;
                self.plan(source, &reference)?
                    .impact_bindings()
                    .into_iter()
                    .filter(|row| matches!(row, Binding::Goal { .. }))
                    .collect::<Vec<_>>()
            }
            IssueImpactSelection::Requirement {
                plan,
                requirement_id,
            } => {
                let reference =
                    PlanRef::from_json_v1(&keelume_model::canonicalize_json_value_v1(&plan)?)?;
                let id = RequirementId::new(requirement_id)?;
                self.plan(source, &reference)?.impact_bindings().into_iter()
                    .filter(|row| matches!(row, Binding::Requirement { requirement_id, .. } if requirement_id == &id)).collect::<Vec<_>>()
            }
            IssueImpactSelection::Acceptance {
                work_package,
                acceptance_id,
            } => {
                let reference = WorkPackageSpecRef::from_json_v1(
                    &keelume_model::canonicalize_json_value_v1(&work_package)?,
                )?;
                let id = AcceptanceId::new(acceptance_id)?;
                self.work_package(source, &reference)?.impact_bindings().into_iter()
                    .filter(|row| matches!(row, Binding::Acceptance { acceptance_id, .. } if acceptance_id == &id)).collect::<Vec<_>>()
            }
        };
        if candidates.len() != 1 {
            return Err(AppError::cli(
                "prepare_binding_mismatch",
                "selected Issue impact is absent or ambiguous",
            ));
        }
        Ok(serde_json::json!(&candidates[0]))
    }
    fn target(
        &mut self,
        source: &mut super::service::CurrentPlanSourceV2,
        value: serde_json::Value,
    ) -> Result<serde_json::Value, AppError> {
        use keelume_model::{AttemptId, PlanRef, Sha256Digest, WorkPackageSpecRef};
        let selected: IssueTargetSelection = serde_json::from_value(value)
            .map_err(|e| AppError::cli("invalid_request", e.to_string()))?;
        Ok(match selected {
            IssueTargetSelection::Plan { reference } => {
                let reference =
                    PlanRef::from_json_v1(&keelume_model::canonicalize_json_value_v1(&reference)?)?;
                serde_json::json!(self.plan(source, &reference)?.target())
            }
            IssueTargetSelection::WorkPackageSpec { reference } => {
                let reference = WorkPackageSpecRef::from_json_v1(
                    &keelume_model::canonicalize_json_value_v1(&reference)?,
                )?;
                serde_json::json!(self.work_package(source, &reference)?.target())
            }
            IssueTargetSelection::Attempt {
                attempt_id,
                submission_root,
            } => {
                let id = AttemptId::new(attempt_id)?;
                let pin = Sha256Digest::new(submission_root)?;
                let record = source
                    .view
                    .initialized()?
                    .attempt
                    .record(&id)
                    .ok_or_else(|| {
                        AppError::cli("unknown_attempt", "Issue target Attempt is absent")
                    })?;
                if record.submission_record().map(|row| row.root()) != Some(&pin) {
                    return Err(AppError::cli(
                        "prepare_binding_mismatch",
                        "selected Issue target submission differs",
                    ));
                }
                serde_json::json!({"kind":"attempt","work_package":record.work_package_spec_ref(),
                    "attempt_id":id,"submission_root":pin})
            }
        })
    }
    fn general(
        &mut self,
        source: &mut super::service::CurrentPlanSourceV2,
        value: &mut serde_json::Value,
    ) -> Result<(), AppError> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Link {
            binding: serde_json::Value,
            target: serde_json::Value,
        }
        let bindings = value
            .get("impact_bindings")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| {
                AppError::cli("invalid_request", "Issue impact_bindings must be an array")
            })?
            .clone();
        let links = value
            .get("links")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| AppError::cli("invalid_request", "Issue links must be an array"))?
            .clone();
        value["impact_bindings"] = serde_json::Value::Array(
            bindings
                .into_iter()
                .map(|row| self.impact(source, row))
                .collect::<Result<_, _>>()?,
        );
        value["links"] = serde_json::Value::Array(links.into_iter().map(|row| {
            let link: Link = serde_json::from_value(row).map_err(|e| AppError::cli("invalid_request", e.to_string()))?;
            Ok(serde_json::json!({"binding":self.impact(source, link.binding)?,"target":self.target(source, link.target)?}))
        }).collect::<Result<_, AppError>>()?);
        Ok(())
    }
}

fn prepare_issue_references(
    source: &super::service::CurrentPlanSourceV2,
    values: &serde_json::Value,
) -> Result<serde_json::Value, AppError> {
    use keelume_model::{FindingId, PlanRef, Sha256Digest, WorkPackageSpecRef};
    let owners = source.view.initialized()?;
    let rows = values
        .as_array()
        .ok_or_else(|| AppError::cli("invalid_request", "Issue references must be an array"))?;
    let mut result = Vec::with_capacity(rows.len());
    for row in rows {
        let selected: IssueReferenceSelection = serde_json::from_value(row.clone())
            .map_err(|e| AppError::cli("invalid_request", e.to_string()))?;
        let reference = match selected {
            IssueReferenceSelection::Finding {
                finding_id,
                version_root,
            } => owners.finding.issue_reference_for_version(
                &owners.planning,
                &FindingId::new(finding_id)?,
                &Sha256Digest::new(version_root)?,
            )?,
            IssueReferenceSelection::PlanReviewFinding {
                candidate,
                result_root,
                finding_root,
            } => {
                let candidate =
                    PlanRef::from_json_v1(&keelume_model::canonicalize_json_value_v1(&candidate)?)?;
                owners.review.issue_reference_for_result(
                    &owners.planning,
                    &candidate,
                    &Sha256Digest::new(result_root)?,
                    &Sha256Digest::new(finding_root)?,
                )?
            }
            IssueReferenceSelection::WorkPackageReviewFinding {
                candidate,
                result_root,
                finding_root,
            } => {
                let candidate = WorkPackageSpecRef::from_json_v1(
                    &keelume_model::canonicalize_json_value_v1(&candidate)?,
                )?;
                owners.work_package.issue_reference_for_result(
                    &owners.planning,
                    &candidate,
                    &Sha256Digest::new(result_root)?,
                    &Sha256Digest::new(finding_root)?,
                )?
            }
        }
        .ok_or_else(|| {
            AppError::cli(
                "prepare_binding_mismatch",
                "selected Issue reference original is unavailable or differs",
            )
        })?;
        result.push(serde_json::json!(reference));
    }
    Ok(serde_json::Value::Array(result))
}

/// Assemble current mechanical fields and exact semantic references for both
/// existing Issue variants, then use the original decision/Issue owner policy.
pub fn issue_prepare_json(
    roots: OpenRequest,
    action: &str,
    bytes: &[u8],
) -> Result<AppOutput, AppError> {
    use keelume_engine::planning::draft::{
        IssueDecisionPreparationRequestV1, IssueIdV1, IssueRequestV1, PlanAdmissionObservationV1,
    };
    use keelume_model::{DeclaredRef, Sha256Digest};
    use serde_json::{Value, json};
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Subject {
        issue_id: String,
        issue_root: String,
    }
    #[derive(serde::Deserialize)]
    #[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
    enum Intent {
        Record { record: Value },
        Change { subject: Subject, change: Value },
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        protocol: String,
        schema_version: u64,
        kind: String,
        operation_id: String,
        actor_reference: String,
        confirmation: String,
        intent: Intent,
        decision: Value,
        observed_revocations: Vec<Value>,
    }
    let input: Input = serde_json::from_value(keelume_model::canonical::parse_json_strict(bytes)?)
        .map_err(|e| AppError::cli("invalid_request", e.to_string()))?;
    let route = match &input.intent {
        Intent::Record { .. } => "record",
        Intent::Change { .. } => "change",
    };
    if input.protocol != keelume_model::NG_PROTOCOL
        || input.schema_version != 1
        || input.kind != "issue_operation_preparation"
        || action != route
    {
        return Err(AppError::cli(
            "invalid_request",
            "Issue preparation route or version differs",
        ));
    }
    let actor = DeclaredRef::new(input.actor_reference)?;
    let operation_id = Sha256Digest::new(input.operation_id)?;
    let mut source = super::service::CurrentPlanSourceV2::acquire_for_read(&roots)?;
    let result = (|| {
        source.view.require_settled()?;
        let owners = source.view.initialized()?.clone();
        let key = keelume_model::event::OperationKey {
            generation_id: source.store.generation_id().clone(),
            operation_epoch: owners.bootstrap.operation_epoch(),
            operation_id,
        };
        if source.has_public_or_phase_operation(&key)? {
            return Err(AppError::cli(
                "prepare_operation_already_recorded",
                "operation is known; recover with its complete original request",
            ));
        }
        let workspace = super::service::declared_binding_digest(&source.authority)?;
        let mut proposed = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "project_id":owners.planning.project().id,"generation_id":key.generation_id,
            "operation_epoch":key.operation_epoch,"operation_id":key.operation_id,"actor_reference":actor,
            "confirmation":{"actor_reference":actor,"statement":input.confirmation},
            "expected_planning_root":owners.planning.root(),"workspace_binding_digest":workspace,
            "decision":input.decision,"observed_revocations":input.observed_revocations});
        let mut facts = IssuePreparationFacts::default();
        let general_change = match input.intent {
            Intent::Record { mut record } => {
                match record.get("kind").and_then(Value::as_str) {
                    Some("general") => facts.general(&mut source, &mut record)?,
                    Some("reference_only") => {
                        record["references"] =
                            prepare_issue_references(&source, &record["references"])?
                    }
                    _ => {
                        return Err(AppError::cli(
                            "invalid_request",
                            "unsupported Issue record variant",
                        ));
                    }
                }
                proposed["route"] = json!("issue_record");
                proposed["record"] = record;
                false
            }
            Intent::Change {
                subject,
                mut change,
            } => {
                let id = IssueIdV1::new(subject.issue_id)?;
                let pin = Sha256Digest::new(subject.issue_root)?;
                if owners.planning.issue_current_root(&id)? != &pin {
                    return Err(AppError::cli(
                        "prepare_binding_mismatch",
                        "selected Issue changed; do not rebind the old change intent",
                    ));
                }
                let general = match change.get("kind").and_then(Value::as_str) {
                    Some("general") => {
                        let fields = change.pointer_mut("/change/fields").ok_or_else(|| {
                            AppError::cli("invalid_request", "general Issue change requires fields")
                        })?;
                        facts.general(&mut source, fields)?;
                        true
                    }
                    Some("reference_only") => {
                        let references =
                            change
                                .pointer_mut("/change/add_references")
                                .ok_or_else(|| {
                                    AppError::cli(
                                        "invalid_request",
                                        "reference Issue change requires add_references",
                                    )
                                })?;
                        *references = prepare_issue_references(&source, references)?;
                        false
                    }
                    _ => {
                        return Err(AppError::cli(
                            "invalid_request",
                            "unsupported Issue change variant",
                        ));
                    }
                };
                proposed["route"] = json!("issue_change");
                proposed["issue_id"] = json!(id);
                proposed["change"] = change;
                general
            }
        };
        let mut decision_preparation = Value::Null;
        let request = if general_change {
            let input = IssueDecisionPreparationRequestV1::from_json(
                &keelume_model::canonicalize_json_value_v1(&proposed)?,
            )?;
            let prepared = owners
                .planning
                .prepare_issue_decision(&input, source.view.source.cut().last_sequence)?;
            decision_preparation = prepared.as_json();
            if proposed["decision"].is_null() && prepared.requires_decision() {
                // The existing owner identifies the missing author decision.
                // This is a subject proposal, never an executable request or
                // full admission result. The ordinary writer remains unchanged.
                return Ok(AppOutput::new(
                    json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
                    "kind":"issue_operation_preparation","status":"requires_decision",
                    "request":null,"decision_preparation":decision_preparation,"missing_inputs":["decision"],
                    "write_authorized":false,"publication":"not_attempted",
                    "limitations":["This proposed subject has not passed complete Issue admission.",
                        "Supply the real decision original and prepare again before using the ordinary writer."]}),
                ));
            }
            prepared.request_template().cloned().ok_or_else(|| {
                AppError::cli(
                    "invalid_request",
                    "Issue decision preparation did not supply its complete request",
                )
            })?
        } else {
            IssueRequestV1::from_json(&keelume_model::canonicalize_json_value_v1(&proposed)?)?
        };
        // The typed template supplied admission input above. Its display copy
        // need not repeat the complete request in a successful response.
        if let Some(display) = decision_preparation.as_object_mut() {
            display.remove("request_template");
        }
        let mutation_facts = super::service::prepare_issue_mutation_facts(
            &source.store,
            &mut source.view,
            &request,
            facts.plans,
        )?;
        let now = crate::mutation::current_admission_time()?;
        let observation = PlanAdmissionObservationV1::new(
            now,
            source.view.source.cut().last_sequence,
            source
                .view
                .source
                .cut()
                .last_digest
                .clone()
                .ok_or_else(|| {
                    AppError::cli("invalid_authority", "Issue requires initialized source")
                })?,
        );
        owners
            .planning
            .prepare_issue(&request, &workspace, observation, &mutation_facts)?;
        Ok(AppOutput::new(
            json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "kind":"issue_operation_preparation","status":"prepared","request":request,"decision_preparation":decision_preparation,
            "write_authorized":false,"publication":"not_attempted",
            "limitations":["Exact semantic selections and decision originals remain author choices, not derived authority.",
                "The normal Issue writer rechecks fresh state and decision time.",
                "Preparation does not reserve the operation or replace complete-original recovery."]}),
        ))
    })();
    source.finish_read(result)
}
