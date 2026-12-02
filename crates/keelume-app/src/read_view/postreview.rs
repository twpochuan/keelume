//! Immutable postreview reader projections from one complete current reading.
//! Owner-typed inputs retain their policy; this leaf checks their shared cut and
//! renders held output without acquiring data or granting write authority.

use keelume_engine::attempt::live::AttemptCurrentCutV1;
use keelume_engine::capsule::current::CurrentExecutionSectionErrorV1;
use keelume_engine::{CapsuleErrorCodeV1, CapsuleErrorV1};
use keelume_model::{AttemptState, DeclaredRef, GenerationId, Sha256Digest};
use serde::Serialize;
use serde_json::json;
use sha2::{Digest as _, Sha256};

/// Canonical source coordinates carried by a read projection, never authority.
/// The App supplies the complete checked source boundary, not an old clock.
#[derive(Clone, Debug, Serialize)]
pub struct CurrentPostreviewReadPrefixV2 {
    pub generation_id: GenerationId,
    pub last_sequence: u64,
    pub last_digest: Sha256Digest,
    pub byte_boundary: u64,
}

/// Immutable postreview reading. Its context digest includes the actual fresh
/// evaluation time and every materialized fact; getters perform no acquisition.
#[derive(Debug)]
pub struct CurrentPostreviewContextV2 {
    handoff: serde_json::Value,
    context_digest: Sha256Digest,
}

impl CurrentPostreviewContextV2 {
    pub fn from_current(
        prefix: &CurrentPostreviewReadPrefixV2,
        cut: &AttemptCurrentCutV1,
        actor: &DeclaredRef,
        selected: &keelume_engine::planning::draft::SelectedApprovedPlanV2<'_>,
        original: &keelume_engine::work_package_spec::live::WorkPackageResolvedApprovalOriginalV1,
        qualified: Option<&keelume_engine::work_package_spec::live::WorkPackageQualifiedApprovalV1>,
        attempts: &keelume_engine::attempt::live::AttemptCurrentV2,
        record: &keelume_engine::attempt::live::AttemptCurrentRecordV1,
        findings: &keelume_engine::finding::live::FindingCurrentV1,
        finding_facts: Option<&keelume_engine::attempt::live::AttemptFindingFactsV1>,
        evidence_owner: &keelume_engine::evidence::live::EvidenceCurrentV1,
        evaluations: &[&keelume_engine::evidence::live_policy::EvidenceEvaluationV1<'_>],
        issue_gate: Option<&keelume_engine::planning::draft::IssueGateOutcomeV1>,
        release: &keelume_engine::release::live::ReleaseCurrentSnapshotV1,
    ) -> Result<Self, CapsuleErrorV1> {
        let invalid = || CapsuleErrorV1::local(CapsuleErrorCodeV1::UpstreamAuthority, None);
        let locator = record.effective_work_package_approval_original();
        let work_package = original.record();
        if !matches!(
            record.state(),
            AttemptState::ReviewPending | AttemptState::ChangesRequested | AttemptState::Accepted
        ) || prefix.last_sequence != cut.sequence
            || prefix.last_digest != cut.event_digest
            || &prefix.generation_id != record.generation_id()
            || &prefix.generation_id != selected.generation_id()
            || record.project_id() != &selected.project().id
            || original.provenance() != locator.provenance()
            || work_package.coordinate() != locator.approval_coordinate()
            || work_package.reference() != record.work_package_spec_ref()
            || attempts.root() != &cut.attempt_root
            || findings.root() != &cut.finding_root
            || release.cut().sequence() != cut.sequence
            || release.cut().event_digest() != &cut.event_digest
            || release.generation_id() != record.generation_id()
            || release.project_id() != record.project_id()
            || qualified.is_some_and(|q| {
                q.planning_root() != &cut.planning_root
                    || q.work_package_root() != &cut.work_package_root
            })
            || finding_facts.is_some_and(|f| {
                f.finding_root() != findings.root() || f.attempt_id() != Some(record.id())
            })
            || issue_gate.is_some_and(|gate| {
                gate.project_id() != record.project_id()
                    || gate.generation_id() != record.generation_id()
                    || gate.planning_root() != &cut.planning_root
            })
        {
            return Err(invalid());
        }
        let same_approval =
            qualified.is_some_and(|q| attempts.require_same_approval(record, q).is_ok());
        if !same_approval && !evaluations.is_empty() {
            return Err(invalid());
        }
        for evaluation in evaluations {
            let facts = evaluation.attempt_facts();
            if facts.cut() != cut
                || facts.attempt_id() != record.id()
                || facts.record_root() != record.root()
                || facts.binding_root() != record.binding_root()
                || facts.evidence_root() != evidence_owner.root()
                || facts.evaluation_time_ms() != release.evaluation_time_ms()
            {
                return Err(invalid());
            }
        }
        // An exact historical Attempt remains readable. Report the owner's
        // unique current source separately from that historical acceptance.
        let current_source = attempts
            .current_for_work_package(record.work_package_id())
            .map(|current| {
                json!({
                    "attempt_id":current.id(),"record_root":current.root(),
                    "binding_root":current.binding_root(),"state":current.state(),
                    "work_package_spec_ref":current.work_package_spec_ref(),
                    "is_requested_attempt":current.id() == record.id()
                })
            });
        let approval = selected.approval();
        let plan = approval.candidate().map_err(|_| invalid())?;
        let artifact = approval.artifact().map_err(|_| invalid())?;
        let evidence = evaluations
            .iter()
            .map(|value| value.as_json().map_err(|_| invalid()))
            .collect::<Result<Vec<_>, _>>()?;
        let finding_records = findings
            .current_records()
            .map(|row| {
                findings
                    .current_finding_json(row.id())
                    .expect("current Finding")
            })
            .collect::<Vec<_>>();
        let pending_runs = evidence_owner
            .pending_runs()
            .filter(|run| &run.request().attempt_id == record.id())
            .map(|run| run.as_json().map_err(|_| invalid()))
            .collect::<Result<Vec<_>, _>>()?;
        let mut pending_saves = Vec::new();
        let mut after = None;
        loop {
            let page = attempts
                .pending_saves_after(after.as_ref(), 256)
                .map_err(|_| invalid())?;
            if page.is_empty() {
                break;
            }
            after = page.last().map(|row| row.operation.clone());
            let end = page.len() < 256;
            pending_saves.extend(
                page.into_iter()
                    .filter(|row| record.lineage_attempt_ids().contains(&row.attempt_id)),
            );
            if end {
                break;
            }
        }
        let qualification = qualified.map(|q| json!({
            "approved_ref":q.approved_ref(),"artifact":q.artifact_reference(),
            "qualification_root":q.qualification_root(),"selected_plan_ref":q.selected_plan_ref(),
            "same_attempt_approval":same_approval
        }));
        let mut capsule = json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"kind":"postreview_capsule",
            "project_id":record.project_id(),"generation_id":record.generation_id(),
            "actor_reference":actor,"role":"observer","attempt_id":record.id(),
            "attempt_state":record.state(),"read_prefix":prefix,"source_cut":cut,
            "evaluation_time_ms":release.evaluation_time_ms(),"attempt_record_root":record.root(),
            "binding_root":record.binding_root(),"historical_accepted":record.accepted_review().is_some(),
            "current_source":current_source,
            "current_qualification":qualification,"ordinary_write_authorized":false,
            "lease":{"status":"unknown","reason":"runtime was not observed"},
            "release_ready":release.ready_for_reconciliation()
        });
        let capsule_digest = digest_value(&json!({
            "domain":"keelume.postreview-capsule.v2","capsule":capsule
        }))?;
        capsule["capsule_digest"] = json!(capsule_digest);
        let work_package_declaration = work_package.candidate();
        let startup = json!({
            "plan_goal":plan.goal,"plan_non_goals":plan.non_goals,
            "work_package_outcome":work_package_declaration.goal,
            "work_package_out_of_scope":work_package_declaration.out_of_scope,
            "stop_conditions":work_package_declaration.stop_conditions
        });
        let handoff = json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"kind":"postreview_handoff",
            "capsule":capsule,"startup":startup,"read_prefix":prefix,"evaluation_time_ms":release.evaluation_time_ms(),
            "selected_plan":{"reference":approval.reference(),"artifact":artifact.reference,
                "approval_coordinate":approval.coordinate(),"selection":selected.selection(),
                "declaration":plan,"markdown_body":artifact.markdown_body},
            "approved_work_package":{"reference":work_package.reference(),"origin_plan_ref":work_package.plan_ref(),
                "artifact":work_package.artifact_reference(),"approval_receipt":original.approval_receipt(),
                "original_provenance":original.provenance().as_value(),
                "declaration":work_package_declaration,"markdown_body":work_package.markdown_body(),
                "risk":work_package.risk(),"milestone_bindings":work_package.milestone_bindings()},
            "attempt":record.as_json(),
            "checkpoint":attempts.latest_lineage_checkpoint(record.id()).and_then(|row| row.checkpoint_context()),
            "work_package_qualification":qualification,
            "evidence":{"status":if evaluations.is_empty() {"not_evaluated"} else {"evaluated"},
                "reason":if !same_approval {Some("Attempt no longer has the same current qualified approval")}
                    else if evaluations.is_empty() {Some("no compatible retained manifest selection")}
                    else {None},
                "evaluations":evidence,"pending_runs":pending_runs},
            "findings":{"root":findings.root(),"attempt_facts":finding_facts,
                "attempt_facts_status":if finding_facts.is_some() {"evaluated"} else {"not_evaluated"},
                "current_records":finding_records},
            "release":release.as_json(),
            "issue_gate":issue_gate.map(|gate| gate.as_json()).unwrap_or_else(|| json!({
                "status":"not_evaluated","reason":"current_qualified_approval_unavailable"
            })),
            "issue_read_request":{
                "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"issue_read",
                "project_id":record.project_id(),"generation_id":record.generation_id(),
                "expected_planning_root":cut.planning_root,
                "selection":{"mode":"list","limit":64,"after":null}
            },
            "finding_read_request":{
                "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"finding_read",
                "project_id":record.project_id(),"generation_id":record.generation_id(),
                "selection":{"mode":"list","limit":64,"continuation":null}
            },
            "pending_saves":pending_saves,
            "pending_operations_request":{"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
                "generation_id":record.generation_id(),"project_id":record.project_id(),
                "selection":{"mode":"list","limit":64,"continuation":null}},
            "write_authorized":false,"publication":"not_attempted",
            "limitations":["Historical Accepted remains historical; current Evidence, Finding and Release conclusions are separate.",
                "Reading establishes no reviewer eligibility, evidence admission, lease or approval.",
                "Runtime was not observed; unknown lease status does not mean that no lease exists.",
                "Unloaded originals and pending responsibilities remain applicable."]
        });
        let context_digest = digest_value(&json!({
            "domain":"keelume.postreview-reading.v2","handoff":handoff
        }))?;
        Ok(Self {
            handoff,
            context_digest,
        })
    }

    pub fn context_digest(&self) -> &Sha256Digest {
        &self.context_digest
    }

    /// Consume a one-shot reading without retaining a duplicate full handoff.
    pub(crate) fn into_handoff_output(mut self) -> serde_json::Value {
        self.handoff["context_digest"] = json!(self.context_digest);
        self.handoff
    }

    pub fn handoff_output(&self) -> serde_json::Value {
        let mut output = self.handoff.clone();
        output["context_digest"] = json!(self.context_digest);
        output
    }

    pub fn capsule_output(&self) -> serde_json::Value {
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"kind":"postreview_capsule",
            "capsule":self.handoff["capsule"],"context_digest":self.context_digest,
            "read_prefix":self.handoff["read_prefix"],"evaluation_time_ms":self.handoff["evaluation_time_ms"],
            "write_authorized":false,"publication":"not_attempted"})
    }

    pub fn overview_output(&self) -> serde_json::Value {
        let mut navigation = vec![String::new(), "/context_digest".to_owned()];
        for (key, value) in self.handoff.as_object().expect("constructed handoff") {
            let pointer = format!("/{}", pointer_token(key));
            navigation.push(pointer.clone());
            if let Some(fields) = value.as_object() {
                navigation.extend(
                    fields
                        .keys()
                        .map(|key| format!("{pointer}/{}", pointer_token(key))),
                );
            }
        }
        navigation.sort();
        navigation.dedup();
        let selectors = [
            "/startup",
            "/work_package_qualification",
            "/approved_work_package/declaration",
            "/evidence",
            "/findings",
            "/release",
        ];
        // These are exact field projections, not a second eligibility policy.
        // Keep null and owner-supplied unknown/reasons; full records stay in H0.
        let mut assessment = Vec::new();
        let mut project = |pointer: String| {
            let value = self
                .handoff
                .pointer(&pointer)
                .expect("constructed postreview field");
            assessment.push(json!({"pointer":pointer,"value":value}));
        };
        for pointer in [
            "/attempt/state",
            "/capsule/historical_accepted",
            "/capsule/current_source",
            "/capsule/lease/status",
            "/capsule/lease/reason",
            "/evidence/status",
            "/evidence/reason",
            "/findings/attempt_facts_status",
            "/release/basis/ready",
            "/release/basis/finding_release_allowed",
        ] {
            project(pointer.to_owned());
        }
        if self.handoff["work_package_qualification"].is_null() {
            project("/work_package_qualification".to_owned());
        } else {
            project("/work_package_qualification/approved_ref".to_owned());
            project("/work_package_qualification/same_attempt_approval".to_owned());
        }
        for (i, evaluation) in self.handoff["evidence"]["evaluations"]
            .as_array()
            .expect("constructed evaluations")
            .iter()
            .enumerate()
        {
            project(format!("/evidence/evaluations/{i}/satisfied"));
            for (j, _) in evaluation["obligations"]
                .as_array()
                .expect("owner Evidence obligations")
                .iter()
                .enumerate()
            {
                for field in ["verification_id", "status", "reasons"] {
                    project(format!("/evidence/evaluations/{i}/obligations/{j}/{field}"));
                }
            }
        }
        if self.handoff["findings"]["attempt_facts"].is_null() {
            project("/findings/attempt_facts".to_owned());
        } else {
            for (i, _) in self.handoff["findings"]["attempt_facts"]["applicable"]
                .as_array()
                .expect("owner Attempt Finding entries")
                .iter()
                .enumerate()
            {
                for field in ["finding_id", "blocked_actions"] {
                    project(format!("/findings/attempt_facts/applicable/{i}/{field}"));
                }
            }
        }
        for (i, _) in self.handoff["release"]["basis"]["work_packages"]
            .as_array()
            .expect("owner Release work_packages")
            .iter()
            .enumerate()
        {
            for field in ["work_package_id", "ready", "block_reasons"] {
                project(format!("/release/basis/work_packages/{i}/{field}"));
            }
        }
        for (i, _) in self.handoff["release"]["basis"]["finding_facts"]["findings"]
            .as_array()
            .expect("owner Finding entries")
            .iter()
            .enumerate()
        {
            for field in ["finding_id", "status", "reason"] {
                project(format!("/release/basis/finding_facts/findings/{i}/{field}"));
            }
        }
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"kind":"postreview_context_overview",
            "context_digest":self.context_digest,"read_prefix":self.handoff["read_prefix"],
            "evaluation_time_ms":self.handoff["evaluation_time_ms"],
            "startup":self.handoff["startup"],"assessment":assessment,
            "finding_read_request":self.handoff["finding_read_request"],
            "continuation":{"delivery_base":self.handoff["attempt"]["delivery_base"],
                "binding":self.handoff["attempt"]["binding"],"attempt":"/attempt","checkpoint":"/checkpoint",
                "participant_basis":"/attempt","pending_responsibilities":"/pending_operations_request"},
            "reference_base":"postreview_handoff","navigation":navigation,
            "sections_request":{"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
                "generation_id":self.handoff["capsule"]["generation_id"],
                "project_id":self.handoff["capsule"]["project_id"],
                "actor_reference":self.handoff["capsule"]["actor_reference"],
                "attempt_id":self.handoff["capsule"]["attempt_id"],"mode":"postreview","role":"observer",
                "projection":"sections","expected_read_prefix":self.handoff["read_prefix"],"selectors":selectors},
            "write_authorized":false,"publication":"not_attempted",
            "limitations":self.handoff["limitations"]})
    }

    /// Exact all-or-nothing projections from this held reading. No I/O or clock.
    pub fn sections_output(
        &self,
        expected_context_digest: &Sha256Digest,
        selectors: &[String],
    ) -> Result<serde_json::Value, CurrentExecutionSectionErrorV1> {
        if expected_context_digest != &self.context_digest {
            return Err(CurrentExecutionSectionErrorV1::ContextStale);
        }
        if selectors.is_empty()
            || selectors
                .iter()
                .any(|value| !keelume_model::JsonPointer::is_valid(value))
        {
            return Err(CurrentExecutionSectionErrorV1::InvalidSelector);
        }
        let digest = json!(self.context_digest);
        let whole = selectors
            .iter()
            .any(String::is_empty)
            .then(|| self.handoff_output());
        let values = selectors
            .iter()
            .map(|pointer| {
                let value = match pointer.as_str() {
                    "" => whole.as_ref(),
                    "/context_digest" => Some(&digest),
                    _ => self.handoff.pointer(pointer),
                };
                value
                    .map(|value| json!({"pointer":pointer,"value":value}))
                    .ok_or(CurrentExecutionSectionErrorV1::InvalidSelector)
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(
            json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"kind":"postreview_context_sections",
            "context_digest":self.context_digest,"read_prefix":self.handoff["read_prefix"],
            "evaluation_time_ms":self.handoff["evaluation_time_ms"],"reference_base":"postreview_handoff",
            "sections":values,"write_authorized":false,"publication":"not_attempted"}),
        )
    }
}

fn digest_value(value: &serde_json::Value) -> Result<Sha256Digest, CapsuleErrorV1> {
    let invalid = || CapsuleErrorV1::local(CapsuleErrorCodeV1::CanonicalizationFailure, None);
    let value = serde_json::to_value(value).map_err(|_| invalid())?;
    let bytes = keelume_model::canonicalize_json_value_v1(&value).map_err(|_| invalid())?;
    Sha256Digest::new(format!("sha256:{:x}", Sha256::digest(&bytes))).map_err(|_| invalid())
}

fn pointer_token(value: &str) -> String {
    value.replace('~', "~0").replace('/', "~1")
}
