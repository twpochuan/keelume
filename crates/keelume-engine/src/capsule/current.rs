//! Declared-reference execution context from the one current Attempt policy.
//! No wire constructor, legacy actor conversion or lease issuance lives here.

use super::{CapsuleErrorCodeV1, CapsuleErrorV1, ExecutionRoleV1, roots};
use crate::attempt::live::{AttemptCurrentCutV1, AttemptCurrentEligibilityV1};
use keelume_model::workspace::CapsuleWorkspaceFactsV1;
use keelume_model::{
    AllowedAction, AllowedActionKind, AttemptId, AttemptState, DeclaredRef, GenerationId,
    GitCommitId, GitHead, ObjectRef, PlanRef, ProjectId, RepoRelativePath, Sha256Digest,
    WorkPackageSpecRef,
};
use serde::Serialize;
use serde_json::json;

/// Same-cut writable context, not a runtime capability. A serialized copy is
/// only a projection; Lease still requires the independent current owner facts.
#[derive(Debug, Serialize)]
pub struct CurrentExecutionCapsuleV1 {
    protocol: &'static str,
    schema_version: u64,
    project_id: ProjectId,
    generation_id: GenerationId,
    actor_reference: DeclaredRef,
    role: ExecutionRoleV1,
    attempt_id: AttemptId,
    attempt_state: AttemptState,
    cut: AttemptCurrentCutV1,
    plan_ref: PlanRef,
    work_package_spec_ref: WorkPackageSpecRef,
    work_package_qualification_root: Sha256Digest,
    active_root: Sha256Digest,
    attempt_record_root: Sha256Digest,
    binding_root: Sha256Digest,
    participant_basis_root: Sha256Digest,
    delivery_base: GitCommitId,
    workspace_receipt_root: Sha256Digest,
    workspace_head: GitHead,
    allowed_paths: Vec<RepoRelativePath>,
    latest_checkpoint_root: Option<Sha256Digest>,
    checkpoint: Option<crate::attempt::live::AttemptCheckpointContextV1>,
    allowed_actions: Vec<AllowedAction>,
    action_context_digest: Sha256Digest,
    capsule_digest: Sha256Digest,
}

impl CurrentExecutionCapsuleV1 {
    pub fn from_eligible(
        eligible: &AttemptCurrentEligibilityV1<'_>,
        workspace: &CapsuleWorkspaceFactsV1,
        actor: &DeclaredRef,
    ) -> Result<Self, CapsuleErrorV1> {
        let record = eligible.record();
        if actor != record.implementer_reference() {
            return Err(CapsuleErrorV1::local(
                CapsuleErrorCodeV1::AttemptMismatch,
                None,
            ));
        }
        eligible.validate_workspace(workspace).map_err(|_| {
            CapsuleErrorV1::local(CapsuleErrorCodeV1::WorkspaceIdentityMismatch, None)
        })?;
        let actions = [
            AllowedActionKind::CheckpointAttempt,
            AllowedActionKind::SubmitAttempt,
            AllowedActionKind::RecoverProject,
        ]
        .into_iter()
        .map(|kind| AllowedAction {
            kind,
            subject: ObjectRef::Attempt {
                attempt_id: record.id().clone(),
            },
        })
        .collect();
        let zero = Sha256Digest::new(format!("sha256:{}", "0".repeat(64))).expect("zero digest");
        let mut result = Self {
            protocol: keelume_model::NG_PROTOCOL,
            schema_version: 1,
            project_id: record.project_id().clone(),
            generation_id: record.generation_id().clone(),
            actor_reference: actor.clone(),
            role: ExecutionRoleV1::Implementer,
            attempt_id: record.id().clone(),
            attempt_state: record.state(),
            cut: eligible.cut().clone(),
            plan_ref: eligible.selected_plan().clone(),
            work_package_spec_ref: record.work_package_spec_ref().clone(),
            work_package_qualification_root: eligible.qualification_root().clone(),
            active_root: eligible.root().clone(),
            attempt_record_root: record.root().clone(),
            binding_root: record.binding_root().clone(),
            participant_basis_root: record.participant_basis().root().clone(),
            delivery_base: record.original_delivery_base().clone(),
            workspace_receipt_root: record.workspace().root().clone(),
            workspace_head: workspace.binding.head.clone(),
            allowed_paths: record.allowed_paths().to_vec(),
            latest_checkpoint_root: eligible.latest_checkpoint().map(|row| row.root().clone()),
            checkpoint: eligible
                .latest_checkpoint()
                .and_then(|row| row.checkpoint_context()),
            allowed_actions: actions,
            action_context_digest: zero.clone(),
            capsule_digest: zero,
        };
        let mut body = serde_json::to_value(&result).map_err(|_| {
            CapsuleErrorV1::local(CapsuleErrorCodeV1::CanonicalizationFailure, None)
        })?;
        let fields = body.as_object_mut().expect("capsule object");
        fields.remove("action_context_digest");
        fields.remove("capsule_digest");
        result.action_context_digest = roots::digest_value(&json!({
            "domain":"keelume.execution-action-context.v1", "context":body,
        }))?;
        result.capsule_digest = roots::digest_value(&json!({
            "domain":"keelume.execution-capsule.v1", "context":body,
            "action_context_digest":result.action_context_digest,
        }))?;
        Ok(result)
    }

    pub fn actor(&self) -> &DeclaredRef {
        &self.actor_reference
    }
    pub fn attempt_id(&self) -> &AttemptId {
        &self.attempt_id
    }
    pub fn cut(&self) -> &AttemptCurrentCutV1 {
        &self.cut
    }
    pub fn active_root(&self) -> &Sha256Digest {
        &self.active_root
    }
    pub fn record_root(&self) -> &Sha256Digest {
        &self.attempt_record_root
    }
    pub fn workspace_receipt_root(&self) -> &Sha256Digest {
        &self.workspace_receipt_root
    }
    pub fn workspace_head(&self) -> &GitHead {
        &self.workspace_head
    }
    pub fn allowed_actions(&self) -> &[AllowedAction] {
        &self.allowed_actions
    }
    pub fn action_context_digest(&self) -> &Sha256Digest {
        &self.action_context_digest
    }
    pub fn capsule_digest(&self) -> &Sha256Digest {
        &self.capsule_digest
    }
}

/// Failure of a pure projection from an already materialized reading.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CurrentExecutionSectionErrorV1 {
    ContextStale,
    InvalidSelector,
}

/// Materialized execution reading, separate from the minimal runtime context.
/// Only checked owner values can construct it; held copies confer no authority.
#[derive(Debug)]
pub struct CurrentExecutionContextV1 {
    capsule: CurrentExecutionCapsuleV1,
    startup: serde_json::Value,
    handoff: serde_json::Value,
    context_digest: Sha256Digest,
}

impl CurrentExecutionContextV1 {
    pub fn from_current(
        capsule: CurrentExecutionCapsuleV1,
        selected: &crate::planning::draft::SelectedApprovedPlanV2<'_>,
        qualified: &crate::work_package_spec::live::WorkPackageQualifiedApprovalV1,
        original: &crate::work_package_spec::live::WorkPackageResolvedApprovalOriginalV1,
        record: &crate::attempt::live::AttemptCurrentRecordV1,
        findings: &crate::attempt::live::AttemptFindingFactsV1,
    ) -> Result<Self, CapsuleErrorV1> {
        let approval = selected.approval();
        let work_package = original.record();
        // Cross-owner pairing, not another implementation of qualification.
        // A carried WorkPackage deliberately need not originate in the selected Plan.
        if capsule.plan_ref != approval.reference()
            || &capsule.plan_ref != qualified.selected_plan_ref()
            || &capsule.work_package_spec_ref != work_package.reference()
            || work_package.reference() != qualified.approved_ref()
            || capsule.work_package_qualification_root != *qualified.qualification_root()
            || capsule.attempt_record_root != *record.root()
            || &capsule.generation_id != selected.generation_id()
            || &capsule.generation_id != qualified.generation_id()
            || capsule.project_id != selected.project().id
            || &capsule.project_id != qualified.project_id()
            || work_package.artifact_reference() != qualified.artifact_reference()
        {
            return Err(CapsuleErrorV1::local(
                CapsuleErrorCodeV1::UpstreamAuthority,
                None,
            ));
        }
        let plan = approval
            .candidate()
            .map_err(|_| CapsuleErrorV1::local(CapsuleErrorCodeV1::UpstreamAuthority, None))?;
        let artifact = approval
            .artifact()
            .map_err(|_| CapsuleErrorV1::local(CapsuleErrorCodeV1::UpstreamAuthority, None))?;
        let spec = work_package.candidate();
        let startup = json!({
            "plan_goal":plan.goal,"plan_non_goals":plan.non_goals,
            "plan_constraints":plan.constraints,"work_package_outcome":spec.goal,
            "work_package_in_scope":spec.in_scope,"work_package_out_of_scope":spec.out_of_scope,
            "stop_conditions":spec.stop_conditions,
            "allowed_paths":record.allowed_paths(),"workset_policy":record.workset_policy(),
            "write_authorized":false,
            "rights":"observed allowed actions only; a current runtime lease and guard are required for ordinary writes"
        });
        let handoff = json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "kind":"execution_handoff","capsule":capsule,
            "selected_plan":{
                "reference":approval.reference(),"artifact":artifact.reference,
                "approval_coordinate":approval.coordinate(),"selection":selected.selection(),
                "declaration":plan,"markdown_body":artifact.markdown_body
            },
            "approved_work_package":{
                "reference":work_package.reference(),"origin_plan_ref":qualified.origin_plan_ref(),
                "artifact":work_package.artifact_reference(),"approval_receipt":original.approval_receipt(),
                "qualification":qualified.start_provenance().as_value(),
                "original_provenance":original.provenance().as_value(),
                "declaration":spec,"markdown_body":work_package.markdown_body(),
                "risk":work_package.risk(),"milestone_bindings":work_package.milestone_bindings()
            },
            "attempt":record.as_json(),"findings":findings,
            "write_authorized":false,"publication":"not_attempted",
            "limitations":["This immutable reading is not a lease, Accepted result or evidence admission. Reacquire current authority before a new operation."]
        });
        let context_digest = roots::digest_value(&json!({
            "domain":"keelume.execution-reading.v1","startup":startup,"handoff":handoff
        }))?;
        Ok(Self {
            capsule,
            startup,
            handoff,
            context_digest,
        })
    }

    pub fn context_digest(&self) -> &Sha256Digest {
        &self.context_digest
    }

    pub fn capsule_output(&self) -> serde_json::Value {
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "kind":"active_execution_capsule","capsule":self.capsule,
            "startup":self.startup,"context_digest":self.context_digest,
            "execution_handoff_request":{
                "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
                "generation_id":self.capsule.generation_id,"project_id":self.capsule.project_id,
                "actor_reference":self.capsule.actor_reference,"attempt_id":self.capsule.attempt_id,
                "mode":"active","role":"implementer","expected_context_digest":self.context_digest
            },
            "write_authorized":false,"publication":"not_attempted"})
    }

    pub fn handoff_output(&self) -> serde_json::Value {
        let mut result = self.handoff.clone();
        result["context_digest"] = json!(self.context_digest);
        result
    }

    /// Entry reading and exact navigation, never a summary of the declarations.
    /// Construction and the execution-reading.v1 preimage remain unchanged.
    pub fn overview_output(&self) -> serde_json::Value {
        let startup = json!({
            "plan_goal":self.startup["plan_goal"],
            "plan_non_goals":self.startup["plan_non_goals"],
            "work_package_outcome":self.startup["work_package_outcome"],
            "work_package_out_of_scope":self.startup["work_package_out_of_scope"],
            "stop_conditions":self.startup["stop_conditions"],
            "allowed_paths":self.startup["allowed_paths"],
            "workset_policy":self.startup["workset_policy"],
            "rights":self.startup["rights"],"write_authorized":false
        });
        // Every original is reachable through a root entry. The immediate
        // object members expose provenance and declarations without guessing
        // their names; larger arrays are fetched as complete original values.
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
        let selectors = [
            "/selected_plan/declaration/constraints",
            "/approved_work_package/declaration/in_scope",
        ];
        navigation.extend(selectors.iter().map(|value| (*value).to_owned()));
        navigation.sort();
        navigation.dedup();
        json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "kind":"execution_context_overview","context_digest":self.context_digest,
            "startup":startup,
            "continuation":{
                "delivery_base":self.handoff["attempt"]["delivery_base"],
                "baseline_root":self.handoff["attempt"]["baseline_root"],
                "lineage_attempt_ids":self.handoff["attempt"]["lineage_attempt_ids"],
                "checkpoint":self.handoff["capsule"]["checkpoint"]
            },
            "reference_base":"execution_handoff","navigation":navigation,
            "sections_request":{
                "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
                "generation_id":self.capsule.generation_id,"project_id":self.capsule.project_id,
                "actor_reference":self.capsule.actor_reference,"attempt_id":self.capsule.attempt_id,
                "mode":"active","role":"implementer","projection":"sections",
                "expected_context_digest":self.context_digest,"selectors":selectors
            },
            "write_authorized":false,"publication":"not_attempted",
            "limitations":[
                "Unloaded originals remain applicable; navigation is not satisfaction or an exemption.",
                "A null checkpoint does not establish that no unfinished responsibilities remain.",
                "This immutable reading is not a lease, Accepted result or evidence admission. Reacquire current authority before a new operation."
            ]
        })
    }

    /// Exact JSON pointers into the public handoff from this immutable reading.
    /// A held caller supplies this reading's digest; no source or lease is read.
    /// The entire batch is resolved before producing any successful output.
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
        // context_digest is a public response field, intentionally outside the
        // unchanged v1 preimage. Only an explicit root pointer copies the full
        // handoff; ordinary sections copy just their selected original values.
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
                    .map(|value| (pointer, value))
                    .ok_or(CurrentExecutionSectionErrorV1::InvalidSelector)
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "kind":"execution_context_sections","context_digest":self.context_digest,
            "reference_base":"execution_handoff",
            "sections":values.into_iter().map(|(pointer,value)| {
                json!({"pointer":pointer,"value":value})
            }).collect::<Vec<_>>(),
            "write_authorized":false,"publication":"not_attempted"
        }))
    }
}

fn pointer_token(value: &str) -> String {
    value.replace('~', "~0").replace('/', "~1")
}
