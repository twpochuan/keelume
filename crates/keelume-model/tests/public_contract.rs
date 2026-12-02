use std::fmt::Debug;

use keelume_model::*;
use serde_json::Value;

const DIGEST: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const COMMIT: &str = "1111111111111111111111111111111111111111";

#[test]
fn operation_identity_requires_epoch_and_distinguishes_intent_stage() {
    use keelume_model::event::{OperationAddress, OperationKey};
    let input = serde_json::json!({
        "generation_id": DIGEST, "operation_epoch": 1, "operation_id": DIGEST,
    });
    let decode = |value: &Value| OperationKey::from_json(&serde_json::to_vec(value).unwrap());
    let first = decode(&input).unwrap();
    let mut later = input.clone();
    later["operation_epoch"] = serde_json::json!(2);
    assert_ne!(first, decode(&later).unwrap());
    for epoch in [
        Value::Null,
        serde_json::json!(0),
        serde_json::json!(-1),
        serde_json::json!(1.5),
        serde_json::json!("1"),
    ] {
        let mut invalid = input.clone();
        invalid["operation_epoch"] = epoch;
        assert!(decode(&invalid).is_err());
    }
    let mut missing = input.clone();
    missing.as_object_mut().unwrap().remove("operation_epoch");
    assert!(decode(&missing).is_err());
    let encoded = serde_json::to_string(&input).unwrap();
    let duplicate = encoded.replace(
        "\"operation_epoch\":1",
        "\"operation_epoch\":1,\"operation_epoch\":2",
    );
    assert!(OperationKey::from_json(duplicate.as_bytes()).is_err());
    let public = OperationAddress::Public(first.clone());
    let intent = OperationAddress::SaveIntent(first);
    assert_ne!(public, intent);
    for address in [public, intent] {
        let value = serde_json::to_value(&address).unwrap();
        assert_eq!(OperationAddress::from_value(value).unwrap(), address);
    }
    let mut unknown = serde_json::json!({"namespace":"public","operation":input});
    unknown["stage"] = serde_json::json!("save_intent");
    assert!(OperationAddress::from_value(unknown).is_err());
}

fn text(value: &str) -> ValidatedText {
    ValidatedText::new(value).expect("valid fixture text")
}

fn digest() -> Sha256Digest {
    Sha256Digest::new(DIGEST).expect("valid fixture digest")
}

fn commit() -> GitCommitId {
    GitCommitId::new(COMMIT).expect("valid fixture commit")
}

fn assert_contract<T>(value: &T, decode: impl Fn(&[u8]) -> Result<T, ModelError>)
where
    T: ModelValue + Eq + Debug,
{
    let canonical = value.to_canonical_json_v1().expect("canonical encode");
    let decoded = decode(&canonical).expect("canonical decode");
    assert_eq!(&decoded, value);

    let parsed: Value = serde_json::from_slice(&canonical).expect("canonical JSON value");
    let object = parsed.as_object().expect("record must be a JSON object");
    let first_key = object.keys().next().expect("record has fields").clone();

    let mut unknown = object.clone();
    unknown.insert("unknown_v1_field".into(), Value::Bool(true));
    let error = decode(&serde_json::to_vec(&Value::Object(unknown)).unwrap())
        .expect_err("unknown field must fail");
    assert_eq!(error.code, ErrorCode::InvalidWireShape);

    let mut missing = object.clone();
    missing.shift_remove(&first_key);
    let error = decode(&serde_json::to_vec(&Value::Object(missing)).unwrap())
        .expect_err("missing field must fail");
    assert_eq!(error.code, ErrorCode::InvalidWireShape);

    let canonical_text = String::from_utf8(canonical).expect("canonical UTF-8");
    let key_json = serde_json::to_string(&first_key).unwrap();
    let value_json = serde_json::to_string(&object[&first_key]).unwrap();
    let duplicate = format!("{{{key_json}:{value_json},{}", &canonical_text[1..]);
    let error = decode(duplicate.as_bytes()).expect_err("duplicate field must fail");
    assert_eq!(error.code, ErrorCode::InvalidWireShape);
}

#[test]
fn public_contract_round_trip() {
    let plan_ref = PlanRef {
        plan_id: PlanId::new("PLAN-1").unwrap(),
        revision: Revision::new(1).unwrap(),
    };
    let work_package_spec_ref = WorkPackageSpecRef {
        work_package_id: WorkPackageId::new("TASK-1").unwrap(),
        revision: Revision::new(2).unwrap(),
    };
    let requirement = RequirementClaim {
        id: RequirementId::new("R-1").unwrap(),
        title: text("Requirement"),
        kind: RequirementKind::Governance,
        owner_work_package_id: WorkPackageId::new("TASK-1").unwrap(),
    };
    let milestone = Milestone {
        id: MilestoneId::new("M-1").unwrap(),
        title: text("Milestone"),
        outcome: text("Observable outcome"),
        exit_conditions: vec![text("Exit")],
        work_package_ids: vec![WorkPackageId::new("TASK-1").unwrap()],
    };
    let dependency = ExecutionDependency {
        upstream_work_package_id: WorkPackageId::new("TASK-0").unwrap(),
        downstream_work_package_id: WorkPackageId::new("TASK-1").unwrap(),
        intent: text("Typed dependency"),
    };
    let acceptance = AcceptanceCriterion {
        id: AcceptanceId::new("AC-1").unwrap(),
        requirement_ids: vec![RequirementId::new("R-1").unwrap()],
        scenario: AcceptanceScenario::Integration,
        statement: text("Consumer observes the contract"),
    };
    let verification = VerificationDefinition {
        id: VerificationId::new("V-1").unwrap(),
        acceptance_ids: vec![AcceptanceId::new("AC-1").unwrap()],
        tier: VerificationTier::Targeted,
        procedure: text("Run the public contract test"),
    };
    let checkpoint = Checkpoint {
        sequence: Revision::new(3).unwrap(),
        summary: text("Checkpoint"),
        commit: Some(commit()),
    };
    let source = SourceRef {
        kind: SourceKind::CodexThread,
        locator: OpaqueLocator::new("thread:01").unwrap(),
        observed_digest: None,
    };
    let actor = ActorRef {
        session_id: ActorId::new("session-01").unwrap(),
        agent_id: None,
    };
    let git_head = GitHead::Branch {
        name: text("main"),
        commit: commit(),
    };
    let workspace = WorkspaceBinding {
        project_id: ProjectId::new("CPBN").unwrap(),
        canonical_root: OpaqueLocator::new("/canonical/root").unwrap(),
        implementation_root: OpaqueLocator::new("/implementation/root").unwrap(),
        git_common_dir: OpaqueLocator::new("/git/common").unwrap(),
        head: git_head.clone(),
        base_commit: commit(),
    };
    let review_finding = ReviewFinding {
        severity: FindingSeverity::Major,
        summary: text("Review finding"),
    };
    let object_ref = ObjectRef::WorkPackageSpecRevision {
        work_package_id: WorkPackageId::new("TASK-1").unwrap(),
        revision: Revision::new(2).unwrap(),
    };
    let action = AllowedAction {
        kind: AllowedActionKind::StartAttempt,
        subject: object_ref.clone(),
    };

    let project = Project {
        schema_version: ModelSchemaVersion::V1,
        id: ProjectId::new("CPBN").unwrap(),
        name: text("CPB Next"),
    };
    let survey = SurveyDraftRevision {
        schema_version: ModelSchemaVersion::V1,
        id: SurveyId::new("SURVEY-1").unwrap(),
        project_id: ProjectId::new("CPBN").unwrap(),
        revision: Revision::new(1).unwrap(),
        state: DeclarationState::Draft,
        body: text("Survey body"),
        sources: vec![source.clone()],
    };
    let plan = PlanRevision {
        schema_version: ModelSchemaVersion::V1,
        id: PlanId::new("PLAN-1").unwrap(),
        project_id: ProjectId::new("CPBN").unwrap(),
        revision: Revision::new(1).unwrap(),
        state: DeclarationState::Frozen,
        goal: text("Goal"),
        observable_success: vec![text("Success")],
        non_goals: vec![text("Non-goal")],
        constraints: vec![text("Constraint")],
        assumptions: vec![text("Assumption")],
        unacceptable_failures: vec![text("Failure")],
        requirements: vec![requirement.clone()],
        milestones: vec![milestone.clone()],
        execution_dependencies: vec![dependency.clone()],
        responsibility_contract: None,
        selected_frontier: vec![WorkPackageId::new("TASK-1").unwrap()],
        sources: vec![source.clone()],
    };
    let work_package = WorkPackage {
        schema_version: ModelSchemaVersion::V1,
        id: WorkPackageId::new("TASK-1").unwrap(),
        project_id: ProjectId::new("CPBN").unwrap(),
        title: text("WorkPackage"),
        kind: WorkPackageKind::Implementation,
    };
    let work_package_spec = WorkPackageSpecRevision {
        workset_policy: None,
        schema_version: ModelSchemaVersion::V1,
        work_package_id: WorkPackageId::new("TASK-1").unwrap(),
        revision: Revision::new(2).unwrap(),
        state: DeclarationState::Approved,
        goal: text("WorkPackage goal"),
        in_scope: vec![],
        out_of_scope: vec![],
        allowed_paths: vec![RepoRelativePath::new("crates/keelume-model").unwrap()],
        owned_requirements: vec![RequirementId::new("R-1").unwrap()],
        integration_outcome: None,
        acceptance: vec![acceptance.clone()],
        verifications: vec![verification.clone()],
        behavior_contract: None,
        semantic_inventory: Some(SemanticInventoryV1::Applicable {
            decisions: vec![SemanticDecisionV1 {
                id: SemanticDecisionId::new("SD-1").unwrap(),
                statement: text("Choose the authority boundary"),
                material_effects: vec![
                    SemanticMaterialEffectV1::Identity,
                    SemanticMaterialEffectV1::Authority,
                    SemanticMaterialEffectV1::Gate,
                    SemanticMaterialEffectV1::Receipt,
                    SemanticMaterialEffectV1::Mutation,
                    SemanticMaterialEffectV1::Error,
                    SemanticMaterialEffectV1::Eligibility,
                ],
                partitions: vec![SemanticPartitionV1 {
                    id: SemanticPartitionId::new("SP-1").unwrap(),
                    statement: text("Applicable path é"),
                    acceptance_ids: vec![AcceptanceId::new("AC-1").unwrap()],
                }],
            }],
            interactions: vec![SemanticInteractionV1 {
                id: SemanticInteractionId::new("SI-1").unwrap(),
                statement: text("Authority and witness interact"),
                participant_partition_ids: vec![SemanticPartitionId::new("SP-1").unwrap()],
                verification_ids: vec![VerificationId::new("V-1").unwrap()],
            }],
            interaction_selection_rationale: text("Selected material interaction"),
        }),
        stop_conditions: vec![],
    };
    let attempt = Attempt {
        schema_version: ModelSchemaVersion::V1,
        id: AttemptId::new("ATTEMPT-1").unwrap(),
        project_id: ProjectId::new("CPBN").unwrap(),
        plan: plan_ref.clone(),
        work_package_spec: work_package_spec_ref.clone(),
        workspace: workspace.clone(),
        base_commit: commit(),
        capsule_digest: digest(),
        allowed_paths: vec![RepoRelativePath::new("crates/keelume-model").unwrap()],
        codex_task_source: None,
        state: AttemptState::InProgress,
        checkpoint: Some(checkpoint.clone()),
        implementation_commit: None,
    };
    let finding = Finding {
        schema_version: ModelSchemaVersion::V1,
        id: FindingId::new("FINDING-1").unwrap(),
        work_package_id: WorkPackageId::new("TASK-1").unwrap(),
        attempt_id: None,
        category: FindingCategory::EdgeCase,
        severity: FindingSeverity::Minor,
        summary: text("Finding"),
        state: FindingState::Open,
        disposition_note: None,
    };
    let evidence = Evidence {
        schema_version: ModelSchemaVersion::V1,
        id: EvidenceId::new("EVIDENCE-1").unwrap(),
        work_package_id: WorkPackageId::new("TASK-1").unwrap(),
        verification_id: VerificationId::new("V-1").unwrap(),
        implementation_commit: commit(),
        definition_digest: digest(),
        procedure_digest: digest(),
        input_root: digest(),
        environment_digest: digest(),
        output_digest: digest(),
        hermetic: true,
        result: EvidenceResult::Pass,
        observation: None,
    };
    let review = ReviewResult {
        schema_version: ModelSchemaVersion::V1,
        id: ReviewId::new("REVIEW-1").unwrap(),
        subject: object_ref.clone(),
        candidate_digest: digest(),
        reviewer: actor.clone(),
        verdict: ReviewVerdict::ChangesRequested,
        findings: vec![review_finding.clone()],
    };
    let allowed_actions = AllowedActionSet {
        schema_version: ModelSchemaVersion::V1,
        actor: actor.clone(),
        context_digest: digest(),
        actions: vec![action.clone()],
    };

    assert_contract(&object_ref, ObjectRef::from_json_v1);
    assert_contract(&git_head, GitHead::from_json_v1);
    assert_contract(&project, Project::from_json_v1);
    assert_contract(&survey, SurveyDraftRevision::from_json_v1);
    assert_contract(&plan, PlanRevision::from_json_v1);
    assert_contract(&work_package, WorkPackage::from_json_v1);
    assert_contract(&work_package_spec, WorkPackageSpecRevision::from_json_v1);
    assert_contract(&attempt, Attempt::from_json_v1);
    assert_contract(&finding, Finding::from_json_v1);
    assert_contract(&evidence, Evidence::from_json_v1);
    assert_contract(&review, ReviewResult::from_json_v1);
    assert_contract(&allowed_actions, AllowedActionSet::from_json_v1);
    assert_contract(&plan_ref, PlanRef::from_json_v1);
    assert_contract(&work_package_spec_ref, WorkPackageSpecRef::from_json_v1);
    assert_contract(&requirement, RequirementClaim::from_json_v1);
    assert_contract(&milestone, Milestone::from_json_v1);
    assert_contract(&dependency, ExecutionDependency::from_json_v1);
    assert_contract(&acceptance, AcceptanceCriterion::from_json_v1);
    assert_contract(&verification, VerificationDefinition::from_json_v1);
    assert_contract(&checkpoint, Checkpoint::from_json_v1);
    assert_contract(&source, SourceRef::from_json_v1);
    assert_contract(&actor, ActorRef::from_json_v1);
    assert_contract(&workspace, WorkspaceBinding::from_json_v1);
    assert_contract(&review_finding, ReviewFinding::from_json_v1);
    assert_contract(&action, AllowedAction::from_json_v1);

    let work_package_spec_wire: Value =
        serde_json::from_slice(&work_package_spec.to_canonical_json_v1().unwrap()).unwrap();
    assert_eq!(work_package_spec_wire["integration_outcome"], Value::Null);
    assert_eq!(
        work_package_spec_wire["semantic_inventory"]["kind"],
        "applicable"
    );
    assert_eq!(work_package_spec_wire["in_scope"], Value::Array(vec![]));
    assert!(work_package_spec_wire.get("depends_on").is_none());

    let inventory = work_package_spec.semantic_inventory.as_ref().unwrap();
    assert_eq!(
        inventory.to_canonical_json_v1().unwrap(),
        r#"{"decisions":[{"id":"SD-1","material_effects":["identity","authority","gate","receipt","mutation","error","eligibility"],"partitions":[{"acceptance_ids":["AC-1"],"id":"SP-1","statement":"Applicable path é"}],"statement":"Choose the authority boundary"}],"interaction_selection_rationale":"Selected material interaction","interactions":[{"id":"SI-1","participant_partition_ids":["SP-1"],"statement":"Authority and witness interact","verification_ids":["V-1"]}],"kind":"applicable"}"#.as_bytes(),
    );
    assert_eq!(
        SemanticInventoryV1::NotApplicable {
            rationale: text("No material semantic split"),
            verification_witness_ids: vec![VerificationId::new("V-1").unwrap()],
        }
        .to_canonical_json_v1()
        .unwrap(),
        br#"{"kind":"not_applicable","rationale":"No material semantic split","verification_witness_ids":["V-1"]}"#,
    );

    let work_package_spec_bytes = work_package_spec.to_canonical_json_v1().unwrap();
    let mut missing_inventory: Value = serde_json::from_slice(&work_package_spec_bytes).unwrap();
    missing_inventory
        .as_object_mut()
        .unwrap()
        .shift_remove("semantic_inventory");
    let error =
        WorkPackageSpecRevision::from_json_v1(&serde_json::to_vec(&missing_inventory).unwrap())
            .expect_err("semantic_inventory is a required nullable key");
    assert_eq!(
        (error.code, error.path.as_str()),
        (ErrorCode::InvalidWireShape, "")
    );

    let mut wrong_nested_null: Value = serde_json::from_slice(&work_package_spec_bytes).unwrap();
    wrong_nested_null["semantic_inventory"]["decisions"][0]["partitions"][0]["acceptance_ids"] =
        Value::Null;
    let error =
        WorkPackageSpecRevision::from_json_v1(&serde_json::to_vec(&wrong_nested_null).unwrap())
            .expect_err("typed nested collection cannot be null");
    assert_eq!(error.code, ErrorCode::InvalidWireShape);
    assert_eq!(error.path.as_str(), "/semantic_inventory");

    let attempt_wire: Value =
        serde_json::from_slice(&attempt.to_canonical_json_v1().unwrap()).unwrap();
    assert_eq!(attempt_wire["codex_task_source"], Value::Null);
    assert_eq!(attempt_wire["implementation_commit"], Value::Null);
    assert_eq!(attempt_wire["workspace"]["head"]["kind"], "branch");

    let mut attempt_with_source = attempt.clone();
    attempt_with_source.codex_task_source = Some(source.clone());
    let encoded_with_source = String::from_utf8(
        attempt_with_source
            .to_canonical_json_v1()
            .expect("attempt source encode"),
    )
    .unwrap();
    let duplicate_nested = encoded_with_source.replacen(
        r#""kind":"codex_thread""#,
        r#""kind":"codex_thread","kind":"codex_thread""#,
        1,
    );
    let nested_shape = Attempt::from_json_v1(duplicate_nested.as_bytes())
        .expect_err("duplicate field in optional nested record must fail");
    assert_eq!(nested_shape.code, ErrorCode::InvalidWireShape);

    let finding_wire: Value =
        serde_json::from_slice(&finding.to_canonical_json_v1().unwrap()).unwrap();
    assert_eq!(finding_wire["attempt_id"], Value::Null);
    assert_eq!(finding_wire["disposition_note"], Value::Null);

    let evidence_wire: Value =
        serde_json::from_slice(&evidence.to_canonical_json_v1().unwrap()).unwrap();
    assert_eq!(evidence_wire["observation"], Value::Null);
    assert_eq!(evidence_wire["result"], "pass");

    assert_eq!(
        validate_declaration_transition(DeclarationState::Draft, DeclarationState::Frozen),
        Ok(()),
    );
    let typed_error =
        Project::from_json_v1(br#"{"schema_version":1,"id":"bad/id","name":"CPB Next"}"#)
            .expect_err("consumer receives typed validation error");
    assert_eq!(
        (typed_error.code, typed_error.path.as_str()),
        (ErrorCode::InvalidId, "/id")
    );
}
