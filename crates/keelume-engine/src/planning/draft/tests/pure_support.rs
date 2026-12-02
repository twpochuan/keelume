//! Planning-local pure values; these are not published or acquired authority.
//! Paths and digests below are explicit observations, not durable byte evidence.

use crate::planning::draft::{
    HumanConfirmation, PlanningCommand, PlanningCommandEnvelope, PlanningStateRoot,
};
use keelume_model::{
    ActorId, ActorRef, DeclarationState, Milestone, MilestoneId, ModelSchemaVersion, OpaqueLocator,
    PlanId, PlanRef, PlanRevision, ProjectId, Revision, Sha256Digest, SourceKind, SourceRef,
    SurveyDraftRevision, SurveyId, ValidatedText, WorkPackageId,
};

pub fn envelope(
    operation: u64,
    expected_root: PlanningStateRoot,
    command: PlanningCommand,
    statement: &str,
) -> PlanningCommandEnvelope {
    PlanningCommandEnvelope {
        operation_id: digest_number(operation),
        actor: actor(),
        expected_root,
        confirmation: HumanConfirmation {
            actor: actor(),
            statement: text(statement),
        },
        command,
    }
}

pub fn actor() -> ActorRef {
    ActorRef {
        session_id: ActorId::new("session-A").unwrap(),
        agent_id: None,
    }
}

pub fn project_id() -> ProjectId {
    ProjectId::new("PROJECT").unwrap()
}

pub fn survey(id: &str, revision: u64, body: &str, sources: Vec<SourceRef>) -> SurveyDraftRevision {
    SurveyDraftRevision {
        schema_version: ModelSchemaVersion::V1,
        id: SurveyId::new(id).unwrap(),
        project_id: project_id(),
        revision: Revision::new(revision).unwrap(),
        state: DeclarationState::Draft,
        body: text(body),
        sources,
    }
}

pub fn plan(
    id: &str,
    revision: u64,
    state: DeclarationState,
    goal: &str,
    source: Option<SourceRef>,
    work_package: Option<&str>,
) -> PlanRevision {
    PlanRevision {
        schema_version: ModelSchemaVersion::V1,
        id: PlanId::new(id).unwrap(),
        project_id: project_id(),
        revision: Revision::new(revision).unwrap(),
        state,
        goal: text(goal),
        observable_success: vec![],
        non_goals: vec![],
        constraints: vec![],
        assumptions: vec![],
        unacceptable_failures: vec![],
        requirements: vec![],
        milestones: work_package
            .map(|work_package| Milestone {
                id: MilestoneId::new(format!("M-{work_package}")).unwrap(),
                title: text(format!("Milestone {work_package}")),
                outcome: text(format!("Outcome {work_package}")),
                exit_conditions: vec![text(format!("Exit {work_package}"))],
                work_package_ids: vec![WorkPackageId::new(work_package).unwrap()],
            })
            .into_iter()
            .collect(),
        execution_dependencies: vec![],
        responsibility_contract: None,
        selected_frontier: work_package
            .map(|work_package| WorkPackageId::new(work_package).unwrap())
            .into_iter()
            .collect(),
        sources: source.into_iter().collect(),
    }
}

pub fn source(locator: &str, digit: Option<char>) -> SourceRef {
    SourceRef {
        kind: SourceKind::CodexThread,
        locator: OpaqueLocator::new(locator).unwrap(),
        observed_digest: digit.map(digest_digit),
    }
}

pub fn text(value: impl Into<String>) -> ValidatedText {
    ValidatedText::new(value).unwrap()
}

pub fn digest_digit(digit: char) -> Sha256Digest {
    Sha256Digest::new(format!("sha256:{}", digit.to_string().repeat(64))).unwrap()
}

pub fn digest_number(value: u64) -> Sha256Digest {
    Sha256Digest::new(format!("sha256:{value:064x}")).unwrap()
}

pub fn plan_ref(id: &str, revision: u64) -> PlanRef {
    PlanRef {
        plan_id: PlanId::new(id).unwrap(),
        revision: Revision::new(revision).unwrap(),
    }
}

pub(super) fn artifact(
    command: &PlanningCommand,
    number: u64,
) -> keelume_model::artifact::PublishedArtifact {
    let payload = crate::planning::draft::codec::declaration_payload(command).unwrap();
    let semantic = crate::Compiler::semantic_projection(&payload).unwrap();
    keelume_model::artifact::PublishedArtifact {
        work_package_candidate_publication: None,
        plan_candidate_publication: None,
        project_init: None,
        reference: keelume_model::artifact::ArtifactRef {
            protocol: keelume_model::NG_PROTOCOL.to_owned(),
            generation_id: keelume_model::GenerationId::new(digest_number(999).as_str()).unwrap(),
            path: format!("plans/fixture/revisions/{number}.md"),
            raw_digest: digest_number(number),
            content_digest: digest_number(number + 10),
            semantic_digest: crate::compile::sha256(&semantic),
        },
        payload,
        semantic_json: keelume_model::canonical::CanonicalJson::new(semantic).unwrap(),
        markdown_body: "# Synthetic policy value\n".into(),
    }
}

pub(super) fn transition(
    state: &crate::planning::draft::PlanningState,
    command: &PlanningCommand,
    number: u64,
) -> crate::planning::draft::PlanningState {
    let transition = crate::planning::draft::reducer::validate_command(state, command).unwrap();
    let reference = crate::planning::draft::codec::declaration_payload(command)
        .map(|_| artifact(command, number).reference);
    crate::planning::draft::reducer::apply_transition(state, &transition, reference).unwrap()
}
