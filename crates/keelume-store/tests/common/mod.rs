#![allow(dead_code)]

use keelume_model::canonical::{CanonicalJson, CanonicalPayload};
use keelume_model::declaration::DeclarationPayload;
use keelume_model::{
    DeclarationState, DeclaredRef, GenerationId, ModelSchemaVersion, PlanId, PlanRevision, Project,
    ProjectId, Revision, Sha256Digest, SurveyDraftRevision, SurveyId, ValidatedText, WorkPackageId,
    WorkPackageSpecRevision,
};
use keelume_store::{artifact::ArtifactDraft, ledger::EventDraft};

// Low-level Store fixtures: the bootstrap Engine's generation derivation and
// owner authorization are tested separately, not inferred from this seed.
pub fn fixture_generation() -> GenerationId {
    GenerationId::new(format!("sha256:{}", "0".repeat(64))).unwrap()
}

pub fn initial_project() -> ArtifactDraft {
    project_draft("CPB Next", "# Project\n")
}

pub fn project_draft(name: &str, body: &str) -> ArtifactDraft {
    ArtifactDraft {
        protocol: keelume_model::NG_PROTOCOL.to_owned(),
        generation_id: fixture_generation(),
        work_package_candidate_publication: None,
        plan_candidate_publication: None,
        project_init: Some(keelume_model::artifact::ProjectInitBinding {
            operation_id: Sha256Digest::new(format!("sha256:{}", "1".repeat(64))).unwrap(),
            actor_reference: DeclaredRef::new("fixture/author").unwrap(),
            provenance: vec![],
        }),
        payload: DeclarationPayload::Project(Project {
            schema_version: ModelSchemaVersion::V1,
            id: ProjectId::new("CPBN").unwrap(),
            name: ValidatedText::new(name).unwrap(),
        }),
        semantic_json: CanonicalJson::new(br#"{"goal":"deliver","id":"CPBN"}"#.to_vec()).unwrap(),
        markdown_body: body.to_owned(),
    }
}

pub fn survey_draft(revision: u64) -> ArtifactDraft {
    ArtifactDraft {
        protocol: keelume_model::NG_PROTOCOL.to_owned(),
        generation_id: fixture_generation(),
        work_package_candidate_publication: None,
        plan_candidate_publication: None,
        project_init: None,
        payload: DeclarationPayload::Survey(SurveyDraftRevision {
            schema_version: ModelSchemaVersion::V1,
            id: SurveyId::new("S1").unwrap(),
            project_id: ProjectId::new("CPBN").unwrap(),
            revision: Revision::new(revision).unwrap(),
            state: DeclarationState::Draft,
            body: ValidatedText::new("survey body").unwrap(),
            sources: vec![],
        }),
        semantic_json: CanonicalJson::new(br#"{"id":"S1"}"#.to_vec()).unwrap(),
        markdown_body: "# Survey\n".to_owned(),
    }
}

pub fn plan_draft(revision: u64) -> ArtifactDraft {
    ArtifactDraft {
        protocol: keelume_model::NG_PROTOCOL.to_owned(),
        generation_id: fixture_generation(),
        work_package_candidate_publication: None,
        plan_candidate_publication: None,
        project_init: None,
        payload: DeclarationPayload::Plan(PlanRevision {
            schema_version: ModelSchemaVersion::V1,
            id: PlanId::new("P1").unwrap(),
            project_id: ProjectId::new("CPBN").unwrap(),
            revision: Revision::new(revision).unwrap(),
            state: DeclarationState::Draft,
            goal: ValidatedText::new("deliver").unwrap(),
            observable_success: vec![],
            non_goals: vec![],
            constraints: vec![],
            assumptions: vec![],
            unacceptable_failures: vec![],
            requirements: vec![],
            milestones: vec![],
            execution_dependencies: vec![],
            responsibility_contract: None,
            selected_frontier: vec![],
            sources: vec![],
        }),
        semantic_json: CanonicalJson::new(br#"{"id":"P1"}"#.to_vec()).unwrap(),
        markdown_body: "# Plan\n".to_owned(),
    }
}

pub fn work_package_spec_draft(revision: u64) -> ArtifactDraft {
    ArtifactDraft {
        protocol: keelume_model::NG_PROTOCOL.to_owned(),
        generation_id: fixture_generation(),
        work_package_candidate_publication: None,
        plan_candidate_publication: None,
        project_init: None,
        payload: DeclarationPayload::WorkPackageSpec(WorkPackageSpecRevision {
            workset_policy: None,
            schema_version: ModelSchemaVersion::V1,
            work_package_id: WorkPackageId::new("T1").unwrap(),
            revision: Revision::new(revision).unwrap(),
            state: DeclarationState::Draft,
            goal: ValidatedText::new("implement").unwrap(),
            in_scope: vec![],
            out_of_scope: vec![],
            allowed_paths: vec![],
            owned_requirements: vec![],
            integration_outcome: None,
            acceptance: vec![],
            verifications: vec![],
            behavior_contract: None,
            semantic_inventory: None,
            stop_conditions: vec![],
        }),
        semantic_json: CanonicalJson::new(br#"{"id":"T1"}"#.to_vec()).unwrap(),
        markdown_body: "# WorkPackage\n".to_owned(),
    }
}

pub fn event(operation_digit: char, action: &str) -> EventDraft {
    EventDraft {
        protocol: keelume_model::NG_PROTOCOL.to_owned(),
        generation_id: fixture_generation(),
        operation_id: Sha256Digest::new(format!(
            "sha256:{}",
            operation_digit.to_string().repeat(64)
        ))
        .unwrap(),
        actor: DeclaredRef::new("actor-1").unwrap(),
        action: ValidatedText::new(action).unwrap(),
        subjects: vec![],
        artifacts: vec![],
        payload: CanonicalPayload::new(br#"{"plan_id":"P1"}"#.to_vec()).unwrap(),
    }
}

pub fn event_number(operation: u64, action: &str) -> EventDraft {
    EventDraft {
        protocol: keelume_model::NG_PROTOCOL.to_owned(),
        generation_id: fixture_generation(),
        operation_id: Sha256Digest::new(format!("sha256:{operation:064x}")).unwrap(),
        actor: DeclaredRef::new("actor-1").unwrap(),
        action: ValidatedText::new(action).unwrap(),
        subjects: vec![],
        artifacts: vec![],
        payload: CanonicalPayload::new(br#"{"plan_id":"P1"}"#.to_vec()).unwrap(),
    }
}

// Read-only fixture snapshot: never follow a link while proving a refusal
// preserved regular binary bytes, directories, modes and link targets.
pub fn tree_manifest(
    root: &std::path::Path,
) -> std::collections::BTreeMap<
    std::path::PathBuf,
    (u32, Option<Vec<u8>>, Option<std::path::PathBuf>),
> {
    use std::os::unix::fs::MetadataExt;
    let mut entries = std::collections::BTreeMap::new();
    let mut pending = vec![root.to_owned()];
    while let Some(path) = pending.pop() {
        let metadata = path.symlink_metadata().unwrap();
        let relative = path.strip_prefix(root).unwrap().to_owned();
        let (bytes, link) = if metadata.file_type().is_symlink() {
            (None, Some(std::fs::read_link(&path).unwrap()))
        } else if metadata.is_dir() {
            for entry in std::fs::read_dir(&path).unwrap() {
                pending.push(entry.unwrap().path());
            }
            (None, None)
        } else {
            assert!(
                metadata.is_file(),
                "fixture snapshot only admits ordinary files/dirs/links"
            );
            (Some(std::fs::read(&path).unwrap()), None)
        };
        entries.insert(relative, (metadata.mode(), bytes, link));
    }
    entries
}
