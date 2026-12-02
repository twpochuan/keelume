#![allow(dead_code)]

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use crate::planning::service::PlanningService;
use keelume_engine::{BootstrapInitRequest, PlanningState};
use keelume_git::{ProjectLocator, WorkspaceAuthority, WorkspaceRequest};
use keelume_model::{
    ActorId, ActorRef, DeclarationState, GitCommitId, Milestone, MilestoneId, ModelSchemaVersion,
    OpaqueLocator, PlanId, PlanRef, PlanRevision, Project, ProjectId, Revision, Sha256Digest,
    SourceKind, SourceRef, SurveyDraftRevision, SurveyId, ValidatedText, WorkPackageId,
};
use keelume_store::{
    Store, StoreRoot, artifact::ArtifactDraft, ledger::EventDraft, lock::WriterLease,
};
use serde_json::json;
use sha2::{Digest, Sha256};

pub struct Fixture {
    _temp: tempfile::TempDir,
    pub root: PathBuf,
    pub store: Store,
    pub lease: WriterLease,
    pub authority: WorkspaceAuthority,
    pub actor: ActorRef,
}

/// Opt-in declaration fixture. Historical callers retain the old absent bytes.
pub fn with_responsibilities(plan: PlanRevision) -> PlanRevision {
    use keelume_model::canonicalize_json_value_v1;
    let mut value = serde_json::to_value(&plan).unwrap();
    let text_digest =
        |text: &serde_json::Value| digest_bytes(&canonicalize_json_value_v1(text).unwrap());
    let mut refs = vec![json!({"kind":"goal"})];
    for section in [
        "observable_success",
        "non_goals",
        "constraints",
        "assumptions",
        "unacceptable_failures",
    ] {
        for text in value[section].as_array().unwrap() {
            refs.push(json!({"kind":"text","section":section,"text_digest":text_digest(text)}));
        }
    }
    for requirement in &plan.requirements {
        refs.push(json!({"kind":"requirement","requirement_id":requirement.id}));
    }
    for milestone in &plan.milestones {
        refs.push(json!({"kind":"milestone_outcome","milestone_id":milestone.id}));
        for text in &milestone.exit_conditions {
            refs.push(json!({"kind":"milestone_exit","milestone_id":milestone.id,"text_digest":text_digest(&json!(text))}));
        }
    }
    for edge in &plan.execution_dependencies {
        refs.push(json!({"kind":"dependency","upstream_work_package_id":edge.upstream_work_package_id,"downstream_work_package_id":edge.downstream_work_package_id}));
    }
    value["responsibility_contract"] = json!({"version":2,"guarantee_uses":[],"source_document_roles":[],"definitions":[{
        "id":"fixture-delivery","source_refs":refs,"owner_work_package_id":plan.milestones[0].work_package_ids[0],
        "required_support":{"kind":"all_work_packages"},
    }]});
    PlanRevision::from_json_v1(&serde_json::to_vec(&value).unwrap()).unwrap()
}

impl Fixture {
    pub fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("repo");
        init_repo(&root);
        let base = head(&root);
        let authority = WorkspaceAuthority::bind(WorkspaceRequest {
            locator: ProjectLocator {
                project_id: project_id(),
                canonical_root: root.clone(),
            },
            implementation_root: root.clone(),
            base_commit: base,
        })
        .unwrap();
        let (store, lease) = initialize_project(
            StoreRoot::new(root.clone()),
            Project {
                schema_version: ModelSchemaVersion::V1,
                id: project_id(),
                name: text("Planning fixture"),
            },
            "# Planning fixture\n",
            0,
        );
        Self {
            _temp: temp,
            root,
            store,
            lease,
            authority,
            actor: actor(),
        }
    }

    pub fn state(&self) -> PlanningState {
        PlanningService::load(&self.store).unwrap()
    }

    pub fn reopen(mut self) -> Self {
        drop(self.lease);
        self.store = Store::open(StoreRoot::new(self.root.clone())).unwrap();
        self.lease = self.store.acquire_writer().unwrap();
        self
    }

    pub fn artifact_paths(&self) -> Vec<String> {
        self.store
            .replay_authority()
            .unwrap()
            .referenced_artifacts
            .keys()
            .cloned()
            .collect()
    }

    pub fn ledger_bytes(&self) -> Vec<u8> {
        fs::read(self.root.join(".keelume/events.jsonl")).unwrap()
    }

    pub fn durable_manifest(&self) -> Vec<(String, Vec<u8>)> {
        let authority = self.root.join(".keelume");
        let mut manifest = Vec::new();
        collect_files(&authority, &authority, &mut manifest);
        manifest.retain(|(path, _)| !path.starts_with(".runtime/"));
        manifest.sort_by(|left, right| left.0.cmp(&right.0));
        manifest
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

pub fn digest_bytes(bytes: &[u8]) -> Sha256Digest {
    let digest = Sha256::digest(bytes);
    Sha256Digest::new(format!(
        "sha256:{}",
        digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    ))
    .unwrap()
}

/// Genuine Project-only bootstrap for local and foreign-Project test fixtures.
/// The literal declared actor is test input, never converted from an ActorRef.
pub fn initialize_project(
    root: StoreRoot,
    project: Project,
    markdown_body: &str,
    operation: u64,
) -> (Store, WriterLease) {
    let request = BootstrapInitRequest::from_json(
        &serde_json::to_vec(&json!({
            "schema_version": 2,
            "protocol": keelume_model::NG_PROTOCOL,
            "generation_id": null,
            "operation_epoch": null,
            "project": project,
            "operation_id": digest_number(operation),
            "actor_reference": "planning-fixture",
            "markdown_body": markdown_body,
            "provenance": [],
        }))
        .unwrap(),
    )
    .unwrap();
    let prepared = request.prepare().unwrap();
    let artifact = ArtifactDraft {
        protocol: prepared.protocol().to_owned(),
        generation_id: prepared.generation_id().clone(),
        work_package_candidate_publication: None,
        plan_candidate_publication: None,
        project_init: Some(prepared.project_init()),
        payload: prepared.declaration(),
        semantic_json: prepared.semantic_json().clone(),
        markdown_body: prepared.markdown_body().to_owned(),
    };
    let (store, mut lease) = Store::initialize(root, artifact.clone()).unwrap();
    publish_aggregate_bootstrap_fixture(&store, &mut lease, &prepared, artifact);
    (store, lease)
}

/// Aggregate Compiler fixture transport only. This does not initialize or
/// qualify a segmented six-owner Application authority.
pub fn publish_aggregate_bootstrap_fixture(
    store: &Store,
    lease: &mut WriterLease,
    prepared: &keelume_engine::project_bootstrap::PreparedProjectBootstrapV1,
    artifact: ArtifactDraft,
) {
    use keelume_model::current::{CurrentEventBodyV1, CurrentEventEnvelopeV1};
    let logical = prepared.current_payload().unwrap();
    let body = logical.to_body_payload().unwrap();
    let reference = keelume_model::canonical::ContentRefV1::new(
        digest_bytes(body.as_bytes()),
        body.as_bytes().len() as u64,
    )
    .unwrap();
    store
        .publish_content_v1(lease, &reference, &mut body.as_bytes())
        .unwrap();
    let wire = CurrentEventEnvelopeV1::new(&logical, reference).unwrap();
    store
        .publish_and_append(
            lease,
            artifact,
            EventDraft {
                protocol: prepared.protocol().to_owned(),
                generation_id: prepared.generation_id().clone(),
                operation_id: prepared.operation_id().clone(),
                actor: prepared.actor_reference().clone(),
                action: prepared.event_action(),
                subjects: prepared.event_subjects(),
                artifacts: Vec::new(),
                payload: wire.to_payload().unwrap(),
            },
        )
        .unwrap();
    let snapshot = store.replay_authority().unwrap();
    assert_eq!(snapshot.events.len(), 1);
    assert_eq!(snapshot.referenced_artifacts.len(), 1);
    assert!(snapshot.orphan_artifacts.is_empty());
    let envelope = CurrentEventEnvelopeV1::from_payload(&snapshot.events[0].payload).unwrap();
    let mut reader = store.read_content_v1(&envelope.body).unwrap();
    let mut bytes = Vec::new();
    while let Some(chunk) = reader.next_chunk().unwrap() {
        bytes.extend_from_slice(chunk.unverified_bytes());
    }
    reader.finish().unwrap();
    let decoded = envelope
        .resolve_body(CurrentEventBodyV1::from_json(&bytes).unwrap())
        .unwrap();
    assert_eq!(decoded, logical);
    let receipt = prepared
        .completed_receipt(&snapshot.events[0], &decoded, store.project_artifact())
        .unwrap();
    assert_eq!(
        snapshot.referenced_artifacts.get(&receipt.artifact().path),
        Some(receipt.artifact())
    );
}

pub fn init_repo(root: &Path) {
    fs::create_dir_all(root).unwrap();
    git(root, &["init", "-q", "-b", "main"]);
    git(root, &["config", "user.name", "CPB Test"]);
    git(
        root,
        &["config", "user.email", "keelume-test@example.invalid"],
    );
    fs::write(root.join("tracked.txt"), b"initial\n").unwrap();
    git(root, &["add", "tracked.txt"]);
    git(root, &["commit", "-q", "-m", "initial"]);
}

pub fn commit_file(root: &Path, name: &str, bytes: &[u8]) -> GitCommitId {
    fs::write(root.join(name), bytes).unwrap();
    git(root, &["add", name]);
    git(root, &["commit", "-q", "-m", name]);
    head(root)
}

pub fn head(root: &Path) -> GitCommitId {
    GitCommitId::new(git_text(root, &["rev-parse", "HEAD"])).unwrap()
}

pub fn git(root: &Path, args: &[&str]) {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("LC_ALL", "C")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

pub fn git_text(root: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("LC_ALL", "C")
        .output()
        .unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout)
        .unwrap()
        .trim_end()
        .to_owned()
}

fn collect_files(root: &Path, path: &Path, output: &mut Vec<(String, Vec<u8>)>) {
    for entry in fs::read_dir(path).unwrap() {
        let entry = entry.unwrap();
        let entry_path = entry.path();
        if entry_path.is_dir() {
            collect_files(root, &entry_path, output);
        } else {
            output.push((
                entry_path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned(),
                fs::read(entry_path).unwrap(),
            ));
        }
    }
}
