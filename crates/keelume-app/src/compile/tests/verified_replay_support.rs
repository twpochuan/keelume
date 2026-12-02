#![allow(dead_code)]

use std::{
    fs::{self, OpenOptions},
    io::{BufWriter, Write},
    path::Path,
};

use keelume_engine::project_bootstrap::PreparedProjectBootstrapV1;
use keelume_engine::{ActiveSelection, BootstrapInitRequest, Compiler};
use keelume_model::canonical::{CanonicalJson, CanonicalPayload};
use keelume_model::declaration::DeclarationPayload;
use keelume_model::{
    DeclarationState, DeclaredRef, ExecutionDependency, Milestone, MilestoneId, ModelSchemaVersion,
    NG_PROTOCOL, ObjectRef, PlanId, PlanRef, PlanRevision, Project, ProjectId, RequirementClaim,
    RequirementId, RequirementKind, Revision, Sha256Digest, ValidatedText, WorkPackageId,
};
use keelume_store::{
    Store, StoreRoot, artifact::ArtifactDraft, ledger::EventDraft, lock::WriterLease,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

pub const SCALE_TASKS: usize = 1_000;
pub const SCALE_EVENTS: usize = 100_000;

pub fn scale_store() -> TempDir {
    let fixture = tempfile::tempdir().expect("scale Store root");
    let (store, mut lease) = initialized_project(
        StoreRoot::new(fixture.path().to_owned()),
        Project {
            schema_version: ModelSchemaVersion::V1,
            id: ProjectId::new("V01").expect("project id"),
            name: text("v0.1 scale"),
        },
        1,
    );
    // These declarations are compiler inputs, not live Planning-owner approvals.
    for (revision, state) in [
        (1, DeclarationState::Draft),
        (2, DeclarationState::Frozen),
        (3, DeclarationState::Approved),
    ] {
        publish(
            &store,
            &mut lease,
            DeclarationPayload::Plan(scale_plan(revision, state)),
            revision + 1,
        );
    }
    drop(lease);
    append_inert_events(fixture.path(), SCALE_EVENTS);
    let reopened = Store::open(StoreRoot::new(fixture.path().to_owned())).expect("strict open");
    let snapshot = reopened.replay_authority().expect("strict full replay");
    assert_eq!(snapshot.events.len(), SCALE_EVENTS);
    assert_eq!(snapshot.referenced_artifacts.len(), 4);
    let mut lease = reopened.acquire_writer().expect("cache rebuild lease");
    reopened
        .rebuild_cache(&mut lease, &snapshot)
        .expect("current cache rebuild");
    drop(lease);
    fixture
}

// Concrete compiler-fixture initialization uses the real Bootstrap policy. The
// pending form intentionally has one Project orphan and no referenced artifacts.
pub(super) fn pending_project(
    root: StoreRoot,
    project: Project,
    operation: u64,
) -> (Store, WriterLease, PreparedProjectBootstrapV1) {
    let request = BootstrapInitRequest::from_json(
        &serde_json::to_vec(&json!({
            "protocol": NG_PROTOCOL,
            "schema_version": 2,
            "generation_id": null,
            "operation_epoch": null,
            "project": project,
            "operation_id": digest(operation),
            "actor_reference": "compiler-fixture",
            "markdown_body": "# Project\n",
            "provenance": [],
        }))
        .expect("Bootstrap request bytes"),
    )
    .expect("Bootstrap request");
    let prepared = request.prepare().expect("Bootstrap preparation");
    let (store, lease) =
        Store::initialize(root, project_draft(&prepared)).expect("initialize Project orphan");
    (store, lease, prepared)
}

pub(super) fn initialized_project(
    root: StoreRoot,
    project: Project,
    operation: u64,
) -> (Store, WriterLease) {
    let (store, mut lease, prepared) = pending_project(root, project, operation);
    crate::test_support::planning::publish_aggregate_bootstrap_fixture(
        &store,
        &mut lease,
        &prepared,
        project_draft(&prepared),
    );
    (store, lease)
}

fn project_draft(prepared: &PreparedProjectBootstrapV1) -> ArtifactDraft {
    ArtifactDraft {
        protocol: prepared.protocol().to_owned(),
        generation_id: prepared.generation_id().clone(),
        work_package_candidate_publication: None,
        plan_candidate_publication: None,
        project_init: Some(prepared.project_init()),
        payload: prepared.declaration(),
        semantic_json: prepared.semantic_json().clone(),
        markdown_body: prepared.markdown_body().to_owned(),
    }
}

pub fn scale_selection() -> ActiveSelection {
    ActiveSelection {
        selected_plan: Some(PlanRef {
            plan_id: PlanId::new("P-SCALE").expect("plan id"),
            revision: Revision::new(3).expect("approved revision"),
        }),
        work_package_specs: Vec::new(),
    }
}

fn scale_plan(revision: u64, state: DeclarationState) -> PlanRevision {
    let work_packages = (1..=SCALE_TASKS)
        .map(|index| WorkPackageId::new(format!("T-{index:04}")).expect("work_package id"))
        .collect::<Vec<_>>();
    let requirements = work_packages
        .iter()
        .enumerate()
        .map(|(index, work_package)| RequirementClaim {
            id: RequirementId::new(format!("R-{:04}", index + 1)).expect("requirement id"),
            title: text(format!("Deliver scale WorkPackage {}", index + 1)),
            kind: RequirementKind::Behavior,
            owner_work_package_id: work_package.clone(),
        })
        .collect();
    let dependencies = work_packages
        .windows(2)
        .map(|pair| ExecutionDependency {
            upstream_work_package_id: pair[0].clone(),
            downstream_work_package_id: pair[1].clone(),
            intent: text("Scale chain"),
        })
        .collect();
    PlanRevision {
        schema_version: ModelSchemaVersion::V1,
        id: PlanId::new("P-SCALE").expect("plan id"),
        project_id: ProjectId::new("V01").expect("project id"),
        revision: Revision::new(revision).expect("revision"),
        state,
        goal: text("Compile one thousand WorkPackages"),
        observable_success: vec![text("The active query contains the scale graph")],
        non_goals: vec![text("Do not create WorkPackageSpecs")],
        constraints: vec![text("Use a deterministic chain")],
        assumptions: vec![text("The Store is local")],
        unacceptable_failures: vec![text("Do not omit an event")],
        requirements,
        milestones: vec![Milestone {
            id: MilestoneId::new("M-SCALE").expect("milestone id"),
            title: text("Scale milestone"),
            outcome: text("All scale WorkPackages compile"),
            exit_conditions: vec![text("All WorkPackages are represented")],
            work_package_ids: work_packages,
        }],
        execution_dependencies: dependencies,
        responsibility_contract: None,
        selected_frontier: vec![WorkPackageId::new("T-1000").expect("frontier")],
        sources: Vec::new(),
    }
}

fn publish(
    store: &Store,
    lease: &mut keelume_store::lock::WriterLease,
    payload: DeclarationPayload,
    operation: u64,
) {
    let semantic = Compiler::semantic_projection(&payload).expect("semantic projection");
    let subject = match &payload {
        DeclarationPayload::Plan(plan) => ObjectRef::PlanRevision {
            plan_id: plan.id.clone(),
            revision: plan.revision,
        },
        DeclarationPayload::Project(_)
        | DeclarationPayload::Survey(_)
        | DeclarationPayload::WorkPackageSpec(_) => {
            unreachable!("synthetic scale declarations are only Plans")
        }
    };
    store
        .publish_and_append(
            lease,
            ArtifactDraft {
                protocol: NG_PROTOCOL.to_owned(),
                generation_id: store.generation_id().clone(),
                work_package_candidate_publication: None,
                plan_candidate_publication: None,
                project_init: None,
                payload,
                semantic_json: CanonicalJson::new(semantic).expect("canonical semantic"),
                markdown_body: "# Scale declaration\n".to_owned(),
            },
            event(store, operation, subject),
        )
        .expect("publish scale declaration");
}

fn event(store: &Store, operation: u64, subject: ObjectRef) -> EventDraft {
    EventDraft {
        protocol: NG_PROTOCOL.to_owned(),
        generation_id: store.generation_id().clone(),
        operation_id: digest(operation),
        actor: DeclaredRef::new("engine-scale").expect("declared compiler fixture actor"),
        action: text("scale.publish.v1"),
        subjects: vec![subject],
        artifacts: Vec::new(),
        payload: CanonicalPayload::new(b"{\"schema_version\":1}".to_vec()).expect("payload"),
    }
}

fn append_inert_events(root: &Path, total: usize) {
    let ledger = root.join(".keelume/events.jsonl");
    let bytes = fs::read(&ledger).expect("read ledger prefix");
    let lines = bytes
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>();
    let last: Value =
        serde_json::from_slice(lines.last().expect("prefix event")).expect("decode prefix event");
    let protocol = last["protocol"].as_str().expect("new event protocol");
    assert_eq!(protocol, NG_PROTOCOL);
    let generation_id = last["generation_id"].as_str().expect("event generation");
    let actor = last["actor"].as_str().expect("declared event actor");
    let mut previous = last["event_digest"].clone();
    let output = OpenOptions::new()
        .append(true)
        .open(&ledger)
        .expect("open ledger append");
    let mut writer = BufWriter::new(output);
    for sequence in (lines.len() + 1)..=total {
        let payload = json!({"index":sequence,"schema_version":1});
        let draft = json!({
            "protocol":protocol,
            "generation_id":generation_id,
            "action":"scale.noop.v1",
            "actor":actor,
            "artifacts":[],
            "digest_kind":"keelume_event_draft_v1",
            "payload":payload,
            "schema_version":1,
            "subjects":[]
        });
        let mut stored = json!({
            "schema_version":1,
            "protocol":protocol,
            "generation_id":generation_id,
            "sequence":sequence,
            "previous_digest":previous,
            "operation_id":digest(40_000_000 + sequence as u64),
            "draft_digest":independent_root(&draft),
            "actor":actor,
            "action":"scale.noop.v1",
            "subjects":[],
            "artifacts":[],
            "payload":payload,
            "digest_kind":"keelume_stored_event_v1"
        });
        let event_digest = independent_root(&stored);
        stored
            .as_object_mut()
            .expect("stored event object")
            .remove("digest_kind");
        stored["event_digest"] = json!(event_digest);
        previous = stored["event_digest"].clone();
        writer
            .write_all(
                &keelume_model::canonicalize_json_value_v1(&stored).expect("canonical event"),
            )
            .expect("write event");
        writer.write_all(b"\n").expect("terminate event");
    }
    writer.flush().expect("flush ledger");
}

fn text(value: impl Into<String>) -> ValidatedText {
    ValidatedText::new(value).expect("validated text")
}

fn digest(value: u64) -> Sha256Digest {
    Sha256Digest::new(format!("sha256:{value:064x}")).expect("digest")
}

fn independent_root(value: &Value) -> String {
    let bytes = keelume_model::canonicalize_json_value_v1(value).expect("canonical root preimage");
    format!("sha256:{:x}", Sha256::digest(bytes))
}
