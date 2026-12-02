use crate::test_support::planning as support;

use keelume_engine::PlanningErrorCode;
use keelume_model::{DeclarationState, PlanRef, Revision};

fn plan_source_endpoint<'a>(
    bundle: &'a serde_json::Value,
    reference: &serde_json::Value,
) -> &'a [serde_json::Value] {
    use serde_json::{Value, json};
    use std::collections::{BTreeMap, BTreeSet};
    let hash = |value: &Value| {
        json!(support::digest_bytes(
            &keelume_model::canonicalize_json_value_v1(value).unwrap()
        ))
    };
    assert_eq!(bundle["encoding"], "plan-commitment-source-bundle-v3");
    assert_eq!(bundle.as_object().unwrap().len(), 3);
    let mut assignments = BTreeMap::new();
    let mut previous = None;
    for entry in bundle["assignments"].as_array().unwrap() {
        assert_eq!(entry.as_object().unwrap().len(), 2);
        let root = entry["assignment_root"].as_str().unwrap();
        assert!(previous.is_none_or(|previous| previous < root));
        previous = Some(root);
        let original = &entry["assignment"];
        assert_eq!(original.as_object().unwrap().len(), 3);
        assert_eq!(
            entry["assignment_root"],
            hash(&json!({"algorithm":"keelume.plan.source-assignment.v1",
            "owner_work_package_id":original["owner_work_package_id"],"required_support":original["required_support"],"scope":original["scope"]}))
        );
        assignments.insert(root, original);
    }
    let mut used = BTreeSet::new();
    let mut previous = None;
    for endpoint in bundle["endpoints"].as_array().unwrap() {
        assert_eq!(endpoint.as_object().unwrap().len(), 2);
        let root = endpoint["endpoint_root"].as_str().unwrap();
        assert!(previous.is_none_or(|previous| previous < root));
        previous = Some(root);
        let sources = endpoint["sources"].as_array().unwrap();
        assert!(
            sources
                .windows(2)
                .all(|pair| pair[0]["id"].as_str().unwrap() < pair[1]["id"].as_str().unwrap())
        );
        for source in sources {
            assert_eq!(source.as_object().unwrap().len(), 4);
            assert_eq!(
                source["id"],
                hash(
                    &json!({"algorithm":"keelume.plan.commitment-source-id.v1","key":source["key"]})
                )
            );
            assert_eq!(
                source["root"],
                hash(
                    &json!({"algorithm":"keelume.plan.commitment-source.v2","key":source["key"],"content":source["content"]})
                )
            );
            if source["key"]["kind"] == "responsibility_source" {
                assert_eq!(source["content"].as_object().unwrap().len(), 2);
                let assignment = source["content"]["assignment_ref"].as_str().unwrap();
                assert!(assignments.contains_key(assignment));
                used.insert(assignment);
            }
        }
        assert_eq!(
            endpoint["endpoint_root"],
            hash(
                &json!({"domain":"keelume/current/plan-commitment-endpoint/v4",
            "sources":sources.iter().map(|source| json!({"id":source["id"],"root":source["root"]})).collect::<Vec<_>>()})
            )
        );
    }
    assert!(used.iter().copied().eq(assignments.keys().copied()));
    assert_eq!(reference.as_object().unwrap().len(), 1);
    bundle["endpoints"]
        .as_array()
        .unwrap()
        .iter()
        .find(|endpoint| endpoint["endpoint_root"] == reference["endpoint_ref"])
        .expect("closed endpoint reference")["sources"]
        .as_array()
        .unwrap()
}

// Decode only the two declared Plan packet positions. WorkPackage previews own their
// inner reference base; declaration, request and obligation originals are opaque.
fn expand_plan_bundle(bundle: &serde_json::Value) -> serde_json::Value {
    use serde_json::{Value, json};
    fn referenced<'a>(root: &'a Value, value: &Value, role: &str) -> &'a Value {
        let fields = value.as_object().expect("declared Plan reference");
        assert_eq!(fields.len(), 1, "exact Plan reference shape");
        let pointer = fields["$ref"].as_str().expect("Plan reference pointer");
        let numeric = |part: &str| {
            part.parse::<usize>()
                .is_ok_and(|index| index.to_string() == part)
        };
        let parts = pointer.split('/').collect::<Vec<_>>();
        let allowed = match (role, parts.as_slice()) {
            ("obligation", ["", "common", "packet_obligations", index])
            | ("packet", ["", "packets", index, "packet"]) => numeric(index),
            _ => false,
        };
        assert!(allowed, "wrong-role Plan reference");
        root.pointer(pointer)
            .expect("response-local Plan pointer resolves")
    }
    let mut expanded = bundle.clone();
    if bundle.get("packet_encoding").is_none() {
        return expanded;
    }
    assert_eq!(
        bundle["packet_encoding"],
        "plan-packet-v1-with-response-json-pointers"
    );
    assert_eq!(bundle["reference_base"], "this_response");
    for (index, facts) in bundle["packets"].as_array().unwrap().iter().enumerate() {
        expanded["packets"][index]["packet"]["obligations"] = json!(
            facts["packet"]["obligations"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| referenced(bundle, row, "obligation").clone())
                .collect::<Vec<_>>()
        );
    }
    for (index, packet) in bundle["coverage"]["packets"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        // Packet-only responses retain unselected coverage packets in full.
        if packet.get("$ref").is_some() {
            let packet = referenced(&expanded, packet, "packet").clone();
            expanded["coverage"]["packets"][index] = packet;
        }
    }
    expanded
}

#[test]
fn plan_packet_decoder_keeps_nested_bases_and_literals_opaque() {
    use serde_json::json;
    // A finite transport slice; public lifecycle fixtures validate the originals.
    let literal = json!({"$ref":"/user-authored-literal"});
    let inner_path = "/common/plan_facts/0/facts/source_documents";
    let preview = json!({"reference_base":"this_bundle",
        "common":{"plan_facts":[{"facts":{"source_documents":[]}}]},
        "work_packages":[{"proof":{"plan_basis":{"source_documents":{"$ref":inner_path}}}}]});
    assert!(preview.pointer(inner_path).is_some());
    let preparation = json!({"qualification_preview":preview,
        "candidate_artifact":{"semantic_json":literal},"request_template":literal});
    assert!(preparation.pointer(inner_path).is_none());
    assert_eq!(expand_plan_bundle(&preparation), preparation);

    let obligation = json!({"key":{"kind":"review_goal_contract"},
        "obligation_root":support::digest_number(1)});
    let selected = json!({"packet_root":support::digest_number(2),"obligations":[obligation]});
    let unselected = json!({"packet_root":support::digest_number(3),"obligations":[obligation]});
    let bundle = json!({"packet_encoding":"plan-packet-v1-with-response-json-pointers",
        "reference_base":"this_response","qualification_preview":preview,
        "candidate":{"artifact":{"semantic_json":literal}},
        "request_template":{"$ref":"/common/packet_obligations/0"},
        "common":{"packet_obligations":[obligation]},
        "packets":[{"packet":{"packet_root":selected["packet_root"],
            "obligations":[{"$ref":"/common/packet_obligations/0"}]}}],
        "coverage":{"packets":[{"$ref":"/packets/0/packet"},unselected]}});
    let mut expected = bundle.clone();
    expected["packets"][0]["packet"] = selected.clone();
    expected["coverage"]["packets"][0] = selected;
    assert_eq!(expand_plan_bundle(&bundle), expected);
    // A same-named outer target must not rebind an inner WorkPackage reference.
    let mut collision = bundle.clone();
    collision["common"]["plan_facts"] = json!([{"facts":{"source_documents":["outer"]}}]);
    assert!(collision.pointer(inner_path).is_some());
    assert_eq!(
        expand_plan_bundle(&collision)["qualification_preview"],
        preview
    );
    for (slot, pointer) in [
        (
            "/packets/0/packet/obligations/0",
            "/common/packet_obligations/9",
        ),
        (
            "/packets/0/packet/obligations/0",
            "/common/packet_obligations/00",
        ),
        ("/packets/0/packet/obligations/0", "/packets/0/packet"),
        (
            "/packets/0/packet/obligations/0",
            "/common/packet_obligations/0/obligation_root",
        ),
        ("/coverage/packets/0", "/packets/9/packet"),
        ("/coverage/packets/0", "/common/packet_obligations/0"),
        ("/coverage/packets/0", "/packets/0"),
    ] {
        let mut wrong = bundle.clone();
        *wrong.pointer_mut(slot).unwrap() = json!({"$ref":pointer});
        assert!(std::panic::catch_unwind(|| expand_plan_bundle(&wrong)).is_err());
    }
    for slot in ["/packets/0/packet/obligations/0", "/coverage/packets/0"] {
        let mut wrong = bundle.clone();
        wrong.pointer_mut(slot).unwrap()["extra"] = json!(true);
        assert!(std::panic::catch_unwind(|| expand_plan_bundle(&wrong)).is_err());
    }
}

fn public_operation_address(request: &serde_json::Value) -> keelume_model::event::OperationAddress {
    keelume_model::event::OperationAddress::Public(
        keelume_model::event::OperationKey::from_value(serde_json::json!({
            "generation_id": request["generation_id"],
            "operation_epoch": request["operation_epoch"],
            "operation_id": request["operation_id"],
        }))
        .unwrap(),
    )
}

fn plan_history_receipt(row: &serde_json::Value) -> serde_json::Value {
    let mut receipt = row["conclusion"].clone();
    receipt["event"] = row["event"].clone();
    receipt
}

// Shared current-provider fixture used by NG-002 and NG-003 public witnesses;
// the wrapper retains its test helpers, not a legacy acquisition.
struct Ng002PublicFixture {
    root: tempfile::TempDir,
    init: serde_json::Value,
    next_operation: std::cell::Cell<u64>,
}

impl Ng002PublicFixture {
    fn new() -> Self {
        use serde_json::json;
        let root = tempfile::tempdir().unwrap();
        support::init_repo(root.path());
        let init = json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
            "generation_id":null,"operation_epoch":null,
            "operation_id":support::digest_number(980_000),
            "project":{"schema_version":1,"id":"PROJECT","name":"NG-002 public fixture"},
            "actor_reference":"initializer","markdown_body":"# Project\n","provenance":[],
        });
        let fixture = Self {
            root,
            init,
            next_operation: std::cell::Cell::new(980_001),
        };
        crate::project_bootstrap::initialize(
            fixture.roots(),
            crate::project_bootstrap::BootstrapRequest::from_json(&fixture.bytes(&fixture.init))
                .unwrap(),
        )
        .unwrap();
        support::git(fixture.root.path(), &["add", ".keelume"]);
        support::git(
            fixture.root.path(),
            &["commit", "-m", "Save the actual current Project genesis"],
        );
        fixture
    }
    fn roots(&self) -> crate::OpenRequest {
        crate::OpenRequest {
            canonical_root: self.root.path().to_owned(),
            implementation_root: self.root.path().to_owned(),
        }
    }
    fn bytes(&self, value: &serde_json::Value) -> Vec<u8> {
        serde_json::to_vec(value).unwrap()
    }
    fn operation(&self) -> keelume_model::Sha256Digest {
        let value = self.next_operation.get();
        self.next_operation.set(value + 1);
        support::digest_number(value)
    }
    fn cut(&self) -> crate::planning::service::CurrentPlanSourceV2 {
        crate::planning::service::CurrentPlanSourceV2::open(&self.roots()).unwrap()
    }
    fn run(
        &self,
        action: crate::planning::api::PlanningActionV1,
        value: &serde_json::Value,
    ) -> Result<serde_json::Value, crate::error::AppError> {
        let request =
            crate::planning::api::PlanningRequestV1::from_json_v1(action, &self.bytes(value))?;
        crate::planning::api::execute(self.roots(), request)
            .map(|output| expand_plan_bundle(output.as_json()))
    }
    fn status(&self) -> serde_json::Value {
        crate::project::status(self.roots())
            .unwrap()
            .as_json()
            .clone()
    }
    fn read_input(&self, revision: u64) -> serde_json::Value {
        serde_json::json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "generation_id":self.status()["generation_id"],"project_id":"PROJECT",
            "candidate_ref":{"plan_id":"P","revision":revision}})
    }
    fn read(&self, revision: u64) -> serde_json::Value {
        self.run(
            crate::planning::api::PlanningActionV1::ReviewPacket,
            &self.read_input(revision),
        )
        .unwrap()
    }
    fn candidate(
        &self,
        revision: u64,
        state: DeclarationState,
        goal: &str,
    ) -> keelume_model::PlanRevision {
        let mut plan = crate::test_support::review::plan_with_work_packages(2, None, Vec::new());
        plan.revision = Revision::new(revision).unwrap();
        plan.state = state;
        plan.goal = support::text(goal);
        let mut plan = support::with_responsibilities(plan);
        let owner = plan.milestones[0].work_package_ids[0].clone();
        let definitions = &mut plan.responsibility_contract.as_mut().unwrap().definitions;
        definitions[0]
            .source_refs
            .retain(|source| !matches!(source, keelume_model::PlanResponsibilitySourceV1::Goal));
        definitions.insert(
            0,
            keelume_model::PlanResponsibilityDefinitionV1 {
                id: support::text("goal"),
                source_refs: vec![keelume_model::PlanResponsibilitySourceV1::Goal],
                owner_work_package_id: owner,
                required_support: keelume_model::PlanResponsibilitySupportV1::WorkPackages {
                    work_package_ids: Vec::new(),
                },
            },
        );
        plan
    }
    fn candidate_request(
        &self,
        candidate: &keelume_model::PlanRevision,
        route: &str,
    ) -> serde_json::Value {
        use serde_json::json;
        let current = crate::project::validate(self.roots())
            .unwrap()
            .as_json()
            .clone();
        let mut value = json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
            "generation_id":current["generation_id"],"project_id":"PROJECT",
            "operation_epoch":current["operation_epoch"],
            "operation_id":self.operation(),"route":route,
            "actor_reference":"plan-courier","author_reference":"plan-author",
            "confirmation":{"actor_reference":"plan-courier","statement":"Publish this complete candidate"},
            "expected_planning_root":current["planning_root"],
            "workspace_binding_digest":current["workspace_binding_digest"],
            "previous":if candidate.revision.get() == 1 { serde_json::Value::Null } else { json!({"plan_id":"P","revision":candidate.revision.get()-1}) },
            "candidate":candidate,"markdown_body":"# Complete candidate\n","additional_contributions":[],
        });
        if route == "plan_revise" {
            let read = self.read(candidate.revision.get() - 1);
            value["revision_basis"] = json!({
                "expected_review_state_root":read["review_state_root"],
                "finding_batch_root":read["readiness"]["finding_batch_root"],
                "participant_basis_root":read["participant_basis"]["root"],
            });
        }
        value
    }
    fn freeze(&self) -> (serde_json::Value, serde_json::Value) {
        use crate::planning::api::PlanningActionV1 as Action;
        let save = self.candidate_request(
            &self.candidate(1, DeclarationState::Draft, "Ship complete behavior"),
            "plan_save_draft",
        );
        self.run(Action::SavePlan, &save).unwrap();
        let freeze = self.candidate_request(
            &self.candidate(2, DeclarationState::Frozen, "Ship complete behavior"),
            "plan_freeze",
        );
        self.run(Action::Freeze, &freeze).unwrap();
        (save, freeze)
    }
    fn prepare_input(&self, revision: u64, packet_root: &serde_json::Value) -> serde_json::Value {
        use serde_json::json;
        let read = self.read(revision);
        let facts = read["packets"]
            .as_array()
            .unwrap()
            .iter()
            .find(|facts| &facts["packet"]["packet_root"] == packet_root)
            .unwrap();
        let packet = &facts["packet"];
        let current = &facts["current_result"];
        let mut request = json!({
            "operation_epoch":read["operation_epoch"],
            "operation_id":self.operation(),"route":"plan_review_record",
            "candidate_ref":{"plan_id":"P","revision":revision},"packet_root":packet_root,
            "slot":packet["slot"],"reviewer_reference":format!("reviewer-{}-{}",packet["slot"]["lens"].as_str().unwrap(),packet["slot"]["role"].as_str().unwrap()),
            "courier_reference":"first-courier","verdict":"pass","summary":"Complete packet independently considered",
            "passed_obligations":packet["obligations"].as_array().unwrap().iter().map(|row| json!({"obligation_key":row["key"],"obligation_root":row["obligation_root"]})).collect::<Vec<_>>(),
            "findings":[],"predecessor_dispositions":facts["predecessor_findings"].as_array().unwrap().iter().map(|finding| json!({
                "finding_root":finding["finding"]["finding_root"],"obligation_key":finding["finding"]["obligation_key"],
                "source_slot":finding["finding"]["source_slot"],"disposition_slot":finding["disposition_slot"],"decision":"open",
            })).collect::<Vec<_>>(),"supporting_context":[],
        });
        if !current.is_null() {
            request["route"] = json!("plan_review_correct");
            request["reviewer_reference"] = current["metadata"]["reviewer_reference"].clone();
            request["previous_result_root"] = current["result_root"].clone();
            request["correction_reason"] = json!("Reconsider this exact recorded result");
        }
        let bindings = crate::review::input::SUBMISSION_BINDINGS
            .into_iter()
            .map(|key| (key.to_owned(), serde_json::Value::Null))
            .collect::<serde_json::Map<_, _>>();
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":3,
            "generation_id":read["generation_id"],"project_id":"PROJECT","request":request,"bindings":bindings})
    }
    fn prepare(&self, input: &serde_json::Value) -> serde_json::Value {
        let output = self
            .run(
                crate::planning::api::PlanningActionV1::SubmissionPrepare,
                input,
            )
            .unwrap();
        assert_eq!(output["status"], "prepared");
        assert_eq!(output["write_authorized"], false);
        for (key, value) in input["request"].as_object().unwrap() {
            assert_eq!(
                &output["request_template"][key], value,
                "producer rewrote operator value {key}"
            );
        }
        output
    }
    fn submit(&self, input: &serde_json::Value) -> (serde_json::Value, serde_json::Value) {
        use crate::planning::api::PlanningActionV1 as Action;
        let prepared = self.prepare(input);
        let template = prepared["request_template"].clone();
        let action = if template["route"] == "plan_review_correct" {
            Action::ReviewCorrect
        } else {
            Action::ReviewRecord
        };
        let output = self.run(action, &template).unwrap();
        assert_eq!(output["commit"], "committed");
        assert_eq!(
            output["publication"],
            serde_json::json!({"status":"not_needed","reason":"no_active_attempt"})
        );
        (template, output)
    }
    fn packet_roots(&self, revision: u64) -> Vec<serde_json::Value> {
        self.read(revision)["packets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|facts| facts["packet"]["packet_root"].clone())
            .collect()
    }
    fn record_all_with_goal_finding(&self, revision: u64) -> serde_json::Value {
        use serde_json::json;
        let mut finding_packet = None;
        for root in self.packet_roots(revision) {
            let mut input = self.prepare_input(revision, &root);
            let passed = input["request"]["passed_obligations"]
                .as_array_mut()
                .unwrap();
            if finding_packet.is_none()
                && let Some(index) = passed
                    .iter()
                    .position(|row| row["obligation_key"]["kind"] == "review_goal_contract")
            {
                let row = passed.remove(index);
                input["request"]["verdict"] = json!("changes_requested");
                input["request"]["findings"] = json!([{"obligation_key":row["obligation_key"],"obligation_root":row["obligation_root"],"severity":"minor","summary":"Clarify the goal boundary"}]);
                finding_packet = Some(root);
            }
            self.submit(&input);
        }
        finding_packet.expect("actual coverage has a goal obligation")
    }
    fn authority_bytes(&self) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> {
        fn visit(
            root: &std::path::Path,
            path: &std::path::Path,
            out: &mut std::collections::BTreeMap<std::path::PathBuf, Vec<u8>>,
        ) {
            let metadata = std::fs::symlink_metadata(path).unwrap();
            if metadata.is_dir() {
                out.insert(path.strip_prefix(root).unwrap().to_owned(), Vec::new());
                for entry in std::fs::read_dir(path).unwrap() {
                    visit(root, &entry.unwrap().path(), out);
                }
            } else if metadata.file_type().is_symlink() {
                out.insert(
                    path.strip_prefix(root).unwrap().to_owned(),
                    std::fs::read_link(path)
                        .unwrap()
                        .as_os_str()
                        .as_encoded_bytes()
                        .to_vec(),
                );
            } else {
                out.insert(
                    path.strip_prefix(root).unwrap().to_owned(),
                    std::fs::read(path).unwrap(),
                );
            }
        }
        let mut out = std::collections::BTreeMap::new();
        visit(
            self.root.path(),
            &self.root.path().join(".keelume"),
            &mut out,
        );
        out
    }
}

impl Ng002PublicFixture {
    fn history(
        &self,
        limit: u64,
        continuation: serde_json::Value,
    ) -> Result<serde_json::Value, crate::error::AppError> {
        let input = serde_json::json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "generation_id":self.status()["generation_id"],"project_id":"PROJECT","kind":"plan",
            "limit":limit,"continuation":continuation});
        crate::query::plan_history_json(self.roots(), &self.bytes(&input))
            .map(|output| output.as_json().clone())
    }
    fn rebuild(&self) -> serde_json::Value {
        use crate::recovery::mutation::{RecoveryMutationV1, RecoverySessionV1};
        let cut = self.cut();
        let request = serde_json::json!({"protocol":keelume_model::NG_PROTOCOL,"generation_id":cut.store.generation_id(),
            "expected_last_sequence":cut.view.source.cut().last_sequence,"expected_last_digest":cut.view.source.cut().last_digest,"confirmation":"rebuild_cache"});
        RecoverySessionV1::open(self.root.path())
            .unwrap()
            .execute(RecoveryMutationV1::CacheRebuild, &self.bytes(&request))
            .unwrap()
            .as_json()
            .clone()
    }
    fn publish_orphan(&self, request: &serde_json::Value) -> keelume_model::artifact::ArtifactRef {
        let cut = self.cut();
        let request = keelume_engine::planning::draft::PlanCandidateRequestV1::from_json(
            &self.bytes(request),
        )
        .unwrap();
        let workspace = crate::planning::service::declared_binding_digest(&cut.authority).unwrap();
        let prepared = cut
            .view
            .initialized()
            .unwrap()
            .planning
            .prepare_candidate(
                &request,
                &workspace,
                cut.view.source.cut().last_sequence,
                None,
            )
            .unwrap();
        let draft = keelume_store::artifact::ArtifactDraft {
            protocol: keelume_model::NG_PROTOCOL.into(),
            generation_id: request.generation_id().clone(),
            work_package_candidate_publication: None,
            plan_candidate_publication: Some(prepared.publication_binding()),
            project_init: None,
            payload: keelume_model::declaration::DeclarationPayload::Plan(
                request.candidate().clone(),
            ),
            semantic_json: prepared.semantic_json().clone(),
            markdown_body: request.markdown_body().to_owned(),
        };
        let mut lease = cut
            .store
            .acquire_current_writer_v2(cut.view.source.profile())
            .unwrap();
        cut.store
            .publish_artifact(&mut lease, draft)
            .unwrap()
            .artifact_ref()
            .clone()
    }
}

impl Ng002PublicFixture {
    fn pass_current_packets(&self, revision: u64) {
        for root in self.packet_roots(revision) {
            self.submit(&self.prepare_input(revision, &root));
        }
        assert_eq!(self.read(revision)["readiness"]["ready"], true);
    }

    fn human_decision_original(&self, subject: serde_json::Value) -> serde_json::Value {
        serde_json::json!({"decision_id":self.operation(),"actor_reference":"decision-human",
            "subject_root":subject,"statement":"Accept the complete disclosed Plan commitments",
            "source_reference":"fixture://human-original","original_text":"I accept the exact complete candidate, lineage, delta and all disclosed dispositions in this test fixture.",
            "permitted_couriers":null})
    }

    fn decision_proposal(&self, revision: u64, selection: bool) -> serde_json::Value {
        use crate::planning::api::PlanningActionV1 as Action;
        use serde_json::json;
        let action = if selection {
            Action::SelectionPrepare
        } else {
            Action::ApprovalPrepare
        };
        let mut input = self.read_input(revision);
        let facts = self.run(action, &input).unwrap();
        assert_eq!(facts["status"], "facts_only");
        assert_eq!(facts["write_authorized"], false);
        let mut request = facts["bindings"].as_object().unwrap().clone();
        request.insert("operation_id".into(), json!(self.operation()));
        request.insert("actor_reference".into(), json!("decision-human"));
        request.insert("confirmation".into(), json!({"actor_reference":"decision-human","statement":"Transmit this complete original decision"}));
        request.insert("observed_revocations".into(), json!([]));
        request.insert("decision".into(), json!({"authority":"human","transport":"direct","original":self.human_decision_original(serde_json::Value::Null)}));
        let preparation = &facts["facts"]["preparation"];
        let delta = &preparation["delta"];
        let before_originals =
            plan_source_endpoint(&preparation["source_bundle"], &delta["before_sources"]);
        let after_originals =
            plan_source_endpoint(&preparation["source_bundle"], &delta["after_sources"]);
        assert!(!after_originals.is_empty());
        if preparation[if selection {
            "previous_selection"
        } else {
            "previous_approved"
        }]
        .is_null()
        {
            assert!(before_originals.is_empty());
            let empty = support::digest_bytes(
                &keelume_model::canonicalize_json_value_v1(&json!({
                    "domain":"keelume/current/plan-commitment-endpoint/v4","sources":[],
                }))
                .unwrap(),
            );
            assert_eq!(delta["before_sources"], json!({"endpoint_ref":empty}));
        }
        let expected_delta = json!({"algorithm":"keelume.plan.commitment-delta.v2",
            "project_id":facts["bindings"]["project_id"],"generation_id":facts["bindings"]["generation_id"],
            "comparison_root":preparation[if selection { "selection_lineage_root" } else { "lineage_root" }],
            "before_commitments_root":delta["before_sources"]["endpoint_ref"],
            "after_commitments_root":delta["after_sources"]["endpoint_ref"],
            "unchanged_sources":delta["unchanged_sources"],"changed_before":delta["changed_before"],"changed_after":delta["changed_after"]});
        assert_eq!(
            delta["root"],
            json!(support::digest_bytes(
                &keelume_model::canonicalize_json_value_v1(&expected_delta).unwrap()
            ))
        );
        let reuse = if selection {
            preparation["reusable_approval_dispositions"].clone()
        } else {
            serde_json::Value::Null
        };
        let before = preparation["delta"]["changed_before"].as_array().unwrap();
        let after = preparation["delta"]["changed_after"].as_array().unwrap();
        let dispositions = if !reuse.is_null() || (before.is_empty() && after.is_empty()) {
            json!([])
        } else {
            json!([{"before_sources":before,"after_sources":after,
                "relation":if before.is_empty() {"add"} else if after.is_empty() {"remove"} else {"change"},
                "reason":"The human decision covers this entire disclosed commitment group","human_decision":null}])
        };
        request.insert("commitment_dispositions".into(), dispositions);
        if selection {
            request.insert("approved_disposition_source".into(), reuse);
        }
        input["request"] = serde_json::Value::Object(request);
        input
    }

    fn prepare_decision(&self, input: &serde_json::Value, selection: bool) -> serde_json::Value {
        use crate::planning::api::PlanningActionV1 as Action;
        let before = self.authority_bytes();
        let value = self
            .run(
                if selection {
                    Action::SelectionPrepare
                } else {
                    Action::ApprovalPrepare
                },
                input,
            )
            .unwrap();
        assert_eq!(value["status"], "prepared");
        assert_eq!(value["write_authorized"], false);
        assert_eq!(value["proposal"]["status"], "proposed_input");
        assert_eq!(
            self.authority_bytes(),
            before,
            "preparation must not write or revoke runtime"
        );
        value
    }
}

fn ng005_issue_call(
    roots: crate::OpenRequest,
    action: crate::planning::api::PlanningActionV1,
    value: &serde_json::Value,
) -> Result<serde_json::Value, crate::error::AppError> {
    let bytes = serde_json::to_vec(value).unwrap();
    let request = crate::planning::api::PlanningRequestV1::from_json_v1(action, &bytes)?;
    crate::planning::api::execute(roots, request).map(|output| output.as_json().clone())
}

fn ng005_issue_envelope(
    roots: crate::OpenRequest,
    operation: keelume_model::Sha256Digest,
    actor: &str,
) -> serde_json::Value {
    use serde_json::json;
    let status = crate::project::validate(roots).unwrap();
    let current = status.as_json();
    json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "project_id":current["project_id"],"generation_id":current["generation_id"],
        "operation_epoch":current["operation_epoch"],"operation_id":operation,
        "actor_reference":actor,"confirmation":{"actor_reference":actor,"statement":"Record this complete Issue original"},
        "expected_planning_root":current["planning_root"],
        "workspace_binding_digest":current["workspace_binding_digest"],
        "route":"issue_record","decision":null,"observed_revocations":[]})
}

// Test adapter starts from the pre-existing independent writer witness and
// removes only derivable coordinates. The producer must reconstruct those
// exact originals; fixture authority algorithms are not copied here.
fn ng007_issue_input(roots: crate::OpenRequest, original: &serde_json::Value) -> serde_json::Value {
    use serde_json::{Value, json};
    let impact = |row: &Value| match row["kind"].as_str().unwrap() {
        "goal" => json!({"kind":"goal","plan":row["plan"]}),
        "requirement" => {
            json!({"kind":"requirement","plan":row["plan"],"requirement_id":row["requirement_id"]})
        }
        "ac" => {
            json!({"kind":"ac","work_package":row["work_package"],"acceptance_id":row["acceptance_id"]})
        }
        other => panic!("unexpected impact {other}"),
    };
    let references = |rows: &Value| {
        Value::Array(rows.as_array().unwrap().iter().map(|row| {
        if row["kind"] == "finding" { json!({"kind":"finding","finding_id":row["finding_id"],"version_root":row["version_root"]}) }
        else { json!({"kind":row["kind"],"candidate":row["candidate"],"result_root":row["result_root"],"finding_root":row["finding_root"]}) }
    }).collect())
    };
    let mut body = if original["route"] == "issue_record" {
        original["record"].clone()
    } else {
        original["change"].clone()
    };
    let is_record = original["route"] == "issue_record";
    if body["kind"] == "general" {
        let fields = if is_record {
            &mut body
        } else {
            &mut body["change"]["fields"]
        };
        fields["impact_bindings"] = Value::Array(
            fields["impact_bindings"]
                .as_array()
                .unwrap()
                .iter()
                .map(&impact)
                .collect(),
        );
        fields["links"] = Value::Array(fields["links"].as_array().unwrap().iter().map(|row| {
            let target = &row["target"];
            let target = if target["kind"] == "attempt" { json!({"kind":"attempt","attempt_id":target["attempt_id"],"submission_root":target["submission_root"]}) }
                else { json!({"kind":target["kind"],"reference":target["reference"]}) };
            json!({"binding":impact(&row["binding"]),"target":target})
        }).collect());
    } else if is_record {
        body["references"] = references(&body["references"]);
    } else {
        body["change"]["add_references"] = references(&body["change"]["add_references"]);
    }
    let intent = if is_record {
        json!({"action":"record","record":body})
    } else {
        let current = ng005_issue_call(roots, crate::planning::api::PlanningActionV1::IssueCurrent,
            &json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"issue_read",
                "project_id":original["project_id"],"generation_id":original["generation_id"],"expected_planning_root":null,
                "selection":{"mode":"current","issue_id":original["issue_id"]}})).unwrap();
        json!({"action":"change","subject":{"issue_id":original["issue_id"],
            "issue_root":current["facts"]["result"]["item"]["issue"]["root"]},"change":body})
    };
    json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"issue_operation_preparation",
        "operation_id":original["operation_id"],"actor_reference":original["actor_reference"],
        "confirmation":original["confirmation"]["statement"],"intent":intent,
        "decision":original["decision"],"observed_revocations":original["observed_revocations"]})
}
fn ng007_issue_prepared(
    roots: crate::OpenRequest,
    original: &serde_json::Value,
) -> serde_json::Value {
    let input = ng007_issue_input(roots.clone(), original);
    let action = input["intent"]["action"].as_str().unwrap();
    let before = crate::project::validate(roots.clone())
        .unwrap()
        .as_json()
        .clone();
    let output = crate::planning::api::issue_prepare_json(
        roots.clone(),
        action,
        &serde_json::to_vec(&input).unwrap(),
    )
    .unwrap();
    assert_eq!(output.as_json()["status"], "prepared");
    assert_eq!(output.as_json()["request"], *original);
    let after = crate::project::validate(roots).unwrap().as_json().clone();
    assert_eq!(after["read_prefix"], before["read_prefix"]);
    assert_eq!(after["planning_root"], before["planning_root"]);
    output.as_json()["request"].clone()
}

fn ng005_reference_only_original(
    roots: crate::OpenRequest,
    operation: impl Fn() -> keelume_model::Sha256Digest,
    reference: serde_json::Value,
) -> serde_json::Value {
    use crate::planning::api::PlanningActionV1 as Action;
    use serde_json::json;
    let mut record = ng005_issue_envelope(roots.clone(), operation(), "reference-courier");
    record["record"] = json!({"kind":"reference_only",
        "source":{"kind":"reviewer","original_proposer":"original-reviewer",
            "registered_by":"reference-courier","relay":["review-relay"],
            "source_reference":"fixture://exact-review-finding"},
        "content":"Follow the original review owner's Finding; this Issue supplies no disposition",
        "references":[reference]});
    let before = crate::project::validate(roots.clone()).unwrap().as_json()["read_prefix"].clone();
    let mut wrong = record.clone();
    wrong["record"]["references"][0]["result_root"] = json!(support::digest_number(970_777));
    assert!(ng005_issue_call(roots.clone(), Action::IssueRecord, &wrong).is_err());
    let mut decision = record.clone();
    decision["record"]["decision"] = json!("deferred");
    assert!(ng005_issue_call(roots.clone(), Action::IssueRecord, &decision).is_err());
    assert_eq!(
        crate::project::validate(roots.clone()).unwrap().as_json()["read_prefix"],
        before
    );
    let prepared_input = ng007_issue_input(roots.clone(), &record);
    let mut wrong_selection = prepared_input.clone();
    wrong_selection["intent"]["record"]["references"][0]["result_root"] =
        json!(support::digest_number(970_777));
    assert!(
        crate::planning::api::issue_prepare_json(
            roots.clone(),
            "record",
            &serde_json::to_vec(&wrong_selection).unwrap()
        )
        .is_err()
    );
    let record = ng007_issue_prepared(roots.clone(), &record);
    let receipt =
        ng005_issue_call(roots.clone(), Action::IssueRecord, &record).unwrap()["receipt"].clone();
    assert_eq!(
        crate::planning::api::issue_prepare_json(
            roots.clone(),
            "record",
            &serde_json::to_vec(&prepared_input).unwrap()
        )
        .unwrap_err()
        .code(),
        "prepare_operation_already_recorded"
    );
    let read = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"issue_read",
        "project_id":"PROJECT","generation_id":record["generation_id"],
        "expected_planning_root":null,
        "selection":{"mode":"current","issue_id":receipt["issue_id"]}});
    let current = ng005_issue_call(roots.clone(), Action::IssueCurrent, &read).unwrap();
    let item = &current["facts"]["result"]["item"];
    assert_eq!(item["reference_status"][0]["reference"], reference);
    assert_eq!(item["reference_status"][0]["current_status"]["open"], true);
    assert_eq!(
        item["reference_status"][0]["current_status_unavailable"],
        false
    );
    assert!(item["issue"]["body"].get("fields").is_none());
    assert_eq!(item["issue"]["source"]["relay"], json!(["review-relay"]));
    let exact = crate::planning::api::query_operation_json(
        roots.clone(),
        &serde_json::to_vec(&record).unwrap(),
    )
    .unwrap();
    assert_eq!(exact.as_json()["outcome"], "exact");
    assert_eq!(exact.as_json()["receipt"], receipt);
    let mut change = ng005_issue_envelope(roots.clone(), operation(), "reference-courier");
    change["route"] = json!("issue_change");
    change["issue_id"] = receipt["issue_id"].clone();
    change["change"] = json!({"kind":"reference_only","change":{
        "content":record["record"]["content"],"provenance_correction":null,
        "note":"Retain the original owner reference","add_references":[]}});
    let change_input = ng007_issue_input(roots.clone(), &change);
    let mut malformed = change_input.clone();
    malformed["intent"]["change"]["change"] = json!("malformed nested body");
    assert_eq!(
        crate::planning::api::issue_prepare_json(
            roots.clone(),
            "change",
            &serde_json::to_vec(&malformed).unwrap()
        )
        .unwrap_err()
        .code(),
        "invalid_request"
    );
    let change = ng007_issue_prepared(roots.clone(), &change);
    let changed = ng005_issue_call(roots.clone(), Action::IssueChange, &change).unwrap();
    let before = crate::project::validate(roots.clone())
        .unwrap()
        .as_json()
        .clone();
    let exact = ng005_issue_call(roots.clone(), Action::IssueDecisionPrepare, &change).unwrap();
    assert_eq!(exact["outcome"], "exact");
    assert_eq!(exact["receipt"], changed["receipt"]);
    let mut conflict = change.clone();
    conflict["change"]["change"]["note"] = json!("Another complete reference change");
    let error =
        ng005_issue_call(roots.clone(), Action::IssueDecisionPrepare, &conflict).unwrap_err();
    assert_eq!(error.code(), "operation_conflict");
    let after = crate::project::validate(roots).unwrap().as_json().clone();
    assert_eq!(after["read_prefix"], before["read_prefix"]);
    assert_eq!(after["planning_root"], before["planning_root"]);
    read
}

#[test]
fn ng005_public_recorded_grant_and_revocation_use_only_prepared_bindings() {
    use crate::planning::api::PlanningActionV1 as Action;
    use serde_json::{Value, json};

    let fixture = Ng002PublicFixture::new();
    let mut record = ng005_issue_envelope(fixture.roots(), fixture.operation(), "issue-delegate");
    record["record"] = json!({"kind":"general",
        "source":{"kind":"user","original_proposer":"decision-human","registered_by":"issue-delegate",
            "relay":[],"source_reference":"fixture://reported-issue"},
        "content":"Retain this bounded follow-up","impact_bindings":[],"links":[]});
    let record = ng007_issue_prepared(fixture.roots(), &record);
    let recorded = fixture.run(Action::IssueRecord, &record).unwrap();
    let issue_id = recorded["receipt"]["issue_id"].clone();
    let mut other_record =
        ng005_issue_envelope(fixture.roots(), fixture.operation(), "issue-delegate");
    other_record["record"] = record["record"].clone();
    other_record["record"]["content"] = json!("Another Issue outside this grant");
    let other_issue_id =
        fixture.run(Action::IssueRecord, &other_record).unwrap()["receipt"]["issue_id"].clone();
    assert_ne!(other_issue_id, issue_id);
    let history_request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"issue_read",
        "project_id":"PROJECT","generation_id":record["generation_id"],"expected_planning_root":null,
        "selection":{"mode":"history","issue_id":issue_id,"limit":20,"after_sequence":null}});
    let mut input = ng005_issue_envelope(fixture.roots(), fixture.operation(), "issue-delegate");
    input["route"] = json!("issue_change");
    input["issue_id"] = issue_id.clone();
    input["change"] = json!({"kind":"general","change":{
        "fields":{"content":"Retain this bounded follow-up","impact_bindings":[],"links":[],
            "decision":"deferred","reason":"Wait for the agreed revisit","revisit_conditions":["Next Plan"]},
        "provenance_correction":null,"note":null}});
    let grant = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "grant_id":fixture.operation(),"issuer_reference":"decision-human","delegate_reference":"issue-delegate",
        "project_id":"PROJECT","generation_id":record["generation_id"],"issue_id":issue_id,
        "allowed_actions":["defer","not_adopt"],"maximum_revision":10,"not_before_unix_ms":null,
        "expires_at_unix_ms":null,"permitted_couriers":["issue-courier"],
        "statement":"Authorize these two bounded Issue decisions","source_reference":"fixture://issue-grant",
        "original_text":"The named delegate may defer or not adopt this exact Issue through revision ten. The issue-courier may relay the decision."});
    input["decision"] = json!({"authority":"delegated","transport":"direct",
        "decision_id":fixture.operation(),"decision_maker_reference":"issue-delegate","subject_root":null,
        "statement":"Defer this exact follow-up","source_reference":"fixture://delegated-issue-decision",
        "original_text":"I defer the disclosed Issue under the supplied bounded grant.",
        "grant":{"kind":"inline","grant":grant}});
    let before = fixture.authority_bytes();
    assert!(fixture.run(Action::IssueChange, &input).is_err());
    let mut unknown = input.clone();
    unknown["decision"]["unexpected"] = json!(true);
    assert!(fixture.run(Action::IssueDecisionPrepare, &unknown).is_err());
    let prepared = fixture.run(Action::IssueDecisionPrepare, &input).unwrap();
    let semantic = ng007_issue_input(fixture.roots(), &input);
    let mut missing = semantic.clone();
    missing["decision"] = Value::Null;
    let needs = crate::planning::api::issue_prepare_json(
        fixture.roots(),
        "change",
        &fixture.bytes(&missing),
    )
    .unwrap();
    assert_eq!(needs.as_json()["status"], "requires_decision");
    assert!(needs.as_json()["request"].is_null());
    assert_eq!(
        needs.as_json()["decision_preparation"]["subject_root"],
        prepared["preparation"]["subject_root"]
    );
    let complete = crate::planning::api::issue_prepare_json(
        fixture.roots(),
        "change",
        &fixture.bytes(&semantic),
    )
    .unwrap();
    assert_eq!(
        complete.as_json()["request"],
        prepared["preparation"]["request_template"]
    );
    assert_eq!(prepared["write_authorized"], false);
    assert_eq!(complete.as_json()["write_authorized"], false);
    assert_eq!(complete.as_json()["publication"], "not_attempted");
    let first = complete.as_json()["request"].clone();
    assert!(
        first["decision"]["subject_root"]
            .as_str()
            .unwrap()
            .starts_with("sha256:")
    );
    let mut wrong_subject = first.clone();
    wrong_subject["decision"]["subject_root"] = json!(fixture.operation());
    assert!(
        fixture
            .run(Action::IssueDecisionPrepare, &wrong_subject)
            .is_err()
    );
    assert_eq!(fixture.authority_bytes(), before);
    // Use the actual shell time once, then test each pure owner boundary at
    // that same observed instant and canonical cut without sleeping.
    let prepare_at = |cut: &crate::planning::service::CurrentPlanSourceV2,
                      original: &Value,
                      observed_at: u64| {
        use keelume_engine::planning::draft::{
            IssueMutationFactsV1, IssueRequestV1, PlanAdmissionObservationV1,
        };
        let request = IssueRequestV1::from_json(&fixture.bytes(original)).unwrap();
        let workspace = crate::planning::service::declared_binding_digest(&cut.authority).unwrap();
        cut.view.initialized().unwrap().planning.prepare_issue(
            &request,
            &workspace,
            PlanAdmissionObservationV1::new(
                observed_at,
                cut.view.source.cut().last_sequence,
                cut.view.source.cut().last_digest.clone().unwrap(),
            ),
            &IssueMutationFactsV1::default(),
        )
    };
    {
        let cut = fixture.cut();
        let observed_at = crate::mutation::current_admission_time().unwrap();
        let mut bounded = first.clone();
        bounded["decision"]["grant"]["grant"]["maximum_revision"] = json!(2);
        bounded["decision"]["grant"]["grant"]["original_text"] = json!(
            "I authorize the named delegate to defer only the specified Issue within the exact revision, time and courier restrictions in this grant."
        );
        prepare_at(&cut, &bounded, observed_at).unwrap();
        let mut inclusive_time = bounded.clone();
        inclusive_time["decision"]["grant"]["grant"]["not_before_unix_ms"] = json!(observed_at);
        inclusive_time["decision"]["grant"]["grant"]["expires_at_unix_ms"] = json!(observed_at);
        prepare_at(&cut, &inclusive_time, observed_at).unwrap();
        for (field, value) in [
            ("issue_id", other_issue_id),
            ("maximum_revision", json!(1)),
            (
                "not_before_unix_ms",
                json!(observed_at.checked_add(1).unwrap()),
            ),
            (
                "expires_at_unix_ms",
                json!(observed_at.checked_sub(1).unwrap()),
            ),
        ] {
            let mut wrong = bounded.clone();
            wrong["decision"]["grant"]["grant"][field] = value;
            let error = prepare_at(&cut, &wrong, observed_at).unwrap_err();
            assert_eq!(error.code, PlanningErrorCode::InvalidRequest, "{field}");
            assert_eq!(
                error.detail, "Issue grant scope, delegate, revision or observed time differs",
                "{field}"
            );
            assert_eq!(fixture.authority_bytes(), before, "{field}");
        }
        let mut relayed = bounded.clone();
        relayed["actor_reference"] = json!("issue-courier");
        relayed["confirmation"]["actor_reference"] = json!("issue-courier");
        relayed["decision"]["transport"] = json!("relayed");
        prepare_at(&cut, &relayed, observed_at).unwrap();
        for (pointer, value) in [
            ("/decision/grant/grant/permitted_couriers", json!([])),
            ("/decision/transport", json!("direct")),
        ] {
            let mut wrong = relayed.clone();
            *wrong.pointer_mut(pointer).unwrap() = value;
            let error = prepare_at(&cut, &wrong, observed_at).unwrap_err();
            assert_eq!(error.code, PlanningErrorCode::InvalidRequest, "{pointer}");
            assert_eq!(
                error.detail,
                "declared direct/relayed decision or original courier restriction differs",
                "{pointer}"
            );
            assert_eq!(fixture.authority_bytes(), before, "{pointer}");
        }
    }
    let first_result = fixture.run(Action::IssueChange, &first).unwrap();
    let before = fixture.authority_bytes();
    assert!(
        fixture
            .run(Action::IssueDecisionPrepare, &input)
            .unwrap_err()
            .to_string()
            .contains("operation is known")
    );
    assert_eq!(
        fixture.run(Action::IssueDecisionPrepare, &first).unwrap()["receipt"],
        first_result["receipt"]
    );
    let history = fixture.run(Action::IssueHistory, &history_request).unwrap();
    let first_row = &history["facts"]["result"]["items"][1];
    assert_eq!(first_row["resolved_grant"], grant);
    let binding = first_row["recorded_grant"].clone();
    assert_eq!(binding["operation_epoch"], first["operation_epoch"]);
    assert_eq!(binding["operation_id"], first["operation_id"]);
    let generic_request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "project_id":"PROJECT","generation_id":record["generation_id"],"kind":"issue",
        "limit":20,"continuation":null});
    let generic = crate::query::history_json(fixture.roots(), &fixture.bytes(&generic_request))
        .unwrap()
        .as_json()
        .clone();
    let generic_row = generic["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["judgment"]["coordinate"]["operation_id"] == first["operation_id"])
        .unwrap();
    assert_eq!(generic_row["judgment"], *first_row);
    assert_eq!(fixture.authority_bytes(), before);

    let mut next = ng005_issue_envelope(fixture.roots(), fixture.operation(), "issue-courier");
    next["route"] = json!("issue_change");
    next["issue_id"] = issue_id.clone();
    next["change"] = input["change"].clone();
    next["change"]["change"]["fields"]["decision"] = json!("not_adopted");
    next["decision"] = input["decision"].clone();
    next["decision"]["transport"] = json!("relayed");
    next["decision"]["decision_id"] = json!(fixture.operation());
    next["decision"]["grant"] = binding.clone();
    let second = fixture.run(Action::IssueDecisionPrepare, &next).unwrap()
        ["preparation"]["request_template"].clone();
    let before = fixture.authority_bytes();
    for key in ["operation_id", "grant_root"] {
        let mut wrong = second.clone();
        wrong["decision"]["grant"][key] = json!(fixture.operation());
        assert!(fixture.run(Action::IssueChange, &wrong).is_err());
    }
    let mut wrong_delegate = second.clone();
    wrong_delegate["decision"]["decision_maker_reference"] = json!("other-delegate");
    let error = fixture
        .run(Action::IssueChange, &wrong_delegate)
        .unwrap_err();
    assert_eq!(error.code(), "invalid_request");
    assert_eq!(
        error.detail(),
        "Issue grant scope, delegate, revision or observed time differs"
    );
    let mut future = next.clone();
    future["operation_epoch"] = json!(next["operation_epoch"].as_u64().unwrap() + 1);
    assert!(fixture.run(Action::IssueDecisionPrepare, &future).is_err());
    assert_eq!(fixture.authority_bytes(), before);
    let mut conflicting_grant = second.clone();
    conflicting_grant["decision"]["grant"] = json!({"kind":"inline","grant":grant});
    {
        let cut = fixture.cut();
        prepare_at(
            &cut,
            &conflicting_grant,
            crate::mutation::current_admission_time().unwrap(),
        )
        .unwrap();
    }
    conflicting_grant["decision"]["grant"]["grant"]["original_text"] =
        json!("A different original under the same already admitted grant ID.");
    let error = fixture
        .run(Action::IssueChange, &conflicting_grant)
        .unwrap_err();
    assert_eq!(error.code(), "invalid_request");
    assert_eq!(
        error.detail(),
        "same Issue grant ID has a different original"
    );
    assert_eq!(fixture.authority_bytes(), before);
    let second_result = fixture.run(Action::IssueChange, &second).unwrap();

    let mut revoke = ng005_issue_envelope(fixture.roots(), fixture.operation(), "decision-human");
    revoke["route"] = json!("issue_change");
    revoke["issue_id"] = issue_id;
    revoke["change"] = next["change"].clone();
    revoke["change"]["change"]["note"] = json!("The issuer withdrew the recorded grant");
    let mut human = fixture.human_decision_original(Value::Null);
    human["statement"] = json!("Revoke this exact Issue grant");
    human["original_text"] =
        json!("As issuer I revoke the disclosed Issue grant immediately for future decisions.");
    revoke["observed_revocations"] = json!([{
        "grant_root":binding["grant_root"],"effective_at_unix_ms":0,"original":human}]);
    let before = fixture.authority_bytes();
    assert!(fixture.run(Action::IssueChange, &revoke).is_err());
    let revocation = fixture.run(Action::IssueDecisionPrepare, &revoke).unwrap()
        ["preparation"]["request_template"].clone();
    let mut impostor = revocation.clone();
    impostor["observed_revocations"][0]["original"]["actor_reference"] = json!("not-the-issuer");
    assert!(
        fixture
            .run(Action::IssueChange, &impostor)
            .unwrap_err()
            .to_string()
            .contains("issuer")
    );
    let mut altered_time = revocation.clone();
    altered_time["observed_revocations"][0]["effective_at_unix_ms"] = json!(1);
    assert!(
        fixture
            .run(Action::IssueDecisionPrepare, &altered_time)
            .is_err()
    );
    assert_eq!(fixture.authority_bytes(), before);
    let pointer = fixture.root.path().join(".keelume/current-v3/pointer.json");
    let before_revocation_pointer = std::fs::read(&pointer).unwrap();
    fixture.run(Action::IssueChange, &revocation).unwrap();
    let current_pointer = std::fs::read(&pointer).unwrap();
    let expected = fixture.run(Action::IssueHistory, &history_request).unwrap();
    std::fs::write(&pointer, &before_revocation_pointer).unwrap();
    assert_eq!(
        fixture.run(Action::IssueHistory, &history_request).unwrap(),
        expected
    );
    std::fs::write(&pointer, &current_pointer).unwrap();

    let mut after = next.clone();
    after["operation_id"] = json!(fixture.operation());
    after["expected_planning_root"] =
        crate::project::validate(fixture.roots()).unwrap().as_json()["planning_root"].clone();
    after["change"]["change"]["fields"]["decision"] = json!("deferred");
    let after = fixture.run(Action::IssueDecisionPrepare, &after).unwrap()
        ["preparation"]["request_template"].clone();
    let before = fixture.authority_bytes();
    assert!(
        fixture
            .run(Action::IssueChange, &after)
            .unwrap_err()
            .to_string()
            .contains("revoked")
    );
    assert_eq!(
        fixture.run(Action::IssueChange, &second).unwrap()["receipt"],
        second_result["receipt"]
    );
    assert_eq!(
        fixture.run(Action::IssueDecisionPrepare, &first).unwrap()["receipt"],
        first_result["receipt"]
    );
    let mut conflict = first.clone();
    conflict["change"]["change"]["note"] = json!("Another complete original");
    let error = fixture
        .run(Action::IssueDecisionPrepare, &conflict)
        .unwrap_err();
    assert_eq!(error.code(), "operation_conflict");
    assert_eq!(fixture.authority_bytes(), before);
}

#[test]
fn ng005_public_pending_frozen_link_compound_authority_and_cold_exact() {
    use crate::planning::api::PlanningActionV1 as Action;
    use serde_json::json;
    let fixture = Ng002PublicFixture::new();
    fixture.freeze();
    let finding_packet = fixture.packet_roots(2).remove(0);
    let mut negative = fixture.prepare_input(2, &finding_packet);
    let obligation = negative["request"]["passed_obligations"]
        .as_array_mut()
        .unwrap()
        .remove(0);
    negative["request"]["verdict"] = json!("changes_requested");
    negative["request"]["findings"] = json!([{
        "obligation_key":obligation["obligation_key"],"obligation_root":obligation["obligation_root"],
        "severity":"minor","summary":"Keep the exact Plan review question with its owner"}]);
    fixture.submit(&negative);
    let actual = fixture.read(2);
    let result = &actual["packets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["packet"]["packet_root"] == finding_packet)
        .unwrap()["current_result"];
    let reference_read = ng005_reference_only_original(
        fixture.roots(),
        || fixture.operation(),
        json!({"kind":"plan_review_finding","candidate":result["metadata"]["candidate_ref"],
            "candidate_root":result["metadata"]["candidate_root"],
            "result_coordinate":result["metadata"]["coordinate"],"result_root":result["result_root"],
            "finding_root":result["open_findings"][0]["finding"]["finding_root"]}),
    );
    let mut correction = fixture.prepare_input(2, &finding_packet);
    let mut use_ = correction["request"]["predecessor_dispositions"][0].clone();
    use_.as_object_mut().unwrap().remove("decision");
    use_["original_index"] = json!(0);
    use_["candidate_ref"] = correction["request"]["candidate_ref"].clone();
    use_["candidate_root"] = actual["candidate"]["candidate_root"].clone();
    use_["applicability_reason"] =
        json!("The exact owner question is answered by this bounded review");
    correction["request"]["predecessor_dispositions"][0]["decision"] = json!("resolved");
    correction["request"]["predecessor_dispositions"][0]["resolution_reason"] =
        json!("The complete original remains attributed to the review owner");
    correction["request"]["predecessor_dispositions"][0]["supporting_uses"] = json!([use_]);
    correction["request"]["supporting_context"] = json!([{
        "observation_kind":"reviewer_judgment","source_kind":"fixture-review",
        "source_locator":"fixture://plan-question-resolution",
        "conclusion":"The exact review question has a supported owner disposition",
        "limitations":"Synthetic public lifecycle witness","material_digest":null,"diagnostic_location":null}]);
    fixture.submit(&correction);
    for root in fixture.packet_roots(2) {
        if root != finding_packet {
            fixture.submit(&fixture.prepare_input(2, &root));
        }
    }
    assert_eq!(fixture.read(2)["readiness"]["ready"], true);
    let replaced = fixture.run(Action::IssueCurrent, &reference_read).unwrap();
    assert_eq!(
        replaced["facts"]["result"]["item"]["reference_status"][0]["current_status_unavailable"],
        true
    );
    assert!(replaced["facts"]["result"]["item"]["reference_status"][0]["current_status"].is_null());
    let facts = fixture
        .run(Action::ApprovalPrepare, &fixture.read_input(2))
        .unwrap();
    let preparation = &facts["facts"]["preparation"];
    let source = plan_source_endpoint(
        &preparation["source_bundle"],
        &preparation["delta"]["after_sources"],
    )
    .iter()
    .find(|row| row["key"]["source_ref"]["kind"] == "goal")
    .unwrap();
    let frozen = fixture.read(2);
    let binding = json!({"kind":"goal","plan":{"plan_id":"P","revision":2},
        "candidate_root":frozen["candidate"]["candidate_root"],"source_id":source["id"]});
    let target = json!({"kind":"plan","reference":{"plan_id":"P","revision":2},
        "candidate_root":binding["candidate_root"]});
    let mut record = ng005_issue_envelope(fixture.roots(), fixture.operation(), "issue-courier");
    record["record"] = json!({"kind":"general",
        "source":{"kind":"user","original_proposer":"original-user","registered_by":"issue-courier",
            "relay":["relay-one"],"source_reference":"fixture://complete-user-issue"},
        "content":"Preserve the complete goal","impact_bindings":[binding],"links":[]});
    let record = ng007_issue_prepared(fixture.roots(), &record);
    let registered = fixture.run(Action::IssueRecord, &record).unwrap();
    let issue_id = registered["receipt"]["issue_id"].clone();
    assert!(issue_id.is_string());
    let current_request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "kind":"issue_read","project_id":"PROJECT","generation_id":record["generation_id"],
        "expected_planning_root":null,"selection":{"mode":"current","issue_id":issue_id}});
    let read = || fixture.run(Action::IssueCurrent, &current_request).unwrap();
    assert_eq!(
        read()["facts"]["result"]["item"]["issue"]["body"]["fields"]["decision"],
        "pending"
    );
    let blocked_read = fixture.read(2);
    assert_eq!(blocked_read["issue_gate"]["status"], "blocked");
    assert_eq!(
        blocked_read["issue_gate"]["blockers"][0]["issue_id"],
        issue_id
    );
    let prepared = fixture.prepare_decision(&fixture.decision_proposal(2, false), false);
    assert_eq!(prepared["proposal"]["issue_gate"]["status"], "blocked");
    let before = fixture.authority_bytes();
    assert!(
        fixture
            .run(Action::Approve, &prepared["proposal"]["request_template"])
            .is_err()
    );
    assert_eq!(fixture.authority_bytes(), before);

    // The target is a real Frozen original, with no circular Approved prerequisite.
    let mut link = ng005_issue_envelope(fixture.roots(), fixture.operation(), "issue-courier");
    link["route"] = json!("issue_change");
    link["issue_id"] = issue_id.clone();
    link["change"] = json!({"kind":"general","change":{
        "fields":{"content":"Preserve the complete goal","impact_bindings":[binding],
            "decision":"pending","reason":null,"revisit_conditions":[],
            "links":[{"binding":binding,"target":target}]},
        "provenance_correction":null,"note":"Link the exact existing candidate"}});
    for field in ["candidate_root", "reference"] {
        let mut wrong = link.clone();
        wrong["change"]["change"]["fields"]["links"][0]["target"][field] = if field == "reference" {
            json!({"plan_id":"P","revision":999})
        } else {
            json!(fixture.operation())
        };
        assert!(fixture.run(Action::IssueChange, &wrong).is_err());
        assert_eq!(fixture.authority_bytes(), before);
    }
    let link_input = ng007_issue_input(fixture.roots(), &link);
    let mut malformed = link_input.clone();
    malformed["intent"]["change"]["change"] = json!([]);
    assert_eq!(
        crate::planning::api::issue_prepare_json(
            fixture.roots(),
            "change",
            &fixture.bytes(&malformed)
        )
        .unwrap_err()
        .code(),
        "invalid_request"
    );
    let link = ng007_issue_prepared(fixture.roots(), &link);
    fixture.run(Action::IssueChange, &link).unwrap();
    let mut stale = link_input.clone();
    stale["operation_id"] = json!(fixture.operation());
    assert_eq!(
        crate::planning::api::issue_prepare_json(fixture.roots(), "change", &fixture.bytes(&stale))
            .unwrap_err()
            .code(),
        "prepare_binding_mismatch"
    );
    let clear = fixture.read(2);
    assert_eq!(clear["issue_gate"]["status"], "clear");
    let prepared = fixture.prepare_decision(&fixture.decision_proposal(2, false), false);
    assert_eq!(prepared["proposal"]["issue_gate"]["status"], "clear");
    let approval = prepared["proposal"]["request_template"].clone();
    fixture.run(Action::Approve, &approval).unwrap();
    assert_eq!(
        read()["facts"]["result"]["item"]["issue"]["body"]["fields"]["decision"],
        "pending"
    );
    assert_eq!(fixture.status()["state"], "initialized");
    assert_eq!(
        crate::project::validate(fixture.roots()).unwrap().as_json()["valid"],
        true
    );

    // Replacing a once-linked target needs the same exact amendment authority
    // whether done directly or through an intervening removal and cold read.
    let approved_target = {
        let queried = crate::query::current_owner_json(
            fixture.roots(),
            "plan",
            &fixture.bytes(
                &json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
                "generation_id":record["generation_id"],"project_id":"PROJECT","plan_id":"P"}),
            ),
        )
        .unwrap();
        let latest = &queried.as_json()["facts"]["latest_approval"];
        let reference = json!({"plan_id":"P","revision":3});
        assert_eq!(latest["reference"], reference);
        let candidate_root =
            keelume_model::Sha256Digest::new(latest["candidate_root"].as_str().unwrap()).unwrap();
        json!({"kind":"plan","reference":reference,"candidate_root":candidate_root})
    };
    let mut replacement =
        ng005_issue_envelope(fixture.roots(), fixture.operation(), "decision-human");
    replacement["route"] = json!("issue_change");
    replacement["issue_id"] = issue_id.clone();
    replacement["change"] = link["change"].clone();
    replacement["change"]["change"]["fields"]["links"][0]["target"] = approved_target;
    let prepared = fixture
        .run(Action::IssueDecisionPrepare, &replacement)
        .unwrap();
    assert_eq!(
        prepared["preparation"]["required_actions"],
        json!(["amend_protected"])
    );
    let before = fixture.authority_bytes();
    assert!(fixture.run(Action::IssueChange, &replacement).is_err());
    assert_eq!(fixture.authority_bytes(), before);
    let mut removal = ng005_issue_envelope(fixture.roots(), fixture.operation(), "issue-courier");
    removal["route"] = json!("issue_change");
    removal["issue_id"] = issue_id.clone();
    removal["change"] = link["change"].clone();
    removal["change"]["change"]["fields"]["links"] = json!([]);
    assert_eq!(
        fixture.run(Action::IssueDecisionPrepare, &removal).unwrap()["preparation"]["required_actions"],
        json!([])
    );
    fixture.run(Action::IssueChange, &removal).unwrap();
    assert_eq!(
        read()["facts"]["result"]["item"]["issue"]["body"]["fields"]["links"],
        json!([])
    );
    replacement["expected_planning_root"] =
        crate::project::validate(fixture.roots()).unwrap().as_json()["planning_root"].clone();
    let prepared = fixture
        .run(Action::IssueDecisionPrepare, &replacement)
        .unwrap();
    assert_eq!(
        prepared["preparation"]["required_actions"],
        json!(["amend_protected"])
    );
    let before = fixture.authority_bytes();
    assert!(fixture.run(Action::IssueChange, &replacement).is_err());
    assert_eq!(fixture.authority_bytes(), before);
    replacement["decision"] = json!({"authority":"human","transport":"direct",
        "original":fixture.human_decision_original(prepared["preparation"]["subject_root"].clone())});
    fixture.run(Action::IssueChange, &replacement).unwrap();

    let mut compound = ng005_issue_envelope(fixture.roots(), fixture.operation(), "issue-delegate");
    compound["route"] = json!("issue_change");
    compound["issue_id"] = issue_id.clone();
    compound["change"] = json!({"kind":"general","change":{
        "fields":{"content":"Defer the narrower follow-up","impact_bindings":[],"decision":"deferred",
            "reason":"The human scoped this follow-up out of the delivery","revisit_conditions":["Next Plan"],
            "links":[]},"provenance_correction":null,"note":"Retain the original source"}});
    let prepared = fixture
        .run(Action::IssueDecisionPrepare, &compound)
        .unwrap();
    assert_eq!(prepared["write_authorized"], false);
    let required = prepared["preparation"]["required_actions"]
        .as_array()
        .unwrap();
    assert!(required.contains(&json!("defer")));
    assert!(required.contains(&json!("amend_protected")));
    let grant = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "grant_id":fixture.operation(),"issuer_reference":"issue-human","delegate_reference":"issue-delegate",
        "project_id":"PROJECT","generation_id":record["generation_id"],"issue_id":issue_id,
        "allowed_actions":["defer"],"maximum_revision":10,"not_before_unix_ms":null,
        "expires_at_unix_ms":null,"permitted_couriers":null,
        "statement":"Authorize only the listed exact Issue actions","source_reference":"fixture://issue-grant",
        "original_text":"The named delegate may exercise only these listed actions for this Issue."});
    compound["decision"] = json!({"authority":"delegated","transport":"direct",
        "decision_id":fixture.operation(),"decision_maker_reference":"issue-delegate",
        "subject_root":prepared["preparation"]["subject_root"],
        "statement":"Apply the complete disclosed change","source_reference":"fixture://issue-decision",
        "original_text":"I defer this exact Issue with the disclosed content and binding changes.",
        "grant":{"kind":"inline","grant":grant}});
    let before = fixture.authority_bytes();
    assert!(
        fixture.run(Action::IssueChange, &compound).is_err(),
        "defer alone covered protected amendment"
    );
    assert_eq!(fixture.authority_bytes(), before);
    compound["decision"]["grant"]["grant"]["allowed_actions"] = json!(["defer", "amend_protected"]);
    let mut altered = compound.clone();
    altered["change"]["change"]["fields"]["content"] = json!("Another subject");
    assert!(fixture.run(Action::IssueChange, &altered).is_err());
    assert_eq!(fixture.authority_bytes(), before);
    let pointer = fixture.root.path().join(".keelume/current-v3/pointer.json");
    let before_change_pointer = std::fs::read(&pointer).unwrap();
    let changed = fixture.run(Action::IssueChange, &compound).unwrap();
    let current_pointer = std::fs::read(&pointer).unwrap();
    let expected = read();
    assert_eq!(
        expected["facts"]["result"]["item"]["issue"]["body"]["fields"]["decision"],
        "deferred"
    );
    assert_eq!(
        expected["facts"]["result"]["item"]["issue"]["source"]["original_proposer"],
        "original-user"
    );
    std::fs::write(&pointer, &before_change_pointer).unwrap();
    assert_eq!(
        read(),
        expected,
        "cold tail re-admitted or lost the recorded compound decision"
    );
    std::fs::write(&pointer, &current_pointer).unwrap();
    let before = fixture.authority_bytes();
    let exact =
        crate::planning::api::query_operation_json(fixture.roots(), &fixture.bytes(&compound))
            .unwrap();
    assert_eq!(exact.as_json()["outcome"], "exact");
    assert_eq!(exact.as_json()["receipt"], changed["receipt"]);
    assert_eq!(
        fixture.run(Action::IssueChange, &compound).unwrap()["receipt"],
        changed["receipt"]
    );
    assert_eq!(
        fixture
            .run(Action::IssueDecisionPrepare, &compound)
            .unwrap()["outcome"],
        "exact"
    );
    let mut conflict = compound.clone();
    conflict["change"]["change"]["note"] = json!("Different complete original");
    let conflict =
        crate::planning::api::query_operation_json(fixture.roots(), &fixture.bytes(&conflict))
            .unwrap();
    assert_eq!(conflict.as_json()["outcome"], "conflict");
    assert_eq!(fixture.authority_bytes(), before);
    let mut history = current_request;
    history["selection"] =
        json!({"mode":"history","issue_id":issue_id,"limit":20,"after_sequence":null});
    let history = fixture.run(Action::IssueHistory, &history).unwrap();
    let rows = history["facts"]["result"]["items"].as_array().unwrap();
    assert_eq!(rows.len(), 5);
    assert_eq!(rows[4]["request"], compound);
    assert_eq!(
        rows[4]["resolved_grant"],
        compound["decision"]["grant"]["grant"]
    );
    assert_eq!(
        rows[0]["request"]["record"]["source"]["relay"],
        json!(["relay-one"])
    );
}

#[test]
fn issue_comparison_reopens_an_evicted_reviewed_frozen_and_its_predecessor() {
    use crate::planning::api::PlanningActionV1 as Action;
    use keelume_engine::planning::draft::{IssueImpactBindingV1, IssueReadDemandV1};
    use serde_json::json;

    let fixture = Ng002PublicFixture::new();
    let publish = |revision, state, goal, route, action| {
        let request = fixture.candidate_request(&fixture.candidate(revision, state, goal), route);
        fixture.run(action, &request).unwrap();
    };
    let reference = |revision| PlanRef {
        plan_id: keelume_model::PlanId::new("P").unwrap(),
        revision: Revision::new(revision).unwrap(),
    };
    fixture.freeze();
    fixture.record_all_with_goal_finding(2);
    publish(
        3,
        DeclarationState::Frozen,
        "A corrected goal",
        "plan_revise",
        Action::Revise,
    );
    let (earlier, reviewed, binding) = {
        let cut = fixture.cut();
        let planning = &cut.view.initialized().unwrap().planning;
        let earlier = planning.issue_plan_commitment_facts(&reference(2)).unwrap();
        let reviewed = planning.issue_plan_commitment_facts(&reference(3)).unwrap();
        let unchanged = earlier
            .impact_bindings()
            .into_iter()
            .find(|binding| matches!(binding, IssueImpactBindingV1::Requirement { .. }))
            .unwrap();
        (
            earlier.target().clone(),
            reviewed.target().clone(),
            unchanged,
        )
    };
    for packet in fixture.packet_roots(3) {
        let mut review = fixture.prepare_input(3, &packet);
        for prior in review["request"]["predecessor_dispositions"]
            .as_array_mut()
            .unwrap()
        {
            prior["decision"] = json!("not_applicable");
            prior["applicability_reason"] =
                json!("The corrected goal replaces the original ambiguity");
        }
        fixture.submit(&review);
    }
    let approval = fixture.prepare_decision(&fixture.decision_proposal(3, false), false);
    fixture
        .run(Action::Approve, &approval["proposal"]["request_template"])
        .unwrap();
    publish(
        5,
        DeclarationState::Draft,
        "A successor goal",
        "plan_save_draft",
        Action::SavePlan,
    );
    publish(
        6,
        DeclarationState::Frozen,
        "A successor goal",
        "plan_freeze",
        Action::Freeze,
    );
    fixture.record_all_with_goal_finding(6);
    publish(
        7,
        DeclarationState::Frozen,
        "A corrected successor goal",
        "plan_revise",
        Action::Revise,
    );

    let mut cut = fixture.cut();
    let planning = cut.view.initialized().unwrap().planning.clone();
    assert!(planning.record(&reference(2)).is_none());
    assert!(planning.record(&reference(3)).is_none());
    let demand = IssueReadDemandV1 {
        commitments: vec![earlier, reviewed.clone()],
        references: vec![],
    };
    // Exercise the selected historical dependency on the same acquired cut.
    // Opening a new cut could fail for a separate tail-replay dependency.
    let revisions = fixture.root.path().join(".keelume/plans/P/revisions");
    let path = revisions.join("3.md");
    let original = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    let missing = cut
        .view
        .acquire_issue_projection(&cut.store, &planning, &reference(2), &demand)
        .err()
        .expect("missing reviewed Frozen must fail acquisition");
    assert!(
        missing
            .detail()
            .contains("necessary historical Frozen original is absent"),
        "{missing}"
    );
    std::fs::copy(revisions.join("2.md"), &path).unwrap();
    assert!(
        cut.view
            .acquire_issue_projection(&cut.store, &planning, &reference(2), &demand)
            .is_err()
    );
    std::fs::write(&path, original).unwrap();
    drop(cut);

    let mut request = ng005_issue_envelope(fixture.roots(), fixture.operation(), "issue-courier");
    request["record"] = json!({"kind":"general",
        "source":{"kind":"user","original_proposer":"original-user","registered_by":"issue-courier",
            "relay":[],"source_reference":"fixture://historical-requirement"},
        "content":"Track the unchanged requirement across the reviewed correction",
        "impact_bindings":[binding],"links":[{"binding":binding,"target":reviewed}]});
    let recorded = fixture.run(Action::IssueRecord, &request).unwrap();
    assert_eq!(recorded["commit"], "committed");
    let issue_id = &recorded["receipt"]["issue_id"];
    let mut history_request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "kind":"issue_read","project_id":"PROJECT","generation_id":request["generation_id"],
        "expected_planning_root":null,"selection":{"mode":"history","issue_id":issue_id,
        "limit":20,"after_sequence":null}});
    let previous = fixture.run(Action::IssueHistory, &history_request).unwrap();
    let mut change = ng005_issue_envelope(fixture.roots(), fixture.operation(), "decision-human");
    change["route"] = json!("issue_change");
    change["issue_id"] = issue_id.clone();
    change["change"] = json!({"kind":"general","change":{"fields":{
        "content":request["record"]["content"],"impact_bindings":request["record"]["impact_bindings"],
        "decision":"deferred","reason":"The fixture owner will revisit the linked requirement",
        "revisit_conditions":["Next corrected Plan"],"links":request["record"]["links"]},
        "provenance_correction":null,"note":"Preserve both historical endpoints and the original proposer"}});
    let preparation = fixture.run(Action::IssueDecisionPrepare, &change).unwrap();
    let subject = &preparation["preparation"]["subject_root"];
    change["decision"] = json!({"authority":"human","transport":"direct",
        "original":fixture.human_decision_original(subject.clone())});

    change["decision"]["original"]["statement"] =
        json!("Defer this linked fixture requirement until its next corrected Plan");
    change["decision"]["original"]["original_text"] =
        json!("I authorize the exact linked Issue change in this controlled fixture.");
    change["decision"]["original"]["source_reference"] =
        json!("fixture://approval-of-linked-issue-change");

    let before = fixture.authority_bytes();
    let mut wrong = change.clone();
    wrong["decision"]["original"]["subject_root"] = json!(fixture.operation());
    let wrong_error = fixture.run(Action::IssueChange, &wrong).unwrap_err();
    assert!(wrong_error.detail().contains("complete decision subject"));
    assert_eq!(fixture.authority_bytes(), before);

    let original = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    let missing_before = fixture.authority_bytes();
    let missing_error = fixture.run(Action::IssueChange, &change).unwrap_err();
    assert_eq!(fixture.authority_bytes(), missing_before);
    std::fs::copy(revisions.join("2.md"), &path).unwrap();
    let substitute_before = fixture.authority_bytes();
    let substitute_error = fixture.run(Action::IssueChange, &change).unwrap_err();
    assert_eq!(fixture.authority_bytes(), substitute_before);
    std::fs::write(&path, original).unwrap();
    assert_eq!(fixture.authority_bytes(), before);

    let changed = fixture.run(Action::IssueChange, &change).unwrap();
    let committed = fixture.authority_bytes();
    let exact =
        crate::planning::api::query_operation_json(fixture.roots(), &fixture.bytes(&change))
            .unwrap();
    assert_eq!(exact.as_json()["outcome"], "exact");
    assert_eq!(exact.as_json()["receipt"], changed["receipt"]);
    let after = fixture.run(Action::IssueHistory, &history_request).unwrap();
    let old_rows = previous["facts"]["result"]["items"].as_array().unwrap();
    let rows = after["facts"]["result"]["items"].as_array().unwrap();
    assert_eq!(rows.len(), old_rows.len() + 1);
    assert_eq!(&rows[..old_rows.len()], old_rows.as_slice());
    assert_eq!(rows.last().unwrap()["request"], change);
    history_request["selection"] = json!({"mode":"current","issue_id":issue_id});
    let current = fixture.run(Action::IssueCurrent, &history_request).unwrap();
    let issue = &current["facts"]["result"]["item"]["issue"];
    assert_eq!(issue["body"]["fields"]["decision"], "deferred");
    assert_eq!(issue["body"]["fields"]["links"], request["record"]["links"]);
    assert_eq!(
        issue["source"]["original_proposer"],
        request["record"]["source"]["original_proposer"]
    );
    assert_eq!(fixture.authority_bytes(), committed);
    println!(
        "S1_CHANGE_ISSUE_ORIGINALS {}",
        json!({"record_request":request,"record":recorded,
        "change_request":change,"preparation":preparation,"wrong_subject":wrong_error,
        "missing_original":missing_error,"substituted_original":substitute_error,
        "result":changed,"exact":exact.as_json(),"prior_history":previous,"history":after,"current":current})
    );
}

#[test]
fn ng005_consecutive_frozen_corrections_preserve_approval_and_exact_issue_links() {
    use crate::planning::api::PlanningActionV1 as Action;
    use serde_json::json;
    let fixture = Ng002PublicFixture::new();
    fixture.freeze();
    fixture.record_all_with_goal_finding(2);
    for (revision, goal) in [
        (3, "Clarify the complete observable outcome"),
        (4, "Specify the corrected observable outcome"),
    ] {
        let request = fixture.candidate_request(
            &fixture.candidate(revision, DeclarationState::Frozen, goal),
            "plan_revise",
        );
        fixture.run(Action::Revise, &request).unwrap();
        for packet in fixture.packet_roots(revision) {
            let mut input = fixture.prepare_input(revision, &packet);
            for prior in input["request"]["predecessor_dispositions"]
                .as_array_mut()
                .unwrap()
            {
                prior["decision"] = json!("not_applicable");
                prior["applicability_reason"] =
                    json!("The revision replaces the earlier unclear outcome");
            }
            if revision == 3 {
                let passed = input["request"]["passed_obligations"]
                    .as_array_mut()
                    .unwrap();
                if let Some(i) = passed
                    .iter()
                    .position(|o| o["obligation_key"]["kind"] == "review_goal_contract")
                {
                    let failed = passed.remove(i);
                    input["request"]["verdict"] = json!("changes_requested");
                    input["request"]["findings"] = json!([{"obligation_key":failed["obligation_key"],
                        "obligation_root":failed["obligation_root"],"severity":"minor","summary":"Make the new outcome observable"}]);
                }
            }
            fixture.submit(&input);
        }
    }
    let fresh = fixture.read(4);
    assert_eq!(fresh["readiness"]["ready"], true);
    assert_eq!(fresh["issue_gate"]["status"], "clear");
    let prepared = fixture.prepare_decision(&fixture.decision_proposal(4, false), false);
    assert_eq!(prepared["proposal"]["issue_gate"]["status"], "clear");

    let mut issue = ng005_issue_envelope(fixture.roots(), fixture.operation(), "issue-courier");
    let linked = |revision| {
        let reference = json!({"plan_id":"P","revision":revision});
        let goal = json!({"kind":"goal","plan":reference});
        json!({"kind":"general","source":{"kind":"user","original_proposer":"original-user","registered_by":"issue-courier","relay":[],"source_reference":"fixture://corrected-goal"},
            "content":"Track the original goal through correction", "impact_bindings":[goal],
            "links":[{"binding":goal,"target":{"kind":"plan","reference":reference}}]})
    };
    // Resolving a first Issue against the head needs no retired original.
    let old_path = fixture.root.path().join(".keelume/plans/P/revisions/2.md");
    let original = std::fs::read(&old_path).unwrap();
    issue["record"] = linked(4);
    let prepare = |record: &serde_json::Value| {
        crate::planning::api::issue_prepare_json(
            fixture.roots(),
            "record",
            &fixture.bytes(&ng007_issue_input(fixture.roots(), record)),
        )
    };
    assert_eq!(prepare(&issue).unwrap().as_json()["status"], "prepared");
    let mut cut = fixture.cut();
    let planning = cut.view.initialized().unwrap().planning.clone();
    let floor = |revision| PlanRef {
        plan_id: keelume_model::PlanId::new("P").unwrap(),
        revision: Revision::new(revision).unwrap(),
    };
    let old_demand = keelume_engine::planning::draft::IssueReadDemandV1 {
        commitments: vec![
            keelume_engine::planning::draft::IssueCommitmentTargetV1::Plan {
                reference: floor(2),
                candidate_root: fixture.operation(),
            },
        ],
        references: vec![],
    };
    assert!(
        planning
            .issue_projection(&floor(4), &Default::default())
            .next_original()
            .is_none()
    );
    assert_eq!(
        planning
            .issue_projection(&floor(4), &old_demand)
            .next_original(),
        Some(&floor(2))
    );
    // Test the historical dependency on an already-open cut. A public cold
    // acquisition can independently need the same original to replay its tail.
    std::fs::remove_file(&old_path).unwrap();
    let missing = cut
        .view
        .acquire_issue_projection(&cut.store, &planning, &floor(4), &old_demand)
        .err()
        .expect("missing selected original");
    assert!(
        missing
            .detail()
            .contains("necessary historical Frozen original is absent"),
        "{missing}"
    );
    let other = std::fs::read(fixture.root.path().join(".keelume/plans/P/revisions/3.md")).unwrap();
    std::fs::write(&old_path, other).unwrap();
    assert!(
        cut.view
            .acquire_issue_projection(&cut.store, &planning, &floor(4), &old_demand)
            .is_err()
    );
    issue["record"] = linked(2);
    std::fs::write(&old_path, &original).unwrap();
    cut.view
        .acquire_issue_projection(&cut.store, &planning, &floor(4), &old_demand)
        .unwrap();
    let pins = cut.view.issue_event_pins().to_vec();
    assert!(!pins.is_empty());
    let historical = cut
        .view
        .dependency_references()
        .into_iter()
        .find(|r| fixture.root.path().join(&r.path) == old_path)
        .unwrap();
    drop(cut);
    // The same historical chain carries an unchanged requirement link. The
    // changed goal below must block while this independent link remains valid.
    let mut unchanged = issue.clone();
    let requirement = json!({"kind":"requirement","plan":{"plan_id":"P","revision":2},
        "requirement_id":fixture.candidate(2, DeclarationState::Frozen, "Ship complete behavior").requirements[0].id});
    unchanged["record"]["impact_bindings"] = json!([requirement]);
    unchanged["record"]["links"][0]["binding"] = requirement;
    let original_requirement = prepare(&unchanged).unwrap().as_json()["request"].clone();
    let unchanged_id = fixture
        .run(Action::IssueRecord, &original_requirement)
        .unwrap()["receipt"]["issue_id"]
        .clone();
    assert_eq!(fixture.read(4)["issue_gate"]["status"], "clear");
    issue = ng005_issue_envelope(fixture.roots(), fixture.operation(), "issue-courier");
    issue["record"] = linked(2);
    let request = prepare(&issue).unwrap().as_json()["request"].clone();
    let registered = fixture.run(Action::IssueRecord, &request).unwrap();
    let blocked = fixture.read(4);
    assert_eq!(blocked["readiness"]["ready"], true);
    assert_eq!(blocked["issue_gate"]["status"], "blocked");
    let prepared = fixture.prepare_decision(&fixture.decision_proposal(4, false), false);
    assert_eq!(prepared["proposal"]["issue_gate"]["status"], "blocked");
    let before = fixture.authority_bytes();
    assert!(
        fixture
            .run(Action::Approve, &prepared["proposal"]["request_template"])
            .is_err()
    );
    assert_eq!(fixture.authority_bytes(), before);

    let mut change = ng005_issue_envelope(fixture.roots(), fixture.operation(), "decision-human");
    change["route"] = json!("issue_change");
    change["issue_id"] = registered["receipt"]["issue_id"].clone();
    change["change"] = json!({"kind":"general","change":{"fields":{"content":"Defer the earlier goal",
        "impact_bindings":[],"decision":"deferred","reason":"Review separately","revisit_conditions":["Next Plan"],"links":[]},
        "provenance_correction":null,"note":"Retain the earlier linkage in history"}});
    let decision = fixture.run(Action::IssueDecisionPrepare, &change).unwrap();
    change["decision"] = json!({"authority":"human","transport":"direct",
        "original":fixture.human_decision_original(decision["preparation"]["subject_root"].clone())});
    fixture.run(Action::IssueChange, &change).unwrap();
    let prepared = fixture.prepare_decision(&fixture.decision_proposal(4, false), false);
    assert_eq!(prepared["proposal"]["issue_gate"]["status"], "clear");
    let approval = &prepared["proposal"]["request_template"];
    let receipt = fixture.run(Action::Approve, approval).unwrap()["receipt"].clone();
    assert_eq!(
        fixture.run(Action::Approve, approval).unwrap()["receipt"],
        receipt
    );
    let selection = fixture.prepare_decision(&fixture.decision_proposal(5, true), true);
    fixture
        .run(Action::Select, &selection["proposal"]["request_template"])
        .unwrap();
    let release_gate = || {
        crate::release::read(fixture.roots(), crate::release::ReleaseReadV1::Snapshot)
            .unwrap()
            .as_json()["basis"]["issue_gate"]["status"]
            .clone()
    };
    assert_eq!(
        release_gate(),
        "clear",
        "selection must carry the unchanged r2 requirement through approval"
    );

    for (revision, state, action, route) in [
        (
            6,
            DeclarationState::Draft,
            Action::SavePlan,
            "plan_save_draft",
        ),
        (7, DeclarationState::Frozen, Action::Freeze, "plan_freeze"),
    ] {
        let candidate =
            fixture.candidate(revision, state, "Verify the corrected observable outcome");
        fixture
            .run(action, &fixture.candidate_request(&candidate, route))
            .unwrap();
    }
    fixture.pass_current_packets(7);
    let prepared = fixture.prepare_decision(&fixture.decision_proposal(7, false), false);
    assert_eq!(
        prepared["proposal"]["issue_gate"]["status"], "clear",
        "the successor gate must retain the r2 requirement"
    );

    let mut pending = ng005_issue_envelope(fixture.roots(), fixture.operation(), "issue-courier");
    pending["record"] = linked(2);
    let older_goal = prepare(&pending).unwrap().as_json()["request"].clone();
    fixture.run(Action::IssueRecord, &older_goal).unwrap();
    assert_eq!(
        release_gate(),
        "blocked",
        "the earlier goal changed in the approved Frozen chain"
    );
    let preview = fixture.read(7);
    assert_eq!(preview["issue_gate"]["status"], "not_evaluated");
    assert_eq!(
        preview["issue_gate"]["reason"],
        "commitment_dispositions_required"
    );
    let prepared = fixture.prepare_decision(&fixture.decision_proposal(7, false), false);
    assert_eq!(prepared["proposal"]["issue_gate"]["status"], "blocked");
    assert!(
        fixture
            .run(Action::Approve, &prepared["proposal"]["request_template"])
            .is_err()
    );
    let Ng002PublicFixture {
        root,
        init,
        next_operation,
    } = fixture;
    let fixture =
        crate::work_package_spec::live_candidate_contract::Fixture::resume_selected_project(root);
    let selected =
        crate::project::status(fixture.roots()).unwrap().as_json()["selected_plan"].clone();
    let work_package = crate::test_support::review::work_package_id(0);
    fixture
        .work_package("save", &fixture.next_work_package(false))
        .unwrap();
    fixture
        .work_package("freeze", &fixture.next_work_package(true))
        .unwrap();
    fixture.pass_work_package_reviews_for(&work_package);
    let packet = fixture.work_package_packet("decomposition_primary");
    let binding = &original_requirement["record"]["impact_bindings"][0];
    let mut link = ng005_issue_envelope(fixture.roots(), fixture.operation(), "decision-human");
    link["route"] = json!("issue_change");
    link["issue_id"] = unchanged_id;
    link["change"] = json!({"kind":"general","change":{"fields":{
        "content":original_requirement["record"]["content"],"impact_bindings":[binding],
        "decision":"pending","reason":null,"revisit_conditions":[],
        "links":[{"binding":binding,"target":{"kind":"work_package_spec","plan":selected,
            "reference":packet["packet"]["candidate_ref"],"candidate_root":packet["packet"]["candidate_root"]}}]},
        "provenance_correction":null,"note":"Link the original requirement to its allocated Frozen WorkPackage"}});
    let decision = ng005_issue_call(fixture.roots(), Action::IssueDecisionPrepare, &link).unwrap();
    link["decision"] = json!({"authority":"human","transport":"direct",
        "original":{"decision_id":fixture.operation(),"actor_reference":"decision-human",
        "subject_root":decision["preparation"]["subject_root"],
        "statement":"Approve this exact replacement requirement link",
        "source_reference":"fixture://human-original",
        "original_text":"Link the earlier unchanged requirement to its allocated Frozen WorkPackage.",
        "permitted_couriers":null}});
    ng005_issue_call(fixture.roots(), Action::IssueChange, &link).unwrap();
    let readiness = fixture
        .work_package("readiness", &fixture.work_package_selector(true))
        .unwrap();
    assert_eq!(
        readiness["facts"]["issue_gate"]["status"], "clear",
        "{readiness}"
    );
    let approval = fixture.work_package_approval(
        "work_package-human",
        fixture.human_work_package_decision(
            "work_package-human",
            "direct",
            serde_json::Value::Null,
        ),
    );
    fixture.work_package("approve", &approval).unwrap();
    assert_eq!(
        crate::project::validate(fixture.roots()).unwrap().as_json()["valid"],
        true
    );
    // Keep the 4 MiB real Review event at the end. All ordinary Plan and
    // WorkPackage operations above run on their natural, small history.
    let fixture = Ng002CurrentPublicFixture {
        legacy: Ng002PublicFixture {
            root: fixture.root,
            init,
            next_operation,
        },
    };
    let mut during_rollover =
        ng005_issue_envelope(fixture.roots(), fixture.operation(), "issue-courier");
    during_rollover["record"] = original_requirement["record"].clone();
    let review = fixture.read(7);
    let packet = review["packets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| {
            !row["packet"]["obligations"].as_array().unwrap().is_empty()
                && row["predecessor_findings"].as_array().unwrap().is_empty()
        })
        .expect("a current r7 packet with no unresolved predecessor");
    fixture.submit_checkpoint_review(7, &packet["packet"]["packet_root"]);
    let before_cut = fixture.cut().view.source.cut().clone();
    crate::mutation::replace_dependency_after_current_rollover_once(
        old_path.clone(),
        historical,
        b"changed historical original after rollover".to_vec(),
    );
    let refused = fixture.run(Action::IssueRecord, &during_rollover);
    let drift = std::fs::read(&old_path).unwrap();
    std::fs::write(&old_path, original).unwrap();
    assert_eq!(drift, b"changed historical original after rollover");
    assert_eq!(refused.unwrap_err().code(), "read_source_changed");
    let mut reopened = fixture.cut();
    assert_eq!(reopened.view.source.cut(), &before_cut);
    assert!(!reopened.view.source.rollover_due());
    reopened
        .view
        .reinspect_issue_events(&reopened.store, &pins)
        .unwrap();
    let mut wrong_pins = pins;
    wrong_pins[0].1 = fixture.operation();
    assert!(
        reopened
            .view
            .reinspect_issue_events(&reopened.store, &wrong_pins)
            .is_err()
    );
    drop(reopened);
    fixture.run(Action::IssueRecord, &during_rollover).unwrap();
}

#[test]
fn ng005_public_changed_frozen_promotion_preserves_link_but_later_change_blocks() {
    use crate::planning::api::PlanningActionV1 as Action;
    use keelume_engine::planning::draft::IssueGateTargetV1;
    use serde_json::json;
    let fixture = Ng002PublicFixture::new();
    fixture.freeze();
    fixture.pass_current_packets(2);
    let initial = fixture.prepare_decision(&fixture.decision_proposal(2, false), false)["proposal"]
        ["request_template"]
        .clone();
    fixture.run(Action::Approve, &initial).unwrap();
    for (revision, state, action, route) in [
        (
            4,
            DeclarationState::Draft,
            Action::SavePlan,
            "plan_save_draft",
        ),
        (5, DeclarationState::Frozen, Action::Freeze, "plan_freeze"),
    ] {
        let request = fixture.candidate_request(
            &fixture.candidate(revision, state, "Deliver the revised complete goal"),
            route,
        );
        fixture.run(action, &request).unwrap();
    }
    fixture.pass_current_packets(5);
    let preparation = fixture
        .run(Action::ApprovalPrepare, &fixture.read_input(5))
        .unwrap();
    let preparation = &preparation["facts"]["preparation"];
    assert!(
        !preparation["delta"]["changed_before"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let source = plan_source_endpoint(
        &preparation["source_bundle"],
        &preparation["delta"]["after_sources"],
    )
    .iter()
    .find(|row| row["key"]["source_ref"]["kind"] == "goal")
    .unwrap();
    let frozen = fixture.read(5);
    let binding = json!({"kind":"goal","plan":{"plan_id":"P","revision":5},
        "candidate_root":frozen["candidate"]["candidate_root"],"source_id":source["id"]});
    let original_frozen_ref = PlanRef {
        plan_id: keelume_model::PlanId::new("P").unwrap(),
        revision: Revision::new(5).unwrap(),
    };
    let original_frozen_target = keelume_engine::planning::draft::IssueCommitmentTargetV1::Plan {
        reference: original_frozen_ref.clone(),
        candidate_root: keelume_model::Sha256Digest::new(
            frozen["candidate"]["candidate_root"].as_str().unwrap(),
        )
        .unwrap(),
    };
    let target = json!({"kind":"plan","reference":{"plan_id":"P","revision":5},
        "candidate_root":frozen["candidate"]["candidate_root"]});
    let mut record = ng005_issue_envelope(fixture.roots(), fixture.operation(), "issue-courier");
    record["record"] = json!({"kind":"general",
        "source":{"kind":"user","original_proposer":"original-user","registered_by":"issue-courier",
            "relay":[],"source_reference":"fixture://changed-frozen-link"},
        "content":"Track the goal already present in this Frozen candidate",
        "impact_bindings":[binding],"links":[{"binding":binding,"target":target}]});
    let registered = fixture.run(Action::IssueRecord, &record).unwrap();
    let prepared = fixture.prepare_decision(&fixture.decision_proposal(5, false), false);
    assert_eq!(prepared["proposal"]["issue_gate"]["status"], "clear");
    fixture
        .run(Action::Approve, &prepared["proposal"]["request_template"])
        .unwrap();
    let selection = fixture.prepare_decision(&fixture.decision_proposal(6, true), true);
    let pointer = fixture.root.path().join(".keelume/current-v3/pointer.json");
    let before_selection_pointer = std::fs::read(&pointer).unwrap();
    fixture
        .run(Action::Select, &selection["proposal"]["request_template"])
        .unwrap();
    let selected_pointer = std::fs::read(&pointer).unwrap();
    let snapshot =
        crate::release::read(fixture.roots(), crate::release::ReleaseReadV1::Snapshot).unwrap();
    let issue_gate = &snapshot.as_json()["basis"]["issue_gate"];
    assert_eq!(issue_gate["status"], "clear");
    {
        let cut = fixture.cut();
        let owners = cut.view.initialized().unwrap();
        // The Release tail consumer starts with the same empty WorkPackage facts in
        // this fixture. Its shared join must demand the selected Plan itself.
        let gate = owners
            .issue_gate_at_owner_cut(
                cut.view.source.cut().last_sequence,
                &IssueGateTargetV1::Release {
                    plan: PlanRef {
                        plan_id: keelume_model::PlanId::new("P").unwrap(),
                        revision: Revision::new(6).unwrap(),
                    },
                    work_packages: vec![],
                },
                vec![],
            )
            .unwrap();
        assert_eq!(gate.as_json(), *issue_gate);
        let missing = owners
            .planning
            .issue_gate_demand(&IssueGateTargetV1::Release {
                plan: PlanRef {
                    plan_id: keelume_model::PlanId::new("P").unwrap(),
                    revision: Revision::new(999).unwrap(),
                },
                work_packages: vec![],
            })
            .unwrap_err();
        assert_eq!(missing.code, PlanningErrorCode::InvalidEvent);
        assert_eq!(
            missing.detail,
            "Release Issue gate requires its exact Approved Plan"
        );
    }
    std::fs::write(&pointer, &before_selection_pointer).unwrap();
    let replayed =
        crate::release::read(fixture.roots(), crate::release::ReleaseReadV1::Snapshot).unwrap();
    assert_eq!(replayed.as_json()["basis"]["issue_gate"], *issue_gate);
    std::fs::write(&pointer, &selected_pointer).unwrap();
    for (revision, state, action, route) in [
        (
            7,
            DeclarationState::Draft,
            Action::SavePlan,
            "plan_save_draft",
        ),
        (8, DeclarationState::Frozen, Action::Freeze, "plan_freeze"),
    ] {
        let request = fixture.candidate_request(
            &fixture.candidate(revision, state, "Deliver a genuinely different later goal"),
            route,
        );
        fixture.run(action, &request).unwrap();
    }
    fixture.pass_current_packets(8);
    let prepared = fixture.prepare_decision(&fixture.decision_proposal(8, false), false);
    assert_eq!(prepared["proposal"]["issue_gate"]["status"], "blocked");
    let before = fixture.authority_bytes();
    assert!(
        fixture
            .run(Action::Approve, &prepared["proposal"]["request_template"])
            .is_err()
    );
    assert_eq!(fixture.authority_bytes(), before);

    // Rebind lawfully to the current Frozen, then correct that Frozen before
    // approval. Both revisions share the earlier Approved baseline: that fact
    // alone cannot make the later correction part of the earlier Issue link.
    let frozen = fixture.read(8);
    let mut relink = ng005_issue_envelope(fixture.roots(), fixture.operation(), "decision-human");
    relink["route"] = json!("issue_change");
    relink["issue_id"] = registered["receipt"]["issue_id"].clone();
    relink["change"] = json!({"kind":"general","change":{
        "fields":{"content":record["record"]["content"],"impact_bindings":[binding],
            "decision":"pending","reason":null,"revisit_conditions":[],
            "links":[{"binding":binding,"target":{"kind":"plan",
                "reference":{"plan_id":"P","revision":8},"candidate_root":frozen["candidate"]["candidate_root"]}}]},
        "provenance_correction":null,"note":"Authorize this complete replacement linkage"}});
    let authority = fixture.run(Action::IssueDecisionPrepare, &relink).unwrap();
    assert_eq!(
        authority["preparation"]["required_actions"],
        json!(["amend_protected"])
    );
    relink["decision"] = json!({"authority":"human","transport":"direct",
        "original":fixture.human_decision_original(authority["preparation"]["subject_root"].clone())});
    fixture.run(Action::IssueChange, &relink).unwrap();
    let prepared = fixture.prepare_decision(&fixture.decision_proposal(8, false), false);
    assert_eq!(prepared["proposal"]["issue_gate"]["status"], "clear");
    let packet = frozen["packets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| {
            row["packet"]["obligations"]
                .as_array()
                .unwrap()
                .iter()
                .any(|obligation| obligation["key"]["kind"] == "review_goal_contract")
        })
        .unwrap();
    let mut correction = fixture.prepare_input(8, &packet["packet"]["packet_root"]);
    let passed = correction["request"]["passed_obligations"]
        .as_array_mut()
        .unwrap();
    let index = passed
        .iter()
        .position(|row| row["obligation_key"]["kind"] == "review_goal_contract")
        .unwrap();
    let failed = passed.remove(index);
    correction["request"]["verdict"] = json!("changes_requested");
    correction["request"]["findings"] = json!([{"obligation_key":failed["obligation_key"],
        "obligation_root":failed["obligation_root"],"severity":"minor",
        "summary":"The linked goal needs a further explicit outcome correction"}]);
    fixture.submit(&correction);
    let revised = fixture.candidate_request(
        &fixture.candidate(
            9,
            DeclarationState::Frozen,
            "A further corrected goal after linkage",
        ),
        "plan_revise",
    );
    fixture.run(Action::Revise, &revised).unwrap();
    {
        let cut = fixture.cut();
        let planning = &cut.view.initialized().unwrap().planning;
        assert!(
            planning.record(&original_frozen_ref).is_none(),
            "this normal correction should have retired the older Frozen body"
        );
        assert!(
            planning
                .record(&PlanRef {
                    plan_id: keelume_model::PlanId::new("P").unwrap(),
                    revision: Revision::new(7).unwrap(),
                })
                .is_none(),
            "the intermediate Draft body should be retired"
        );
        let original = planning
            .issue_plan_target_facts(&original_frozen_target)
            .unwrap()
            .unwrap();
        assert_eq!(original.target(), &original_frozen_target);
        let wrong_root = keelume_engine::planning::draft::IssueCommitmentTargetV1::Plan {
            reference: original_frozen_ref,
            candidate_root: fixture.operation(),
        };
        assert!(
            planning
                .issue_plan_target_facts(&wrong_root)
                .unwrap()
                .is_none()
        );
    }
    for root in fixture.packet_roots(9) {
        let mut review = fixture.prepare_input(9, &root);
        for disposition in review["request"]["predecessor_dispositions"]
            .as_array_mut()
            .unwrap()
        {
            disposition["decision"] = json!("not_applicable");
            disposition["applicability_reason"] =
                json!("The corrected explicit goal replaces the original ambiguity");
        }
        fixture.submit(&review);
    }
    assert_eq!(fixture.read(9)["readiness"]["ready"], true);
    let prepared = fixture.prepare_decision(&fixture.decision_proposal(9, false), false);
    assert_eq!(prepared["proposal"]["issue_gate"]["status"], "blocked");
    let before = fixture.authority_bytes();
    assert!(
        fixture
            .run(Action::Approve, &prepared["proposal"]["request_template"])
            .is_err()
    );
    assert_eq!(fixture.authority_bytes(), before);
}

#[test]
fn ng005_public_work_package_prepare_readiness_and_approval_share_the_issue_cut() {
    use crate::planning::api::PlanningActionV1 as Action;
    use crate::work_package_spec::live_candidate_contract::Fixture;
    use serde_json::{Value, json};
    let fixture = Fixture::with_plan(support::with_responsibilities(
        crate::test_support::review::plan_with_work_packages(1, None, Vec::new()),
    ));
    let status = crate::project::status(fixture.roots()).unwrap();
    let selected = status.as_json()["selected_plan"].clone();
    let selector = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "project_id":"PROJECT","generation_id":status.as_json()["generation_id"],"candidate_ref":selected});
    let plan = ng005_issue_call(fixture.roots(), Action::CommitmentPrepare, &selector).unwrap();
    let preparation = &plan["preparation"];
    let source = plan_source_endpoint(&preparation["source_bundle"], &preparation["after_sources"])
        .iter()
        .find(|row| row["key"]["source_ref"]["kind"] == "requirement")
        .unwrap();
    let candidate_root = preparation["baselines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|baseline| baseline["approved"]["reference"] == selected)
        .unwrap()["candidate_root"]
        .clone();
    let binding = json!({"kind":"requirement","plan":selected,
        "candidate_root":candidate_root,
        "requirement_id":source["key"]["source_ref"]["requirement_id"],"source_id":source["id"]});
    fixture
        .work_package("save", &fixture.next_work_package(false))
        .unwrap();
    fixture
        .work_package("freeze", &fixture.next_work_package(true))
        .unwrap();
    // The fixture exposes the actual WorkPackage identity through the public selector.
    let work_package_id = keelume_model::WorkPackageId::new(
        fixture.work_package_selector(false)["work_package_id"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let assert_canonical_workset = || {
        use keelume_engine::attempt::workspace::{
            AttemptCanonicalDispositionV1 as D, classify_canonical_path,
        };
        let cut = fixture.cut();
        let owners = cut.view.initialized().unwrap();
        let path = keelume_model::RepoRelativePath::new(
            &owners
                .work_package
                .latest(&work_package_id)
                .unwrap()
                .artifact()
                .reference
                .path,
        )
        .unwrap();
        let policy = keelume_model::WorksetPolicyV1::from_json_v1(
            br#"{"version":1,"profile":"none","effective_rules":[],"canonical_projection":"verified-authority-v1"}"#,
        )
        .unwrap();
        let attempt = keelume_model::AttemptId::new("ISSUE-WORKSET").unwrap();
        let (observations, _) = crate::attempt::git_probe::observe_current_workset(
            &cut.store,
            &cut.view.source,
            owners,
            &cut.authority,
            &attempt,
            &cut.authority.binding().base_commit,
            &[&policy],
        )
        .unwrap();
        let facts = observations.canonical.as_ref().unwrap();
        assert_eq!(facts.source.sequence(), cut.view.source.cut().last_sequence);
        assert_eq!(
            classify_canonical_path(
                &facts.source,
                cut.authority.binding(),
                &path,
                facts.paths.get(&path),
            ),
            D::ImmutableArtifact,
        );
        let projected = observations
            .workset_with_policy(&attempt, None, Some(&policy), cut.authority.binding())
            .unwrap();
        assert!(observations.final_inventory.untracked.contains(&path));
        assert!(!projected.untracked_added().contains(&path));
    };
    let mut negative = fixture.review_proposal_for(
        &work_package_id,
        "decomposition_primary",
        "work_package-reviewer-reference",
        false,
    );
    let obligations = negative["passed_obligations"].as_array_mut().unwrap();
    let finding_index = obligations
        .iter()
        .position(|row| row["obligation_key"]["kind"] == "behavior")
        .expect("the real WorkPackage packet includes a behavior obligation");
    let obligation = obligations.remove(finding_index);
    negative["verdict"] = json!("changes_requested");
    negative["findings"] = json!([{"obligation_key":obligation["obligation_key"],
        "obligation_root":obligation["obligation_root"],"severity":"minor",
        "summary":"Keep this exact WorkPackage review question with its original owner","required_risk_flags":[]}]);
    fixture.record_work_package_review(&negative);
    let actual = fixture.work_package_packet("decomposition_primary");
    let result = &actual["current_result"];
    let reference_read = ng005_reference_only_original(
        fixture.roots(),
        || fixture.operation(),
        json!({"kind":"work_package_review_finding","candidate":result["conclusion"]["candidate_ref"],
            "candidate_root":result["conclusion"]["candidate_root"],
            "result_coordinate":{"operation_epoch":result["conclusion"]["operation_epoch"],
                "operation_id":result["conclusion"]["operation_id"],"sequence":result["conclusion"]["sequence"]},
            "result_root":result["result"]["result_root"],
            "finding_root":result["result"]["open_findings"][0]["finding"]["finding_root"]}),
    );
    let mut correction = fixture.review_proposal_for(
        &work_package_id,
        "decomposition_primary",
        "work_package-reviewer-reference",
        true,
    );
    correction["verdict"] = json!("pass");
    let mut use_ = correction["predecessor_dispositions"][0].clone();
    use_.as_object_mut().unwrap().remove("decision");
    use_["original_index"] = json!(0);
    use_["candidate_ref"] = correction["candidate_ref"].clone();
    use_["candidate_root"] = actual["packet"]["candidate_root"].clone();
    use_["applicability_reason"] =
        json!("The retained original supports this exact owner disposition");
    correction["predecessor_dispositions"][0]["decision"] = json!("resolved");
    correction["predecessor_dispositions"][0]["resolution_reason"] =
        json!("The original question remains owned and resolved by WorkPackage review");
    correction["predecessor_dispositions"][0]["supporting_uses"] = json!([use_]);
    let original = b"Exact WorkPackage review resolution";
    correction["supporting_originals"] = json!([{"source":{"kind":"submitted_original",
        "label":"Exact WorkPackage review resolution","declared_location":"fixture://work_package-question-resolution",
        "declared_version":"v1"},"encoding":"hex","byte_length":original.len(),
        "content_digest":support::digest_bytes(original),
        "content_hex":original.iter().map(|byte| format!("{byte:02x}")).collect::<String>()}]);
    fixture.record_work_package_review(&correction);
    for slot in [
        "verification_primary",
        "adversarial_primary",
        "adversarial_secondary",
    ] {
        fixture.record_work_package_review(&fixture.review_proposal_for(
            &work_package_id,
            slot,
            &format!("work_package-reviewer-{slot}"),
            false,
        ));
    }
    let replaced =
        ng005_issue_call(fixture.roots(), Action::IssueCurrent, &reference_read).unwrap();
    assert_eq!(
        replaced["facts"]["result"]["item"]["reference_status"][0]["current_status_unavailable"],
        true
    );
    assert!(replaced["facts"]["result"]["item"]["reference_status"][0]["current_status"].is_null());
    let mut record = ng005_issue_envelope(fixture.roots(), fixture.operation(), "issue-courier");
    record["record"] = json!({"kind":"general",
        "source":{"kind":"user","original_proposer":"original-user","registered_by":"issue-courier",
            "relay":[],"source_reference":"fixture://requirement-issue"},
        "content":"Keep the allocated requirement visible","impact_bindings":[binding],"links":[]});
    let recorded = ng005_issue_call(fixture.roots(), Action::IssueRecord, &record).unwrap();
    // The Issue is the final event at this cut: do not rely on a later WP join
    // to discover that the stage-local Planning fold was omitted.
    assert_canonical_workset();
    let issue_id = recorded["receipt"]["issue_id"].clone();
    let readiness = fixture
        .work_package("readiness", &fixture.work_package_selector(true))
        .unwrap();
    let mut selector = fixture.work_package_selector(true);
    selector["request"] = Value::Null;
    let prepared = fixture.work_package("approval-prepare", &selector).unwrap();
    assert_eq!(
        readiness["facts"]["issue_gate"],
        prepared["facts"]["issue_gate"]
    );
    assert_eq!(prepared["facts"]["issue_gate"]["status"], "blocked");
    assert_eq!(
        prepared["facts"]["issue_gate"]["planning_root"],
        prepared["planning_root"]
    );
    let approval = fixture.work_package_approval(
        "work_package-human",
        fixture.human_work_package_decision("work_package-human", "direct", Value::Null),
    );
    let before = fixture.authority_bytes();
    assert!(fixture.work_package("approve", &approval).is_err());
    assert_eq!(fixture.authority_bytes(), before);
    let packet = fixture.work_package_packet("decomposition_primary");
    let mut link = ng005_issue_envelope(fixture.roots(), fixture.operation(), "issue-courier");
    link["route"] = json!("issue_change");
    link["issue_id"] = issue_id;
    link["change"] = json!({"kind":"general","change":{
        "fields":{"content":"Keep the allocated requirement visible","impact_bindings":[binding],
            "decision":"pending","reason":null,"revisit_conditions":[],
            "links":[{"binding":binding,"target":{"kind":"work_package_spec","plan":selected,
                "reference":packet["packet"]["candidate_ref"],"candidate_root":packet["packet"]["candidate_root"]}}]},
        "provenance_correction":null,"note":"Link the actual current Frozen WorkPackage"}});
    ng005_issue_call(fixture.roots(), Action::IssueChange, &link).unwrap();
    assert_canonical_workset();
    let readiness = fixture
        .work_package("readiness", &fixture.work_package_selector(true))
        .unwrap();
    assert_eq!(readiness["facts"]["issue_gate"]["status"], "clear");
    let approval = fixture.work_package_approval(
        "work_package-human",
        fixture.human_work_package_decision("work_package-human", "direct", Value::Null),
    );
    fixture.work_package("approve", &approval).unwrap();
    // IssueChange -> WorkPackage approval must also advance the stage-local
    // Planning original used by the canonical workset consumer before Start.
    assert_canonical_workset();

    // The original Frozen link stays usable after a second Frozen replaces the
    // current reviewed row. The owner already retains that approval predecessor.
    let mut draft = fixture.next_work_package(false);
    draft["candidate"]["acceptance"][0]["statement"] =
        json!("Return the revised complete outcome with its exact receipt");
    let difference = fixture.work_package("commitment-prepare", &draft).unwrap();
    let ac_source = difference["facts"]["evolution"]["commitment_delta"]["after_sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|source| {
            source["key"]["kind"] == "work_package_obligation"
                && source["key"]["obligation"]["kind"] == "formal"
                && source["key"]["obligation"]["key"]["kind"] == "review_acceptance"
        })
        .unwrap()
        .clone();
    fixture.work_package("save", &draft).unwrap();
    fixture
        .work_package("freeze", &fixture.next_work_package(true))
        .unwrap();
    fixture.pass_work_package_reviews_for(&work_package_id);
    let packet = fixture.work_package_packet("decomposition_primary");
    let ac_binding = json!({"kind":"ac","plan":selected,
        "work_package":packet["packet"]["candidate_ref"],"candidate_root":packet["packet"]["candidate_root"],
        "acceptance_id":ac_source["key"]["obligation"]["key"]["acceptance_id"],
        "source_id":ac_source["id"]});
    let ac_target = json!({"kind":"work_package_spec","plan":selected,
        "reference":packet["packet"]["candidate_ref"],"candidate_root":packet["packet"]["candidate_root"]});
    let mut ac_issue = ng005_issue_envelope(fixture.roots(), fixture.operation(), "issue-courier");
    ac_issue["record"] = json!({"kind":"general",
        "source":{"kind":"user","original_proposer":"original-user","registered_by":"issue-courier",
            "relay":[],"source_reference":"fixture://revised-ac-issue"},
        "content":"Retain the revised AC as linked at its actual Frozen original",
        "impact_bindings":[ac_binding],"links":[{"binding":ac_binding,"target":ac_target}]});
    let ac_issue = ng007_issue_prepared(fixture.roots(), &ac_issue);
    ng005_issue_call(fixture.roots(), Action::IssueRecord, &ac_issue).unwrap();
    let approval = fixture.work_package_approval(
        "work_package-human",
        fixture.human_work_package_decision("work_package-human", "direct", Value::Null),
    );
    let mut selector = fixture.work_package_selector(true);
    selector["request"] = approval.clone();
    assert_eq!(
        fixture.work_package("approval-prepare", &selector).unwrap()["facts"]["issue_gate"]["status"],
        "clear"
    );
    fixture.work_package("approve", &approval).unwrap();
    // The later IssueRecord -> WorkPackage approval must retain that same join.
    assert_canonical_workset();
    {
        use keelume_engine::planning::draft::{IssueCommitmentTargetV1, IssueGateTargetV1};
        let cut = fixture.cut();
        let owners = cut.view.initialized().unwrap();
        let row = owners.work_package.latest(&work_package_id).unwrap();
        let target = IssueCommitmentTargetV1::WorkPackageSpec {
            plan: row.plan_ref().clone(),
            reference: row.reference().clone(),
            candidate_root: row.candidate_content_root().clone(),
        };
        let facts = owners
            .work_package
            .issue_target_facts(&owners.planning, &target)
            .unwrap()
            .unwrap();
        let gate = owners
            .issue_gate_at_owner_cut(
                cut.view.source.cut().last_sequence,
                &IssueGateTargetV1::AttemptPass {
                    plan: row.plan_ref().clone(),
                    work_package: row.reference().clone(),
                },
                vec![facts],
            )
            .unwrap();
        assert!(
            gate.is_clear(),
            "a committed Frozen promotion lost its Issue link: {:?}",
            gate.as_json()
        );
    }
    // A genuinely later change of that same AC still needs a new linkage or
    // disposition. Identical source IDs do not mean equivalent commitments.
    let mut later = fixture.next_work_package(false);
    later["candidate"]["acceptance"][0]["statement"] = json!("A different later AC outcome");
    fixture.work_package("save", &later).unwrap();
    fixture
        .work_package("freeze", &fixture.next_work_package(true))
        .unwrap();
    fixture.pass_work_package_reviews_for(&work_package_id);
    let approval = fixture.work_package_approval(
        "work_package-human",
        fixture.human_work_package_decision("work_package-human", "direct", Value::Null),
    );
    let mut selector = fixture.work_package_selector(true);
    selector["request"] = approval.clone();
    assert_eq!(
        fixture.work_package("approval-prepare", &selector).unwrap()["facts"]["issue_gate"]["status"],
        "blocked"
    );
    let before = fixture.authority_bytes();
    assert!(fixture.work_package("approve", &approval).is_err());
    assert_eq!(fixture.authority_bytes(), before);
}

#[test]
fn ng002_public_planning_committed_demand_requires_its_exact_originals() {
    use crate::planning::api::PlanningActionV1 as Action;
    use std::sync::Arc;

    let fixture = Ng002PublicFixture::new();
    let before = fixture.cut();
    let planning = before.view.initialized().unwrap().planning.clone();
    let request = fixture.candidate_request(
        &fixture.candidate(1, DeclarationState::Draft, "Exact Planning demand"),
        "plan_save_draft",
    );
    fixture.run(Action::SavePlan, &request).unwrap();
    let after = fixture.cut();
    let (event, payload) = after.view.source.checked_tail().last().unwrap();
    assert_eq!(payload.route.as_str(), "plan_save_draft");
    let original = after
        .store
        .inspect_current_artifact_v2(&after.view.source, &event.artifacts[0])
        .unwrap()
        .artifact()
        .unwrap()
        .clone();
    let original = Arc::new(original);
    let unexpected = Arc::new(after.store.project_artifact().clone());
    let demand = || planning.committed_event_read(event, payload).unwrap();
    let mut unknown = payload.clone();
    unknown.route = keelume_model::ValidatedText::new("undelivered_planning_route").unwrap();
    assert!(planning.committed_event_read(event, &unknown).is_err());
    assert_eq!(demand().primary_reference(), Some(&original.reference));
    assert!(demand().resolve_primary(None).is_err());
    assert!(
        demand()
            .resolve_primary(Some(Arc::clone(&unexpected)))
            .is_err()
    );
    let prepared = demand()
        .resolve_primary(Some(Arc::clone(&original)))
        .unwrap();
    assert!(prepared.approval_reference().is_none());
    assert!(prepared.fold(Some(unexpected)).is_err());
    let folded = demand()
        .resolve_primary(Some(original))
        .unwrap()
        .fold(None)
        .unwrap();
    assert_eq!(
        folded.root(),
        after.view.initialized().unwrap().planning.root()
    );
}

#[test]
fn ng002_public_current_projection_requires_exact_publication_membership() {
    use crate::attempt::git_probe;
    use crate::planning::api::PlanningActionV1 as Action;
    use keelume_engine::attempt::workspace::{
        AttemptCanonicalDispositionV1 as D, classify_canonical_path,
    };
    use keelume_model::RepoRelativePath;

    // Public genesis and two real Plan publications; no aggregate acquisition,
    // fabricated owner event, Approved prerequisite or Attempt is needed to
    // isolate this Git membership boundary.
    let fixture = Ng002PublicFixture::new();
    let base = support::head(fixture.root.path());
    let mut requests = Vec::new();
    for revision in 1..=2 {
        let request = fixture.candidate_request(
            &fixture.candidate(revision, DeclarationState::Draft, "Projection membership"),
            "plan_save_draft",
        );
        fixture.run(Action::SavePlan, &request).unwrap();
        requests.push(request);
    }
    let old = RepoRelativePath::new(".keelume/plans/P/revisions/1.md").unwrap();
    let latest = RepoRelativePath::new(".keelume/plans/P/revisions/2.md").unwrap();
    let policy = keelume_model::WorksetPolicyV1::from_json_v1(
        br#"{"version":1,"profile":"none","effective_rules":[],"canonical_projection":"verified-authority-v1"}"#,
    ).unwrap();
    let attempt = keelume_model::AttemptId::new("PROJECTION").unwrap();
    let observe = || {
        let cut = fixture.cut();
        let (observations, _) = git_probe::observe_current_workset(
            &cut.store,
            &cut.view.source,
            cut.view.initialized().unwrap(),
            &cut.authority,
            &attempt,
            &base,
            &[&policy],
        )
        .unwrap();
        let facts = observations.canonical.as_ref().unwrap();
        let classify = |path: &RepoRelativePath| {
            classify_canonical_path(
                &facts.source,
                cut.authority.binding(),
                path,
                facts.paths.get(path),
            )
        };
        let dispositions = [classify(&old), classify(&latest)];
        let projected = observations
            .workset_with_policy(&attempt, None, Some(&policy), cut.authority.binding())
            .unwrap();
        (observations, projected, dispositions)
    };
    let (untracked, projected, dispositions) = observe();
    assert_eq!(dispositions, [D::ImmutableArtifact, D::ImmutableArtifact]);
    assert!(untracked.final_inventory.untracked.contains(&old));
    assert!(!projected.untracked_added().contains(&old));
    assert!(!projected.untracked_added().contains(&latest));

    // Index bytes are independently checked even when live membership is valid.
    let old_file = fixture.root.path().join(old.as_str());
    let original = std::fs::read(&old_file).unwrap();
    std::fs::write(&old_file, b"not the published bytes\n").unwrap();
    support::git(fixture.root.path(), &["add", "--", old.as_str()]);
    std::fs::write(&old_file, &original).unwrap();
    assert_eq!(observe().2[0], D::UnverifiedContent);
    support::git(fixture.root.path(), &["add", "--", old.as_str()]);
    assert_eq!(observe().2[0], D::ImmutableArtifact);

    // Membership continues to work after a normal Git save: the candidate now
    // comes from the cumulative base..HEAD diff, not untracked inventory.
    support::git(fixture.root.path(), &["add", "--", ".keelume"]);
    support::git(
        fixture.root.path(),
        &["commit", "-q", "-m", "save published Plans"],
    );
    assert_eq!(observe().2, [D::ImmutableArtifact, D::ImmutableArtifact]);

    let orphan_request = fixture.candidate_request(
        &fixture.candidate(3, DeclarationState::Draft, "Uncommitted publication"),
        "plan_save_draft",
    );
    let before = current_event_bytes(fixture.root.path());
    let orphan = fixture.publish_orphan(&orphan_request);
    let orphan_path = RepoRelativePath::new(&orphan.path).unwrap();
    let (observations, projected, _) = observe();
    assert!(
        !observations
            .canonical
            .unwrap()
            .paths
            .contains_key(&orphan_path)
    );
    assert!(projected.untracked_added().contains(&orphan_path));

    // A real operation locator with different complete artifact/fingerprint is
    // equally insufficient. Deliberately encode that invalid binding through
    // Store, not through owner admission (which correctly rejects operation
    // reuse). This is a negative raw-original fixture, never a lawful event.
    let cut = fixture.cut();
    let orphan_original = cut
        .store
        .inspect_current_artifact_v2(&cut.view.source, &orphan)
        .unwrap()
        .artifact()
        .unwrap()
        .clone();
    std::fs::remove_file(fixture.root.path().join(&orphan.path)).unwrap();
    let mut binding = orphan_original.plan_candidate_publication.unwrap();
    binding.operation_id =
        keelume_model::Sha256Digest::new(requests[0]["operation_id"].as_str().unwrap()).unwrap();
    let mut lease = cut
        .store
        .acquire_current_writer_v2(cut.view.source.profile())
        .unwrap();
    cut.store
        .publish_artifact(
            &mut lease,
            keelume_store::artifact::ArtifactDraft {
                protocol: keelume_model::NG_PROTOCOL.into(),
                generation_id: cut.store.generation_id().clone(),
                plan_candidate_publication: Some(binding),
                work_package_candidate_publication: None,
                project_init: None,
                payload: orphan_original.payload,
                semantic_json: orphan_original.semantic_json,
                markdown_body: orphan_original.markdown_body,
            },
        )
        .unwrap();
    drop(lease);
    let (observations, projected, _) = observe();
    assert!(
        !observations
            .canonical
            .unwrap()
            .paths
            .contains_key(&orphan_path)
    );
    assert!(projected.untracked_added().contains(&orphan_path));
    assert_eq!(current_event_bytes(fixture.root.path()), before);

    // Required originals must not silently turn into excludable missing paths.
    std::fs::remove_file(fixture.root.path().join(latest.as_str())).unwrap();
    assert!(crate::planning::service::CurrentPlanSourceV2::open(&fixture.roots()).is_err());
}

#[test]
fn ng003_public_genuine_approval_selection_and_successor_drafts_preserve_originals() {
    use crate::planning::api::PlanningActionV1 as Action;
    use serde_json::json;
    let fixture = Ng002PublicFixture::new();
    let base = support::head(fixture.root.path());
    let assert_canonical_plan = |revision| {
        use keelume_engine::attempt::workspace::{
            AttemptCanonicalDispositionV1 as D, classify_canonical_path,
        };
        let cut = fixture.cut();
        let policy = keelume_model::WorksetPolicyV1::from_json_v1(
            br#"{"version":1,"profile":"none","effective_rules":[],"canonical_projection":"verified-authority-v1"}"#,
        ).unwrap();
        let attempt = keelume_model::AttemptId::new("PLANNING-FOLD").unwrap();
        let (observations, _) = crate::attempt::git_probe::observe_current_workset(
            &cut.store,
            &cut.view.source,
            cut.view.initialized().unwrap(),
            &cut.authority,
            &attempt,
            &base,
            &[&policy],
        )
        .unwrap();
        let facts = observations.canonical.as_ref().unwrap();
        let path = keelume_model::RepoRelativePath::new(format!(
            ".keelume/plans/P/revisions/{revision}.md"
        ))
        .unwrap();
        assert_eq!(
            classify_canonical_path(
                &facts.source,
                cut.authority.binding(),
                &path,
                facts.paths.get(&path),
            ),
            D::ImmutableArtifact
        );
    };
    fixture.freeze();
    assert_canonical_plan(2);
    fixture.pass_current_packets(2);
    let input = fixture.decision_proposal(2, false);
    let prepared = fixture.prepare_decision(&input, false);
    let first_approval = prepared["proposal"]["request_template"].clone();
    assert!(
        !prepared["proposal"]["disposition_subjects"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        first_approval["decision"]["original"]["original_text"],
        input["request"]["decision"]["original"]["original_text"]
    );
    assert_eq!(first_approval["candidate"]["state"], "approved");
    let before = fixture.authority_bytes();
    let mut changed_disposition = first_approval.clone();
    changed_disposition["commitment_dispositions"][0]["reason"] =
        json!("Different justification without a new human subject");
    let error = fixture
        .run(Action::Approve, &changed_disposition)
        .unwrap_err();
    assert!(error.to_string().contains("subject"), "{error}");
    assert_eq!(fixture.authority_bytes(), before);
    let mut missing_original = input.clone();
    missing_original["request"]["decision"]["original"]
        .as_object_mut()
        .unwrap()
        .remove("original_text");
    assert!(
        fixture
            .run(Action::ApprovalPrepare, &missing_original)
            .is_err()
    );
    let mut wrong_root = input.clone();
    wrong_root["request"]["approval_basis"]["lineage_root"] =
        json!(support::digest_number(999_991));
    assert_eq!(
        fixture
            .run(Action::ApprovalPrepare, &wrong_root)
            .unwrap_err()
            .code(),
        "prepare_binding_mismatch"
    );
    assert_eq!(fixture.authority_bytes(), before);
    let approved = fixture.run(Action::Approve, &first_approval).unwrap();
    assert_eq!(approved["commit"], "committed");
    assert_canonical_plan(3);
    let select_input = fixture.decision_proposal(3, true);
    assert!(!select_input["request"]["approved_disposition_source"].is_null());
    assert_eq!(
        select_input["request"]["commitment_dispositions"],
        json!([])
    );
    let before_select = fixture.authority_bytes();
    let mut wrong_selection_root = select_input.clone();
    wrong_selection_root["request"]["selection_lineage_root"] =
        json!(support::digest_number(999_991));
    assert_eq!(
        fixture
            .run(Action::SelectionPrepare, &wrong_selection_root)
            .unwrap_err()
            .code(),
        "prepare_binding_mismatch"
    );
    assert_eq!(fixture.authority_bytes(), before_select);
    let selection =
        fixture.prepare_decision(&select_input, true)["proposal"]["request_template"].clone();
    fixture.run(Action::Select, &selection).unwrap();
    assert_canonical_plan(3);
    assert_eq!(
        fixture.status()["selected_plan"],
        json!({"plan_id":"P","revision":3})
    );
    let historical_prefix = fixture.history(u64::MAX, serde_json::Value::Null).unwrap()["items"]
        .as_array()
        .unwrap()
        .clone();
    // Withdraw the second requirement, its WorkPackage membership and dependency.
    // This is a commitment reduction, not merely a different implementation.
    let reduced_candidate = |revision, state, goal| {
        let mut candidate = fixture.candidate(revision, state, goal);
        candidate.requirements.truncate(1);
        candidate.milestones[0].work_package_ids.truncate(1);
        candidate.execution_dependencies.clear();
        support::with_responsibilities(candidate)
    };
    for (revision, goal) in [
        (4, "Deliver only the first requirement"),
        (
            5,
            "Deliver only the first requirement with its complete witnesses",
        ),
    ] {
        let request = fixture.candidate_request(
            &reduced_candidate(revision, DeclarationState::Draft, goal),
            "plan_save_draft",
        );
        fixture.run(Action::SavePlan, &request).unwrap();
        if revision == 4 {
            // The first successor draft requires the actual head approval original.
            assert_canonical_plan(4);
        }
    }
    assert_eq!(
        fixture.status()["selected_plan"]["revision"],
        3,
        "later drafts do not change selection"
    );
    let frozen = fixture.candidate_request(
        &reduced_candidate(
            6,
            DeclarationState::Frozen,
            "Deliver only the first requirement with its complete witnesses",
        ),
        "plan_freeze",
    );
    fixture.run(Action::Freeze, &frozen).unwrap();
    fixture.pass_current_packets(6);
    let mut successor_input = fixture.decision_proposal(6, false);
    successor_input["request"]["actor_reference"] = json!("decision-delegate");
    successor_input["request"]["confirmation"]["actor_reference"] = json!("decision-delegate");
    successor_input["request"]["decision"] = json!({
        "authority":"delegated","transport":"direct","decision_id":fixture.operation(),
        "decision_maker_reference":"decision-delegate","subject_root":null,
        "statement":"Publish the reviewed successor using the separately retained human reduction decision",
        "source_reference":"fixture://successor-delegate-original",
        "original_text":"I use the technical grant only for publication; the exact commitment reduction requires its own human decision.",
        "grant":{"kind":"inline","grant":{
            "grant_id":fixture.operation(),"issuer_reference":"decision-human","delegate_reference":"decision-delegate",
            "project_id":"PROJECT","plan_id":"P","allowed_operations":["plan_approve"],
            "maximum_revision":null,"not_before_unix_ms":null,"expires_at_unix_ms":null,"permitted_couriers":null,
            "statement":"Delegate technical publication within unchanged commitments",
            "source_reference":"fixture://technical-publication-grant",
            "original_text":"For PROJECT/P I delegate plan_approve to decision-delegate without revision, time-window or courier restrictions. This grant does not authorize withdrawing existing commitments."
        }}
    });
    for disposition in successor_input["request"]["commitment_dispositions"]
        .as_array_mut()
        .unwrap()
    {
        let mut human = fixture.human_decision_original(serde_json::Value::Null);
        human["statement"] = json!("Withdraw the second requirement and its delivery WorkPackage");
        human["original_text"] = json!(
            "I accept the loss of Requirement 1 (R0001), its WorkPackage and dependency, and the complete disclosed source changes for this exact successor candidate and cumulative delta."
        );
        disposition["human_decision"] = human;
    }
    let successor = fixture.prepare_decision(&successor_input, false);
    let delta = &successor["facts"]["preparation"]["delta"];
    let withdrawn = plan_source_endpoint(
        &successor["facts"]["preparation"]["source_bundle"],
        &delta["before_sources"],
    )
    .iter()
    .find(|source| {
        source["key"]["source_ref"]["kind"] == "requirement"
            && source["key"]["source_ref"]["requirement_id"] == "R0001"
    })
    .unwrap();
    assert!(
        delta["changed_before"]
            .as_array()
            .unwrap()
            .contains(&withdrawn["id"])
    );
    assert!(
        !plan_source_endpoint(
            &successor["facts"]["preparation"]["source_bundle"],
            &delta["after_sources"]
        )
        .iter()
        .any(|source| {
            source["key"]["source_ref"]["kind"] == "requirement"
                && source["key"]["source_ref"]["requirement_id"] == "R0001"
        })
    );
    assert_eq!(
        successor["facts"]["preparation"]["previous_approved"],
        json!({"plan_id":"P","revision":3})
    );
    assert_eq!(
        successor["facts"]["baseline_artifact"]["model_json"]["revision"],
        3
    );
    assert_eq!(
        successor["facts"]["baseline_artifact"]["model_json"]["state"],
        "approved"
    );
    assert_eq!(
        successor["facts"]["frozen_artifact"]["model_json"]["revision"],
        6
    );
    assert_eq!(
        successor["facts"]["frozen_artifact"]["model_json"]["state"],
        "frozen"
    );
    assert!(
        successor["facts"]["preparation"]["lineage_root"]
            .as_str()
            .unwrap()
            .starts_with("sha256:")
    );
    let second_approval = successor["proposal"]["request_template"].clone();
    assert!(
        !second_approval["commitment_dispositions"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let before_reduction = fixture.authority_bytes();
    for variant in [
        "missing",
        "wrong_subject",
        "general_grant",
        "method_document_only",
    ] {
        let mut refused = second_approval.clone();
        match variant {
            "missing" => {
                refused["commitment_dispositions"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("human_decision");
            }
            "wrong_subject" => {
                refused["commitment_dispositions"][0]["human_decision"]["subject_root"] =
                    json!(support::digest_number(999_992));
            }
            _ => {
                for disposition in refused["commitment_dispositions"].as_array_mut().unwrap() {
                    disposition["human_decision"] = serde_json::Value::Null;
                    if variant == "method_document_only" {
                        disposition["reason"] =
                            json!("The method document labels the former requirement unsupported");
                    }
                }
            }
        }
        if variant != "missing" {
            // Keep the delegate's whole-request binding correct so rejection
            // reaches the absent or wrong per-disposition human decision.
            let subject = keelume_engine::planning::draft::PlanDecisionRequestV1::from_json(
                &fixture.bytes(&refused),
            )
            .unwrap()
            .decision_subject_root()
            .unwrap();
            refused["decision"]["subject_root"] = json!(subject);
        }
        let error = fixture.run(Action::Approve, &refused).unwrap_err();
        assert_eq!(error.code(), "invalid_request", "{variant}: {error}");
        if variant == "wrong_subject" {
            assert!(error.to_string().contains("human original"), "{error}");
        } else if variant != "missing" {
            assert!(
                error.to_string().contains("exact human decision"),
                "{error}"
            );
        }
        assert!(error.committed_response().is_none());
        assert_eq!(fixture.authority_bytes(), before_reduction, "{variant}");
    }
    let approved_reduction = fixture.run(Action::Approve, &second_approval).unwrap();
    assert_eq!(approved_reduction["commit"], "committed");
    let selected = fixture.prepare_decision(&fixture.decision_proposal(7, true), true)["proposal"]
        ["request_template"]
        .clone();
    fixture.run(Action::Select, &selected).unwrap();
    assert_eq!(
        fixture.status()["selected_plan"],
        json!({"plan_id":"P","revision":7})
    );
    let validation = crate::project::validate(fixture.roots()).unwrap();
    assert_eq!(validation.as_json()["valid"], true);
    assert_eq!(fixture.status()["selected_plan"]["revision"], 7);
    assert!(
        fixture
            .run(Action::ReviewPacket, &fixture.read_input(2))
            .is_err(),
        "retired packet is history, not current eligibility"
    );
    let continued_history = fixture.history(u64::MAX, serde_json::Value::Null).unwrap();
    assert_eq!(
        &continued_history["items"].as_array().unwrap()[..historical_prefix.len()],
        historical_prefix.as_slice()
    );
    let before_retry = fixture.authority_bytes();
    let old_query = crate::planning::api::query_operation_json(
        fixture.roots(),
        &fixture.bytes(&first_approval),
    )
    .unwrap();
    assert_eq!(old_query.as_json()["outcome"], "exact");
    assert_eq!(old_query.as_json()["owner"], "planning");
    assert_eq!(old_query.as_json()["receipt"], approved["receipt"]);
    assert_eq!(
        fixture.authority_bytes(),
        before_retry,
        "operation query is read-only"
    );
    let retry = fixture.run(Action::Approve, &first_approval).unwrap();
    assert_eq!(retry["receipt"], approved["receipt"]);
    let mut conflict = first_approval.clone();
    conflict["decision"]["original"]["original_text"] =
        json!("Different original under the old operation ID");
    let conflict =
        crate::planning::api::query_operation_json(fixture.roots(), &fixture.bytes(&conflict))
            .unwrap();
    assert_eq!(conflict.as_json()["outcome"], "conflict");
    let history = fixture.history(u64::MAX, serde_json::Value::Null).unwrap();
    let decisions = history["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| matches!(row["route"].as_str(), Some("plan_approve" | "plan_select")))
        .collect::<Vec<_>>();
    assert_eq!(decisions.len(), 4);
    assert_eq!(
        decisions[0]["judgment"]["decision"],
        first_approval["decision"]
    );
    assert_eq!(plan_history_receipt(decisions[0]), approved["receipt"]);
    assert_eq!(
        decisions[2]["judgment"]["decision"],
        second_approval["decision"]
    );
    assert_eq!(
        decisions[2]["judgment"]["commitment_dispositions"],
        second_approval["commitment_dispositions"]
    );
    assert_eq!(
        plan_history_receipt(decisions[2]),
        approved_reduction["receipt"]
    );
    assert!(fixture.cut().view.unsettled().is_empty());
}

#[test]
fn ng003_public_saved_grant_revocation_blocks_new_decisions_but_not_original_exact() {
    use crate::planning::api::PlanningActionV1 as Action;
    use serde_json::json;
    let fixture = Ng002PublicFixture::new();
    fixture.freeze();
    fixture.pass_current_packets(2);
    let mut input = fixture.decision_proposal(2, false);
    input["request"]["actor_reference"] = json!("decision-delegate");
    input["request"]["confirmation"]["actor_reference"] = json!("decision-delegate");
    input["request"]["decision"] = json!({
        "authority":"delegated","transport":"direct","decision_id":fixture.operation(),
        "decision_maker_reference":"decision-delegate","subject_root":null,
        "statement":"Publish the initial complete reviewed commitments under the retained grant",
        "source_reference":"fixture://delegate-original","original_text":"I use the recorded human grant for this exact initial approval.",
        "grant":{"kind":"inline","grant":{
            "grant_id":fixture.operation(),"issuer_reference":"decision-human","delegate_reference":"decision-delegate",
            "project_id":"PROJECT","plan_id":"P","allowed_operations":["plan_approve","plan_select"],
            "maximum_revision":null,"not_before_unix_ms":null,"expires_at_unix_ms":null,"permitted_couriers":null,
            "statement":"Delegate Plan method publication and selection within this exact Project and Plan",
            "source_reference":"fixture://complete-standing-grant","original_text":"For PROJECT/P I delegate plan_approve and plan_select to decision-delegate. This original imposes no revision, time-window or courier restriction. Changes to existing commitments still require an applicable human decision."
        }}
    });
    let before = fixture.authority_bytes();
    for key in [
        "maximum_revision",
        "not_before_unix_ms",
        "expires_at_unix_ms",
        "permitted_couriers",
        "original_text",
    ] {
        let mut missing = input.clone();
        missing["request"]["decision"]["grant"]["grant"]
            .as_object_mut()
            .unwrap()
            .remove(key);
        assert!(
            fixture.run(Action::ApprovalPrepare, &missing).is_err(),
            "missing actual restriction/original: {key}"
        );
        assert_eq!(fixture.authority_bytes(), before);
    }
    let mut expired = input.clone();
    expired["request"]["decision"]["grant"]["grant"]["expires_at_unix_ms"] = json!(1);
    assert!(fixture.run(Action::ApprovalPrepare, &expired).is_err());
    let mut revision_limited = input.clone();
    revision_limited["request"]["decision"]["grant"]["grant"]["maximum_revision"] = json!(2);
    assert!(
        fixture
            .run(Action::ApprovalPrepare, &revision_limited)
            .is_err()
    );
    let mut no_relay = input.clone();
    no_relay["request"]["actor_reference"] = json!("unlisted-courier");
    no_relay["request"]["confirmation"]["actor_reference"] = json!("unlisted-courier");
    no_relay["request"]["decision"]["transport"] = json!("relayed");
    no_relay["request"]["decision"]["grant"]["grant"]["permitted_couriers"] = json!([]);
    assert!(fixture.run(Action::ApprovalPrepare, &no_relay).is_err());
    assert_eq!(fixture.authority_bytes(), before);
    let proposal = fixture.prepare_decision(&input, false);
    let original = proposal["proposal"]["request_template"].clone();
    let grant_root = proposal["proposal"]["resolved_grant"]["grant_root"].clone();
    assert!(grant_root.as_str().unwrap().starts_with("sha256:"));
    let approved = fixture.run(Action::Approve, &original).unwrap();
    let mut revoke_input = fixture.decision_proposal(3, true);
    let mut revocation_original = fixture.human_decision_original(serde_json::Value::Null);
    revocation_original["statement"] = json!("Revoke this exact grant immediately");
    revocation_original["original_text"] = json!(
        "As the original issuer I revoke the exact disclosed standing grant, effective immediately for new decisions."
    );
    revoke_input["request"]["observed_revocations"] =
        json!([{"grant_root":grant_root,"effective_at_unix_ms":0,"original":revocation_original}]);
    let mut impostor = revoke_input.clone();
    impostor["request"]["observed_revocations"][0]["original"]["actor_reference"] =
        json!("not-the-issuer");
    let before_revoke = fixture.authority_bytes();
    let error = fixture
        .run(Action::SelectionPrepare, &impostor)
        .unwrap_err();
    assert!(error.to_string().contains("issuer"), "{error}");
    assert_eq!(fixture.authority_bytes(), before_revoke);
    let revocation =
        fixture.prepare_decision(&revoke_input, true)["proposal"]["request_template"].clone();
    fixture.run(Action::Select, &revocation).unwrap();
    let history = fixture.history(u64::MAX, serde_json::Value::Null).unwrap();
    let decisions = history["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| matches!(row["route"].as_str(), Some("plan_approve" | "plan_select")))
        .collect::<Vec<_>>();
    assert_eq!(
        decisions[0]["judgment"]["resolved_grant"],
        input["request"]["decision"]["grant"]["grant"]
    );
    assert_eq!(
        decisions[1]["judgment"]["observed_revocations"],
        revocation["observed_revocations"]
    );
    // Selecting P3 again is already a forbidden no-op. Prepare a genuinely
    // eligible new approval of the same commitments so the saved revocation,
    // rather than that earlier transition gate, is the reason for refusal.
    for (revision, state, action, route) in [
        (
            4,
            DeclarationState::Draft,
            Action::SavePlan,
            "plan_save_draft",
        ),
        (5, DeclarationState::Frozen, Action::Freeze, "plan_freeze"),
    ] {
        let request = fixture.candidate_request(
            &fixture.candidate(revision, state, "Ship complete behavior"),
            route,
        );
        fixture.run(action, &request).unwrap();
    }
    fixture.pass_current_packets(5);
    let mut fresh = fixture.decision_proposal(5, false);
    fresh["request"]["actor_reference"] = json!("decision-delegate");
    fresh["request"]["confirmation"]["actor_reference"] = json!("decision-delegate");
    let mut decision = input["request"]["decision"].clone();
    decision["decision_id"] = json!(fixture.operation());
    decision["grant"] = json!({"kind":"recorded","operation_epoch":original["operation_epoch"],
            "operation_id":original["operation_id"],"grant_root":grant_root});
    fresh["request"]["decision"] = decision;
    assert_eq!(fresh["request"]["observed_revocations"], json!([]));
    let before_denial = fixture.authority_bytes();
    let error = fixture.run(Action::ApprovalPrepare, &fresh).unwrap_err();
    assert!(error.to_string().contains("revocation"), "{error}");
    assert_eq!(fixture.authority_bytes(), before_denial);
    let lookup =
        crate::planning::api::query_operation_json(fixture.roots(), &fixture.bytes(&original))
            .unwrap();
    assert_eq!(lookup.as_json()["outcome"], "exact");
    assert_eq!(lookup.as_json()["receipt"], approved["receipt"]);
    assert_eq!(fixture.authority_bytes(), before_denial);
    let retry = fixture.run(Action::Approve, &original).unwrap();
    assert_eq!(retry["receipt"], approved["receipt"]);
    assert_eq!(
        fixture.history(u64::MAX, serde_json::Value::Null).unwrap()["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| matches!(row["route"].as_str(), Some("plan_approve" | "plan_select")))
            .count(),
        2
    );
}

#[test]
fn ng003_public_approved_orphan_requires_the_exact_original_before_recovery() {
    use crate::planning::api::PlanningActionV1 as Action;
    use serde_json::json;
    let fixture = Ng002PublicFixture::new();
    fixture.freeze();
    fixture.pass_current_packets(2);
    let original = fixture.prepare_decision(&fixture.decision_proposal(2, false), false)["proposal"]["request_template"].clone();
    let mut cut = fixture.cut();
    let request = keelume_engine::planning::draft::PlanDecisionRequestV1::from_json(
        &fixture.bytes(&original),
    )
    .unwrap();
    let workspace = crate::planning::service::declared_binding_digest(&cut.authority).unwrap();
    let prepared = crate::mutation::prepare_current_plan_decision(
        &cut.store,
        &mut cut.view,
        &workspace,
        &request,
        crate::mutation::current_admission_time().unwrap(),
    )
    .unwrap();
    let draft = keelume_store::artifact::ArtifactDraft {
        protocol: keelume_model::NG_PROTOCOL.into(),
        generation_id: cut.store.generation_id().clone(),
        work_package_candidate_publication: None,
        plan_candidate_publication: prepared.publication_binding().unwrap(),
        project_init: None,
        payload: prepared.declaration().unwrap(),
        semantic_json: prepared.semantic_json().unwrap().clone(),
        markdown_body: prepared.markdown_body().unwrap().to_owned(),
    };
    let previous_event_count = cut.view.source.cut().last_sequence;
    let mut lease = cut
        .store
        .acquire_current_writer_v2(cut.view.source.profile())
        .unwrap();
    let orphan = cut
        .store
        .publish_artifact(&mut lease, draft)
        .unwrap()
        .artifact_ref()
        .clone();
    drop(lease);
    let before = fixture.authority_bytes();
    let orphan_source = cut
        .store
        .acquire_current_v2(cut.view.source.profile())
        .unwrap();
    assert_eq!(
        orphan_source.cut(),
        cut.view.source.cut(),
        "artifact-only publication leaves the complete domain cut unchanged"
    );
    let orphan_view =
        crate::read_view::acquisition::qualify_current(&cut.store, orphan_source).unwrap();
    assert!(!orphan_view.unsettled().is_empty());
    assert!(
        cut.view.check(&cut.store).is_err(),
        "the pre-orphan source guard detects its changed namespace"
    );
    let lease = cut
        .store
        .acquire_current_writer_v2(cut.view.source.profile())
        .unwrap();
    let error = crate::runtime::revoke_current_owner(&cut.store, &cut.authority, &lease, &cut.view)
        .err()
        .unwrap();
    assert_eq!(error.code(), "read_source_changed");
    drop(lease);
    assert_eq!(fixture.authority_bytes(), before);
    assert!(crate::project::status(fixture.roots()).is_err());
    assert!(crate::project::validate(fixture.roots()).is_err());
    let lookup =
        crate::planning::api::query_operation_json(fixture.roots(), &fixture.bytes(&original))
            .unwrap();
    assert_eq!(lookup.as_json()["outcome"], "unsettled");
    assert_eq!(lookup.as_json()["source_observation"], "unsettled");
    assert_eq!(fixture.authority_bytes(), before);
    for key in ["operation_id", "markdown_body"] {
        let mut changed = original.clone();
        changed[key] = if key == "operation_id" {
            json!(fixture.operation())
        } else {
            json!("# Changed approved body\n")
        };
        assert!(fixture.run(Action::Approve, &changed).is_err(), "{key}");
        assert_eq!(fixture.authority_bytes(), before);
    }
    let result = fixture.run(Action::Approve, &original).unwrap();
    assert_eq!(result["commit"], "committed");
    let after = fixture.cut();
    assert_eq!(
        after.view.source.cut().last_sequence,
        previous_event_count + 1
    );
    assert!(after.view.unsettled().is_empty());
    let saved_event = after
        .store
        .lookup_current_operation_v2(
            &after.view.source,
            &keelume_model::event::OperationAddress::Public(request.operation_key()),
        )
        .unwrap()
        .unwrap();
    assert!(saved_event.event().artifacts.contains(&orphan));
    assert_eq!(
        crate::project::validate(fixture.roots()).unwrap().as_json()["valid"],
        true
    );
    assert_eq!(
        fixture.run(Action::Approve, &original).unwrap()["receipt"],
        result["receipt"]
    );
}

#[test]
fn ng003_public_decisions_retain_original_receipts_after_publication_failure() {
    use crate::planning::api::PlanningActionV1 as Action;
    let fixture = Ng002PublicFixture::new();
    fixture.freeze();
    fixture.pass_current_packets(2);
    for (revision, selection) in [(2, false), (3, true)] {
        let action = if selection {
            Action::Select
        } else {
            Action::Approve
        };
        let original = fixture.prepare_decision(&fixture.decision_proposal(revision, selection), selection)["proposal"]["request_template"].clone();
        let event_count = fixture.cut().view.source.cut().last_sequence;
        crate::runtime::fail_next_at("runtime_before_bundle_staging");
        let error = fixture.run(action, &original).unwrap_err();
        assert_eq!(error.code(), "injected_runtime_failure");
        let error = serde_json::to_value(error).unwrap();
        assert_eq!(error["committed"]["publication"], "recovery_required");
        let receipt = error["committed"]["receipt"].clone();
        assert!(!receipt.is_null());
        assert_eq!(
            fixture.cut().view.source.cut().last_sequence,
            event_count + 1
        );
        let before_query = fixture.authority_bytes();
        let query =
            crate::planning::api::query_operation_json(fixture.roots(), &fixture.bytes(&original))
                .unwrap();
        assert_eq!(query.as_json()["outcome"], "exact");
        assert_eq!(query.as_json()["receipt"], receipt);
        assert_eq!(
            fixture.authority_bytes(),
            before_query,
            "read lookup does not repair runtime"
        );
        let retry = fixture.run(action, &original).unwrap();
        assert_eq!(retry["receipt"], receipt);
        assert_eq!(
            fixture.cut().view.source.cut().last_sequence,
            event_count + 1
        );
        assert_eq!(
            retry["publication"],
            serde_json::json!({"status":"historical"})
        );
    }
    assert_eq!(fixture.status()["selected_plan"]["revision"], 3);
}

#[test]
fn ng003_public_reviewed_correspondence_is_prepared_before_freeze_and_reason_changes_refresh_review()
 {
    use crate::planning::api::PlanningActionV1 as Action;
    use serde_json::{Value, json};
    let fixture = Ng002PublicFixture::new();
    fixture.freeze();
    fixture.pass_current_packets(2);
    let initial = fixture.prepare_decision(&fixture.decision_proposal(2, false), false)["proposal"]
        ["request_template"]
        .clone();
    fixture.run(Action::Approve, &initial).unwrap();
    let draft4 = fixture.candidate_request(
        &fixture.candidate(4, DeclarationState::Draft, "Ship complete behavior."),
        "plan_save_draft",
    );
    fixture.run(Action::SavePlan, &draft4).unwrap();
    let cut = fixture.cut();
    let writer = cut
        .store
        .acquire_current_writer_v2(cut.view.source.profile())
        .unwrap();
    let before_read = fixture.authority_bytes();
    let sources = fixture
        .run(Action::CommitmentPrepare, &fixture.read_input(4))
        .unwrap();
    assert_eq!(sources["write_authorized"], false);
    assert_eq!(sources["candidate_artifact"]["model_json"]["revision"], 4);
    assert_eq!(
        fixture.authority_bytes(),
        before_read,
        "source preparation may not acquire writer or write runtime"
    );
    drop(writer);
    let projection = &sources["preparation"];
    let baseline = &projection["baselines"][0];
    assert_eq!(
        baseline["approved"]["reference"],
        json!({"plan_id":"P","revision":3})
    );
    let goal_source = |reference: &Value| {
        plan_source_endpoint(&projection["source_bundle"], reference)
            .iter()
            .find(|row| row["key"]["source_ref"]["kind"] == "goal")
            .unwrap()
            .clone()
    };
    let before_goal = goal_source(&baseline["before_sources"]);
    let after_goal = goal_source(&projection["after_sources"]);
    let non_goal_source = |reference: &Value| {
        plan_source_endpoint(&projection["source_bundle"], reference)
            .iter()
            .find(|row| {
                row["key"]["source_ref"]["kind"] == "text"
                    && row["key"]["source_ref"]["section"] == "non_goals"
            })
            .unwrap()
            .clone()
    };
    let before_extra = non_goal_source(&baseline["before_sources"]);
    let after_extra = non_goal_source(&projection["after_sources"]);
    assert_ne!(before_goal["content"], after_goal["content"]);
    let mut mapping = json!([{"baseline_approved":baseline["approved"]["reference"],
    "baseline_candidate_root":baseline["candidate_root"],"equivalences":[{
        "before_sources":[before_goal["id"],before_extra["id"]],"after_sources":[after_goal["id"],after_extra["id"]],"reason":"Same effect"
    }]}]);
    let mut draft5 = fixture.candidate_request(
        &fixture.candidate(5, DeclarationState::Draft, "Ship complete behavior."),
        "plan_save_draft",
    );
    draft5["commitment_correspondence"] = mapping.clone();
    fixture.run(Action::SavePlan, &draft5).unwrap();
    let mut frozen6 = fixture.candidate_request(
        &fixture.candidate(6, DeclarationState::Frozen, "Ship complete behavior."),
        "plan_freeze",
    );
    frozen6["commitment_correspondence"] = mapping.clone();
    let before_freeze = fixture.authority_bytes();
    let mut removed = frozen6.clone();
    removed
        .as_object_mut()
        .unwrap()
        .remove("commitment_correspondence");
    assert!(fixture.run(Action::Freeze, &removed).is_err());
    let mut rewritten = frozen6.clone();
    rewritten["commitment_correspondence"][0]["equivalences"][0]["reason"] =
        json!("Different unsaved reason");
    assert!(fixture.run(Action::Freeze, &rewritten).is_err());
    assert_eq!(fixture.authority_bytes(), before_freeze);
    fixture.run(Action::Freeze, &frozen6).unwrap();
    fixture.pass_current_packets(6);
    let reviewed = fixture.read(6);
    assert_eq!(
        reviewed["commitment_correspondence"]["rows"][0]["before_sources"],
        baseline["before_sources"]
    );
    assert_eq!(
        reviewed["commitment_correspondence"]["rows"][0]["after_sources"],
        projection["after_sources"]
    );
    let goal_definition = reviewed["coverage"]["coverage"]["responsibility_definitions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| {
            row["source_refs"]
                .as_array()
                .unwrap()
                .iter()
                .any(|source| source["kind"] == "goal")
        })
        .unwrap();
    let key = json!({"kind":"responsibility_required","definition_id":goal_definition["id"]});
    let improved_reason = "Only final punctuation changed; outcome, scope, ownership, support, limits and exclusions remain exactly the same";
    mapping[0]["equivalences"][0]["reason"] = json!(improved_reason);
    let mut premature = fixture.candidate_request(
        &fixture.candidate(7, DeclarationState::Frozen, "Ship complete behavior."),
        "plan_revise",
    );
    premature["commitment_correspondence"] = mapping.clone();
    let before_refusal = fixture.authority_bytes();
    let error = fixture.run(Action::Revise, &premature).unwrap_err();
    assert_eq!(error.code(), "invalid_previous_evaluation", "{error}");
    assert_eq!(fixture.authority_bytes(), before_refusal);
    // A real reviewer corrects their saved PASS: the existing reason fails to
    // explain why the disclosed scope/limits survive. This original finding,
    // not a manufactured authorization flag, permits the bounded revision.
    let packet = reviewed["packets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|facts| {
            facts["packet"]["obligations"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["key"] == key)
        })
        .unwrap();
    let mut correction = fixture.prepare_input(6, &packet["packet"]["packet_root"]);
    let passed = correction["request"]["passed_obligations"]
        .as_array_mut()
        .unwrap();
    let index = passed
        .iter()
        .position(|row| row["obligation_key"] == key)
        .unwrap();
    let failed = passed.remove(index);
    correction["request"]["verdict"] = json!("changes_requested");
    correction["request"]["findings"] = json!([{"obligation_key":key,"obligation_root":failed["obligation_root"],"severity":"minor",
        "summary":"The saved Same effect reason omits why the exact disclosed ownership, scope and limits remain unchanged"}]);
    fixture.submit(&correction);
    let mut revise = fixture.candidate_request(
        &fixture.candidate(7, DeclarationState::Frozen, "Ship complete behavior."),
        "plan_revise",
    );
    revise["commitment_correspondence"] = mapping.clone();
    fixture.run(Action::Revise, &revise).unwrap();
    let refreshed = fixture.read(7);
    let reviewed_path = fixture.root.path().join(
        refreshed["candidate"]["artifact"]["reference"]["path"]
            .as_str()
            .unwrap(),
    );
    let reviewed_bytes = std::fs::read(&reviewed_path).unwrap();
    assert_eq!(
        refreshed["commitment_correspondence"]["rows"][0]["declaration"],
        mapping[0]
    );
    assert_eq!(
        refreshed["candidate"]["artifact"]["model_json"]["goal"],
        reviewed["candidate"]["artifact"]["model_json"]["goal"]
    );
    assert!(
        !refreshed["coverage"]["carried"]
            .as_array()
            .unwrap()
            .is_empty(),
        "unaffected obligations retain their actual carry"
    );
    assert!(
        refreshed["coverage"]["carried"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["obligation_key"] != key)
    );
    let obligation = refreshed["coverage"]["obligations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["key"] == key)
        .unwrap();
    assert_eq!(obligation["risk"], "high");
    for slot in obligation["required_slots"].as_array().unwrap() {
        assert!(
            refreshed["packets"]
                .as_array()
                .unwrap()
                .iter()
                .any(|facts| &facts["packet"]["slot"] == slot
                    && facts["packet"]["obligations"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|row| row["key"] == key)),
            "affected slot needs fresh real review: {slot}"
        );
    }
    for root in fixture.packet_roots(7) {
        let mut input = fixture.prepare_input(7, &root);
        for disposition in input["request"]["predecessor_dispositions"]
            .as_array_mut()
            .unwrap()
        {
            disposition["decision"] = json!("not_applicable");
            disposition["applicability_reason"] = json!(
                "The replacement now explicitly preserves every named boundary; the old omission is absent from this exact revised reason"
            );
        }
        fixture.submit(&input);
    }
    assert_eq!(fixture.read(7)["readiness"]["ready"], true);
    let mut approval = fixture.decision_proposal(7, false);
    assert_eq!(
        approval["request"]["commitment_dispositions"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    approval["request"]["commitment_dispositions"][0] = json!({"before_sources":[before_goal["id"],before_extra["id"]],"after_sources":[after_goal["id"],after_extra["id"]],
        "relation":"equivalent","reason":improved_reason,"human_decision":null});
    let mut relabeled = approval.clone();
    relabeled["request"]["commitment_dispositions"][0]["reason"] =
        json!("An equivalence reason added only after review");
    let before_relabel = fixture.authority_bytes();
    let error = fixture
        .run(Action::ApprovalPrepare, &relabeled)
        .unwrap_err();
    assert!(error.to_string().contains("reviewed Frozen"), "{error}");
    assert_eq!(fixture.authority_bytes(), before_relabel);
    approval["request"]["actor_reference"] = json!("technical-delegate");
    approval["request"]["confirmation"]["actor_reference"] = json!("technical-delegate");
    approval["request"]["decision"] = json!({"authority":"delegated","transport":"direct","decision_id":fixture.operation(),
        "decision_maker_reference":"technical-delegate","subject_root":null,"statement":"Publish only the actually reviewed equivalent change",
        "source_reference":"fixture://technical-original","original_text":"The saved reviewed correspondence preserves the complete approved commitments; publish this exact equivalent candidate.",
        "grant":{"kind":"inline","grant":{"grant_id":fixture.operation(),"issuer_reference":"decision-human","delegate_reference":"technical-delegate",
            "project_id":"PROJECT","plan_id":"P","allowed_operations":["plan_approve"],"maximum_revision":null,"not_before_unix_ms":null,"expires_at_unix_ms":null,"permitted_couriers":null,
            "statement":"Allow reviewed equivalent Plan method publication","source_reference":"fixture://equivalent-grant","original_text":"For PROJECT/P permit technical-delegate to approve reviewed equivalent method revisions. No revision, time or courier limit is imposed by this complete original; changed commitments still need a human decision."}}});
    let final_request =
        fixture.prepare_decision(&approval, false)["proposal"]["request_template"].clone();
    let result = fixture.run(Action::Approve, &final_request).unwrap();
    assert_eq!(result["commit"], "committed");
    assert_eq!(
        fixture
            .cut()
            .view
            .initialized()
            .unwrap()
            .planning
            .head_reference(&keelume_model::PlanId::new("P").unwrap())
            .unwrap()
            .revision
            .get(),
        8
    );
    // A normal post-Approved draft withdraws the mapping and replaces one of
    // its old member sources. The unchanged goal still needs fresh review for
    // mapping removal; the removed member is resolved on the old candidate.
    let mut replacement = fixture.candidate(9, DeclarationState::Draft, "Ship complete behavior.");
    replacement.non_goals = vec![support::text("Do not perform native authentication")];
    let text_digest = support::digest_bytes(
        &keelume_model::canonicalize_json_value_v1(&json!(replacement.non_goals[0])).unwrap(),
    );
    for definition in &mut replacement
        .responsibility_contract
        .as_mut()
        .unwrap()
        .definitions
    {
        for source in &mut definition.source_refs {
            if let keelume_model::PlanResponsibilitySourceV1::Text {
                section: keelume_model::PlanResponsibilityTextSectionV1::NonGoals,
                text_digest: member,
            } = source
            {
                *member = text_digest.clone();
            }
        }
    }
    let save = fixture.candidate_request(&replacement, "plan_save_draft");
    assert!(save.get("commitment_correspondence").is_none());
    fixture.run(Action::SavePlan, &save).unwrap();
    let current_sources = fixture
        .run(Action::CommitmentPrepare, &fixture.read_input(9))
        .unwrap();
    assert!(
        plan_source_endpoint(
            &current_sources["preparation"]["source_bundle"],
            &current_sources["preparation"]["after_sources"]
        )
        .iter()
        .all(|row| row["id"] != after_extra["id"]),
        "deleted old member really is absent from the new source universe"
    );
    replacement.revision = Revision::new(10).unwrap();
    replacement.state = DeclarationState::Frozen;
    let freeze = fixture.candidate_request(&replacement, "plan_freeze");
    fixture.run(Action::Freeze, &freeze).unwrap();
    let removed_mapping = fixture.read(10);
    assert_eq!(
        removed_mapping["commitment_correspondence"]["rows"],
        json!([])
    );
    assert_eq!(
        removed_mapping["commitment_correspondence"]["source_bundle"],
        json!({"encoding":"plan-commitment-source-bundle-v3","assignments":[],"endpoints":[]})
    );
    assert_eq!(
        removed_mapping["candidate"]["artifact"]["model_json"]["goal"],
        refreshed["candidate"]["artifact"]["model_json"]["goal"]
    );
    assert!(
        removed_mapping["coverage"]["carried"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["obligation_key"] != key),
        "unchanged goal may not retain carry across mapping withdrawal"
    );
    let goal = removed_mapping["coverage"]["obligations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["key"] == key)
        .unwrap();
    for slot in goal["required_slots"].as_array().unwrap() {
        assert!(
            removed_mapping["packets"].as_array().unwrap().iter().any(
                |facts| &facts["packet"]["slot"] == slot
                    && facts["packet"]["obligations"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|row| row["key"] == key)
            )
        );
    }
    let history = fixture.history(u64::MAX, Value::Null).unwrap();
    let retired = history["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["event"]["operation_id"] == revise["operation_id"])
        .unwrap();
    assert_eq!(
        retired["judgment"]["commitment_correspondence"], mapping,
        "the saved reason remains readable after later candidates"
    );
    assert_eq!(
        std::fs::read(&reviewed_path).unwrap(),
        reviewed_bytes,
        "later mapping withdrawal cannot rewrite the observed Frozen original"
    );
    assert!(
        fixture
            .run(Action::ReviewPacket, &fixture.read_input(7))
            .is_err(),
        "retired review projection is not current admission"
    );
    assert_eq!(
        crate::project::validate(fixture.roots()).unwrap().as_json()["valid"],
        true
    );
}

/// Shared current-provider fixture used by NG-002 and NG-003 public witnesses;
/// the wrapper retains its test helpers, not a legacy acquisition.
struct Ng002CurrentPublicFixture {
    legacy: Ng002PublicFixture,
}

impl Ng002CurrentPublicFixture {
    fn new() -> Self {
        Self {
            legacy: Ng002PublicFixture::new(),
        }
    }

    fn add_namespace_misc(&self) {
        for relative in [
            ".keelume",
            ".keelume/plans",
            ".keelume/work_packages",
            ".keelume/artifacts",
        ] {
            let directory = self.legacy.root.path().join(relative);
            std::fs::create_dir_all(&directory).unwrap();
            for name in [".DS_Store", "Thumbs.db", "desktop.ini"] {
                std::fs::write(directory.join(name), b"preexisting OS metadata").unwrap();
            }
        }
    }

    fn roots(&self) -> crate::OpenRequest {
        self.legacy.roots()
    }

    fn bytes(&self, value: &serde_json::Value) -> Vec<u8> {
        self.legacy.bytes(value)
    }

    fn operation(&self) -> keelume_model::Sha256Digest {
        self.legacy.operation()
    }

    fn cut(&self) -> crate::planning::service::CurrentPlanSourceV2 {
        crate::planning::service::CurrentPlanSourceV2::open(&self.roots()).unwrap()
    }

    fn run(
        &self,
        action: crate::planning::api::PlanningActionV1,
        value: &serde_json::Value,
    ) -> Result<serde_json::Value, crate::error::AppError> {
        self.legacy.run(action, value)
    }

    fn status(&self) -> serde_json::Value {
        self.legacy.status()
    }

    fn read_input(&self, revision: u64) -> serde_json::Value {
        self.legacy.read_input(revision)
    }

    fn read(&self, revision: u64) -> serde_json::Value {
        self.legacy.read(revision)
    }

    fn candidate(
        &self,
        revision: u64,
        state: DeclarationState,
        goal: &str,
    ) -> keelume_model::PlanRevision {
        self.legacy.candidate(revision, state, goal)
    }

    fn candidate_request(
        &self,
        candidate: &keelume_model::PlanRevision,
        route: &str,
    ) -> serde_json::Value {
        use serde_json::json;
        let current = crate::project::validate(self.roots())
            .unwrap()
            .as_json()
            .clone();
        let mut value = json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
            "generation_id":current["generation_id"],"project_id":"PROJECT",
            "operation_epoch":current["operation_epoch"],
            "operation_id":self.operation(),"route":route,
            "actor_reference":"plan-courier","author_reference":"plan-author",
            "confirmation":{
                "actor_reference":"plan-courier",
                "statement":"Publish this complete candidate"
            },
            "expected_planning_root":current["planning_root"],
            "workspace_binding_digest":current["workspace_binding_digest"],
            "previous":if candidate.revision.get() == 1 {
                serde_json::Value::Null
            } else {
                json!({"plan_id":"P","revision":candidate.revision.get()-1})
            },
            "candidate":candidate,
            "markdown_body":"# Complete candidate\n",
            "additional_contributions":[],
        });
        if route == "plan_revise" {
            let read = self.read(candidate.revision.get() - 1);
            value["revision_basis"] = json!({
                "expected_review_state_root":read["review_state_root"],
                "finding_batch_root":read["readiness"]["finding_batch_root"],
                "participant_basis_root":read["participant_basis"]["root"],
            });
        }
        value
    }

    fn freeze(&self) -> (serde_json::Value, serde_json::Value) {
        use crate::planning::api::PlanningActionV1 as Action;
        let save = self.candidate_request(
            &self.candidate(1, DeclarationState::Draft, "Ship complete behavior"),
            "plan_save_draft",
        );
        self.run(Action::SavePlan, &save).unwrap();
        let freeze = self.candidate_request(
            &self.candidate(2, DeclarationState::Frozen, "Ship complete behavior"),
            "plan_freeze",
        );
        self.run(Action::Freeze, &freeze).unwrap();
        (save, freeze)
    }

    fn prepare_input(&self, revision: u64, packet_root: &serde_json::Value) -> serde_json::Value {
        self.legacy.prepare_input(revision, packet_root)
    }

    fn prepare(&self, input: &serde_json::Value) -> serde_json::Value {
        self.legacy.prepare(input)
    }

    fn submit(&self, input: &serde_json::Value) -> (serde_json::Value, serde_json::Value) {
        self.legacy.submit(input)
    }

    fn packet_roots(&self, revision: u64) -> Vec<serde_json::Value> {
        self.legacy.packet_roots(revision)
    }

    fn record_all_with_goal_finding(&self) -> serde_json::Value {
        use serde_json::json;
        let mut finding_packet = None;
        for root in self.packet_roots(2) {
            let mut input = self.prepare_input(2, &root);
            let passed = input["request"]["passed_obligations"]
                .as_array_mut()
                .unwrap();
            if finding_packet.is_none()
                && let Some(index) = passed
                    .iter()
                    .position(|row| row["obligation_key"]["kind"] == "review_goal_contract")
            {
                let row = passed.remove(index);
                input["request"]["verdict"] = json!("changes_requested");
                input["request"]["findings"] = json!([{
                    "obligation_key":row["obligation_key"],
                    "obligation_root":row["obligation_root"],
                    "severity":"minor",
                    "summary":"Clarify the goal boundary"
                }]);
                finding_packet = Some(root);
            }
            self.submit(&input);
        }
        finding_packet.expect("actual coverage has a goal obligation")
    }

    fn authority_bytes(&self) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> {
        self.legacy.authority_bytes()
    }

    fn history(
        &self,
        limit: u64,
        continuation: serde_json::Value,
    ) -> Result<serde_json::Value, crate::error::AppError> {
        self.legacy.history(limit, continuation)
    }

    fn rebuild(&self) -> serde_json::Value {
        use crate::recovery::mutation::{RecoveryMutationV1, RecoverySessionV1};
        let cut = self.cut();
        let request = serde_json::json!({
            "protocol":keelume_model::NG_PROTOCOL,
            "generation_id":cut.store.generation_id(),
            "expected_last_sequence":cut.view.source.cut().last_sequence,
            "expected_last_digest":cut.view.source.cut().last_digest,
            "confirmation":"rebuild_cache"
        });
        RecoverySessionV1::open(self.legacy.root.path())
            .unwrap()
            .execute(RecoveryMutationV1::CacheRebuild, &self.bytes(&request))
            .unwrap()
            .as_json()
            .clone()
    }

    fn publish_orphan(&self, request: &serde_json::Value) -> keelume_model::artifact::ArtifactRef {
        let cut = self.cut();
        let request = keelume_engine::planning::draft::PlanCandidateRequestV1::from_json(
            &self.bytes(request),
        )
        .unwrap();
        let workspace = crate::planning::service::declared_binding_digest(&cut.authority).unwrap();
        let prepared = cut
            .view
            .initialized()
            .unwrap()
            .planning
            .prepare_candidate(
                &request,
                &workspace,
                cut.view.source.cut().last_sequence,
                None,
            )
            .unwrap();
        let draft = keelume_store::artifact::ArtifactDraft {
            protocol: keelume_model::NG_PROTOCOL.into(),
            generation_id: request.generation_id().clone(),
            work_package_candidate_publication: None,
            plan_candidate_publication: Some(prepared.publication_binding()),
            project_init: None,
            payload: keelume_model::declaration::DeclarationPayload::Plan(
                request.candidate().clone(),
            ),
            semantic_json: prepared.semantic_json().clone(),
            markdown_body: request.markdown_body().to_owned(),
        };
        let mut lease = cut
            .store
            .acquire_current_writer_v2(cut.view.source.profile())
            .unwrap();
        cut.store
            .publish_artifact(&mut lease, draft)
            .unwrap()
            .artifact_ref()
            .clone()
    }

    fn submit_checkpoint_review(
        &self,
        revision: u64,
        packet_root: &serde_json::Value,
    ) -> (serde_json::Value, serde_json::Value) {
        use serde_json::json;

        let before = self.cut().view.source.cut().clone();
        let mut input = self.prepare_input(revision, packet_root);
        assert!(
            input["request"]["predecessor_dispositions"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        let obligation = input["request"]["passed_obligations"]
            .as_array_mut()
            .unwrap()
            .remove(0);
        input["request"]["verdict"] = json!("changes_requested");
        input["request"]["findings"] = json!([{
            "obligation_key":obligation["obligation_key"],
            "obligation_root":obligation["obligation_root"],
            "severity":"minor",
            "summary":"Retain the bounded support segments for this exact rollover-fixture obligation",
        }]);
        let (_, finding) = self.submit(&input);
        assert_eq!(finding["commit"], "committed");
        assert_eq!(
            self.cut().view.source.cut().last_sequence,
            before.last_sequence + 1
        );
        assert!(!self.cut().view.source.rollover_due());

        // Two real public events, not an event-count loop: record one Finding,
        // then resolve it with a bounded large compact-support collection.
        // Each text is below ValidatedText's 16,384-byte limit. The 129 pairs
        // of 16,300-byte tails alone exceed the unchanged 4 MiB byte threshold.
        // No raw-output field, product limit override or fabricated base is used.
        const SUPPORT_COUNT: usize = 129;
        const TEXT_TAIL_BYTES: usize = 16_300;
        let mut input = self.prepare_input(revision, packet_root);
        assert_eq!(input["request"]["route"], "plan_review_correct");
        assert_eq!(
            input["request"]["predecessor_dispositions"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let mut binding = input["request"]["predecessor_dispositions"][0].clone();
        binding.as_object_mut().unwrap().remove("decision");
        let candidate_root = self.read(revision)["candidate"]["candidate_root"].clone();
        let contexts = (0..SUPPORT_COUNT)
            .map(|index| {
                let conclusion = format!(
                    "Bounded conclusion segment {index}: {}",
                    "x".repeat(TEXT_TAIL_BYTES)
                );
                let limitations = format!(
                    "Synthetic size witness segment {index}: {}",
                    "y".repeat(TEXT_TAIL_BYTES)
                );
                assert!(conclusion.len() <= 16_384);
                assert!(limitations.len() <= 16_384);
                json!({
                    "observation_kind":"reviewer_judgment",
                    "source_kind":"bounded-rollover-fixture",
                    "source_locator":format!("fixture://rollover-support/{index}"),
                    "conclusion":conclusion,
                    "limitations":limitations,
                    "material_digest":null,
                    "diagnostic_location":null,
                })
            })
            .collect::<Vec<_>>();
        let uses = (0..SUPPORT_COUNT)
            .map(|index| {
                let mut value = binding.clone();
                value["original_index"] = json!(index);
                value["candidate_ref"] = input["request"]["candidate_ref"].clone();
                value["candidate_root"] = candidate_root.clone();
                value["applicability_reason"] = json!(
                    "This distinct bounded segment is retained for the exact fixture Finding"
                );
                value
            })
            .collect::<Vec<_>>();
        let mut resolution = binding;
        resolution["decision"] = json!("resolved");
        resolution["resolution_reason"] =
            json!("All bounded segments for this exact fixture obligation are present");
        resolution["supporting_uses"] = json!(uses);
        input["request"]["predecessor_dispositions"] = json!([resolution]);
        input["request"]["supporting_context"] = json!(contexts);
        let result = self.submit(&input);
        assert_eq!(result.1["commit"], "committed");
        let cut = self.cut();
        let after = cut.view.source.cut();
        assert_eq!(after.last_sequence, before.last_sequence + 2);
        let (event, _) = cut.view.source.checked_tail().last().unwrap();
        let body = keelume_model::current::CurrentEventEnvelopeV1::from_payload(&event.payload)
            .unwrap()
            .body;
        assert!(
            body.byte_length() > 4 * 1024 * 1024,
            "Store-verified committed body retains every bounded support segment"
        );
        assert!(after.byte_boundary > before.byte_boundary);
        assert!(
            cut.view.source.rollover_due(),
            "the two real public events must trigger the existing byte threshold"
        );
        result
    }

    fn checkpoint(&self) -> u64 {
        let cut = self.cut();
        assert!(
            cut.view.source.rollover_due() || cut.view.source.used_previous_base(),
            "checkpoint witness requires an actual provider repair/rollover condition"
        );
        let expected_cut = cut.view.source.cut().clone();
        let expected_roots = cut.view.source.roots().to_vec();
        let owners = cut.view.initialized().unwrap();
        let lease = cut
            .store
            .acquire_current_writer_v2(cut.view.source.profile())
            .unwrap();
        assert!(
            cut.store
                .repair_current_base_v2(
                    &lease,
                    &cut.view.source,
                    &owners.owner_states().unwrap(),
                    &owners.dependencies(cut.store.project_artifact()).unwrap(),
                )
                .unwrap(),
            "provider must actually publish a base, not return its no-op result"
        );
        let reopened = crate::read_view::acquisition::acquire_current(&cut.store).unwrap();
        assert_eq!(reopened.source.cut(), &expected_cut);
        assert_eq!(reopened.source.roots(), expected_roots.as_slice());
        assert_eq!(
            reopened.source.base_event().unwrap().sequence,
            expected_cut.last_sequence
        );
        assert!(reopened.source.tail().is_empty());
        reopened.require_settled().unwrap();
        reopened.check(&cut.store).unwrap();
        expected_cut.last_sequence
    }
}

#[test]
fn ng002_public_retained_closed_and_retired_operations_preserve_current_facts() {
    use crate::planning::api::PlanningActionV1 as Action;
    use serde_json::{Value, json};

    let fixture = Ng002CurrentPublicFixture::new();
    let repository = fixture.legacy.root.path();
    let query = |request: &Value| {
        crate::planning::api::query_operation_json(fixture.roots(), &fixture.bytes(request))
    };
    let initialize = || {
        crate::project_bootstrap::initialize(
            fixture.roots(),
            crate::project_bootstrap::BootstrapRequest::from_json(
                &fixture.bytes(&fixture.legacy.init),
            )
            .unwrap(),
        )
    };
    let init_receipt = query(&fixture.legacy.init).unwrap().as_json()["receipt"].clone();
    let from_genesis = json!({"status":"from_genesis","before":null,"start":null});
    let initial_history = fixture.history(1, Value::Null).unwrap();
    assert_eq!(initial_history["history_retention"], from_genesis);
    assert_eq!(initial_history["items"], json!([]));
    assert!(initial_history["continuation"].is_null());
    let capabilities = fixture.status()["capabilities"].clone();
    assert_eq!(capabilities["attempt"], "review_resume_current_v3");
    assert_eq!(capabilities["attempt_review"], "current_v3");
    assert_eq!(capabilities["attempt_resume"], "current_v2");
    assert_eq!(capabilities["evidence"], "controlled_run_current_v1");
    assert_eq!(
        capabilities["finding"],
        "record_link_resolve_invalidate_current_v4"
    );
    assert_eq!(capabilities["postreview"], "current_v2");
    assert_eq!(capabilities["release"], "current_v1");

    // One genuine public lifecycle retains complete original requests and
    // first receipts. No Approved Plan, WorkPackage or Attempt is necessary.
    let (save, _) = fixture.freeze();
    let save_receipt = query(&save).unwrap().as_json()["receipt"].clone();
    let packet = fixture.packet_roots(2).remove(0);
    let mut negative = fixture.prepare_input(2, &packet);
    let obligation = negative["request"]["passed_obligations"]
        .as_array_mut()
        .unwrap()
        .remove(0);
    negative["request"]["verdict"] = json!("changes_requested");
    negative["request"]["findings"] = json!([{
        "obligation_key":obligation["obligation_key"],
        "obligation_root":obligation["obligation_root"],
        "severity":"minor",
        "summary":"Keep this original question visible across operation retirement",
    }]);
    let (record, recorded) = fixture.submit(&negative);
    let mut correction_input = fixture.prepare_input(2, &packet);
    assert_eq!(correction_input["request"]["route"], "plan_review_correct");
    assert_eq!(
        correction_input["request"]["predecessor_dispositions"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        correction_input["request"]["predecessor_dispositions"][0]["decision"],
        "open"
    );
    correction_input["request"]["verdict"] = json!("changes_requested");
    correction_input["request"]["summary"] =
        json!("Correct this result while preserving the original open question");
    let (correct, corrected) = fixture.submit(&correction_input);
    let originals = [
        (Action::SavePlan, save, save_receipt),
        (Action::ReviewRecord, record, recorded["receipt"].clone()),
        (Action::ReviewCorrect, correct, corrected["receipt"].clone()),
    ];
    for (_, request, _) in &originals {
        assert_eq!(request["operation_epoch"], 1);
    }

    let first_history = fixture.history(1, Value::Null).unwrap();
    assert_eq!(first_history["history_retention"], from_genesis);
    assert_eq!(first_history["items"].as_array().unwrap().len(), 1);
    assert_eq!(first_history["items"][0]["route"], "plan_save_draft");
    assert_eq!(
        plan_history_receipt(&first_history["items"][0]),
        originals[0].2
    );
    assert!(!first_history["continuation"].is_null());
    let old_cursor = first_history["continuation"].clone();
    let second_history = fixture.history(1, old_cursor.clone()).unwrap();
    assert_eq!(second_history["history_retention"], from_genesis);
    assert_eq!(second_history["items"].as_array().unwrap().len(), 1);
    assert_eq!(second_history["items"][0]["route"], "plan_freeze");

    let current_before = fixture.read(2);
    assert_eq!(current_before["readiness"]["ready"], false);
    assert_eq!(
        current_before["readiness"]["open_findings"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    // Preserve the current contract across retirement, without freezing
    // presentation details or requiring roots from different cuts to match.
    let necessary_facts = |read: &Value| {
        let facts = read["packets"]
            .as_array()
            .unwrap()
            .iter()
            .find(|facts| facts["packet"]["packet_root"] == packet)
            .unwrap();
        assert!(!facts["current_result"].is_null());
        json!({
            "candidate":read["candidate"],
            "participant_basis":read["participant_basis"],
            "readiness":read["readiness"],
            "packet_root":facts["packet"]["packet_root"],
            "slot":facts["packet"]["slot"],
            "current_result":facts["current_result"],
        })
    };
    let expected_current_facts = necessary_facts(&current_before);
    let head = support::git_text(repository, &["rev-parse", "HEAD"]);
    let index = std::fs::read(repository.join(".git/index")).unwrap();

    let retire = |retired_through: u64| {
        let current = crate::project::validate(fixture.roots())
            .unwrap()
            .as_json()
            .clone();
        let cut = fixture.cut();
        assert_eq!(current["read_prefix"], json!(cut.view.source.cut()));
        let ordinal = cut.view.source.active_segment_ordinal();
        let old_segment = repository.join(format!(".keelume/segments-v1/{ordinal:020}.jsonl"));
        assert!(old_segment.is_file());
        drop(cut);

        let selector = json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "project_id":"PROJECT","generation_id":current["generation_id"],
            "expected_read_prefix":current["read_prefix"],
            "history_start_ordinal":ordinal + 1,
            "retired_through":retired_through,
        });
        let before_preview = fixture.authority_bytes();
        let preview =
            crate::retention::preview_json(fixture.roots(), &fixture.bytes(&selector)).unwrap();
        assert_eq!(fixture.authority_bytes(), before_preview);
        let result = &preview.as_json()["result"];
        assert_eq!(
            result["subject"]["source_operation_epoch"],
            current["operation_epoch"]
        );
        assert_eq!(result["epochs"]["retired_through"], retired_through);
        assert!(result["history_before"]["sequence"].as_u64().unwrap() > 0);
        let expected_retention = json!({
            "status":"history_retired",
            "before":result["history_before"],
            "start":result["history_start"],
        });
        let request = json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "project_id":"PROJECT","generation_id":current["generation_id"],
            "operation_epoch":result["subject"]["source_operation_epoch"],
            "operation_id":fixture.operation(),
            "actor_reference":"retirement-declarant",
            "subject":result["subject"],
            "declaration":{
                "kind":"human","issuer_reference":"retirement-declarant",
                "subject_root":result["subject_root"],
                "source_reference":"fixture:ng002-operation-retirement",
                "original_text":
                    "Retire exactly this preview subject in this disposable synthetic test fixture.",
            },
        });
        let output =
            crate::project_bootstrap::retire(fixture.roots(), &fixture.bytes(&request)).unwrap();
        assert_eq!(output.as_json()["commit"], "committed");
        assert_eq!(output.as_json()["cleanup"]["complete"], true);
        assert_eq!(output.as_json()["publication"]["status"], "revoked_only");
        assert_eq!(
            output.as_json()["receipt"]["retired_through"],
            retired_through
        );
        assert_eq!(
            output.as_json()["receipt"]["next_operation_epoch"],
            current["operation_epoch"].as_u64().unwrap() + 1
        );
        assert!(
            !old_segment.exists(),
            "the declared old segment was not removed"
        );
        assert_eq!(support::git_text(repository, &["rev-parse", "HEAD"]), head);
        assert_eq!(std::fs::read(repository.join(".git/index")).unwrap(), index);

        let after_retirement = fixture.authority_bytes();
        let history = fixture.history(1, Value::Null).unwrap();
        assert_eq!(history["history_retention"], expected_retention);
        assert_eq!(history["items"], json!([]));
        assert!(history["continuation"].is_null());
        let observed_status = fixture.status();
        assert_eq!(observed_status["capabilities"], capabilities);
        let current_read = fixture.read(2);
        assert_eq!(necessary_facts(&current_read), expected_current_facts);

        // Compare roots only between fresh acquisitions of this same
        // post-retirement cut, not against the pre-retirement roots.
        let cold_status = fixture.status();
        assert_eq!(current_read["read_prefix"], observed_status["read_prefix"]);
        assert_eq!(cold_status["read_prefix"], observed_status["read_prefix"]);
        assert_eq!(observed_status["owner_roots"].as_array().unwrap().len(), 8);
        assert_eq!(cold_status["owner_roots"], observed_status["owner_roots"]);
        assert_eq!(fixture.authority_bytes(), after_retirement);
        expected_retention
    };

    for closed in [false, true] {
        if closed {
            // The retained catalog preserves completed epoch-1 operations
            // even though their original segment has been removed.
            let _ = retire(0);
            assert_eq!(fixture.status()["operation_epoch"], 2);
        }
        let before = fixture.authority_bytes();
        if closed {
            assert_eq!(
                fixture.history(1, old_cursor.clone()).unwrap_err().code(),
                "query_cursor_mismatch"
            );
        }
        let queried_init = query(&fixture.legacy.init).unwrap();
        assert_eq!(queried_init.as_json()["outcome"], "exact");
        assert_eq!(queried_init.as_json()["receipt"], init_receipt);
        assert_eq!(initialize().unwrap().as_json(), &init_receipt);

        for (action, request, receipt) in &originals {
            let queried = query(request).unwrap();
            assert_eq!(queried.as_json()["outcome"], "exact");
            assert_eq!(&queried.as_json()["receipt"], receipt);
            let retry = fixture.run(*action, request).unwrap();
            assert_eq!(&retry["receipt"], receipt);
            assert_eq!(retry["publication"], json!({"status":"historical"}));

            let mut conflict = request.clone();
            if request["route"] == "plan_save_draft" {
                conflict["markdown_body"] = json!("# Different complete candidate\n");
            } else {
                conflict["summary"] = json!("Different semantic review conclusion");
            }
            let queried = query(&conflict).unwrap();
            assert_eq!(queried.as_json()["outcome"], "conflict");
            assert!(queried.as_json()["receipt"].is_null());
            assert_eq!(
                fixture.run(*action, &conflict).unwrap_err().code(),
                "operation_conflict"
            );

            if request["route"] != "plan_save_draft" {
                let mut courier_only = request.clone();
                courier_only["courier_reference"] = json!("later-courier");
                let queried = query(&courier_only).unwrap();
                assert_eq!(queried.as_json()["outcome"], "exact");
                assert_eq!(&queried.as_json()["receipt"], receipt);
                assert_eq!(queried.as_json()["audit_event"]["actor"], "first-courier");
                let retry = fixture.run(*action, &courier_only).unwrap();
                assert_eq!(&retry["receipt"], receipt);
                assert_eq!(retry["publication"], json!({"status":"historical"}));
            }

            if closed {
                // A new ID cannot reopen epoch 1. Changing init's ID instead
                // selects another generation, so it is not this negative case.
                let mut unregistered = request.clone();
                unregistered["operation_id"] = json!(fixture.operation());
                let queried = query(&unregistered).unwrap();
                assert_eq!(queried.as_json()["outcome"], "epoch_closed");
                assert!(queried.as_json()["receipt"].is_null());
                assert_eq!(
                    fixture.run(*action, &unregistered).unwrap_err().code(),
                    "epoch_closed"
                );
            }
        }
        assert_eq!(fixture.authority_bytes(), before);
        assert_eq!(support::git_text(repository, &["rev-parse", "HEAD"]), head);
        assert_eq!(std::fs::read(repository.join(".git/index")).unwrap(), index);
    }

    // Zero-effect observations start after the second real decision and
    // cleanup. This time ordinary epoch-1 operations are retired.
    let retired_history = retire(1);
    let status = fixture.status();
    assert_eq!(status["state"], "initialized");
    assert_eq!(status["operation_epoch"], 3);
    assert!(status["receipt"].is_null());
    let before_retired_requests = fixture.authority_bytes();
    let probe =
        keelume_store::fsops::StoreIoProbe::start(&repository.join(".keelume/.runtime")).unwrap();

    // Bootstrap uses an error; ordinary Plan/Review query uses an outcome.
    // Neither may turn retirement into Missing or a new effect path.
    let init_query_error = query(&fixture.legacy.init).unwrap_err();
    assert_eq!(init_query_error.code(), "operation_retired");
    assert!(init_query_error.committed_response().is_none());
    let init_error = initialize().unwrap_err();
    assert_eq!(init_error.code(), "operation_retired");
    assert!(init_error.committed_response().is_none());
    for (action, request, _) in &originals {
        let queried = query(request).unwrap();
        assert_eq!(queried.as_json()["outcome"], "operation_retired");
        assert!(queried.as_json()["receipt"].is_null());
        assert!(queried.as_json()["audit_event"].is_null());
        assert_eq!(queried.as_json()["write_authorized"], false);
        let error = fixture.run(*action, request).unwrap_err();
        assert_eq!(error.code(), "operation_retired");
        assert!(error.committed_response().is_none());
    }
    assert_eq!(probe.snapshot().write_chunks, 0);
    assert_eq!(probe.snapshot().runtime_write_chunks, 0);
    drop(probe);
    assert_eq!(fixture.authority_bytes(), before_retired_requests);
    assert_eq!(support::git_text(repository, &["rev-parse", "HEAD"]), head);
    assert_eq!(std::fs::read(repository.join(".git/index")).unwrap(), index);

    // Public consumers cold-reopen the unchanged post-retirement cut.
    let cold = fixture.read(2);
    let cold_status = fixture.status();
    assert_eq!(cold["operation_epoch"], 3);
    assert_eq!(necessary_facts(&cold), expected_current_facts);
    assert_eq!(cold["read_prefix"], status["read_prefix"]);
    assert_eq!(cold_status["read_prefix"], status["read_prefix"]);
    assert_eq!(cold_status["owner_roots"], status["owner_roots"]);
    assert_eq!(fixture.authority_bytes(), before_retired_requests);

    // Two legal current corrections supply a real retained suffix with a
    // continuation. They preserve the same original open Finding.
    let mut suffix = Vec::new();
    for summary in [
        "Continue current review with the original open question",
        "Reconsider the current result without discarding that question",
    ] {
        let mut next = fixture.prepare_input(2, &packet);
        assert_eq!(next["request"]["operation_epoch"], 3);
        assert_eq!(next["request"]["route"], "plan_review_correct");
        next["request"]["verdict"] = json!("changes_requested");
        next["request"]["summary"] = json!(summary);
        let (request, output) = fixture.submit(&next);
        suffix.push((request, output["receipt"].clone()));
    }
    let before_suffix_reads = fixture.authority_bytes();
    let first = fixture.history(1, Value::Null).unwrap();
    assert_eq!(first["history_retention"], retired_history);
    assert!(!first["continuation"].is_null());
    let second = fixture.history(1, first["continuation"].clone()).unwrap();
    assert_eq!(second["history_retention"], retired_history);
    assert!(second["continuation"].is_null());
    for (page, (request, receipt)) in [first, second].iter().zip(&suffix) {
        assert_eq!(page["items"].as_array().unwrap().len(), 1);
        let row = &page["items"][0];
        assert_eq!(row["route"], "plan_review_correct");
        assert_eq!(row["event"]["operation_id"], request["operation_id"]);
        assert_eq!(&plan_history_receipt(row), receipt);
    }
    let after = fixture.read(2);
    assert_eq!(after["candidate"], current_before["candidate"]);
    assert_eq!(
        after["participant_basis"],
        current_before["participant_basis"]
    );
    assert_eq!(
        after["readiness"]["open_findings"],
        current_before["readiness"]["open_findings"]
    );
    assert_eq!(after["readiness"]["ready"], false);
    assert_eq!(fixture.status()["capabilities"], capabilities);
    assert_eq!(fixture.authority_bytes(), before_suffix_reads);
}

#[test]
fn ng002_public_history_seed_at_genesis_does_not_report_retirement() {
    use serde_json::{Value, json};

    let fixture = Ng002CurrentPublicFixture::new();
    let repository = fixture.legacy.root.path();
    let current = crate::project::validate(fixture.roots())
        .unwrap()
        .as_json()
        .clone();
    assert_eq!(current["operation_epoch"], 1);
    assert_eq!(current["read_prefix"]["last_sequence"], 1);
    // Bootstrap materialization leaves an empty active tail; the original
    // genesis event bytes remain in the segment selected by H=0.
    let initial_segment = repository.join(".keelume/segments-v1/00000000000000000000.jsonl");
    let initial_bytes = std::fs::read(&initial_segment).unwrap();
    assert!(!initial_bytes.is_empty());
    // Close epoch 1 while retaining history from genesis. H=0 is distinct
    // from the main lifecycle's H after its current segment.
    let selector = json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "project_id":"PROJECT","generation_id":current["generation_id"],
        "expected_read_prefix":current["read_prefix"],
        "history_start_ordinal":0,"retired_through":0,
    });
    let before_preview = fixture.authority_bytes();
    let preview =
        crate::retention::preview_json(fixture.roots(), &fixture.bytes(&selector)).unwrap();
    assert_eq!(fixture.authority_bytes(), before_preview);
    let result = &preview.as_json()["result"];
    assert_eq!(result["history_before"]["sequence"], 0);
    assert_eq!(
        result["history_start"],
        json!({"ordinal":0,"byte_boundary":0})
    );
    let request = json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "project_id":"PROJECT","generation_id":current["generation_id"],
        "operation_epoch":result["subject"]["source_operation_epoch"],
        "operation_id":fixture.operation(),
        "actor_reference":"retirement-declarant",
        "subject":result["subject"],
        "declaration":{
            "kind":"human","issuer_reference":"retirement-declarant",
            "subject_root":result["subject_root"],
            "source_reference":"fixture:ng002-retained-genesis",
            "original_text":
                "Close this epoch while retaining all detailed history in this disposable synthetic fixture.",
        },
    });
    let retired =
        crate::project_bootstrap::retire(fixture.roots(), &fixture.bytes(&request)).unwrap();
    assert_eq!(retired.as_json()["commit"], "committed");
    assert_eq!(retired.as_json()["cleanup"]["complete"], true);
    assert_eq!(retired.as_json()["receipt"]["next_operation_epoch"], 2);
    assert_eq!(retired.as_json()["receipt"]["retired_through"], 0);
    assert!(initial_segment.is_file());
    assert!(
        std::fs::read(&initial_segment)
            .unwrap()
            .starts_with(&initial_bytes),
        "retaining history from genesis must preserve its original event bytes"
    );

    let before_reads = fixture.authority_bytes();
    let probe =
        keelume_store::fsops::StoreIoProbe::start(&repository.join(".keelume/.runtime")).unwrap();
    let cut = fixture.cut();
    let seed = cut
        .store
        .current_retained_history_seed_v1(&cut.view.source)
        .unwrap()
        .expect("the real retirement must install a checked retained-history seed");
    assert_eq!(seed.before().sequence, 0);
    assert_eq!(seed.position().ordinal, 0);
    drop(seed);
    drop(cut);

    // Seed presence alone does not mean that any history prefix was retired.
    let history = fixture.history(1, Value::Null).unwrap();
    assert_eq!(
        history["history_retention"],
        json!({"status":"from_genesis","before":null,"start":null})
    );
    assert_eq!(history["items"], json!([]));
    assert!(history["continuation"].is_null());
    assert_eq!(history["write_authorized"], false);
    assert_eq!(probe.snapshot().write_chunks, 0);
    assert_eq!(probe.snapshot().runtime_write_chunks, 0);
    drop(probe);
    assert_eq!(fixture.authority_bytes(), before_reads);
}

#[test]
fn namespace_misc_survives_public_cold_reads_mutation_after_commit_and_exact() {
    use crate::planning::api::PlanningActionV1 as Action;
    let fixture = Ng002CurrentPublicFixture::new();
    let before_states = fixture
        .cut()
        .view
        .initialized()
        .unwrap()
        .owner_states()
        .unwrap();
    let before_roots = fixture.cut().view.initialized().unwrap().roots();
    let init = crate::planning::api::query_operation_json(
        fixture.roots(),
        &fixture.bytes(&fixture.legacy.init),
    )
    .unwrap();
    fixture.add_namespace_misc();
    let before_reads = fixture.authority_bytes();
    let status = crate::project::status(fixture.roots()).unwrap();
    let validated = crate::project::validate(fixture.roots()).unwrap();
    assert_eq!(
        status.as_json()["generation_id"],
        validated.as_json()["generation_id"]
    );
    assert_eq!(fixture.cut().view.source.artifact_entries(), 3);
    let reopened_init = crate::planning::api::query_operation_json(
        fixture.roots(),
        &fixture.bytes(&fixture.legacy.init),
    )
    .unwrap();
    assert_eq!(
        reopened_init.as_json()["receipt"],
        init.as_json()["receipt"]
    );
    assert_eq!(fixture.authority_bytes(), before_reads);

    let request = fixture.candidate_request(
        &fixture.candidate(
            1,
            DeclarationState::Draft,
            "Keep named OS metadata harmless",
        ),
        "plan_save_draft",
    );
    let committed = fixture.run(Action::SavePlan, &request).unwrap();
    assert_eq!(committed["commit"], "committed");
    assert_eq!(committed["receipt"]["event"]["sequence"], 2);
    let cut = fixture.cut();
    assert_eq!(cut.view.source.cut().last_sequence, 2);
    assert_eq!(cut.view.source.artifact_entries(), 3);
    let after = cut.view.initialized().unwrap();
    let event = cut
        .store
        .lookup_current_operation_v2(&cut.view.source, &public_operation_address(&request))
        .unwrap()
        .unwrap();
    let payload = event.payload();
    assert_eq!(
        payload.before_roots,
        keelume_model::current::BeforeRoots::Initialized(before_roots)
    );
    assert_eq!(payload.after_roots, after.roots());
    assert_eq!(
        payload
            .deltas
            .iter()
            .map(|row| row.owner)
            .collect::<Vec<_>>(),
        [keelume_model::current::profile::CurrentOwner::Planning]
    );
    assert_eq!(
        before_states
            .iter()
            .filter(|row| row.owner != keelume_model::current::profile::CurrentOwner::Planning)
            .collect::<Vec<_>>(),
        after
            .owner_states()
            .unwrap()
            .iter()
            .filter(|row| row.owner != keelume_model::current::profile::CurrentOwner::Planning)
            .collect::<Vec<_>>()
    );
    cut.ensure_current().unwrap();
    let before_exact = fixture.authority_bytes();
    crate::project::status(fixture.roots()).unwrap();
    crate::project::validate(fixture.roots()).unwrap();
    let query =
        crate::planning::api::query_operation_json(fixture.roots(), &fixture.bytes(&request))
            .unwrap();
    assert_eq!(query.as_json()["outcome"], "exact");
    assert_eq!(query.as_json()["receipt"], committed["receipt"]);
    let retry = fixture.run(Action::SavePlan, &request).unwrap();
    assert_eq!(retry["receipt"], committed["receipt"]);
    assert_eq!(
        retry["publication"],
        serde_json::json!({"status":"historical"})
    );
    assert_eq!(fixture.cut().view.source.cut().last_sequence, 2);
    assert_eq!(fixture.authority_bytes(), before_exact);
}

#[test]
fn namespace_same_named_plan_orphans_and_known_ids_keep_authority_precedence() {
    use crate::planning::api::PlanningActionV1 as Action;
    use std::fs;
    let fixture = Ng002CurrentPublicFixture::new();
    for (index, name) in ["Thumbs.db", "desktop.ini"].into_iter().enumerate() {
        let mut candidate = fixture.candidate(1, DeclarationState::Draft, "Preserve this ID");
        candidate.id = keelume_model::PlanId::new(name).unwrap();
        let request = fixture.candidate_request(&candidate, "plan_save_draft");
        let artifact = fixture.publish_orphan(&request);
        let cut = fixture.cut();
        assert_eq!(cut.view.unsettled(), std::slice::from_ref(&artifact));
        assert!(cut.view.require_settled().is_err());
        let orphan_bytes = fixture.authority_bytes();
        assert!(crate::project::status(fixture.roots()).is_err());
        assert!(crate::project::validate(fixture.roots()).is_err());
        assert_eq!(fixture.authority_bytes(), orphan_bytes);
        let committed = fixture.run(Action::SavePlan, &request).unwrap();
        assert_eq!(
            committed["receipt"]["event"]["sequence"],
            (index + 2) as u64
        );
        fixture.cut().view.require_settled().unwrap();

        let path = fixture
            .legacy
            .root
            .path()
            .join(format!(".keelume/plans/{name}"));
        let parked = fixture.legacy.root.path().join(format!("parked-{index}"));
        fs::rename(&path, &parked).unwrap();
        fs::write(&path, b"not the known Plan directory").unwrap();
        let replaced = fixture.authority_bytes();
        assert!(crate::project::status(fixture.roots()).is_err());
        assert!(
            crate::planning::api::query_operation_json(fixture.roots(), &fixture.bytes(&request),)
                .is_err()
        );
        assert_eq!(fixture.authority_bytes(), replaced);
        fs::remove_file(&path).unwrap();
        fs::rename(&parked, &path).unwrap();

        let required = path.join("revisions/1.md");
        let bytes = fs::read(&required).unwrap();
        fs::remove_file(&required).unwrap();
        assert!(crate::project::validate(fixture.roots()).is_err());
        fs::write(&required, bytes).unwrap();
        let exact =
            crate::planning::api::query_operation_json(fixture.roots(), &fixture.bytes(&request))
                .unwrap();
        assert_eq!(exact.as_json()["receipt"], committed["receipt"]);
    }
}

#[test]
fn ng002_public_prepare_and_operation_rejections_are_zero_effect_and_bind_exact_fields() {
    use crate::planning::api::PlanningActionV1 as Action;
    use serde_json::json;
    let fixture = Ng002CurrentPublicFixture::new();
    fixture.freeze();
    let root = fixture.packet_roots(2).remove(0);
    let input = fixture.prepare_input(2, &root);
    let cut = fixture.cut();
    let writer = cut
        .store
        .acquire_current_writer_v2(cut.view.source.profile())
        .unwrap();
    let before = fixture.authority_bytes();
    let probe = keelume_store::fsops::StoreIoProbe::start(
        &fixture.legacy.root.path().join(".keelume/.runtime"),
    )
    .unwrap();
    let prepared = fixture.prepare(&input);
    assert_eq!(fixture.authority_bytes(), before);
    let mut explicit = input.clone();
    for field in crate::review::input::SUBMISSION_BINDINGS {
        assert!(prepared["request_template"][field].is_string());
        explicit["bindings"][field] = prepared["request_template"][field].clone();
    }
    assert_eq!(
        fixture.prepare(&explicit)["request_template"],
        prepared["request_template"]
    );
    for field in crate::review::input::SUBMISSION_BINDINGS {
        let mut wrong = input.clone();
        wrong["bindings"][field] = json!(support::digest_number(999_999));
        let error = fixture.run(Action::SubmissionPrepare, &wrong).unwrap_err();
        assert_eq!(
            error.code(),
            "prepare_binding_mismatch",
            "{field}: {error:?}"
        );
        let error = serde_json::to_value(error).unwrap();
        assert_eq!(
            error["object"]["binding_mismatches"][0]["path"],
            format!("/bindings/{field}")
        );
        assert_eq!(fixture.authority_bytes(), before);
    }
    for field in [
        "operation_epoch",
        "operation_id",
        "route",
        "candidate_ref",
        "packet_root",
        "slot",
        "reviewer_reference",
        "courier_reference",
        "summary",
        "verdict",
        "passed_obligations",
        "findings",
        "predecessor_dispositions",
        "supporting_context",
    ] {
        let mut missing = input.clone();
        missing["request"].as_object_mut().unwrap().remove(field);
        let error = fixture
            .run(Action::SubmissionPrepare, &missing)
            .unwrap_err();
        let value = serde_json::to_value(error).unwrap();
        assert!(
            value["object"]["missing_fields"]
                .as_array()
                .unwrap()
                .contains(&json!(format!("/request/{field}"))),
            "{field}: {value}"
        );
        assert_eq!(fixture.authority_bytes(), before);
    }
    for field in crate::review::input::SUBMISSION_BINDINGS {
        let mut missing = input.clone();
        missing["bindings"].as_object_mut().unwrap().remove(field);
        assert!(
            fixture.run(Action::SubmissionPrepare, &missing).is_err(),
            "{field}"
        );
        let mut wrong_type = input.clone();
        wrong_type["bindings"][field] = json!(false);
        assert!(
            fixture.run(Action::SubmissionPrepare, &wrong_type).is_err(),
            "{field}"
        );
        assert_eq!(fixture.authority_bytes(), before);
    }
    for pointer in ["", "/request", "/bindings"] {
        let mut unknown = input.clone();
        unknown
            .pointer_mut(pointer)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("unexpected".into(), json!(null));
        assert!(
            fixture.run(Action::SubmissionPrepare, &unknown).is_err(),
            "{pointer}"
        );
        assert_eq!(fixture.authority_bytes(), before);
    }
    for pointer in [
        "/request/operation_epoch",
        "/request/slot",
        "/request/summary",
        "/request/passed_obligations",
    ] {
        let mut wrong_type = input.clone();
        *wrong_type.pointer_mut(pointer).unwrap() = json!(false);
        assert!(
            fixture.run(Action::SubmissionPrepare, &wrong_type).is_err(),
            "{pointer}"
        );
        assert_eq!(fixture.authority_bytes(), before);
    }
    for epoch in [json!(null), json!(0)] {
        let mut invalid_epoch = input.clone();
        invalid_epoch["request"]["operation_epoch"] = epoch.clone();
        assert!(
            fixture
                .run(Action::SubmissionPrepare, &invalid_epoch)
                .is_err(),
            "operation_epoch: {epoch}"
        );
        assert_eq!(fixture.authority_bytes(), before);
    }
    let encoded = serde_json::to_string(&input).unwrap();
    for (needle, replacement) in [
        (
            "\"operation_epoch\":",
            "\"operation_epoch\":1,\"operation_epoch\":",
        ),
        ("\"summary\":", "\"summary\":\"duplicate\",\"summary\":"),
        (
            "\"candidate_root\":",
            "\"candidate_root\":null,\"candidate_root\":",
        ),
    ] {
        let duplicate = encoded.replacen(needle, replacement, 1);
        assert_ne!(duplicate, encoded);
        assert!(
            crate::planning::api::PlanningRequestV1::from_json_v1(
                Action::SubmissionPrepare,
                duplicate.as_bytes(),
            )
            .is_err()
        );
        assert_eq!(fixture.authority_bytes(), before);
    }
    let mut producer = input.clone();
    producer["request"]["reviewer_reference"] = json!("plan-author");
    assert_eq!(
        fixture
            .run(Action::SubmissionPrepare, &producer)
            .unwrap_err()
            .code(),
        "reviewer_is_participant"
    );
    assert_eq!(fixture.authority_bytes(), before);
    let missing = crate::planning::api::query_operation_json(
        fixture.roots(),
        &fixture.bytes(&prepared["request_template"]),
    )
    .unwrap();
    assert_eq!(missing.as_json()["outcome"], "missing");
    assert_eq!(fixture.authority_bytes(), before);
    assert_eq!(probe.snapshot().write_chunks, 0);
    drop(probe);
    drop(writer);
    drop(cut);
    let (_, committed) = fixture.submit(&input);
    let settled = fixture.authority_bytes();
    let mut conflict = prepared["request_template"].clone();
    conflict["summary"] = json!("Different semantics at the same operation");
    let queried =
        crate::planning::api::query_operation_json(fixture.roots(), &fixture.bytes(&conflict))
            .unwrap();
    assert_eq!(queried.as_json()["outcome"], "conflict");
    assert!(queried.as_json()["receipt"].is_null());
    assert_eq!(
        fixture
            .run(Action::ReviewRecord, &conflict)
            .unwrap_err()
            .code(),
        "operation_conflict"
    );
    assert_eq!(fixture.authority_bytes(), settled);
    assert_eq!(
        fixture
            .run(Action::SubmissionPrepare, &input)
            .unwrap_err()
            .code(),
        "prepare_operation_already_recorded"
    );
    assert_eq!(fixture.authority_bytes(), settled);
    let mut correction = fixture.prepare_input(2, &root);
    for field in ["previous_result_root", "correction_reason"] {
        let mut missing = correction.clone();
        missing["request"].as_object_mut().unwrap().remove(field);
        assert!(
            fixture.run(Action::SubmissionPrepare, &missing).is_err(),
            "{field}"
        );
        assert_eq!(fixture.authority_bytes(), settled);
    }
    let mut empty_reason = correction.clone();
    empty_reason["request"]["correction_reason"] = json!("");
    assert!(
        fixture
            .run(Action::SubmissionPrepare, &empty_reason)
            .is_err()
    );
    assert_eq!(fixture.authority_bytes(), settled);
    correction["request"]["previous_result_root"] = json!(support::digest_number(999_998));
    assert_eq!(
        fixture
            .run(Action::SubmissionPrepare, &correction)
            .unwrap_err()
            .code(),
        "prepare_binding_mismatch"
    );
    assert_eq!(fixture.authority_bytes(), settled);
    let first = fixture.history(1, serde_json::Value::Null).unwrap();
    assert_eq!(
        first["items"][0]["conclusion"]["candidate_ref"]["revision"],
        1
    );
    assert_eq!(first["items"][0]["route"], "plan_save_draft");
    assert!(!first["continuation"].is_null());
    let second = fixture.history(1, first["continuation"].clone()).unwrap();
    assert_eq!(
        second["items"][0]["conclusion"]["candidate_ref"]["revision"],
        2
    );
    assert_eq!(second["items"][0]["route"], "plan_freeze");
    assert_eq!(fixture.authority_bytes(), settled);
    let correction = fixture.prepare_input(2, &root);
    let (_, corrected) = fixture.submit(&correction);
    assert_ne!(
        corrected["receipt"]["result_root"],
        committed["receipt"]["result_root"]
    );
    assert_eq!(
        fixture
            .history(1, first["continuation"].clone())
            .unwrap_err()
            .code(),
        "query_cursor_mismatch"
    );
}

#[test]
fn ng002_public_prepared_missing_drift_and_durable_exact_are_distinct_for_both_review_routes() {
    use crate::planning::api::PlanningActionV1 as Action;
    use serde_json::json;
    let intent = |mut input: serde_json::Value| {
        input["schema_version"] = json!(4);
        for field in ["generation_id", "project_id"] {
            input.as_object_mut().unwrap().remove(field);
        }
        input["request"]
            .as_object_mut()
            .unwrap()
            .remove("operation_epoch");
        input
    };
    for correct in [false, true] {
        let fixture = Ng002CurrentPublicFixture::new();
        fixture.freeze();
        let roots = fixture.packet_roots(2);
        assert!(roots.len() > 1);
        if correct {
            fixture.submit(&fixture.prepare_input(2, &roots[0]));
        }
        let action = if correct {
            Action::ReviewCorrect
        } else {
            Action::ReviewRecord
        };
        let legacy = fixture.prepare_input(2, &roots[0]);
        let input = intent(legacy.clone());
        let before = fixture.authority_bytes();
        let prepared = fixture.prepare(&input);
        assert_eq!(
            prepared["request_template"],
            fixture.prepare(&legacy)["request_template"]
        );
        let mut wrong = legacy.clone();
        wrong["project_id"] = json!("OTHER");
        assert_eq!(
            fixture
                .run(Action::SubmissionPrepare, &wrong)
                .unwrap_err()
                .code(),
            "generation_mismatch"
        );
        wrong = input.clone();
        wrong["schema_version"] = json!(2);
        assert_eq!(
            fixture
                .run(Action::SubmissionPrepare, &wrong)
                .unwrap_err()
                .code(),
            "invalid_request"
        );
        for pointer in ["/generation_id", "/project_id", "/request/operation_epoch"] {
            let mut wrong = input.clone();
            if let Some(field) = pointer.strip_prefix("/request/") {
                wrong["request"][field] = serde_json::Value::Null;
            } else {
                wrong[&pointer[1..]] = serde_json::Value::Null;
            }
            assert_eq!(
                fixture
                    .run(Action::SubmissionPrepare, &wrong)
                    .unwrap_err()
                    .code(),
                "invalid_request"
            );
        }
        wrong = input.clone();
        wrong["request"]["packet_root"] = json!(support::digest_number(999_999));
        assert!(fixture.run(Action::SubmissionPrepare, &wrong).is_err());
        if correct {
            wrong = input.clone();
            wrong["request"]["previous_result_root"] = json!(support::digest_number(999_998));
            assert_eq!(
                fixture
                    .run(Action::SubmissionPrepare, &wrong)
                    .unwrap_err()
                    .code(),
                "prepare_binding_mismatch"
            );
        }
        assert_eq!(fixture.authority_bytes(), before);
        let old = &prepared["request_template"];
        fixture.submit(&intent(fixture.prepare_input(2, &roots[1])));
        let winner = fixture.authority_bytes();
        let missing =
            crate::planning::api::query_operation_json(fixture.roots(), &fixture.bytes(old))
                .unwrap();
        assert_eq!(missing.as_json()["outcome"], "missing");
        let error = fixture.run(action, old).unwrap_err();
        assert_eq!(error.code(), "stale_review_root");
        assert!(error.committed_response().is_none());
        assert_eq!(fixture.authority_bytes(), winner);

        let fresh = fixture.prepare(&intent(fixture.prepare_input(2, &roots[0])));
        let mut direct = fresh["request_template"].clone();
        // This complete operation has never been prepared: there is no token,
        // producer registration or mandatory prepare step to confer authority.
        direct["operation_id"] = json!(fixture.operation());
        let committed = fixture.run(action, &direct).unwrap();
        fixture.submit(&fixture.prepare_input(2, &roots[1]));
        let later = fixture.authority_bytes();
        let event_count = fixture.cut().view.source.cut().last_sequence;
        direct["courier_reference"] = json!("later-courier");
        let exact =
            crate::planning::api::query_operation_json(fixture.roots(), &fixture.bytes(&direct))
                .unwrap();
        assert_eq!(exact.as_json()["outcome"], "exact");
        assert_eq!(exact.as_json()["receipt"], committed["receipt"]);
        assert_eq!(exact.as_json()["audit_event"]["actor"], "first-courier");
        assert_eq!(fixture.authority_bytes(), later);
        assert_eq!(
            fixture.run(action, &direct).unwrap()["receipt"],
            committed["receipt"]
        );
        assert_eq!(fixture.cut().view.source.cut().last_sequence, event_count);
        assert_eq!(fixture.authority_bytes(), later);
    }
}

#[test]
fn ng002_public_frozen_prevention_rejects_raw_duplicates_before_all_effects() {
    use crate::planning::api::PlanningActionV1 as Action;
    use keelume_model::declaration::DeclarationPayload;
    for variant in 0..3 {
        let fixture = Ng002CurrentPublicFixture::new();
        let mut good = fixture.candidate(1, DeclarationState::Draft, "Complete frozen admission");
        let definition = &mut good.responsibility_contract.as_mut().unwrap().definitions[0];
        definition.required_support = keelume_model::PlanResponsibilitySupportV1::WorkPackages {
            work_package_ids: vec![definition.owner_work_package_id.clone()],
        };
        let mut bad = good.clone();
        if variant == 0 {
            let mut duplicate = bad.milestones[0].clone();
            duplicate.id = keelume_model::MilestoneId::new("DUPLICATE-MEMBERSHIP").unwrap();
            duplicate.work_package_ids = vec![bad.milestones[0].work_package_ids[0].clone()];
            bad.milestones.push(duplicate);
            bad = support::with_responsibilities(bad);
            keelume_engine::CoverageCompiler::validate_responsibility_contract(&bad).unwrap();
        } else {
            let definition = &mut bad.responsibility_contract.as_mut().unwrap().definitions[0];
            if variant == 1 {
                definition
                    .source_refs
                    .push(definition.source_refs[0].clone());
            } else {
                let keelume_model::PlanResponsibilitySupportV1::WorkPackages { work_package_ids } =
                    &mut definition.required_support
                else {
                    unreachable!()
                };
                work_package_ids.push(work_package_ids[0].clone());
            }
            assert_eq!(
                keelume_engine::Compiler::semantic_projection(&DeclarationPayload::Plan(good))
                    .unwrap(),
                keelume_engine::Compiler::semantic_projection(&DeclarationPayload::Plan(
                    bad.clone()
                ))
                .unwrap(),
            );
        }
        let save = fixture.candidate_request(&bad, "plan_save_draft");
        fixture.run(Action::SavePlan, &save).unwrap();
        bad.revision = Revision::new(2).unwrap();
        bad.state = DeclarationState::Frozen;
        let freeze = fixture.candidate_request(&bad, "plan_freeze");
        let before = fixture.authority_bytes();
        let error = fixture.run(Action::Freeze, &freeze).unwrap_err();
        assert_eq!(
            error.code(),
            if variant == 0 {
                "coverage_failure"
            } else {
                "responsibility_contract"
            }
        );
        assert!(error.committed_response().is_none());
        assert_eq!(fixture.authority_bytes(), before);
        assert_eq!(fixture.cut().view.source.cut().last_sequence, 2);
        assert!(
            !fixture
                .legacy
                .root
                .path()
                .join(".keelume/plans/P/revisions/2.md")
                .exists()
        );
    }
}

#[test]
fn ng002_public_orphan_original_retry_and_tail_repair_never_invent_membership_or_runtime() {
    use crate::planning::api::PlanningActionV1 as Action;
    use crate::recovery::mutation::{RecoveryMutationV1, RecoverySessionV1};
    use serde_json::json;
    use std::io::Write;
    let fixture = Ng002CurrentPublicFixture::new();
    fixture.add_namespace_misc();
    assert_eq!(fixture.rebuild()["locator"], "rebuilt");
    let request = fixture.candidate_request(
        &fixture.candidate(1, DeclarationState::Draft, "Recover this original"),
        "plan_save_draft",
    );
    let artifact = fixture.publish_orphan(&request);
    let orphan_before = fixture.authority_bytes();
    for changed in ["operation_id", "markdown_body", "workspace_binding_digest"] {
        let mut wrong = request.clone();
        wrong[changed] = if changed == "markdown_body" {
            json!("# Same candidate, different complete request\n")
        } else {
            json!(support::digest_number(999_996))
        };
        assert!(fixture.run(Action::SavePlan, &wrong).is_err(), "{changed}");
        assert_eq!(
            fixture.authority_bytes(),
            orphan_before,
            "rejected orphan retry changed bytes: {changed}"
        );
    }
    assert!(crate::project::status(fixture.roots()).is_err());
    assert!(crate::project::validate(fixture.roots()).is_err());
    let init = crate::planning::api::query_operation_json(
        fixture.roots(),
        &fixture.bytes(&fixture.legacy.init),
    )
    .unwrap();
    assert_eq!(init.as_json()["outcome"], "exact");
    assert_eq!(init.as_json()["source_observation"], "unsettled");
    assert_eq!(fixture.authority_bytes(), orphan_before);
    let error = crate::project_bootstrap::initialize(
        fixture.roots(),
        crate::project_bootstrap::BootstrapRequest::from_json(&fixture.bytes(&fixture.legacy.init))
            .unwrap(),
    )
    .unwrap_err();
    assert_eq!(
        serde_json::to_value(error).unwrap()["committed"]["receipt"],
        init.as_json()["receipt"]
    );
    let ledger = current_active_segment_path(fixture.legacy.root.path());
    let prefix = std::fs::read(&ledger).unwrap();
    let runtime_before = fixture
        .authority_bytes()
        .into_iter()
        .filter(|(path, _)| path.starts_with(".keelume/.runtime/codex"))
        .collect::<std::collections::BTreeMap<_, _>>();
    std::fs::OpenOptions::new()
        .append(true)
        .open(&ledger)
        .unwrap()
        .write_all(b"{\"incomplete\":")
        .unwrap();
    let inspection = crate::recovery::inspect(fixture.legacy.root.path()).unwrap();
    assert_eq!(
        inspection.as_json()["recoverable_action"],
        "recover tail-apply"
    );
    assert_eq!(inspection.as_json()["authority"]["last_sequence"], 1);
    assert_eq!(
        inspection.as_json()["owner_qualification"]["source_observation"],
        "unsettled"
    );
    let mut plan = RecoverySessionV1::open(fixture.legacy.root.path())
        .unwrap()
        .tail_plan()
        .unwrap()
        .as_json()
        .clone();
    plan["confirmation"] = json!(format!(
        "apply_tail_repair:{}",
        plan["plan_digest"].as_str().unwrap()
    ));
    let repaired = RecoverySessionV1::open(fixture.legacy.root.path())
        .unwrap()
        .execute(RecoveryMutationV1::TailApply, &fixture.bytes(&plan))
        .unwrap();
    assert_eq!(repaired.as_json()["outcome"], "applied");
    assert_eq!(std::fs::read(&ledger).unwrap(), prefix);
    let cut = fixture.cut();
    assert_eq!(cut.view.source.cut().last_sequence, 1);
    assert_eq!(cut.view.unsettled(), &[artifact]);
    assert_eq!(
        fixture
            .authority_bytes()
            .into_iter()
            .filter(|(path, _)| path.starts_with(".keelume/.runtime/codex"))
            .collect::<std::collections::BTreeMap<_, _>>(),
        runtime_before
    );
    let committed = fixture.run(Action::SavePlan, &request).unwrap();
    assert_eq!(committed["commit"], "committed");
    assert!(fixture.cut().view.unsettled().is_empty());
    assert_eq!(fixture.cut().view.source.cut().last_sequence, 2);
    let rebuild = fixture.rebuild();
    assert_eq!(rebuild["locator"], "rebuilt");
    assert_eq!(rebuild["domain_mutation"], false);
    let bundle: serde_json::Value = serde_json::from_slice(
        &std::fs::read(crate::runtime::runtime_paths(fixture.legacy.root.path()).1).unwrap(),
    )
    .unwrap();
    assert!(bundle["lease"].is_null());
    assert_eq!(
        crate::runtime::read_context_guarded(&fixture.roots())
            .unwrap()
            .unwrap()
            .state(),
        keelume_engine::HookContextStateV1::Revoked
    );
}

#[test]
fn ng002_public_durable_mutation_retains_receipt_when_runtime_publication_fails() {
    use crate::planning::api::PlanningActionV1 as Action;
    let fixture = Ng002CurrentPublicFixture::new();
    fixture.add_namespace_misc();
    let request = fixture.candidate_request(
        &fixture.candidate(1, DeclarationState::Draft, "Retain durable outcome"),
        "plan_save_draft",
    );
    crate::runtime::fail_next_at("runtime_before_bundle_staging");
    let error = fixture.run(Action::SavePlan, &request).unwrap_err();
    assert_eq!(error.code(), "injected_runtime_failure");
    let error = serde_json::to_value(error).unwrap();
    assert_eq!(error["committed"]["publication"], "recovery_required");
    let receipt = error["committed"]["receipt"].clone();
    assert_eq!(fixture.cut().view.source.cut().last_sequence, 2);
    let before = fixture.authority_bytes();
    let query =
        crate::planning::api::query_operation_json(fixture.roots(), &fixture.bytes(&request))
            .unwrap();
    assert_eq!(query.as_json()["receipt"], receipt);
    assert_eq!(query.as_json()["outcome"], "exact");
    assert_eq!(
        fixture.authority_bytes(),
        before,
        "query must not repair incomplete publication"
    );
    let retry = fixture.run(Action::SavePlan, &request).unwrap();
    assert_eq!(retry["receipt"], receipt);
    assert_eq!(fixture.cut().view.source.cut().last_sequence, 2);
    assert_eq!(
        retry["publication"],
        serde_json::json!({"status":"historical"})
    );
    assert_eq!(
        fixture.authority_bytes(),
        before,
        "Exact must not rewrite the barrier or resurrect an incomplete bundle"
    );
}

#[test]
fn ng002_public_postcommit_unsupported_family_retains_receipt_without_publication() {
    use crate::planning::api::PlanningActionV1 as Action;
    use serde_json::json;
    use std::fs;

    for relative in [".keelume/surveys", ".keelume/artifacts/unsupported"] {
        let fixture = Ng002CurrentPublicFixture::new();
        fixture.add_namespace_misc();
        let save = fixture.candidate_request(
            &fixture.candidate(
                1,
                DeclarationState::Draft,
                "Keep the postcommit profile closed",
            ),
            "plan_save_draft",
        );
        let saved = fixture.run(Action::SavePlan, &save).unwrap();
        assert_eq!(saved["receipt"]["event"]["sequence"], 2);
        let request = fixture.candidate_request(
            &fixture.candidate(
                2,
                DeclarationState::Frozen,
                "Keep the postcommit profile closed",
            ),
            "plan_freeze",
        );
        let injected = fixture.legacy.root.path().join(relative);
        let (barrier, bundle) = crate::runtime::runtime_paths(fixture.legacy.root.path());
        let barrier_before = fs::read(&barrier).unwrap();
        let bundle_before = fs::read(&bundle).unwrap();
        crate::mutation::create_directory_after_current_plan_receipt_once(injected.clone());

        let error = fixture.run(Action::Freeze, &request).unwrap_err();
        assert_eq!(error.source_kind(), crate::error::AppErrorSource::Engine);
        assert_eq!(error.code(), "recovery_required");
        assert_eq!(
            error.detail(),
            "current profile contains an unsupported artifact family"
        );
        let error = serde_json::to_value(error).unwrap();
        assert_eq!(error["write_observation"], "append_confirmed");
        assert_eq!(error["committed"]["publication"], "recovery_required");
        let receipt = error["committed"]["receipt"].clone();
        assert_eq!(receipt["event"]["sequence"], 3);
        let barrier_after = fs::read(&barrier).unwrap();
        assert_ne!(barrier_after, barrier_before);
        assert_eq!(fs::read(&bundle).unwrap(), bundle_before);
        let retained_bundle: serde_json::Value = serde_json::from_slice(&bundle_before).unwrap();
        assert!(retained_bundle["lease"].is_null());
        let revoked_barrier: serde_json::Value = serde_json::from_slice(&barrier_after).unwrap();
        assert_eq!(revoked_barrier["revoked_context"]["state"], "revoked");
        assert_ne!(revoked_barrier["token"], retained_bundle["token"]);

        let committed_ledger = current_event_bytes(fixture.legacy.root.path());
        assert_eq!(
            committed_ledger
                .iter()
                .filter(|byte| **byte == b'\n')
                .count(),
            3
        );
        let before_reads = fixture.authority_bytes();
        for result in [
            crate::project::status(fixture.roots()),
            crate::project::validate(fixture.roots()),
        ] {
            let error = result.unwrap_err();
            assert_eq!(error.code(), "recovery_required");
            assert_eq!(
                error.detail(),
                "current profile contains an unsupported artifact family"
            );
        }
        assert!(crate::runtime::read_context_guarded(&fixture.roots()).is_err());
        assert!(
            crate::planning::api::query_operation_json(fixture.roots(), &fixture.bytes(&request))
                .is_err()
        );
        assert!(fixture.run(Action::Freeze, &request).is_err());
        assert_eq!(fixture.authority_bytes(), before_reads);
        assert_eq!(
            current_event_bytes(fixture.legacy.root.path()),
            committed_ledger
        );

        fs::remove_dir(&injected).unwrap();
        let before_exact = fixture.authority_bytes();
        assert_eq!(
            crate::runtime::read_context_guarded(&fixture.roots())
                .unwrap()
                .unwrap()
                .state(),
            keelume_engine::HookContextStateV1::Revoked
        );
        let query =
            crate::planning::api::query_operation_json(fixture.roots(), &fixture.bytes(&request))
                .unwrap();
        assert_eq!(query.as_json()["receipt"], receipt);
        assert_eq!(query.as_json()["outcome"], "exact");
        let retry = fixture.run(Action::Freeze, &request).unwrap();
        assert_eq!(retry["receipt"], receipt);
        assert_eq!(retry["publication"], json!({"status":"historical"}));
        assert_eq!(fixture.cut().view.source.cut().last_sequence, 3);
        assert_eq!(
            current_event_bytes(fixture.legacy.root.path()),
            committed_ledger
        );
        assert_eq!(fixture.authority_bytes(), before_exact);
        assert_eq!(fs::read(&barrier).unwrap(), barrier_after);
        assert_eq!(fs::read(&bundle).unwrap(), bundle_before);
    }
}

#[test]
fn ng002_public_complete_originals_survive_prepare_correction_history_and_courier_exact() {
    use crate::planning::api::PlanningActionV1 as Action;
    use serde_json::json;
    let fixture = Ng002CurrentPublicFixture::new();
    fixture.freeze();
    let root = fixture.record_all_with_goal_finding();
    let mut input = fixture.prepare_input(2, &root);
    let contexts = [
        "reviewer_judgment",
        "tool_observation",
        "human_decision",
    ]
    .into_iter()
    .enumerate()
    .map(|(index, kind)| {
        json!({
            "observation_kind":kind,
            "source_kind":format!("declared-fixture-source-{index}"),
            "source_locator":format!("fixture://compact-support/{index}"),
            "conclusion":format!("Bounded conclusion {index} addresses this exact goal finding"),
            "limitations":"Caller-declared support; not authenticated identity, formal Evidence or an execution grant",
            "material_digest":if index == 1 {
                json!(support::digest_bytes(b"diagnostic bytes are not retained"))
            } else {
                serde_json::Value::Null
            },
            "diagnostic_location":if index == 1 {
                json!("fixture://optional-nonauthoritative-diagnostic")
            } else {
                serde_json::Value::Null
            },
        })
    })
    .collect::<Vec<_>>();
    let mut binding = input["request"]["predecessor_dispositions"][0].clone();
    binding.as_object_mut().unwrap().remove("decision");
    let read = fixture.read(2);
    let uses = contexts
        .iter()
        .enumerate()
        .map(|(index, _)| {
            let mut value = binding.clone();
            value["original_index"] = json!(index);
            value["candidate_ref"] = input["request"]["candidate_ref"].clone();
            value["candidate_root"] = read["candidate"]["candidate_root"].clone();
            value["applicability_reason"] =
                json!("This declared compact observation addresses the exact bound goal question");
            value
        })
        .collect::<Vec<_>>();
    let mut resolution = binding;
    resolution["decision"] = json!("resolved");
    resolution["resolution_reason"] =
        json!("These bounded observations resolve the explicitly identified ambiguity");
    resolution["supporting_uses"] = json!(uses);
    input["request"]["predecessor_dispositions"] = json!([resolution]);
    input["request"]["supporting_context"] = json!(contexts);
    let before = fixture.authority_bytes();
    for change in 0..6 {
        let mut bad = input.clone();
        match change {
            0 => {
                bad["request"]["supporting_context"][0]["observation_kind"] =
                    json!("authenticated_evidence")
            }
            1 => bad["request"]["supporting_context"][0]["limitations"] = json!(" \n "),
            2 => bad["request"]["supporting_context"][0]["material_digest"] = json!("not-a-digest"),
            3 => {
                bad["request"]["predecessor_dispositions"][0]["supporting_uses"][0]["candidate_root"] =
                    json!(support::digest_number(991_112))
            }
            4 => {
                bad["request"]["predecessor_dispositions"][0]["supporting_uses"][0]["original_index"] =
                    json!(contexts.len())
            }
            5 => bad["request"]["supporting_context"][0]["conclusion"] = json!(""),
            _ => unreachable!(),
        }
        assert!(
            fixture.run(Action::SubmissionPrepare, &bad).is_err(),
            "change {change}"
        );
        assert_eq!(fixture.authority_bytes(), before);
    }
    let mut retired = input.clone();
    retired["schema_version"] = json!(1);
    retired["request"]
        .as_object_mut()
        .unwrap()
        .remove("operation_epoch");
    retired["request"]
        .as_object_mut()
        .unwrap()
        .remove("supporting_context");
    retired["request"]["supporting_originals"] = json!([]);
    assert!(fixture.run(Action::SubmissionPrepare, &retired).is_err());
    assert_eq!(fixture.authority_bytes(), before);
    let prepared = fixture.prepare(&input);
    assert_eq!(
        prepared["request_template"]["supporting_context"],
        input["request"]["supporting_context"]
    );
    let mut expected_statement = prepared["request_template"].clone();
    expected_statement
        .as_object_mut()
        .unwrap()
        .remove("courier_reference");
    assert_eq!(
        prepared["confirmation_proposal"]["statement"],
        expected_statement
    );
    assert_eq!(fixture.authority_bytes(), before);
    let template = &prepared["request_template"];
    let mut retired_mutation = template.clone();
    retired_mutation["schema_version"] = json!(1);
    retired_mutation
        .as_object_mut()
        .unwrap()
        .remove("operation_epoch");
    retired_mutation
        .as_object_mut()
        .unwrap()
        .remove("supporting_context");
    retired_mutation["supporting_originals"] = json!([]);
    assert!(
        fixture
            .run(Action::ReviewCorrect, &retired_mutation)
            .is_err()
    );
    assert_eq!(fixture.authority_bytes(), before);
    let committed = fixture.run(Action::ReviewCorrect, template).unwrap();
    assert_eq!(fixture.read(2)["readiness"]["ready"], true);
    let history = fixture.history(u64::MAX, serde_json::Value::Null).unwrap();
    let row = history["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["event"]["operation_id"] == template["operation_id"])
        .unwrap();
    assert_eq!(
        row["judgment"]["supporting_context"],
        template["supporting_context"]
    );
    assert_eq!(plan_history_receipt(row), committed["receipt"]);
    assert_eq!(row["support_outputs"], "not_retained");
    assert!(!serde_json::to_string(row).unwrap().contains("content_hex"));
    let persisted = fixture.authority_bytes();
    for field in ["conclusion", "limitations", "source_locator"] {
        let mut conflict = template.clone();
        conflict["supporting_context"][0][field] =
            json!(format!("Changed complete semantic field: {field}"));
        assert_eq!(
            crate::planning::api::query_operation_json(fixture.roots(), &fixture.bytes(&conflict),)
                .unwrap()
                .as_json()["outcome"],
            "conflict",
            "{field}"
        );
        assert_eq!(
            fixture
                .run(Action::ReviewCorrect, &conflict)
                .unwrap_err()
                .code(),
            "operation_conflict",
            "{field}"
        );
        assert_eq!(fixture.authority_bytes(), persisted);
    }
    let mut retry = template.clone();
    retry["courier_reference"] = json!("later-courier");
    let queried =
        crate::planning::api::query_operation_json(fixture.roots(), &fixture.bytes(&retry))
            .unwrap();
    assert_eq!(queried.as_json()["outcome"], "exact");
    assert_eq!(queried.as_json()["receipt"], committed["receipt"]);
    assert_eq!(queried.as_json()["audit_event"]["actor"], "first-courier");
    assert_eq!(fixture.authority_bytes(), persisted);
    let exact = fixture.run(Action::ReviewCorrect, &retry).unwrap();
    assert_eq!(exact["receipt"], committed["receipt"]);
    assert_eq!(exact["publication"], json!({"status":"historical"}));
    assert_eq!(fixture.authority_bytes(), persisted);
}

#[test]
fn ng002_public_rehashed_original_corruption_reaches_every_read_and_recovery_consumer() {
    use crate::planning::api::PlanningActionV1 as Action;
    use crate::recovery::mutation::{RecoveryMutationV1, RecoverySessionV1};
    use serde_json::json;
    let fixture = Ng002CurrentPublicFixture::new();
    fixture.freeze();
    let root = fixture.record_all_with_goal_finding();
    let mut input = fixture.prepare_input(2, &root);
    let original_file = tempfile::NamedTempFile::new().unwrap();
    let original_path = original_file.path().to_owned();
    std::fs::write(&original_path, [0, 255, 13, 10]).unwrap();
    let raw = std::fs::read(&original_path).unwrap();
    let mut binding = input["request"]["predecessor_dispositions"][0].clone();
    binding.as_object_mut().unwrap().remove("decision");
    let mut use_ = binding.clone();
    use_["original_index"] = json!(0);
    use_["candidate_ref"] = input["request"]["candidate_ref"].clone();
    use_["candidate_root"] = fixture.read(2)["candidate"]["candidate_root"].clone();
    use_["applicability_reason"] =
        json!("This declared tool observation addresses the retained question");
    binding["decision"] = json!("resolved");
    binding["resolution_reason"] = json!("The bounded conclusion resolves this exact question");
    binding["supporting_uses"] = json!([use_]);
    input["request"]["predecessor_dispositions"] = json!([binding]);
    input["request"]["supporting_context"] = json!([{
        "observation_kind":"tool_observation",
        "source_kind":"disposable-diagnostic",
        "source_locator":"fixture://registered-observation",
        "conclusion":"The original diagnostic supported this bounded resolution",
        "limitations":"Declared observation only; raw diagnostic bytes are optional and not retained",
        "material_digest":support::digest_bytes(&raw),
        "diagnostic_location":original_path.to_str().unwrap(),
    }]);
    let prefix = current_storage_snapshot(fixture.legacy.root.path());
    let (template, committed) = fixture.submit(&input);
    drop(original_file);
    assert!(!original_path.exists());
    let history = fixture.history(u64::MAX, serde_json::Value::Null).unwrap();
    let original_row = history["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["event"]["operation_id"] == template["operation_id"])
        .unwrap();
    assert_eq!(
        original_row["judgment"]["supporting_context"],
        template["supporting_context"]
    );
    assert_eq!(original_row["support_outputs"], "not_retained");
    assert!(
        !serde_json::to_string(original_row)
            .unwrap()
            .contains("content_hex")
    );
    assert_eq!(fixture.status()["state"], "initialized");
    assert_eq!(
        crate::project::validate(fixture.roots()).unwrap().as_json()["valid"],
        true
    );
    assert_eq!(fixture.read(2)["readiness"]["ready"], true);
    fixture.prepare(&fixture.prepare_input(2, &root));
    assert_eq!(
        crate::planning::api::query_operation_json(fixture.roots(), &fixture.bytes(&template),)
            .unwrap()
            .as_json()["receipt"],
        committed["receipt"]
    );
    let read_input = fixture.read_input(2);
    let history_input = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "generation_id":input["generation_id"],"project_id":"PROJECT","kind":"plan",
        "limit":1,"continuation":null});
    let handoff = crate::context::ContextRequestV1::from_json_v1(
        crate::context::ContextActionV1::ReviewHandoff,
        &fixture.bytes(
            &json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "kind":"plan","packet_request":read_input}),
        ),
    )
    .unwrap();
    let saved_cut = fixture.cut();
    let saved = saved_cut
        .store
        .lookup_current_operation_v2(&saved_cut.view.source, &public_operation_address(&template))
        .unwrap()
        .unwrap();
    assert!(
        saved_cut
            .view
            .source
            .base_event()
            .is_none_or(|base| base.sequence < saved.event().sequence),
        "this direct tail-corruption witness must retain its pre-review base"
    );
    drop(saved_cut);

    // Controlled corruption in this disposable fixture only. Reappend through
    // Store so both outer hashes and the complete chain are actually valid.
    restore_current_storage(fixture.legacy.root.path(), &prefix);
    let profile = crate::read_view::acquisition::current_profile();
    let (store, source) = keelume_store::Store::open_current_v2(
        keelume_store::StoreRoot::new(fixture.legacy.root.path().to_owned()),
        &profile,
    )
    .unwrap();
    let mut writer = store.acquire_current_writer_v2(&profile).unwrap();
    store.rebuild_current_locator_v2(&writer, &source).unwrap();
    let mut payload = saved.payload().to_payload().unwrap().value();
    payload["deltas"][0]["payload"]["request_semantics"]["supporting_context"][0]["conclusion"] =
        json!("Changed conclusion with the original semantic fingerprint and owner roots");
    let (corrupted, is_new, locator) = store
        .append_current_v2(
            &mut writer,
            &source,
            keelume_store::ledger::EventDraft {
                protocol: saved.event().protocol.clone(),
                generation_id: saved.event().generation_id.clone(),
                operation_id: saved.event().operation_id.clone(),
                actor: saved.event().actor.clone(),
                action: saved.event().action.clone(),
                subjects: saved.event().subjects.clone(),
                artifacts: saved.event().artifacts.clone(),
                payload: keelume_model::canonical::CanonicalPayload::new(
                    keelume_model::canonicalize_json_value_v1(&payload).unwrap(),
                )
                .unwrap(),
            },
            None,
        )
        .unwrap()
        .into_parts();
    assert!(is_new);
    locator.unwrap();
    let source = store.acquire_current_v2(&profile).unwrap();
    assert_eq!(corrupted.event().sequence, saved.event().sequence);
    assert_ne!(corrupted.event().event_digest, saved.event().event_digest);
    let rebuild = json!({"protocol":keelume_model::NG_PROTOCOL,"generation_id":store.generation_id(),
        "expected_last_sequence":source.cut().last_sequence,
        "expected_last_digest":source.cut().last_digest,"confirmation":"rebuild_cache"});
    let corrupt_cut = source.cut().clone();
    let corrupt_storage = current_storage_snapshot(fixture.legacy.root.path());
    drop(source);
    drop(writer);
    let before = fixture.authority_bytes();
    let errors = [
        crate::project::status(fixture.roots()).unwrap_err(),
        crate::project::validate(fixture.roots()).unwrap_err(),
        fixture.run(Action::Readiness, &read_input).unwrap_err(),
        fixture.run(Action::ReviewPacket, &read_input).unwrap_err(),
        fixture.run(Action::SubmissionPrepare, &input).unwrap_err(),
        crate::context::execute(fixture.roots(), handoff).unwrap_err(),
        crate::query::plan_history_json(fixture.roots(), &fixture.bytes(&history_input))
            .unwrap_err(),
        crate::planning::api::query_operation_json(
            fixture.roots(),
            &fixture.bytes(&fixture.legacy.init),
        )
        .unwrap_err(),
        crate::planning::api::query_operation_json(fixture.roots(), &fixture.bytes(&template))
            .unwrap_err(),
        crate::runtime::read_context_guarded(&fixture.roots()).unwrap_err(),
    ];
    for error in errors {
        assert_ne!(error.code(), "not_yet_migrated", "{error:?}");
        assert!(error.committed_response().is_none());
    }
    let doctor = crate::recovery::inspect(fixture.legacy.root.path()).unwrap();
    assert_eq!(
        doctor.as_json()["owner_qualification"]["state"],
        "unavailable"
    );
    assert_eq!(doctor.as_json()["authority"], json!(corrupt_cut));
    assert_eq!(fixture.authority_bytes(), before);
    let error = RecoverySessionV1::open(fixture.legacy.root.path())
        .unwrap()
        .execute(RecoveryMutationV1::CacheRebuild, &fixture.bytes(&rebuild))
        .unwrap_err();
    assert_ne!(error.code(), "not_yet_migrated");
    assert!(error.committed_response().is_none());
    let error = json!(error);
    assert_eq!(error["object"]["derived_effects"]["locator"], "rebuilt");
    assert_eq!(
        error["object"]["derived_effects"]["current_base"],
        "unchanged"
    );
    assert_eq!(error["object"]["domain_event_cut"], "unchanged");
    assert_eq!(error["object"]["domain_mutation_requested"], false);
    assert_eq!(
        current_storage_snapshot(fixture.legacy.root.path()),
        corrupt_storage
    );
    assert_eq!(
        store.acquire_current_v2(&profile).unwrap().cut(),
        &corrupt_cut
    );
    assert!(!original_path.exists());
}

#[test]
fn ng002_public_consumers_reopen_without_usable_cache_and_keep_complete_history() {
    use crate::planning::api::PlanningActionV1 as Action;
    use serde_json::json;
    for state in ["missing", "corrupt", "unavailable"] {
        let fixture = Ng002CurrentPublicFixture::new();
        let (save, _) = fixture.freeze();
        let root = fixture.packet_roots(2).remove(0);
        fixture.submit(&fixture.prepare_input(2, &root));
        fixture.submit(&fixture.prepare_input(2, &root));
        fixture.rebuild();
        let expected_packet = fixture.read(2);
        let next = fixture.prepare_input(2, &root);
        let expected_prepare = fixture.prepare(&next);
        let expected_history = fixture.history(u64::MAX, serde_json::Value::Null).unwrap();
        let index = fixture
            .legacy
            .root
            .path()
            .join(".keelume/.runtime/index.json");
        // This retired aggregate cache is not produced by current recovery.
        // Seed a disposable original so all three ignored-cache states are real.
        std::fs::write(&index, b"retired aggregate cache fixture").unwrap();
        std::fs::remove_file(&index).unwrap();
        match state {
            "missing" => {}
            "corrupt" => std::fs::write(&index, b"not a cache").unwrap(),
            "unavailable" => std::fs::create_dir(&index).unwrap(),
            _ => unreachable!(),
        }
        let before = fixture.authority_bytes();
        assert_eq!(fixture.status()["state"], "initialized", "{state}");
        assert_eq!(fixture.read(2), expected_packet, "complete packet: {state}");
        assert_eq!(
            fixture
                .run(Action::Readiness, &fixture.read_input(2))
                .unwrap(),
            expected_packet,
            "complete readiness: {state}"
        );
        assert_eq!(
            fixture.read(2)["candidate"]["artifact"]["model_json"]["revision"],
            2,
            "{state}"
        );
        assert_eq!(
            crate::project::validate(fixture.roots()).unwrap().as_json()["valid"],
            true,
            "{state}"
        );
        assert_eq!(
            crate::planning::api::query_operation_json(fixture.roots(), &fixture.bytes(&save))
                .unwrap()
                .as_json()["outcome"],
            "exact",
            "{state}"
        );
        assert_eq!(
            crate::planning::api::query_operation_json(
                fixture.roots(),
                &fixture.bytes(&fixture.legacy.init)
            )
            .unwrap()
            .as_json()["outcome"],
            "exact",
            "{state}"
        );
        let history = fixture.history(1, serde_json::Value::Null).unwrap();
        assert_eq!(history["items"][0]["route"], "plan_save_draft");
        assert!(!history["continuation"].is_null());
        let handoff = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"plan","packet_request":fixture.read_input(2)});
        let handoff = crate::context::ContextRequestV1::from_json_v1(
            crate::context::ContextActionV1::ReviewHandoff,
            &fixture.bytes(&handoff),
        )
        .unwrap();
        assert_eq!(
            expand_plan_bundle(
                &crate::context::execute(fixture.roots(), handoff)
                    .unwrap()
                    .as_json()["packet"]
            ),
            expected_packet
        );
        assert_eq!(
            fixture.run(Action::SubmissionPrepare, &next).unwrap(),
            expected_prepare
        );
        let mut page = history;
        let mut all_items = Vec::new();
        loop {
            all_items.extend(page["items"].as_array().unwrap().iter().cloned());
            if page["continuation"].is_null() {
                break;
            }
            page = fixture.history(1, page["continuation"].clone()).unwrap();
        }
        assert_eq!(
            json!(all_items),
            expected_history["items"],
            "complete history: {state}"
        );
        assert_eq!(
            fixture.authority_bytes(),
            before,
            "read/producer repaired {state} cache"
        );
    }
}

#[test]
fn ng002_unknown_owner_suffix_is_not_reinterpreted_as_empty_attempt_or_repairable_history() {
    use crate::recovery::mutation::{RecoveryMutationV1, RecoverySessionV1};
    use keelume_model::current::{
        BeforeRoots, CurrentEventPayload, OwnerDelta, profile::CurrentOwner,
    };
    use serde_json::json;
    use std::io::Write;
    let fixture = Ng002CurrentPublicFixture::new();
    let (save, _) = fixture.freeze();
    let read = fixture.read_input(2);
    let cut = fixture.cut();
    let mut lease = cut
        .store
        .acquire_current_writer_v2(cut.view.source.profile())
        .unwrap();
    let operation = fixture.operation();
    let address =
        keelume_model::event::OperationAddress::Public(keelume_model::event::OperationKey {
            generation_id: cut.store.generation_id().clone(),
            operation_epoch: keelume_model::OperationEpoch::new(
                save["operation_epoch"].as_u64().unwrap(),
            )
            .unwrap(),
            operation_id: operation.clone(),
        });
    // A physically valid current event with an unsupported semantic route.
    // It is not represented as a delivered owner workflow or domain PASS.
    let payload = CurrentEventPayload {
        payload_version: 3,
        profile: cut.view.source.profile().clone(),
        operation_address: address.clone(),
        route: keelume_model::ValidatedText::new("fixture.unsupported_owner").unwrap(),
        request_fingerprint: operation.clone(),
        before_roots: BeforeRoots::Initialized(cut.view.source.roots().to_vec()),
        after_roots: cut.view.source.roots().to_vec(),
        deltas: vec![OwnerDelta {
            owner: CurrentOwner::Bootstrap,
            delta_version: 3,
            payload: keelume_model::canonical::CanonicalPayload::new(b"{}".to_vec()).unwrap(),
        }],
        first_result: keelume_model::canonical::CanonicalPayload::new(b"{}".to_vec()).unwrap(),
    };
    let (unknown, is_new, locator) = cut
        .store
        .append_current_v2(
            &mut lease,
            &cut.view.source,
            keelume_store::ledger::EventDraft {
                protocol: keelume_model::NG_PROTOCOL.into(),
                generation_id: cut.store.generation_id().clone(),
                operation_id: operation.clone(),
                actor: keelume_model::DeclaredRef::new("unsupported-courier").unwrap(),
                action: keelume_model::ValidatedText::new("keelume.unsupported.owner.v1").unwrap(),
                subjects: Vec::new(),
                artifacts: Vec::new(),
                payload: payload.to_payload().unwrap(),
            },
            None,
        )
        .unwrap()
        .into_parts();
    assert!(is_new);
    locator.unwrap();
    drop(lease);
    let before = fixture.authority_bytes();
    assert!(crate::project::status(fixture.roots()).is_err());
    assert!(crate::project::validate(fixture.roots()).is_err());
    assert!(
        fixture
            .run(crate::planning::api::PlanningActionV1::Readiness, &read)
            .is_err()
    );
    assert!(
        crate::planning::api::query_operation_json(fixture.roots(), &fixture.bytes(&save)).is_err()
    );
    let doctor = crate::recovery::inspect(fixture.legacy.root.path()).unwrap();
    assert_eq!(
        doctor.as_json()["owner_qualification"]["state"],
        "unavailable"
    );
    assert_eq!(
        doctor.as_json()["authority"]["last_sequence"],
        unknown.event().sequence
    );
    assert!(crate::runtime::read_context_guarded(&fixture.roots()).is_err());
    assert_eq!(fixture.authority_bytes(), before);

    let ledger = current_active_segment_path(fixture.legacy.root.path());
    let complete_prefix = std::fs::read(&ledger).unwrap();
    let runtime_before = fixture
        .authority_bytes()
        .into_iter()
        .filter(|(path, _)| path.starts_with(".keelume/.runtime/codex"))
        .collect::<std::collections::BTreeMap<_, _>>();
    std::fs::OpenOptions::new()
        .append(true)
        .open(&ledger)
        .unwrap()
        .write_all(b"{\"true_partial_tail\":")
        .unwrap();
    let doctor = crate::recovery::inspect(fixture.legacy.root.path()).unwrap();
    assert_eq!(
        doctor.as_json()["owner_qualification"]["state"],
        "unavailable"
    );
    assert_eq!(doctor.as_json()["recoverable_action"], "recover tail-apply");
    let mut plan = RecoverySessionV1::open(fixture.legacy.root.path())
        .unwrap()
        .tail_plan()
        .unwrap()
        .as_json()
        .clone();
    plan["confirmation"] = json!(format!(
        "apply_tail_repair:{}",
        plan["plan_digest"].as_str().unwrap()
    ));
    let result = RecoverySessionV1::open(fixture.legacy.root.path())
        .unwrap()
        .execute(RecoveryMutationV1::TailApply, &fixture.bytes(&plan))
        .unwrap();
    assert_eq!(result.as_json()["outcome"], "applied");
    assert_eq!(std::fs::read(&ledger).unwrap(), complete_prefix);
    let physical = cut
        .store
        .acquire_current_v2(&crate::read_view::acquisition::current_profile())
        .unwrap();
    assert_eq!(physical.cut().last_sequence, unknown.event().sequence);
    assert_eq!(
        physical.cut().last_digest.as_ref(),
        Some(&unknown.event().event_digest)
    );
    let restored = cut
        .store
        .lookup_current_operation_v2(&physical, &address)
        .unwrap()
        .unwrap();
    assert_eq!(restored.event(), unknown.event());
    assert_eq!(restored.payload(), unknown.payload());
    assert!(crate::project::status(fixture.roots()).is_err());
    assert_eq!(
        crate::recovery::inspect(fixture.legacy.root.path())
            .unwrap()
            .as_json()["owner_qualification"]["state"],
        "unavailable",
        "physical suffix repair must not invent owner qualification"
    );
    assert_eq!(
        fixture
            .authority_bytes()
            .into_iter()
            .filter(|(path, _)| path.starts_with(".keelume/.runtime/codex"))
            .collect::<std::collections::BTreeMap<_, _>>(),
        runtime_before
    );
}

#[test]
fn ng002_public_under_writer_reresolves_exact_conflict_and_still_missing_before_effects() {
    use crate::planning::api::PlanningActionV1 as Action;
    use serde_json::json;
    for scenario in ["exact", "conflict", "still_missing"] {
        let fixture = Ng002CurrentPublicFixture::new();
        let request = fixture.candidate_request(
            &fixture.candidate(1, DeclarationState::Draft, "Original concurrent proposal"),
            "plan_save_draft",
        );
        let mut winner = request.clone();
        match scenario {
            "exact" => {}
            "conflict" => {
                winner["candidate"]["goal"] =
                    json!("Different complete request wins this operation")
            }
            "still_missing" => {
                winner["operation_id"] = json!(fixture.operation());
                winner["candidate"]["id"] = json!("Q");
            }
            _ => unreachable!(),
        }
        let typed = keelume_engine::planning::draft::PlanCandidateRequestV1::from_json(
            &fixture.bytes(&winner),
        )
        .unwrap();
        let original_cut = fixture.cut();
        crate::mutation::intervene_before_current_plan_writer_once(
            fixture.roots(),
            crate::mutation::CurrentPlanMutationRequestV2::Candidate(typed),
        );
        let result = fixture.run(Action::SavePlan, &request);
        let winner_runtime = crate::mutation::take_plan_intervention_runtime();
        let after = fixture.cut();
        assert_ne!(original_cut.view.source.cut(), after.view.source.cut());
        assert_eq!(
            original_cut.ensure_current().unwrap_err().code(),
            "read_source_changed"
        );
        after.ensure_current().unwrap();
        assert_eq!(
            after.view.source.cut().last_sequence,
            2,
            "{scenario}: duplicate/new loser event"
        );
        assert_eq!(
            after
                .view
                .initialized()
                .unwrap()
                .dependencies(after.store.project_artifact())
                .unwrap()
                .len(),
            2,
            "{scenario}: unexpected artifact membership"
        );
        assert!(after.view.unsettled().is_empty());
        let query =
            crate::planning::api::query_operation_json(fixture.roots(), &fixture.bytes(&winner))
                .unwrap();
        assert_eq!(query.as_json()["outcome"], "exact");
        if scenario == "exact" {
            assert_eq!(result.unwrap()["receipt"], query.as_json()["receipt"]);
        } else {
            let error = result.unwrap_err();
            assert_eq!(
                error.code(),
                if scenario == "conflict" {
                    "operation_conflict"
                } else {
                    "read_source_changed"
                },
                "{error:?}"
            );
            assert!(error.committed_response().is_none());
            let (barrier, bundle) = crate::runtime::runtime_paths(fixture.legacy.root.path());
            assert_eq!(
                (
                    std::fs::read(barrier).unwrap(),
                    std::fs::read(bundle).unwrap()
                ),
                winner_runtime,
                "loser changed runtime before resolution"
            );
        }
    }
}

#[test]
fn ng002_public_init_freeze_prepare_record_correct_revise_and_durable_readiness() {
    use crate::planning::api::PlanningActionV1 as Action;
    use serde_json::json;
    let fixture = Ng002CurrentPublicFixture::new();
    let (save, _freeze) = fixture.freeze();
    let initial = fixture.read(2);
    assert_eq!(
        initial["candidate"]["artifact"]["model_json"]["revision"],
        2
    );
    assert_eq!(
        initial["candidate"]["artifact"]["model_json"]["state"],
        "frozen"
    );
    assert_eq!(
        initial["candidate"]["artifact"]["markdown_body"],
        "# Complete candidate\n"
    );
    assert_eq!(initial["readiness"]["ready"], false);
    {
        let cut = fixture.cut();
        let plan_id = keelume_model::PlanId::new("P").unwrap();
        let owners = cut.view.initialized().unwrap();
        assert!(owners.planning.latest_approved(&plan_id).is_none());
        assert!(owners.planning.selection().is_none());
        let queried = crate::query::current_owner_json(
            fixture.roots(),
            "plan",
            &fixture.bytes(&json!({
                "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
                "generation_id":cut.store.generation_id(),"project_id":"PROJECT","plan_id":plan_id
            })),
        )
        .unwrap();
        assert_eq!(
            queried.as_json()["read_prefix"],
            json!(cut.view.source.cut())
        );
        assert_eq!(
            queried.as_json()["facts"]["head"],
            json!(owners.planning.head_reference(&plan_id).unwrap())
        );
        assert_eq!(
            (
                queried.as_json()["facts"].get("latest_approval"),
                queried.as_json()["facts"].get("selection")
            ),
            (
                Some(&serde_json::Value::Null),
                Some(&serde_json::Value::Null)
            )
        );
    }
    let finding_packet = fixture.record_all_with_goal_finding();
    let current = fixture.read(2);
    assert!(
        current["readiness"]["missing_packets"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        current["readiness"]["open_findings"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(current["readiness"]["ready"], false);
    let correction = fixture.prepare_input(2, &finding_packet);
    assert_eq!(correction["request"]["route"], "plan_review_correct");
    let (template, committed) = fixture.submit(&correction);
    assert_eq!(
        fixture.read(2)["readiness"]["ready"],
        false,
        "PASS must not erase an open minor finding"
    );
    let mut courier_retry = template.clone();
    courier_retry["courier_reference"] = json!("second-courier");
    let bytes_before = fixture.authority_bytes();
    let queried =
        crate::planning::api::query_operation_json(fixture.roots(), &fixture.bytes(&courier_retry))
            .unwrap();
    assert_eq!(queried.as_json()["outcome"], "exact");
    assert_eq!(queried.as_json()["receipt"], committed["receipt"]);
    assert_eq!(queried.as_json()["audit_event"]["actor"], "first-courier");
    assert_eq!(
        fixture.authority_bytes(),
        bytes_before,
        "query may not acquire a writer or repair runtime/cache"
    );
    let exact = fixture.run(Action::ReviewCorrect, &courier_retry).unwrap();
    assert_eq!(exact["receipt"], committed["receipt"]);
    let candidate = fixture.candidate(
        3,
        DeclarationState::Frozen,
        "Ship the clarified complete behavior",
    );
    let revise = fixture.candidate_request(&candidate, "plan_revise");
    fixture.run(Action::Revise, &revise).unwrap();
    let revised = fixture.read(3);
    assert!(
        !revised["coverage"]["carried"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(!revised["packets"].as_array().unwrap().is_empty());
    assert_eq!(revised["readiness"]["ready"], false);
    for root in fixture.packet_roots(3) {
        let mut input = fixture.prepare_input(3, &root);
        for disposition in input["request"]["predecessor_dispositions"]
            .as_array_mut()
            .unwrap()
        {
            disposition["decision"] = json!("not_applicable");
            disposition["applicability_reason"] =
                json!("The revised explicit boundary removes the original ambiguity");
        }
        fixture.submit(&input);
    }
    let ready = fixture
        .run(Action::Readiness, &fixture.read_input(3))
        .unwrap();
    assert_eq!(ready["readiness"]["ready"], true);
    assert_eq!(ready["write_authorized"], false);
    assert_eq!(
        fixture
            .run(Action::ReviewPacket, &fixture.read_input(2))
            .unwrap_err()
            .code(),
        "not_latest_frozen",
        "current packet acquisition is not historical owner reconstruction"
    );
    let history = fixture.history(u64::MAX, serde_json::Value::Null).unwrap();
    assert!(history["items"].as_array().unwrap().iter().any(|row| {
        row["route"] == "plan_freeze"
            && row["conclusion"]["candidate_ref"]["revision"] == 2
            && row["artifacts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|artifact| artifact["path"] == ".keelume/plans/P/revisions/2.md")
    }));
    let original_review = history["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["event"]["operation_id"] == template["operation_id"])
        .unwrap();
    assert_eq!(plan_history_receipt(original_review), committed["receipt"]);
    assert_eq!(
        fixture.run(Action::SavePlan, &save).unwrap()["receipt"]["candidate_ref"]["revision"],
        1,
        "Exact precedes today's eligibility"
    );
    assert_eq!(
        crate::project::validate(fixture.roots()).unwrap().as_json()["valid"],
        true
    );
    let before = fixture.authority_bytes();
    let init = crate::planning::api::query_operation_json(
        fixture.roots(),
        &fixture.bytes(&fixture.legacy.init),
    )
    .unwrap();
    assert_eq!(init.as_json()["outcome"], "exact");
    assert_eq!(init.as_json()["source_observation"], "settled");
    assert_eq!(fixture.authority_bytes(), before);
    let init_retry = crate::project_bootstrap::initialize(
        fixture.roots(),
        crate::project_bootstrap::BootstrapRequest::from_json(&fixture.bytes(&fixture.legacy.init))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(init_retry.as_json(), &init.as_json()["receipt"]);
    let preferences = fixture
        .roots()
        .canonical_root
        .join(".keelume/materials/preferences.toml");
    std::fs::create_dir_all(preferences.parent().unwrap()).unwrap();
    std::fs::write(
        &preferences,
        br#"schema_version = 3
[roles.PlanReviewer]
model = "role-plan"
[[roles.PlanReviewer.reviewers]]
name = "coverage"
responsibility = "Check the fixed Plan obligations"
model = "entry-plan"
"#,
    )
    .unwrap();
    let handoff = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"plan","packet_request":fixture.read_input(3)});
    let handoff = crate::context::ContextRequestV1::from_json_v1(
        crate::context::ContextActionV1::ReviewHandoff,
        &fixture.bytes(&handoff),
    )
    .unwrap();
    let handoff = crate::context::execute(fixture.roots(), handoff).unwrap();
    assert_eq!(handoff.as_json()["kind"], "plan_review_handoff");
    assert_eq!(handoff.as_json()["write_authorized"], false);
    assert_eq!(expand_plan_bundle(&handoff.as_json()["packet"]), ready);
    assert!(handoff.as_json().get("reviewer_preferences").is_none());
}

#[test]
fn ng002_public_saved_baseline_real_staged_live_append_and_checkpoint_restore() {
    use crate::planning::api::PlanningActionV1 as Action;
    use keelume_engine::attempt::workspace::AttemptCanonicalContentV2 as Content;
    use keelume_engine::planning::draft::PlanningCurrentV2;

    use keelume_model::CanonicalSegmentedContentV1 as C;
    use keelume_model::current::BeforeRoots;
    use keelume_model::current::profile::CurrentOwner::*;
    use serde_json::json;
    use std::fs;
    use std::io::Write;

    let fixture = Ng002CurrentPublicFixture::new();
    let repository = fixture.legacy.root.path();
    let generation = fixture.cut().store.generation_id().clone();
    let check_baseline = |expected: bool, label: &str| {
        let before = fixture.authority_bytes();
        let index = fs::read(repository.join(".git/index")).unwrap();
        let head = support::head(repository);
        let result = crate::attempt::acquire_saved_generation_baseline(
            fixture.roots(),
            &generation,
            head.clone(),
        );
        assert_eq!(result.is_ok(), expected, "{label}: {result:?}");
        assert_eq!(
            fixture.authority_bytes(),
            before,
            "{label}: canonical write"
        );
        assert_eq!(
            fs::read(repository.join(".git/index")).unwrap(),
            index,
            "{label}: index write"
        );
        assert_eq!(support::head(repository), head, "{label}: HEAD changed");
        result
    };

    // P's Frozen revision retains its direct Draft predecessor. Publish a
    // separate three-Draft chain so H1 genuinely leaves the required set
    // before either populated base is materialized. Do not trim owner state
    // or use a synthetic operation to manufacture historical membership.
    let old_original =
        keelume_model::RepoRelativePath::new(".keelume/plans/H/revisions/1.md").unwrap();
    for revision in 1..=3 {
        let mut candidate = fixture.candidate(
            revision,
            DeclarationState::Draft,
            "Historical publication outside retained dependencies",
        );
        candidate.id = keelume_model::PlanId::new("H").unwrap();
        let mut request = fixture.candidate_request(&candidate, "plan_save_draft");
        if revision > 1 {
            request["previous"] = json!({"plan_id":"H","revision":revision - 1});
        }
        fixture.run(Action::SavePlan, &request).unwrap();
    }
    {
        let cut = fixture.cut();
        assert!(
            cut.view
                .initialized()
                .unwrap()
                .planning
                .dependencies()
                .iter()
                .all(|reference| reference.path != old_original.as_str()),
            "historical-publication fixture must drop H1 before the rollover work"
        );
    }
    fixture.freeze();
    let root = fixture.packet_roots(2).remove(0);
    check_baseline(true, "saved genesis with real live Planning suffix").unwrap();
    let ledger_status = || {
        support::git_text(
            fixture.legacy.root.path(),
            &["status", "--porcelain=v1", "--", ".keelume/segments-v1"],
        )
    };
    assert!(
        ledger_status()
            .lines()
            .any(|line| line.starts_with(" M") || line.starts_with("??")),
        "real live Plan appends must remain readable above saved genesis"
    );
    support::git(fixture.legacy.root.path(), &["add", ".keelume"]);
    assert!(
        ledger_status()
            .lines()
            .any(|line| line.starts_with("M ") || line.starts_with("A ")),
        "the index must contain the real uncommitted Plan prefix"
    );
    let staged_segment = current_active_segment_path(repository);
    let staged_segment_relative = staged_segment
        .strip_prefix(repository)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let staged_plan_prefix = fs::read(&staged_segment).unwrap();
    let (original, committed) = fixture.submit_checkpoint_review(2, &root);
    assert!(
        ledger_status()
            .lines()
            .any(|line| line.starts_with("MM") || line.starts_with("AM") || line.starts_with("??")),
        "Review must append above the staged Plan prefix without committing it"
    );
    check_baseline(true, "staged Plan prefix with real live Review suffix").unwrap();
    let before_rollover = fixture.cut();
    assert!(before_rollover.view.source.rollover_due());
    let base_cut = before_rollover.view.source.cut().clone();
    let profile_before = before_rollover.view.source.profile().clone();
    let roots_before = before_rollover.view.source.roots().to_vec();
    let states_before = before_rollover
        .view
        .initialized()
        .unwrap()
        .owner_states()
        .unwrap();
    // Independent literal oracle: rollover preserves the complete generation
    // and every owner's current state version.
    assert_eq!(
        profile_before,
        keelume_model::current::profile::CurrentProfile {
            state_format: 3,
            enabled_owners: vec![
                Bootstrap,
                Planning,
                Review,
                WorkPackage,
                Attempt,
                Finding,
                Evidence,
                Release
            ],
        }
    );
    assert_eq!(
        states_before
            .iter()
            .map(|state| (state.owner, state.state_version))
            .collect::<Vec<_>>(),
        [
            (Bootstrap, 3),
            (Planning, 6),
            (Review, 3),
            (WorkPackage, 8),
            (Attempt, 4),
            (Finding, 4),
            (Evidence, 1),
            (Release, 2),
        ]
    );
    let dependency = before_rollover
        .view
        .initialized()
        .unwrap()
        .planning
        .latest(&keelume_model::PlanId::new("P").unwrap())
        .unwrap()
        .artifact()
        .reference
        .clone();
    drop(before_rollover);
    assert_eq!(
        crate::planning::api::query_operation_json(fixture.roots(), &fixture.bytes(&original),)
            .unwrap()
            .as_json()["receipt"],
        committed["receipt"]
    );

    // This existing ordinary correction now crosses the actual automatic
    // rollover boundary. No explicit checkpoint or repair clears the due tail.
    let (correction, corrected) = fixture.submit(&fixture.prepare_input(2, &root));
    let base_sequence = base_cut.last_sequence;
    let reopened = fixture.cut();
    assert_eq!(
        reopened.view.source.base_event().unwrap().sequence,
        base_sequence
    );
    assert_eq!(reopened.view.source.profile(), &profile_before);
    assert!(!reopened.view.source.used_previous_base());
    assert!(!reopened.view.source.rollover_due());
    assert_eq!(
        reopened.view.source.owner_states(),
        states_before.as_slice(),
        "automatic materialization must preserve the exact same-cut owner payloads"
    );
    drop(states_before);
    assert_eq!(
        json!(keelume_model::event::EventReceipt::from(
            reopened.view.source.base_event().unwrap()
        )),
        committed["receipt"]["event"]
    );
    assert_eq!(reopened.view.source.tail().len(), 1);
    assert_eq!(reopened.view.source.cut().last_sequence, base_sequence + 1);
    check_baseline(
        true,
        "live populated checkpoint above saved and staged prefixes",
    )
    .unwrap();
    assert_eq!(
        crate::planning::api::query_operation_json(fixture.roots(), &fixture.bytes(&original),)
            .unwrap()
            .as_json()["receipt"],
        committed["receipt"],
        "restoring the current base must preserve the actual first-result receipt"
    );
    let pointer = fixture
        .legacy
        .root
        .path()
        .join(".keelume/current-v3/pointer.json");
    let pointer_before = std::fs::read(&pointer).unwrap();
    assert_eq!(
        fixture.run(Action::ReviewCorrect, &correction).unwrap()["receipt"],
        corrected["receipt"],
        "Exact retry must return the first receipt without another append"
    );
    assert_eq!(
        std::fs::read(&pointer).unwrap(),
        pointer_before,
        "Exact retry must not publish another base"
    );
    let cold = fixture.cut();
    assert_eq!(
        cold.view.source.base_event().unwrap().sequence,
        base_sequence
    );
    assert_eq!(cold.view.source.tail().len(), 1);
    assert_eq!(cold.view.source.cut().last_sequence, base_sequence + 1);
    let (event, payload) = cold.view.source.checked_tail().next().unwrap();
    assert_eq!(json!(event.operation_id), correction["operation_id"]);
    assert_eq!(event.previous_digest, base_cut.last_digest);
    assert_eq!(
        json!(keelume_model::event::EventReceipt::from(event)),
        corrected["receipt"]["event"]
    );
    assert!(event.artifacts.is_empty());
    assert_eq!(
        payload.before_roots,
        BeforeRoots::Initialized(roots_before.clone())
    );
    assert_eq!(payload.after_roots.as_slice(), cold.view.source.roots());
    let owners = cold.view.initialized().unwrap();
    assert_eq!(owners.roots().as_slice(), cold.view.source.roots());
    assert_eq!(
        owners
            .planning
            .latest(&keelume_model::PlanId::new("P").unwrap())
            .unwrap()
            .artifact()
            .reference,
        dependency,
        "the Review operation still requires its exact Frozen Plan original"
    );
    cold.ensure_current().unwrap();
    let workspace = crate::planning::service::declared_binding_digest(&cold.authority).unwrap();
    let origin = owners
        .planning
        .review_origin(
            &PlanRef {
                plan_id: keelume_model::PlanId::new("P").unwrap(),
                revision: Revision::new(2).unwrap(),
            },
            &workspace,
        )
        .unwrap();
    let packet_root = keelume_model::Sha256Digest::new(root.as_str().unwrap()).unwrap();
    let facts = owners.review.packet_facts(&origin, &packet_root).unwrap();
    let read = fixture.read(2);
    let public_facts = read["packets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|facts| facts["packet"]["packet_root"] == root)
        .unwrap();
    assert_eq!(&json!(facts), public_facts);
    assert_eq!(
        json!(owners.review.readiness(&origin).unwrap()),
        read["readiness"]
    );
    assert_eq!(
        json!(facts.current_result().unwrap().receipt().unwrap()),
        corrected["receipt"]["event"],
        "the compact restored result must retain the actual committed event receipt"
    );
    for (request, receipt) in [
        (&original, &committed["receipt"]),
        (&correction, &corrected["receipt"]),
    ] {
        assert_eq!(
            &crate::planning::api::query_operation_json(fixture.roots(), &fixture.bytes(request),)
                .unwrap()
                .as_json()["receipt"],
            receipt
        );
    }

    // The second real due window exercises refusal after automatic
    // materialization and fresh dependency inspection, before revocation or
    // append. The valid materialized base remains the new current base.
    let other_root = fixture
        .packet_roots(2)
        .into_iter()
        .find(|candidate| candidate != &root)
        .expect("the real candidate has another required Review packet");
    let (later_original, _) = fixture.submit_checkpoint_review(2, &other_root);
    let rejected_input = fixture.prepare_input(2, &other_root);
    let rejected_original = fixture.prepare(&rejected_input)["request_template"].clone();
    assert_eq!(rejected_original["route"], "plan_review_correct");
    let before_drift = fixture.cut();
    assert!(before_drift.view.source.rollover_due());
    let second_cut = before_drift.view.source.cut().clone();
    let second_roots = before_drift.view.source.roots().to_vec();
    let second_states = before_drift
        .view
        .initialized()
        .unwrap()
        .owner_states()
        .unwrap();
    drop(before_drift);
    let ledger_before_drift = current_event_bytes(repository);
    let (barrier, bundle) = crate::runtime::runtime_paths(repository);
    let runtime_before_drift = (fs::read(&barrier).unwrap(), fs::read(&bundle).unwrap());
    let dependency_path = repository.join(&dependency.path);
    let dependency_original = fs::read(&dependency_path).unwrap();
    let changed_bytes = b"changed after rollover dependency inspection\n";
    crate::mutation::replace_dependency_after_current_rollover_once(
        dependency_path.clone(),
        dependency.clone(),
        changed_bytes.to_vec(),
    );
    let refusal = fixture.run(Action::ReviewCorrect, &rejected_original);
    let observed_dependency = fs::read(&dependency_path).unwrap();
    // Restore fixture bytes before inspecting any result, including failures.
    fs::write(&dependency_path, &dependency_original).unwrap();
    let error = refusal.unwrap_err();
    assert_eq!(observed_dependency, changed_bytes);
    assert_eq!(error.code(), "read_source_changed", "{error:?}");
    assert!(error.committed_response().is_none());
    assert_eq!(
        current_event_bytes(repository),
        ledger_before_drift,
        "fresh dependency refusal must not append an event"
    );
    assert_eq!(
        (fs::read(&barrier).unwrap(), fs::read(&bundle).unwrap()),
        runtime_before_drift,
        "fresh dependency refusal must precede runtime revocation"
    );
    let second_sequence = second_cut.last_sequence;
    assert!(second_sequence > base_sequence);
    let populated = fixture.cut();
    assert_eq!(populated.view.source.cut(), &second_cut);
    assert_eq!(populated.view.source.roots(), second_roots.as_slice());
    assert_eq!(
        populated.view.source.base_event().unwrap().sequence,
        second_sequence
    );
    assert!(!populated.view.source.used_previous_base());
    assert!(!populated.view.source.rollover_due());
    assert!(populated.view.source.tail().is_empty());
    assert_eq!(
        populated.view.source.owner_states(),
        second_states.as_slice(),
        "the refused mutation may materialize, but must not change domain state"
    );
    drop(second_states);
    populated.ensure_current().unwrap();
    assert_eq!(
        crate::planning::api::query_operation_json(
            fixture.roots(),
            &fixture.bytes(&rejected_original),
        )
        .unwrap()
        .as_json()["outcome"],
        "missing"
    );
    let current_states = populated.view.source.owner_states();
    let previous_states = reopened.view.source.owner_states();
    let current_plans = PlanningCurrentV2::required_artifacts(&current_states[1]).unwrap();
    let previous_plans = PlanningCurrentV2::required_artifacts(&previous_states[1]).unwrap();
    assert!(!current_plans.is_empty());
    assert!(!previous_plans.is_empty());
    // This real publication is older than both populated bases and absent
    // from their required originals and the now-empty tail. Git projection
    // must resolve its original operation, not rely on tail/base retention.
    assert!(
        current_plans
            .iter()
            .chain(&previous_plans)
            .all(|reference| reference.path != old_original.as_str())
    );
    let universe = populated
        .authority
        .scan_path_universe(keelume_git::RevalidationMode::PinnedHead)
        .unwrap();
    let facts = crate::attempt::git_probe::observe_current_canonical_content(
        &populated.store,
        &populated.view.source,
        populated.view.initialized().unwrap(),
        &populated.authority,
        &universe,
        &support::head(repository),
        std::slice::from_ref(&old_original),
    )
    .unwrap();
    assert_eq!(
        keelume_engine::attempt::workspace::classify_canonical_path(
            &facts.source,
            populated.authority.binding(),
            &old_original,
            facts.paths.get(&old_original),
        ),
        keelume_engine::attempt::workspace::AttemptCanonicalDispositionV1::ImmutableArtifact
    );
    let retained_operations = |state: &keelume_model::current::OwnerState| {
        state.payload.as_value()["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|candidate| candidate["results"].as_array().unwrap())
            .map(|result| {
                keelume_model::Sha256Digest::new(
                    result["metadata"]["coordinate"]["operation_id"]
                        .as_str()
                        .unwrap(),
                )
                .unwrap()
            })
            .collect::<Vec<_>>()
    };
    let current_operations = retained_operations(&current_states[2]);
    let previous_operations = retained_operations(&previous_states[2]);
    let operation = |request: &serde_json::Value| {
        keelume_model::Sha256Digest::new(request["operation_id"].as_str().unwrap()).unwrap()
    };
    assert!(previous_operations.contains(&operation(&original)));
    assert!(current_operations.contains(&operation(&correction)));
    assert!(current_operations.contains(&operation(&later_original)));
    assert!(!current_operations.contains(&operation(&original)));

    let pointer_path = repository.join(".keelume/current-v3/pointer.json");
    let pointer_bytes = fs::read(&pointer_path).unwrap();
    let pointer: serde_json::Value = serde_json::from_slice(&pointer_bytes).unwrap();
    assert_eq!(
        pointer["body"]["previous"]["anchor"]["sequence"],
        base_sequence
    );
    assert_eq!(
        pointer["body"]["current"]["anchor"]["sequence"],
        second_sequence
    );
    let current_base = pointer["body"]["current"]["path"]
        .as_str()
        .unwrap()
        .to_owned();
    let previous_base = pointer["body"]["previous"]["path"]
        .as_str()
        .unwrap()
        .to_owned();
    let plan_path = current_plans
        .iter()
        .find(|reference| previous_plans.contains(reference))
        .expect("both populated bases retain a real Planning dependency")
        .path
        .clone();
    let C::CurrentPointer {
        current,
        previous: Some(previous),
        ..
    } = populated
        .store
        .inspect_current_git_pointer_v2(&populated.view.source, &pointer_bytes)
        .unwrap()
    else {
        panic!("the genuine rollover retains its previous base")
    };
    let current_file = populated
        .store
        .read_current_git_file_v2(&populated.view.source, &current.path)
        .unwrap();
    let previous_file = populated
        .store
        .read_current_git_file_v2(&populated.view.source, &previous.path)
        .unwrap();
    let closures = populated
        .store
        .inspect_current_git_base_closures_v3(
            &populated.view.source,
            &[
                (&current, current_file.bytes()),
                (&previous, previous_file.bytes()),
            ],
        )
        .unwrap();
    let required_chunks =
        [(&closures[0], &closures[1]), (&closures[1], &closures[0])].map(|(selected, other)| {
            selected
                .chunks()
                .iter()
                .find(|chunk| {
                    !other
                        .chunks()
                        .iter()
                        .any(|other| other.path() == chunk.path())
                })
                .expect("each populated base has a distinct retained content chunk")
                .path()
                .as_str()
                .to_owned()
        });
    drop(populated);

    support::git(repository, &["add", ".keelume"]);
    check_baseline(true, "complete staged populated current and previous bases").unwrap();
    support::git(
        repository,
        &[
            "commit",
            "-q",
            "-m",
            "Save populated current and previous bases",
        ],
    );
    let saved_head = support::head(repository);
    let saved = check_baseline(true, "three-owner populated baseline saved in HEAD").unwrap();
    assert_eq!(saved.source.sequence(), second_sequence);
    assert_eq!(saved.base_commit, saved_head);
    assert_eq!(saved.head_commit, saved_head);
    for relative in [&current_base, &previous_base, &plan_path]
        .into_iter()
        .chain(required_chunks.iter())
    {
        let path = keelume_model::RepoRelativePath::new(relative).unwrap();
        let stages = &saved.paths[&path];
        for stage in [&stages.base, &stages.head, &stages.index, &stages.live] {
            let stage = stage
                .as_ref()
                .expect("necessary original exists at every saved stage");
            assert_eq!(stage.mode, 0o100644);
            assert!(matches!(
                stage.content,
                Some(Content::Segmented(C::CurrentBase { .. }))
                    | Some(Content::Segmented(C::ImmutableArtifact { .. }))
            ));
        }
    }

    // Public baseline pins base == actual HEAD. A missing saved dependency
    // therefore exercises both saved-stage rows, rather than inventing a
    // separate synthetic base/head combination.
    support::git(repository, &["rm", "--cached", "--", &plan_path]);
    support::git(
        repository,
        &["commit", "-q", "-m", "Omit a required saved Plan original"],
    );
    let _ = check_baseline(
        false,
        "saved HEAD lacks the Plan original named by its bases",
    );
    support::git(repository, &["add", "-f", "--", &plan_path]);
    support::git(
        repository,
        &[
            "commit",
            "-q",
            "-m",
            "Restore the required saved Plan original",
        ],
    );

    let stage_bytes = |relative: &str, bytes: &[u8]| {
        let mut original = tempfile::NamedTempFile::new().unwrap();
        original.write_all(bytes).unwrap();
        let object = support::git_text(
            repository,
            &["hash-object", "-w", original.path().to_str().unwrap()],
        );
        support::git(
            repository,
            &[
                "update-index",
                "--cacheinfo",
                &format!("100644,{object},{relative}"),
            ],
        );
    };
    let document = |body: &serde_json::Value| {
        let body_bytes = keelume_model::canonicalize_json_value_v1(body).unwrap();
        keelume_model::canonicalize_json_value_v1(&json!({
            "body":body, "digest":support::digest_bytes(&body_bytes),
        }))
        .unwrap()
    };

    // Both selected and previous closures are required at each actual Git
    // stage. These chunks came from sealed acquisition, not a filename guess;
    // all live originals remain valid during the index/HEAD negatives.
    for relative in &required_chunks {
        let path = repository.join(relative);
        let original = fs::read(&path).unwrap();
        assert!(!original.is_empty());
        support::git(repository, &["rm", "--cached", "--", relative]);
        let _ = check_baseline(
            false,
            "index omits a required content chunk while live is valid",
        );
        support::git(
            repository,
            &["commit", "-q", "-m", "Omit required saved content chunk"],
        );
        let _ = check_baseline(false, "saved base and HEAD omit a required content chunk");
        support::git(repository, &["add", "-f", "--", relative]);
        support::git(
            repository,
            &["commit", "-q", "-m", "Restore required saved content chunk"],
        );
        let mut wrong = original.clone();
        wrong[0] ^= 1;
        stage_bytes(relative, &wrong);
        let _ = check_baseline(false, "same-length index chunk has the wrong raw digest");
        stage_bytes(relative, &original[..original.len() - 1]);
        let _ = check_baseline(false, "index chunk has the wrong byte length");
        support::git(repository, &["add", "-f", "--", relative]);
        fs::remove_file(&path).unwrap();
        let _ = check_baseline(false, "live required content chunk is missing");
        fs::write(&path, &wrong).unwrap();
        let _ = check_baseline(false, "live required content chunk is corrupt");
        fs::write(&path, &original).unwrap();
    }

    stage_bytes(
        &previous_base,
        b"not the necessary previous-base original\n",
    );
    let _ = check_baseline(
        false,
        "index previous-base bytes differ from the exact original",
    );
    support::git(repository, &["add", "-f", "--", &previous_base]);

    stage_bytes(&staged_segment_relative, &staged_plan_prefix);
    let _ = check_baseline(
        false,
        "index segment prefix ends before its sealed or populated base coordinates",
    );
    support::git(repository, &["add", "-f", "--", ".keelume/segments-v1"]);

    let ledger_bytes = current_event_bytes(repository);
    let genesis_segment = ".keelume/segments-v1/00000000000000000000.jsonl";
    let mut foreign_prefix = fs::read(repository.join(genesis_segment)).unwrap();
    let marker = b"project_init";
    let position = foreign_prefix
        .windows(marker.len())
        .position(|bytes| bytes == marker)
        .unwrap();
    foreign_prefix[position] = b'X';
    stage_bytes(genesis_segment, &foreign_prefix);
    let _ = check_baseline(
        false,
        "same-length index bytes are not the live canonical chain",
    );
    support::git(repository, &["add", "-f", "--", ".keelume/segments-v1"]);

    let mut mixed_pointer = pointer["body"].clone();
    mixed_pointer["profile"]["enabled_owners"] = json!(["bootstrap", "planning"]);
    stage_bytes(
        ".keelume/current-v3/pointer.json",
        &document(&mixed_pointer),
    );
    let _ = check_baseline(
        false,
        "checksummed index pointer has an incompatible owner profile",
    );
    support::git(
        repository,
        &["add", "-f", "--", ".keelume/current-v3/pointer.json"],
    );

    // Missing/corrupt current may permit ordinary previous-base recovery, but
    // an unrepaired named pointer cannot certify a complete saved baseline.
    // Missing/corrupt previous is equally necessary even with a valid current.
    for relative in [&current_base, &previous_base] {
        let path = repository.join(relative);
        let original = fs::read(&path).unwrap();
        fs::remove_file(&path).unwrap();
        let _ = check_baseline(false, &format!("missing live necessary base: {relative}"));
        fs::write(&path, &original).unwrap();
        fs::write(&path, b"wrong necessary base original\n").unwrap();
        let _ = check_baseline(false, &format!("wrong live necessary base: {relative}"));
        fs::write(&path, &original).unwrap();
    }
    let plan = repository.join(&plan_path);
    let plan_original = fs::read(&plan).unwrap();
    fs::write(&plan, b"wrong live Plan original\n").unwrap();
    let _ = check_baseline(
        false,
        "live Planning dependency differs from its ArtifactRef",
    );
    fs::write(&plan, &plan_original).unwrap();

    // Preserve valid physical checksums and the real previous anchor. One
    // negative breaks retained identity/receipt agreement. The other transplants
    // a complete, already-qualified later result so only its old base cut fails.
    let previous_bytes = fs::read(repository.join(&previous_base)).unwrap();
    let previous_document: serde_json::Value = serde_json::from_slice(&previous_bytes).unwrap();
    let later_operation = json!(operation(&later_original));
    let later_result = closures[0].owners()[2].payload.as_value()["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|candidate| candidate["results"].as_array().unwrap())
        .find(|result| result["metadata"]["coordinate"]["operation_id"] == later_operation)
        .expect("the current saved base retains the genuine later result")
        .clone();
    assert_eq!(
        later_result["metadata"]["coordinate"]["operation_id"],
        later_result["receipt"]["operation_id"]
    );
    assert_eq!(
        later_result["metadata"]["coordinate"]["sequence"],
        later_result["receipt"]["sequence"]
    );
    assert!(later_result["receipt"]["sequence"].as_u64().unwrap() > base_sequence);
    for future in [false, true] {
        let mut owner = json!(&closures[1].owners()[2]);
        let result = &mut owner["payload"]["candidates"][0]["results"][0];
        if future {
            *result = later_result.clone();
        } else {
            result["metadata"]["coordinate"]["operation_id"] = json!(fixture.operation());
            assert_ne!(
                result["metadata"]["coordinate"]["operation_id"],
                result["receipt"]["operation_id"]
            );
        }
        let owner_bytes = keelume_model::canonicalize_json_value_v1(&owner).unwrap();
        let owner_ref = keelume_model::canonical::ContentRefV1::new(
            support::digest_bytes(&owner_bytes),
            owner_bytes.len() as u64,
        )
        .unwrap();
        // Produce real, whole-content-verified chunks before corrupting the
        // descriptor's semantic owner binding. No invalid ContentRef shortcut.
        let cut = fixture.cut();
        let lease = cut
            .store
            .acquire_current_writer_v2(cut.view.source.profile())
            .unwrap();
        cut.store
            .publish_content_v1(&lease, &owner_ref, &mut owner_bytes.as_slice())
            .unwrap();
        drop(lease);
        drop(cut);
        let mut body = previous_document["body"].clone();
        body["owners"][2] = json!(owner_ref);
        let bytes = document(&body);
        let digest = support::digest_bytes(&bytes);
        let relative = format!(
            ".keelume/current-v3/base-{base_sequence}-{}.json",
            &digest.as_str()[7..]
        );
        let path = repository.join(&relative);
        assert!(!path.exists());
        fs::write(&path, &bytes).unwrap();
        let mut changed_pointer = pointer["body"].clone();
        changed_pointer["previous"]["path"] = json!(relative);
        changed_pointer["previous"]["digest"] = json!(digest);
        fs::write(&pointer_path, document(&changed_pointer)).unwrap();
        let error = check_baseline(
            false,
            if future {
                "previous base cannot borrow a real later Review source event"
            } else {
                "retained Review identity must agree with its original receipt"
            },
        )
        .unwrap_err();
        assert_eq!(
            error.detail(),
            "retained Review receipt differs from its result identity or base cut",
            "{error:?}"
        );
        fs::write(&pointer_path, &pointer_bytes).unwrap();
        fs::remove_file(path).unwrap();
    }
    let restored = check_baseline(true, "all exact saved originals restored").unwrap();
    assert_eq!(restored.source.sequence(), second_sequence);
    assert_eq!(current_event_bytes(repository), ledger_bytes);
}

#[test]
fn ng002_public_missing_current_locator_requires_explicit_physical_rebuild() {
    use crate::planning::api::PlanningActionV1 as Action;
    use crate::recovery::mutation::{RecoveryMutationV1, RecoverySessionV1};
    use serde_json::json;
    let fixture = Ng002CurrentPublicFixture::new();
    fixture.freeze();
    let root = fixture.packet_roots(2).remove(0);
    let (original, committed) = fixture.submit_checkpoint_review(2, &root);
    fixture.checkpoint();
    let expected_packet = fixture.read(2);
    let next = fixture.prepare_input(2, &root);
    let cut = fixture.cut();
    let rebuild = json!({
        "protocol":keelume_model::NG_PROTOCOL,
        "generation_id":cut.store.generation_id(),
        "expected_last_sequence":cut.view.source.cut().last_sequence,
        "expected_last_digest":cut.view.source.cut().last_digest,
        "confirmation":"rebuild_cache",
    });
    let locator = fixture
        .legacy
        .root
        .path()
        .join(".keelume/.runtime/operations-v3/manifest.json");
    assert!(locator.is_file());
    std::fs::remove_file(&locator).unwrap();
    let before = fixture.authority_bytes();
    assert!(crate::project::status(fixture.roots()).is_err());
    assert!(fixture.run(Action::SubmissionPrepare, &next).is_err());
    assert!(
        crate::planning::api::query_operation_json(fixture.roots(), &fixture.bytes(&original),)
            .is_err()
    );
    assert_eq!(fixture.authority_bytes(), before);
    assert!(!locator.exists());
    let repaired = RecoverySessionV1::open(fixture.legacy.root.path())
        .unwrap()
        .execute(RecoveryMutationV1::CacheRebuild, &fixture.bytes(&rebuild))
        .unwrap();
    assert_eq!(repaired.as_json()["locator"], "rebuilt");
    assert_eq!(repaired.as_json()["domain_mutation"], false);
    assert!(locator.is_file());
    assert_eq!(fixture.read(2), expected_packet);
    assert_eq!(
        crate::planning::api::query_operation_json(fixture.roots(), &fixture.bytes(&original),)
            .unwrap()
            .as_json()["receipt"],
        committed["receipt"]
    );
}

#[test]
fn public_plan_versions_do_not_infer_source_authority() {
    use crate::planning::api::{PlanningActionV1 as Action, PlanningRequestV1 as Request};
    use serde_json::{Value, json};
    let accepts = |action, value: &Value| {
        Request::from_json_v1(action, &serde_json::to_vec(value).unwrap()).is_ok()
    };
    let source = json!({"schema_version":3,"actor_source":{
        "kind":"codex_native","relative_path":"primary.jsonl","record_line":1,
        "metadata_digest":support::digest_bytes(b"meta"),"record_digest":support::digest_bytes(b"meta")},"contributors":[]});
    let mut draft = json!({"schema_version":1,"operation_id":support::digest_bytes(b"raw"),
        "actor":support::actor(),"expected_root":support::digest_bytes(b"state"),"confirmation":"Save",
        "previous":null,"candidate":support::plan("P",1,DeclarationState::Draft,"Goal",None,Some("T")),"markdown_body":"# Draft\n"});
    assert!(accepts(Action::SavePlan, &draft));
    draft["participants"] = source.clone();
    assert!(!accepts(Action::SavePlan, &draft));
    draft["schema_version"] = json!(3);
    assert!(accepts(Action::SavePlan, &draft));
    for value in [
        Value::Null,
        json!({"schema_version":3}),
        json!({"schema_version":2}),
    ] {
        let mut invalid = draft.clone();
        invalid["participants"] = value;
        assert!(!accepts(Action::SavePlan, &invalid));
    }
    draft.as_object_mut().unwrap().remove("participants");
    assert!(!accepts(Action::SavePlan, &draft));
    let report_source = json!({"schema_version":3,"kind":"codex_native","relative_path":"review.jsonl",
        "final_line":2,"metadata_digest":support::digest_bytes(b"meta"),"report_digest":support::digest_bytes(b"report")});
    let mut packet = json!({"schema_version":3,"frozen_ref":support::plan_ref("P",3),"previous":{
        "frozen_ref":support::plan_ref("P",2),"results":[{"packet_index":0,"reviewer":support::actor(),
        "findings":[],"source":report_source}],"previous":null}});
    assert!(accepts(Action::ReviewPacket, &packet));
    for version in [1, 2, 4] {
        let mut invalid = packet.clone();
        invalid["schema_version"] = json!(version);
        assert!(!accepts(Action::ReviewPacket, &invalid));
    }
    packet["previous"]["results"][0]["source"] = Value::Null;
    assert!(!accepts(Action::ReviewPacket, &packet));
    packet["previous"]["results"][0]
        .as_object_mut()
        .unwrap()
        .remove("source");
    assert!(!accepts(Action::ReviewPacket, &packet));
    packet["schema_version"] = json!(1);
    assert!(accepts(Action::ReviewPacket, &packet));
    packet["statement_request"] = Value::Null;
    assert!(!accepts(Action::ReviewPacket, &packet));
}

fn current_active_segment_path(root: &std::path::Path) -> std::path::PathBuf {
    let head: serde_json::Value = serde_json::from_slice(
        &std::fs::read(root.join(".keelume/segments-v1/head.json")).unwrap(),
    )
    .unwrap();
    let ordinal = head["active"]["ordinal"].as_u64().unwrap();
    root.join(format!(".keelume/segments-v1/{ordinal:020}.jsonl"))
}

// These are disposable fixture observations, never a Store replay or authority.
fn current_event_bytes(root: &std::path::Path) -> Vec<u8> {
    let mut paths = std::fs::read_dir(root.join(".keelume/segments-v1"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "jsonl")
        })
        .collect::<Vec<_>>();
    paths.sort();
    paths
        .into_iter()
        .flat_map(|path| std::fs::read(path).unwrap())
        .collect()
}

fn current_storage_snapshot(
    root: &std::path::Path,
) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> {
    [".keelume/segments-v1", ".keelume/current-v3"]
        .into_iter()
        .flat_map(|relative| {
            std::fs::read_dir(root.join(relative))
                .unwrap()
                .map(|entry| {
                    let path = entry.unwrap().path();
                    (
                        path.strip_prefix(root).unwrap().to_owned(),
                        std::fs::read(path).unwrap(),
                    )
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

fn restore_current_storage(
    root: &std::path::Path,
    saved: &std::collections::BTreeMap<std::path::PathBuf, Vec<u8>>,
) {
    // The isolated corruption fixture restores both physical controls and its
    // base coordinates, then explicitly rebuilds the derived locator. Retained
    // content/artifact originals are not rewritten or assigned new receipts.
    for relative in [".keelume/segments-v1", ".keelume/current-v3"] {
        for entry in std::fs::read_dir(root.join(relative)).unwrap() {
            let path = entry.unwrap().path();
            if !saved.contains_key(path.strip_prefix(root).unwrap()) {
                std::fs::remove_file(path).unwrap();
            }
        }
    }
    for (relative, bytes) in saved {
        std::fs::write(root.join(relative), bytes).unwrap();
    }
}

#[test]
fn ng007_plan_candidate_intent_preserves_originals_and_writer_freshness() {
    use crate::planning::api::PlanningActionV1 as Action;
    use serde_json::json;
    let fixture = Ng002CurrentPublicFixture::new();
    let mut intent = json!({"protocol":"keelume/1","schema_version":1,
        "operation_id":fixture.operation(),"route":"plan_save_draft",
        "actor_reference":"courier","author_reference":"author",
        "confirmation":{"actor_reference":"courier","statement":"Publish these exact original bytes"},
        "previous":null,"candidate":fixture.candidate(1, DeclarationState::Draft, "Raw candidate intent"),
        "markdown_body":"# Raw intent\r\nBody text — original\n","additional_contributions":[]});
    let before = fixture.authority_bytes();
    crate::planning::service::enable_current_plan_source_checks(true);
    let prepared = fixture.run(Action::CandidatePrepare, &intent).unwrap();
    let checks = crate::planning::service::take_current_plan_source_checks();
    crate::planning::service::enable_current_plan_source_checks(false);
    assert_eq!(
        checks
            .iter()
            .filter(|(name, _)| *name == "view_check")
            .count(),
        1
    );
    assert!(prepared.get("assessment_for_work").is_none());
    let retired = json!({"protocol":"keelume/1","schema_version":3,"candidate_intention":intent,"assessment":{}});
    assert!(fixture.run(Action::CandidatePrepare, &retired).is_err());
    assert_eq!(prepared["request"]["candidate"], intent["candidate"]);
    assert_eq!(
        prepared["request"]["markdown_body"],
        intent["markdown_body"]
    );
    assert_eq!(prepared["request"]["confirmation"], intent["confirmation"]);
    assert_eq!(fixture.authority_bytes(), before);
    let stale = prepared["request"].clone();
    intent["operation_id"] = json!(fixture.operation());
    let winner = fixture.run(Action::CandidatePrepare, &intent).unwrap()["request"].clone();
    fixture.run(Action::SavePlan, &winner).unwrap();
    let before = fixture.authority_bytes();
    assert!(fixture.run(Action::SavePlan, &stale).is_err());
    assert_eq!(fixture.authority_bytes(), before);
    assert_eq!(
        fixture
            .run(Action::CandidatePrepare, &intent)
            .unwrap_err()
            .code(),
        "prepare_operation_already_recorded"
    );
    intent["operation_id"] = json!(fixture.operation());
    // The caller's null predecessor is kept; another successful Save cannot
    // cause this intent to silently acquire the new latest predecessor.
    crate::planning::service::enable_current_plan_source_checks(true);
    assert!(fixture.run(Action::CandidatePrepare, &intent).is_err());
    let checks = crate::planning::service::take_current_plan_source_checks();
    crate::planning::service::enable_current_plan_source_checks(false);
    assert_eq!(
        checks
            .iter()
            .filter(|(name, _)| *name == "view_check")
            .count(),
        1
    );
    assert_eq!(fixture.authority_bytes(), before);
    intent["route"] = json!("plan_freeze");
    intent["previous"] = json!({"plan_id":"P","revision":1});
    intent["candidate"]["revision"] = json!(2);
    intent["candidate"]["state"] = json!("frozen");
    let mut changed = intent.clone();
    changed["candidate"]["goal"] = json!("Unstored semantic replacement");
    assert!(fixture.run(Action::CandidatePrepare, &changed).is_err());
    let freeze = fixture.run(Action::CandidatePrepare, &intent).unwrap()["request"].clone();
    assert_eq!(fixture.authority_bytes(), before);
    fixture.run(Action::Freeze, &freeze).unwrap();
    let frozen = fixture.read(2);
    assert_eq!(
        frozen["candidate"]["artifact"]["markdown_body"],
        intent["markdown_body"]
    );
    // The original complete request goes straight to its writer, with the
    // first durable receipt. No prepare receipt is necessary or accepted.
    assert_eq!(
        fixture.run(Action::SavePlan, &winner).unwrap()["receipt"]["candidate_ref"]["revision"],
        1
    );
}


