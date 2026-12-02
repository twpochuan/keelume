//! Direct live WorkPackage witnesses with genuine public Plan prerequisites.
use crate::planning::api::{PlanningActionV1 as PlanAction, PlanningRequestV1};
use crate::test_support::{planning as support, review as data};
use keelume_engine::work_package_spec::WorkPackageSpecErrorCodeV1;
use keelume_engine::work_package_spec::live::{
    WorkPackageAdmissionObservationV1, WorkPackageCandidateRequestV1,
    WorkPackageQualificationKindV1, WorkPackageQualifiedApprovalV1,
};
use keelume_model::DeclarationState;
use serde_json::{Value, json};

fn oracle_responsibility_source_key(key: &Value) -> String {
    String::from_utf8(keelume_model::canonicalize_json_value_v1(key).unwrap()).unwrap()
}

#[path = "../../../../../fixtures/work-package/transport.rs"]
mod work_package_transport;
pub(crate) use work_package_transport::{expand_bundle, expand_work_package_facts_oracle};
use work_package_transport::{
    work_package_fixture_facts, work_package_responsibility_is_classified,
    work_package_responsibility_rows,
};

const CANONICAL_HANDOFF_ADD_ARGS: &[&str] =
    include!("../../../../../fixtures/pending-recovery/git-add-arguments.inc");

const CHECK_APPLICABILITY_ENCODING: bool = false;

fn fixture_assignment_root(preimage: &Value) -> Result<String, &'static str> {
    use sha2::{Digest, Sha256};
    let bytes =
        keelume_model::canonicalize_json_value_v1(preimage).map_err(|_| "assignment_root")?;
    Ok(format!("sha256:{:x}", Sha256::digest(bytes)))
}

fn fixture_source_key_matches(value: &Value, key: &str) -> bool {
    oracle_responsibility_source_key(value) == key
}

// Keep only the identities this seed's synthetic reviews actually consume.
// The public packet contains local references only for obligation rows.
fn plan_seed_packet_identities(bundle: &Value) -> Vec<Value> {
    let packets = bundle["packets"].as_array().unwrap();
    assert!(!packets.is_empty());
    packets
        .iter()
        .map(|facts| {
            let packet = &facts["packet"];
            assert!(packet["packet_root"].is_string(), "inline Plan packet root");
            // Plan slots retain their complete {lens, role} object.
            let slot = &packet["slot"];
            assert!(
                slot.is_object() && slot["lens"].is_string() && slot["role"].is_string(),
                "inline Plan ReviewSlotKeyV1 object"
            );
            let obligations = packet["obligations"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| {
                    let row = if let Some(pointer) = row.get("$ref").and_then(Value::as_str) {
                        assert_eq!(row.as_object().unwrap().len(), 1);
                        assert!(pointer.starts_with("/common/packet_obligations/"));
                        bundle
                            .pointer(pointer)
                            .expect("public Plan obligation reference")
                    } else {
                        row
                    };
                    json!({"obligation_key":row.get("key").expect("obligation key"),
                        "obligation_root":row.get("obligation_root").expect("obligation root")})
                })
                .collect::<Vec<_>>();
            json!({"packet_root":packet["packet_root"],"slot":packet["slot"],
                "passed_obligations":obligations})
        })
        .collect()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PlanSeedFlow {
    Prepared,
    ReceiptBound,
    FrozenOnly,
}

// A bounded synthetic consumer of existing public inputs, not another Review
// policy or receipt authenticator. Only its current pending original may
// consume an ordinary returned receipt and advance the next request's root.
struct PlanSeedReceiptConsumer {
    templates: Vec<Value>,
    review_root: Value,
    next: usize,
    pending: Option<Value>,
}

impl PlanSeedReceiptConsumer {
    fn digest(value: &Value) -> bool {
        value
            .as_str()
            .is_some_and(|text| keelume_model::Sha256Digest::new(text).is_ok())
    }

    fn text(value: &Value) -> bool {
        value.as_str().is_some_and(|text| !text.trim().is_empty())
    }

    fn reference(value: &Value) -> bool {
        value.as_object().is_some_and(|fields| fields.len() == 2)
            && Self::text(&value["plan_id"])
            && value["revision"]
                .as_u64()
                .is_some_and(|revision| revision > 0)
    }

    fn slot(value: &Value) -> bool {
        value.as_object().is_some_and(|fields| fields.len() == 2)
            && Self::text(&value["lens"])
            && Self::text(&value["role"])
    }

    fn from_packet(bundle: &Value, identities: &[Value]) -> Result<Self, &'static str> {
        if bundle["protocol"] != keelume_model::NG_PROTOCOL
            || bundle["schema_version"].as_u64() != Some(2)
            || !bundle["operation_epoch"]
                .as_u64()
                .is_some_and(|epoch| epoch > 0)
            || !Self::text(&bundle["project_id"])
            || ![
                "generation_id",
                "workspace_binding_digest",
                "planning_root",
                "review_state_root",
            ]
            .into_iter()
            .all(|field| Self::digest(&bundle[field]))
        {
            return Err("invalid public Plan packet envelope");
        }
        let facts = bundle["packets"]
            .as_array()
            .ok_or("missing public packet facts")?;
        if facts.len() != 4 || identities.len() != facts.len() {
            return Err("this seed requires its four distinct Plan packets");
        }
        let mut packet_roots = std::collections::BTreeSet::new();
        let mut slots = std::collections::BTreeSet::new();
        let mut templates = Vec::with_capacity(facts.len());
        for (index, (facts, identity)) in facts.iter().zip(identities).enumerate() {
            // This fixture starts at its first Frozen declaration. Real
            // consumers must retain actual inherited Finding dispositions.
            if facts.get("current_result") != Some(&Value::Null)
                || !facts["predecessor_findings"]
                    .as_array()
                    .is_some_and(|rows| rows.is_empty())
                || !Self::reference(&facts["candidate_ref"])
                || facts["candidate_ref"] != bundle["packets"][0]["candidate_ref"]
                || facts["candidate_root"] != bundle["candidate"]["candidate_root"]
                || ![
                    "candidate_root",
                    "participant_basis_root",
                    "review_coverage_root",
                    "predecessor_batch_root",
                ]
                .into_iter()
                .all(|field| Self::digest(&facts[field]))
                || !Self::digest(&identity["packet_root"])
                || !Self::slot(&identity["slot"])
                || identity["packet_root"] != facts["packet"]["packet_root"]
                || identity["slot"] != facts["packet"]["slot"]
                || !identity["passed_obligations"].is_array()
                || !packet_roots.insert(identity["packet_root"].as_str().unwrap().to_owned())
                || !slots.insert(serde_json::to_string(&identity["slot"]).unwrap())
            {
                return Err("not a distinct first-record packet for this Frozen candidate");
            }
            templates.push(json!({
                "protocol":bundle["protocol"],"schema_version":3,
                "operation_epoch":bundle["operation_epoch"],
                "generation_id":bundle["generation_id"],"project_id":bundle["project_id"],
                "route":"plan_review_record",
                "workspace_binding_digest":bundle["workspace_binding_digest"],
                "expected_planning_root":bundle["planning_root"],
                "candidate_ref":facts["candidate_ref"],
                "candidate_root":facts["candidate_root"],
                "participant_basis_root":facts["participant_basis_root"],
                "review_coverage_root":facts["review_coverage_root"],
                "predecessor_batch_root":facts["predecessor_batch_root"],
                "packet_root":identity["packet_root"],"slot":identity["slot"],
                "reviewer_reference":format!("independent-plan-reviewer-{index}"),
                "courier_reference":"review-courier",
                "verdict":"pass","summary":"Considered this entire exact prerequisite packet",
                "passed_obligations":identity["passed_obligations"],
                "findings":[],"predecessor_dispositions":[],"supporting_context":[]
            }));
        }
        Ok(Self {
            templates,
            review_root: bundle["review_state_root"].clone(),
            next: 0,
            pending: None,
        })
    }

    fn next_request(
        &mut self,
        operation: keelume_model::Sha256Digest,
    ) -> Result<Value, &'static str> {
        if self.pending.is_some() {
            return Err("resolve the unchanged pending original before continuing");
        }
        let mut request = self
            .templates
            .get(self.next)
            .ok_or("all first records are complete")?
            .clone();
        request["operation_id"] = json!(operation);
        request["expected_review_state_root"] = self.review_root.clone();
        // Fixture::plan also syncs these complete request bytes to its original
        // journal before dispatch. An unknown response never releases this copy.
        self.pending = Some(request.clone());
        Ok(request)
    }

    fn accept(&mut self, output: &Value) -> Result<Value, &'static str> {
        let request = self.pending.as_ref().ok_or("no pending original")?;
        let receipt = &output["receipt"];
        let event = &receipt["event"];
        if output["commit"] != "committed"
            || output["publication"] != json!({"status":"not_needed","reason":"no_active_attempt"})
            || receipt["owner"] != "review"
            || receipt["schema_version"].as_u64() != Some(3)
            || receipt["protocol"] != keelume_model::NG_PROTOCOL
            || receipt["route"] != "plan_review_record"
            || !Self::text(&receipt["project_id"])
            || !Self::reference(&receipt["candidate_ref"])
            || !Self::slot(&receipt["slot"])
            || ![
                "generation_id",
                "operation_id",
                "candidate_root",
                "participant_basis_root",
                "packet_root",
                "result_root",
                "resulting_review_state_root",
            ]
            .into_iter()
            .all(|field| Self::digest(&receipt[field]))
            || ![
                "protocol",
                "generation_id",
                "project_id",
                "operation_epoch",
                "operation_id",
                "route",
                "candidate_ref",
                "candidate_root",
                "participant_basis_root",
                "packet_root",
                "slot",
            ]
            .into_iter()
            .all(|field| receipt.get(field) == request.get(field))
            || !event.is_object()
            || event["protocol"] != keelume_model::NG_PROTOCOL
            || event["generation_id"] != request["generation_id"]
            || event["operation_id"] != request["operation_id"]
            || !event["sequence"]
                .as_u64()
                .is_some_and(|sequence| sequence > 0)
            || !Self::digest(&event["draft_digest"])
            || !Self::digest(&event["event_digest"])
        {
            return Err("response does not correlate with the pending ordinary record");
        }
        let receipt = receipt.clone();
        self.review_root = receipt["resulting_review_state_root"].clone();
        self.next += 1;
        self.pending = None;
        Ok(receipt)
    }

    fn complete(&self) -> bool {
        self.pending.is_none() && self.next == self.templates.len()
    }
}

#[test]
fn live_plan_receipt_bound_consumer_preserves_eight_call_workflow_and_exact() {
    let directory = tempfile::tempdir().unwrap();
    let fixture = Fixture::with_plan_seed_operation(
        support::with_responsibilities(data::plan_with_work_packages(1, None, Vec::new())),
        Some(directory.path()),
        false,
        991_000,
        None,
        PlanSeedFlow::ReceiptBound,
        None,
    );
    let read_journal = |path: &std::path::Path| {
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>()
    };
    let requests = read_journal(fixture.setup_request_journal.as_ref().unwrap());
    let outcomes = read_journal(fixture.setup_outcome_journal.as_ref().unwrap());
    let plan_requests = requests
        .iter()
        .filter(|row| row["family"] == "plan")
        .collect::<Vec<_>>();
    let first = plan_requests
        .iter()
        .position(|row| row["action"] == "ReviewPacket")
        .unwrap();
    let last = plan_requests
        .iter()
        .position(|row| row["action"] == "Approve")
        .unwrap();
    assert_eq!(
        plan_requests[first..=last]
            .iter()
            .map(|row| row["action"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "ReviewPacket",
            "ReviewRecord",
            "ReviewRecord",
            "ReviewRecord",
            "ReviewRecord",
            "ApprovalPrepare",
            "ApprovalPrepare",
            "Approve",
        ]
    );
    let originals = plan_requests
        .iter()
        .filter(|row| row["action"] == "ReviewRecord")
        .map(|row| serde_json::from_str::<Value>(row["request_json"].as_str().unwrap()).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(originals.len(), 4);
    assert_eq!(
        originals
            .iter()
            .map(|request| serde_json::to_string(&request["slot"]).unwrap())
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        4
    );
    assert_eq!(
        originals
            .iter()
            .map(|request| request["packet_root"].as_str().unwrap())
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        4
    );
    assert_eq!(
        originals
            .iter()
            .map(|request| request["reviewer_reference"].as_str().unwrap())
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        4
    );
    let mut expected_root = fixture
        .setup_operations
        .borrow()
        .iter()
        .find(|row| row["operation"] == "plan_seed_receipt_bound_packet")
        .unwrap()["review_state_root"]
        .clone();
    let mut receipts = Vec::new();
    for original in &originals {
        assert_eq!(original["expected_review_state_root"], expected_root);
        let matches = outcomes
            .iter()
            .filter(|row| {
                row["family"] == "plan"
                    && row["action"] == "ReviewRecord"
                    && row["operation_id"] == original["operation_id"]
            })
            .collect::<Vec<_>>();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0]["commit"], "committed");
        let receipt = matches[0]["receipt"].clone();
        assert_eq!(receipt["operation_id"], original["operation_id"]);
        assert_eq!(receipt["packet_root"], original["packet_root"]);
        assert_eq!(receipt["slot"], original["slot"]);
        expected_root = receipt["resulting_review_state_root"].clone();
        receipts.push(receipt);
    }
    let approve: Value =
        serde_json::from_str(plan_requests[last]["request_json"].as_str().unwrap()).unwrap();
    assert_eq!(
        approve["approval_basis"]["expected_review_state_root"],
        expected_root
    );
    for (original, receipt) in originals.iter().zip(receipts) {
        let before = fixture.authority_bytes();
        let exact = fixture.plan(PlanAction::ReviewRecord, original).unwrap();
        assert_eq!(exact["commit"], "committed");
        assert_eq!(exact["receipt"], receipt);
        assert_eq!(exact["publication"], json!({"status":"historical"}));
        assert_eq!(
            fixture.authority_bytes(),
            before,
            "unchanged original Exact must not append or rewrite runtime"
        );
    }
}

#[test]
fn live_plan_receipt_bound_consumer_rejects_mismatched_receipts_and_predecessors() {
    let directory = tempfile::tempdir().unwrap();
    let fixture = Fixture::with_plan_seed_operation(
        support::with_responsibilities(data::plan_with_work_packages(1, None, Vec::new())),
        Some(directory.path()),
        false,
        991_000,
        None,
        PlanSeedFlow::FrozenOnly,
        Some(prepared_material_workspace(|_| {
            vec![(
                ".keelume/materials/work/early-root.txt".into(),
                b"fixed before generation\n".to_vec(),
            )]
        })),
    );
    let packet = fixture
        .plan(PlanAction::ReviewPacket, &fixture.plan_selector(2))
        .unwrap();
    let identities = plan_seed_packet_identities(&packet);
    let mut missing_current = packet.clone();
    missing_current["packets"][0]
        .as_object_mut()
        .unwrap()
        .remove("current_result");
    assert!(PlanSeedReceiptConsumer::from_packet(&missing_current, &identities).is_err());
    let mut consumer = PlanSeedReceiptConsumer::from_packet(&packet, &identities).unwrap();
    let first = consumer.next_request(fixture.operation()).unwrap();
    let returned = fixture.plan(PlanAction::ReviewRecord, &first).unwrap();
    let before = fixture.authority_bytes();
    let journal_path = fixture.setup_request_journal.as_ref().unwrap();
    let journal = std::fs::read(journal_path).unwrap();
    let other_digest = json!(support::digest_number(999_999_999));
    assert_ne!(other_digest, first["operation_id"]);
    let mut invalid = vec![
        ("error".to_owned(), json!({"error":"unknown outcome"})),
        ("null".to_owned(), Value::Null),
    ];
    for (pointer, replacement) in [
        ("/commit", json!("failed")),
        ("/publication", json!({"status":"historical"})),
        ("/receipt/owner", json!("planning")),
        ("/receipt/schema_version", json!(2)),
        ("/receipt/schema_version", json!("3")),
        ("/receipt/protocol", json!("another-protocol")),
        ("/receipt/route", json!("plan_review_correct")),
        ("/receipt/generation_id", other_digest.clone()),
        ("/receipt/project_id", json!("ANOTHER")),
        ("/receipt/operation_id", other_digest.clone()),
        (
            "/receipt/operation_epoch",
            json!(first["operation_epoch"].as_u64().unwrap() + 1),
        ),
        (
            "/receipt/candidate_ref",
            json!({"plan_id":"P","revision":3}),
        ),
        ("/receipt/candidate_root", other_digest.clone()),
        ("/receipt/participant_basis_root", other_digest.clone()),
        ("/receipt/packet_root", identities[1]["packet_root"].clone()),
        ("/receipt/slot", identities[1]["slot"].clone()),
        ("/receipt/result_root", Value::Null),
        (
            "/receipt/resulting_review_state_root",
            json!("not-a-digest"),
        ),
        ("/receipt/event/protocol", json!("another-protocol")),
        ("/receipt/event/generation_id", other_digest.clone()),
        ("/receipt/event/operation_id", other_digest),
        ("/receipt/event/sequence", json!(false)),
        ("/receipt/event/draft_digest", Value::Null),
        ("/receipt/event/event_digest", json!("not-a-digest")),
    ] {
        let mut changed = returned.clone();
        *changed.pointer_mut(pointer).unwrap() = replacement;
        invalid.push((pointer.to_owned(), changed));
    }
    for field in [
        "owner",
        "schema_version",
        "protocol",
        "route",
        "generation_id",
        "project_id",
        "operation_epoch",
        "operation_id",
        "candidate_ref",
        "candidate_root",
        "participant_basis_root",
        "packet_root",
        "slot",
        "result_root",
        "resulting_review_state_root",
        "event",
    ] {
        let mut changed = returned.clone();
        changed["receipt"].as_object_mut().unwrap().remove(field);
        invalid.push((format!("missing receipt {field}"), changed));
    }
    for field in [
        "protocol",
        "generation_id",
        "operation_id",
        "sequence",
        "draft_digest",
        "event_digest",
    ] {
        let mut changed = returned.clone();
        changed["receipt"]["event"]
            .as_object_mut()
            .unwrap()
            .remove(field);
        invalid.push((format!("missing event {field}"), changed));
    }
    // This proves local correlation/non-continuation, not authentication of
    // arbitrary receipts. No malformed reply is submitted to the product.
    for (label, changed) in invalid {
        assert!(consumer.accept(&changed).is_err(), "{label}");
        assert_eq!(consumer.pending.as_ref(), Some(&first), "{label}");
        assert!(
            consumer
                .next_request(support::digest_number(999_999_998))
                .is_err(),
            "{label}"
        );
        assert_eq!(std::fs::read(journal_path).unwrap(), journal, "{label}");
        assert_eq!(fixture.authority_bytes(), before, "{label}");
    }
    consumer.accept(&returned).unwrap();
    let second = consumer.next_request(fixture.operation()).unwrap();
    assert_eq!(
        second["expected_review_state_root"],
        returned["receipt"]["resulting_review_state_root"]
    );
    assert_ne!(
        second["predecessor_batch_root"], first["predecessor_batch_root"],
        "the negative witness must actually substitute another packet's batch"
    );
    let mut wrong_predecessor = second.clone();
    wrong_predecessor["predecessor_batch_root"] = first["predecessor_batch_root"].clone();
    let before = fixture.authority_bytes();
    let error = fixture
        .plan(PlanAction::ReviewRecord, &wrong_predecessor)
        .unwrap_err();
    assert_eq!(error.code(), "result_packet_mismatch");
    assert!(error.committed_response().is_none());
    assert_eq!(
        fixture.authority_bytes(),
        before,
        "correct Review root plus wrong packet predecessor must have no authority/runtime effect"
    );
    assert_eq!(consumer.pending.as_ref(), Some(&second));
    let journal = std::fs::read(journal_path).unwrap();
    assert!(
        consumer
            .next_request(support::digest_number(999_999_997))
            .is_err()
    );
    assert_eq!(std::fs::read(journal_path).unwrap(), journal);
}

// T4-only direct oracle over the very same returned AppOutput. It performs no
// second public acquisition/mutation and is never enabled by the T1000 path.
fn assert_plan_seed_consumers(action: PlanAction, wire: &Value) {
    let expanded = expand_bundle(wire);
    if matches!(action, PlanAction::ReviewPacket) {
        let old = expanded["packets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|facts| {
                let packet = &facts["packet"];
                json!({"packet_root":packet["packet_root"],"slot":packet["slot"],
                    "passed_obligations":packet["obligations"].as_array().unwrap().iter()
                        .map(|row| json!({"obligation_key":row["key"],
                            "obligation_root":row["obligation_root"]})).collect::<Vec<_>>()})
            })
            .collect::<Vec<_>>();
        assert_eq!(plan_seed_packet_identities(wire), old);
        return;
    }
    let paths: &[&str] = match action {
        PlanAction::SavePlan
        | PlanAction::Freeze
        | PlanAction::ReviewRecord
        | PlanAction::Approve
        | PlanAction::Select => &["/commit", "/receipt", "/publication"],
        PlanAction::SubmissionPrepare => &["/status", "/request_template"],
        PlanAction::Readiness => &["/readiness/ready"],
        PlanAction::ApprovalPrepare | PlanAction::SelectionPrepare
            if wire["status"] == "prepared" =>
        {
            &["/status", "/proposal/request_template"]
        }
        PlanAction::ApprovalPrepare => &[
            "/status",
            "/bindings",
            "/facts/preparation/delta/changed_before",
            "/facts/preparation/delta/changed_after",
        ],
        PlanAction::SelectionPrepare => &[
            "/status",
            "/bindings",
            "/facts/preparation/delta/changed_before",
            "/facts/preparation/delta/changed_after",
            "/facts/preparation/reusable_approval_dispositions",
        ],
        _ => panic!("not a retained Plan seed consumer"),
    };
    for path in paths {
        assert_eq!(
            wire.pointer(path)
                .expect("required inline seed consumer field"),
            expanded
                .pointer(path)
                .expect("required expanded seed consumer field"),
            "same-cut Plan consumer differs: {action:?} {path}"
        );
    }
}

// Copy the complete original operation identity. No current epoch is supplied
// when a request, retained coordinate or conclusion omitted its own epoch.
fn original_operation_key(
    generation: &Value,
    original: &Value,
) -> keelume_model::event::OperationKey {
    keelume_model::event::OperationKey::from_value(json!({
        "generation_id":generation,
        "operation_epoch":original["operation_epoch"],
        "operation_id":original["operation_id"],
    }))
    .unwrap()
}

// Construct a new input from retained current content. This is not recovery of
// the original historical request, courier, confirmation or operation ID.
fn candidate_input(
    row: &keelume_engine::work_package_spec::live::CurrentWorkPackageRecordV2,
    generation: &keelume_model::GenerationId,
    operation_epoch: keelume_model::OperationEpoch,
) -> Value {
    let mut request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"generation_id":generation,"project_id":"PROJECT",
        "operation_epoch":operation_epoch,
        "actor_reference":"work_package-courier","author_reference":row.author_reference(),
        "confirmation":{"actor_reference":"work_package-courier","statement":"Publish exact complete WorkPackage successor"},
        "plan_ref":row.plan_ref(),"selection_event_digest":row.selection_event_digest(),
        "candidate":row.candidate(),"risk":row.risk(),"milestone_bindings":row.milestone_bindings(),
        "markdown_body":row.artifact().markdown_body,"additional_contributions":[]});
    if let Some(correspondence) = row.correspondence() {
        request["evolution"] = json!(correspondence);
    }
    request
}

// Only the named bounded lifecycle diagnostic opts into this transport.
// These files are diagnostic originals, never governance authority.
struct BoundedLifecycleCli {
    binary: std::path::PathBuf,
    directory: std::path::PathBuf,
    file_sequence: std::cell::Cell<u64>,
    last_stdout: std::cell::Cell<Option<std::time::Instant>>,
    originals: std::cell::RefCell<Vec<(PlanAction, Vec<u8>, Value)>>,
}

impl BoundedLifecycleCli {
    fn retain(&self, label: &str, bytes: &[u8]) -> std::path::PathBuf {
        use std::io::Write;
        let sequence = self.file_sequence.get();
        self.file_sequence.set(sequence + 1);
        let path = self.directory.join(format!("seed-{sequence:04}-{label}"));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        file.write_all(bytes).unwrap();
        file.sync_all().unwrap();
        path
    }
}

pub(crate) struct Fixture {
    pub(crate) root: tempfile::TempDir,
    implementation: Option<tempfile::TempDir>,
    operation: std::cell::Cell<u64>,
    // Observed from public init; retirement witnesses update it from the public receipt.
    operation_epoch: std::cell::Cell<Option<keelume_model::OperationEpoch>>,
    pub(crate) setup_origin: std::time::Instant,
    pub(crate) setup_operations: std::cell::RefCell<Vec<Value>>,
    // Opt-in diagnostic transport retention, never governance authority.
    // The benchmark supplies a newly created absolute external file.
    pub(crate) setup_request_journal: Option<std::path::PathBuf>,
    pub(crate) setup_outcome_journal: Option<std::path::PathBuf>,
    // Only the explicit provider fixture retains complete public returns;
    // existing large retained seeds keep their compact receipt behavior.
    retain_complete_setup_outputs: bool,
    pub(crate) plan_seed_consumer_checks: Option<std::cell::RefCell<Vec<String>>>,
    bounded_lifecycle_cli: Option<BoundedLifecycleCli>,
    work_package_calls_use_lifecycle_child: bool,
}

impl Fixture {
    fn new() -> Self {
        Self::with_plan(support::with_responsibilities(
            data::plan_with_work_packages(1, None, Vec::new()),
        ))
    }
    fn at_root(root: tempfile::TempDir, initial_operation: u64) -> Self {
        Self {
            root,
            implementation: None,
            operation: std::cell::Cell::new(initial_operation),
            operation_epoch: std::cell::Cell::new(None),
            setup_origin: std::time::Instant::now(),
            setup_operations: std::cell::RefCell::new(Vec::new()),
            setup_request_journal: None,
            setup_outcome_journal: None,
            retain_complete_setup_outputs: false,
            plan_seed_consumer_checks: None,
            bounded_lifecycle_cli: None,
            work_package_calls_use_lifecycle_child: false,
        }
    }
    pub(crate) fn resume_selected_project(root: tempfile::TempDir) -> Self {
        let fixture = Self::at_root(root, 991_000);
        let epoch = fixture
            .cut()
            .view
            .initialized()
            .unwrap()
            .bootstrap
            .operation_epoch();
        fixture.operation_epoch.set(Some(epoch));
        fixture
    }
    pub(crate) fn with_plan(plan: keelume_model::PlanRevision) -> Self {
        Self::with_plan_seed(plan, None, false)
    }
    pub(crate) fn with_plan_retained(
        plan: keelume_model::PlanRevision,
        directory: &std::path::Path,
    ) -> Self {
        assert!(directory.is_absolute() && directory.is_dir());
        Self::with_plan_seed(plan, Some(directory), false)
    }
    pub(crate) fn with_plan_retained_cli_lifecycle(
        plan: keelume_model::PlanRevision,
        directory: &std::path::Path,
        verified_binary: &std::path::Path,
    ) -> Self {
        assert!(directory.is_absolute() && directory.is_dir());
        assert!(verified_binary.is_absolute() && verified_binary.is_file());
        assert_eq!(plan.milestones.len(), 1, "bounded M1 lifecycle");
        assert_eq!(
            plan.milestones[0].work_package_ids.len(),
            1,
            "bounded T1 lifecycle"
        );
        Self::with_plan_seed_operation(
            plan,
            Some(directory),
            false,
            991_000,
            Some(verified_binary),
            PlanSeedFlow::Prepared,
            None,
        )
    }
    pub(crate) fn with_plan_retained_cli_receipt_bound_lifecycle(
        plan: keelume_model::PlanRevision,
        directory: &std::path::Path,
        verified_binary: &std::path::Path,
    ) -> Self {
        assert!(directory.is_absolute() && directory.is_dir());
        assert!(verified_binary.is_absolute() && verified_binary.is_file());
        assert_eq!(plan.milestones.len(), 1, "bounded M1 lifecycle");
        assert_eq!(
            plan.milestones[0].work_package_ids.len(),
            1,
            "bounded T1 lifecycle"
        );
        Self::with_plan_seed_operation(
            plan,
            Some(directory),
            false,
            991_000,
            Some(verified_binary),
            PlanSeedFlow::ReceiptBound,
            None,
        )
    }
    pub(crate) fn with_plan_retained_small_consumer_oracle(
        plan: keelume_model::PlanRevision,
        directory: &std::path::Path,
    ) -> Self {
        let work_package_count = plan
            .milestones
            .iter()
            .flat_map(|milestone| milestone.work_package_ids.iter())
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        assert_eq!(work_package_count, 4, "closed T4 consumer oracle");
        assert!(directory.is_absolute() && directory.is_dir());
        Self::with_plan_seed(plan, Some(directory), true)
    }
    pub(crate) fn with_plan_retained_count_case(
        plan: keelume_model::PlanRevision,
        directory: &std::path::Path,
        target: u64,
    ) -> Self {
        assert!(matches!(target, 64 | 96 | 10000 | 100000));
        assert!(directory.is_absolute() && directory.is_dir());
        // Generation identity is produced by Bootstrap from its original
        // initialize operation, not from a root-directory name or a fake cut.
        Self::with_plan_seed_operation(
            plan,
            Some(directory),
            false,
            1_000_000 + target * 1_000_000,
            None,
            PlanSeedFlow::Prepared,
            None,
        )
    }
    fn with_plan_seed(
        plan: keelume_model::PlanRevision,
        retained_directory: Option<&std::path::Path>,
        check_plan_seed_consumers: bool,
    ) -> Self {
        Self::with_plan_seed_operation(
            plan,
            retained_directory,
            check_plan_seed_consumers,
            991_000,
            None,
            PlanSeedFlow::Prepared,
            None,
        )
    }
    fn with_plan_seed_operation(
        plan: keelume_model::PlanRevision,
        retained_directory: Option<&std::path::Path>,
        check_plan_seed_consumers: bool,
        initial_operation: u64,
        lifecycle_binary: Option<&std::path::Path>,
        flow: PlanSeedFlow,
        workspace: Option<(tempfile::TempDir, tempfile::TempDir)>,
    ) -> Self {
        Self::with_plan_seed_operation_at_root(
            plan,
            retained_directory,
            check_plan_seed_consumers,
            initial_operation,
            lifecycle_binary,
            flow,
            workspace,
            None,
        )
    }
    fn with_plan_seed_operation_at_root(
        mut plan: keelume_model::PlanRevision,
        retained_directory: Option<&std::path::Path>,
        check_plan_seed_consumers: bool,
        initial_operation: u64,
        lifecycle_binary: Option<&std::path::Path>,
        flow: PlanSeedFlow,
        workspace: Option<(tempfile::TempDir, tempfile::TempDir)>,
        same_root: Option<tempfile::TempDir>,
    ) -> Self {
        let retain_complete_setup_outputs = same_root.is_some();
        let (root, implementation) = match (workspace, same_root) {
            (Some((root, implementation)), None) => (root, Some(implementation)),
            (None, Some(root)) => (root, None),
            (None, None) => (tempfile::tempdir().unwrap(), None),
            (Some(_), Some(_)) => panic!("select only one fixture workspace"),
        };
        let fixture = Self {
            implementation,
            setup_request_journal: retained_directory
                .map(|root| root.join("fixture-seed-requests.jsonl")),
            setup_outcome_journal: retained_directory
                .map(|root| root.join("fixture-seed-outcomes.jsonl")),
            retain_complete_setup_outputs,
            plan_seed_consumer_checks: check_plan_seed_consumers
                .then(|| std::cell::RefCell::new(Vec::new())),
            bounded_lifecycle_cli: lifecycle_binary.map(|binary| BoundedLifecycleCli {
                binary: binary.to_owned(),
                directory: retained_directory
                    .expect("retained lifecycle directory")
                    .to_owned(),
                file_sequence: std::cell::Cell::new(0),
                last_stdout: std::cell::Cell::new(None),
                originals: std::cell::RefCell::new(Vec::new()),
            }),
            ..Self::at_root(root, initial_operation)
        };
        if let Some(directory) = retained_directory {
            for path in [
                &fixture.setup_request_journal,
                &fixture.setup_outcome_journal,
            ] {
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(path.as_ref().unwrap())
                    .unwrap()
                    .sync_all()
                    .unwrap();
            }
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(directory.join("fixture-seed-root.json"))
                .unwrap();
            serde_json::to_writer(&mut file, &json!({
                "schema_version":1,"kind":"retained-public-seed-locator",
                "fixture_root":fixture.root.path(),"implementation_root":fixture.roots().implementation_root,
                "requests":fixture.setup_request_journal,"outcomes":fixture.setup_outcome_journal,
                "stage":if fixture.implementation.is_some() {"before_project_initialization"} else {"before_repository_initialization"},
                "recovery":"A request without a returned outcome is unknown; inspect actual effects. Successful completion disposes the fixture normally."
            })).unwrap();
            file.sync_all().unwrap();
        }
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if fixture.implementation.is_none() {
                support::init_repo(fixture.root.path());
            }
            let init = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"generation_id":null,"operation_epoch":null,
            "operation_id":fixture.operation(),"project":{"schema_version":1,"id":"PROJECT","name":"Live WorkPackage prerequisite"},
            "actor_reference":"initializer","markdown_body":"# Project\n","provenance":[]});
            let init_bytes = Self::bytes(&init);
            fixture.journal_setup_request("bootstrap", "initialize", &init_bytes);
            let started = std::time::Instant::now();
            let initialized = crate::project_bootstrap::initialize(
                fixture.roots(),
                crate::project_bootstrap::BootstrapRequest::from_json(&init_bytes).unwrap(),
            );
            fixture.journal_setup_outcome(
                "bootstrap",
                "initialize",
                &init_bytes,
                started.elapsed().as_nanos(),
                &initialized,
            );
            initialized.unwrap();
            fixture.journal_setup_request("bootstrap", "query_operation", &init_bytes);
            let started = std::time::Instant::now();
            let queried = crate::project_bootstrap::query_operation(
                fixture.roots(),
                crate::project_bootstrap::BootstrapRequest::from_json(&init_bytes).unwrap(),
            );
            fixture.journal_setup_outcome(
                "bootstrap",
                "query_operation",
                &init_bytes,
                started.elapsed().as_nanos(),
                &queried,
            );
            let queried = queried.unwrap();
            assert_eq!(queried.as_json()["outcome"], "exact");
            fixture.operation_epoch.set(Some(
                keelume_model::OperationEpoch::new(
                    queried.as_json()["operation_epoch"].as_u64().unwrap(),
                )
                .unwrap(),
            ));
            // Ordinary governance fixtures make their own choice about automatic model work.
            // Assessment-specific cases replace these settings with the decision under test.
            {
                use std::io::Write;
                let path = fixture
                    .root
                    .path()
                    .join(".keelume/materials/preferences.toml");
                let template = keelume_engine::project_bootstrap::PreparedProjectBootstrapV1::default_preferences_text();
                if std::fs::read(&path).is_ok_and(|bytes| bytes == template.as_bytes()) {
                    std::fs::OpenOptions::new().append(true).open(path).unwrap()
                        .write_all(b"\n[assessment_triggers]\npolicy_nodes = false\nprimary_initiated = false\n")
                        .unwrap();
                }
            }
            support::git(fixture.root.path(), &["add", ".keelume"]);
            support::git(
                fixture.root.path(),
                &["commit", "-m", "Retain genuine four-owner Project genesis"],
            );
            for (revision, state, action, route) in [
                (
                    1,
                    DeclarationState::Draft,
                    PlanAction::SavePlan,
                    "plan_save_draft",
                ),
                (
                    2,
                    DeclarationState::Frozen,
                    PlanAction::Freeze,
                    "plan_freeze",
                ),
            ] {
                let proposal_started = fixture
                    .bounded_lifecycle_cli
                    .as_ref()
                    .map(|_| std::time::Instant::now());
                plan.revision = keelume_model::Revision::new(revision).unwrap();
                plan.state = state;
                let cut = fixture.cut();
                let request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"operation_epoch":fixture.operation_epoch(),
                "generation_id":cut.store.generation_id(),"project_id":"PROJECT","operation_id":fixture.operation(),"route":route,
                "actor_reference":"plan-courier","author_reference":"plan-author",
                "confirmation":{"actor_reference":"plan-courier","statement":"Publish complete prerequisite"},
                "expected_planning_root":cut.view.initialized().unwrap().planning.root(),
                "workspace_binding_digest":crate::planning::service::declared_binding_digest(&cut.authority).unwrap(),
                "previous":if revision == 1 { Value::Null } else { json!({"plan_id":"P","revision":1}) },
                "candidate":plan,"markdown_body":"# Complete Plan prerequisite\n","additional_contributions":[]});
                if let Some(started) = proposal_started {
                    fixture.setup_operations.borrow_mut().push(json!({
                        "operation":"lifecycle_plan_candidate_proposal",
                        "route":route,"wall_ns":started.elapsed().as_nanos(),
                        "scope":"Existing declaration producer through complete request Value; request encoding and current-cut acquisition are separately observed."
                    }));
                }
                assert_eq!(
                    fixture.plan(action, &request).unwrap()["commit"],
                    "committed"
                );
                if revision == 1 && fixture.implementation.is_some() {
                    assert!(
                        crate::runtime::read_context_guarded(&fixture.roots())
                            .unwrap()
                            .is_some()
                    );
                    let same_root = crate::OpenRequest {
                        canonical_root: fixture.root.path().to_owned(),
                        implementation_root: fixture.root.path().to_owned(),
                    };
                    assert_eq!(
                        crate::runtime::read_context_guarded(&same_root)
                            .err()
                            .unwrap()
                            .code(),
                        "runtime_workspace_mismatch"
                    );
                }
            }
            // Frozen is not Approved or selected. A WorkPackage preparation read cannot invent either.
            assert!(
                fixture
                    .work_package("preparation-context", &fixture.work_package_selector(false))
                    .is_err()
            );
            if flow == PlanSeedFlow::FrozenOnly {
                return;
            }
            // Start after the existing negative control. This is one continuous
            // wall through the final Approve CLI stdout, not a sum of phases.
            let approval_workflow_started = fixture
                .bounded_lifecycle_cli
                .as_ref()
                .map(|_| std::time::Instant::now());
            let (packets, mut receipt_consumer) = {
                let packet_output = fixture
                    .plan_output(PlanAction::ReviewPacket, &fixture.plan_selector(2))
                    .unwrap();
                let expanded = retained_directory
                    .is_none()
                    .then(|| expand_bundle(packet_output.as_json()));
                let bundle = expanded.as_ref().unwrap_or(packet_output.as_json());
                let packets = plan_seed_packet_identities(bundle);
                if retained_directory.is_some() {
                    assert_eq!(packets.len(), 4, "complete retained Plan review slots");
                }
                let consumer = (flow == PlanSeedFlow::ReceiptBound).then(|| {
                    PlanSeedReceiptConsumer::from_packet(packet_output.as_json(), &packets)
                        .expect("four first-record public Plan packets")
                });
                if consumer.is_some() {
                    fixture.setup_operations.borrow_mut().push(json!({
                        "operation":"plan_seed_receipt_bound_packet",
                        "review_state_root":packet_output.as_json()["review_state_root"],
                        "scope":"Initial expected Review root copied from this public packet; no calculated authority root."
                    }));
                }
                (packets, consumer)
            }; // Drop the complete packet before any SubmissionPrepare/ReviewRecord.
            for (index, packet) in packets.into_iter().enumerate() {
                let request = if let Some(consumer) = &mut receipt_consumer {
                    consumer.next_request(fixture.operation()).unwrap()
                } else {
                    let bindings = crate::review::input::SUBMISSION_BINDINGS
                        .into_iter()
                        .map(|key| (key.to_owned(), Value::Null))
                        .collect::<serde_json::Map<_, _>>();
                    let input = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":3,
                    "generation_id":fixture.cut().store.generation_id(),"project_id":"PROJECT","bindings":bindings,
                    "request":{"operation_epoch":fixture.operation_epoch(),"operation_id":fixture.operation(),"route":"plan_review_record",
                        "candidate_ref":{"plan_id":"P","revision":2},"packet_root":packet["packet_root"],"slot":packet["slot"],
                        "reviewer_reference":format!("independent-plan-reviewer-{index}"),"courier_reference":"review-courier",
                        "verdict":"pass","summary":"Considered this entire exact prerequisite packet",
                        "passed_obligations":packet["passed_obligations"],
                        "findings":[],"predecessor_dispositions":[],"supporting_context":[]}});
                    let mut prepared = fixture.plan(PlanAction::SubmissionPrepare, &input).unwrap();
                    assert_eq!(prepared["status"], "prepared");
                    let request = prepared["request_template"].take();
                    assert!(
                        request.is_object(),
                        "inline complete review request template"
                    );
                    drop(prepared);
                    request
                };
                let returned = fixture.plan(PlanAction::ReviewRecord, &request).unwrap();
                if let Some(consumer) = &mut receipt_consumer {
                    consumer.accept(&returned).unwrap();
                }
            }
            if let Some(consumer) = &receipt_consumer {
                assert!(consumer.complete());
            } else {
                assert_eq!(
                    fixture
                        .plan(PlanAction::Readiness, &fixture.plan_selector(2))
                        .unwrap()["readiness"]["ready"],
                    true
                );
            }
            fixture.decide(2, false);
            if let Some(cli) = &fixture.bounded_lifecycle_cli {
                fixture.setup_operations.borrow_mut().push(json!({
                    "operation":"lifecycle_plan_approve_workflow",
                    "wall_ns":cli.last_stdout.get().unwrap()
                        .duration_since(approval_workflow_started.unwrap()).as_nanos(),
                    "plan_review_flow":format!("{flow:?}"),
                    "scope":if flow == PlanSeedFlow::ReceiptBound {
                        "Continuous wall after Frozen negative control through complete Approve CLI stdout; includes four receipt-bound records, both approval preparations, the synthetic human original and normal diagnostics; readiness is checked in approval facts; no Exact or subtraction."
                    } else {
                        "Continuous wall after Frozen negative control through complete Approve CLI stdout; includes review preparation, normal intermediate diagnostics and readiness; no Exact or subtraction."
                    }
                }));
            }
            assert!(
                fixture
                    .work_package("preparation-context", &fixture.work_package_selector(false))
                    .is_err(),
                "approval alone is not selection"
            );
            let selection_workflow_started = fixture
                .bounded_lifecycle_cli
                .as_ref()
                .map(|_| std::time::Instant::now());
            fixture.decide(3, true);
            if let Some(cli) = &fixture.bounded_lifecycle_cli {
                fixture.setup_operations.borrow_mut().push(json!({
                    "operation":"lifecycle_plan_select_workflow",
                    "wall_ns":cli.last_stdout.get().unwrap()
                        .duration_since(selection_workflow_started.unwrap()).as_nanos(),
                    "scope":"Continuous decision preparation through complete Select CLI stdout; CLI serialization is already included."
                }));
            }
            let cut = fixture.cut();
            assert_eq!(
                cut.view
                    .initialized()
                    .unwrap()
                    .planning
                    .selection()
                    .unwrap()
                    .selected_plan()
                    .revision
                    .get(),
                3
            );
            assert!(
                cut.view
                    .initialized()
                    .unwrap()
                    .planning
                    .latest_approved(&keelume_model::PlanId::new("P").unwrap())
                    .is_some()
            );
            assert_eq!(
                cut.view
                    .initialized()
                    .unwrap()
                    .work_package
                    .current_records()
                    .count(),
                0
            );
        }));
        if let Err(error) = outcome {
            if retained_directory.is_some() {
                std::mem::forget(fixture);
            }
            std::panic::resume_unwind(error);
        }
        fixture
    }
    pub(crate) fn bytes(value: &Value) -> Vec<u8> {
        serde_json::to_vec(value).unwrap()
    }
    pub(crate) fn roots(&self) -> crate::OpenRequest {
        crate::OpenRequest {
            canonical_root: self.root.path().to_owned(),
            implementation_root: self
                .implementation
                .as_ref()
                .map_or(self.root.path(), tempfile::TempDir::path)
                .to_owned(),
        }
    }
    pub(crate) fn operation(&self) -> keelume_model::Sha256Digest {
        let next = self.operation.get();
        self.operation.set(next + 1);
        support::digest_number(next)
    }
    fn operation_epoch(&self) -> keelume_model::OperationEpoch {
        self.operation_epoch
            .get()
            .expect("public init epoch observed before ordinary fixture operations")
    }
    pub(crate) fn cut(&self) -> crate::planning::service::CurrentPlanSourceV2 {
        let started = self
            .bounded_lifecycle_cli
            .as_ref()
            .map(|_| std::time::Instant::now());
        let cut = crate::planning::service::CurrentPlanSourceV2::open(&self.roots()).unwrap();
        if let Some(started) = started {
            self.setup_operations.borrow_mut().push(json!({
                "operation":"lifecycle_fixture_current_cut",
                "wall_ns":started.elapsed().as_nanos(),
                "scope":"Existing fresh fixture current-owner acquisition for roots, selectors or assertions; not isolated root hashing and not an extra public endpoint."
            }));
        }
        cut
    }
    fn journal_setup_request(&self, family: &str, action: &str, bytes: &[u8]) {
        let Some(path) = &self.setup_request_journal else {
            return;
        };
        use std::io::Write;
        assert!(path.is_absolute(), "setup journal must be absolute");
        let started = self.setup_origin.elapsed().as_nanos();
        let mut line = serde_json::to_vec(&json!({
            "schema_version":1,
            "kind":"fixture-public-request",
            "family":family,
            "action":action,
            "request_json":std::str::from_utf8(bytes).unwrap()
        }))
        .unwrap();
        line.push(b'\n');
        // No create/truncate here: the benchmark owns the fresh external file.
        // A write/sync failure stops before the public operation is dispatched.
        let mut output = std::fs::OpenOptions::new()
            .append(true)
            .open(path)
            .expect("open existing setup request journal before dispatch");
        output
            .write_all(&line)
            .expect("retain exact setup request before dispatch");
        output
            .sync_all()
            .expect("sync setup request before dispatch");
        let finished = self.setup_origin.elapsed().as_nanos();
        self.setup_operations.borrow_mut().push(json!({
            "operation":"setup_request_journal",
            "family":family,"action":action,
            "started_ns":started,"finished_ns":finished,
            "duration_ns":finished-started,
            "request_bytes":bytes.len(),"journal_bytes":line.len()
        }));
    }
    fn journal_setup_outcome(
        &self,
        family: &str,
        action: &str,
        bytes: &[u8],
        wall_ns: u128,
        result: &Result<crate::AppOutput, crate::error::AppError>,
    ) {
        let Some(path) = &self.setup_outcome_journal else {
            return;
        };
        use std::io::Write;
        let request: Value = serde_json::from_slice(bytes).unwrap();
        let returned = result.as_ref().ok().map(crate::AppOutput::as_json);
        if self.retain_complete_setup_outputs {
            let returned = match result {
                Ok(output) => json!({"ok":true,"data":output.as_json()}),
                Err(error) => json!({"ok":false,"error":error}),
            };
            let mut line = serde_json::to_vec(&json!({
                "schema_version":1,"kind":"fixture-complete-public-return",
                "family":family,"action":action,"request_json":std::str::from_utf8(bytes).unwrap(),
                "returned":returned,"public_call_wall_ns":wall_ns
            }))
            .unwrap();
            line.push(b'\n');
            let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
            file.write_all(&line).unwrap();
            file.sync_all().unwrap();
            return;
        }
        // Compact known receipt first. Do not allocate/serialize the complete
        // public output merely to count bytes before preserving that outcome.
        let mut line = serde_json::to_vec(&json!({
            "schema_version":1,"kind":"fixture-public-return",
            "family":family,"action":action,"operation_id":request["operation_id"],
            "request_bytes":bytes.len(),"public_call_wall_ns":wall_ns,
            "output_bytes":null,
            "output_bytes_scope":"Not measured by receipt persistence; complete readable samples are measured separately.",
            "commit":returned.map(|value| &value["commit"]),
            "receipt":returned.map(|value| &value["receipt"]),
            "publication":returned.map(|value| &value["publication"]),
            "error":result.as_ref().err().map(|error| format!("{error:?}"))
        })).unwrap();
        line.push(b'\n');
        let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        file.write_all(&line).unwrap();
        file.sync_all().unwrap();
    }
    fn plan_output(
        &self,
        action: PlanAction,
        request: &Value,
    ) -> Result<crate::AppOutput, crate::error::AppError> {
        let encoding_started = self
            .bounded_lifecycle_cli
            .as_ref()
            .map(|_| std::time::Instant::now());
        let bytes = Self::bytes(request);
        if let Some(started) = encoding_started {
            self.setup_operations.borrow_mut().push(json!({
                "operation":"lifecycle_plan_request_encoding","action":format!("{action:?}"),
                "wall_ns":started.elapsed().as_nanos(),"bytes":bytes.len()
            }));
        }
        let parsed = if self.bounded_lifecycle_cli.is_some() {
            None
        } else {
            Some(PlanningRequestV1::from_json_v1(action, &bytes)?)
        };
        self.journal_setup_request("plan", &format!("{action:?}"), &bytes);
        let started = std::time::Instant::now();
        let result = match parsed {
            Some(parsed) => crate::planning::api::execute(self.roots(), parsed),
            None => Ok(self.bounded_lifecycle_plan_output(action, &bytes, false)),
        };
        self.journal_setup_outcome(
            "plan",
            &format!("{action:?}"),
            &bytes,
            started.elapsed().as_nanos(),
            &result,
        );
        if let (Some(checks), Ok(output)) = (&self.plan_seed_consumer_checks, &result) {
            assert_plan_seed_consumers(action, output.as_json());
            checks.borrow_mut().push(format!("{action:?}"));
        }
        result
    }
    fn bounded_lifecycle_plan_output(
        &self,
        action: PlanAction,
        bytes: &[u8],
        exact: bool,
    ) -> crate::AppOutput {
        let (group, verb, mutation) = match action {
            PlanAction::SavePlan => ("draft", "plan-save", true),
            PlanAction::Freeze => ("plan", "freeze", true),
            PlanAction::ReviewPacket => ("plan", "review-packet", false),
            PlanAction::SubmissionPrepare => ("plan", "submission-prepare", false),
            PlanAction::ReviewRecord => ("plan", "review-record", true),
            PlanAction::Readiness => ("plan", "readiness", false),
            PlanAction::ApprovalPrepare => ("plan", "approval-prepare", false),
            PlanAction::SelectionPrepare => ("plan", "selection-prepare", false),
            PlanAction::Approve => ("plan", "approve", true),
            PlanAction::Select => ("plan", "select", true),
            _ => panic!("route outside bounded Plan lifecycle"),
        };
        let result = self
            .bounded_lifecycle_output(group, verb, bytes, mutation, exact)
            .unwrap()
            .0;
        let cli = self.bounded_lifecycle_cli.as_ref().unwrap();
        if mutation && !exact {
            assert_eq!(result.as_json()["commit"], "committed");
            assert!(result.as_json()["receipt"].is_object());
            cli.originals.borrow_mut().push((
                action,
                bytes.to_vec(),
                result.as_json()["receipt"].clone(),
            ));
        }
        result
    }

    pub(crate) fn bounded_lifecycle_output(
        &self,
        group: &str,
        verb: &str,
        bytes: &[u8],
        mutation: bool,
        exact: bool,
    ) -> Result<(crate::AppOutput, Value), crate::error::AppError> {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let cli = self.bounded_lifecycle_cli.as_ref().unwrap();
        assert!(!exact || mutation);
        let family = match group {
            "draft" | "plan" => "plan",
            other => other,
        };
        let request: Value = serde_json::from_slice(bytes).unwrap();
        let request_original = if let Some(journal) = &self.setup_request_journal {
            json!({"path":journal,"encoding":"seed_request_jsonl","family":family,
                "transport_action":verb,"operation_id":request["operation_id"],
                "request_bytes_digest":support::digest_bytes(bytes)})
        } else {
            json!({"path":cli.retain(&format!("{family}-request.json"), bytes),
                "encoding":"complete_json"})
        };
        let mut command = Command::new(&cli.binary);
        command
            .arg("--project-root")
            .arg(self.root.path())
            .arg("--implementation-root")
            .arg(self.root.path())
            .arg("--json")
            .args([group, verb, "--request", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let started = std::time::Instant::now();
        let mut child = command.spawn().expect("spawn bound lifecycle child");
        child.stdin.take().unwrap().write_all(bytes).unwrap();
        let output = child
            .wait_with_output()
            .expect("complete lifecycle child output");
        let finished = std::time::Instant::now();
        cli.last_stdout.set(Some(finished));
        // Preserve complete originals before decoding or asserting success.
        let stdout = cli.retain(&format!("{family}-stdout.json"), &output.stdout);
        let stderr = cli.retain(&format!("{family}-stderr.txt"), &output.stderr);
        let decoded = serde_json::from_slice::<Value>(&output.stdout);
        let app_child = decoded
            .as_ref()
            .ok()
            .is_some_and(|value| value["observation"]["execution"] == "production_app_child");
        let child = decoded.as_ref().ok().map(|value| &value["observation"]);
        let child_observation = child.map(|child| json!({
            "execution":child["execution"],"completed":child["completed"],
            "operation_succeeded":child["operation_succeeded"],
            "public_operation_ns":child["public_operation_ns"],"output_bytes":child["output_bytes"],
            "request_bytes":child["request_bytes"],"boundary":child["boundary"],
            "readback":if child["readback"].is_null() { Value::Null } else {
                json!({"public_read_ns":child["readback"]["public_read_ns"],
                    "output_bytes":child["readback"]["output_bytes"],"matched":child["readback"]["matched"]})
            },
            "original":"Complete input/output/error/readback remain in the named request/stdout/stderr originals."
        }));
        let observation = json!({
            "operation":if family == "plan" { "lifecycle_plan_cli".to_owned() } else { format!("lifecycle_{family}_child") },
            "execution":if app_child { "production_app_child" } else { "production_cli" },
            "child_observation":child_observation,"request":request_original,
            "group":group,"action":verb,
            "exact":exact,"mutation":mutation,
            "operation_id":request["operation_id"],"request_bytes":bytes.len(),
            "request_journal":self.setup_request_journal,
            "cli_wall_ns":finished.duration_since(started).as_nanos(),
            "stdout":stdout,"stderr":stderr,
            "stdout_bytes":output.stdout.len(),"stderr_bytes":output.stderr.len(),
            "exit_code":output.status.code(),"success":output.status.success(),
            "receipt":decoded.as_ref().ok().map(|value| &value["data"]["receipt"]),
            "publication":decoded.as_ref().ok().map(|value| &value["data"]["publication"]),
            "decode_error":decoded.as_ref().err().map(ToString::to_string),
            "scope":if app_child {
                "Complete normal-release App child process capture. The child separately reports public API and readback intervals. Parent encoding, journals and diagnostic pretty are caller work."
            } else {
                "Prepared request bytes through complete --json subprocess output; includes CLI serialization, excludes original-file persistence. Never add a second pretty timer."
            }
        });
        cli.retain(
            &format!("{family}-child-observation.json"),
            &serde_json::to_vec_pretty(&observation).unwrap(),
        );
        self.setup_operations.borrow_mut().push(observation.clone());
        let mut envelope = decoded.unwrap_or_else(|error| {
            json!({
                "ok":false,"error":{"code":"child_response_unreadable","detail":error.to_string()}
            })
        });
        if !output.status.success() || envelope["ok"] != true {
            use crate::error::{AppError, AppErrorSource, CommittedPublication, WriteObservation};
            let child_error = &envelope["error"];
            let mut error = AppError::new(
                AppErrorSource::Cli,
                child_error["code"]
                    .as_str()
                    .unwrap_or("lifecycle_child_failed"),
                json!({"observation":observation,"child_error":child_error,"child_data_is_null":envelope["data"].is_null()}),
                "Bound child failed; retained output is the original observation",
            )
            .with_stage("bounded_lifecycle_child");
            let write = match child_error["write_observation"].as_str() {
                Some("not_started") => Some(WriteObservation::NotStarted),
                Some("may_have_written") => Some(WriteObservation::MayHaveWritten),
                Some("data_sync_confirmed") => Some(WriteObservation::DataSyncConfirmed),
                Some("append_confirmed") => Some(WriteObservation::AppendConfirmed),
                Some("historical_match") => Some(WriteObservation::HistoricalMatch),
                _ => mutation.then_some(WriteObservation::MayHaveWritten),
            };
            if let Some(write) = write {
                error = error.with_write_observation(write);
            }
            if let Some(receipt) = child_error["committed"].get("receipt") {
                let publication = match child_error["committed"]["publication"].as_str() {
                    Some("recovery_required") => CommittedPublication::RecoveryRequired,
                    Some("visibility_unknown") => CommittedPublication::VisibilityUnknown,
                    _ => return Err(error),
                };
                error = error.with_committed_response(receipt.clone(), publication);
            }
            return Err(error);
        }
        assert!(envelope["data"].is_object());
        Ok((crate::AppOutput::new(envelope["data"].take()), observation))
    }

    pub(crate) fn bounded_lifecycle_plan_exact(&self) {
        let cli = self.bounded_lifecycle_cli.as_ref().unwrap();
        let originals = cli.originals.borrow().clone();
        assert!(!originals.is_empty());
        for (action, bytes, receipt) in originals {
            let before = current_segment_tip(self.root.path());
            let retry_request = cli.retain("plan-deferred-exact-request.json", &bytes);
            self.setup_operations.borrow_mut().push(json!({
                "operation":"lifecycle_plan_exact_request",
                "action":format!("{action:?}"),
                "request":retry_request,
                "request_bytes":bytes.len()
            }));
            let output = self.bounded_lifecycle_plan_output(action, &bytes, true);
            assert_eq!(output.as_json()["commit"], "committed");
            assert_eq!(output.as_json()["receipt"], receipt);
            assert_eq!(
                output.as_json()["publication"],
                json!({"status":"historical"})
            );
            assert_eq!(
                current_segment_tip(self.root.path()),
                before,
                "deferred Plan Exact must not append"
            );
            self.setup_operations.borrow_mut().push(json!({
                "operation":"lifecycle_plan_exact_assertions",
                "action":format!("{action:?}"),"same_receipt":true,"zero_append":true
            }));
        }
    }

    fn plan(&self, action: PlanAction, request: &Value) -> Result<Value, crate::error::AppError> {
        if self.setup_outcome_journal.is_some() {
            return self.plan_output(action, request).map(|output| output.value);
        }
        self.plan_output(action, request)
            .map(|output| expand_bundle(output.as_json()))
    }
    pub(crate) fn use_lifecycle_child_for_work_package_calls(&mut self) {
        assert!(
            self.bounded_lifecycle_cli.is_some(),
            "bound lifecycle child required"
        );
        self.work_package_calls_use_lifecycle_child = true;
    }

    pub(crate) fn work_package_wire(
        &self,
        action: &str,
        request: &Value,
    ) -> Result<crate::AppOutput, crate::error::AppError> {
        let bytes = Self::bytes(request);
        let original = self
            .bounded_lifecycle_cli
            .as_ref()
            .filter(|_| !self.work_package_calls_use_lifecycle_child)
            .map(|cli| cli.retain("work_package-preparation-request.json", &bytes));
        self.journal_setup_request("work_package", action, &bytes);
        let started = std::time::Instant::now();
        let result = if self.work_package_calls_use_lifecycle_child {
            let mutation = matches!(
                action,
                "save"
                    | "freeze"
                    | "revise"
                    | "revise-frozen"
                    | "review-record"
                    | "review-correct"
                    | "approve"
            );
            self.bounded_lifecycle_output("work_package", action, &bytes, mutation, false)
                .map(|(output, _)| output)
        } else {
            crate::work_package_spec::live::execute_json(self.roots(), action, &bytes)
        };
        let wall_ns = started.elapsed().as_nanos();
        self.journal_setup_outcome("work_package", action, &bytes, wall_ns, &result);
        if let Some(cli) = self
            .bounded_lifecycle_cli
            .as_ref()
            .filter(|_| !self.work_package_calls_use_lifecycle_child)
        {
            let pretty_started = std::time::Instant::now();
            let readable = match &result {
                Ok(output) => serde_json::to_vec_pretty(output.as_json()).unwrap(),
                Err(error) => serde_json::to_vec_pretty(&json!({
                    "error":format!("{error:?}"),
                    "committed_response":error.committed_response(),
                    "write_observation":error.write_observation()
                }))
                .unwrap(),
            };
            let pretty_ns = pretty_started.elapsed().as_nanos();
            let output = cli.retain("work_package-preparation-output.json", &readable);
            let observation = json!({
                "operation":"lifecycle_work_package_fixture_preparation","action":action,
                "request":original,"output":output,"app_wall_ns":wall_ns,
                "output_pretty_ns":pretty_ns,"output_bytes":readable.len(),
                "success":result.is_ok(),
                "scope":"Existing fixture public preparation/packet call, separate from the measured mutation. Includes the seed's existing expected negative preparation controls."
            });
            cli.retain(
                "work_package-preparation-observation.json",
                &serde_json::to_vec_pretty(&observation).unwrap(),
            );
            self.setup_operations.borrow_mut().push(observation);
        }
        result
    }
    pub(crate) fn work_package(
        &self,
        action: &str,
        request: &Value,
    ) -> Result<Value, crate::error::AppError> {
        if self.setup_outcome_journal.is_some() && !self.retain_complete_setup_outputs {
            return self
                .work_package_wire(action, request)
                .map(|output| output.value);
        }
        self.work_package_wire(action, request).map(|output| {
            let mut value = output.as_json().clone();
            if let Some(facts) = value.get("facts") {
                value["facts"] = work_package_fixture_facts(facts);
            }
            value
        })
    }
    fn plan_selector(&self, revision: u64) -> Value {
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"generation_id":self.cut().store.generation_id(),
            "project_id":"PROJECT","candidate_ref":{"plan_id":"P","revision":revision}})
    }
    pub(crate) fn work_package_selector(&self, readiness: bool) -> Value {
        self.work_package_selector_for(&data::work_package_id(0), readiness)
    }
    pub(crate) fn work_package_selector_for(
        &self,
        work_package: &keelume_model::WorkPackageId,
        readiness: bool,
    ) -> Value {
        let cut = self.cut();
        let mut value = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "generation_id":cut.store.generation_id(),"project_id":"PROJECT"});
        if readiness {
            value["work_package_spec_ref"] = json!(
                cut.view
                    .initialized()
                    .unwrap()
                    .work_package
                    .latest(work_package)
                    .unwrap()
                    .reference()
            );
        } else {
            value["work_package_id"] = json!(work_package);
        }
        value
    }
    fn decide(&self, revision: u64, select: bool) {
        self.decide_named_plan("P", revision, select);
    }
    pub(crate) fn decide_named_plan(&self, plan_id: &str, revision: u64, select: bool) {
        self.try_decide_named_plan(plan_id, revision, select)
            .unwrap();
    }
    pub(crate) fn try_decide_named_plan(
        &self,
        plan_id: &str,
        revision: u64,
        select: bool,
    ) -> Result<Value, crate::error::AppError> {
        let proposal_started = self
            .bounded_lifecycle_cli
            .as_ref()
            .map(|_| std::time::Instant::now());
        let prepare = if select {
            PlanAction::SelectionPrepare
        } else {
            PlanAction::ApprovalPrepare
        };
        let mut input = self.plan_selector(revision);
        input["candidate_ref"]["plan_id"] = json!(plan_id);
        let mut facts = self.plan(prepare, &input).unwrap();
        assert_eq!(facts["status"], "facts_only");
        if !select {
            assert_eq!(
                facts["facts"]["review"]["readiness"]["ready"], true,
                "fresh approval facts independently establish readiness"
            );
        }
        let Value::Object(mut request) = facts["bindings"].take() else {
            panic!("inline complete decision bindings");
        };
        request.insert("operation_id".into(), json!(self.operation()));
        request.insert("actor_reference".into(), json!("decision-human"));
        request.insert("confirmation".into(), json!({"actor_reference":"decision-human","statement":"Transmit exact prerequisite decision"}));
        request.insert("observed_revocations".into(), json!([]));
        request.insert("decision".into(), json!({"authority":"human","transport":"direct","original":{
            "decision_id":self.operation(),"actor_reference":"decision-human","subject_root":null,
            "statement":"Accept complete disclosed commitments","source_reference":"fixture://human-original",
            "original_text":"I accept this exact complete Plan prerequisite, its lineage, delta and disclosed commitment dispositions in this test fixture.",
            "permitted_couriers":null}}));
        let preparation = &facts["facts"]["preparation"];
        let reuse = if select {
            preparation["reusable_approval_dispositions"].clone()
        } else {
            Value::Null
        };
        let before = preparation["delta"]["changed_before"].as_array().unwrap();
        let after = preparation["delta"]["changed_after"].as_array().unwrap();
        request.insert("commitment_dispositions".into(), if !reuse.is_null() || (before.is_empty() && after.is_empty()) { json!([]) } else {
            json!([{"before_sources":before,"after_sources":after,"relation":if before.is_empty() {"add"} else if after.is_empty() {"remove"} else {"change"},
                "reason":"The original human decision covers the complete disclosed commitment group","human_decision":null}])
        });
        if select {
            request.insert("approved_disposition_source".into(), reuse);
        }
        drop(facts);
        input["request"] = Value::Object(request);
        let mut prepared = self.plan(prepare, &input).unwrap();
        assert_eq!(prepared["status"], "prepared");
        let request = prepared["proposal"]["request_template"].take();
        assert!(
            request.is_object(),
            "inline complete decision request template"
        );
        drop(prepared);
        drop(input);
        if let Some(started) = proposal_started {
            self.setup_operations.borrow_mut().push(json!({
                "operation":"lifecycle_plan_decision_proposal",
                "action":if select {"select"} else {"approve"},
                "wall_ns":started.elapsed().as_nanos(),
                "scope":"Existing public preparation, actual synthetic human original and complete request Value; nested CLI observations are not additive."
            }));
        }
        let retained = self.setup_outcome_journal.is_some();
        let started = self.setup_origin.elapsed().as_nanos();
        let outcome = self.plan(
            if select {
                PlanAction::Select
            } else {
                PlanAction::Approve
            },
            &request,
        );
        // These bytes were only counted, never retained. Ordinary fixtures
        // keep their original expanded+pretty measurement; retained seed
        // decisions explicitly leave bytes unmeasured. The first correction's
        // full read-after/pretty original is a separate, unchanged endpoint.
        let readable = if retained {
            None
        } else {
            outcome
                .as_ref()
                .ok()
                .map(|value| serde_json::to_vec_pretty(value).unwrap())
        };
        let finished = self.setup_origin.elapsed().as_nanos();
        self.setup_operations.borrow_mut().push(
            json!({"operation":if select {"plan_select"} else {"plan_approve"},
            "started_ns":started,"finished_ns":finished,"duration_ns":finished-started,
            "status":if outcome.is_ok() {"passed"} else {"failed"},
            "cause":outcome.as_ref().err().map(|error| format!("{error:?}")),
            "output_bytes":readable.as_ref().map(Vec::len),
            "output_bytes_scope":if retained {"unmeasured-no-decision-pretty-v1"} else {"complete-expanded-decision-pretty-v1"},
            "timing_scope":if retained {"retained-plan-call-and-journals-no-pretty-v1"} else {"expanded-plan-call-and-pretty-v1"},
            "consumer_oracle_included":self.plan_seed_consumer_checks.is_some()}),
        );
        outcome
    }
    pub(crate) fn next_work_package(&self, freeze: bool) -> Value {
        self.next_work_package_for(&data::work_package_id(0), freeze)
    }
    pub(crate) fn next_work_package_for(
        &self,
        work_package: &keelume_model::WorkPackageId,
        freeze: bool,
    ) -> Value {
        let cut = self.cut();
        let selector = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "generation_id":cut.store.generation_id(),"project_id":"PROJECT","work_package_id":work_package});
        let preparation = if self.setup_outcome_journal.is_some()
            && !self.retain_complete_setup_outputs
        {
            assert!(
                !freeze
                    && cut
                        .view
                        .initialized()
                        .unwrap()
                        .work_package
                        .latest(work_package)
                        .is_none(),
                "retained seed authors only its initial Draft from wire; later coordinates use a fresh cut"
            );
            let output = self
                .work_package_wire("preparation-context", &selector)
                .unwrap();
            let facts = &output.as_json()["facts"];
            let sources = facts["required_sources"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| {
                    let pointer = row["$ref"].as_str().expect("public Plan-source reference");
                    assert_eq!(row.as_object().unwrap().len(), 1);
                    assert!(
                        pointer.starts_with("/common/plan_facts/")
                            && pointer.contains("/facts/commitment_sources/")
                    );
                    let source = facts.pointer(pointer).unwrap();
                    assert!(source["id"].is_string());
                    json!({"id":source["id"]})
                })
                .collect::<Vec<_>>();
            let definitions = facts["formal_context"]["responsibilities"]["definitions"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| {
                    assert!(row["id"].is_string());
                    json!({"id":row["id"]})
                })
                .collect::<Vec<_>>();
            // These are exactly the public IDs consumed by candidate authoring
            // below, not a replacement product facts/admission representation.
            json!({"facts":{"plan_ref":facts["plan_ref"],"selection_event_digest":facts["selection_event_digest"],
                "required_sources":sources,"formal_context":{"responsibilities":{"definitions":definitions}}}})
        } else {
            self.work_package("preparation-context", &selector).unwrap()
        };
        let owners = cut.view.initialized().unwrap();
        let latest = owners.work_package.latest(work_package);
        let mut request = if let Some(latest) = latest {
            candidate_input(latest, cut.store.generation_id(), self.operation_epoch())
        } else {
            // Pure declaration data only; no legacy history/context/qualification.
            let mut candidate = serde_json::to_value(
                crate::test_support::work_package_spec::candidate(1, DeclarationState::Draft),
            )
            .unwrap();
            candidate["work_package_id"] = json!(work_package);
            let selected = owners.planning.selected_approved().unwrap();
            let requirements = selected
                .approval()
                .candidate()
                .unwrap()
                .requirements
                .iter()
                .filter(|row| &row.owner_work_package_id == work_package)
                .map(|row| json!(row.id))
                .collect::<Vec<_>>();
            candidate["owned_requirements"] = json!(requirements);
            candidate["acceptance"][0]["requirement_ids"] = json!(requirements);
            candidate
                .as_object_mut()
                .unwrap()
                .remove("semantic_inventory");
            let sources = preparation["facts"]["required_sources"].as_array().unwrap();
            assert!(!sources.is_empty());
            let basis = sources
                .iter()
                .map(|source| json!({"kind":"plan_source","source_id":source["id"]}))
                .collect::<Vec<_>>();
            candidate["behavior_contract"] = json!({"version":1,
                "scenarios":[{"id":"S1","preconditions":["Required original inputs available"],"action":"Apply the scoped change",
                    "outcome":"All declared source obligations retain an observable witness","basis":basis,
                    "acceptance_ids":["AC-1"],"verification_ids":["V-1"],"effects":["mutation","error","receipt"]}],
                "sources":sources.iter().map(|source| json!({"source_id":source["id"],"applicability":{"kind":"applicable","scenario_ids":["S1"]}})).collect::<Vec<_>>(),
                "decisions":{"kind":"applicable","decisions":[{"id":"D1","statement":"Preserve the original outcome",
                    "partitions":[{"id":"P1","statement":"Original result","scenario_ids":["S1"]},{"id":"P2","statement":"Same scenario also witnesses preservation","scenario_ids":["S1"]}]}]},
                "interactions":{"kind":"applicable","selection_rationale":"One declared decision participates in the retained guarantee",
                    "interactions":[{"id":"I1","statement":"The original result remains observable","participant_partition_ids":["P1"],"scenario_ids":["S1"],"verification_ids":["V-1"]}]},
                "external_bases":[],"existing_behavior_bases":[],"method_limits":[],"unfinished_capabilities":[]});
            let bindings = preparation["facts"]["formal_context"]["responsibilities"]["definitions"].as_array().unwrap().iter()
                .map(|definition| json!({"definition_id":definition["id"],"verification_ids":["V-1"]})).collect::<Vec<_>>();
            assert!(!bindings.is_empty());
            json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"generation_id":cut.store.generation_id(),"project_id":"PROJECT",
                "operation_epoch":self.operation_epoch(),
                "actor_reference":"work_package-courier","author_reference":"work_package-author-1",
                "confirmation":{"actor_reference":"work_package-courier","statement":"Publish exact complete WorkPackage candidate"},
                "plan_ref":preparation["facts"]["plan_ref"],"selection_event_digest":preparation["facts"]["selection_event_digest"],
                "candidate":candidate,"risk":{"flags":["false_green"],"rationale":"The declared receipt guarantee retains the objective false-green lower bound"},
                "milestone_bindings":bindings,"markdown_body":"# Exact WorkPackage original\r\nRetain line endings.\n","additional_contributions":[]})
        };
        request.as_object_mut().unwrap().remove("approval");
        request.as_object_mut().unwrap().remove("baseline_change");
        if latest.is_some_and(|row| row.candidate().state == DeclarationState::Approved) {
            request["evolution"] =
                json!({"baseline_approved":latest.unwrap().reference(),"equivalences":[]});
            request["plan_ref"] = preparation["facts"]["plan_ref"].clone();
            request["selection_event_digest"] =
                preparation["facts"]["selection_event_digest"].clone();
        }
        request["operation_id"] = json!(self.operation());
        request["route"] = json!(if freeze {
            "work_package_freeze"
        } else {
            "work_package_save_draft"
        });
        request["expected_work_package_root"] = json!(owners.work_package.root());
        request["expected_planning_root"] = json!(owners.planning.root());
        request["workspace_binding_digest"] =
            json!(crate::planning::service::declared_binding_digest(&cut.authority).unwrap());
        request["previous"] = latest.map_or(Value::Null, |row| json!(row.reference()));
        request["candidate"]["revision"] =
            json!(latest.map_or(1, |row| row.candidate().revision.get() + 1));
        request["candidate"]["state"] = json!(if freeze { "frozen" } else { "draft" });
        request
    }
    fn query(&self, request: &Value) -> Result<Value, crate::error::AppError> {
        crate::planning::api::query_operation_json(self.roots(), &Self::bytes(request))
            .map(|output| output.as_json().clone())
    }
    fn history(
        &self,
        kind: &str,
        limit: u64,
        continuation: Value,
    ) -> Result<Value, crate::error::AppError> {
        let input = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"generation_id":self.cut().store.generation_id(),
            "project_id":"PROJECT","kind":kind,"limit":limit,"continuation":continuation});
        crate::query::history_json(self.roots(), &Self::bytes(&input))
            .map(|output| output.as_json().clone())
    }
    pub(crate) fn authority_bytes(
        &self,
    ) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> {
        fn visit(
            root: &std::path::Path,
            path: &std::path::Path,
            output: &mut std::collections::BTreeMap<std::path::PathBuf, Vec<u8>>,
        ) {
            let metadata = std::fs::symlink_metadata(path).unwrap();
            let key = path.strip_prefix(root).unwrap().to_owned();
            if metadata.is_dir() {
                output.insert(key, Vec::new());
                for item in std::fs::read_dir(path).unwrap() {
                    visit(root, &item.unwrap().path(), output);
                }
            } else if metadata.file_type().is_symlink() {
                output.insert(
                    key,
                    std::fs::read_link(path)
                        .unwrap()
                        .as_os_str()
                        .as_encoded_bytes()
                        .to_vec(),
                );
            } else {
                output.insert(key, std::fs::read(path).unwrap());
            }
        }
        let mut output = std::collections::BTreeMap::new();
        visit(
            self.root.path(),
            &self.root.path().join(".keelume"),
            &mut output,
        );
        output
    }
    fn prepare_candidate(
        &self,
        value: &Value,
    ) -> Result<
        keelume_engine::work_package_spec::live::PreparedWorkPackageCurrentV2,
        crate::error::AppError,
    > {
        let request = WorkPackageCandidateRequestV1::from_json(&Self::bytes(value))?;
        let mut cut = self.cut();
        let time = request
            .requires_decision_time()
            .then(crate::mutation::current_admission_time)
            .transpose()?;
        crate::mutation::prepare_current_work_package_candidate(
            &cut.store,
            &mut cut.view,
            cut.authority.binding(),
            &request,
            time,
        )
    }
    fn draft(
        owner: &keelume_engine::work_package_spec::live::PreparedWorkPackageCurrentV2,
    ) -> keelume_store::artifact::ArtifactDraft {
        keelume_store::artifact::ArtifactDraft {
            protocol: keelume_model::NG_PROTOCOL.into(),
            generation_id: owner.request().generation_id().clone(),
            work_package_candidate_publication: Some(owner.publication_binding().unwrap()),
            plan_candidate_publication: None,
            project_init: None,
            payload: owner.declaration(),
            semantic_json: owner.semantic_json().clone(),
            markdown_body: owner.markdown_body().to_owned(),
        }
    }
    fn event(
        &self,
        operation: &keelume_model::event::OperationKey,
    ) -> keelume_store::current_state::ResolvedCurrentEventV1 {
        let cut = self.cut();
        cut.store
            .lookup_current_operation_v2(
                &cut.view.source,
                &keelume_model::event::OperationAddress::Public(operation.clone()),
            )
            .unwrap()
            .expect("genuine committed operation")
    }
    fn work_package_candidate_count(&self) -> usize {
        self.history("work_package", 10_000, Value::Null).unwrap()["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| {
                matches!(
                    row["route"].as_str(),
                    Some(
                        "work_package_save_draft"
                            | "work_package_freeze"
                            | "work_package_revise_frozen"
                            | "work_package_approve"
                    )
                )
            })
            .count()
    }
}

impl Fixture {
    fn freeze_work_package(&self) {
        self.work_package("save", &self.next_work_package(false))
            .unwrap();
        self.work_package("freeze", &self.next_work_package(true))
            .unwrap();
    }
    pub(crate) fn work_package_packet(&self, slot: &str) -> Value {
        self.work_package_packet_for(&data::work_package_id(0), slot)
    }
    pub(crate) fn work_package_packet_for(
        &self,
        work_package: &keelume_model::WorkPackageId,
        slot: &str,
    ) -> Value {
        let response = self
            .work_package(
                "review-packet",
                &self.work_package_selector_for(work_package, true),
            )
            .unwrap();
        response["facts"]["packets"]
            .as_array()
            .unwrap()
            .iter()
            .find(|facts| facts["packet"]["slot"] == slot)
            .unwrap()
            .clone()
    }
    fn work_package_packet_oracle(&self, slot: &str) -> Value {
        let response = self
            .work_package_wire("review-packet", &self.work_package_selector(true))
            .unwrap();
        let facts = expand_work_package_facts_oracle(&response.as_json()["facts"]);
        facts["packets"]
            .as_array()
            .unwrap()
            .iter()
            .find(|facts| facts["packet"]["slot"] == slot)
            .unwrap()
            .clone()
    }
    pub(crate) fn review_proposal(&self, slot: &str, reviewer: &str, correct: bool) -> Value {
        self.review_proposal_for(&data::work_package_id(0), slot, reviewer, correct)
    }
    pub(crate) fn review_proposal_for(
        &self,
        work_package: &keelume_model::WorkPackageId,
        slot: &str,
        reviewer: &str,
        correct: bool,
    ) -> Value {
        let facts = self.work_package_packet_for(work_package, slot);
        let packet = &facts["packet"];
        let inherited = facts["predecessor_findings"].as_array().unwrap();
        let mut value = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
            "operation_epoch":self.operation_epoch(),
            "generation_id":self.cut().store.generation_id(),"project_id":"PROJECT",
            "operation_id":self.operation(),"route":if correct {"work_package_review_correct"} else {"work_package_review_record"},
            "workspace_binding_digest":null,"candidate_ref":packet["candidate_ref"],"candidate_root":null,
            "participant_basis_root":null,"coverage_root":null,"packet_root":packet["packet_root"],"slot":slot,
            "reviewer_reference":reviewer,"courier_reference":"work_package-review-courier",
            "expected_planning_root":null,"expected_work_package_root":null,"predecessor_batch_root":null,
            "verdict":if inherited.is_empty() {"pass"} else {"changes_requested"},
            "summary":"Independent complete WorkPackage packet judgment",
            "passed_obligations":packet["obligations"].as_array().unwrap().iter().map(|row|
                json!({"obligation_key":row["key"],"obligation_root":row["obligation_root"]})).collect::<Vec<_>>(),
            "findings":[],"predecessor_dispositions":inherited.iter().map(|row| json!({
                "decision":"open","finding_root":row["finding"]["finding_root"],"obligation_key":row["finding"]["obligation_key"],
                "source_slot":row["finding"]["source_slot"],"disposition_slot":row["disposition_slot"]})).collect::<Vec<_>>(),
            "supporting_originals":[]});
        if let Some(evolution) = packet.get("evolution") {
            value["review_strategy"] = json!({"mode":"full","interaction_dispositions":
                evolution["interactions"].as_array().unwrap().iter().map(|impact|json!({
                    "impact_root":impact["impact_root"],"judgment":"unknown",
                    "reason":"Full fresh review does not claim locality from equal guarantee roots"
                })).collect::<Vec<_>>()});
        }
        if correct {
            value["previous_result_root"] =
                facts["current_result"]["result"]["result_root"].clone();
            value["correction_reason"] =
                json!("Reconsider the exact saved result with complete predecessor dispositions");
        }
        value
    }
    pub(crate) fn prepare_work_package_review(&self, proposal: &Value) -> Value {
        // submission-prepare also carries current_applicability. Keep its
        // complete wire alive only for this producer/oracle call; do not
        // recursively expand the repeated bases in the retained large seed.
        let wire = self.setup_outcome_journal.is_some().then(|| {
            self.work_package_wire("submission-prepare", proposal)
                .unwrap()
        });
        let expanded = wire
            .is_none()
            .then(|| self.work_package("submission-prepare", proposal).unwrap());
        let output = wire
            .as_ref()
            .map(crate::AppOutput::as_json)
            .or(expanded.as_ref())
            .unwrap();
        let facts = &output["facts"];
        let request = facts["request"].clone();
        let mut semantics = request.clone();
        assert!(
            semantics
                .as_object_mut()
                .unwrap()
                .remove("courier_reference")
                .is_some()
        );
        let open = &facts["prepared_result"]["open_findings"];
        let roots = open
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["finding"]["finding_root"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert!(roots.windows(2).all(|pair| pair[0] < pair[1]));
        assert_eq!(
            facts["prepared_result"]["result_root"],
            oracle_work_package_h(
                "keelume.work_package.review-result.v2",
                json!({"packet_root":request["packet_root"],
                "request_semantics":semantics,"open_findings":open})
            )
        );
        request
    }
    pub(crate) fn record_work_package_review(&self, proposal: &Value) -> (Value, Value) {
        let request = self.prepare_work_package_review(proposal);
        let action = if request["route"] == "work_package_review_correct" {
            "review-correct"
        } else {
            "review-record"
        };
        let result = self.work_package(action, &request).unwrap();
        (request, result)
    }
    fn pass_work_package_reviews(&self) {
        self.pass_work_package_reviews_for(&data::work_package_id(0));
    }
    pub(crate) fn pass_work_package_reviews_for(
        &self,
        work_package: &keelume_model::WorkPackageId,
    ) {
        let facts = self
            .work_package(
                "review-packet",
                &self.work_package_selector_for(work_package, true),
            )
            .unwrap();
        for packet in facts["facts"]["packets"].as_array().unwrap() {
            let slot = packet["packet"]["slot"].as_str().unwrap();
            self.record_work_package_review(&self.review_proposal_for(
                work_package,
                slot,
                &format!("work_package-reviewer-{slot}"),
                false,
            ));
        }
        assert_eq!(
            self.work_package(
                "readiness",
                &self.work_package_selector_for(work_package, true)
            )
            .unwrap()["facts"]["ready"],
            true
        );
    }
    pub(crate) fn work_package_approval(&self, actor: &str, decision: Value) -> Value {
        self.work_package_approval_for(&data::work_package_id(0), actor, decision)
    }
    pub(crate) fn work_package_approval_for(
        &self,
        work_package: &keelume_model::WorkPackageId,
        actor: &str,
        decision: Value,
    ) -> Value {
        let mut selector = self.work_package_selector_for(work_package, true);
        selector["request"] = Value::Null;
        let facts = self.work_package("approval-prepare", &selector).unwrap();
        let mut request = facts["facts"]["request_template"].clone();
        assert_eq!(request["operation_epoch"], facts["operation_epoch"]);
        assert!(
            request["operation_epoch"]
                .as_u64()
                .is_some_and(|epoch| epoch > 0)
        );
        if let Some(evolution) = facts["facts"]
            .get("evolution")
            .filter(|value| !value.is_null())
        {
            let before = evolution["commitment_delta"]["changed_before"]
                .as_array()
                .unwrap();
            let after = evolution["commitment_delta"]["changed_after"]
                .as_array()
                .unwrap();
            request["approval"]["evolution_basis"]["commitment_dispositions"] = if before.is_empty()
                && after.is_empty()
            {
                json!([])
            } else {
                json!([{"before_sources":before,"after_sources":after,
                    "relation":if before.is_empty() {"add"} else if after.is_empty() {"remove"} else {"change"},
                    "reason":"The actual human decision explicitly covers this complete cumulative commitment group",
                    "human_decision":null}])
            };
        }
        request["operation_id"] = json!(self.operation());
        request["actor_reference"] = json!(actor);
        request["confirmation"] = json!({"actor_reference":actor,"statement":"Transmit the retained exact WorkPackage approval decision"});
        request["approval"]["decision"] = decision;
        selector["request"] = request;
        let prepared = self.work_package("approval-prepare", &selector).unwrap();
        assert_eq!(
            prepared["facts"]["preparation"]["request_template"]["operation_epoch"],
            prepared["operation_epoch"]
        );
        prepared["facts"]["request"].clone()
    }
    pub(crate) fn human_work_package_decision(
        &self,
        maker: &str,
        transport: &str,
        couriers: Value,
    ) -> Value {
        json!({"authority":"human","transport":transport,"original":{
            "decision_id":self.operation(),"actor_reference":maker,"subject_root":null,
            "statement":"Approve these exact complete WorkPackage commitments",
            "source_reference":"fixture://human-work_package-original",
            "original_text":"I approve the exact disclosed WorkPackage candidate, its reviewed obligations and retained Findings.\r\n",
            "permitted_couriers":couriers}})
    }
    fn assert_work_package_refused(&self, action: &str, request: &Value) {
        let before = self.authority_bytes();
        let error = self.work_package(action, request).unwrap_err();
        assert!(error.committed_response().is_none(), "{error:?}");
        assert_eq!(
            self.authority_bytes(),
            before,
            "refusal changed canonical/runtime: {error:?}"
        );
    }
}

#[test]
fn public_work_package_review_correct_revise_approve_keeps_findings_and_complete_originals() {
    use keelume_model::current::{BeforeRoots, profile::CurrentOwner};

    let fixture = Fixture::new();
    fixture.freeze_work_package();
    let frozen_selector = fixture.work_package_selector(true);
    let packet = fixture.work_package_packet("decomposition_primary");
    let removed = packet["packet"]["obligations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| {
            row["key"]["kind"] == "behavior"
                && row["key"]["key"]["kind"] == "partition"
                && row["key"]["key"]["id"] == "P2"
        })
        .unwrap()
        .clone();
    let supported = packet["packet"]["obligations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| {
            row["key"]["kind"] == "behavior"
                && row["key"]["key"]["kind"] == "partition"
                && row["key"]["key"]["id"] == "P1"
        })
        .unwrap()
        .clone();
    let mut negative =
        fixture.review_proposal("decomposition_primary", "work_package-reviewer-A", false);
    negative["passed_obligations"]
        .as_array_mut()
        .unwrap()
        .retain(|row| {
            row["obligation_key"] != removed["key"] && row["obligation_key"] != supported["key"]
        });
    negative["findings"] = json!([{"obligation_key":removed["key"],"obligation_root":removed["obligation_root"],
        "severity":"major","summary":"This extra partition needs correction and authority review","required_risk_flags":["authority"]},
        {"obligation_key":supported["key"],"obligation_root":supported["obligation_root"],
        "severity":"minor","summary":"The bounded original segments for this partition require explicit review","required_risk_flags":["authority"]}]);
    negative["verdict"] = json!("changes_requested");
    let before_prepare = fixture.authority_bytes();
    let prepared = fixture.prepare_work_package_review(&negative);
    assert_eq!(fixture.authority_bytes(), before_prepare);
    for (key, value) in [
        ("reviewer_reference", json!("work_package-author-1")),
        ("candidate_root", json!(fixture.operation())),
        ("expected_work_package_root", json!(fixture.operation())),
        ("packet_root", json!(fixture.operation())),
    ] {
        let mut wrong = prepared.clone();
        wrong[key] = value;
        fixture.assert_work_package_refused("review-record", &wrong);
    }
    let first =
        {
            let before = fixture.cut();
            let previous = before.view.initialized().unwrap();
            let previous_public = previous
                .work_package
                .query_facts(&previous.planning, &data::work_package_id(0))
                .unwrap();
            // A closed producer value is not transferable to another slot, even
            // within this exact same owner state. Ordinary admission still owns all
            // request-dependent Finding/carry checks.
            let wrong_slot_facts = previous
            .work_package
            .review_admission_facts(
                previous.work_package.latest(&data::work_package_id(0)).unwrap().reference(),
                keelume_engine::work_package_spec::WorkPackageSpecReviewSlotV1::VerificationPrimary,
            )
            .unwrap();
            for (field, binding) in [
                ("candidate_root", wrong_slot_facts.candidate_root()),
                (
                    "participant_basis_root",
                    wrong_slot_facts.participant_basis_root(),
                ),
                ("coverage_root", wrong_slot_facts.coverage_root()),
            ] {
                assert_eq!(prepared[field], json!(binding));
            }
            // Keep the request's Decomposition slot, but align every packet/prefix
            // binding with the supplied Verification facts. A later packet-root
            // mismatch must not impersonate the closed-value slot boundary.
            let mut wrong_slot_request = prepared.clone();
            wrong_slot_request["packet_root"] = json!(wrong_slot_facts.packet_root());
            wrong_slot_request["predecessor_batch_root"] =
                json!(wrong_slot_facts.predecessor_batch_root());
            let typed =
                keelume_engine::work_package_spec::live::WorkPackageReviewRequestV1::from_json(
                    &Fixture::bytes(&wrong_slot_request),
                    &crate::review::input::original_bytes(&wrong_slot_request).unwrap(),
                )
                .unwrap();
            let error = previous
                .work_package
                .prepare_review_with_facts(
                    &previous.planning,
                    &typed,
                    crate::mutation::current_work_package_observation(
                        &before.view,
                        before.authority.binding(),
                        None,
                    )
                    .unwrap(),
                    wrong_slot_facts,
                )
                .unwrap_err();
            assert_eq!(error.code, WorkPackageSpecErrorCodeV1::ReviewPacketMismatch);
            assert_eq!(
                error.detail,
                "prepared WorkPackage review facts differ from this exact owner/candidate/slot"
            );
            let first = fixture.work_package("review-record", &prepared).unwrap();
            let after = fixture.cut();
            let operation = original_operation_key(&prepared["generation_id"], &prepared);
            let event = after
                .store
                .lookup_current_operation_v2(
                    &after.view.source,
                    &keelume_model::event::OperationAddress::Public(operation),
                )
                .unwrap()
                .unwrap();
            let recorded = previous
                .work_package
                .apply_committed_delta(
                    &previous.planning,
                    &previous.planning,
                    event.event(),
                    event.payload(),
                    None,
                    None,
                )
                .unwrap();
            assert_eq!(
                previous
                    .work_package
                    .query_facts(&previous.planning, &data::work_package_id(0))
                    .unwrap(),
                previous_public,
                "review replacement must not mutate the shared preceding track"
            );
            assert_ne!(
                recorded
                    .query_facts(&previous.planning, &data::work_package_id(0))
                    .unwrap(),
                previous_public
            );
            assert_typed_work_package_roundtrip(&recorded, &after);
            first
        };
    let b = fixture.review_proposal("verification_primary", "work_package-reviewer-B", false);
    let mut same_reviewer = b.clone();
    same_reviewer["reviewer_reference"] = json!("work_package-reviewer-A");
    fixture.assert_work_package_refused("submission-prepare", &same_reviewer);
    let (b_request, _) = fixture.record_work_package_review(&b);
    let readiness = fixture
        .work_package("readiness", &fixture.work_package_selector(true))
        .unwrap();
    assert_eq!(
        readiness["facts"]["open_findings"]
            .as_array()
            .unwrap()
            .len(),
        2,
        "B PASS cannot wash either of A's Findings"
    );
    let p2_finding = readiness["facts"]["open_findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["finding"]["obligation_key"] == removed["key"])
        .unwrap()
        .clone();
    assert_eq!(
        readiness["facts"]["missing_required_review_slots"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let correction =
        fixture.review_proposal("decomposition_primary", "work_package-reviewer-A", true);
    let mut erased = correction.clone();
    erased["predecessor_dispositions"] = json!([]);
    erased["verdict"] = json!("pass");
    fixture.assert_work_package_refused("submission-prepare", &erased);
    let correction = fixture.prepare_work_package_review(&correction);
    for (key, value) in [
        ("reviewer_reference", json!("another-reviewer")),
        ("previous_result_root", json!(fixture.operation())),
    ] {
        let mut wrong = correction.clone();
        wrong[key] = value;
        fixture.assert_work_package_refused("review-correct", &wrong);
    }
    let (checkpoint_cut, checkpoint_roots, checkpoint_pointer) = {
        // Keep all preceding refusal probes small. These unchanged bindings
        // still name the same candidate, packet, predecessors and owner cut;
        // the public writer validates the complete amended original below.
        let mut correction = correction;
        let support_index = correction["predecessor_dispositions"]
            .as_array()
            .unwrap()
            .iter()
            .position(|row| row["obligation_key"] == supported["key"])
            .unwrap();
        let mut use_binding = correction["predecessor_dispositions"][support_index].clone();
        use_binding.as_object_mut().unwrap().remove("decision");
        use_binding["candidate_ref"] = correction["candidate_ref"].clone();
        use_binding["candidate_root"] = correction["candidate_root"].clone();

        // The retained label and applicability text alone exceed the real
        // 4 MiB provider threshold: 129 * 2 * 16,300 = 4,205,400 bytes.
        // Raw originals total only 129 bytes. Every original is actually used;
        // no provider limit override, fabricated event or eager base is needed.
        const SEGMENTS: usize = 129;
        const TEXT_BYTES: usize = 16_300;
        const RETAINED_TEXT_BYTES: usize = SEGMENTS * 2 * TEXT_BYTES;
        assert!(RETAINED_TEXT_BYTES > 4 * 1024 * 1024);
        let label_tail = "x".repeat(TEXT_BYTES);
        let reason_tail = "y".repeat(TEXT_BYTES);
        let mut originals = Vec::with_capacity(SEGMENTS);
        let mut uses = Vec::with_capacity(SEGMENTS);
        for index in 0..SEGMENTS {
            let label = format!("Bounded original segment {index}: {label_tail}");
            let reason = format!("Bounded applicability segment {index}: {reason_tail}");
            assert!(label.len() <= 16_384);
            assert!(reason.len() <= 16_384);
            let raw = [u8::try_from(index).unwrap()];
            originals.push(json!({
                "source":{
                    "kind":"submitted_original",
                    "label":label,
                    "declared_location":format!("fixture://work_package-base-original/{index}"),
                    "declared_version":"v1"
                },
                "encoding":"hex",
                "byte_length":raw.len(),
                "content_digest":support::digest_bytes(&raw),
                "content_hex":format!("{:02x}", raw[0])
            }));
            let mut use_ = use_binding.clone();
            use_["original_index"] = json!(index);
            use_["applicability_reason"] = Value::String(reason);
            uses.push(use_);
        }
        correction["predecessor_dispositions"][support_index]["decision"] = json!("resolved");
        correction["predecessor_dispositions"][support_index]["resolution_reason"] =
            json!("The exact bounded original segments support this P1 judgment");
        correction["predecessor_dispositions"][support_index]["supporting_uses"] =
            Value::Array(uses);
        correction["supporting_originals"] = Value::Array(originals);
        assert_eq!(correction["verdict"], "changes_requested");
        assert!(
            correction["predecessor_dispositions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["obligation_key"] == removed["key"] && row["decision"] == "open"),
            "the original P2 Finding must remain open"
        );

        let before_correction = fixture.cut();
        assert!(!before_correction.view.source.rollover_due());
        let previous_cut = before_correction.view.source.cut().clone();
        drop(before_correction);
        let corrected = fixture.work_package("review-correct", &correction).unwrap();
        let before_base = fixture.cut();
        let checkpoint_cut = before_base.view.source.cut().clone();
        assert_eq!(checkpoint_cut.last_sequence, previous_cut.last_sequence + 1);
        let (committed_event, _) = before_base.view.source.checked_tail().last().unwrap();
        let committed_body =
            keelume_model::current::CurrentEventEnvelopeV1::from_payload(&committed_event.payload)
                .unwrap()
                .body;
        assert!(
            committed_body.byte_length() >= RETAINED_TEXT_BYTES as u64,
            "Store-verified committed body retains the complete large original text"
        );
        assert!(checkpoint_cut.byte_boundary > previous_cut.byte_boundary);
        assert!(before_base.view.source.rollover_due());
        let owners = before_base.view.initialized().unwrap();
        assert_eq!(owners.work_package.current_records().count(), 1);
        let checkpoint_roots = owners.roots();
        assert_eq!(checkpoint_roots.as_slice(), before_base.view.source.roots());
        assert_eq!(
            checkpoint_roots
                .iter()
                .map(|row| row.owner)
                .collect::<Vec<_>>(),
            vec![
                CurrentOwner::Bootstrap,
                CurrentOwner::Planning,
                CurrentOwner::Review,
                CurrentOwner::WorkPackage,
                CurrentOwner::Attempt,
                CurrentOwner::Finding,
                CurrentOwner::Evidence,
                CurrentOwner::Release,
            ]
        );
        // Keep the typed public view independently of the sealed checkpoint
        // bytes, so a stale review/correction chunk cannot prove itself.
        let expected_work_package_public = owners
            .work_package
            .query_facts(&owners.planning, &data::work_package_id(0))
            .unwrap();
        // Original review events, not the output's own packet/result producer.
        let review_original = |request: &Value| {
            let operation = original_operation_key(&request["generation_id"], request);
            let event = before_base
                .store
                .lookup_current_operation_v2(
                    &before_base.view.source,
                    &keelume_model::event::OperationAddress::Public(operation),
                )
                .unwrap()
                .unwrap();
            work_package_event_record(event.payload())
        };
        let current_reviews = json!([review_original(&correction), review_original(&b_request)]);
        assert_eq!(
            expected_work_package_public["candidate"]["reviews"],
            current_reviews
        );
        assert_ne!(
            current_reviews[0],
            review_original(&prepared),
            "Correct replaces the old slot result, not its actual participation"
        );
        assert_eq!(
            expected_work_package_public["candidate"]["reviewer_occupancy"],
            json!([
                ["decomposition_primary", "work_package-reviewer-A"],
                ["verification_primary", "work_package-reviewer-B"]
            ])
        );

        // Serialize once here; later equality checks compare existing bytes.
        let expected_states = owners.owner_states().unwrap();
        assert!(
            expected_states
                .iter()
                .find(|state| state.owner == CurrentOwner::WorkPackage)
                .unwrap()
                .payload
                .as_bytes()
                .len()
                >= RETAINED_TEXT_BYTES
        );
        let packet_before = fixture
            .work_package("review-packet", &frozen_selector)
            .unwrap();
        assert_eq!(
            packet_before["facts"]["readiness"]["open_findings"]
                .as_array()
                .unwrap()
                .as_slice(),
            std::slice::from_ref(&p2_finding),
            "only P1 was resolved; retain the complete original P2 Finding"
        );
        assert_eq!(packet_before["facts"]["readiness"]["ready"], false);
        let rebuild = json!({
            "protocol":keelume_model::NG_PROTOCOL,
            "generation_id":before_base.store.generation_id(),
            "expected_last_sequence":checkpoint_cut.last_sequence,
            "expected_last_digest":checkpoint_cut.last_digest,
            "confirmation":"rebuild_cache"
        });
        drop(before_base);
        let rebuilt = crate::recovery::mutation::RecoverySessionV1::open(fixture.root.path())
            .unwrap()
            .execute(
                crate::recovery::mutation::RecoveryMutationV1::CacheRebuild,
                &Fixture::bytes(&rebuild),
            )
            .unwrap();
        assert_eq!(rebuilt.as_json()["current_base_repaired"], true);

        // A new Store/acquisition must restore the actual nonempty base,
        // not merely replay the old genesis tail or use a previous base.
        let cold = fixture.cut();
        assert!(!cold.view.source.used_previous_base());
        assert!(!cold.view.source.rollover_due());
        assert_eq!(cold.view.source.cut(), &checkpoint_cut);
        assert_eq!(
            cold.view.source.base_event().unwrap().sequence,
            checkpoint_cut.last_sequence
        );
        assert!(cold.view.source.tail().is_empty());
        assert_eq!(cold.view.source.roots(), checkpoint_roots.as_slice());
        assert_eq!(cold.view.source.owner_states().len(), expected_states.len());
        for (actual, expected) in cold.view.source.owner_states().iter().zip(&expected_states) {
            assert!(
                actual == expected,
                "materialization changed the exact {:?} owner payload",
                expected.owner
            );
        }
        let restored = cold.view.initialized().unwrap();
        assert_eq!(restored.work_package.current_records().count(), 1);
        assert_eq!(
            restored
                .work_package
                .query_facts(&restored.planning, &data::work_package_id(0))
                .unwrap(),
            expected_work_package_public,
            "cold restoration must retain the actual typed Review Correct result"
        );
        assert_eq!(restored.roots(), checkpoint_roots);
        assert_eq!(
            json!(
                restored
                    .work_package
                    .latest(&data::work_package_id(0))
                    .unwrap()
                    .reference()
            ),
            frozen_selector["work_package_spec_ref"]
        );
        cold.view.require_settled().unwrap();
        cold.ensure_current().unwrap();
        assert_eq!(
            json!(keelume_model::event::EventReceipt::from(
                cold.view.source.base_event().unwrap()
            )),
            corrected["receipt"]["event"]
        );
        let pointer = fixture.root.path().join(".keelume/current-v3/pointer.json");
        let checkpoint_pointer = std::fs::read(&pointer).unwrap();
        let packet_after = fixture
            .work_package("review-packet", &frozen_selector)
            .unwrap();
        assert!(
            packet_after == packet_before,
            "base restoration changed the complete public WorkPackage packet/readiness"
        );
        for (request, receipt) in [
            (&prepared, &first["receipt"]),
            (&correction, &corrected["receipt"]),
        ] {
            assert_eq!(&fixture.query(request).unwrap()["receipt"], receipt);
        }
        assert_eq!(std::fs::read(pointer).unwrap(), checkpoint_pointer);
        assert_task3_base_recovery_guards(&fixture, &prepared, &first["receipt"], &expected_states);
        // Drop the large request, packet and expected payloads at this scope.
        (checkpoint_cut, checkpoint_roots, checkpoint_pointer)
    };
    // Normal correction is directly Frozen -> Frozen, even before other slots finish.
    let mut revised = fixture.next_work_package(true);
    revised["route"] = json!("work_package_revise_frozen");
    revised["author_reference"] = json!("work_package-author-2");
    revised["candidate"]["behavior_contract"]["decisions"]["decisions"][0]["partitions"]
        .as_array_mut()
        .unwrap()
        .retain(|row| row["id"] != "P2");
    fixture.assert_work_package_refused("revise", &revised);
    revised["risk"]["flags"] = json!(["false_green", "authority"]);
    let changed = fixture.work_package("revise", &revised).unwrap();
    assert_eq!(changed["receipt"]["candidate_ref"]["revision"], 3);
    {
        let continued = fixture.cut();
        assert_eq!(
            continued.view.source.base_event().unwrap().sequence,
            checkpoint_cut.last_sequence
        );
        assert_eq!(
            continued.view.source.cut().last_sequence,
            checkpoint_cut.last_sequence + 1
        );
        assert_eq!(continued.view.source.tail().len(), 1);
        let (event, delta) = continued.view.source.checked_tail().next().unwrap();
        assert_eq!(json!(event.operation_id), revised["operation_id"]);
        assert_eq!(
            json!(keelume_model::event::EventReceipt::from(event)),
            changed["receipt"]["event"]
        );
        assert_eq!(delta.route.as_str(), "work_package_revise_frozen");
        assert_eq!(
            delta.before_roots,
            BeforeRoots::Initialized(checkpoint_roots.clone())
        );
        assert_eq!(delta.after_roots.as_slice(), continued.view.source.roots());
        let owners = continued.view.initialized().unwrap();
        assert_eq!(owners.roots().as_slice(), continued.view.source.roots());
        for previous in checkpoint_roots
            .iter()
            .filter(|row| row.owner != CurrentOwner::WorkPackage)
        {
            assert_eq!(
                continued
                    .view
                    .source
                    .roots()
                    .iter()
                    .find(|row| row.owner == previous.owner),
                Some(previous)
            );
        }
        assert_eq!(
            json!(owners.work_package.root()),
            changed["receipt"]["work_package_root"]
        );
        let query = owners
            .work_package
            .query_facts(&owners.planning, &data::work_package_id(0))
            .unwrap();
        let original = work_package_event_record(delta);
        assert!(
            !original["inherited_findings"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        for field in ["metadata", "participant_basis", "inherited_findings"] {
            assert_eq!(
                query["candidate"][field], original[field],
                "original candidate field: {field}"
            );
        }
        assert_live_work_package_state_root(&continued);
        assert!(!continued.view.source.rollover_due());
        assert_eq!(
            std::fs::read(fixture.root.path().join(".keelume/current-v3/pointer.json")).unwrap(),
            checkpoint_pointer,
            "one ordinary WorkPackage revision must continue the base, not replace it"
        );
    }
    assert_eq!(
        fixture.work_package_candidate_count(),
        3,
        "no unnecessary Draft/Freeze hop"
    );
    let inherited = fixture.work_package_packet("decomposition_primary");
    assert!(
        !inherited["packet"]["obligations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["key"] == removed["key"])
    );
    assert_eq!(
        inherited["predecessor_findings"].as_array().unwrap().len(),
        1,
        "deleting the obligation did not delete its Finding"
    );
    assert_eq!(
        inherited["predecessor_findings"][0]["finding"]["finding_root"],
        p2_finding["finding"]["finding_root"],
        "base restoration and tail revision must retain the original P2 Finding"
    );
    let mut relayed_exact = prepared.clone();
    relayed_exact["courier_reference"] = json!("another-work_package-courier");
    assert_eq!(
        fixture.query(&relayed_exact).unwrap()["receipt"],
        first["receipt"]
    );
    assert_eq!(
        fixture
            .work_package("review-record", &relayed_exact)
            .unwrap()["receipt"],
        first["receipt"]
    );
    let mut conflicting = relayed_exact;
    conflicting["summary"] = json!("A changed semantic original");
    assert_eq!(fixture.query(&conflicting).unwrap()["outcome"], "conflict");
    let raw: &[u8] = b"\xff\0exact\r\noriginal without final LF";
    let encoded = raw
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let mut resolved =
        fixture.review_proposal("decomposition_primary", "work_package-reviewer-A", false);
    let binding = resolved["predecessor_dispositions"][0].clone();
    resolved["verdict"] = json!("pass");
    resolved["predecessor_dispositions"][0]["decision"] = json!("resolved");
    resolved["predecessor_dispositions"][0]["resolution_reason"] =
        json!("The redundant partition was removed and its authority risk retained");
    let mut use_binding = binding;
    use_binding.as_object_mut().unwrap().remove("decision");
    use_binding["original_index"] = json!(0);
    use_binding["candidate_ref"] = resolved["candidate_ref"].clone();
    use_binding["candidate_root"] = inherited["packet"]["candidate_root"].clone();
    use_binding["applicability_reason"] =
        json!("These exact retained bytes support this candidate-specific correction judgment");
    resolved["predecessor_dispositions"][0]["supporting_uses"] = json!([use_binding]);
    resolved["supporting_originals"] = json!([{"source":{"kind":"submitted_original","label":"Exact binary/CRLF support",
        "declared_location":"fixture://support-original","declared_version":"v1"},"encoding":"hex",
        "byte_length":raw.len(),"content_digest":support::digest_bytes(raw),"content_hex":encoded}]);
    for (pointer, value) in [
        (
            "/supporting_originals/0/content_digest",
            json!(fixture.operation()),
        ),
        ("/supporting_originals/0/byte_length", json!(raw.len() + 1)),
        (
            "/predecessor_dispositions/0/supporting_uses/0/candidate_root",
            json!(fixture.operation()),
        ),
        (
            "/predecessor_dispositions/0/supporting_uses/0/finding_root",
            json!(fixture.operation()),
        ),
        ("/predecessor_dispositions/0/supporting_uses", json!([])),
    ] {
        let mut wrong = resolved.clone();
        *wrong.pointer_mut(pointer).unwrap() = value;
        fixture.assert_work_package_refused("submission-prepare", &wrong);
    }
    let (resolved_request, _) = fixture.record_work_package_review(&resolved);
    for slot in [
        "verification_primary",
        "adversarial_primary",
        "adversarial_secondary",
    ] {
        fixture.record_work_package_review(&fixture.review_proposal(
            slot,
            &format!("work_package-reviewer-{slot}"),
            false,
        ));
    }
    let ready = fixture
        .work_package("readiness", &fixture.work_package_selector(true))
        .unwrap();
    assert_eq!(ready["facts"]["ready"], true);
    assert_eq!(ready["facts"]["open_findings"], json!([]));
    assert!(
        fixture.work_package("readiness", &frozen_selector).is_err(),
        "retired Frozen is history, not a retained current head"
    );
    assert!(
        fixture.history("work_package", 100, Value::Null).unwrap()["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["judgment"]["candidate_ref"] == frozen_selector["work_package_spec_ref"])
    );
    let preferences = fixture
        .roots()
        .canonical_root
        .join(".keelume/materials/preferences.toml");
    let mut settings = std::fs::read_to_string(&preferences)
        .unwrap()
        .parse::<toml_edit::DocumentMut>()
        .unwrap();
    settings["roles"]["WorkPackageReviewer"]["model"] = toml_edit::value("role-work-package");
    let mut text = settings.to_string();
    text.push_str(
        r#"
[[roles.WorkPackageReviewer.reviewers]]
name = "decomposition"
responsibility = "Check behavior-sized ownership"
[[roles.WorkPackageReviewer.reviewers]]
name = "verification"
responsibility = "Check the verification selection"
model = "other-model"
"#,
    );
    std::fs::write(&preferences, text).unwrap();
    let handoff_request = crate::context::ContextRequestV1::from_json_v1(
        crate::context::ContextActionV1::ReviewHandoff, &Fixture::bytes(&json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"work_package","packet_request":fixture.work_package_selector(true)
        }))).unwrap();
    let handoff = crate::context::execute(fixture.roots(), handoff_request).unwrap();
    assert_eq!(handoff.as_json()["kind"], "work_package_review_handoff");
    assert!(handoff.as_json().get("reviewer_preferences").is_none());
    assert_eq!(handoff.as_json()["write_authorized"], false);
    let approval = fixture.work_package_approval(
        "work_package-decision-courier",
        fixture.human_work_package_decision(
            "human-work_package-owner",
            "relayed",
            json!(["work_package-decision-courier"]),
        ),
    );
    for (pointer, value) in [
        ("/approval/decision/transport", json!("direct")),
        ("/approval/decision/original/permitted_couriers", json!([])),
        (
            "/approval/reviewed_participant_basis_root",
            json!(fixture.operation()),
        ),
        ("/candidate/goal", json!("An unreviewed approval change")),
        ("/author_reference", json!("an-unreviewed-author")),
    ] {
        let mut wrong = approval.clone();
        *wrong.pointer_mut(pointer).unwrap() = value;
        fixture.assert_work_package_refused("approve", &wrong);
    }
    crate::runtime::fail_next_at("runtime_before_bundle_staging");
    let failed =
        serde_json::to_value(fixture.work_package("approve", &approval).unwrap_err()).unwrap();
    assert_eq!(
        failed["committed"]["publication"], "recovery_required",
        "{failed}"
    );
    let receipt = failed["committed"]["receipt"].clone();
    assert!(!receipt.is_null());
    assert_eq!(fixture.query(&approval).unwrap()["receipt"], receipt);
    assert_eq!(
        fixture.work_package("approve", &approval).unwrap()["receipt"],
        receipt
    );
    let cut = fixture.cut();
    let record = cut
        .view
        .initialized()
        .unwrap()
        .work_package
        .latest(&data::work_package_id(0))
        .unwrap();
    assert_eq!(record.candidate().state, DeclarationState::Approved);
    assert!(
        !record
            .participant_basis()
            .participants()
            .iter()
            .any(|row| row.declared_reference.as_str() == "work_package-decision-courier")
    );
    assert_eq!(
        fixture.query(&resolved_request).unwrap()["outcome"],
        "exact"
    );
    let history = fixture.history("work_package", 100, Value::Null).unwrap();
    let resolved_history = history["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["event"]["operation_id"] == resolved_request["operation_id"])
        .unwrap();
    let descriptor = &resolved_history["judgment"]["supporting_originals"][0];
    assert_eq!(
        descriptor["content_digest"],
        json!(support::digest_bytes(raw))
    );
    assert_eq!(descriptor["byte_length"], json!(raw.len()));
    assert!(descriptor.get("content_hex").is_none());
    assert_eq!(resolved_history["support_outputs"], "not_retained");
    assert_eq!(
        fixture.query(&resolved_request).unwrap()["outcome"],
        "exact"
    );
    let plan_history = fixture.history("plan", 100, Value::Null).unwrap();
    assert!(
        plan_history["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| { !row["route"].as_str().unwrap().starts_with("work_package_") })
    );
    let cache = fixture.root.path().join(".keelume/.runtime/index.json");
    // A retired aggregate index cannot become current authority or an Exact dependency.
    std::fs::write(&cache, b"retired aggregate cache fixture").unwrap();
    std::fs::remove_file(cache).unwrap();
    let before_cold = fixture.authority_bytes();
    assert_eq!(
        fixture.history("work_package", 100, Value::Null).unwrap(),
        history
    );
    assert_eq!(fixture.query(&approval).unwrap()["receipt"], receipt);
    assert_eq!(fixture.authority_bytes(), before_cold);
    assert_eq!(
        crate::project::validate(fixture.roots()).unwrap().as_json()["valid"],
        true
    );
}

#[test]
fn public_work_package_delegated_approval_grant_boundaries_and_orphan_recovery() {
    let fixture = Fixture::new();
    fixture.freeze_work_package();
    fixture.pass_work_package_reviews();
    let cut = fixture.cut();
    let current = cut
        .view
        .initialized()
        .unwrap()
        .work_package
        .latest(&data::work_package_id(0))
        .unwrap();
    let grant = json!({"grant_id":fixture.operation(),"issuer_reference":"human-grantor","delegate_reference":"work_package-delegate",
        "project_id":"PROJECT","plan_ref":current.plan_ref(),"work_package_id":data::work_package_id(0),
        "allowed_operations":["work_package_approve"],"maximum_revision":null,"not_before_unix_ms":null,"expires_at_unix_ms":null,
        "permitted_couriers":["work_package-relay"],"statement":"Delegate this WorkPackage's normal approval within the disclosed limits",
        "source_reference":"fixture://human-grant-original","original_text":"I authorize work_package-delegate to approve this WorkPackage on this exact Plan, subject to all retained review and commitment gates.\r\n"});
    let decision = json!({"authority":"delegated","transport":"direct","decision_id":fixture.operation(),
        "decision_maker_reference":"work_package-delegate","subject_root":null,"statement":"Approve the reviewed exact WorkPackage",
        "source_reference":"fixture://delegate-decision-original","original_text":"I approve the disclosed exact reviewed WorkPackage under the retained human grant.",
        "grant":{"kind":"inline","grant":grant}});
    let approval = fixture.work_package_approval("work_package-delegate", decision.clone());
    for (pointer, value) in [
        (
            "/approval/decision/grant/grant/expires_at_unix_ms",
            json!(1),
        ),
        (
            "/approval/decision/grant/grant/not_before_unix_ms",
            json!(u64::MAX),
        ),
        ("/approval/decision/grant/grant/project_id", json!("OTHER")),
        (
            "/approval/decision/grant/grant/plan_ref/revision",
            json!(999),
        ),
        (
            "/approval/decision/grant/grant/work_package_id",
            json!("OTHER"),
        ),
        (
            "/approval/decision/grant/grant/delegate_reference",
            json!("another-delegate"),
        ),
        ("/approval/decision/grant/grant/maximum_revision", json!(1)),
        ("/approval/decision/grant/grant/original_text", json!("")),
        ("/approval/decision/transport", json!("relayed")),
        (
            "/approval/decision/grant",
            json!({"kind":"recorded","operation_epoch":fixture.operation_epoch(),"operation_id":fixture.operation(),"grant_root":fixture.operation()}),
        ),
    ] {
        let mut wrong = approval.clone();
        *wrong.pointer_mut(pointer).unwrap() = value;
        fixture.assert_work_package_refused("approve", &wrong);
    }
    // Exact documented root algorithms identify synthetic originals; none is a
    // substitute for the actual retained declaration or Engine admission.
    let grant_root = support::digest_bytes(
        &keelume_model::canonicalize_json_value_v1(&json!({
        "algorithm":"keelume.work_package.decision-grant.v1","grant":grant}))
        .unwrap(),
    );
    let revocation_root = support::digest_bytes(&keelume_model::canonicalize_json_value_v1(&json!({
        "algorithm":"keelume.work_package.grant-revocation.v1","grant_root":grant_root,"effective_at_unix_ms":0})).unwrap());
    let mut revoked = approval.clone();
    revoked["approval"]["observed_revocations"] = json!([{"grant_root":grant_root,"effective_at_unix_ms":0,
        "original":{"decision_id":fixture.operation(),"actor_reference":"human-grantor","subject_root":revocation_root,
            "statement":"Revoke this exact retained grant","source_reference":"fixture://revocation-original",
            "original_text":"I revoke the exact grant identified here effective at the stated time.","permitted_couriers":null}}]);
    revoked["approval"]["decision"]["subject_root"] =
        json!(WorkPackageCandidateRequestV1::approval_subject_from_json(&revoked).unwrap());
    fixture.assert_work_package_refused("approve", &revoked);
    // Qualification must be checked again if an actual review wins before the writer.
    let mut change = fixture.review_proposal(
        "decomposition_primary",
        "work_package-reviewer-decomposition_primary",
        true,
    );
    let item = change["passed_obligations"]
        .as_array_mut()
        .unwrap()
        .remove(0);
    change["findings"] = json!([{"obligation_key":item["obligation_key"],"obligation_root":item["obligation_root"],
        "severity":"major","summary":"A concrete newly recorded question before approval","required_risk_flags":[]}]);
    change["verdict"] = json!("changes_requested");
    let change = fixture.prepare_work_package_review(&change);
    let originals = crate::review::input::original_bytes(&change).unwrap();
    crate::mutation::intervene_before_current_plan_writer_once(
        fixture.roots(),
        crate::mutation::CurrentPlanMutationRequestV2::WorkPackageReview(
            keelume_engine::work_package_spec::live::WorkPackageReviewRequestV1::from_json(
                &Fixture::bytes(&change),
                &originals,
            )
            .unwrap(),
        ),
    );
    let error = fixture.work_package("approve", &approval).unwrap_err();
    assert_eq!(error.code(), "read_source_changed");
    assert!(error.committed_response().is_none());
    let winner_runtime = crate::mutation::take_plan_intervention_runtime();
    let (barrier, bundle) = crate::runtime::runtime_paths(fixture.root.path());
    assert_eq!(
        (
            std::fs::read(barrier).unwrap(),
            std::fs::read(bundle).unwrap()
        ),
        winner_runtime
    );
    assert_eq!(fixture.work_package_candidate_count(), 2);
    let mut clear = fixture.review_proposal(
        "decomposition_primary",
        "work_package-reviewer-decomposition_primary",
        true,
    );
    clear["verdict"] = json!("pass");
    clear["predecessor_dispositions"][0]["decision"] = json!("not_applicable");
    clear["predecessor_dispositions"][0]["applicability_reason"] = json!(
        "The original question concerns the competing-operation fixture, not this retained candidate's declared obligations"
    );
    let mut unjustified = clear.clone();
    unjustified["predecessor_dispositions"][0]["applicability_reason"] = json!("");
    fixture.assert_work_package_refused("submission-prepare", &unjustified);
    fixture.record_work_package_review(&clear);
    let original = fixture.work_package_approval("work_package-delegate", decision);
    let owner = fixture.prepare_candidate(&original).unwrap();
    let draft = Fixture::draft(&owner);
    let cut = fixture.cut();
    let original_event_count = cut.view.source.cut().last_sequence as usize;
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
    assert!(crate::project::status(fixture.roots()).is_err());
    let lookup = fixture.query(&original).unwrap();
    assert_eq!(lookup["outcome"], "unsettled");
    let mut other_original = original.clone();
    other_original["approval"]["decision"]["original_text"] =
        json!("A different complete declared decision with otherwise matching candidate");
    fixture.assert_work_package_refused("approve", &other_original);
    let recovered = fixture.work_package("approve", &original).unwrap();
    assert_eq!(recovered["receipt"]["artifact"], json!(orphan));
    {
        let cut = fixture.cut();
        assert_typed_work_package_roundtrip(&cut.view.initialized().unwrap().work_package, &cut);
    }
    assert_eq!(
        fixture.cut().view.source.cut().last_sequence as usize,
        original_event_count + 1
    );
    assert_eq!(
        fixture.work_package("approve", &original).unwrap()["receipt"],
        recovered["receipt"]
    );
    let history = fixture.history("work_package", 100, Value::Null).unwrap();
    let record = &history["items"].as_array().unwrap().last().unwrap()["judgment"];
    assert_eq!(record["approval"]["resolved_grant"], grant);
    assert_eq!(
        record["approval_declaration"]["decision"],
        original["approval"]["decision"]
    );
    assert_eq!(
        record["approval"]["review_result_roots"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    let mut successor = fixture.next_work_package(false);
    successor.as_object_mut().unwrap().remove("evolution");
    fixture.assert_work_package_refused("save", &successor);
    assert_eq!(
        crate::project::validate(fixture.roots()).unwrap().as_json()["valid"],
        true
    );
}

fn assert_task3_base_negatives(cut: &crate::planning::service::CurrentPlanSourceV2) {
    let current = &cut.view.initialized().unwrap().work_package;
    let original = current.owner_state().unwrap();
    let original_value: Value = serde_json::from_slice(original.payload.as_bytes()).unwrap();
    let artifacts = current
        .dependencies()
        .iter()
        .map(|reference| std::sync::Arc::new(cut.store.read_artifact(reference).unwrap()))
        .collect::<Vec<_>>();
    let hash = |value: &Value| {
        support::digest_bytes(&keelume_model::canonicalize_json_value_v1(value).unwrap())
    };
    let foreign = json!(support::digest_number(239));
    for case in [
        "owner_v2",
        "owner_v3",
        "owner_v4",
        "owner_v5",
        "owner_v6",
        "encoding_v2",
        "encoding_v3",
        "encoding_v4",
        "encoding_v5",
        "encoding_v6",
        "plan_facts_v2",
        "track_digest",
        "facts_digest",
        "missing_facts",
        "selector_omission",
        "unreachable_facts",
        "cross_generation",
    ] {
        let mut state = original.clone();
        let mut value = original_value.clone();
        match case {
            "owner_v2" => state.state_version = 2,
            "owner_v3" => state.state_version = 3,
            "owner_v4" => state.state_version = 4,
            "owner_v5" => state.state_version = 5,
            "owner_v6" => state.state_version = 6,
            "encoding_v2" => {
                value["work_package_encoding"] = json!("work_package_behavior_facts_v1")
            }
            "encoding_v3" => value["work_package_encoding"] = json!("work_package_track_facts_v3"),
            "encoding_v4" => value["work_package_encoding"] = json!("work_package_track_facts_v4"),
            "encoding_v5" => value["work_package_encoding"] = json!("work_package_track_facts_v5"),
            "encoding_v6" => value["work_package_encoding"] = json!("work_package_track_facts_v6"),
            "plan_facts_v2" => {
                value["plan_facts"][0]["facts"]["domain"] =
                    json!("keelume/current/work_package-plan-facts/v2");
                value["plan_facts"][0]["facts"]["facts_version"] = json!(2);
                value["plan_facts"][0]["facts_root"] =
                    json!(hash(&value["plan_facts"][0]["facts"]));
            }
            "track_digest" => value["work_packages"][0]["track_digest"] = foreign.clone(),
            "facts_digest" => value["plan_facts"][0]["facts_root"] = foreign.clone(),
            "missing_facts" => value["plan_facts"] = json!([]),
            "selector_omission" => {
                value["work_packages"][0]["head"]["behavior_facts"]["plan_sources"]["source_ids"]
                    .as_array_mut()
                    .unwrap()
                    .pop();
            }
            "unreachable_facts" => {
                let mut extra = value["plan_facts"][0].clone();
                extra["facts"]["context_root"] = foreign.clone();
                extra["facts_root"] = json!(hash(&extra["facts"]));
                let entries = value["plan_facts"].as_array_mut().unwrap();
                entries.push(extra);
                entries.sort_by(|left, right| {
                    left["facts_root"]
                        .as_str()
                        .cmp(&right["facts_root"].as_str())
                });
            }
            "cross_generation" => {
                value["plan_facts"][0]["facts"]["generation_id"] = foreign.clone()
            }
            _ => unreachable!(),
        }
        if case == "selector_omission" {
            let mut track = value["work_packages"][0].clone();
            track.as_object_mut().unwrap().remove("track_digest");
            track["originals"] = json!(
                track["originals"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|row| row["record"].clone())
                    .collect::<Vec<_>>()
            );
            track["domain"] = json!("keelume/current/work_package-track/v8");
            track["track_version"] = json!(8);
            track["project_id"] = json!(current.project().id);
            track["generation_id"] = json!(current.generation_id());
            value["work_packages"][0]["track_digest"] = json!(hash(&track));
        }
        state.root = hash(
            &json!({"domain":"keelume/current/work_package/v8","state_version":8,"work_package_encoding":"work_package_track_facts_v8",
            "project":current.project(),"generation_id":current.generation_id(),
            "plan_facts":value["plan_facts"].as_array().unwrap().iter().map(|entry| entry["facts_root"].clone()).collect::<Vec<_>>(),
            "selection":value["selection"],"decision_authority":value["decision_authority"],
            "tracks":value["work_packages"].as_array().unwrap().iter().map(|track| json!({"work_package_id":track["work_package_id"],"track_digest":track["track_digest"]})).collect::<Vec<_>>()}),
        );
        state.payload = keelume_model::canonical::CanonicalPayload::from_value(value).unwrap();
        let error =
            keelume_engine::work_package_spec::live::WorkPackageCurrentV2::from_owner_state(
                current.project(),
                current.generation_id(),
                cut.view.source.cut().last_sequence,
                &state,
                artifacts.clone(),
            )
            .unwrap_err();
        let (code, detail) = match case {
            "owner_v2" | "owner_v3" | "owner_v4" | "owner_v5" | "owner_v6" => (
                WorkPackageSpecErrorCodeV1::InvalidTransition,
                "unsupported WorkPackage current owner state",
            ),
            "encoding_v2" | "encoding_v3" | "encoding_v4" | "encoding_v5" | "encoding_v6" => (
                WorkPackageSpecErrorCodeV1::InvalidTransition,
                "unsupported WorkPackage current content encoding",
            ),
            "track_digest" => (
                WorkPackageSpecErrorCodeV1::InvalidTransition,
                "WorkPackage track digest differs from its complete normalized original",
            ),
            "facts_digest" => (
                WorkPackageSpecErrorCodeV1::InvalidEvent,
                "WorkPackage Plan facts root or lossless typed representation differs",
            ),
            "missing_facts" => (
                WorkPackageSpecErrorCodeV1::InvalidEvent,
                "unresolved WorkPackage Plan facts reference",
            ),
            "selector_omission" => (
                WorkPackageSpecErrorCodeV1::InvalidEvent,
                "behavior Plan selectors differ from the complete ordered required-source subset",
            ),
            "unreachable_facts" => (
                WorkPackageSpecErrorCodeV1::InvalidEvent,
                "WorkPackage Plan facts closure has missing or unreachable originals",
            ),
            "cross_generation" | "plan_facts_v2" => (
                WorkPackageSpecErrorCodeV1::InvalidEvent,
                "WorkPackage Plan facts version or identity differs",
            ),
            _ => unreachable!(),
        };
        assert_eq!(error.code, code, "{case}: {error:?}");
        assert_eq!(error.detail, detail, "{case}");
    }
}

// A test-only independent WorkPackage7 header oracle. It cannot qualify a Store cut.
fn task3_header_root(
    current: &keelume_engine::work_package_spec::live::WorkPackageCurrentV2,
    value: &Value,
) -> keelume_model::Sha256Digest {
    support::digest_bytes(&keelume_model::canonicalize_json_value_v1(&json!({
        "domain":"keelume/current/work_package/v8","state_version":8,"work_package_encoding":"work_package_track_facts_v8",
        "project":current.project(),"generation_id":current.generation_id(),
        "plan_facts":value["plan_facts"].as_array().unwrap().iter().map(|entry| entry["facts_root"].clone()).collect::<Vec<_>>(),
        "selection":value["selection"],"decision_authority":value["decision_authority"],
        "tracks":value["work_packages"].as_array().unwrap().iter().map(|track| json!({"work_package_id":track["work_package_id"],"track_digest":track["track_digest"]})).collect::<Vec<_>>()
    })).unwrap())
}

fn restore_task3_test_value(
    cut: &crate::planning::service::CurrentPlanSourceV2,
    value: Value,
    retain_anchored_root: bool,
) -> Result<
    keelume_engine::work_package_spec::live::WorkPackageCurrentV2,
    keelume_engine::work_package_spec::WorkPackageSpecErrorV1,
> {
    let current = &cut.view.initialized().unwrap().work_package;
    let mut state = current.owner_state().unwrap();
    if !retain_anchored_root {
        state.root = task3_header_root(current, &value);
    }
    // Omitted tracks must not fail merely because their artifacts were supplied.
    let mut needed = std::collections::BTreeSet::new();
    for track in value["work_packages"].as_array().unwrap() {
        for endpoint in ["head", "reviewed"] {
            if let Some(path) = track[endpoint]["metadata"]["artifact"]["path"].as_str() {
                needed.insert(path.to_owned());
            }
        }
    }
    let artifacts = current
        .dependencies()
        .into_iter()
        .filter(|reference| needed.contains(&reference.path))
        .map(|reference| std::sync::Arc::new(cut.store.read_artifact(&reference).unwrap()))
        .collect();
    state.payload = keelume_model::canonical::CanonicalPayload::from_value(value).unwrap();
    keelume_engine::work_package_spec::live::WorkPackageCurrentV2::from_owner_state(
        current.project(),
        current.generation_id(),
        cut.view.source.cut().last_sequence,
        &state,
        artifacts,
    )
}

// Independent finite preimages used by the full-projection oracle and by
// negative tests that commit an intentionally incomplete/wrong decision set.
fn task4_plan_sources_root(facts_ref: &Value, work_package: &Value, rows: &[Value]) -> Value {
    let hash = |value: Value| {
        json!(support::digest_bytes(
            &keelume_model::canonicalize_json_value_v1(&value).unwrap()
        ))
    };
    let shared = rows
        .iter()
        .map(|row| {
            json!({
                "id":row["id"],"key":row["key"],"content":{
                    "source_id":row["content"]["source_id"],
                    "source_root":oracle_plan_source_root(&row["key"]["source_key"], &row["content"]["content"]),
                },
            })
        })
        .collect::<Vec<_>>();
    let decisions = rows
        .iter()
        .map(|row| {
            json!({
                "id":row["id"],"relevant":row["relevant"],"review_keys":row["review_keys"],
            })
        })
        .collect::<Vec<_>>();
    let shared_root = hash(
        json!({"domain":"keelume/current/work_package-plan-source-shared/v3",
        "facts_ref":facts_ref,"rules_version":3,"rows":shared}),
    );
    let work_package_root = hash(
        json!({"domain":"keelume/current/work_package-plan-source-decisions/v3",
        "facts_ref":facts_ref,"work_package_id":work_package,"rules_version":3,"rows":decisions}),
    );
    hash(
        json!({"domain":"keelume/current/work_package-plan-sources/v3","facts_ref":facts_ref,
        "work_package_id":work_package,"rules_version":3,"shared_root":shared_root,"work_package_root":work_package_root}),
    )
}

fn assert_task4_original_plan_sources(cut: &crate::planning::service::CurrentPlanSourceV2) {
    let owners = cut.view.initialized().unwrap();
    let state = owners.work_package.owner_state().unwrap();
    // Resolve the original event, not a new facts selector, to choose the Plan
    // version for each endpoint. Old Plan bodies are test oracles only.
    let original_record = |coordinate: &Value| {
        let operation = original_operation_key(&json!(cut.store.generation_id()), coordinate);
        let event = cut
            .store
            .lookup_current_operation_v2(
                &cut.view.source,
                &keelume_model::event::OperationAddress::Public(operation),
            )
            .unwrap()
            .unwrap();
        assert_eq!(json!(event.event().sequence), coordinate["sequence"]);
        work_package_event_record(event.payload())
    };
    let assert_endpoint = |actual: &Value, descriptor: &Value, original: &Value| {
        let work_package = keelume_model::WorkPackageId::new(
            original["metadata"]["candidate_ref"]["work_package_id"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let plan_ref = keelume_model::PlanRef::from_json_v1(&Fixture::bytes(
            &original["metadata"]["plan_ref"],
        ))
        .unwrap();
        let approval = owners.planning.approved(&plan_ref).unwrap();
        let artifact = cut
            .store
            .read_artifact(approval.artifact_reference())
            .unwrap();
        let keelume_model::declaration::DeclarationPayload::Plan(original_plan) = artifact.payload
        else {
            panic!("the original Plan oracle must be a Plan artifact")
        };
        let facts = state.payload.as_value()["plan_facts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["facts_root"] == descriptor["facts_ref"])
            .unwrap();
        assert_eq!(facts["facts"]["plan_ref"], json!(plan_ref));
        assert_eq!(
            facts["facts"]["plan_artifact"],
            json!(approval.artifact_reference())
        );
        assert_eq!(descriptor["work_package_id"], json!(work_package));
        assert_eq!(descriptor["rules_version"], 3);
        let input = keelume_engine::CoverageInputV1 {
            project: owners.bootstrap.project().clone(),
            candidate: original_plan,
        };
        let proof = keelume_engine::CoverageCompiler::compile(input.clone()).unwrap();
        let sources = keelume_engine::CoverageCompiler::commitment_sources(input).unwrap();
        assert_eq!(
            facts["facts"]["commitment_sources"],
            json!(sources.sources())
        );
        assert_eq!(
            facts["facts"]["source_assignments"],
            json!(sources.assignments())
        );
        let work_package_value = json!(work_package);
        let mut expected = sources.sources().iter().map(|source| {
            // The previous full algorithm, applied to the actual original Plan,
            // not the new facts table, memo, descriptor or generated result.
            let content = if source.key["kind"] == "responsibility_source" {
                let definition = proof.responsibility_definitions.iter().flatten().find(|definition|
                    definition.source_refs.iter().any(|reference| json!(reference) == source.key["source_ref"]))
                    .expect("complete independently compiled responsibility");
                json!({"content":source.content["content"],"owner_work_package_id":definition.owner_work_package_id,
                    "required_support":definition.required_support,"scope":definition.scope})
            } else { source.content.clone() };
            let relevant = match source.key["kind"].as_str() {
                Some("responsibility_source") => content["scope"].as_array().unwrap().contains(&work_package_value)
                    || source.key["source_ref"]["upstream_work_package_id"] == work_package_value
                    || source.key["source_ref"]["downstream_work_package_id"] == work_package_value,
                Some("milestone_membership") => source.content["work_package_ids"].as_array().unwrap().contains(&work_package_value),
                Some("work_package_membership") => source.key["work_package_id"] == work_package_value,
                Some("source_documents") if facts["facts"]["responsibility_contract"]["version"] == 2 => false,
                Some("guarantee_use" | "source_purpose") => oracle_relation_applies(&facts["facts"], &json!(source), &work_package_value),
                _ => true,
            };
            // Reconstruct the declared consumer identity from public originals;
            // the oracle does not read the compiler's private label field.
            let use_consumer_definition = (source.key["kind"] == "guarantee_use").then(||
                support::digest_bytes(&keelume_model::canonicalize_json_value_v1(&json!({
                    "algorithm":"keelume-plan-responsibility-definition-id-v1",
                    "plan_id":plan_ref.plan_id,"id":source.key["consumer_definition"],
                })).unwrap()));
            let mut keys = Vec::new();
            for definition in proof.responsibility_definitions.iter().flatten()
                .filter(|definition| definition.scope.contains(&work_package)) {
                let bound = match source.key["kind"].as_str() {
                    Some("responsibility_source") => definition.source_refs.iter().any(|reference| json!(reference) == source.key["source_ref"])
                        || (source.key["source_ref"]["kind"] == "dependency"
                            && (source.key["source_ref"]["upstream_work_package_id"] == work_package_value || source.key["source_ref"]["downstream_work_package_id"] == work_package_value)
                            && sources.sources().iter().filter(|usage| usage.key["kind"] == "guarantee_use" && usage.key["consumer_work_package_id"] == work_package_value)
                                .any(|usage| usage.key["source_refs"].as_array().unwrap().contains(&source.key["source_ref"])
                                    && definition.id == support::digest_bytes(&keelume_model::canonicalize_json_value_v1(&json!({
                                        "algorithm":"keelume-plan-responsibility-definition-id-v1","plan_id":plan_ref.plan_id,
                                        "id":usage.key["consumer_definition"],
                                    })).unwrap()))),
                    Some("guarantee_use") => source.key["consumer_work_package_id"] == work_package_value && use_consumer_definition.as_ref() == Some(&definition.id),
                    Some("source_purpose") => source.content["declaration"]["purpose"] == "normative" && {
                        let refs = source.content["declaration"]["source_refs"].as_array().unwrap();
                        definition.source_refs.iter().any(|reference| refs.contains(&json!(reference)))
                            || sources.sources().iter().filter(|usage| usage.key["kind"] == "guarantee_use" && usage.key["consumer_work_package_id"] == work_package_value)
                                .any(|usage| usage.key["source_refs"].as_array().unwrap().iter().any(|reference| refs.contains(reference))
                                    && definition.id == support::digest_bytes(&keelume_model::canonicalize_json_value_v1(&json!({
                                        "algorithm":"keelume-plan-responsibility-definition-id-v1","plan_id":plan_ref.plan_id,
                                        "id":usage.key["consumer_definition"],
                                    })).unwrap()))
                    },
                    _ => true,
                };
                if bound {
                    keys.push(json!({"kind":"formal","key":{"kind":"review_milestone_binding","definition_id":definition.id}}));
                }
            }
            if relevant && keys.is_empty() {
                keys.push(json!({"kind":"formal","key":{"kind":"review_outcome"}}));
            }
            let key = json!({"kind":"plan","source_key":source.key});
            let id = support::digest_bytes(&keelume_model::canonicalize_json_value_v1(&json!({
                "algorithm":"keelume.work_package.commitment-source-id.v1","key":key})).unwrap());
            json!({"id":id,"key":key,"content":{"source_id":source.id,"content":content},
                "relevant":relevant,"review_keys":keys})
        }).collect::<Vec<_>>();
        expected.sort_by(|left, right| left["id"].as_str().cmp(&right["id"].as_str()));
        let actual = actual
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["key"]["kind"] == "plan")
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(actual, expected);
        // Deliberately omit an original assignment field after successful
        // decoding. The independent content comparison, not a parser, detects it.
        let mut omitted = actual.clone();
        let row = omitted
            .iter_mut()
            .find(|row| row["key"]["source_key"]["kind"] == "responsibility_source")
            .expect("the original Plan fixture has a responsibility source");
        assert!(
            row["content"]["content"]
                .as_object_mut()
                .unwrap()
                .remove("required_support")
                .is_some()
        );
        assert_ne!(omitted, expected, "missing original assignment field");
        assert_eq!(
            descriptor["derived_root"],
            task4_plan_sources_root(&descriptor["facts_ref"], &work_package_value, &expected)
        );
    };
    for track in state.payload.as_value()["work_packages"]
        .as_array()
        .unwrap()
    {
        let work_package =
            keelume_model::WorkPackageId::new(track["work_package_id"].as_str().unwrap()).unwrap();
        for endpoint in ["head", "reviewed", "latest_approval"] {
            let compact = &track[endpoint];
            if compact.is_null() {
                continue;
            }
            let reference = keelume_model::WorkPackageSpecRef::from_json_v1(&Fixture::bytes(
                &compact["metadata"]["candidate_ref"],
            ))
            .unwrap();
            let query = expand_work_package_facts_oracle(
                &owners
                    .work_package
                    .query_facts(&owners.planning, &work_package)
                    .unwrap(),
            );
            let actual = match endpoint {
                "head" => query["candidate"].clone(),
                "latest_approval" => query["latest_approval"].clone(),
                "reviewed" => {
                    let packet = expand_work_package_facts_oracle(
                        &owners
                            .work_package
                            .review_packet_bundle(&reference)
                            .unwrap(),
                    );
                    assert_eq!(
                        packet["common"]["candidate_ref"],
                        compact["metadata"]["candidate_ref"]
                    );
                    assert_eq!(packet["common"]["candidate"]["state"], "frozen");
                    packet["common"].clone()
                }
                _ => unreachable!(),
            };
            let original = original_record(&compact["metadata"]["coordinate"]);
            assert_eq!(compact["metadata"], original["metadata"]);
            assert_eq!(actual["participant_basis"], original["participant_basis"]);
            if endpoint != "reviewed" {
                assert_eq!(actual["metadata"], original["metadata"]);
            }
            let descriptor = if endpoint == "latest_approval" {
                &compact["sources"]["rows"]["plan_sources"]
            } else {
                &compact["sources"]["plan_sources"]
            };
            assert_endpoint(&actual["sources"], descriptor, &original);
            if !compact["evolution"].is_object() {
                continue;
            }
            let delta = &actual["evolution"]["commitment_delta"];
            assert_endpoint(&delta["after_sources"], descriptor, &original);
            let baseline = &actual["evolution"]["lineage"]["baseline_approved"];
            let before = &compact["evolution"]["commitment_delta"]["before_sources"];
            if baseline.is_null() {
                assert_eq!(delta["before_sources"], json!([]));
                assert!(before["facts"].is_null());
                assert!(before["rows"]["plan_sources"].is_null());
            } else {
                let original = original_record(&baseline["coordinate"]);
                assert_eq!(original["metadata"]["candidate_ref"], baseline["reference"]);
                assert_endpoint(
                    &delta["before_sources"],
                    &before["rows"]["plan_sources"],
                    &original,
                );
            }
        }
    }
}

fn assert_task3_complete_facts_negatives(cut: &crate::planning::service::CurrentPlanSourceV2) {
    let current = &cut.view.initialized().unwrap().work_package;
    let original = current.owner_state().unwrap();
    let original_value = original.payload.as_value();
    assert_eq!(original_value["work_packages"].as_array().unwrap().len(), 2);
    assert_eq!(original_value["plan_facts"].as_array().unwrap().len(), 1);
    for track in original_value["work_packages"].as_array().unwrap() {
        assert_eq!(
            track["head"]["behavior_facts"]["plan_sources"]["facts_ref"],
            original_value["plan_facts"][0]["facts_root"]
        );
        assert_eq!(
            track["head"]["plan_basis"]["facts_ref"],
            original_value["plan_facts"][0]["facts_root"]
        );
    }
    for case in [
        "same_source_id_other_value",
        "unordered_sources",
        "duplicate_facts",
        "selector_order",
        "missing_negative_source",
        "false_negative_relevance",
        "wrong_source_endpoint",
        "missing_source_selector",
        "wrong_source_work_package",
        "wrong_source_rules",
        "wrong_derived_root",
        "wrong_review_binding",
        "wrong_work_package_endpoint",
        "cross_project",
        "unknown_full_value_field",
        "unordered_tracks",
        "duplicate_track",
        "extra_track",
        "missing_track",
    ] {
        let mut value = original_value.clone();
        let (code, detail) = match case {
            "same_source_id_other_value" => {
                value["plan_facts"][0]["facts"]["commitment_sources"][0]["content"] =
                    json!({"different_complete_value":true});
                (
                    WorkPackageSpecErrorCodeV1::InvalidEvent,
                    "invalid_responsibility_contract: source ID or root differs from its complete original",
                )
            }
            "unordered_sources" => {
                let sources = value["plan_facts"][0]["facts"]["commitment_sources"]
                    .as_array_mut()
                    .unwrap();
                assert!(sources.len() > 1);
                sources.reverse();
                (
                    WorkPackageSpecErrorCodeV1::InvalidEvent,
                    "invalid_responsibility_contract: source or assignment rows are duplicated or unordered",
                )
            }
            "duplicate_facts" => {
                let original = value["plan_facts"][0].clone();
                value["plan_facts"].as_array_mut().unwrap().push(original);
                (
                    WorkPackageSpecErrorCodeV1::InvalidEvent,
                    "WorkPackage Plan facts table is duplicated or unordered",
                )
            }
            "selector_order" => {
                let ids = value["work_packages"][0]["head"]["behavior_facts"]["plan_sources"]["source_ids"]
                    .as_array_mut()
                    .unwrap();
                assert!(ids.len() > 1);
                ids.reverse();
                (
                    WorkPackageSpecErrorCodeV1::InvalidEvent,
                    "behavior Plan selectors differ from the complete ordered required-source subset",
                )
            }
            "missing_negative_source" | "false_negative_relevance" => {
                let work_package = keelume_model::WorkPackageId::new(
                    value["work_packages"][0]["work_package_id"]
                        .as_str()
                        .unwrap(),
                )
                .unwrap();
                let query = expand_work_package_facts_oracle(
                    &current
                        .query_facts(&cut.view.initialized().unwrap().planning, &work_package)
                        .unwrap(),
                );
                let expanded = &query["candidate"];
                let mut sources = expanded["sources"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|row| row["key"]["kind"] == "plan")
                    .cloned()
                    .collect::<Vec<_>>();
                let index = sources
                    .iter()
                    .position(|source| {
                        source["key"]["kind"] == "plan" && source["relevant"] == false
                    })
                    .expect("genuine multi-WorkPackage Plan retains irrelevant sources");
                if case == "missing_negative_source" {
                    sources.remove(index);
                } else {
                    sources[index]["relevant"] = json!(true);
                }
                let descriptor = &mut value["work_packages"][0]["head"]["sources"]["plan_sources"];
                descriptor["derived_root"] = task4_plan_sources_root(
                    &descriptor["facts_ref"],
                    &json!(work_package),
                    &sources,
                );
                (
                    WorkPackageSpecErrorCodeV1::RevisionLineageMismatch,
                    "Plan commitment derived result differs",
                )
            }
            "wrong_source_endpoint" => {
                value["work_packages"][0]["head"]["sources"]["plan_sources"]["facts_ref"] =
                    json!(support::digest_number(239));
                (
                    WorkPackageSpecErrorCodeV1::RevisionLineageMismatch,
                    "Plan source descriptor crosses its behavior endpoint",
                )
            }
            "missing_source_selector" => {
                let missing_id = json!(support::digest_number(238));
                assert!(
                    value["plan_facts"][0]["facts"]["commitment_sources"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .all(|source| source["id"] != missing_id)
                );
                value["work_packages"][0]["head"]["behavior_facts"]["plan_sources"]["source_ids"]
                    [0] = missing_id;
                (
                    WorkPackageSpecErrorCodeV1::InvalidEvent,
                    "behavior Plan selectors differ from the complete ordered required-source subset",
                )
            }
            "wrong_source_work_package" => {
                value["work_packages"][0]["head"]["sources"]["plan_sources"]["work_package_id"] =
                    json!(data::work_package_id(1));
                (
                    WorkPackageSpecErrorCodeV1::RevisionLineageMismatch,
                    "Plan source descriptor crosses its behavior endpoint",
                )
            }
            "wrong_source_rules" => {
                value["work_packages"][0]["head"]["sources"]["plan_sources"]["rules_version"] =
                    json!(1);
                (
                    WorkPackageSpecErrorCodeV1::RevisionLineageMismatch,
                    "unsupported Plan source derivation rules",
                )
            }
            "wrong_derived_root" => {
                value["work_packages"][0]["head"]["sources"]["plan_sources"]["derived_root"] =
                    json!(support::digest_number(239));
                (
                    WorkPackageSpecErrorCodeV1::RevisionLineageMismatch,
                    "Plan commitment derived result differs",
                )
            }
            "wrong_review_binding" => {
                value["plan_facts"][0]["facts"]["source_review_bindings"][0]["assignment_ref"] =
                    json!(support::digest_number(239));
                (
                    WorkPackageSpecErrorCodeV1::InvalidEvent,
                    "Plan source review assignment or source set is invalid",
                )
            }
            "wrong_work_package_endpoint" => {
                value["work_packages"][0]["head"]["plan_basis"]["work_package_id"] =
                    json!(data::work_package_id(1));
                (
                    WorkPackageSpecErrorCodeV1::PlanProvenanceMismatch,
                    "WorkPackage Plan endpoint crosses WorkPackage, Project or generation",
                )
            }
            "cross_project" => {
                value["plan_facts"][0]["facts"]["project_id"] = json!("OTHER");
                (
                    WorkPackageSpecErrorCodeV1::InvalidEvent,
                    "WorkPackage Plan facts version or identity differs",
                )
            }
            "unknown_full_value_field" => {
                value["plan_facts"][0]["facts"]["unretained_value"] =
                    json!("must not silently drop");
                (
                    WorkPackageSpecErrorCodeV1::InvalidRequest,
                    "missing or unknown WorkPackage request field",
                )
            }
            "unordered_tracks" => {
                value["work_packages"].as_array_mut().unwrap().reverse();
                (
                    WorkPackageSpecErrorCodeV1::InvalidTransition,
                    "current WorkPackage tracks are duplicated or unordered",
                )
            }
            "duplicate_track" => {
                let duplicate = value["work_packages"][0].clone();
                value["work_packages"]
                    .as_array_mut()
                    .unwrap()
                    .push(duplicate);
                (
                    WorkPackageSpecErrorCodeV1::InvalidTransition,
                    "current WorkPackage tracks are duplicated or unordered",
                )
            }
            "extra_track" => {
                let mut extra = value["work_packages"][0].clone();
                extra["work_package_id"] = json!("T9999");
                value["work_packages"].as_array_mut().unwrap().push(extra);
                (
                    WorkPackageSpecErrorCodeV1::InvalidTransition,
                    "current WorkPackage record crosses track identity",
                )
            }
            "missing_track" => {
                value["work_packages"].as_array_mut().unwrap().pop();
                (
                    WorkPackageSpecErrorCodeV1::InvalidTransition,
                    "current WorkPackage base root or exact payload differs",
                )
            }
            _ => unreachable!(),
        };
        let error = restore_task3_test_value(cut, value, case == "missing_track").unwrap_err();
        assert_eq!(error.code, code, "{case}: {error:?}");
        assert_eq!(error.detail, detail, "{case}");
    }
}

fn assert_task3_selection_endpoint_negatives(cut: &crate::planning::service::CurrentPlanSourceV2) {
    let original = cut
        .view
        .initialized()
        .unwrap()
        .work_package
        .owner_state()
        .unwrap();
    for case in [
        "wrong_existing_endpoint",
        "wrong_endpoint_work_package",
        "unordered_facts",
    ] {
        let mut value = original.payload.as_value().clone();
        let (code, detail) = if case == "unordered_facts" {
            let facts = value["plan_facts"].as_array_mut().unwrap();
            assert!(facts.len() > 1);
            facts.reverse();
            (
                WorkPackageSpecErrorCodeV1::InvalidEvent,
                "WorkPackage Plan facts table is duplicated or unordered",
            )
        } else {
            let comparison = &mut value["selection"]["decisions"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|row| row["work_package_id"] == json!(data::work_package_id(0)))
                .unwrap()["comparison"];
            assert!(comparison.is_object());
            assert_ne!(
                comparison["before"]["facts_ref"],
                comparison["after"]["facts_ref"]
            );
            if case == "wrong_existing_endpoint" {
                comparison["after"]["facts_ref"] = comparison["before"]["facts_ref"].clone();
                (
                    WorkPackageSpecErrorCodeV1::PlanProvenanceMismatch,
                    "fixed-cut comparison differs from its complete original endpoints",
                )
            } else {
                comparison["after"]["work_package_id"] = json!(data::work_package_id(1));
                (
                    WorkPackageSpecErrorCodeV1::PlanProvenanceMismatch,
                    "WorkPackage Plan endpoint crosses WorkPackage, Project or generation",
                )
            }
        };
        let error = restore_task3_test_value(cut, value, false).unwrap_err();
        assert_eq!(error.code, code, "{case}: {error:?}");
        assert_eq!(error.detail, detail, "{case}");
    }
}

// Reuse the real public Review Correct rollover. Only checksum-valid test-base
// copies and its pointer are varied; ledger/events and original bases stay intact.
fn assert_task3_base_recovery_guards(
    fixture: &Fixture,
    original_review: &Value,
    first_receipt: &Value,
    expected_states: &[keelume_model::current::OwnerState],
) {
    use keelume_model::current::profile::CurrentOwner;
    let profile = crate::read_view::acquisition::current_profile();
    let pointer_path = fixture.root.path().join(".keelume/current-v3/pointer.json");
    let original_pointer_bytes = std::fs::read(&pointer_path).unwrap();
    let original_pointer: Value = serde_json::from_slice(&original_pointer_bytes).unwrap();
    assert!(original_pointer["body"]["previous"].is_object());
    let expected_work_package = expected_states
        .iter()
        .find(|state| state.owner == CurrentOwner::WorkPackage)
        .unwrap();
    let (content_store, _) = keelume_store::Store::open_current_v2(
        keelume_store::StoreRoot::new(fixture.root.path().to_owned()),
        &profile,
    )
    .unwrap();
    let read_base = |slot: &str| {
        let path = fixture
            .root
            .path()
            .join(original_pointer["body"][slot]["path"].as_str().unwrap());
        serde_json::from_slice::<Value>(&std::fs::read(path).unwrap()).unwrap()
    };
    let current_base = read_base("current");
    let previous_base = read_base("previous");
    let read_work_package = |base: &Value| {
        let index = base["body"]["profile"]["enabled_owners"]
            .as_array()
            .unwrap()
            .iter()
            .position(|owner| *owner == json!(CurrentOwner::WorkPackage))
            .unwrap();
        let reference = keelume_model::canonical::ContentRefV1::from_value(
            base["body"]["owners"][index].clone(),
        )
        .unwrap();
        let mut reader = content_store.read_content_v1(&reference).unwrap();
        let mut bytes = Vec::new();
        while let Some(chunk) = reader.next_chunk().unwrap() {
            bytes.extend_from_slice(chunk.unverified_bytes());
        }
        reader.finish().unwrap();
        let owner: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(owner["owner"], json!(CurrentOwner::WorkPackage));
        (index, owner)
    };
    // Read each large original only once. Complete Store digest verification
    // precedes use; the modified contents are published normally below.
    let (current_work_package_index, work_package_json) = read_work_package(&current_base);
    let (previous_work_package_index, previous_work_package) = read_work_package(&previous_base);
    assert_eq!(
        work_package_json,
        serde_json::to_value(expected_work_package).unwrap()
    );
    let document = |body: &Value| {
        keelume_model::canonicalize_json_value_v1(&json!({"body":body,
        "digest":support::digest_bytes(&keelume_model::canonicalize_json_value_v1(body).unwrap())}))
        .unwrap()
    };
    let install_base = |pointer: &mut Value, slot: &str, work_package: &Value| {
        let (original_base, work_package_index) = match slot {
            "current" => (&current_base, current_work_package_index),
            "previous" => (&previous_base, previous_work_package_index),
            _ => panic!("unknown base fixture slot"),
        };
        let mut base = original_base.clone();
        let owner_bytes = keelume_model::canonicalize_json_value_v1(work_package).unwrap();
        let reference = keelume_model::canonical::ContentRefV1::new(
            support::digest_bytes(&owner_bytes),
            owner_bytes.len() as u64,
        )
        .unwrap();
        let lease = content_store.acquire_current_writer_v2(&profile).unwrap();
        content_store
            .publish_content_v1(&lease, &reference, &mut owner_bytes.as_slice())
            .unwrap();
        drop(lease);
        base["body"]["owners"][work_package_index] = json!(reference);
        let bytes = document(&base["body"]);
        let digest = support::digest_bytes(&bytes);
        let sequence = pointer["body"][slot]["anchor"]["sequence"]
            .as_u64()
            .unwrap();
        let relative = format!(
            ".keelume/current-v3/base-{sequence}-{}.json",
            &digest.as_str()[7..]
        );
        std::fs::write(fixture.root.path().join(&relative), &bytes).unwrap();
        pointer["body"][slot]["path"] = json!(relative);
        pointer["body"][slot]["digest"] = json!(digest);
    };
    let open = || {
        keelume_store::Store::open_current_v2(
            keelume_store::StoreRoot::new(fixture.root.path().to_owned()),
            &profile,
        )
    };
    let mut bad_current = work_package_json.clone();
    bad_current["payload"]["work_packages"][0]["track_digest"] = json!(support::digest_number(239));
    for case in [
        "old_current",
        "mixed_current",
        "old_previous",
        "old_v3_current",
        "mixed_v3_current",
        "old_v3_previous",
    ] {
        let mut pointer = original_pointer.clone();
        let old_version = if case.contains("v3") { 3 } else { 2 };
        let old_encoding = if old_version == 3 {
            "work_package_track_facts_v3"
        } else {
            "work_package_behavior_facts_v1"
        };
        if case.ends_with("previous") {
            install_base(&mut pointer, "current", &bad_current);
            let mut old = previous_work_package.clone();
            old["state_version"] = json!(old_version);
            old["payload"]["work_package_encoding"] = json!(old_encoding);
            install_base(&mut pointer, "previous", &old);
        } else {
            let mut old = work_package_json.clone();
            old["payload"]["work_package_encoding"] = json!(old_encoding);
            if case.starts_with("old_") {
                old["state_version"] = json!(old_version);
            }
            install_base(&mut pointer, "current", &old);
        }
        std::fs::write(&pointer_path, document(&pointer["body"])).unwrap();
        let before = fixture.authority_bytes();
        let (store, physical) = open().unwrap();
        assert!(
            !physical.used_previous_base(),
            "physical checks must reach App version admission: {case}"
        );
        let error = crate::project_bootstrap::read::qualify(&store, physical)
            .err()
            .unwrap();
        assert_eq!(error.code(), "recovery_required", "{case}: {error:?}");
        assert_eq!(
            error.detail(),
            "incompatible current owner versions or WorkPackage encoding",
            "{case}"
        );
        for error in [
            crate::project::status(fixture.roots()).unwrap_err(),
            fixture.query(original_review).unwrap_err(),
            fixture
                .work_package("review-record", original_review)
                .unwrap_err(),
        ] {
            assert_eq!(error.code(), "recovery_required", "{case}: {error:?}");
            assert_eq!(
                error.detail(),
                "incompatible current owner versions or WorkPackage encoding",
                "{case}"
            );
        }
        assert_eq!(
            fixture.authority_bytes(),
            before,
            "version rejection must not repair, append or publish: {case}"
        );
        std::fs::write(&pointer_path, &original_pointer_bytes).unwrap();
    }

    // A semantic WorkPackage3 failure may use the actual same-version predecessor and
    // canonical tail. This is a real successful public workflow, not padding.
    let mut pointer = original_pointer.clone();
    install_base(&mut pointer, "current", &bad_current);
    std::fs::write(&pointer_path, document(&pointer["body"])).unwrap();
    let before = fixture.authority_bytes();
    let (store, physical) = open().unwrap();
    assert!(!physical.used_previous_base());
    let recovered = crate::project_bootstrap::read::qualify(&store, physical).unwrap();
    assert!(recovered.source.used_previous_base());
    assert!(recovered.initialized().unwrap().owner_states().unwrap() == expected_states);
    assert_eq!(
        fixture.query(original_review).unwrap()["receipt"],
        *first_receipt
    );
    assert_eq!(
        crate::project::status(fixture.roots()).unwrap().as_json()["owner_roots"],
        json!(recovered.source.roots())
    );
    assert_eq!(
        fixture.authority_bytes(),
        before,
        "same-version fallback is read-only"
    );
    std::fs::write(&pointer_path, &original_pointer_bytes).unwrap();

    // This alternate WorkPackage state is internally complete and its root is real,
    // but it is not the state committed at the base's actual canonical anchor.
    let normal = fixture.cut();
    let current = &normal.view.initialized().unwrap().work_package;
    let empty = keelume_engine::work_package_spec::live::WorkPackageCurrentV2::empty(
        current.project().clone(),
        current.generation_id().clone(),
    )
    .unwrap()
    .owner_state()
    .unwrap();
    keelume_engine::work_package_spec::live::WorkPackageCurrentV2::from_owner_state(
        current.project(),
        current.generation_id(),
        normal.view.source.cut().last_sequence,
        &empty,
        Vec::new(),
    )
    .unwrap();
    assert_ne!(empty.root, expected_work_package.root);
    drop(normal);
    let mut pointer = original_pointer.clone();
    install_base(
        &mut pointer,
        "current",
        &serde_json::to_value(&empty).unwrap(),
    );
    pointer["body"]["previous"] = Value::Null;
    std::fs::write(&pointer_path, document(&pointer["body"])).unwrap();
    let before = fixture.authority_bytes();
    for error in [
        crate::project::status(fixture.roots()).unwrap_err(),
        fixture.query(original_review).unwrap_err(),
    ] {
        assert_eq!(error.code(), "recovery_required");
        assert_eq!(
            error.detail(),
            "base owner vector differs from exact canonical anchor"
        );
    }
    assert_eq!(
        fixture.authority_bytes(),
        before,
        "wrong anchored state must not become an empty owner or Missing"
    );
    // Restore only the valid predecessor reference; the wrong current still
    // cannot be admitted, but normal physical recovery can now proceed.
    pointer["body"]["previous"] = original_pointer["body"]["previous"].clone();
    std::fs::write(&pointer_path, document(&pointer["body"])).unwrap();
    let before = fixture.authority_bytes();
    let (store, physical) = open().unwrap();
    assert!(physical.used_previous_base());
    let recovered = crate::project_bootstrap::read::qualify(&store, physical).unwrap();
    assert!(recovered.initialized().unwrap().owner_states().unwrap() == expected_states);
    assert_eq!(
        fixture.query(original_review).unwrap()["receipt"],
        *first_receipt
    );
    assert_eq!(fixture.authority_bytes(), before);
    std::fs::write(&pointer_path, &original_pointer_bytes).unwrap();
    assert_eq!(
        std::fs::read(&pointer_path).unwrap(),
        original_pointer_bytes
    );
}

fn assert_live_work_package_state_root(cut: &crate::planning::service::CurrentPlanSourceV2) {
    use sha2::{Digest, Sha256};
    let owners = cut.view.initialized().unwrap();
    let state = owners.work_package.owner_state().unwrap();
    let current: Value = serde_json::from_slice(state.payload.as_bytes()).unwrap();
    assert_eq!(state.state_version, 8);
    assert_eq!(
        current["work_package_encoding"],
        "work_package_track_facts_v8"
    );
    let hash = |value: &Value| {
        format!(
            "sha256:{:x}",
            Sha256::digest(keelume_model::canonicalize_json_value_v1(value).unwrap())
        )
    };
    for entry in current["plan_facts"].as_array().unwrap() {
        assert_eq!(
            entry["facts"]["domain"],
            "keelume/current/work_package-plan-facts/v4"
        );
        assert_eq!(entry["facts"]["facts_version"], 4);
        assert_eq!(entry["facts_root"], hash(&entry["facts"]));
    }
    let tracks = current["work_packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|track| {
            let mut preimage = track.clone();
            preimage.as_object_mut().unwrap().remove("track_digest");
            preimage["originals"] = json!(
                track["originals"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|row| row["record"].clone())
                    .collect::<Vec<_>>()
            );
            preimage["domain"] = json!("keelume/current/work_package-track/v8");
            preimage["track_version"] = json!(8);
            preimage["project_id"] = json!(owners.bootstrap.project().id);
            preimage["generation_id"] = json!(cut.store.generation_id());
            assert_eq!(track["track_digest"], hash(&preimage));
            json!({"work_package_id":track["work_package_id"],"track_digest":track["track_digest"]})
        })
        .collect::<Vec<_>>();
    let preimage = keelume_model::canonicalize_json_value_v1(&json!({
        "domain":"keelume/current/work_package/v8","state_version":8,"work_package_encoding":"work_package_track_facts_v8",
        "project":owners.bootstrap.project(),"generation_id":cut.store.generation_id(),
        "plan_facts":current["plan_facts"].as_array().unwrap().iter().map(|entry| entry["facts_root"].clone()).collect::<Vec<_>>(),
        "selection":current["selection"],"decision_authority":current["decision_authority"],"tracks":tracks}))
    .unwrap();
    let independently_hashed = format!("sha256:{:x}", Sha256::digest(&preimage));
    assert_eq!(owners.work_package.root().as_str(), independently_hashed);
    assert_eq!(state.root, *owners.work_package.root());
    assert_eq!(
        cut.view
            .source
            .roots()
            .iter()
            .find(|root| root.owner == keelume_model::current::profile::CurrentOwner::WorkPackage)
            .unwrap()
            .root,
        state.root
    );
}

// Small-fixture oracle: compose finite WorkPackage7 preimages independently from
// complete expanded originals, without calling the production root composers.
fn oracle_work_package_j(value: &Value) -> Value {
    json!(support::digest_bytes(
        &keelume_model::canonicalize_json_value_v1(value).unwrap()
    ))
}
fn oracle_work_package_h(algorithm: &str, mut fields: Value) -> Value {
    fields["algorithm"] = json!(algorithm);
    oracle_work_package_j(&fields)
}
fn oracle_work_package_b(kind: &str, mut fields: Value) -> Value {
    fields["kind"] = json!(kind);
    oracle_work_package_h("keelume.work_package.behavior-basis.v2", fields)
}
fn oracle_plan_source_root(key: &Value, complete: &Value) -> Value {
    let content = if key["kind"] == "responsibility_source" {
        let assignment = oracle_work_package_h(
            "keelume.plan.source-assignment.v1",
            json!({
                "owner_work_package_id":complete["owner_work_package_id"],"required_support":complete["required_support"],
                "scope":complete["scope"],
            }),
        );
        json!({"content":complete["content"],"assignment_ref":assignment})
    } else {
        complete.clone()
    };
    oracle_work_package_h(
        "keelume.plan.commitment-source.v2",
        json!({"key":key,"content":content}),
    )
}
fn oracle_plan_source(source: &Value) -> Value {
    let id = oracle_work_package_h(
        "keelume.plan.commitment-source-id.v1",
        json!({"key":source["key"]}),
    );
    let root = oracle_plan_source_root(&source["key"], &source["content"]);
    assert_eq!(source["id"], id);
    assert_eq!(source["root"], root);
    oracle_work_package_b(
        "plan_source_original",
        json!({"id":id,"key":source["key"],"root":root}),
    )
}
fn oracle_resolved_bases(rows: &Value) -> Vec<Value> {
    rows.as_array()
        .unwrap()
        .iter()
        .map(|row| {
            let original_root = match row["reference"]["kind"].as_str().unwrap() {
                "plan_source" => oracle_plan_source(&row["original"]),
                "external" | "existing_behavior" => {
                    oracle_work_package_b("literal", json!({"value":row["original"]}))
                }
                kind => panic!("unexpected resolved basis kind: {kind}"),
            };
            oracle_work_package_b(
                "resolved_reference",
                json!({"reference":row["reference"],"original_root":original_root}),
            )
        })
        .collect()
}
fn oracle_behavior_rows(kind: &str, rows: &Value) -> Vec<Value> {
    rows.as_array()
        .unwrap()
        .iter()
        .map(|row| oracle_behavior_basis(kind, row))
        .collect()
}
fn oracle_interaction(row: &Value) -> Value {
    if row.is_null() {
        return Value::Null;
    }
    let guarantee_root = oracle_work_package_j(&row["guarantee"]);
    let basis = &row["full_basis"];
    let full_basis_root = oracle_work_package_h(
        "keelume.work_package.interaction-full-basis.v2",
        json!({
        "declaration":basis["declaration"],
        "scenario_roots":oracle_behavior_rows("scenario", &basis["scenarios"]),
        "verification":basis["verification"]}),
    );
    assert_eq!(row["guarantee_root"], guarantee_root);
    assert_eq!(row["full_basis_root"], full_basis_root);
    json!({"interaction_id":row["interaction_id"],"guarantee_root":guarantee_root,"full_basis_root":full_basis_root})
}
fn oracle_behavior_basis(kind: &str, basis: &Value) -> Value {
    let fields = match kind {
        "scenario" => {
            json!({"scenario":basis["scenario"],"basis_roots":oracle_resolved_bases(&basis["basis"]),
            "acceptance":basis["acceptance"],"verification":basis["verification"]})
        }
        "non_applicability" | "decision_applicability" | "interaction_applicability" => {
            return oracle_work_package_b(
                "non_applicability",
                json!({"declaration":basis["declaration"],
                "basis_roots":oracle_resolved_bases(&basis["basis"]),
                "witness_roots":oracle_behavior_rows("scenario", &basis["witnesses"])}),
            );
        }
        "plan_source" => {
            let mut fields = json!({"source_root":oracle_plan_source(&basis["source"]),"mapping":basis["mapping"]});
            match basis["mapping"]["applicability"]["kind"].as_str() {
                Some("applicable") => {
                    fields["scenario_roots"] =
                        json!(oracle_behavior_rows("scenario", &basis["scenarios"]))
                }
                Some("not_applicable") => {
                    fields["justification_root"] =
                        oracle_behavior_basis("non_applicability", &basis["justification"])
                }
                _ => panic!("invalid source applicability in complete oracle"),
            }
            fields
        }
        "partition" => {
            json!({"semantic":basis["semantic"],"witness_roots":oracle_behavior_rows("scenario", &basis["witnesses"])})
        }
        "decision" => {
            json!({"decision":basis["decision"],"partition_roots":oracle_behavior_rows("partition", &basis["partitions"])})
        }
        "decision_interaction_applicability" => {
            json!({"decision_root":oracle_behavior_basis("decision", &basis["decision"]),
            "justification_root":oracle_behavior_basis("non_applicability", &basis["justification"])})
        }
        "interaction" => oracle_interaction(basis),
        "interaction_selection" => {
            json!({"rationale":basis["rationale"],"interaction_ids":basis["interaction_ids"]})
        }
        "method_limit" => {
            json!({"declaration":basis["declaration"],"basis_roots":oracle_resolved_bases(&basis["basis"])})
        }
        "unfinished_capability" => json!({"declaration":basis["declaration"],
            "source_roots":basis["sources"].as_array().unwrap().iter().map(oracle_plan_source).collect::<Vec<_>>()}),
        "objective_risk" => {
            json!({"declared":basis["declared"],"derived_flags":basis["derived_flags"],"risk_root":basis["risk_root"]})
        }
        "commitment_delta" => json!({"lineage_root":basis["lineage_root"],
            "delta_root":oracle_commitment_delta(&basis["delta"], &basis["lineage_root"]),"correspondence":basis["correspondence"]}),
        _ => panic!("unsupported finite behavior oracle kind: {kind}"),
    };
    oracle_work_package_b(kind, fields)
}
fn oracle_work_package_source_roots(rows: &Value) -> Vec<Value> {
    rows.as_array().unwrap().iter().map(|row| {
        let key = &row["key"];
        assert_eq!(row["id"], oracle_work_package_h("keelume.work_package.commitment-source-id.v1", json!({"key":key})));
        let content_root = match key["kind"].as_str().unwrap() {
            "plan" => {
                let source_id = oracle_work_package_h("keelume.plan.commitment-source-id.v1", json!({"key":key["source_key"]}));
                assert_eq!(row["content"]["source_id"], source_id);
                let source_root = oracle_plan_source_root(&key["source_key"], &row["content"]["content"]);
                oracle_work_package_b("plan_source_content", json!({"source_id":source_id,"source_root":source_root}))
            }
            "work_package_obligation" if key["obligation"]["kind"] == "behavior" => {
                let kind = key["obligation"]["key"]["kind"].as_str().unwrap();
                assert_ne!(kind, "commitment_delta", "delta cannot recursively enter its source set");
                oracle_behavior_basis(kind, &row["content"])
            }
            "work_package_obligation" if key["obligation"]["kind"] == "formal" => oracle_work_package_b("literal", json!({"value":row["content"]})),
            "work_package_markdown" => oracle_work_package_b("literal", json!({"value":row["content"]})),
            kind => panic!("unexpected source oracle kind: {kind}"),
        };
        oracle_work_package_h("keelume.work_package.commitment-source.v2", json!({"id":row["id"],"key":key,
            "content_root":content_root,"relevant":row["relevant"],"review_keys":row["review_keys"]}))
    }).collect()
}
fn oracle_commitment_delta(delta: &Value, lineage_root: &Value) -> Value {
    let changed = |left: &Value, right: &Value| {
        left.as_array()
            .unwrap()
            .iter()
            .filter(|row| row["relevant"] == true)
            .filter(|row| {
                !right.as_array().unwrap().iter().any(|other| {
                    row["id"] == other["id"]
                        && row["key"] == other["key"]
                        && row["content"] == other["content"]
                        && row["relevant"] == other["relevant"]
                })
            })
            .map(|row| row["id"].clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        delta["changed_before"],
        json!(changed(&delta["before_sources"], &delta["after_sources"]))
    );
    assert_eq!(
        delta["changed_after"],
        json!(changed(&delta["after_sources"], &delta["before_sources"]))
    );
    let root = oracle_work_package_h(
        "keelume.work_package.commitment-delta.v2",
        json!({"lineage_root":lineage_root,
        "before_sources":oracle_work_package_source_roots(&delta["before_sources"]),
        "after_sources":oracle_work_package_source_roots(&delta["after_sources"]),
        "changed_before":delta["changed_before"],"changed_after":delta["changed_after"]}),
    );
    assert_eq!(delta["root"], root);
    root
}
fn oracle_behavior_obligation(row: &Value) -> Value {
    let kind = row["key"]["kind"].as_str().unwrap();
    let root = oracle_work_package_h(
        "keelume.work_package.behavior-obligation.v2",
        json!({
        "key":row["key"],"basis_root":oracle_behavior_basis(kind, &row["basis"]),
        "required_slots":row["required_slots"]}),
    );
    assert_eq!(row["obligation_root"], root);
    root
}
fn oracle_work_package_coverage_root(
    coverage: &Value,
    evolution: &Value,
    correspondence: &Value,
    plan_provenance: &Value,
    plan_coverage_root: &Value,
) -> Value {
    let obligations = coverage["behavior_obligations"].as_array().unwrap();
    let additional = obligations
        .iter()
        .filter(|row| row["key"]["kind"] == "commitment_delta")
        .collect::<Vec<_>>();
    assert!(additional.len() <= 1);
    let behavior = obligations
        .iter()
        .filter(|row| row["key"]["kind"] != "commitment_delta")
        .map(|row| {
            json!({"key":row["key"],"required_slots":row["required_slots"],
                "obligation_root":oracle_behavior_obligation(row)})
        })
        .collect::<Vec<_>>();
    let interactions = coverage["interactions"]
        .as_array()
        .unwrap()
        .iter()
        .map(oracle_interaction)
        .collect::<Vec<_>>();
    let base_root = oracle_work_package_h(
        "keelume.work_package.coverage.v2",
        json!({"plan_provenance":plan_provenance,"plan_coverage_root":plan_coverage_root,
            "semantic_digest":coverage["semantic_digest"],"risk":coverage["risk"],
            "derived_risk_flags":coverage["derived_risk_flags"],"risk_class":coverage["risk_class"],
            "required_slots":coverage["required_slots"],"milestone_bindings":coverage["milestone_bindings"],
            "formal_obligations":coverage["formal_obligations"],
            "behavior_obligations":behavior,"interactions":interactions}),
    );
    let root = if evolution.is_null() {
        assert!(additional.is_empty());
        base_root
    } else {
        let lineage_root = oracle_work_package_j(&evolution["lineage"]);
        assert_eq!(evolution["lineage_root"], lineage_root);
        let delta_root = oracle_commitment_delta(&evolution["commitment_delta"], &lineage_root);
        let additional = additional.first().map(|row| {
            assert_eq!(
                obligations.last().unwrap()["key"]["kind"],
                "commitment_delta",
                "the additional obligation follows the original ordered coverage"
            );
            assert_eq!(row["basis"]["lineage_root"], lineage_root);
            assert_eq!(row["basis"]["delta"], evolution["commitment_delta"]);
            assert_eq!(&row["basis"]["correspondence"], correspondence);
            json!({"key":row["key"],"required_slots":row["required_slots"],
                "obligation_root":oracle_behavior_obligation(row)})
        });
        oracle_work_package_h(
            "keelume.work_package.evolved-coverage.v2",
            json!({"base_coverage_root":base_root,"lineage_root":lineage_root,
                "delta_root":delta_root,"additional":additional}),
        )
    };
    assert_eq!(coverage["coverage_root"], root);
    root
}

fn oracle_review_packet_root(
    packet: &Value,
    generation: &Value,
    project: &Value,
    coverage_root: &Value,
) -> Value {
    assert_eq!(&packet["coverage_root"], coverage_root);
    let assigned = packet["obligations"].as_array().unwrap().iter().map(|row| {
        match row["key"]["kind"].as_str().unwrap() {
            "formal" => json!({"key":row["key"],"basis":row["basis"],"obligation_root":row["obligation_root"]}),
            "behavior" => {
                let root = oracle_behavior_obligation(&row["basis"]);
                assert_eq!(row["obligation_root"], root);
                json!({"key":row["key"],"obligation_root":root})
            }
            kind => panic!("unexpected assigned obligation kind: {kind}"),
        }
    }).collect::<Vec<_>>();
    let mut fields = json!({"generation_id":generation,"project_id":project,
        "candidate_ref":packet["candidate_ref"],"candidate_root":packet["candidate_root"],
        "participant_basis_root":packet["participant_basis_root"],"coverage_root":coverage_root,
        "slot":packet["slot"],"assigned":assigned});
    if let Some(evolution) = packet.get("evolution") {
        let lineage_root = oracle_work_package_j(&evolution["lineage"]);
        assert_eq!(evolution["lineage_root"], lineage_root);
        let delta = &evolution["commitment_delta"];
        let delta_root = oracle_commitment_delta(delta, &lineage_root);
        assert_eq!(evolution["commitment_delta_root"], delta_root);
        for (source_field, lineage_field) in [
            ("before_sources", "before_sources_root"),
            ("after_sources", "target_sources_root"),
        ] {
            assert_eq!(
                evolution["lineage"][lineage_field],
                oracle_work_package_h(
                    "keelume.work_package.commitment-source-set.v2",
                    json!({"sources":oracle_work_package_source_roots(&delta[source_field])})
                )
            );
        }
        let interactions = evolution["interactions"].as_array().unwrap().iter().map(|impact| {
            let before = oracle_interaction(&impact["before"]);
            let after = oracle_interaction(&impact["after"]);
            let guarantee_equal = !before.is_null() && !after.is_null()
                && impact["before"]["guarantee"] == impact["after"]["guarantee"];
            assert_eq!(impact["guarantee_equal"], json!(guarantee_equal));
            let mut fields = json!({"interaction_id":impact["interaction_id"],"before":before,"after":after,
                "guarantee_equal":guarantee_equal,"dependent_keys":impact["dependent_keys"]});
            let root = oracle_work_package_h("keelume.work_package.interaction-impact.v2", fields.clone());
            assert_eq!(impact["impact_root"], root);
            fields["impact_root"] = root;
            fields
        }).collect::<Vec<_>>();
        fields["evolution"] = json!({"lineage":evolution["lineage"],"lineage_root":lineage_root,
            "correspondence":evolution["correspondence"],"potential_carried":evolution["potential_carried"],
            "required_fresh":evolution["required_fresh"],"commitment_delta_root":delta_root,"interactions":interactions});
    }
    oracle_work_package_h("keelume.work_package.review-packet.v2", fields)
}

// The ref producer and full packet producer must expose exactly the same
// per-slot facts, including evolution and dynamic Finding/satisfaction facts.
// Independently compose the new preimage from complete expanded originals.
fn assert_work_package_packet_bundle(
    cut: &crate::planning::service::CurrentPlanSourceV2,
    reference: &keelume_model::WorkPackageSpecRef,
    previous_frozen: Option<&Value>,
) -> Value {
    let owners = cut.view.initialized().unwrap();
    let current = &owners.work_package;
    let bundle = current.review_packet_bundle(reference).unwrap();
    let expanded = expand_bundle(&bundle);
    assert_eq!(
        bundle["facts_encoding"],
        "work_package-facts-v5-with-bundle-json-pointers"
    );
    assert_eq!(bundle["reference_base"], "this_bundle");
    let record = current.record(reference).unwrap();
    let original = &expanded["common"];
    assert_eq!(original["candidate"], json!(record.candidate()));
    assert_eq!(
        original["markdown_body"],
        json!(record.artifact().markdown_body)
    );
    assert_eq!(
        original["participant_basis"],
        json!(record.participant_basis())
    );
    assert_eq!(
        original["coverage"],
        record.coverage().legacy_expanded().unwrap()
    );
    // Resolve the actual original Plan endpoint. Its unchanged coverage
    // compiler is an upstream dependency; no WorkPackage root composer is called.
    let approved = owners.planning.approved(record.plan_ref()).unwrap();
    let plan_artifact = cut
        .store
        .read_artifact(approved.artifact_reference())
        .unwrap();
    let keelume_model::declaration::DeclarationPayload::Plan(plan) = &plan_artifact.payload else {
        panic!("coverage oracle requires the original Approved Plan artifact")
    };
    assert_eq!(plan.state, DeclarationState::Approved);
    let plan_coverage =
        keelume_engine::CoverageCompiler::compile(keelume_engine::CoverageInputV1 {
            project: owners.bootstrap.project().clone(),
            candidate: plan.clone(),
        })
        .unwrap();
    let mut plan_provenance = json!({
        "plan_ref":record.plan_ref(),"artifact_ref":plan_artifact.reference,
        "plan_semantic_digest":plan_artifact.reference.semantic_digest
    });
    plan_provenance["root"] = oracle_work_package_h(
        "keelume-work_package-spec-plan-provenance-root-v1",
        plan_provenance.clone(),
    );
    let coverage_root = oracle_work_package_coverage_root(
        &original["coverage"],
        &original["evolution"],
        &json!(record.correspondence()),
        &plan_provenance,
        &json!(plan_coverage.coverage_root),
    );
    if original["evolution"].is_null() {
        assert!(previous_frozen.is_none());
    } else {
        let previous =
            previous_frozen.expect("evolution oracle needs the actual pre-transition Frozen");
        assert_eq!(previous["candidate"]["state"], "frozen");
        let lineage = &original["evolution"]["lineage"];
        assert_eq!(
            lineage["previous_frozen"]["reference"],
            previous["metadata"]["candidate_ref"]
        );
        assert_eq!(
            lineage["previous_frozen"]["coordinate"],
            previous["metadata"]["coordinate"]
        );
        assert_eq!(
            lineage["previous_sources_root"],
            oracle_work_package_h(
                "keelume.work_package.commitment-source-set.v2",
                json!({"sources":oracle_work_package_source_roots(&previous["sources"])}),
            )
        );
    }
    let slots = current
        .record(reference)
        .unwrap()
        .coverage()
        .required_slots();
    assert_eq!(expanded["packets"].as_array().unwrap().len(), slots.len());
    assert!(!slots.is_empty());
    for slot in slots {
        let facts = expanded["packets"]
            .as_array()
            .unwrap()
            .iter()
            .find(|facts| facts["packet"]["slot"] == json!(slot))
            .unwrap();
        assert_eq!(
            *facts,
            current
                .review_packet_facts(reference, *slot)
                .unwrap()
                .legacy_expanded()
                .unwrap()
        );
        let packet = &facts["packet"];
        assert_eq!(
            packet["packet_root"],
            oracle_review_packet_root(
                packet,
                &json!(current.generation_id()),
                &json!(current.project().id),
                &coverage_root,
            )
        );
    }
    expanded
}

// Persistence/atomicity witness: compare the entire payload and retained
// artifact identities, not just roots. This is not an independent semantic
// oracle; original Plan sources and finite Engine preimages cover content.
fn assert_complete_work_package_state_eq(
    actual: &keelume_engine::work_package_spec::live::WorkPackageCurrentV2,
    expected: &keelume_engine::work_package_spec::live::WorkPackageCurrentV2,
) {
    assert_eq!(actual.project(), expected.project());
    assert_eq!(actual.generation_id(), expected.generation_id());
    assert_eq!(actual.dependencies(), expected.dependencies());
    let actual_state = actual.owner_state().unwrap();
    let expected_state = expected.owner_state().unwrap();
    assert_eq!(actual_state, expected_state);
    let state: Value = serde_json::from_slice(expected_state.payload.as_bytes()).unwrap();
    assert_eq!(
        actual
            .current_records()
            .map(|row| row.reference())
            .collect::<Vec<_>>(),
        expected
            .current_records()
            .map(|row| row.reference())
            .collect::<Vec<_>>()
    );
    for track in state["work_packages"].as_array().unwrap() {
        for field in ["head", "reviewed"] {
            if track[field].is_null() {
                continue;
            }
            let reference = keelume_model::WorkPackageSpecRef::from_json_v1(&Fixture::bytes(
                &track[field]["metadata"]["candidate_ref"],
            ))
            .unwrap();
            let actual_record = actual.record(&reference).unwrap();
            let expected_record = expected.record(&reference).unwrap();
            assert_eq!(actual_record.artifact(), expected_record.artifact());
        }
    }
    for record in expected.current_records() {
        let work_package = &record.reference().work_package_id;
        assert_eq!(
            actual
                .latest_approved(work_package)
                .map(|row| (row.reference(), row.artifact_reference())),
            expected
                .latest_approved(work_package)
                .map(|row| (row.reference(), row.artifact_reference()))
        );
    }
}

// Expected public values come from complete canonical originals, independently
// of the response's common tables, references and comparison/root producers.
fn oracle_relation_applies(facts: &Value, source: &Value, work_package: &Value) -> bool {
    let declaration = &source["content"]["declaration"];
    match source["key"]["kind"].as_str() {
        Some("guarantee_use") => declaration["consumer_work_package_id"] == *work_package,
        Some("source_purpose") if declaration["purpose"] == "normative" => {
            declaration["source_refs"]
                .as_array()
                .unwrap()
                .iter()
                .any(|reference| {
                    facts["commitment_sources"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|original| {
                            if original["key"]["kind"] == "guarantee_use" {
                                original["content"]["declaration"]["consumer_work_package_id"]
                                    == *work_package
                                    && original["content"]["declaration"]["source_refs"]
                                        .as_array()
                                        .unwrap()
                                        .contains(reference)
                            } else if original["key"]["kind"] == "responsibility_source"
                                && original["key"]["source_ref"] == *reference
                            {
                                facts["source_assignments"].as_array().unwrap().iter().any(
                                    |assignment| {
                                        assignment["assignment_root"]
                                            == original["content"]["assignment_ref"]
                                            && assignment["assignment"]["scope"]
                                                .as_array()
                                                .unwrap()
                                                .contains(work_package)
                                    },
                                )
                            } else {
                                false
                            }
                        })
                })
        }
        _ => false,
    }
}

fn oracle_work_package_local_projection(facts: &Value, work_package: &Value) -> Value {
    let mut rows = serde_json::Map::new();
    for source in facts["commitment_sources"].as_array().unwrap() {
        let key = &source["key"];
        let content = &source["content"];
        let value = match key["kind"].as_str().unwrap() {
            "guarantee_use" | "source_purpose" => {
                if !oracle_relation_applies(facts, source, work_package) {
                    continue;
                }
                content.clone()
            }
            "responsibility_source" => {
                let assignment = &facts["source_assignments"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|entry| entry["assignment_root"] == content["assignment_ref"])
                    .expect("complete original source assignment")["assignment"];
                let owner = &assignment["owner_work_package_id"] == work_package;
                let member = assignment["scope"]
                    .as_array()
                    .unwrap()
                    .contains(work_package);
                let endpoint = &key["source_ref"]["upstream_work_package_id"] == work_package
                    || &key["source_ref"]["downstream_work_package_id"] == work_package;
                if !member && !endpoint {
                    continue;
                }
                let mut row = json!({"source_ref":key["source_ref"],"content":content["content"],
                    "owner_work_package_id":assignment["owner_work_package_id"],"work_package_in_scope":member,
                    "role":if owner {"owner"} else if member {"support"} else {"dependency_endpoint"}});
                if owner {
                    row["required_support"] = assignment["required_support"].clone();
                    row["scope"] = assignment["scope"].clone();
                }
                row
            }
            "work_package_membership" if &key["work_package_id"] == work_package => content.clone(),
            "milestone_membership"
                if content["work_package_ids"]
                    .as_array()
                    .unwrap()
                    .contains(work_package) =>
            {
                json!({"milestone_id":key["milestone_id"],"work_package_is_member":true,
                    "work_package_is_integration":content["integration_work_package_ids"].as_array().unwrap().contains(work_package)})
            }
            "work_package_membership"
            | "milestone_membership"
            | "selected_frontier"
            | "source_documents" => continue,
            other => panic!("unknown original source kind {other}"),
        };
        assert!(
            rows.insert(oracle_responsibility_source_key(key), value)
                .is_none()
        );
    }
    Value::Object(rows)
}
fn oracle_work_package_responsibility(facts: &Value, work_package: &Value) -> Value {
    if !facts["work_package_ids"]
        .as_array()
        .unwrap()
        .contains(work_package)
        || !work_package_responsibility_is_classified(facts)
    {
        return Value::Null;
    }
    let local = oracle_work_package_local_projection(facts, work_package);
    // Complete source originals arrive in source-ID order. LP3 and the RC3
    // relation arrays instead use canonical serialized source-key order.
    let mut ordered_keys = local.as_object().unwrap().keys().collect::<Vec<_>>();
    ordered_keys.sort();
    let keys = ordered_keys
        .into_iter()
        .map(|key| serde_json::from_str::<Value>(key).unwrap())
        .collect::<Vec<_>>();
    json!({"work_package":local,
        "consumed_guarantees":keys.iter().filter(|key| key["kind"] == "guarantee_use").collect::<Vec<_>>(),
        "normative_sources":keys.iter().filter(|key| key["kind"] == "source_purpose").collect::<Vec<_>>(),
        "execution_dependencies":facts["execution_dependencies"].as_array().unwrap().iter()
            .filter(|edge| edge["work_package_id"] == *work_package).map(|edge| &edge["provider_work_package_id"]).collect::<Vec<_>>()})
}

fn oracle_work_package_local_root(local: &Value) -> Value {
    let mut originals = local.as_object().unwrap().iter().collect::<Vec<_>>();
    originals.sort_by(|a, b| a.0.cmp(b.0));
    let rows = originals.into_iter().map(|(key,row)| {
        let key: Value = serde_json::from_str(key).unwrap();
        match key["kind"].as_str().unwrap() {
            "responsibility_source" => json!({"kind":"responsibility_source","source_key":key,
                "source_ref":row["source_ref"],"content_root":oracle_work_package_j(&row["content"]),
                "owner_work_package_id":row["owner_work_package_id"],"role":row["role"],"work_package_in_scope":row["work_package_in_scope"],
                "owner_scope_root":if row["role"] == "owner" {
                    oracle_work_package_j(&json!({"required_support":row["required_support"],"scope":row["scope"]}))
                } else {Value::Null}}),
            "work_package_membership" => json!({"kind":"work_package_membership","source_key":key,"content_root":oracle_work_package_j(row)}),
            "milestone_membership" => json!({"kind":"milestone_membership","source_key":key,
                "milestone_id":row["milestone_id"],"work_package_is_member":row["work_package_is_member"],
                "work_package_is_integration":row["work_package_is_integration"]}),
            "guarantee_use" | "source_purpose" => json!({"kind":key["kind"],"source_key":key,
                "content_root":oracle_work_package_h("keelume.plan.commitment-source.v2",json!({"key":key,"content":row}))}),
            other => panic!("unknown original local kind {other}"),
        }
    }).collect::<Vec<_>>();
    oracle_work_package_h(
        "keelume.work_package.local-responsibility.v3",
        json!({"rows":rows}),
    )
}
fn oracle_work_package_responsibility_composition(value: &Value) -> Value {
    if value.is_null() {
        return Value::Null;
    }
    json!({"local_projection_root":oracle_work_package_local_root(&value["work_package"]),
        "consumed_guarantees":value["consumed_guarantees"],"normative_sources":value["normative_sources"],
        "execution_dependencies":value["execution_dependencies"]})
}
fn oracle_work_package_plan_entry<'a>(entries: &'a Value, reference: &Value) -> &'a Value {
    let matches = entries
        .as_array()
        .unwrap()
        .iter()
        .filter(|entry| &entry["facts_root"] == reference)
        .collect::<Vec<_>>();
    assert_eq!(matches.len(), 1, "exact original Plan endpoint");
    matches[0]
}
fn oracle_work_package_public_basis(basis: &Value, entries: &Value) -> Value {
    let facts = &oracle_work_package_plan_entry(entries, &basis["facts_ref"])["facts"];
    json!({"project_id":facts["project_id"],"plan_ref":facts["plan_ref"],"plan_artifact":facts["plan_artifact"],
        "work_package_id":basis["work_package_id"],"context_root":facts["context_root"],
        "present":facts["work_package_ids"].as_array().unwrap().contains(&basis["work_package_id"]),
        "responsibility":oracle_work_package_responsibility(facts,&basis["work_package_id"]),
        "source_documents":facts["source_documents"]})
}
fn oracle_work_package_public_comparison(compact: &Value, entries: &Value) -> Value {
    let work_package = &compact["work_package_id"];
    let a = &oracle_work_package_plan_entry(entries, &compact["before"]["facts_ref"])["facts"];
    let b = &oracle_work_package_plan_entry(entries, &compact["after"]["facts_ref"])["facts"];
    let mut left = oracle_work_package_responsibility(a, work_package);
    let mut right = oracle_work_package_responsibility(b, work_package);
    let unknown = |facts: &Value, local: &Value| -> Option<String> {
        for source in facts["source_documents"].as_array().unwrap() {
            let role = facts["responsibility_contract"]["source_document_roles"]
                .as_array()
                .unwrap()
                .iter()
                .find(|role| role["source"] == *source);
            if role.is_none_or(|role| role["purpose"] == "unknown") {
                return Some(format!(
                    "unclassified_source_purpose:{}",
                    source["locator"].as_str().unwrap()
                ));
            }
            if role.is_some_and(|role| role["purpose"] == "normative")
                && source["observed_digest"].is_null()
                && local["normative_sources"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|key| key["source"] == *source)
            {
                return Some(format!(
                    "normative_source_content_not_observed:{}",
                    source["locator"].as_str().unwrap()
                ));
            }
        }
        None
    };
    let (status, reason) = if !a["work_package_ids"]
        .as_array()
        .unwrap()
        .contains(work_package)
        || !b["work_package_ids"]
            .as_array()
            .unwrap()
            .contains(work_package)
    {
        left = Value::Null;
        right = Value::Null;
        ("changed", "work_package_membership_changed".to_owned())
    } else if left.is_null() || right.is_null() {
        left = Value::Null;
        right = Value::Null;
        ("unknown", "unclassified_responsibility_basis".to_owned())
    } else if left != right {
        let mut changed = std::collections::BTreeSet::new();
        for (local, other) in [(&left, &right), (&right, &left)] {
            for (key, row) in local["work_package"].as_object().unwrap() {
                if other["work_package"].get(key) != Some(row) {
                    changed.insert(key.clone());
                }
            }
        }
        (
            "changed",
            format!(
                "relevant_responsibility_use_normative_or_execution_dependency_changed:{}",
                json!(changed)
            ),
        )
    } else if let Some(reason) = unknown(a, &left).or_else(|| unknown(b, &right)) {
        ("unknown", reason)
    } else {
        (
            "unchanged",
            "complete_relevant_responsibilities_equal".to_owned(),
        )
    };
    let root = oracle_work_package_h(
        "keelume.work_package.responsibility-comparison.v3",
        json!({
        "work_package_id":work_package,"before_plan":a["plan_ref"],"after_plan":b["plan_ref"],
        "before_facts_ref":compact["before"]["facts_ref"],"after_facts_ref":compact["after"]["facts_ref"],
        "before_context_root":a["context_root"],"after_context_root":b["context_root"],
        "status":status,"reason":reason,"before":oracle_work_package_responsibility_composition(&left),
        "after":oracle_work_package_responsibility_composition(&right)}),
    );
    assert_eq!(compact["status"], status);
    assert_eq!(compact["reason"], reason);
    assert_eq!(compact["root"], root, "independent complete-original RC");
    assert_eq!(compact["before"]["work_package_id"], *work_package);
    assert_eq!(compact["after"]["work_package_id"], *work_package);
    json!({"algorithm":"keelume.work_package.responsibility-comparison.v3","work_package_id":work_package,
        "status":status,"reason":reason,"root":root,
        "before":left,"after":right,"before_plan":a["plan_ref"],"after_plan":b["plan_ref"],
        "before_context_root":a["context_root"],"after_context_root":b["context_root"],
        "before_facts_ref":compact["before"]["facts_ref"],"after_facts_ref":compact["after"]["facts_ref"],
        "before_source_documents":a["source_documents"],"after_source_documents":b["source_documents"]})
}
#[test]
fn work_package_rc3_oracle_orders_relation_keys_independently_of_source_ids() {
    // Four complete relation originals form a small oracle input slice. The
    // public lifecycle separately supplies validated, closed Plan facts.
    let common = json!({"consumer_work_package_id":"T0000","consumer_definition":"common",
        "provider_work_package_id":"T0002","provider_definition":"independent",
        "source_refs":[{"kind":"requirement","requirement_id":"R0002"}]});
    let local = json!({"consumer_work_package_id":"T0000","consumer_definition":"local",
        "provider_work_package_id":"T0002","provider_definition":"independent",
        "source_refs":[{"kind":"dependency","upstream_work_package_id":"T0002","downstream_work_package_id":"T0000"}]});
    let document_a =
        json!({"kind":"other","locator":"fixture://a","observed_digest":data::digest('8')});
    let document_c =
        json!({"kind":"other","locator":"fixture://c","observed_digest":data::digest('8')});
    let normative_a =
        json!({"source":document_a,"purpose":"normative","source_refs":common["source_refs"]});
    let normative_c =
        json!({"source":document_c,"purpose":"normative","source_refs":common["source_refs"]});
    let requirement =
        json!({"source_ref":common["source_refs"][0],"content":"The exact consumed guarantee"});
    let dependency =
        json!({"source_ref":local["source_refs"][0],"content":"The exact execution dependency"});
    let mut common_key = common.clone();
    common_key["kind"] = json!("guarantee_use");
    let mut local_key = local.clone();
    local_key["kind"] = json!("guarantee_use");
    // This literal sequence is the independently specified canonical-key order.
    let original_rows = [
        json!({"key":common_key,"content":{"declaration":common,"sources":[requirement]}}),
        json!({"key":local_key,"content":{"declaration":local,"sources":[dependency]}}),
        json!({"key":{"kind":"source_purpose","source":document_a},
            "content":{"declaration":normative_a,"sources":[requirement]}}),
        json!({"key":{"kind":"source_purpose","source":document_c},
            "content":{"declaration":normative_c,"sources":[requirement]}}),
    ];
    let mut sources = original_rows
        .iter()
        .map(|row| {
            let mut original = row.clone();
            original["id"] = oracle_work_package_h(
                "keelume.plan.commitment-source-id.v1",
                json!({"key":row["key"]}),
            );
            original["root"] =
                oracle_work_package_h("keelume.plan.commitment-source.v2", row.clone());
            original
        })
        .collect::<Vec<_>>();
    sources.sort_by(|a, b| a["id"].as_str().unwrap().cmp(b["id"].as_str().unwrap()));
    for (kind, expected) in [
        (
            "guarantee_use",
            vec![&original_rows[1]["key"], &original_rows[0]["key"]],
        ),
        (
            "source_purpose",
            vec![&original_rows[3]["key"], &original_rows[2]["key"]],
        ),
    ] {
        assert_eq!(
            sources
                .iter()
                .filter(|row| row["key"]["kind"] == kind)
                .map(|row| &row["key"])
                .collect::<Vec<_>>(),
            expected,
            "{kind}: source-ID order reverses canonical-key order"
        );
    }
    let facts = json!({"work_package_ids":["T0000"],"plan_ref":{"plan_id":"P","revision":3},
        "domain":"keelume/current/work_package-plan-facts/v4","facts_version":4,
        "responsibility_classification":"known","source_review_bindings":[],
        "context_root":data::digest('a'),"source_assignments":[],"commitment_sources":sources,
        "source_documents":[document_a,document_c],
        "responsibility_contract":{"version":2,"guarantee_uses":[common,local],
            "source_document_roles":[normative_a,normative_c]},
        "execution_dependencies":[{"work_package_id":"T0000","provider_work_package_id":"T0002"}]});
    let responsibility = oracle_work_package_responsibility(&facts, &json!("T0000"));
    let expected_uses = json!([original_rows[0]["key"], original_rows[1]["key"]]);
    let expected_normative = json!([original_rows[2]["key"], original_rows[3]["key"]]);
    assert_eq!(responsibility["consumed_guarantees"], expected_uses);
    assert_eq!(responsibility["normative_sources"], expected_normative);
    let expected_lp = oracle_work_package_h(
        "keelume.work_package.local-responsibility.v3",
        json!({"rows":
            original_rows.iter().map(|row| json!({"kind":row["key"]["kind"],"source_key":row["key"],
                "content_root":oracle_work_package_h("keelume.plan.commitment-source.v2",row.clone())})).collect::<Vec<_>>()
        }),
    );
    let expected_composition = json!({"local_projection_root":expected_lp,
        "consumed_guarantees":expected_uses,"normative_sources":expected_normative,
        "execution_dependencies":["T0002"]});
    assert_eq!(
        oracle_work_package_responsibility_composition(&responsibility),
        expected_composition
    );
    let facts_ref = oracle_work_package_j(&facts);
    let root = oracle_work_package_h(
        "keelume.work_package.responsibility-comparison.v3",
        json!({
            "work_package_id":"T0000","before_plan":facts["plan_ref"],"after_plan":facts["plan_ref"],
            "before_facts_ref":facts_ref,"after_facts_ref":facts_ref,
            "before_context_root":facts["context_root"],"after_context_root":facts["context_root"],
            "status":"unchanged","reason":"complete_relevant_responsibilities_equal",
            "before":expected_composition,"after":expected_composition
        }),
    );
    let compact = json!({"work_package_id":"T0000","status":"unchanged",
        "reason":"complete_relevant_responsibilities_equal","root":root,
        "before":{"facts_ref":facts_ref,"work_package_id":"T0000"},
        "after":{"facts_ref":facts_ref,"work_package_id":"T0000"}});
    let comparison = oracle_work_package_public_comparison(
        &compact,
        &json!([{"facts_root":facts_ref,"facts":facts}]),
    );
    assert_eq!(comparison["root"], root);

    // Exercise the same finite decoder and exact wire-slot check as the long
    // public test, with no lifecycle work or producer-derived expectations.
    let rows = original_rows.iter().map(|row| {
        let source_index = facts["commitment_sources"].as_array().unwrap().iter()
            .position(|source| source["key"] == row["key"]).unwrap();
        json!({"source_index":source_index,"key":oracle_responsibility_source_key(&row["key"]),
            "value":{"$ref":format!("/common/plan_facts/0/facts/commitment_sources/{source_index}/content")}})
    }).collect::<Vec<_>>();
    let wire = json!({"work_package":{"$ref":"/common/responsibility_projections/0/value"},
        "consumed_guarantees":expected_uses,"normative_sources":expected_normative,"execution_dependencies":["T0002"]});
    let bundle = json!({"algorithm":"keelume.work_package.plan-qualification-preview.v1",
        "facts_encoding":"work_package-facts-v5-with-bundle-json-pointers","reference_base":"this_bundle",
        "root_scheme":"keelume.work_package.composed-roots.v4",
        "work_packages":[{"work_package_id":"T0000","comparison":{"before":wire,"after":wire}}],
        "common":{"plan_facts":[{"facts_root":facts_ref,"facts":facts}],
            "responsibility_rows":[{"facts_ref":facts_ref,"rows":rows}],
            "responsibility_projections":[{"facts_ref":facts_ref,"work_package_id":"T0000",
                "purpose":"responsibility-local-v1","present":true,"classification":"known","value":[0,1,2,3]}]}});
    let mut slots = Vec::new();
    task5_expect_responsibility_rows(&bundle, &mut slots);
    assert_eq!(slots.len(), 4);
    for side in ["before", "after"] {
        task5_expect_responsibility(
            &bundle,
            &mut slots,
            &format!("/work_packages/0/comparison/{side}"),
            &facts_ref,
            &json!("T0000"),
        );
    }
    let decoded = expand_work_package_facts_oracle(&bundle);
    assert_eq!(
        decoded["work_packages"][0]["comparison"]["before"],
        responsibility
    );
    assert_eq!(
        decoded["work_packages"][0]["comparison"]["after"],
        responsibility
    );
    assert_eq!(
        oracle_work_package_responsibility_composition(
            &decoded["work_packages"][0]["comparison"]["before"]
        ),
        expected_composition
    );
    // A single local has no reused dictionary rows. Its source-key-order
    // negative must reach that exact rejection without changing first-use order.
    assert_task5_source_key_order_negative(&bundle);
    for row in [0, 2] {
        let mut wrong = bundle.clone();
        let source = rows[row]["source_index"].as_u64().unwrap() as usize;
        wrong["common"]["responsibility_rows"][0]["rows"][row]["value"] = json!({
            "$ref":format!("/common/plan_facts/0/facts/commitment_sources/{}/content", (source + 1) % rows.len())
        });
        assert_eq!(
            work_package_responsibility_rows(&wrong),
            Err("leaf_endpoint"),
            "each new kind binds its own complete source content"
        );
    }
}

fn oracle_work_package_public_decision(compact: &Value, entries: &Value) -> Value {
    let mut value = compact.clone();
    if !compact["proof"].is_null() {
        value["proof"]["plan_basis"] =
            oracle_work_package_public_basis(&compact["proof"]["plan_basis"], entries);
    }
    if !compact["comparison"].is_null() {
        value["comparison"] =
            oracle_work_package_public_comparison(&compact["comparison"], entries);
    }
    value
}
fn oracle_work_package_current_applicability(
    cut: &crate::planning::service::CurrentPlanSourceV2,
) -> Value {
    let owners = cut.view.initialized().unwrap();
    let state = owners.work_package.owner_state().unwrap();
    let originals = state.payload.as_value();
    let entries = &originals["plan_facts"];
    for entry in entries.as_array().unwrap() {
        assert_eq!(entry["facts_root"], oracle_work_package_j(&entry["facts"]));
    }
    let selection = &originals["selection"];
    let tracks = originals["work_packages"].as_array().unwrap();
    let mut work_packages = std::collections::BTreeMap::new();
    if !selection.is_null() {
        for row in selection["decisions"].as_array().unwrap() {
            work_packages.insert(
                row["work_package_id"].as_str().unwrap().to_owned(),
                row.clone(),
            );
        }
        for work_package in selection["target_work_package_ids"].as_array().unwrap() {
            if let Some(track) = tracks
                .iter()
                .find(|track| &track["work_package_id"] == work_package)
            {
                if let Some(proof) = track["direct_approvals"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|proof| proof["plan_ref"] == selection["selected_plan"])
                {
                    work_packages.insert(
                        work_package.as_str().unwrap().to_owned(),
                        json!({"work_package_id":work_package,"qualified":true,
                        "status":"direct_approved","proof":proof,"comparison":null,
                        "reason":"actual_approval_on_current_selected_plan"}),
                    );
                }
            }
        }
        for (work_package, row) in &mut work_packages {
            row["latest_candidate_ref"] = tracks
                .iter()
                .find(|track| track["work_package_id"] == work_package.as_str())
                .map(|track| track["head"]["metadata"]["candidate_ref"].clone())
                .unwrap_or(Value::Null);
            row["in_selected_frontier"] = json!(
                selection["selected_frontier"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(work_package))
            );
            row["execution_ready"] = json!(false);
        }
    }
    let mut expected = json!({"generation_id":cut.store.generation_id(),"project_id":owners.bootstrap.project().id,
        "planning_root":owners.planning.root(),"work_package_root":owners.work_package.root(),
        "selected_plan":if selection.is_null(){Value::Null}else{selection["selected_plan"].clone()},
        "selection_cut":selection,"work_packages":work_packages.into_values().collect::<Vec<_>>(),"write_authorized":false,
        "limitations":["the fixed selection cut is not rewritten by later approvals; only the current view receives direct-approval overlays",
            "historical selection cuts require explicit historical inspection","qualification is not execution authority"]});
    expected["algorithm"] = json!("keelume.work_package.current-applicability.v4");
    let root = oracle_work_package_j(&expected);
    if !selection.is_null() {
        expected["selection_cut"]["decisions"] = json!(
            selection["decisions"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| oracle_work_package_public_decision(row, entries))
                .collect::<Vec<_>>()
        );
    }
    expected["work_packages"] = json!(
        expected["work_packages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| oracle_work_package_public_decision(row, entries))
            .collect::<Vec<_>>()
    );
    expected["root"] = root;
    expected["applicability_encoding"] =
        json!("work_package-applicability-v6-with-bundle-json-pointers");
    expected["facts_encoding"] = json!("work_package-facts-v5-with-bundle-json-pointers");
    expected["reference_base"] = json!("this_bundle");
    expected["root_scheme"] = json!("keelume.work_package.composed-roots.v4");
    expected
}

fn task5_expect_ref(bundle: &Value, slots: &mut Vec<String>, slot: &str, target: String) {
    assert_eq!(
        bundle.pointer(slot).unwrap(),
        &json!({"$ref":target}),
        "declared ref {slot}"
    );
    slots.push(slot.to_owned());
}
fn task5_plan_position(bundle: &Value, facts_ref: &Value) -> usize {
    bundle["common"]["plan_facts"]
        .as_array()
        .unwrap()
        .iter()
        .position(|entry| &entry["facts_root"] == facts_ref)
        .expect("required public Plan endpoint")
}
fn task5_expect_responsibility(
    bundle: &Value,
    slots: &mut Vec<String>,
    slot: &str,
    facts_ref: &Value,
    work_package: &Value,
) {
    let index = task5_plan_position(bundle, facts_ref);
    let facts = &bundle["common"]["plan_facts"][index]["facts"];
    let expected = oracle_work_package_responsibility(facts, work_package);
    if expected.is_null() {
        assert!(bundle.pointer(slot).unwrap().is_null());
        return;
    }
    assert_eq!(
        bundle
            .pointer(slot)
            .unwrap()
            .as_object()
            .unwrap()
            .keys()
            .collect::<std::collections::BTreeSet<_>>(),
        expected
            .as_object()
            .unwrap()
            .keys()
            .collect::<std::collections::BTreeSet<_>>(),
        "current responsibility wrapper has exactly the RC3 fields"
    );
    let subjects = vec![(format!("{slot}/work_package"), work_package.clone())];
    for field in [
        "consumed_guarantees",
        "normative_sources",
        "execution_dependencies",
    ] {
        assert_eq!(
            bundle.pointer(&format!("{slot}/{field}")).unwrap(),
            &expected[field]
        );
    }
    for (path, subject) in subjects {
        let entries = bundle["common"]["responsibility_projections"]
            .as_array()
            .unwrap();
        let matches = entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| {
                &entry["facts_ref"] == facts_ref
                    && entry["work_package_id"] == subject
                    && entry["purpose"] == "responsibility-local-v1"
            })
            .collect::<Vec<_>>();
        assert_eq!(
            matches.len(),
            1,
            "exact responsibility endpoint/WorkPackage/purpose"
        );
        task5_expect_ref(
            bundle,
            slots,
            &path,
            format!("/common/responsibility_projections/{}/value", matches[0].0),
        );
    }
}
// Inspect each distinct row's exact declared leaf slot once. Both the small
// transport witness and the public full-value oracle exercise this check.
fn task5_expect_responsibility_rows(bundle: &Value, slots: &mut Vec<String>) {
    let plans = bundle["common"]["plan_facts"].as_array().unwrap();
    for (group_index, group) in bundle["common"]["responsibility_rows"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        let p = task5_plan_position(bundle, &group["facts_ref"]);
        for (row_index, entry) in group["rows"].as_array().unwrap().iter().enumerate() {
            let source_index = entry["source_index"].as_u64().unwrap() as usize;
            let source = &plans[p]["facts"]["commitment_sources"][source_index];
            assert_eq!(
                entry["key"],
                oracle_responsibility_source_key(&source["key"])
            );
            let row = &entry["value"];
            let target = format!("/common/plan_facts/{p}/facts/commitment_sources/{source_index}");
            let slot = format!("/common/responsibility_rows/{group_index}/rows/{row_index}/value");
            match source["key"]["kind"].as_str().unwrap() {
                "responsibility_source" => {
                    for (field, suffix) in [
                        ("source_ref", "key/source_ref"),
                        ("content", "content/content"),
                    ] {
                        if row.get(field).is_some() {
                            task5_expect_ref(
                                bundle,
                                slots,
                                &format!("{slot}/{field}"),
                                format!("{target}/{suffix}"),
                            );
                        }
                    }
                    let assignment = plans[p]["facts"]["source_assignments"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .position(|entry| {
                            entry["assignment_root"] == source["content"]["assignment_ref"]
                        })
                        .expect("original source assignment");
                    for field in ["required_support", "scope"] {
                        if row.get(field).is_some() {
                            task5_expect_ref(
                                bundle,
                                slots,
                                &format!("{slot}/{field}"),
                                format!(
                                    "/common/plan_facts/{p}/facts/source_assignments/{assignment}/assignment/{field}"
                                ),
                            );
                        }
                    }
                }
                "guarantee_use" | "source_purpose" | "work_package_membership" => {
                    task5_expect_ref(bundle, slots, &slot, format!("{target}/content"))
                }
                "milestone_membership" => {}
                other => panic!("unexpected source kind {other}"),
            }
        }
    }
}

fn assert_task5_public_bundle(
    bundle: &Value,
    cut: &crate::planning::service::CurrentPlanSourceV2,
) -> Vec<String> {
    let ordinary = work_package_fixture_facts(bundle);
    for table in [
        "plan_facts",
        "responsibility_rows",
        "responsibility_projections",
        "work_package_projections",
    ] {
        assert_eq!(ordinary["common"][table], bundle["common"][table]);
    }
    assert_eq!(ordinary["coverage"], bundle["coverage"]);
    assert_eq!(
        ordinary["current_applicability"],
        bundle["current_applicability"]
    );
    let expanded = expand_work_package_facts_oracle(bundle);
    let app_path = if bundle["algorithm"] == "keelume.work_package.current-applicability.v4" {
        ""
    } else {
        "/current_applicability"
    };
    assert_eq!(
        applicability_semantics(expanded.pointer(app_path).unwrap()),
        oracle_work_package_current_applicability(cut)
    );
    let owners = cut.view.initialized().unwrap();
    let state = owners.work_package.owner_state().unwrap();
    let originals = state.payload.as_value();
    let mut slots = Vec::new();
    let plans = bundle["common"]["plan_facts"].as_array().unwrap();
    for entry in plans {
        assert_eq!(
            entry,
            oracle_work_package_plan_entry(&originals["plan_facts"], &entry["facts_root"])
        );
        assert_eq!(entry["facts_root"], oracle_work_package_j(&entry["facts"]));
    }
    let projections = bundle["common"]["responsibility_projections"]
        .as_array()
        .unwrap();
    for (index, entry) in projections.iter().enumerate() {
        let p = task5_plan_position(bundle, &entry["facts_ref"]);
        let facts = &plans[p]["facts"];
        let present = facts["work_package_ids"]
            .as_array()
            .unwrap()
            .contains(&entry["work_package_id"]);
        let known = work_package_responsibility_is_classified(facts);
        assert_eq!(entry["purpose"], "responsibility-local-v1");
        assert_eq!(entry["present"], present);
        assert_eq!(
            entry["classification"],
            if known { "known" } else { "unknown" }
        );
        let expected = if present && known {
            oracle_work_package_local_projection(facts, &entry["work_package_id"])
        } else {
            Value::Null
        };
        assert_eq!(
            expanded["common"]["responsibility_projections"][index]["value"],
            expected
        );
    }
    task5_expect_responsibility_rows(bundle, &mut slots);
    // Candidate/facts metadata are exact retained inputs, not an inference from
    // the first public pointer. Never substitute the whole Plan source universe.
    fn behavior_inputs(value: &Value, result: &mut Vec<Value>) {
        if value.get("candidate").is_some()
            && value.get("objective_risk").is_some()
            && value.get("interaction_roots").is_some()
            && value.get("plan_sources").is_some()
        {
            result.push(value.clone());
            return;
        }
        match value {
            Value::Object(fields) => fields
                .values()
                .for_each(|value| behavior_inputs(value, result)),
            Value::Array(values) => values
                .iter()
                .for_each(|value| behavior_inputs(value, result)),
            _ => {}
        }
    }
    let mut retained = Vec::new();
    behavior_inputs(originals, &mut retained);
    for (index, fact) in bundle["common"]["work_package_facts"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        let original = &fact["originals"];
        let matches = retained
            .iter()
            .filter(|value| {
                value["candidate"] == original["candidate"]
                    && value["objective_risk"] == original["objective_risk"]
                    && value["interaction_roots"] == original["interaction_roots"]
            })
            .collect::<Vec<_>>();
        assert!(
            !matches.is_empty(),
            "public behavior facts have an exact retained original"
        );
        let selector = &matches[0]["plan_sources"];
        assert!(
            matches
                .iter()
                .all(|value| &value["plan_sources"] == selector)
        );
        let p = task5_plan_position(bundle, &selector["facts_ref"]);
        let sources = plans[p]["facts"]["commitment_sources"].as_array().unwrap();
        let ids = selector["source_ids"].as_array().unwrap();
        assert_eq!(
            original["plan_sources"].as_array().unwrap().len(),
            ids.len()
        );
        for (position, id) in ids.iter().enumerate() {
            let source = sources
                .iter()
                .position(|source| &source["id"] == id)
                .unwrap();
            task5_expect_ref(
                bundle,
                &mut slots,
                &format!("/common/work_package_facts/{index}/originals/plan_sources/{position}"),
                format!("/common/plan_facts/{p}/facts/commitment_sources/{source}"),
            );
        }
    }
    for section in [
        format!("{app_path}/work_packages"),
        format!("{app_path}/selection_cut/decisions"),
    ] {
        let Some(rows) = bundle.pointer(&section).and_then(Value::as_array) else {
            continue;
        };
        for (index, row) in rows.iter().enumerate() {
            let path = format!("{section}/{index}");
            if !row["proof"].is_null() {
                let basis = &row["proof"]["plan_basis"];
                let matches = plans
                    .iter()
                    .enumerate()
                    .filter(|(_, entry)| {
                        entry["facts"]["plan_artifact"] == basis["plan_artifact"]
                            && entry["facts"]["plan_ref"] == basis["plan_ref"]
                    })
                    .collect::<Vec<_>>();
                assert_eq!(matches.len(), 1);
                let (p, entry) = matches[0];
                task5_expect_responsibility(
                    bundle,
                    &mut slots,
                    &format!("{path}/proof/plan_basis/responsibility"),
                    &entry["facts_root"],
                    &row["work_package_id"],
                );
                task5_expect_ref(
                    bundle,
                    &mut slots,
                    &format!("{path}/proof/plan_basis/source_documents"),
                    format!("/common/plan_facts/{p}/facts/source_documents"),
                );
            }
            if !row["comparison"].is_null() {
                let comparison = &row["comparison"];
                let a = task5_plan_position(bundle, &comparison["before_facts_ref"]);
                let b = task5_plan_position(bundle, &comparison["after_facts_ref"]);
                let classified = [a, b].into_iter().all(|p| {
                    work_package_responsibility_is_classified(&plans[p]["facts"])
                        && plans[p]["facts"]["work_package_ids"]
                            .as_array()
                            .unwrap()
                            .contains(&row["work_package_id"])
                });
                for (side, p) in [("before", a), ("after", b)] {
                    let slot = format!("{path}/comparison/{side}");
                    if classified {
                        task5_expect_responsibility(
                            bundle,
                            &mut slots,
                            &slot,
                            &plans[p]["facts_root"],
                            &row["work_package_id"],
                        );
                    } else {
                        assert!(bundle.pointer(&slot).unwrap().is_null());
                    }
                    task5_expect_ref(
                        bundle,
                        &mut slots,
                        &format!("{path}/comparison/{side}_source_documents"),
                        format!("/common/plan_facts/{p}/facts/source_documents"),
                    );
                }
            }
        }
    }
    // The public query's current record directly exercises PlanSource.content.
    if let Some(record) = bundle
        .get("candidate")
        .filter(|value| value.get("metadata").is_some())
    {
        let reference = keelume_model::WorkPackageSpecRef::from_json_v1(&Fixture::bytes(
            &record["metadata"]["candidate_ref"],
        ))
        .unwrap();
        let original = owners.work_package.record(&reference).unwrap();
        assert_eq!(
            expanded["candidate"]["candidate"],
            json!(original.candidate())
        );
        assert_eq!(
            expanded["candidate"]["markdown_body"],
            json!(original.artifact().markdown_body)
        );
        assert_eq!(
            expanded["candidate"]["participant_basis"],
            json!(original.participant_basis())
        );
        let event = cut
            .store
            .lookup_current_operation_v2(
                &cut.view.source,
                &keelume_model::event::OperationAddress::Public(
                    original
                        .coordinate()
                        .operation_key(cut.store.generation_id()),
                ),
            )
            .unwrap()
            .unwrap();
        let event_record = work_package_event_record(event.payload());
        for field in ["metadata", "participant_basis", "inherited_findings"] {
            assert_eq!(
                expanded["candidate"][field], event_record[field],
                "original candidate field: {field}"
            );
        }
        let persisted = &originals["work_packages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|track| track["work_package_id"] == json!(reference.work_package_id))
            .unwrap()["head"];
        for field in ["reviews", "reviewer_occupancy"] {
            assert_eq!(
                expanded["candidate"][field], persisted[field],
                "public projection must retain the complete persisted {field}"
            );
        }
        let basis = &record["plan_basis"];
        let p = plans
            .iter()
            .position(|entry| entry["facts"]["plan_artifact"] == basis["plan_artifact"])
            .unwrap();
        for (index, row) in record["sources"]
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
            .filter(|(_, row)| row["key"]["kind"] == "plan")
        {
            let source = plans[p]["facts"]["commitment_sources"]
                .as_array()
                .unwrap()
                .iter()
                .position(|source| {
                    source["id"] == row["content"]["source_id"]
                        && source["key"] == row["key"]["source_key"]
                })
                .unwrap();
            task5_expect_ref(
                bundle,
                &mut slots,
                &format!("/candidate/sources/{index}/content/content"),
                format!("/common/plan_facts/{p}/facts/commitment_sources/{source}/content"),
            );
        }
    }
    slots.sort();
    slots.dedup();
    slots
}

fn assert_task5_source_key_order_negative(bundle: &Value) {
    let dictionary =
        work_package_responsibility_rows(bundle).expect("valid source-key-order input");
    // Pick the first multi-row local: earlier locals have at most one key.
    // Swap complete rows within its endpoint while preserving every index.
    // First-use order therefore stays valid, and no earlier local can turn
    // the substitution into duplicate_key or source_key_order by accident.
    // This does not require another WorkPackage to reuse either dictionary row.
    let projection = bundle["common"]["responsibility_projections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|projection| {
            projection["value"]
                .as_array()
                .is_some_and(|indices| indices.len() >= 2)
        })
        .expect("source-key-order witness has a multi-row local");
    let left = projection["value"][0].as_u64().unwrap() as usize;
    let right = projection["value"][1].as_u64().unwrap() as usize;
    let facts_ref = dictionary[left].0;
    let offset = dictionary
        .iter()
        .position(|(facts, _)| *facts == facts_ref)
        .unwrap();
    let mut changed = bundle.clone();
    let rows = changed["common"]["responsibility_rows"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|group| group["facts_ref"].as_str() == Some(facts_ref))
        .unwrap()["rows"]
        .as_array_mut()
        .unwrap();
    rows.swap(left - offset, right - offset);
    assert_eq!(
        work_package_responsibility_rows(&changed),
        Err("source_key_order")
    );
}

fn assert_task5_public_ref_negatives(
    bundle: &Value,
    cut: &crate::planning::service::CurrentPlanSourceV2,
) {
    let slots = assert_task5_public_bundle(bundle, cut);
    let plans = bundle["common"]["plan_facts"].as_array().unwrap();
    assert!(plans.len() >= 2, "real simultaneous Plan endpoints");
    let mut cases = Vec::new();
    for (name, slot) in [
        (
            "original source",
            slots.iter().find(|path| {
                path.starts_with("/common/work_package_facts/")
                    && path.contains("/originals/plan_sources/")
            }),
        ),
        (
            "PlanSource content",
            slots.iter().find(|path| {
                path.starts_with("/candidate/sources/") && path.ends_with("/content/content")
            }),
        ),
    ] {
        let slot = slot.expect("real declared Plan source slot");
        let path = bundle.pointer(slot).unwrap()["$ref"].as_str().unwrap();
        let mut parts = path.split('/').map(str::to_owned).collect::<Vec<_>>();
        let p = parts[3].parse::<usize>().unwrap();
        let s = parts[6].parse::<usize>().unwrap();
        let source = &plans[p]["facts"]["commitment_sources"][s];
        let sources = plans[p]["facts"]["commitment_sources"].as_array().unwrap();
        assert!(sources.len() > 1);
        parts[6] = ((s + 1) % sources.len()).to_string();
        cases.push((
            format!("{name}: existing wrong source"),
            slot.clone(),
            json!({"$ref":parts.join("/")}),
        ));
        parts[6] = s.to_string();
        let (other, position) = plans
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != p)
            .find_map(|(index, entry)| {
                entry["facts"]["commitment_sources"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .position(|row| row["id"] == source["id"])
                    .map(|position| (index, position))
            })
            .unwrap();
        parts[3] = other.to_string();
        parts[6] = position.to_string();
        cases.push((
            format!("{name}: existing wrong endpoint"),
            slot.clone(),
            json!({"$ref":parts.join("/")}),
        ));
        parts[3] = plans.len().to_string();
        cases.push((
            format!("{name}: dangling endpoint"),
            slot.clone(),
            json!({"$ref":parts.join("/")}),
        ));
    }
    let local = slots
        .iter()
        .find(|path| path.contains("/comparison/before/work_package"))
        .unwrap();
    let pointer = bundle.pointer(local).unwrap()["$ref"].as_str().unwrap();
    let index = pointer.split('/').nth(3).unwrap().parse::<usize>().unwrap();
    let projections = bundle["common"]["responsibility_projections"]
        .as_array()
        .unwrap();
    let original = &projections[index];
    for (name, position) in [
        (
            "existing wrong responsibility endpoint",
            projections.iter().position(|row| {
                row["work_package_id"] == original["work_package_id"]
                    && row["facts_ref"] != original["facts_ref"]
            }),
        ),
        (
            "existing wrong responsibility WorkPackage",
            projections.iter().position(|row| {
                row["work_package_id"] != original["work_package_id"]
                    && row["facts_ref"] == original["facts_ref"]
            }),
        ),
    ] {
        cases.push((name.to_owned(),local.clone(),json!({"$ref":format!("/common/responsibility_projections/{}/value",position.unwrap())})));
    }
    cases.push((
        "wrong responsibility purpose".to_owned(),
        format!("/common/responsibility_projections/{index}/purpose"),
        json!("different-purpose"),
    ));
    for (name, slot, replacement) in cases {
        let mut changed = bundle.clone();
        *changed.pointer_mut(&slot).unwrap() = replacement;
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                assert_task5_public_bundle(&changed, cut);
            }))
            .is_err(),
            "must reject public wire substitution: {name}"
        );
    }
    let dictionary = work_package_responsibility_rows(bundle).unwrap();
    let sample = projections
        .iter()
        .position(|row| {
            row["value"]
                .as_array()
                .is_some_and(|indices| !indices.is_empty())
        })
        .unwrap();
    let first = projections[sample]["value"][0].as_u64().unwrap() as usize;
    let reject = |changed: &Value, expected| {
        assert_eq!(work_package_responsibility_rows(changed), Err(expected));
    };
    for invalid in [json!(-1), json!(0.5), json!(dictionary.len())] {
        let mut changed = bundle.clone();
        changed["common"]["responsibility_projections"][sample]["value"][0] = invalid;
        reject(&changed, "row_index");
    }
    let other = dictionary
        .iter()
        .position(|(facts, _)| *facts != dictionary[first].0)
        .unwrap();
    let mut changed = bundle.clone();
    changed["common"]["responsibility_projections"][sample]["value"][0] = json!(other);
    reject(&changed, "row_endpoint");
    let mut changed = bundle.clone();
    let indices = changed["common"]["responsibility_projections"][sample]["value"]
        .as_array_mut()
        .unwrap();
    indices.insert(1, indices[0].clone());
    reject(&changed, "duplicate_index");

    let (projection, position, variant) = projections
        .iter()
        .enumerate()
        .find_map(|(p, projection)| {
            projection["value"]
                .as_array()?
                .iter()
                .enumerate()
                .find_map(|(i, index)| {
                    let current = index.as_u64().unwrap() as usize;
                    dictionary
                        .iter()
                        .enumerate()
                        .find(|(other, (facts, row))| {
                            *other != current
                                && *facts == dictionary[current].0
                                && row["key"] == dictionary[current].1["key"]
                        })
                        .map(|(other, _)| (p, i, other))
                })
        })
        .expect("public endpoint contains distinct variants of a shared source");
    let mut changed = bundle.clone();
    changed["common"]["responsibility_projections"][projection]["value"]
        .as_array_mut()
        .unwrap()
        .insert(position + 1, json!(variant));
    reject(&changed, "duplicate_key");

    assert_task5_source_key_order_negative(bundle);

    let mut changed = bundle.clone();
    let groups = changed["common"]["responsibility_rows"]
        .as_array_mut()
        .unwrap();
    groups.insert(1, groups[0].clone());
    reject(&changed, "group_order");
    let mut changed = bundle.clone();
    changed["common"]["responsibility_rows"][0]["rows"] = json!([]);
    reject(&changed, "empty_group");
    let mut changed = bundle.clone();
    let rows = changed["common"]["responsibility_rows"][0]["rows"]
        .as_array_mut()
        .unwrap();
    rows.push(rows[0].clone());
    reject(&changed, "duplicate_row");

    let first_group = &bundle["common"]["responsibility_rows"][0];
    let plan = task5_plan_position(bundle, &first_group["facts_ref"]);
    let sources = plans[plan]["facts"]["commitment_sources"]
        .as_array()
        .unwrap();
    let source = first_group["rows"][0]["source_index"].as_u64().unwrap() as usize;
    let mut changed = bundle.clone();
    changed["common"]["responsibility_rows"][0]["rows"][0]["source_index"] = json!(sources.len());
    reject(&changed, "source_index");
    assert!(sources.len() > 1);
    let mut changed = bundle.clone();
    changed["common"]["responsibility_rows"][0]["rows"][0]["source_index"] =
        json!((source + 1) % sources.len());
    reject(&changed, "source_key");
    let mut changed = bundle.clone();
    changed["common"]["responsibility_rows"][0]["rows"][0]["key"] = json!("{}");
    reject(&changed, "source_key");

    let groups = bundle["common"]["responsibility_rows"].as_array().unwrap();
    let find_kind = |kind: &str| {
        groups
            .iter()
            .enumerate()
            .find_map(|(g, group)| {
                let p = task5_plan_position(bundle, &group["facts_ref"]);
                group["rows"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .enumerate()
                    .find_map(|(r, row)| {
                        let source = row["source_index"].as_u64().unwrap() as usize;
                        (plans[p]["facts"]["commitment_sources"][source]["key"]["kind"] == kind)
                            .then_some((g, r, p, source))
                    })
            })
            .unwrap()
    };
    let (g, r, p, source) = find_kind("responsibility_source");
    let mut changed = bundle.clone();
    let role = &mut changed["common"]["responsibility_rows"][g]["rows"][r]["value"];
    role["work_package_in_scope"] = json!(!role["work_package_in_scope"].as_bool().unwrap());
    reject(&changed, "row_role");
    let mut changed = bundle.clone();
    changed["common"]["responsibility_rows"][g]["rows"][r]["value"]["content"] = json!({"$ref":format!("/common/plan_facts/{}/facts/commitment_sources/{source}/content/content", (p + 1) % plans.len())});
    reject(&changed, "leaf_endpoint");
    let (g, r, p, source) = find_kind("work_package_membership");
    let mut changed = bundle.clone();
    changed["common"]["plan_facts"][p]["facts"]["commitment_sources"][source]["key"]["kind"] =
        json!("unknown_kind");
    changed["common"]["responsibility_rows"][g]["rows"][r]["key"] =
        json!(oracle_responsibility_source_key(
            &changed["common"]["plan_facts"][p]["facts"]["commitment_sources"][source]["key"]
        ));
    reject(&changed, "row_kind");

    let mut changed = bundle.clone();
    changed["common"]["responsibility_projections"][sample]["classification"] = json!("unknown");
    reject(&changed, "projection_classification");
    let mut changed = bundle.clone();
    changed["common"]["responsibility_projections"][sample]["value"] = Value::Null;
    reject(&changed, "projection_indices");
    let mut changed = bundle.clone();
    changed["facts_encoding"] = json!("work_package-facts-v2-with-bundle-json-pointers");
    reject(&changed, "encoding");

    let mut changed = bundle.clone();
    let last = dictionary.len() - 1;
    for projection in changed["common"]["responsibility_projections"]
        .as_array_mut()
        .unwrap()
    {
        if let Some(indices) = projection["value"].as_array_mut() {
            indices.retain(|index| index.as_u64().unwrap() as usize != last);
        }
    }
    reject(&changed, "unreferenced_row");
    assert!(groups[0]["rows"].as_array().unwrap().len() >= 2);
    let mut changed = bundle.clone();
    changed["common"]["responsibility_rows"][0]["rows"]
        .as_array_mut()
        .unwrap()
        .swap(0, 1);
    for projection in changed["common"]["responsibility_projections"]
        .as_array_mut()
        .unwrap()
    {
        if let Some(indices) = projection["value"].as_array_mut() {
            for index in indices {
                match index.as_u64().unwrap() {
                    0 => *index = json!(1),
                    1 => *index = json!(0),
                    _ => {}
                }
            }
        }
    }
    reject(&changed, "row_first_use_order");
}
fn assert_task5_status_table_ordering(
    bundle: &Value,
    cut: &crate::planning::service::CurrentPlanSourceV2,
) {
    assert_task5_public_bundle(bundle, cut);
    assert_eq!(
        bundle["algorithm"],
        "keelume.work_package.current-applicability.v4"
    );
    assert!(bundle["common"]["plan_facts"].as_array().unwrap().len() >= 2);
    assert!(
        bundle["common"]["responsibility_rows"]
            .as_array()
            .unwrap()
            .len()
            >= 2
    );
    for (table, expected) in [
        ("plan_facts", "plan_order"),
        ("responsibility_rows", "group_order"),
    ] {
        let mut changed = bundle.clone();
        changed["common"][table].as_array_mut().unwrap().reverse();
        assert_eq!(work_package_responsibility_rows(&changed), Err(expected));
    }
    let mut changed = bundle.clone();
    let projections = changed["common"]["responsibility_projections"]
        .as_array_mut()
        .unwrap();
    projections.insert(1, projections[0].clone());
    assert_eq!(
        work_package_responsibility_rows(&changed),
        Err("projection_order")
    );
}

#[track_caller]
fn assert_work_package_json_eq(actual: &Value, expected: &Value, label: &str) {
    if actual == expected {
        return;
    }
    fn first_difference<'a>(
        actual: &'a Value,
        expected: &'a Value,
        path: String,
    ) -> Option<(String, Option<&'a Value>, Option<&'a Value>)> {
        match (actual, expected) {
            (Value::Object(a), Value::Object(b)) => {
                let keys = a
                    .keys()
                    .chain(b.keys())
                    .collect::<std::collections::BTreeSet<_>>();
                for key in keys {
                    let token = key.replace('~', "~0").replace('/', "~1");
                    let next = format!("{path}/{token}");
                    match (a.get(key), b.get(key)) {
                        (Some(left), Some(right)) => {
                            if let Some(difference) = first_difference(left, right, next) {
                                return Some(difference);
                            }
                        }
                        (left, right) => return Some((next, left, right)),
                    }
                }
                None
            }
            (Value::Array(a), Value::Array(b)) => {
                for index in 0..a.len().max(b.len()) {
                    let next = format!("{path}/{index}");
                    match (a.get(index), b.get(index)) {
                        (Some(left), Some(right)) => {
                            if let Some(difference) = first_difference(left, right, next) {
                                return Some(difference);
                            }
                        }
                        (left, right) => return Some((next, left, right)),
                    }
                }
                None
            }
            _ if actual == expected => None,
            _ => Some((path, Some(actual), Some(expected))),
        }
    }
    fn preview(value: Option<&Value>) -> String {
        match value {
            None => "<missing>".into(),
            Some(Value::Object(fields)) => format!("<object keys={}>", fields.len()),
            Some(Value::Array(items)) => format!("<array len={}>", items.len()),
            Some(Value::String(value)) => {
                let mut chars = value.chars();
                let prefix = chars.by_ref().take(96).collect::<String>();
                let suffix = if chars.next().is_some() { "…" } else { "" };
                format!("{}{suffix}", json!(prefix))
            }
            Some(value) => value.to_string(),
        }
    }
    let (path, left, right) = first_difference(actual, expected, String::new())
        .unwrap_or_else(|| (String::new(), Some(actual), Some(expected)));
    panic!(
        "{label}: complete JSON equality failed at pointer {path:?}; actual={}; expected={}",
        preview(left),
        preview(right)
    );
}

fn applicability_semantics(value: &Value) -> Value {
    // The caller has already resolved against its own complete outer bundle.
    // Remove only transport inventory; retain roots, encoding and all semantics.
    let mut result = value.clone();
    result.as_object_mut().unwrap().remove("common");
    result
}

// Resolve each response against its own table layout before comparing content.
// Only these top-level transport tables depend on response-local Arc sharing;
// packet common fields and opaque user objects remain part of the comparison.
fn work_package_response_semantics(bundle: &Value) -> Value {
    let mut expanded = expand_work_package_facts_oracle(bundle);
    if let Some(common) = expanded.get_mut("common").and_then(Value::as_object_mut) {
        for field in [
            "work_package_facts",
            "work_package_projections",
            "work_package_literals",
            "plan_facts",
            "responsibility_rows",
            "responsibility_projections",
        ] {
            common.remove(field);
        }
    }
    expanded
}

// Root/payload agreement alone cannot expose stale sealed bytes. Compare the
// typed public state with a fresh strict decode of its actual checkpoint.
fn assert_typed_work_package_roundtrip(
    current: &keelume_engine::work_package_spec::live::WorkPackageCurrentV2,
    cut: &crate::planning::service::CurrentPlanSourceV2,
) {
    let owners = cut.view.initialized().unwrap();
    assert_eq!(current.root(), owners.work_package.root());
    let state = current.owner_state().unwrap();
    let artifacts = current
        .dependencies()
        .iter()
        .map(|reference| std::sync::Arc::new(cut.store.read_artifact(reference).unwrap()))
        .collect();
    let decoded =
        keelume_engine::work_package_spec::live::WorkPackageCurrentV2::decode_owner_state(&state)
            .unwrap();
    assert!(std::ptr::eq(decoded.source_state(), &state));
    assert_eq!(
        decoded.required_artifacts().unwrap(),
        current.dependencies()
    );
    let restored = decoded
        .restore(
            current.project(),
            current.generation_id(),
            cut.view.source.cut().last_sequence,
            artifacts,
        )
        .unwrap();
    assert_complete_work_package_state_eq(&restored, current);
    // Public roundtrip consistency, not producer-independent expected content.
    for record in current.current_records() {
        let work_package = &record.reference().work_package_id;
        if current
            .latest(work_package)
            .is_some_and(|head| head.reference() == record.reference())
        {
            let query = current.query_facts(&owners.planning, work_package).unwrap();
            let expanded = work_package_response_semantics(&query);
            assert_work_package_json_eq(
                &work_package_response_semantics(
                    &restored
                        .query_facts(&owners.planning, work_package)
                        .unwrap(),
                ),
                &expanded,
                &format!("roundtrip query {}", work_package.as_str()),
            );
            assert_work_package_json_eq(
                &expanded["readiness"]["coverage"],
                &expanded["candidate"]["coverage"],
                &format!("query readiness coverage {}", work_package.as_str()),
            );
            assert_work_package_json_eq(
                &expanded["readiness"]["candidate_evolution"],
                &expanded["candidate"]["evolution"],
                &format!("query readiness evolution {}", work_package.as_str()),
            );
            assert_work_package_json_eq(
                &applicability_semantics(&expanded["current_applicability"]),
                &applicability_semantics(&expand_work_package_facts_oracle(
                    current
                        .current_applicability(&owners.planning)
                        .unwrap()
                        .as_json(),
                )),
                &format!(
                    "query versus standalone applicability {}",
                    work_package.as_str()
                ),
            );
        }
        if record.candidate().state == DeclarationState::Frozen {
            assert_work_package_json_eq(
                &work_package_response_semantics(
                    &restored.review_packet_bundle(record.reference()).unwrap(),
                ),
                &work_package_response_semantics(
                    &current.review_packet_bundle(record.reference()).unwrap(),
                ),
                &format!("roundtrip Frozen packet {:?}", record.reference()),
            );
        }
    }
    for track in state.payload.as_value()["work_packages"]
        .as_array()
        .unwrap()
    {
        if !track["reviewed"].is_null() {
            let reference = keelume_model::WorkPackageSpecRef::from_json_v1(&Fixture::bytes(
                &track["reviewed"]["metadata"]["candidate_ref"],
            ))
            .unwrap();
            assert_work_package_json_eq(
                &work_package_response_semantics(
                    &restored.review_packet_bundle(&reference).unwrap(),
                ),
                &work_package_response_semantics(
                    &current.review_packet_bundle(&reference).unwrap(),
                ),
                &format!("roundtrip reviewed packet {reference:?}"),
            );
        }
    }
    assert_work_package_json_eq(
        &work_package_response_semantics(
            restored
                .current_applicability(&owners.planning)
                .unwrap()
                .as_json(),
        ),
        &work_package_response_semantics(
            current
                .current_applicability(&owners.planning)
                .unwrap()
                .as_json(),
        ),
        "roundtrip standalone applicability",
    );
}

#[test]
fn work_package_facts_references_are_closed_and_original_values_are_opaque() {
    let literal = json!({"$ref":"/user-literal-not-a-transport-reference"});
    let bundle = json!({
        "facts_encoding":"work_package-facts-v5-with-bundle-json-pointers","reference_base":"this_bundle",
        "root_scheme":"keelume.work_package.composed-roots.v4",
        "common":{"plan_facts":[],"responsibility_rows":[],"responsibility_projections":[],
            "work_package_literals":[literal],
            "work_package_facts":[
                {"originals":{"objective_risk":{"version":"before","user":literal}},"scenarios":[]},
                {"originals":{"objective_risk":{"version":"after","user":literal}},"scenarios":[]}],
            "work_package_projections":[
                {"$ref":"/common/work_package_facts/0/originals/objective_risk"},
                {"$ref":"/common/work_package_facts/1/originals/objective_risk"}]},
        "coverage":{"behavior_obligations":[{"basis":{"$ref":"/common/work_package_literals/0"}}]},
        "candidate":{"candidate":{"state":"approved","revision":7,"user":literal}},
        "request":literal,"request_template":literal,"current_applicability":literal,
        "evolution":{"commitment_delta":{
            "before_sources":[{"content":{"$ref":"/common/work_package_projections/0"}}],
            "after_sources":[{"content":{"$ref":"/common/work_package_projections/1"}}]}}
    });
    let expanded = expand_work_package_facts_oracle(&bundle);
    assert_eq!(
        expanded["coverage"]["behavior_obligations"][0]["basis"],
        literal
    );
    let semantics = work_package_response_semantics(&bundle);
    let mut reindexed = bundle.clone();
    reindexed["common"]["work_package_projections"]
        .as_array_mut()
        .unwrap()
        .swap(0, 1);
    reindexed["evolution"]["commitment_delta"]["before_sources"][0]["content"] =
        json!({"$ref":"/common/work_package_projections/1"});
    reindexed["evolution"]["commitment_delta"]["after_sources"][0]["content"] =
        json!({"$ref":"/common/work_package_projections/0"});
    assert_eq!(work_package_response_semantics(&reindexed), semantics);
    reindexed["evolution"]["commitment_delta"]["before_sources"][0]["content"] =
        json!({"$ref":"/common/work_package_projections/0"});
    assert_ne!(work_package_response_semantics(&reindexed), semantics);
    let mut packet_common = bundle.clone();
    packet_common["common"]["candidate"] = json!({"common":literal});
    assert_eq!(
        work_package_response_semantics(&packet_common)["common"]["candidate"],
        packet_common["common"]["candidate"]
    );
    for field in [
        "request",
        "request_template",
        "current_applicability",
        "candidate",
    ] {
        assert_eq!(expanded[field], bundle[field]);
    }
    assert_eq!(
        expanded["evolution"]["commitment_delta"]["before_sources"][0]["content"]["version"],
        "before"
    );
    assert_eq!(
        expanded["evolution"]["commitment_delta"]["after_sources"][0]["content"]["version"],
        "after"
    );
    assert_eq!(
        expanded["evolution"]["commitment_delta"]["before_sources"][0]["content"]["user"],
        literal
    );
    for wrong in [
        "/common/work_package_projections/99",
        "/common/work_package_facts/0/originals/candidate",
        "/not-in-this-bundle",
    ] {
        let mut invalid = bundle.clone();
        invalid["coverage"]["behavior_obligations"][0]["basis"] = json!({"$ref":wrong});
        assert!(std::panic::catch_unwind(|| expand_work_package_facts_oracle(&invalid)).is_err());
    }
    let mut cycle = bundle.clone();
    cycle["common"]["work_package_projections"][0] =
        json!({"$ref":"/common/work_package_projections/0"});
    assert!(std::panic::catch_unwind(|| expand_work_package_facts_oracle(&cycle)).is_err());
    let nested = json!({"request":literal,"preparation":bundle});
    assert_eq!(
        expand_work_package_facts_oracle(&nested)["preparation"],
        expanded
    );
    assert_eq!(
        expand_work_package_facts_oracle(&nested)["request"],
        literal
    );
}

fn assert_same_cut_work_package_exact(
    fixture: &Fixture,
    action: &str,
    request: &Value,
    receipt: &Value,
) {
    let cut = fixture.cut();
    assert!(!cut.view.source.used_previous_base());
    let tail_events = cut.view.source.tail().len();
    assert!(tail_events > 0);
    let before = fixture.authority_bytes();
    crate::read_view::acquisition::take_current_diagnostics();
    let exact = fixture.work_package(action, request).unwrap();
    let work = crate::read_view::acquisition::take_current_diagnostics();
    assert_eq!(&exact["receipt"], receipt);
    assert_eq!(exact["publication"], json!({"status":"historical"}));
    assert_eq!(work.current_v2_acquisitions, 1);
    assert_eq!(
        work.current_v2_continued_events, tail_events,
        "same-cut Exact must transfer the qualified view, not fold its tail twice"
    );
    assert_eq!(
        fixture.authority_bytes(),
        before,
        "Exact cannot append, checkpoint, revoke or republish"
    );
}

// The complete legacy projection remains the semantic oracle. Independently
// compose WorkPackage7 roots from those full originals, without calling live composers.
fn assert_behavior_projection_roots(coverage: &Value) {
    for row in coverage["behavior_obligations"].as_array().unwrap() {
        oracle_behavior_obligation(row);
    }
    for row in coverage["interactions"].as_array().unwrap() {
        oracle_interaction(row);
    }
}

#[test]
fn public_work_package_review_writer_exact_conflict_missing_and_source_barrier() {
    let fixture = Fixture::new();
    fixture.freeze_work_package();
    for (scenario, slot) in [
        ("exact", "decomposition_primary"),
        ("conflict", "verification_primary"),
        ("still_missing", "adversarial_primary"),
    ] {
        let original = fixture.prepare_work_package_review(&fixture.review_proposal(
            slot,
            &format!("reviewer-{slot}"),
            false,
        ));
        let original_cut = fixture.cut();
        assert_live_work_package_state_root(&original_cut);
        let original_count = original_cut.view.source.cut().last_sequence as usize;
        let mut winner = original.clone();
        winner["courier_reference"] = json!("writer-courier");
        if scenario == "conflict" {
            winner["summary"] = json!("A different complete review wins this operation");
        }
        if scenario == "still_missing" {
            winner["operation_id"] = json!(fixture.operation());
        }
        let originals = crate::review::input::original_bytes(&winner).unwrap();
        crate::mutation::intervene_before_current_plan_writer_once(
            fixture.roots(),
            crate::mutation::CurrentPlanMutationRequestV2::WorkPackageReview(
                keelume_engine::work_package_spec::live::WorkPackageReviewRequestV1::from_json(
                    &Fixture::bytes(&winner),
                    &originals,
                )
                .unwrap(),
            ),
        );
        let result = fixture.work_package("review-record", &original);
        let winner_runtime = crate::mutation::take_plan_intervention_runtime();
        let winner_cut = fixture.cut();
        assert_live_work_package_state_root(&winner_cut);
        assert_eq!(
            winner_cut.view.source.cut().last_sequence as usize,
            original_count + 1
        );
        let lookup = fixture.query(&winner).unwrap();
        assert_eq!(lookup["outcome"], "exact");
        if scenario == "exact" {
            assert_eq!(result.unwrap()["receipt"], lookup["receipt"]);
        } else {
            let error = result.unwrap_err();
            assert_eq!(
                error.code(),
                if scenario == "conflict" {
                    "operation_conflict"
                } else {
                    "read_source_changed"
                }
            );
            assert!(error.committed_response().is_none());
            let (barrier, bundle) = crate::runtime::runtime_paths(fixture.root.path());
            assert_eq!(
                (
                    std::fs::read(barrier).unwrap(),
                    std::fs::read(bundle).unwrap()
                ),
                winner_runtime
            );
        }
    }
    let value = fixture.prepare_work_package_review(&fixture.review_proposal(
        "adversarial_secondary",
        "final-independent-reviewer",
        false,
    ));
    let originals = crate::review::input::original_bytes(&value).unwrap();
    let request = keelume_engine::work_package_spec::live::WorkPackageReviewRequestV1::from_json(
        &Fixture::bytes(&value),
        &originals,
    )
    .unwrap();
    let cut = fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let prefix = cut.view.source.cut();
    let observation =
        crate::mutation::current_work_package_observation(&cut.view, cut.authority.binding(), None)
            .unwrap();
    let prepared = owners
        .work_package
        .prepare_review(&owners.planning, &request, observation)
        .unwrap();
    assert!(
        owners
            .work_package
            .prepare_review(
                &owners.planning,
                &request,
                WorkPackageAdmissionObservationV1::new(
                    u64::MAX,
                    prefix.last_digest.clone().unwrap(),
                    cut.authority.binding().clone()
                )
            )
            .is_err()
    );
    let before = owners.work_package.clone();
    let saved = fixture.work_package("review-record", &value).unwrap();
    let event = fixture.event(&request.operation_key());
    let (continued, receipt) = prepared
        .completed(&owners.planning, event.event(), event.payload())
        .unwrap();
    assert_eq!(json!(receipt), saved["receipt"]["event"]);
    assert_complete_work_package_state_eq(
        &continued,
        &fixture.cut().view.initialized().unwrap().work_package,
    );
    assert_ne!(continued.root(), before.root());
    assert_same_cut_work_package_exact(&fixture, "review-record", &value, &saved["receipt"]);
    let after = fixture.authority_bytes();
    for changed in [
        {
            let mut changed = synthetic_work_package_policy_event(&event);
            changed.raw.sequence += 1;
            changed
        },
        {
            let mut changed = synthetic_work_package_policy_event(&event);
            changed.raw.previous_digest = Some(fixture.operation());
            changed
        },
        {
            let mut changed = synthetic_work_package_policy_event(&event);
            changed.raw.actor =
                keelume_model::DeclaredRef::new("another-completion-courier").unwrap();
            changed
        },
        {
            let mut changed = synthetic_work_package_policy_event(&event);
            let mut payload = event.payload().clone();
            payload.first_result = keelume_model::canonical::CanonicalPayload::new(
                keelume_model::canonicalize_json_value_v1(
                    &json!({"not":"the admitted first result"}),
                )
                .unwrap(),
            )
            .unwrap();
            changed.logical = payload;
            changed
        },
        {
            let mut changed = synthetic_work_package_policy_event(&event);
            let mut payload = event.payload().clone();
            payload
                .after_roots
                .iter_mut()
                .find(|row| row.owner == keelume_model::current::profile::CurrentOwner::WorkPackage)
                .unwrap()
                .root = fixture.operation();
            changed.logical = payload;
            changed
        },
    ] {
        assert!(
            prepared
                .completed(&owners.planning, changed.event(), changed.payload())
                .is_err()
        );
    }
    // Pure completion must not mutate any original or current-state field.
    assert_complete_work_package_state_eq(&owners.work_package, &before);
    assert_eq!(
        fixture.authority_bytes(),
        after,
        "negative owner inputs may not change canonical/runtime"
    );
    assert_eq!(fixture.query(&value).unwrap()["receipt"], saved["receipt"]);
    assert_eq!(
        fixture
            .work_package("readiness", &fixture.work_package_selector(true))
            .unwrap()["facts"]["ready"],
        true
    );
    support::git(
        fixture.root.path(),
        &[
            "commit",
            "--allow-empty",
            "-q",
            "-m",
            "advance HEAD after genuine WorkPackage review",
        ],
    );
    assert_eq!(
        fixture.query(&value).unwrap()["receipt"],
        saved["receipt"],
        "canonical Exact query is not current Git admission"
    );
}

#[test]
fn public_work_package_candidates_replay_exact_originals_and_keep_owner_history_separate() {
    let fixture = Fixture::new();
    {
        let cut = fixture.cut();
        let current = &cut.view.initialized().unwrap().work_package;
        assert_eq!(current.current_records().count(), 0);
        assert_typed_work_package_roundtrip(current, &cut);
        let owners = cut.view.initialized().unwrap();
        let plan_id = keelume_model::PlanId::new("P").unwrap();
        let head = owners.planning.head_reference(&plan_id).unwrap();
        let approved = owners.planning.latest_approved(&plan_id).unwrap();
        let selection = owners.planning.selection().unwrap();
        assert_eq!(head, approved.reference());
        assert_eq!(selection.selected_plan(), &head);
        let artifact = cut
            .store
            .read_artifact(approved.artifact_reference())
            .unwrap();
        let keelume_model::declaration::DeclarationPayload::Plan(plan) = &artifact.payload else {
            panic!("selected Plan reference must resolve to its complete Plan original");
        };
        let queried = crate::query::current_owner_json(
            fixture.roots(),
            "plan",
            &Fixture::bytes(&json!({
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
            queried.as_json()["owner_roots"],
            json!(cut.view.source.roots())
        );
        assert_eq!(
            queried.as_json()["facts"],
            json!({
                "head":head,
                "artifact":{
                    "reference":artifact.reference,
                    "plan_candidate_publication":artifact.plan_candidate_publication,
                    "work_package_candidate_publication":artifact.work_package_candidate_publication,
                    "project_init":artifact.project_init,
                    "model_json":serde_json::from_slice::<Value>(&keelume_model::ModelValue::to_canonical_json_v1(plan).unwrap()).unwrap(),
                    "semantic_json":serde_json::from_slice::<Value>(artifact.semantic_json.as_bytes()).unwrap(),
                    "markdown_body":artifact.markdown_body
                },
                "latest_approval":approved.as_json(),
                "selection":{"selected_plan":selection.selected_plan(),
                    "coordinate":selection.coordinate(),"occurrence_root":selection.occurrence_root()}
            })
        );
    }
    let first = fixture.next_work_package(false);
    let before_first = fixture.cut();
    let saved = fixture.work_package("save", &first).unwrap();
    {
        let after_first = fixture.cut();
        assert_live_work_package_state_root(&after_first);
        assert_task3_base_negatives(&after_first);
        let request = WorkPackageCandidateRequestV1::from_json(&Fixture::bytes(&first)).unwrap();
        let event = fixture.event(&request.operation_key());
        let before = before_first.view.initialized().unwrap();
        let after = after_first.view.initialized().unwrap();
        let artifact = std::sync::Arc::new(
            after_first
                .store
                .read_artifact(&event.event().artifacts[0])
                .unwrap(),
        );
        let continued = before
            .work_package
            .apply_committed_delta(
                &before.planning,
                &after.planning,
                event.event(),
                event.payload(),
                Some(artifact.clone()),
                None,
            )
            .unwrap();
        assert_eq!(
            continued.owner_state().unwrap(),
            after.work_package.owner_state().unwrap()
        );
        for case in [
            "missing_new_facts",
            "duplicate_new_facts",
            "before_digest",
            "after_digest",
        ] {
            let invalid = changed_work_package_event(&event, |delta| match case {
                "missing_new_facts" => delta["transition"]["plan_facts"] = json!([]),
                "duplicate_new_facts" => {
                    let entry = delta["transition"]["plan_facts"][0].clone();
                    delta["transition"]["plan_facts"]
                        .as_array_mut()
                        .unwrap()
                        .push(entry);
                }
                "before_digest" => {
                    delta["transition"]["track_changes"][0]["before"] =
                        json!(support::digest_number(239))
                }
                "after_digest" => {
                    delta["transition"]["track_changes"][0]["after"] =
                        json!(support::digest_number(239))
                }
                _ => unreachable!(),
            });
            let error = before
                .work_package
                .apply_committed_delta(
                    &before.planning,
                    &after.planning,
                    invalid.event(),
                    invalid.payload(),
                    Some(artifact.clone()),
                    None,
                )
                .unwrap_err();
            let (code, detail) = match case {
                "missing_new_facts" => (
                    WorkPackageSpecErrorCodeV1::InvalidEvent,
                    "unresolved WorkPackage Plan facts reference",
                ),
                "duplicate_new_facts" => (
                    WorkPackageSpecErrorCodeV1::InvalidTransition,
                    "delta Plan facts are duplicated or unordered",
                ),
                "before_digest" | "after_digest" => (
                    WorkPackageSpecErrorCodeV1::InvalidTransition,
                    "WorkPackage delta facts additions or changed-track before/after bindings differ",
                ),
                _ => unreachable!(),
            };
            assert_eq!(error.code, code, "{case}: {error:?}");
            assert_eq!(error.detail, detail, "{case}");
        }
        let mut incompatible = synthetic_work_package_policy_event(&event);
        let payload = &mut incompatible.logical;
        payload
            .deltas
            .iter_mut()
            .find(|delta| delta.owner == keelume_model::current::profile::CurrentOwner::WorkPackage)
            .unwrap()
            .delta_version = 2;
        let error = crate::read_view::acquisition::check_current_event_versions(
            incompatible.event(),
            incompatible.payload(),
        )
        .unwrap_err();
        assert_eq!(error.code(), "recovery_required");
        assert_eq!(
            error.detail(),
            "incompatible current delta version or WorkPackage encoding"
        );
        let error = after
            .work_package
            .lookup_operation(
                &request,
                Some((incompatible.event(), incompatible.payload())),
            )
            .unwrap_err();
        assert_eq!(error.code, WorkPackageSpecErrorCodeV1::InvalidTransition);
        assert_eq!(
            error.detail,
            "located WorkPackage candidate has an unsupported delta version"
        );
    }
    drop(before_first);
    let mut second = fixture.next_work_package(false);
    second["author_reference"] = json!("work_package-author-2");
    second["candidate"]["goal"] = json!("Retain a second complete Draft before Freeze");
    fixture.work_package("save", &second).unwrap();
    let stale_cursor =
        fixture.history("work_package", 1, Value::Null).unwrap()["continuation"].clone();
    assert!(!stale_cursor.is_null());
    let mut third = fixture.next_work_package(true);
    third["author_reference"] = json!("work_package-author-3");
    let frozen = fixture.work_package("freeze", &third).unwrap();
    assert_eq!(frozen["receipt"]["candidate_ref"]["revision"], 3);
    assert_eq!(frozen["publication"]["reason"], "no_active_attempt");
    let cut = fixture.cut();
    assert_typed_work_package_roundtrip(&cut.view.initialized().unwrap().work_package, &cut);
    assert_eq!(fixture.work_package_candidate_count(), 3);
    let latest = cut
        .view
        .initialized()
        .unwrap()
        .work_package
        .latest(&data::work_package_id(0))
        .unwrap();
    assert_eq!(latest.candidate().state, DeclarationState::Frozen);
    for author in [
        "work_package-author-1",
        "work_package-author-2",
        "work_package-author-3",
    ] {
        assert!(
            latest
                .participant_basis()
                .participants()
                .iter()
                .any(|row| row.declared_reference.as_str() == author)
        );
    }
    let artifact = latest.artifact();
    assert_eq!(
        artifact.markdown_body,
        third["markdown_body"].as_str().unwrap()
    );
    assert!(artifact.work_package_candidate_publication.is_some());
    assert!(artifact.plan_candidate_publication.is_none());
    let status = crate::project::status(fixture.roots()).unwrap();
    assert_eq!(
        status.as_json()["capabilities"]["work_package"],
        "current_v2"
    );
    let before_work_package_views = fixture.authority_bytes();
    let queried = crate::query::current_owner_json(
        fixture.roots(),
        "work_package",
        &Fixture::bytes(&fixture.work_package_selector(false)),
    )
    .unwrap();
    assert_eq!(
        queried.as_json()["facts"]["candidate"]["metadata"]["candidate_ref"],
        json!(latest.reference())
    );
    let queried_candidate =
        &expand_work_package_facts_oracle(&queried.as_json()["facts"])["candidate"];
    assert_eq!(queried_candidate["candidate"], third["candidate"]);
    assert_eq!(queried_candidate["markdown_body"], third["markdown_body"]);
    assert_eq!(
        queried_candidate["participant_basis"],
        json!(latest.participant_basis())
    );
    assert_eq!(
        status.as_json()["owner_roots"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["owner"] == "work_package")
            .unwrap()["root"],
        json!(cut.view.initialized().unwrap().work_package.root())
    );
    let readiness = fixture
        .work_package("readiness", &fixture.work_package_selector(true))
        .unwrap();
    assert_eq!(readiness["facts"]["ready"], false);
    assert!(
        !readiness["facts"]["missing_required_review_slots"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let packet = fixture
        .work_package("review-packet", &fixture.work_package_selector(true))
        .unwrap();
    let preparation = fixture
        .work_package("preparation-context", &fixture.work_package_selector(false))
        .unwrap();
    for facts in [
        &readiness["facts"],
        &queried.as_json()["facts"]["readiness"],
        &packet["facts"]["readiness"],
    ] {
        assert_eq!(
            facts["execution_blockers"],
            json!(["attempt_eligibility_not_evaluated"])
        );
        assert_eq!(facts["execution_ready"], false);
        assert_eq!(facts["write_authorized"], false);
    }
    for output in [&readiness, queried.as_json(), &packet, &preparation] {
        assert_eq!(output["write_authorized"], false);
    }
    // These lists cover WorkPackage preparation routes, not other owners' availability.
    assert_eq!(
        preparation["facts"]["available_mutations"],
        json!([
            "work_package_save_draft",
            "work_package_freeze",
            "work_package_review_record",
            "work_package_review_correct",
            "work_package_revise_frozen",
            "work_package_approve"
        ])
    );
    assert_eq!(preparation["facts"]["unavailable_mutations"], json!([]));
    assert_eq!(preparation["facts"]["write_authorized"], false);
    assert_eq!(
        fixture.authority_bytes(),
        before_work_package_views,
        "WorkPackage presentation reads changed canonical/runtime state"
    );
    assert_eq!(
        fixture
            .work_package("approve", &json!({}))
            .unwrap_err()
            .code(),
        "invalid_request"
    );
    {
        let validated = crate::project::validate(fixture.roots()).unwrap();
        assert_eq!(validated.as_json()["valid"], true);
        assert_eq!(
            validated.as_json()["read_prefix"],
            json!(cut.view.source.cut())
        );
        assert_eq!(
            validated.as_json()["read_prefix"],
            status.as_json()["read_prefix"]
        );
        assert_eq!(
            validated.as_json()["owner_roots"],
            status.as_json()["owner_roots"]
        );
        assert_eq!(
            validated.as_json()["current_work_package_applicability"],
            status.as_json()["current_work_package_applicability"]
        );
    }
    let before_query = fixture.authority_bytes();
    assert_eq!(fixture.query(&first).unwrap()["receipt"], saved["receipt"]);
    {
        // Parser negatives over a genuine committed event, not a claim that
        // arbitrary file changes bypass Store's physical digest/anchor checks.
        let request = WorkPackageCandidateRequestV1::from_json(&Fixture::bytes(&first)).unwrap();
        let event = fixture.event(&request.operation_key());
        let current = &cut.view.initialized().unwrap().work_package;
        assert!(
            current
                .lookup_operation(&request, Some((event.event(), event.payload())))
                .unwrap()
                .is_some()
        );
        assert!(
            current
                .history_conclusion(event.event(), event.payload())
                .is_ok()
        );
        for shape in ["missing_marker", "unknown_marker", "metadata_only"] {
            let change = |record: &mut Value| match shape {
                "missing_marker" => {
                    record
                        .as_object_mut()
                        .unwrap()
                        .remove("work_package_encoding");
                }
                "unknown_marker" => {
                    record["work_package_encoding"] = json!("unknown_work_package_encoding")
                }
                _ => *record = json!({"metadata":record["metadata"]}),
            };
            let invalid = changed_work_package_event(&event, |delta| change(&mut delta["record"]));
            assert!(
                current
                    .lookup_operation(&request, Some((invalid.event(), invalid.payload())))
                    .is_err(),
                "{shape}"
            );
            assert!(
                current
                    .history_conclusion(invalid.event(), invalid.payload())
                    .is_err(),
                "{shape}"
            );
            let mut state = current.owner_state().unwrap();
            let mut value: Value = serde_json::from_slice(state.payload.as_bytes()).unwrap();
            change(&mut value["work_packages"][0]["head"]);
            state.payload = keelume_model::canonical::CanonicalPayload::new(
                keelume_model::canonicalize_json_value_v1(&value).unwrap(),
            )
            .unwrap();
            assert!(
                keelume_engine::work_package_spec::live::WorkPackageCurrentV2::required_artifacts(
                    &state
                )
                .is_err(),
                "{shape}"
            );
        }
    }
    let mut conflict = first.clone();
    conflict["markdown_body"] = json!("# Not the original\n");
    assert_eq!(fixture.query(&conflict).unwrap()["outcome"], "conflict");
    assert_eq!(fixture.authority_bytes(), before_query);
    assert_eq!(
        fixture.work_package("save", &first).unwrap()["receipt"],
        saved["receipt"]
    );
    assert_eq!(
        fixture.work_package_candidate_count(),
        3,
        "Exact must not append another candidate"
    );
    let work_package_history = fixture.history("work_package", 100, Value::Null).unwrap();
    let candidate_history = work_package_history["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["judgment"]["kind"] == "work_package_candidate")
        .collect::<Vec<_>>();
    assert_eq!(candidate_history.len(), 3);
    let mut original_receipt = candidate_history[0]["conclusion"].clone();
    original_receipt["event"] = candidate_history[0]["event"].clone();
    assert_eq!(original_receipt, saved["receipt"]);
    assert!(
        work_package_history["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["route"] == "plan_select")
    );
    let plan_history = fixture.history("plan", 100, Value::Null).unwrap();
    assert!(
        plan_history["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| { !row["route"].as_str().unwrap().starts_with("work_package_") })
    );
    let page = fixture.history("work_package", 1, Value::Null).unwrap();
    assert_eq!(
        fixture
            .history("work_package", 100, page["continuation"].clone())
            .unwrap()["items"]
            .as_array()
            .unwrap()
            .len(),
        work_package_history["items"].as_array().unwrap().len() - 1
    );
    assert_eq!(
        fixture
            .history("plan", 1, page["continuation"].clone())
            .unwrap_err()
            .code(),
        "query_cursor_mismatch"
    );
    assert_eq!(
        fixture
            .history("work_package", 1, stale_cursor)
            .unwrap_err()
            .code(),
        "query_cursor_mismatch"
    );
    // Explicit current-base rebuild does not resurrect the retired aggregate index.
    let cut = fixture.cut();
    let rebuild = json!({"protocol":keelume_model::NG_PROTOCOL,"generation_id":cut.store.generation_id(),
        "expected_last_sequence":cut.view.source.cut().last_sequence,"expected_last_digest":cut.view.source.cut().last_digest,"confirmation":"rebuild_cache"});
    crate::recovery::mutation::RecoverySessionV1::open(fixture.root.path())
        .unwrap()
        .execute(
            crate::recovery::mutation::RecoveryMutationV1::CacheRebuild,
            &Fixture::bytes(&rebuild),
        )
        .unwrap();
    let retired_index = fixture.root.path().join(".keelume/.runtime/index.json");
    std::fs::write(&retired_index, b"retired aggregate cache fixture").unwrap();
    std::fs::remove_file(retired_index).unwrap();
    let before_cold = fixture.authority_bytes();
    assert_eq!(
        fixture.history("work_package", 100, Value::Null).unwrap(),
        work_package_history
    );
    assert_eq!(fixture.query(&first).unwrap()["receipt"], saved["receipt"]);
    assert_eq!(fixture.work_package_candidate_count(), 3);
    assert_eq!(
        fixture.authority_bytes(),
        before_cold,
        "current reads cannot silently repair retired cache or runtime"
    );
    assert_public_work_package_epoch_retirement(
        &fixture,
        &first,
        &saved["receipt"],
        &third,
        &frozen["receipt"],
    );
}

fn assert_public_work_package_epoch_retirement(
    fixture: &Fixture,
    saved_request: &Value,
    saved_receipt: &Value,
    frozen_request: &Value,
    frozen_receipt: &Value,
) {
    let slot = "decomposition_primary";
    let reviewer = "work_package-retirement-reviewer";
    assert_eq!(saved_request["operation_epoch"], 1);
    assert_eq!(frozen_request["operation_epoch"], 1);
    let prepare = |proposal: &Value| {
        let before = fixture.authority_bytes();
        let request = fixture.prepare_work_package_review(proposal);
        assert_eq!(fixture.authority_bytes(), before);
        request
    };
    let mut proposal = fixture.review_proposal(slot, reviewer, false);
    let obligation = proposal["passed_obligations"]
        .as_array_mut()
        .unwrap()
        .remove(0);
    proposal["findings"] = json!([{
        "obligation_key":obligation["obligation_key"],
        "obligation_root":obligation["obligation_root"],
        "severity":"major",
        "summary":"Keep this unresolved WorkPackage obligation visible across operation retirement",
        "required_risk_flags":[]
    }]);
    proposal["verdict"] = json!("changes_requested");
    let review = prepare(&proposal);
    let reviewed = fixture.work_package("review-record", &review).unwrap();
    let correction = prepare(&fixture.review_proposal(slot, reviewer, true));
    assert_eq!(
        correction["predecessor_dispositions"][0]["decision"],
        "open"
    );
    let corrected = fixture.work_package("review-correct", &correction).unwrap();
    let originals = [
        ("save", saved_request, saved_receipt),
        ("freeze", frozen_request, frozen_receipt),
        ("review-record", &review, &reviewed["receipt"]),
        ("review-correct", &correction, &corrected["receipt"]),
    ];
    let expected = work_package_retirement_current_facts(fixture);
    assert_eq!(expected["candidate"], frozen_request["candidate"]);
    assert_eq!(expected["markdown_body"], frozen_request["markdown_body"]);
    assert_eq!(expected["readiness"]["ready"], false);
    assert_eq!(
        expected["readiness"]["open_findings"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(expected["reviews"].as_array().unwrap().len(), 1);
    assert_eq!(
        expected["reviews"][0]["result"]["result_root"],
        corrected["receipt"]["result_root"]
    );
    let mut relayed = review.clone();
    relayed["courier_reference"] = json!("another-retirement-courier");
    let mut conflicting = saved_request.clone();
    conflicting["markdown_body"] = json!("# Different original under the same operation\n");
    let mut absent = saved_request.clone();
    absent["operation_id"] = json!(fixture.operation());

    // Retain ordinary results, close their epoch while retaining them, then
    // retire them. Retirement's own Exact exception proves none of these cases.
    for retired_through in [None, Some(0), Some(1)] {
        if let Some(through) = retired_through {
            let next =
                retire_current_attempt_segment(fixture.roots(), fixture.operation(), Some(through));
            fixture.operation_epoch.set(Some(next));
        }
        let retired = retired_through == Some(1);
        let before = fixture.authority_bytes();
        let cut = fixture.cut();
        let prefix = json!(cut.view.source.cut());
        for &(action, request, receipt) in &originals {
            let query = fixture.query(request).unwrap();
            assert_eq!(query["read_prefix"], prefix);
            assert_eq!(query["write_authorized"], false);
            assert_eq!(query["publication"], "not_attempted");
            if retired {
                assert_eq!(query["outcome"], "operation_retired");
                assert!(query["receipt"].is_null());
                assert!(query["audit_event"].is_null());
                let error = fixture.work_package(action, request).unwrap_err();
                assert_eq!(error.code(), "operation_retired");
                assert!(error.committed_response().is_none());
            } else {
                assert_eq!(query["outcome"], "exact");
                assert_eq!(&query["receipt"], receipt);
                assert!(!query["audit_event"].is_null());
                let exact = fixture.work_package(action, request).unwrap();
                assert_eq!(&exact["receipt"], receipt);
                assert_eq!(exact["publication"], json!({"status":"historical"}));
            }
        }
        let query = fixture.query(&relayed).unwrap();
        if retired {
            assert_eq!(query["outcome"], "operation_retired");
            assert!(query["receipt"].is_null());
            let error = fixture.work_package("review-record", &relayed).unwrap_err();
            assert_eq!(error.code(), "operation_retired");
            assert!(error.committed_response().is_none());
        } else {
            assert_eq!(query["outcome"], "exact");
            assert_eq!(query["receipt"], reviewed["receipt"]);
            assert_eq!(
                fixture.work_package("review-record", &relayed).unwrap()["receipt"],
                reviewed["receipt"]
            );
        }
        assert_eq!(
            fixture.query(&conflicting).unwrap()["outcome"],
            if retired {
                "operation_retired"
            } else {
                "conflict"
            }
        );
        let error = fixture.work_package("save", &conflicting).unwrap_err();
        assert_eq!(
            error.code(),
            if retired {
                "operation_retired"
            } else {
                "operation_conflict"
            }
        );
        assert!(error.committed_response().is_none());
        if retired_through.is_some() {
            let expected_outcome = if retired {
                "operation_retired"
            } else {
                "epoch_closed"
            };
            let query = fixture.query(&absent).unwrap();
            assert_eq!(query["outcome"], expected_outcome);
            assert!(query["receipt"].is_null());
            assert!(query["audit_event"].is_null());
            let error = fixture.work_package("save", &absent).unwrap_err();
            assert_eq!(error.code(), expected_outcome);
            assert!(error.committed_response().is_none());
        }
        if retired_through.is_some() {
            assert_eq!(
                work_package_retirement_current_facts(fixture),
                expected,
                "retirement changed necessary current WorkPackage semantics"
            );
        }
        assert_eq!(
            fixture.authority_bytes(),
            before,
            "ordinary query, Exact or refusal changed canonical/runtime state"
        );
    }

    // Author a new current-epoch correction from fresh public facts. Never
    // rewrite an old request's epoch to make a retired operation admissible.
    let current = prepare(&fixture.review_proposal(slot, reviewer, true));
    assert_eq!(current["operation_epoch"], json!(fixture.operation_epoch()));
    assert_ne!(current["operation_epoch"], correction["operation_epoch"]);
    let before = fixture.cut().view.source.cut().last_sequence;
    let completed = fixture.work_package("review-correct", &current).unwrap();
    assert_eq!(completed["commit"], "committed");
    assert_eq!(fixture.cut().view.source.cut().last_sequence, before + 1);
    assert_eq!(
        fixture.query(&current).unwrap()["receipt"],
        completed["receipt"]
    );
    let after = work_package_retirement_current_facts(fixture);
    for field in [
        "candidate",
        "markdown_body",
        "candidate_ref",
        "plan_ref",
        "participant_basis",
        "inherited_findings",
        "reviewer_occupancy",
        "readiness",
        "applicability",
    ] {
        assert_eq!(
            after[field], expected[field],
            "current correction changed {field}"
        );
    }
    assert_eq!(
        after["reviews"][0]["result"]["result_root"],
        completed["receipt"]["result_root"]
    );
    assert_ne!(
        after["reviews"][0]["result"]["result_root"],
        expected["reviews"][0]["result"]["result_root"]
    );
}

fn work_package_retirement_current_facts(fixture: &Fixture) -> Value {
    let before = fixture.authority_bytes();
    let cut = fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let query = crate::query::current_owner_json(
        fixture.roots(),
        "work_package",
        &Fixture::bytes(&fixture.work_package_selector(false)),
    )
    .unwrap();
    let wire = query.as_json();
    assert_eq!(wire["read_prefix"], json!(cut.view.source.cut()));
    assert_eq!(wire["owner_roots"], json!(cut.view.source.roots()));
    assert_eq!(wire["write_authorized"], false);
    let facts = expand_work_package_facts_oracle(&wire["facts"]);
    let candidate = &facts["candidate"];
    let readiness = fixture
        .work_package("readiness", &fixture.work_package_selector(true))
        .unwrap();
    assert_eq!(readiness["read_prefix"], wire["read_prefix"]);
    assert_eq!(
        readiness["work_package_root"],
        json!(owners.work_package.root())
    );
    assert_eq!(readiness["planning_root"], json!(owners.planning.root()));
    assert_eq!(readiness["write_authorized"], false);
    let mut retained_readiness = json!({});
    for field in [
        "work_package_spec_ref",
        "state",
        "current_revision",
        "current_selection",
        "missing_required_review_slots",
        "unsatisfied_slots",
        "open_findings",
        "ready",
        "write_authorized",
        "execution_ready",
    ] {
        assert_eq!(readiness["facts"][field], facts["readiness"][field]);
        retained_readiness[field] = readiness["facts"][field].clone();
    }
    assert_eq!(retained_readiness["current_revision"], true);
    assert_eq!(retained_readiness["current_selection"], true);
    let applicability = work_package_applicability_row(&facts["current_applicability"]);
    assert_eq!(applicability["qualified"], false);
    assert_eq!(applicability["execution_ready"], false);
    let current = json!({
        "candidate":candidate["candidate"],"markdown_body":candidate["markdown_body"],
        "candidate_ref":candidate["metadata"]["candidate_ref"],
        "plan_ref":candidate["metadata"]["plan_ref"],
        "participant_basis":candidate["participant_basis"],
        "inherited_findings":candidate["inherited_findings"],
        "reviewer_occupancy":candidate["reviewer_occupancy"],"reviews":candidate["reviews"],
        "readiness":retained_readiness,
        "applicability":{"selected_plan":facts["current_applicability"]["selected_plan"],
            "qualified":applicability["qualified"],"status":applicability["status"],
            "reason":applicability["reason"],"in_selected_frontier":applicability["in_selected_frontier"],
            "latest_candidate_ref":applicability["latest_candidate_ref"],
            "execution_ready":applicability["execution_ready"]}
    });
    match crate::runtime::acquire_snapshot(&fixture.roots()) {
        Ok(snapshot) => assert!(
            snapshot.lease.is_none(),
            "WorkPackage retirement granted a lease"
        ),
        Err(error) => assert!(
            error.code() == "context_revoked"
                || (error.code() == "io"
                    && matches!(
                        error.stage(),
                        Some("runtime_barrier_read" | "runtime_bundle_read")
                    )
                    && json!(error)["object"]["raw_os_error"] == 2)
        ),
    }
    assert_eq!(fixture.authority_bytes(), before);
    current
}

#[test]
fn live_work_package_policy_rejects_incomplete_basis_before_any_runtime_or_canonical_change() {
    let fixture = Fixture::new();
    let original = fixture.next_work_package(false);
    let before = fixture.authority_bytes();
    // Pure Missing admission precedes writer acquisition: a stale request is
    // refused by its owner even while another writer holds the Store lease.
    // An admitted request must still respect that lease. Neither refusal may
    // change canonical state or the other writer's runtime.
    let locked_cut = fixture.cut();
    let lease = locked_cut
        .store
        .acquire_current_writer_v2(locked_cut.view.source.profile())
        .unwrap();
    let mut stale_while_busy = original.clone();
    stale_while_busy["expected_work_package_root"] = json!(support::digest_number(999_001));
    let error = fixture.work_package("save", &stale_while_busy).unwrap_err();
    assert_eq!(error.code(), "stale_state_root");
    assert!(error.committed_response().is_none());
    assert_eq!(fixture.authority_bytes(), before);
    let error = fixture.work_package("save", &original).unwrap_err();
    assert_eq!(error.code(), "writer_busy");
    assert!(error.committed_response().is_none());
    assert_eq!(fixture.authority_bytes(), before);
    drop(lease);
    let contract = "/candidate/behavior_contract";
    let changes = [
        (
            format!("{contract}/sources"),
            json!([]),
            "behavior_contract_incomplete",
        ),
        (
            format!("{contract}/decisions/decisions/0/partitions/0/scenario_ids"),
            json!([]),
            "behavior_contract_incomplete",
        ),
        (
            format!("{contract}/scenarios/0/verification_ids"),
            json!(["V-UNKNOWN"]),
            "behavior_reference_mismatch",
        ),
        (
            format!("{contract}/interactions/interactions/0/participant_partition_ids"),
            json!(["P-UNKNOWN"]),
            "behavior_reference_mismatch",
        ),
        ("/risk/flags".into(), json!([]), "risk_underdeclared"),
        (
            "/expected_work_package_root".into(),
            json!(support::digest_number(999_001)),
            "stale_state_root",
        ),
        (
            "/selection_event_digest".into(),
            json!(support::digest_number(999_002)),
            "plan_provenance_mismatch",
        ),
    ];
    for (pointer, value, code) in changes {
        let mut changed = original.clone();
        *changed.pointer_mut(&pointer).unwrap() = value;
        let error = fixture.work_package("save", &changed).unwrap_err();
        assert_eq!(error.code(), code, "{pointer}: {error:?}");
        assert!(error.committed_response().is_none());
        assert_eq!(
            fixture.authority_bytes(),
            before,
            "rejected request changed canonical/runtime: {pointer}"
        );
    }
    // A single participant and repeated scenario witnesses for two partitions are legal.
    let admitted = fixture.prepare_candidate(&original).unwrap();
    assert_eq!(
        admitted.coverage().risk_class(),
        keelume_engine::WorkPackageSpecRiskClassV1::High
    );
    assert_eq!(admitted.coverage().required_slots().len(), 4);
    let mut ordinary = original.clone();
    ordinary["candidate"]["behavior_contract"]["scenarios"][0]["effects"] =
        json!(["mutation", "error"]);
    ordinary["risk"]["flags"] = json!([]);
    assert_eq!(
        fixture
            .prepare_candidate(&ordinary)
            .unwrap()
            .coverage()
            .risk_class(),
        keelume_engine::WorkPackageSpecRiskClassV1::Standard
    );
    // These objective effects retain their own lower bounds; ordinary mutation is not a surrogate.
    for (effect, flag) in [
        ("identity", "authority"),
        ("authority", "authority"),
        ("gate", "authority"),
        ("eligibility", "authority"),
        ("delete", "security_integrity"),
        ("external_interface", "security_integrity"),
        ("security_integrity", "security_integrity"),
        ("history", "migration"),
        ("migration", "migration"),
        ("packaging", "packaging"),
        ("receipt", "false_green"),
        ("runtime", "runtime"),
    ] {
        let mut changed = ordinary.clone();
        changed["candidate"]["behavior_contract"]["scenarios"][0]["effects"] = json!([effect]);
        assert_eq!(
            fixture.work_package("save", &changed).unwrap_err().code(),
            "risk_underdeclared",
            "{effect}"
        );
        changed["risk"]["flags"] = json!([flag]);
        assert!(
            fixture.prepare_candidate(&changed).is_ok(),
            "declared lower bound refused: {effect}"
        );
        assert_eq!(fixture.authority_bytes(), before);
    }
    let original_coverage = admitted.coverage().legacy_expanded().unwrap();
    assert_behavior_projection_roots(&original_coverage);
    let mut member = original.clone();
    member["candidate"]["behavior_contract"]["interactions"]["interactions"][0]["participant_partition_ids"] =
        json!(["P2"]);
    let member_coverage = fixture
        .prepare_candidate(&member)
        .unwrap()
        .coverage()
        .legacy_expanded()
        .unwrap();
    assert_ne!(
        original_coverage["interactions"][0]["guarantee_root"],
        member_coverage["interactions"][0]["guarantee_root"]
    );
    let mut local = original.clone();
    local["candidate"]["behavior_contract"]["scenarios"][0]["outcome"] =
        json!("A changed scenario input remains a full review-basis change");
    let local_coverage = fixture
        .prepare_candidate(&local)
        .unwrap()
        .coverage()
        .legacy_expanded()
        .unwrap();
    assert_eq!(
        original_coverage["interactions"][0]["guarantee_root"],
        local_coverage["interactions"][0]["guarantee_root"]
    );
    assert_ne!(
        original_coverage["interactions"][0]["full_basis_root"],
        local_coverage["interactions"][0]["full_basis_root"]
    );
    let mut not_applicable = original.clone();
    let basis = original["candidate"]["behavior_contract"]["scenarios"][0]["basis"].clone();
    not_applicable["candidate"]["behavior_contract"]["interactions"] = json!({"kind":"not_applicable","justification":{
        "rationale":"This candidate explicitly retains the decision as an applicability review obligation", "basis":basis,"witness_scenario_ids":["S1"]}});
    let na_coverage = fixture
        .prepare_candidate(&not_applicable)
        .unwrap()
        .coverage()
        .legacy_expanded()
        .unwrap();
    assert!(
        na_coverage["behavior_obligations"]
            .as_array()
            .unwrap()
            .iter()
            .any(
                |row| row["key"]["kind"] == "decision_interaction_applicability"
                    && row["key"]["id"] == "D1"
            )
    );
    not_applicable["candidate"]["behavior_contract"]["interactions"]["justification"]["witness_scenario_ids"] =
        json!(["S-UNKNOWN"]);
    assert_eq!(
        fixture
            .work_package("save", &not_applicable)
            .unwrap_err()
            .code(),
        "behavior_reference_mismatch"
    );
    assert_eq!(fixture.authority_bytes(), before);
    // First successful publication follows the same common legality checks used by Freeze.
    // Use the already checked Standard candidate so an actual unassigned slot
    // can be exercised without introducing another full fixture.
    fixture.work_package("save", &ordinary).unwrap();
    let mut bad_freeze = fixture.next_work_package(true);
    bad_freeze["candidate"]["goal"] = json!("Freeze cannot change the Draft");
    let before = fixture.authority_bytes();
    assert_eq!(
        fixture
            .work_package("freeze", &bad_freeze)
            .unwrap_err()
            .code(),
        "invalid_transition"
    );
    assert_eq!(fixture.authority_bytes(), before);
    fixture
        .work_package("freeze", &fixture.next_work_package(true))
        .unwrap();
    let request = fixture.prepare_work_package_review(&fixture.review_proposal(
        "decomposition_primary",
        "standard-work_package-reviewer",
        false,
    ));
    let cut = fixture.cut();
    let previous = cut.view.initialized().unwrap();
    let required = previous
        .work_package
        .latest(&data::work_package_id(0))
        .unwrap()
        .coverage()
        .required_slots();
    let unassigned = [
        keelume_engine::work_package_spec::WorkPackageSpecReviewSlotV1::DecompositionPrimary,
        keelume_engine::work_package_spec::WorkPackageSpecReviewSlotV1::VerificationPrimary,
        keelume_engine::work_package_spec::WorkPackageSpecReviewSlotV1::AdversarialPrimary,
        keelume_engine::work_package_spec::WorkPackageSpecReviewSlotV1::AdversarialSecondary,
    ]
    .into_iter()
    .find(|slot| !required.contains(slot))
    .expect("Standard candidate has an actual unassigned slot");
    fixture.work_package("review-record", &request).unwrap();
    let operation = original_operation_key(&request["generation_id"], &request);
    let event = fixture.event(&operation);
    let prefix_findings = json!(
        previous
            .work_package
            .review_readiness(
                &previous.planning,
                previous
                    .work_package
                    .latest(&data::work_package_id(0))
                    .unwrap()
                    .reference(),
            )
            .unwrap()
    )["open_findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["disposition_slot"] == json!(unassigned))
        .cloned()
        .collect::<Vec<_>>();
    assert!(!request["passed_obligations"].as_array().unwrap().is_empty());
    let changed = changed_work_package_event(&event, |delta| {
        delta["record"]["conclusion"]["slot"] = json!(unassigned);
        delta["record"]["conclusion"]["predecessor_batch_root"] = json!(support::digest_bytes(
            &keelume_model::canonicalize_json_value_v1(&json!({
                "algorithm":"keelume.work_package.review-predecessors.v1",
                "generation_id":request["generation_id"],
                "candidate_ref":request["candidate_ref"],
                "packet_root":request["packet_root"], "slot":unassigned,
                "findings":prefix_findings,
            }))
            .unwrap()
        ));
    });
    let prior = previous.work_package.clone();
    let error = previous
        .work_package
        .apply_committed_delta(
            &previous.planning,
            &previous.planning,
            changed.event(),
            changed.payload(),
            None,
            None,
        )
        .unwrap_err();
    assert_eq!(error.code, WorkPackageSpecErrorCodeV1::InvalidEvent);
    assert_eq!(
        error.detail,
        "committed WorkPackage review does not continue its actual current Frozen candidate/selection"
    );
    assert_complete_work_package_state_eq(&previous.work_package, &prior);
    assert_complete_work_package_state_eq(
        &previous
            .work_package
            .apply_committed_delta(
                &previous.planning,
                &previous.planning,
                event.event(),
                event.payload(),
                None,
                None,
            )
            .unwrap(),
        &fixture.cut().view.initialized().unwrap().work_package,
    );
}

#[test]
fn live_work_package_source_witnesses_follow_their_requirement_and_bound_verification() {
    let mut plan = data::plan_with_work_packages(1, None, Vec::new());
    let mut second_requirement = plan.requirements[0].clone();
    second_requirement.id = data::requirement_id(1);
    second_requirement.title =
        data::text("A distinct second requirement owned by the same WorkPackage");
    plan.requirements.push(second_requirement);
    // A shared definition can lawfully bind both requirements. Its union must
    // not let a source borrow the other requirement's scenario witness.
    let fixture = Fixture::with_plan(support::with_responsibilities(plan));
    let mut original = fixture.next_work_package(false);
    original["candidate"]["owned_requirements"] = json!(["R0000", "R0001"]);
    let mut acceptance = original["candidate"]["acceptance"][0].clone();
    acceptance["id"] = json!("AC-2");
    acceptance["requirement_ids"] = json!(["R0001"]);
    original["candidate"]["acceptance"]
        .as_array_mut()
        .unwrap()
        .push(acceptance);
    let mut verification = original["candidate"]["verifications"][0].clone();
    verification["id"] = json!("V-2");
    verification["acceptance_ids"] = json!(["AC-2"]);
    original["candidate"]["verifications"]
        .as_array_mut()
        .unwrap()
        .push(verification);
    for binding in original["milestone_bindings"].as_array_mut().unwrap() {
        binding["verification_ids"] = json!(["V-1", "V-2"]);
    }
    let facts = fixture
        .work_package("preparation-context", &fixture.work_package_selector(false))
        .unwrap();
    let sources = facts["facts"]["required_sources"].as_array().unwrap();
    let source_id = |requirement: &str| {
        sources
            .iter()
            .find(|source| {
                source["key"]["source_ref"]["kind"] == "requirement"
                    && source["key"]["source_ref"]["requirement_id"] == requirement
            })
            .unwrap()["id"]
            .clone()
    };
    let first_id = source_id("R0000");
    let second_id = source_id("R0001");
    let first_basis = json!({"kind":"plan_source", "source_id":first_id});
    let second_basis = json!({"kind":"plan_source", "source_id":second_id});
    let contract = &mut original["candidate"]["behavior_contract"];
    let mut first = contract["scenarios"][0].clone();
    first["basis"]
        .as_array_mut()
        .unwrap()
        .retain(|basis| basis["source_id"] != second_id);
    let mut second = first.clone();
    second["id"] = json!("S2");
    second["basis"] = json!([second_basis]);
    second["acceptance_ids"] = json!(["AC-2"]);
    second["verification_ids"] = json!(["V-2"]);
    let mut additional = first.clone();
    additional["id"] = json!("S3");
    additional["basis"] = json!([first_basis]);
    contract["scenarios"] = json!([first, second, additional]);
    for source in contract["sources"].as_array_mut().unwrap() {
        source["applicability"]["scenario_ids"] = if source["source_id"] == first_id {
            json!(["S1", "S3"])
        } else if source["source_id"] == second_id {
            json!(["S2"])
        } else {
            json!(["S1"])
        };
    }
    let before = fixture.authority_bytes();
    fixture.prepare_candidate(&original).unwrap();
    assert_eq!(fixture.authority_bytes(), before);
    // Change only source membership, keeping both reciprocal mappings and all
    // formal R->AC->V bindings internally complete and otherwise unchanged.
    let mut swapped = original.clone();
    let contract = &mut swapped["candidate"]["behavior_contract"];
    for scenario in contract["scenarios"].as_array_mut().unwrap() {
        for basis in scenario["basis"].as_array_mut().unwrap() {
            if basis["source_id"] == first_id {
                basis["source_id"] = second_id.clone();
            } else if basis["source_id"] == second_id {
                basis["source_id"] = first_id.clone();
            }
        }
    }
    for source in contract["sources"].as_array_mut().unwrap() {
        if source["source_id"] == first_id {
            source["applicability"]["scenario_ids"] = json!(["S2"]);
        } else if source["source_id"] == second_id {
            source["applicability"]["scenario_ids"] = json!(["S1", "S3"]);
        }
    }
    // A Verification with the right AC but absent from the source definition's
    // binding must not serve as that source's witness either. S3 retains V-1.
    let mut unbound = original.clone();
    let mut extra = unbound["candidate"]["verifications"][0].clone();
    extra["id"] = json!("V-3");
    unbound["candidate"]["verifications"]
        .as_array_mut()
        .unwrap()
        .push(extra);
    unbound["candidate"]["behavior_contract"]["scenarios"][0]["verification_ids"] = json!(["V-3"]);
    unbound["candidate"]["behavior_contract"]["interactions"]["interactions"][0]["verification_ids"] =
        json!(["V-3"]);
    for (label, request) in [
        ("crossed requirement", swapped),
        ("unbound Verification", unbound),
    ] {
        assert!(
            fixture.prepare_candidate(&request).is_err(),
            "accepted {label}"
        );
        let error = fixture.work_package("save", &request).unwrap_err();
        assert_eq!(
            error.code(),
            "behavior_contract_incomplete",
            "{label}: {error:?}"
        );
        assert!(error.committed_response().is_none());
        assert_eq!(fixture.authority_bytes(), before, "{label}");
    }
    // The correction must retain legitimate sparse mappings and many scenarios
    // for one source; it must not require every source to bind every AC or V.
    fixture.work_package("save", &original).unwrap();
    fixture
        .work_package("freeze", &fixture.next_work_package(true))
        .unwrap();
}

#[test]
fn live_work_package_legal_use_bases_require_original_bytes_without_normalizing_them() {
    let fixture = Fixture::new();
    let original = fixture.next_work_package(false);
    let before = fixture.authority_bytes();
    let mut negatives = Vec::new();
    for raw in [""] {
        for external in [true, false] {
            let mut request = original.clone();
            let contract = &mut request["candidate"]["behavior_contract"];
            let reference = if external {
                contract["external_bases"] = json!([{"id":"external-1", "url":"https://example.invalid/contract", "observed_on":"2026-10-15", "applicable_version":"v1", "excerpt":raw, "excerpt_digest":support::digest_bytes(raw.as_bytes()), "full_document_digest":null}]);
                json!({"kind":"external", "basis_id":"external-1"})
            } else {
                contract["existing_behavior_bases"] = json!([{"id":"existing-1", "source_reference":"fixture://retained-original", "statement":"Existing behavior supports this scenario", "original_text":raw, "original_digest":support::digest_bytes(raw.as_bytes())}]);
                json!({"kind":"existing_behavior", "basis_id":"existing-1"})
            };
            contract["scenarios"][0]["basis"]
                .as_array_mut()
                .unwrap()
                .push(reference);
            negatives.push((external, raw, request));
        }
    }
    // Evaluate every owner preflight before asserting, so baseline reproduction
    // exposes both missing-original paths without accidentally publishing one.
    let admitted = negatives
        .iter()
        .filter(|(_, _, request)| fixture.prepare_candidate(request).is_ok())
        .map(|(external, raw, _)| (*external, *raw))
        .collect::<Vec<_>>();
    assert!(
        admitted.is_empty(),
        "accepted empty originals (external, raw): {admitted:?}"
    );
    for (_, _, request) in &negatives {
        let error = fixture.work_package("save", request).unwrap_err();
        assert_eq!(error.code(), "behavior_basis_mismatch");
        assert!(error.committed_response().is_none());
        assert_eq!(fixture.authority_bytes(), before);
    }
    let external_raw = " \r\nProtocol v1 accepts valid apply requests, rejects invalid inputs without effects, and recovers interrupted requests by their original receipt.\r\nArbitrary host commands are outside this protocol. Exact excerpt — retained. \n";
    let existing_raw = "\tObserved valid apply, invalid-input refusal, and original-receipt recovery through protocol v1.\r\nNo host command was used. Original retained — complete. \n";
    let mut exact = original.clone();
    let contract = &mut exact["candidate"]["behavior_contract"];
    contract["external_bases"] = json!([{"id":"external-1", "url":"https://example.invalid/contract", "observed_on":"2026-10-15", "applicable_version":"v1", "excerpt":external_raw, "excerpt_digest":support::digest_bytes(external_raw.as_bytes()), "full_document_digest":null}]);
    contract["existing_behavior_bases"] = json!([{"id":"existing-1", "source_reference":"fixture://retained-original", "statement":"Existing behavior supports this scenario", "original_text":existing_raw, "original_digest":support::digest_bytes(existing_raw.as_bytes())}]);
    contract["scenarios"][0]["basis"]
        .as_array_mut()
        .unwrap()
        .extend([
            json!({"kind":"external", "basis_id":"external-1"}),
            json!({"kind":"existing_behavior", "basis_id":"existing-1"}),
        ]);
    let scenario_template = contract["scenarios"][0].clone();
    let acceptance_template = exact["candidate"]["acceptance"][0].clone();
    let verification_template = exact["candidate"]["verifications"][0].clone();
    let mut scenarios = Vec::new();
    let mut acceptance = Vec::new();
    let mut verifications = Vec::new();
    for (scenario_id, ac_id, verification_id, kind, action, outcome) in [
        (
            "S1",
            "AC-1",
            "V-1",
            "success",
            "Submit a valid apply request",
            "Apply the change and retain its original receipt",
        ),
        (
            "S2",
            "AC-2",
            "V-2",
            "failure",
            "Submit an invalid apply request",
            "Refuse before any runtime or canonical effect",
        ),
        (
            "S3",
            "AC-3",
            "V-3",
            "recovery",
            "Retry the original request after interruption",
            "Recover the original receipt without applying the change again",
        ),
    ] {
        let mut scenario = scenario_template.clone();
        scenario["id"] = json!(scenario_id);
        scenario["action"] = json!(action);
        scenario["outcome"] = json!(outcome);
        scenario["acceptance_ids"] = json!([ac_id]);
        scenario["verification_ids"] = json!([verification_id]);
        scenarios.push(scenario);
        let mut criterion = acceptance_template.clone();
        criterion["id"] = json!(ac_id);
        criterion["scenario"] = json!(kind);
        criterion["statement"] = json!(outcome);
        acceptance.push(criterion);
        let mut verification = verification_template.clone();
        verification["id"] = json!(verification_id);
        verification["acceptance_ids"] = json!([ac_id]);
        verification["procedure"] = json!(format!("{action}; verify: {outcome}"));
        verifications.push(verification);
    }
    exact["candidate"]["acceptance"] = json!(acceptance);
    exact["candidate"]["verifications"] = json!(verifications);
    for binding in exact["milestone_bindings"].as_array_mut().unwrap() {
        binding["verification_ids"] = json!(["V-1", "V-2", "V-3"]);
    }
    let method_limit = "Do not execute arbitrary host commands through the protocol adapter";
    let recovery_stop = "Stop before claiming recovery when the original receipt is unavailable";
    exact["candidate"]["out_of_scope"]
        .as_array_mut()
        .unwrap()
        .push(json!(method_limit));
    exact["candidate"]["stop_conditions"]
        .as_array_mut()
        .unwrap()
        .push(json!(recovery_stop));
    let contract = &mut exact["candidate"]["behavior_contract"];
    contract["scenarios"] = json!(scenarios);
    for source in contract["sources"].as_array_mut().unwrap() {
        source["applicability"]["scenario_ids"] = json!(["S1", "S2", "S3"]);
    }
    contract["decisions"]["decisions"][0]["partitions"][1]["statement"] =
        json!("Refusal or recovery preserves the original operation boundary");
    contract["decisions"]["decisions"][0]["partitions"][1]["scenario_ids"] = json!(["S2", "S3"]);
    contract["interactions"]["interactions"][0]["participant_partition_ids"] = json!(["P1", "P2"]);
    contract["interactions"]["interactions"][0]["scenario_ids"] = json!(["S1", "S2", "S3"]);
    contract["interactions"]["interactions"][0]["verification_ids"] = json!(["V-1", "V-2", "V-3"]);
    contract["method_limits"] = json!([{
        "out_of_scope":method_limit,"basis":scenario_template["basis"]
    }]);
    let source_ids = contract["sources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|source| source["source_id"].clone())
        .collect::<Vec<_>>();
    contract["unfinished_capabilities"] = json!([
        {"statement":"Invalid-input refusal remains a delivery obligation",
            "source_ids":source_ids,"stop_conditions":[],"acceptance_ids":["AC-2"]},
        {"statement":"Interrupted-request recovery remains unfinished until its stop condition is resolved",
            "source_ids":source_ids,"stop_conditions":[recovery_stop],"acceptance_ids":[]}
    ]);

    let coverage = fixture
        .prepare_candidate(&exact)
        .unwrap()
        .coverage()
        .legacy_expanded()
        .unwrap();
    assert_behavior_projection_roots(&coverage);
    let obligations = coverage["behavior_obligations"].as_array().unwrap();
    let contract = &exact["candidate"]["behavior_contract"];
    for scenario in contract["scenarios"].as_array().unwrap() {
        let obligation = obligations
            .iter()
            .find(|row| row["key"]["kind"] == "scenario" && row["key"]["id"] == scenario["id"])
            .unwrap();
        assert_eq!(obligation["basis"]["scenario"], *scenario);
        let bases = obligation["basis"]["basis"].as_array().unwrap();
        assert!(
            bases
                .iter()
                .any(|basis| basis["reference"]["kind"] == "plan_source")
        );
        assert!(
            bases
                .iter()
                .any(|basis| basis["original"]["excerpt"] == external_raw)
        );
        assert!(
            bases
                .iter()
                .any(|basis| basis["original"]["original_text"] == existing_raw)
        );
    }
    let method = obligations
        .iter()
        .find(|row| row["key"]["kind"] == "method_limit")
        .unwrap();
    assert_eq!(method["basis"]["declaration"], contract["method_limits"][0]);
    assert!(
        method["basis"]["basis"]
            .as_array()
            .unwrap()
            .iter()
            .any(|basis| basis["original"]["excerpt"] == external_raw)
    );
    for capability in contract["unfinished_capabilities"].as_array().unwrap() {
        let obligation = obligations
            .iter()
            .find(|row| {
                row["key"]["kind"] == "unfinished_capability"
                    && row["key"]["statement"] == capability["statement"]
            })
            .unwrap();
        assert_eq!(obligation["basis"]["declaration"], *capability);
        assert_eq!(
            obligation["basis"]["sources"]
                .as_array()
                .unwrap()
                .iter()
                .map(|source| source["id"].clone())
                .collect::<Vec<_>>(),
            capability["source_ids"].as_array().unwrap().clone()
        );
    }
    assert_eq!(fixture.authority_bytes(), before);

    let mut unmapped_scenarios = contract["scenarios"].clone();
    for scenario in unmapped_scenarios.as_array_mut().unwrap() {
        scenario["basis"]
            .as_array_mut()
            .unwrap()
            .retain(|basis| basis["kind"] != "external");
    }
    for (label, pointer, value, code) in [
        (
            "external source has no scenario mapping",
            "/candidate/behavior_contract/scenarios",
            unmapped_scenarios,
            "behavior_contract_incomplete",
        ),
        (
            "method limitation has no basis",
            "/candidate/behavior_contract/method_limits/0/basis",
            json!([]),
            "behavior_contract_incomplete",
        ),
        (
            "method limitation is only in the behavior declaration",
            "/candidate/out_of_scope",
            original["candidate"]["out_of_scope"].clone(),
            "behavior_contract_incomplete",
        ),
        (
            "unfinished capability loses its source",
            "/candidate/behavior_contract/unfinished_capabilities/0/source_ids",
            json!([]),
            "behavior_contract_incomplete",
        ),
        (
            "unfinished capability has neither AC nor stop",
            "/candidate/behavior_contract/unfinished_capabilities/0/acceptance_ids",
            json!([]),
            "behavior_contract_incomplete",
        ),
        (
            "unfinished stop is absent from formal fields",
            "/candidate/stop_conditions",
            original["candidate"]["stop_conditions"].clone(),
            "behavior_contract_incomplete",
        ),
        (
            "summary replaces the digest-bound excerpt",
            "/candidate/behavior_contract/external_bases/0/excerpt",
            json!("Summary: the protocol supports apply and retry"),
            "behavior_basis_mismatch",
        ),
    ] {
        let mut changed = exact.clone();
        *changed.pointer_mut(pointer).unwrap() = value;
        let error = fixture.work_package("save", &changed).unwrap_err();
        assert_eq!(error.code(), code, "{label}: {error}");
        assert!(error.committed_response().is_none());
        assert_eq!(fixture.authority_bytes(), before, "{label}");
    }
    let mut hash_only = exact.clone();
    hash_only["candidate"]["behavior_contract"]["external_bases"][0]
        .as_object_mut()
        .unwrap()
        .remove("excerpt");
    let error = fixture.work_package("save", &hash_only).unwrap_err();
    assert_eq!(error.code(), "invalid_request");
    assert!(error.committed_response().is_none());
    assert_eq!(fixture.authority_bytes(), before);
    // A nonempty summary with its own matching digest cannot be distinguished
    // from an excerpt by this schema. The original's meaning and applicability
    // still require source inspection and independent review.
    fixture.work_package("save", &exact).unwrap();
    let saved_draft = fixture
        .cut()
        .view
        .initialized()
        .unwrap()
        .work_package
        .latest(&data::work_package_id(0))
        .unwrap()
        .clone();
    let draft_path = fixture
        .root
        .path()
        .join(&saved_draft.artifact().reference.path);
    let draft_bytes = std::fs::read(&draft_path).unwrap();
    fixture
        .work_package("freeze", &fixture.next_work_package(true))
        .unwrap();
    let cut = fixture.cut();
    for record in [
        &saved_draft,
        cut.view
            .initialized()
            .unwrap()
            .work_package
            .latest(&data::work_package_id(0))
            .unwrap(),
    ] {
        let contract = record.candidate().behavior_contract.as_ref().unwrap();
        assert_eq!(
            contract.external_bases[0].excerpt.as_bytes(),
            external_raw.as_bytes()
        );
        assert_eq!(
            contract.existing_behavior_bases[0].original_text.as_bytes(),
            existing_raw.as_bytes()
        );
        assert_eq!(json!(contract), exact["candidate"]["behavior_contract"]);
        assert_eq!(
            json!(record.candidate().out_of_scope),
            exact["candidate"]["out_of_scope"]
        );
        assert_eq!(
            json!(record.candidate().stop_conditions),
            exact["candidate"]["stop_conditions"]
        );
    }
    assert_eq!(
        std::fs::read(draft_path).unwrap(),
        draft_bytes,
        "Freeze preserved the actual observed Draft original"
    );
}

#[test]
fn public_work_package_orphan_and_postdurable_publication_recover_only_the_original_request() {
    let fixture = Fixture::new();
    let original = fixture.next_work_package(false);
    let owner = fixture.prepare_candidate(&original).unwrap();
    let draft = Fixture::draft(&owner);
    let preview = draft.canonical_preview().unwrap();
    let mut wrong_owner = preview.clone();
    let binding = wrong_owner
        .work_package_candidate_publication
        .take()
        .unwrap();
    wrong_owner.plan_candidate_publication =
        Some(keelume_model::artifact::PlanCandidatePublicationBindingV1 {
            operation_epoch: binding.operation_epoch,
            operation_id: binding.operation_id,
            request_digest: binding.request_digest,
        });
    assert!(
        owner
            .bind_artifact(std::sync::Arc::new(wrong_owner))
            .is_err(),
        "Plan binding may not impersonate a WorkPackage publication"
    );
    let cut = fixture.cut();
    let initial_events = cut.view.source.cut().last_sequence as usize;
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
    assert!(crate::project::status(fixture.roots()).is_err());
    assert!(crate::project::validate(fixture.roots()).is_err());
    let lookup = fixture.query(&original).unwrap();
    assert_eq!(lookup["outcome"], "unsettled");
    for key in ["operation_id", "markdown_body"] {
        let mut changed = original.clone();
        changed[key] = if key == "operation_id" {
            json!(fixture.operation())
        } else {
            json!("# Changed WorkPackage original\n")
        };
        assert!(fixture.work_package("save", &changed).is_err());
        assert_eq!(
            fixture.authority_bytes(),
            before,
            "orphan rejection changed canonical/runtime"
        );
    }
    let recovered = fixture.work_package("save", &original).unwrap();
    assert_eq!(recovered["receipt"]["artifact"], json!(orphan));
    let cut = fixture.cut();
    assert_eq!(
        cut.view.source.cut().last_sequence as usize,
        initial_events + 1
    );
    assert!(
        cut.view.unsettled().is_empty(),
        "recovering the exact original consumes the unpublished WorkPackage artifact"
    );
    let second = fixture.next_work_package(false);
    crate::runtime::fail_next_at("runtime_before_bundle_staging");
    let error = fixture.work_package("save", &second).unwrap_err();
    assert_eq!(error.code(), "injected_runtime_failure");
    let error = serde_json::to_value(error).unwrap();
    assert_eq!(error["committed"]["publication"], "recovery_required");
    let receipt = error["committed"]["receipt"].clone();
    assert!(!receipt.is_null());
    let before_query = fixture.authority_bytes();
    assert_eq!(fixture.query(&second).unwrap()["receipt"], receipt);
    assert_eq!(
        fixture.authority_bytes(),
        before_query,
        "read lookup cannot repair runtime"
    );
    assert_eq!(
        fixture.work_package("save", &second).unwrap()["receipt"],
        receipt
    );
    assert_eq!(fixture.work_package_candidate_count(), 2);
    assert_eq!(
        fixture.work_package("save", &original).unwrap()["receipt"],
        recovered["receipt"]
    );
}

#[test]
fn work_package_writer_rechecks_exact_conflict_and_still_missing_before_revocation() {
    let fixture = Fixture::new();
    for scenario in ["exact", "conflict", "still_missing"] {
        let original = fixture.next_work_package(false);
        let initial_events = fixture.cut().view.source.cut().last_sequence as usize;
        let mut winner = original.clone();
        if scenario == "conflict" {
            winner["candidate"]["goal"] =
                json!("A different complete original wins this operation");
        }
        if scenario == "still_missing" {
            winner["operation_id"] = json!(fixture.operation());
        }
        crate::mutation::intervene_before_current_plan_writer_once(
            fixture.roots(),
            crate::mutation::CurrentPlanMutationRequestV2::WorkPackageCandidate(
                WorkPackageCandidateRequestV1::from_json(&Fixture::bytes(&winner)).unwrap(),
            ),
        );
        let result = fixture.work_package("save", &original);
        let winner_runtime = crate::mutation::take_plan_intervention_runtime();
        assert_eq!(
            fixture.cut().view.source.cut().last_sequence as usize,
            initial_events + 1
        );
        let lookup = fixture.query(&winner).unwrap();
        assert_eq!(lookup["outcome"], "exact");
        if scenario == "exact" {
            assert_eq!(result.unwrap()["receipt"], lookup["receipt"]);
        } else {
            let error = result.unwrap_err();
            assert_eq!(
                error.code(),
                if scenario == "conflict" {
                    "operation_conflict"
                } else {
                    "read_source_changed"
                }
            );
            assert!(error.committed_response().is_none());
            let (barrier, bundle) = crate::runtime::runtime_paths(fixture.root.path());
            assert_eq!(
                (
                    std::fs::read(barrier).unwrap(),
                    std::fs::read(bundle).unwrap()
                ),
                winner_runtime
            );
        }
    }
    let original = fixture.next_work_package(false);
    let request = WorkPackageCandidateRequestV1::from_json(&Fixture::bytes(&original)).unwrap();
    let cut = fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let prepared = fixture.prepare_candidate(&original).unwrap();
    let staged = prepared
        .bind_artifact(std::sync::Arc::new(
            Fixture::draft(&prepared).canonical_preview().unwrap(),
        ))
        .unwrap();
    let saved = fixture.work_package("save", &original).unwrap();
    let event = fixture.event(&request.operation_key());
    let (next, receipt) = staged
        .completed(&owners.planning, event.event(), event.payload())
        .unwrap();
    assert_eq!(json!(receipt), saved["receipt"]["event"]);
    assert_complete_work_package_state_eq(
        &next,
        &fixture.cut().view.initialized().unwrap().work_package,
    );
    assert_same_cut_work_package_exact(&fixture, "save", &original, &saved["receipt"]);

    // Decoding discovers dependencies; it is not owner qualification. Keep
    // these negative controls once in this transaction family, not on every
    // successful roundtrip in the other lifecycle witnesses.
    let state = next.owner_state().unwrap();
    let artifacts: Vec<_> = next
        .dependencies()
        .iter()
        .map(|reference| std::sync::Arc::new(cut.store.read_artifact(reference).unwrap()))
        .collect();
    let mut wrong_root = state.clone();
    wrong_root.root =
        keelume_model::Sha256Digest::new(format!("sha256:{}", "0".repeat(64))).unwrap();
    assert!(
        keelume_engine::work_package_spec::live::WorkPackageCurrentV2::decode_owner_state(
            &wrong_root
        )
        .unwrap()
        .restore(
            next.project(),
            next.generation_id(),
            event.event().sequence,
            artifacts.clone()
        )
        .is_err()
    );
    let mut missing = artifacts;
    assert!(missing.pop().is_some());
    assert!(
        keelume_engine::work_package_spec::live::WorkPackageCurrentV2::decode_owner_state(&state)
            .unwrap()
            .restore(
                next.project(),
                next.generation_id(),
                event.event().sequence,
                missing
            )
            .is_err()
    );
    let before = fixture.authority_bytes();
    for changed in [
        {
            let mut changed = synthetic_work_package_policy_event(&event);
            changed.raw.sequence += 1;
            changed
        },
        {
            let mut changed = synthetic_work_package_policy_event(&event);
            changed.raw.previous_digest = Some(fixture.operation());
            changed
        },
        {
            let mut changed = synthetic_work_package_policy_event(&event);
            changed.raw.artifacts.clear();
            changed
        },
        {
            let mut changed = synthetic_work_package_policy_event(&event);
            let mut payload = event.payload().clone();
            payload.first_result = keelume_model::canonical::CanonicalPayload::new(
                keelume_model::canonicalize_json_value_v1(
                    &json!({"not":"the admitted first result"}),
                )
                .unwrap(),
            )
            .unwrap();
            changed.logical = payload;
            changed
        },
        {
            let mut changed = synthetic_work_package_policy_event(&event);
            let mut payload = event.payload().clone();
            let keelume_model::current::BeforeRoots::Initialized(before) =
                &mut payload.before_roots
            else {
                panic!("WorkPackage completion requires an initialized writer cut");
            };
            before
                .iter_mut()
                .find(|row| row.owner == keelume_model::current::profile::CurrentOwner::WorkPackage)
                .unwrap()
                .root = fixture.operation();
            changed.logical = payload;
            changed
        },
    ] {
        assert!(
            staged
                .completed(&owners.planning, changed.event(), changed.payload())
                .is_err()
        );
    }
    assert_eq!(fixture.authority_bytes(), before);

    // The event cut can stay equal while a necessary artifact changes.
    // Exact must not transfer stale semantic observations in that case.
    let path = fixture.root.path().join(
        saved["receipt"]["artifact"]["path"]
            .as_str()
            .expect("WorkPackage receipt retains its actual artifact reference"),
    );
    let original_bytes = std::fs::read(&path).unwrap();
    crate::mutation::replace_dependency_before_current_plan_writer_once(
        path.clone(),
        b"broken required WorkPackage artifact\n".to_vec(),
    );
    let error = fixture.work_package("save", &original).unwrap_err();
    let fresh_error = crate::planning::service::CurrentPlanSourceV2::open(&fixture.roots())
        .err()
        .expect("fresh qualification must reject the changed required artifact");
    assert_eq!(
        error.code(),
        fresh_error.code(),
        "Exact retains fresh qualification's owner/source refusal"
    );
    let error = serde_json::to_value(error).unwrap();
    assert_eq!(error["committed"]["receipt"], saved["receipt"]);
    std::fs::write(&path, &original_bytes).unwrap();
    assert_eq!(
        fixture.authority_bytes(),
        before,
        "the rejected Exact must have no effects beyond the injected fixture change"
    );
    assert_same_cut_work_package_exact(&fixture, "save", &original, &saved["receipt"]);

    // A still-Missing request must retain its prewriter dependency guards
    // when moving the complete prepared result onto the same event cut.
    let missing = fixture.next_work_package(false);
    let before_missing = fixture.authority_bytes();
    crate::mutation::replace_dependency_before_current_plan_writer_once(
        path.clone(),
        b"broken required WorkPackage artifact before Missing writer\n".to_vec(),
    );
    let error = fixture.work_package("save", &missing).unwrap_err();
    assert_eq!(error.code(), "read_source_changed");
    assert!(error.committed_response().is_none());
    std::fs::write(&path, &original_bytes).unwrap();
    assert_eq!(
        fixture.authority_bytes(),
        before_missing,
        "the rejected Missing must have no effects beyond the injected fixture change"
    );
}

impl Fixture {
    fn delta_review_proposal(&self, slot: &str, correct: bool) -> Value {
        let facts = self.work_package_packet(slot);
        let packet = &facts["packet"];
        let reviewer = packet["evolution"]["potential_carried"]
            .as_array()
            .unwrap()
            .first()
            .map(|carry| carry["reviewer_reference"].as_str().unwrap().to_owned())
            .unwrap_or_else(|| format!("work_package-reviewer-{slot}"));
        let mut request = self.review_proposal(slot, &reviewer, correct);
        request["review_strategy"] = json!({"mode":"delta","interaction_dispositions":
            packet["evolution"]["interactions"].as_array().unwrap().iter().map(|impact|json!({
                "impact_root":impact["impact_root"],"judgment":"local",
                "reason":"Reviewed complete changed member inputs and judge this impact local"
            })).collect::<Vec<_>>()});
        let carried = packet["evolution"]["potential_carried"].as_array().unwrap();
        request["passed_obligations"]
            .as_array_mut()
            .unwrap()
            .retain(|pass| {
                !carried
                    .iter()
                    .any(|carry| carry["obligation_key"] == pass["obligation_key"])
            });
        request
    }
    fn resolve_all_work_package_findings(&self, request: &mut Value) {
        let raw = b"Complete reconsideration of the exact retained Finding.\r\n";
        let facts = self.work_package_packet(request["slot"].as_str().unwrap());
        let encoded = raw
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        for disposition in request["predecessor_dispositions"].as_array_mut().unwrap() {
            let mut use_binding = disposition.clone();
            use_binding.as_object_mut().unwrap().remove("decision");
            use_binding["original_index"] = json!(0);
            use_binding["candidate_ref"] = facts["packet"]["candidate_ref"].clone();
            use_binding["candidate_root"] = facts["packet"]["candidate_root"].clone();
            use_binding["applicability_reason"] = json!(
                "This original records the reviewer reconsideration of this exact obligation"
            );
            disposition["decision"] = json!("resolved");
            disposition["resolution_reason"] = json!(
                "Fresh full review resolves the retained question on the unchanged candidate"
            );
            disposition["supporting_uses"] = json!([use_binding]);
        }
        request["verdict"] = json!("pass");
        request["supporting_originals"] = json!([{"source":{"kind":"submitted_original","label":"Retained full reconsideration",
            "declared_location":"fixture://evolution-reconsideration","declared_version":"v1"},"encoding":"hex",
            "byte_length":raw.len(),"content_digest":support::digest_bytes(raw),"content_hex":encoded}]);
    }
}

// Explicit unsealed inputs for pure owner-policy negatives. These pairs are
// never appended or passed off as Store-resolved events. In particular, changing
// logical content does not rewrite the raw event under its original digest.
struct WorkPackagePolicyEventFixture {
    raw: keelume_model::event::StoredEvent,
    logical: keelume_model::current::CurrentEventPayload,
}
impl WorkPackagePolicyEventFixture {
    fn event(&self) -> &keelume_model::event::StoredEvent {
        &self.raw
    }
    fn payload(&self) -> &keelume_model::current::CurrentEventPayload {
        &self.logical
    }
}
fn synthetic_work_package_policy_event(
    event: &keelume_store::current_state::ResolvedCurrentEventV1,
) -> WorkPackagePolicyEventFixture {
    WorkPackagePolicyEventFixture {
        raw: event.event().clone(),
        logical: event.payload().clone(),
    }
}
fn work_package_event_record(payload: &keelume_model::current::CurrentEventPayload) -> Value {
    let delta = payload
        .deltas
        .iter()
        .find(|row| row.owner == keelume_model::current::profile::CurrentOwner::WorkPackage)
        .unwrap();
    let value: Value = serde_json::from_slice(delta.payload.as_bytes()).unwrap();
    value["record"].clone()
}
fn changed_work_package_event(
    event: &keelume_store::current_state::ResolvedCurrentEventV1,
    change: impl FnOnce(&mut Value),
) -> WorkPackagePolicyEventFixture {
    let mut changed = synthetic_work_package_policy_event(event);
    let delta = changed
        .logical
        .deltas
        .iter_mut()
        .find(|row| row.owner == keelume_model::current::profile::CurrentOwner::WorkPackage)
        .unwrap();
    let mut value: Value = serde_json::from_slice(delta.payload.as_bytes()).unwrap();
    change(&mut value);
    delta.payload = keelume_model::canonical::CanonicalPayload::new(
        keelume_model::canonicalize_json_value_v1(&value).unwrap(),
    )
    .unwrap();
    changed
}

#[test]
fn public_approved_successor_preserves_cumulative_lineage_carry_and_shared_judgments() {
    let fixture = Fixture::new();
    fixture.freeze_work_package();
    let original_cut = fixture.cut();
    assert_live_work_package_state_root(&original_cut);
    let original_record = original_cut
        .view
        .initialized()
        .unwrap()
        .work_package
        .latest(&data::work_package_id(0))
        .unwrap();
    // Keep the complete Frozen source endpoint before approval replaces the
    // head. The later Approved baseline serves a different lineage role.
    let original_owners = original_cut.view.initialized().unwrap();
    let original_frozen = expand_work_package_facts_oracle(
        &original_owners
            .work_package
            .query_facts(&original_owners.planning, &data::work_package_id(0))
            .unwrap(),
    )["candidate"]
        .clone();
    assert_eq!(original_frozen["candidate"]["state"], "frozen");
    let original_candidate_root = original_record.candidate_content_root().clone();
    let original_json = candidate_input(
        original_record,
        original_cut.store.generation_id(),
        fixture.operation_epoch(),
    );
    let ordinary_event = fixture.event(
        &original_record
            .coordinate()
            .operation_key(original_cut.store.generation_id()),
    );
    let ordinary_record = work_package_event_record(ordinary_event.payload());
    assert_eq!(
        original_frozen["coverage"],
        original_record.coverage().legacy_expanded().unwrap()
    );
    assert_eq!(
        ordinary_record["work_package_encoding"],
        "work_package_track_facts_v8"
    );
    assert_eq!(
        ordinary_record["behavior_facts"]["candidate"],
        original_json["candidate"]
    );
    let public_coverage = original_record.coverage().legacy_expanded().unwrap();
    for (stored, expanded) in ordinary_record["coverage"]["behavior_obligations"]
        .as_array()
        .unwrap()
        .iter()
        .zip(public_coverage["behavior_obligations"].as_array().unwrap())
    {
        assert!(
            stored.get("basis").is_none(),
            "stored obligation duplicated its expanded facts"
        );
        assert_eq!(stored["key"], expanded["key"]);
        assert_eq!(stored["obligation_root"], expanded["obligation_root"]);
    }
    assert!(ordinary_record["evolution"].is_null());
    let original_bundle =
        assert_work_package_packet_bundle(&original_cut, original_record.reference(), None);
    let original_coverage_root = original_bundle["common"]["coverage"]["coverage_root"].clone();
    assert_eq!(
        ordinary_record["metadata"]["coordinate"]["operation_id"],
        json!(ordinary_event.event().operation_id)
    );
    drop(original_cut);
    // Absent optional evolution retains candidate-content.v1; WorkPackage7 packets
    // always use the independent v2 composition.
    assert!(original_json.get("evolution").is_none());
    let legacy_basis = json!({"algorithm":"keelume.work_package.candidate-content.v1",
        "generation_id":original_json["generation_id"],"project_id":original_json["project_id"],"plan_ref":original_json["plan_ref"],
        "candidate":original_json["candidate"],"risk":original_json["risk"],"milestone_bindings":original_json["milestone_bindings"],
        "markdown_body":original_json["markdown_body"]});
    assert_eq!(
        original_candidate_root,
        support::digest_bytes(&keelume_model::canonicalize_json_value_v1(&legacy_basis).unwrap())
    );
    let legacy_packet =
        fixture.work_package_packet_oracle("verification_primary")["packet"].clone();
    assert!(legacy_packet.get("evolution").is_none());
    assert_eq!(
        legacy_packet["packet_root"],
        oracle_review_packet_root(
            &legacy_packet,
            &original_json["generation_id"],
            &original_json["project_id"],
            &original_coverage_root,
        )
    );
    fixture.pass_work_package_reviews();
    let original_verification =
        fixture.work_package_packet("verification_primary")["current_result"].clone();
    {
        let cut = fixture.cut();
        assert_live_work_package_state_root(&cut);
        let operation = original_operation_key(
            &json!(cut.store.generation_id()),
            &original_verification["conclusion"],
        );
        let event = fixture.event(&operation);
        assert_eq!(
            work_package_event_record(event.payload()),
            original_verification
        );
        assert!(
            work_package_event_record(event.payload())
                .get("packet")
                .is_none(),
            "current conclusion must not embed another complete packet"
        );
    }
    let approval0 = fixture.work_package_approval(
        "human-work_package-owner",
        fixture.human_work_package_decision("human-work_package-owner", "direct", Value::Null),
    );
    fixture.work_package("approve", &approval0).unwrap();
    let approved_ref = fixture.work_package_selector(true)["work_package_spec_ref"].clone();

    {
        // Cold decoding shares exact Plan originals while keeping the head and
        // baseline's WorkPackage facts distinct. Their original public values agree.
        let cut = fixture.cut();
        let current = &cut.view.initialized().unwrap().work_package;
        let state = current.owner_state().unwrap();
        let artifacts = current
            .dependencies()
            .iter()
            .map(|reference| std::sync::Arc::new(cut.store.read_artifact(reference).unwrap()))
            .collect::<Vec<_>>();
        let restored =
            keelume_engine::work_package_spec::live::WorkPackageCurrentV2::from_owner_state(
                current.project(),
                current.generation_id(),
                cut.view.source.cut().last_sequence,
                &state,
                artifacts.clone(),
            )
            .unwrap();
        assert_eq!(restored.owner_state().unwrap(), state);
        let planning = &cut.view.initialized().unwrap().planning;
        let restored_query = restored
            .query_facts(planning, &data::work_package_id(0))
            .unwrap();
        let expanded = work_package_response_semantics(&restored_query);
        assert_eq!(
            expanded,
            work_package_response_semantics(
                &current
                    .query_facts(planning, &data::work_package_id(0))
                    .unwrap()
            )
        );
        assert_eq!(
            expanded["candidate"]["sources"],
            expanded["latest_approval"]["sources"]
        );

        let mut value: Value = serde_json::from_slice(state.payload.as_bytes()).unwrap();
        let mut wrong_endpoint = value.clone();
        wrong_endpoint["work_packages"][0]["latest_approval"]["sources"]["rows"]["plan_sources"]
            ["derived_root"] = json!(support::digest_number(239));
        let refused = restore_task3_test_value(&cut, wrong_endpoint, false).unwrap_err();
        assert_eq!(
            refused.code,
            WorkPackageSpecErrorCodeV1::RevisionLineageMismatch
        );
        assert_eq!(refused.detail, "Plan commitment derived result differs");
        let track = &mut value["work_packages"][0];
        assert_eq!(
            track["head"]["behavior_facts"],
            track["latest_approval"]["sources"]["facts"]
        );
        assert_eq!(
            track["head"]["sources"],
            track["latest_approval"]["sources"]["rows"]
        );
        let literal = track["latest_approval"]["sources"]["rows"]["work_package_sources"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|row| row["content"].get("literal").is_some())
            .unwrap();
        literal["content"]["literal"] = json!("not the same Approved commitment");
        let mut changed = state;
        changed.payload = keelume_model::canonical::CanonicalPayload::new(
            keelume_model::canonicalize_json_value_v1(&value).unwrap(),
        )
        .unwrap();
        let refused =
            keelume_engine::work_package_spec::live::WorkPackageCurrentV2::from_owner_state(
                current.project(),
                current.generation_id(),
                cut.view.source.cut().last_sequence,
                &changed,
                artifacts,
            )
            .unwrap_err();
        assert_eq!(
            refused.detail,
            "current Approved head differs from its retained baseline"
        );
    }

    let mut draft1 = fixture.next_work_package(false);
    draft1["candidate"]["allowed_paths"]
        .as_array_mut()
        .unwrap()
        .push(json!("tests/evolution-one"));
    let commitments = fixture
        .work_package("preparation-context", &fixture.work_package_selector(false))
        .unwrap()["facts"]["approved_commitments"]
        .clone();
    let markdown_source = commitments
        .as_array()
        .unwrap()
        .iter()
        .find(|source| source["key"]["kind"] == "work_package_markdown")
        .unwrap();
    draft1["evolution"]["equivalences"] = json!([{"before_sources":[markdown_source["id"]],"after_sources":[markdown_source["id"]],
        "reason":"The complete WorkPackage Markdown bytes are unchanged on both endpoints"}]);
    let mut undeclared = draft1.clone();
    undeclared.as_object_mut().unwrap().remove("evolution");
    fixture.assert_work_package_refused("save", &undeclared);
    let authority = fixture.authority_bytes();
    let proposed = fixture.work_package("commitment-prepare", &draft1).unwrap();
    assert_eq!(
        fixture.authority_bytes(),
        authority,
        "commitment preparation is read-only"
    );
    assert_eq!(
        proposed["facts"]["evolution"]["lineage"]["baseline_approved"]["reference"],
        approved_ref
    );
    let mut joined = draft1.clone();
    joined["author_reference"] = json!("work_package-reviewer-verification_primary");
    let joined = fixture.work_package("commitment-prepare", &joined).unwrap();
    assert!(
        !joined["facts"]["evolution"]["carried"]
            .as_array()
            .unwrap()
            .iter()
            .any(
                |carry| carry["reviewer_reference"] == "work_package-reviewer-verification_primary"
            ),
        "a newly declared production participant cannot retain independent review carry"
    );
    fixture.work_package("save", &draft1).unwrap();
    let mut draft2 = fixture.next_work_package(false);
    draft2["candidate"]["allowed_paths"]
        .as_array_mut()
        .unwrap()
        .push(json!("tests/evolution-two"));
    let mut wrong_baseline = draft2.clone();
    wrong_baseline["evolution"]["baseline_approved"] = draft2["previous"].clone();
    fixture.assert_work_package_refused("save", &wrong_baseline);
    fixture.work_package("save", &draft2).unwrap();
    let freeze = fixture.next_work_package(true);
    for change in ["remove", "reason", "members"] {
        let mut changed = freeze.clone();
        match change {
            "remove" => changed["evolution"]["equivalences"] = json!([]),
            "reason" => {
                changed["evolution"]["equivalences"][0]["reason"] =
                    json!("A different unreviewed correspondence assertion")
            }
            _ => {
                changed["evolution"]["equivalences"][0]["after_sources"] =
                    json!([fixture.operation()])
            }
        }
        fixture.assert_work_package_refused("freeze", &changed);
    }
    let freeze_cut = fixture.cut();
    let before = freeze_cut.view.initialized().unwrap();
    let freeze_request =
        WorkPackageCandidateRequestV1::from_json(&Fixture::bytes(&freeze)).unwrap();
    let freeze_owner = fixture.prepare_candidate(&freeze).unwrap();
    let freeze_full =
        expand_work_package_facts_oracle(&freeze_owner.commitment_preparation_bundle().unwrap());
    let freeze_prepared = freeze_owner
        .bind_artifact(std::sync::Arc::new(
            Fixture::draft(&freeze_owner).canonical_preview().unwrap(),
        ))
        .unwrap();
    let freeze_saved = fixture.work_package("freeze", &freeze).unwrap();
    let event = fixture.event(&freeze_request.operation_key());
    let frozen1_record = work_package_event_record(event.payload());
    let cut = fixture.cut();
    let after = cut.view.initialized().unwrap();
    assert_live_work_package_state_root(&cut);
    let (continued, receipt) = freeze_prepared
        .completed(&before.planning, event.event(), event.payload())
        .unwrap();
    assert_eq!(json!(receipt), freeze_saved["receipt"]["event"]);
    assert_complete_work_package_state_eq(&continued, &after.work_package);
    let frozen_public = expand_work_package_facts_oracle(
        &after
            .work_package
            .query_facts(&after.planning, &data::work_package_id(0))
            .unwrap(),
    )["candidate"]
        .clone();
    for field in ["coverage", "evolution"] {
        assert_eq!(frozen_public[field], freeze_full[field]);
        assert!(
            !frozen1_record[field].is_null(),
            "compact record omitted required current facts"
        );
        let corrupted =
            changed_work_package_event(&event, |delta| delta["record"][field] = Value::Null);
        assert!(
            freeze_prepared
                .completed(&before.planning, corrupted.event(), corrupted.payload())
                .is_err(),
            "{field}: erased derived facts obtained completion"
        );
    }
    let artifact = std::sync::Arc::new(
        after
            .work_package
            .latest(&data::work_package_id(0))
            .unwrap()
            .artifact()
            .clone(),
    );
    let prior = before.work_package.clone();
    for corrupted in [
        changed_work_package_event(&event, |delta| {
            delta["record"]["coverage"]["root"] = json!(fixture.operation())
        }),
        changed_work_package_event(&event, |delta| {
            delta["record"]["evolution"]["lineage"]["previous_frozen"]["coordinate"]["operation_id"] =
                json!(fixture.operation())
        }),
    ] {
        assert!(
            before
                .work_package
                .apply_committed_delta(
                    &before.planning,
                    &before.planning,
                    corrupted.event(),
                    corrupted.payload(),
                    Some(artifact.clone()),
                    None
                )
                .is_err()
        );
        assert!(
            freeze_prepared
                .completed(&before.planning, corrupted.event(), corrupted.payload())
                .is_err()
        );
    }
    // Failed pure continuation is atomic across the complete state.
    assert_complete_work_package_state_eq(&before.work_package, &prior);
    assert_complete_work_package_state_eq(
        &before
            .work_package
            .apply_committed_delta(
                &before.planning,
                &before.planning,
                event.event(),
                event.payload(),
                Some(artifact),
                None,
            )
            .unwrap(),
        &after.work_package,
    );
    drop(cut);
    drop(freeze_cut);
    let frozen1 = fixture.work_package_selector(true);
    let verification = fixture.work_package_packet_oracle("verification_primary");
    let evolution = &verification["packet"]["evolution"];
    assert_eq!(
        evolution["correspondence"]["baseline_approved"],
        approved_ref
    );
    assert_eq!(
        evolution["required_fresh"],
        json!([]),
        "unchanged Verification slot needs no fabricated fresh obligation"
    );
    assert!(verification["current_result"].is_null());
    let lineage = &evolution["lineage"];
    assert_eq!(
        lineage["algorithm"],
        "keelume.work_package.evolution-lineage.v3"
    );
    assert_eq!(lineage["baseline_approved"]["reference"], approved_ref);
    assert_eq!(
        lineage["previous_frozen"]["reference"],
        legacy_packet["candidate_ref"]
    );
    assert!(lineage.get("records").is_none() && lineage.get("review_history").is_none());
    for endpoint in ["baseline_approved", "previous_frozen"] {
        let coordinate = &lineage[endpoint]["coordinate"];
        let operation = original_operation_key(&freeze["generation_id"], coordinate);
        let original = fixture.event(&operation);
        assert_eq!(coordinate["sequence"], original.event().sequence);
        assert_eq!(original.event().subjects.len(), 1);
    }
    // Drafts remain actual historical publications, not recursively copied into
    // the current lineage. The cumulative delta below still compares Approved
    // source commitments to the complete latest endpoint.
    for original in [&approval0, &draft1, &draft2] {
        assert_eq!(fixture.query(original).unwrap()["outcome"], "exact");
    }
    let delta = &evolution["commitment_delta"];
    let scope = |rows: &Value| {
        rows.as_array()
            .unwrap()
            .iter()
            .find(|row| {
                row["key"]["kind"] == "work_package_obligation"
                    && row["key"]["obligation"]["kind"] == "formal"
                    && row["key"]["obligation"]["key"]["kind"] == "review_scope"
            })
            .unwrap()
            .clone()
    };
    let before_scope = scope(&delta["before_sources"]);
    let after_scope = scope(&delta["after_sources"]);
    assert_eq!(
        before_scope["content"]["allowed_paths"],
        approval0["candidate"]["allowed_paths"]
    );
    assert_eq!(
        after_scope["content"]["allowed_paths"],
        draft2["candidate"]["allowed_paths"]
    );
    assert_ne!(
        before_scope["content"]["allowed_paths"],
        draft1["candidate"]["allowed_paths"]
    );
    assert!(
        delta["changed_before"]
            .as_array()
            .unwrap()
            .contains(&before_scope["id"])
    );
    assert!(
        delta["changed_after"]
            .as_array()
            .unwrap()
            .contains(&after_scope["id"])
    );
    let carried = evolution["potential_carried"].as_array().unwrap();
    assert!(!carried.is_empty());
    for carry in carried {
        assert_eq!(carry["mode"], "carried");
        assert_eq!(
            carry["reviewer_reference"],
            original_verification["conclusion"]["reviewer_reference"]
        );
        assert_eq!(
            carry["source_result_root"],
            original_verification["result"]["result_root"]
        );
        assert_eq!(
            carry["source_candidate_ref"],
            legacy_packet["candidate_ref"]
        );
        let coordinate = &carry["source_coordinate"];
        let source = fixture.event(&original_operation_key(
            &freeze["generation_id"],
            coordinate,
        ));
        assert_eq!(coordinate["sequence"], source.event().sequence);
        assert_eq!(
            work_package_event_record(source.payload())["result"]["result_root"],
            carry["source_result_root"]
        );
    }
    let mut author =
        fixture.review_proposal("decomposition_primary", "work_package-author-1", false);
    fixture.assert_work_package_refused("submission-prepare", &author);
    author["reviewer_reference"] = json!("work_package-reviewer-verification_primary");
    fixture.assert_work_package_refused("submission-prepare", &author);
    let packets = fixture.work_package("review-packet", &frozen1).unwrap()["facts"]["packets"]
        .as_array()
        .unwrap()
        .clone();
    for facts in packets {
        if !facts["packet"]["evolution"]["required_fresh"]
            .as_array()
            .unwrap()
            .is_empty()
        {
            fixture.record_work_package_review(
                &fixture.delta_review_proposal(facts["packet"]["slot"].as_str().unwrap(), false),
            );
        }
    }
    let ready = fixture.work_package("readiness", &frozen1).unwrap();
    assert_eq!(ready["facts"]["ready"], true);
    assert_eq!(ready["facts"]["missing_required_review_slots"], json!([]));
    let effective = ready["facts"]["evolution"]["satisfactions"]
        .as_array()
        .unwrap();
    assert!(
        effective
            .iter()
            .any(|row| row["slot"] == "verification_primary"
                && row["mode"] == "carried"
                && row["source_result_root"] == original_verification["result"]["result_root"])
    );

    // An interaction Finding blocks only its actual dependency carry. Risk
    // declaration carry and fresh unrelated PASS remain independently visible.
    let dp = fixture.work_package_packet("decomposition_primary");
    let interaction = dp["packet"]["obligations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|obligation| {
            obligation["key"]["kind"] == "behavior"
                && obligation["key"]["key"]["kind"] == "interaction"
        })
        .unwrap()
        .clone();
    let mut local_finding = fixture.delta_review_proposal("decomposition_primary", true);
    local_finding["passed_obligations"]
        .as_array_mut()
        .unwrap()
        .retain(|pass| pass["obligation_key"] != interaction["key"]);
    local_finding["findings"] = json!([{"obligation_key":interaction["key"],"obligation_root":interaction["obligation_root"],
        "severity":"major","summary":"The common observable guarantee needs reconsideration","required_risk_flags":[]}]);
    local_finding["verdict"] = json!("changes_requested");
    fixture.assert_work_package_refused("submission-prepare", &local_finding);
    let mut open = fixture.review_proposal(
        "decomposition_primary",
        "work_package-reviewer-decomposition_primary",
        true,
    );
    open["passed_obligations"]
        .as_array_mut()
        .unwrap()
        .retain(|pass| pass["obligation_key"] != interaction["key"]);
    open["findings"] = local_finding["findings"].clone();
    open["verdict"] = json!("changes_requested");
    fixture.record_work_package_review(&open);
    let questioned = fixture.work_package("readiness", &frozen1).unwrap();
    assert!(
        questioned["facts"]["evolution"]["unsatisfied_assignments"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["slot"] == "verification_primary"
                && row["obligation_key"]["kind"] == "formal"
                && row["obligation_key"]["key"]["kind"] == "review_verification")
    );
    assert!(
        questioned["facts"]["evolution"]["satisfactions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["slot"] == "verification_primary"
                && row["mode"] == "carried"
                && row["obligation_key"]["kind"] == "formal"
                && row["obligation_key"]["key"]["kind"] == "review_risk_declaration")
    );
    let mut close = fixture.review_proposal(
        "decomposition_primary",
        "work_package-reviewer-decomposition_primary",
        true,
    );
    fixture.resolve_all_work_package_findings(&mut close);
    let close_request = fixture.prepare_work_package_review(&close);
    let close_originals = crate::review::input::original_bytes(&close_request).unwrap();
    assert!(!close_originals.is_empty());
    let typed_close =
        keelume_engine::work_package_spec::live::WorkPackageReviewRequestV1::from_json(
            &Fixture::bytes(&close_request),
            &close_originals,
        )
        .unwrap();
    let close_cut = fixture.cut();
    let before = close_cut.view.initialized().unwrap();
    assert_live_work_package_state_root(&close_cut);
    let closed_bundle = assert_work_package_packet_bundle(
        &close_cut,
        before
            .work_package
            .latest(&data::work_package_id(0))
            .unwrap()
            .reference(),
        Some(&original_frozen),
    );
    let close_prefix_findings = closed_bundle["packets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|facts| facts["packet"]["slot"] == close_request["slot"])
        .unwrap()["predecessor_findings"]
        .clone();
    let close_prepared = before
        .work_package
        .prepare_review(
            &before.planning,
            &typed_close,
            crate::mutation::current_work_package_observation(
                &close_cut.view,
                close_cut.authority.binding(),
                None,
            )
            .unwrap(),
        )
        .unwrap();
    let close_saved = fixture
        .work_package("review-correct", &close_request)
        .unwrap();
    let event = fixture.event(&typed_close.operation_key());
    let closed_record = work_package_event_record(event.payload());
    let supports = closed_record["conclusion"]["supporting_originals"]
        .as_array()
        .unwrap();
    assert_eq!(supports.len(), close_originals.len());
    for (support, bytes) in supports.iter().zip(&close_originals) {
        assert_eq!(support["byte_length"], bytes.len());
        assert_eq!(
            support["content_digest"],
            json!(support::digest_bytes(bytes))
        );
        assert!(support.get("content_hex").is_none() && support.get("raw_bytes").is_none());
    }
    assert_eq!(
        closed_record["conclusion"]["summary"],
        close_request["summary"]
    );
    assert!(closed_record.get("packet").is_none());
    let (continued, receipt) = close_prepared
        .completed(&before.planning, event.event(), event.payload())
        .unwrap();
    assert_eq!(json!(receipt), close_saved["receipt"]["event"]);
    assert_complete_work_package_state_eq(
        &continued,
        &fixture.cut().view.initialized().unwrap().work_package,
    );
    let prior = before.work_package.clone();
    let changed_packet = changed_work_package_event(&event, |delta| {
        let packet_root = fixture.operation();
        delta["record"]["conclusion"]["packet_root"] = json!(packet_root);
        // Rebind the actual prefix too: only the immutable Correct packet
        // chain is broken, not its independently checked predecessor batch.
        delta["record"]["conclusion"]["predecessor_batch_root"] = json!(support::digest_bytes(
            &keelume_model::canonicalize_json_value_v1(&json!({
                "algorithm":"keelume.work_package.review-predecessors.v1",
                "generation_id":close_request["generation_id"],
                "candidate_ref":close_request["candidate_ref"],
                "packet_root":packet_root, "slot":close_request["slot"],
                "findings":close_prefix_findings,
            }))
            .unwrap()
        ));
    });
    assert_eq!(
        close_prepared
            .completed(
                &before.planning,
                changed_packet.event(),
                changed_packet.payload()
            )
            .unwrap_err()
            .code,
        WorkPackageSpecErrorCodeV1::ReviewChainBroken
    );
    assert_eq!(
        before
            .work_package
            .apply_committed_delta(
                &before.planning,
                &before.planning,
                changed_packet.event(),
                changed_packet.payload(),
                None,
                None,
            )
            .unwrap_err()
            .code,
        WorkPackageSpecErrorCodeV1::ReviewChainBroken
    );
    for corrupted in [
        changed_work_package_event(&event, |delta| {
            delta["record"]["conclusion"]["packet_root"] = json!(fixture.operation())
        }),
        changed_work_package_event(&event, |delta| {
            delta["record"]["conclusion"]["previous_result_root"] = json!(fixture.operation())
        }),
        changed_work_package_event(&event, |delta| {
            delta["record"]["result"]["result_root"] = json!(fixture.operation())
        }),
        changed_work_package_event(&event, |delta| {
            delta["record"]["conclusion"]
                .as_object_mut()
                .unwrap()
                .remove("supporting_originals");
        }),
    ] {
        assert!(
            close_prepared
                .completed(&before.planning, corrupted.event(), corrupted.payload())
                .is_err()
        );
        assert!(
            before
                .work_package
                .apply_committed_delta(
                    &before.planning,
                    &before.planning,
                    corrupted.event(),
                    corrupted.payload(),
                    None,
                    None
                )
                .is_err()
        );
    }
    // Failed review continuation preserves complete current state and originals.
    assert_complete_work_package_state_eq(&before.work_package, &prior);
    assert_complete_work_package_state_eq(
        &before
            .work_package
            .apply_committed_delta(
                &before.planning,
                &before.planning,
                event.event(),
                event.payload(),
                None,
                None,
            )
            .unwrap(),
        &continued,
    );
    assert_eq!(
        fixture.query(&close_request).unwrap()["receipt"],
        close_saved["receipt"]
    );
    drop(close_cut);
    assert_eq!(
        fixture.work_package("readiness", &frozen1).unwrap()["facts"]["ready"],
        true
    );

    // The source reviewer of a whole carried slot is no longer occupying it
    // after an actual fresh full replacement; actual current-candidate review
    // participation still prevents cross-slot reuse.
    fixture.record_work_package_review(&fixture.review_proposal(
        "verification_primary",
        "fresh-verification-reviewer",
        false,
    ));
    fixture.record_work_package_review(&fixture.review_proposal(
        "decomposition_primary",
        "work_package-reviewer-verification_primary",
        true,
    ));
    let reused =
        fixture.review_proposal("adversarial_primary", "fresh-verification-reviewer", true);
    fixture.assert_work_package_refused("submission-prepare", &reused);
    let approval1 = fixture.work_package_approval(
        "human-work_package-owner",
        fixture.human_work_package_decision("human-work_package-owner", "direct", Value::Null),
    );
    for wrong in ["empty", "equivalent", "stale_delta", "duplicate"] {
        let mut rejected = approval1.clone();
        match wrong {
            "empty" => {
                rejected["approval"]["evolution_basis"]["commitment_dispositions"] = json!([])
            }
            "equivalent" => {
                rejected["approval"]["evolution_basis"]["commitment_dispositions"][0]["relation"] =
                    json!("equivalent")
            }
            "stale_delta" => {
                rejected["approval"]["evolution_basis"]["commitment_delta_root"] =
                    json!(fixture.operation())
            }
            _ => {
                let duplicate =
                    rejected["approval"]["evolution_basis"]["commitment_dispositions"][0].clone();
                rejected["approval"]["evolution_basis"]["commitment_dispositions"]
                    .as_array_mut()
                    .unwrap()
                    .push(duplicate);
            }
        }
        fixture.assert_work_package_refused("approve", &rejected);
    }
    let mut delegated = approval1.clone();
    delegated["actor_reference"] = json!("technical-delegate");
    delegated["confirmation"]["actor_reference"] = json!("technical-delegate");
    delegated["approval"]["decision"] = json!({"authority":"delegated","transport":"direct",
        "decision_id":fixture.operation(),"decision_maker_reference":"technical-delegate","subject_root":null,
        "statement":"Technical WorkPackage approval only","source_reference":"fixture://technical-decision","original_text":"Approve under the retained technical grant",
        "grant":{"kind":"inline","grant":{"grant_id":fixture.operation(),"issuer_reference":"human-work_package-owner",
            "delegate_reference":"technical-delegate","project_id":"PROJECT","plan_ref":approval1["plan_ref"],
            "work_package_id":approval1["candidate"]["work_package_id"],"allowed_operations":["work_package_approve"],"maximum_revision":null,
            "not_before_unix_ms":null,"expires_at_unix_ms":null,"permitted_couriers":null,
            "statement":"Technical approvals within unchanged commitments","source_reference":"fixture://technical-grant",
            "original_text":"This grant permits technical WorkPackage approvals, not reducing or changing approved commitments"}}});
    let mut delegated_input = frozen1.clone();
    delegated_input["request"] = delegated;
    fixture.assert_work_package_refused("approval-prepare", &delegated_input);
    let receipt1 = fixture.work_package("approve", &approval1).unwrap()["receipt"].clone();
    assert_eq!(fixture.query(&approval1).unwrap()["receipt"], receipt1);
    assert_eq!(
        fixture.work_package("approve", &approval1).unwrap()["receipt"],
        receipt1
    );

    // A second actual generation changes a full member input, not the common
    // guarantee. Equality permits a judgment but cannot make that judgment.
    let mut next = fixture.next_work_package(false);
    next["candidate"]["verifications"][0]["procedure"] =
        json!("Inspect the same result using an additional exact original comparison");
    fixture.work_package("save", &next).unwrap();
    fixture
        .work_package("freeze", &fixture.next_work_package(true))
        .unwrap();
    {
        let second_cut = fixture.cut();
        let current = &second_cut.view.initialized().unwrap().work_package;
        // frozen_public was captured when F1 was Frozen, before approval1.
        // Neither the Approved head nor latest_approved is the previous source.
        assert_work_package_packet_bundle(
            &second_cut,
            current
                .latest(&data::work_package_id(0))
                .unwrap()
                .reference(),
            Some(&frozen_public),
        );
    }
    let second = fixture.work_package_packet_oracle("decomposition_primary");
    let impacts = second["packet"]["evolution"]["interactions"]
        .as_array()
        .unwrap();
    assert!(!impacts.is_empty());
    assert!(
        impacts
            .iter()
            .all(|impact| impact["guarantee_equal"] == true
                && impact["before"]["guarantee"] == impact["after"]["guarantee"]
                && impact["before"]["full_basis"] != impact["after"]["full_basis"])
    );
    assert!(
        second["packet"]["evolution"]["lineage"]
            .get("review_history")
            .is_none(),
        "bounded lineage never embeds retired review history or recursive packets"
    );
    let conditional = second["packet"]["evolution"]["potential_carried"]
        .as_array()
        .unwrap()
        .iter()
        .find(|carry| {
            !carry["required_interaction_judgments"]
                .as_array()
                .unwrap()
                .is_empty()
        })
        .unwrap()
        .clone();
    fixture
        .record_work_package_review(&fixture.delta_review_proposal("decomposition_primary", false));
    let common =
        fixture.review_proposal("verification_primary", "fresh-verification-reviewer", false);
    let mut common = common;
    for disposition in common["review_strategy"]["interaction_dispositions"]
        .as_array_mut()
        .unwrap()
    {
        disposition["judgment"] = json!("common");
    }
    fixture.record_work_package_review(&common);
    for slot in ["adversarial_primary", "adversarial_secondary"] {
        fixture.record_work_package_review(&fixture.review_proposal(
            slot,
            &format!("work_package-reviewer-{slot}"),
            false,
        ));
    }
    let shared = fixture
        .work_package("readiness", &fixture.work_package_selector(true))
        .unwrap();
    assert_eq!(
        shared["facts"]["open_findings"],
        json!([]),
        "common/unknown does not fabricate a Finding"
    );
    assert_eq!(shared["facts"]["ready"], false);
    let changed_packet = fixture.work_package_packet("decomposition_primary");
    assert_eq!(
        changed_packet["packet"]["packet_root"],
        second["packet"]["packet_root"]
    );
    assert_eq!(
        changed_packet["evolution"], shared["facts"]["evolution"],
        "packet facts consume the same current owner conclusion without changing immutable packet identity"
    );
    assert!(
        shared["facts"]["evolution"]["unsatisfied_assignments"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["slot"] == "decomposition_primary"
                && row["obligation_key"] == conditional["obligation_key"])
    );
    let mut replacement =
        fixture.review_proposal("decomposition_primary", "replacement-reviewer", true);
    replacement["passed_obligations"]
        .as_array_mut()
        .unwrap()
        .retain(|pass| pass["obligation_key"] != conditional["obligation_key"]);
    replacement["findings"] = json!([{"obligation_key":conditional["obligation_key"],"obligation_root":conditional["obligation_root"],
        "severity":"major","summary":"Fresh reviewer questions an obligation previously eligible for carry","required_risk_flags":[]}]);
    replacement["verdict"] = json!("changes_requested");
    fixture.record_work_package_review(&replacement);
    let negative = fixture
        .work_package("readiness", &fixture.work_package_selector(true))
        .unwrap();
    assert_eq!(
        negative["facts"]["open_findings"].as_array().unwrap().len(),
        1
    );
    assert!(
        !negative["facts"]["evolution"]["satisfactions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["slot"] == "decomposition_primary"
                && row["obligation_key"] == conditional["obligation_key"])
    );
    assert!(
        negative["facts"]["evolution"]["satisfactions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["slot"] == "decomposition_primary" && row["mode"] == "fresh"),
        "an unrelated PASS in the CR slot remains fresh"
    );
    let mut erase =
        fixture.review_proposal("decomposition_primary", "second-replacement-reviewer", true);
    erase["predecessor_dispositions"] = json!([]);
    erase["verdict"] = json!("pass");
    fixture.assert_work_package_refused("submission-prepare", &erase);
    let mut resolved =
        fixture.review_proposal("decomposition_primary", "second-replacement-reviewer", true);
    fixture.resolve_all_work_package_findings(&mut resolved);
    let (resolved_request, _) = fixture.record_work_package_review(&resolved);
    assert_eq!(
        fixture
            .work_package("readiness", &fixture.work_package_selector(true))
            .unwrap()["facts"]["ready"],
        true
    );
    let approval2 = fixture.work_package_approval(
        "human-work_package-owner",
        fixture.human_work_package_decision("human-work_package-owner", "direct", Value::Null),
    );
    crate::runtime::fail_next_at("runtime_before_bundle_staging");
    let interrupted = fixture.work_package("approve", &approval2).unwrap_err();
    let interrupted = json!(interrupted);
    assert_eq!(interrupted["committed"]["publication"], "recovery_required");
    assert_eq!(
        fixture.query(&approval2).unwrap()["receipt"],
        interrupted["committed"]["receipt"]
    );
    assert_eq!(
        fixture.work_package("approve", &approval2).unwrap()["receipt"],
        interrupted["committed"]["receipt"]
    );
    assert_eq!(
        fixture.query(&resolved_request).unwrap()["outcome"],
        "exact"
    );
    assert_eq!(fixture.query(&approval0).unwrap()["outcome"], "exact");
    assert_eq!(fixture.query(&approval1).unwrap()["outcome"], "exact");
    let before_queries = fixture.authority_bytes();
    let history = fixture.history("work_package", 100, Value::Null).unwrap();
    let items = history["items"].as_array().unwrap();
    for request in [&freeze, &close_request] {
        let historical = items
            .iter()
            .find(|row| row["event"]["operation_id"] == request["operation_id"])
            .unwrap();
        assert_eq!(
            historical["conclusion"]["operation_id"],
            request["operation_id"]
        );
        assert!(historical["event"].get("payload").is_none());
        if request["route"] == "work_package_review_correct" {
            assert_eq!(
                historical["judgment"]["summary"],
                closed_record["conclusion"]["summary"]
            );
        } else {
            assert_eq!(
                historical["judgment"]["candidate_ref"],
                frozen1_record["metadata"]["candidate_ref"]
            );
        }
        assert_eq!(fixture.query(request).unwrap()["outcome"], "exact");
    }
    assert_eq!(
        fixture.authority_bytes(),
        before_queries,
        "history and Exact queries have no authority or runtime side effects"
    );
    for (action, request, saved) in [
        ("freeze", &freeze, &freeze_saved),
        ("review-correct", &close_request, &close_saved),
    ] {
        use std::os::unix::fs::MetadataExt;
        let metadata_snapshot =
            |files: &std::collections::BTreeMap<std::path::PathBuf, Vec<u8>>| {
                files
                    .keys()
                    .map(|path| {
                        let metadata =
                            std::fs::symlink_metadata(fixture.root.path().join(path)).unwrap();
                        (path.clone(), (metadata.mode(), metadata.nlink()))
                    })
                    .collect::<std::collections::BTreeMap<_, _>>()
            };
        let before = fixture.authority_bytes();
        let before_metadata = metadata_snapshot(&before);
        let exact = fixture.work_package(action, request).unwrap();
        assert_eq!(exact["commit"], "committed");
        assert_eq!(
            exact["receipt"], saved["receipt"],
            "{action}: Exact retains the original completed domain receipt"
        );
        assert_eq!(exact["publication"], json!({"status":"historical"}));
        let after = fixture.authority_bytes();
        assert_eq!(metadata_snapshot(&after), before_metadata);
        assert_eq!(
            after, before,
            "{action}: historical Exact cannot rewrite canonical/cache/runtime or repair publication state"
        );
    }
    for original in [
        &approval0,
        &draft1,
        &draft2,
        &approval1,
        &replacement,
        &approval2,
    ] {
        assert!(
            items
                .iter()
                .any(|row| row["event"]["operation_id"] == original["operation_id"])
        );
    }

    // A real newly selected Plan moves this WorkPackage outside the frontier without
    // changing its required commitments. The exception is exact maintenance,
    // never proof that an unknown change is harmless or permission to Start.
    fixture.select_empty_frontier();
    let maintenance = fixture.next_work_package(false);
    assert_eq!(maintenance["plan_ref"]["revision"], 6);
    let before = fixture.authority_bytes();
    let preview = fixture
        .work_package("commitment-prepare", &maintenance)
        .unwrap();
    assert_eq!(fixture.authority_bytes(), before);
    let maintenance_cut = fixture.cut();
    let selected = maintenance_cut
        .view
        .initialized()
        .unwrap()
        .planning
        .selected_approved()
        .unwrap();
    assert!(
        selected
            .approval()
            .candidate()
            .unwrap()
            .selected_frontier
            .is_empty()
    );
    assert_eq!(
        preview["facts"]["evolution"]["lineage"]["target_selection"]["coordinate"],
        json!(selected.selection().coordinate())
    );
    for changed in ["scope", "risk", "markdown", "binding"] {
        let mut wrong = maintenance.clone();
        match changed {
            "scope" => wrong["candidate"]["allowed_paths"]
                .as_array_mut()
                .unwrap()
                .push(json!("new-public-surface")),
            "risk" => {
                wrong["risk"]["rationale"] =
                    json!("A different risk claim has not been proven equal")
            }
            "markdown" => wrong["markdown_body"] = json!("A changed complete commitment original"),
            _ => wrong["milestone_bindings"] = json!([]),
        }
        fixture.assert_work_package_refused("commitment-prepare", &wrong);
    }
    fixture.work_package("save", &maintenance).unwrap();
    {
        // One existing public P@3 -> P@6 successor supplies simultaneous old
        // reviewed/Approved and new head/evolution endpoints. Verify all rows
        // against their own original Plan, including an otherwise valid but
        // wrong-version descriptor in the cumulative before endpoint.
        let cut = fixture.cut();
        assert_typed_work_package_roundtrip(&cut.view.initialized().unwrap().work_package, &cut);
        assert_task4_original_plan_sources(&cut);
        let state = cut
            .view
            .initialized()
            .unwrap()
            .work_package
            .owner_state()
            .unwrap();
        let value = state.payload.as_value();
        assert!(value["plan_facts"].as_array().unwrap().len() >= 2);
        let track = &value["work_packages"][0];
        assert!(track["reviewed"].is_object());
        assert!(track["latest_approval"].is_object());
        let before = &track["head"]["evolution"]["commitment_delta"]["before_sources"]["rows"]["plan_sources"];
        let after = &track["head"]["sources"]["plan_sources"];
        assert_ne!(before["facts_ref"], after["facts_ref"]);
        assert_eq!(before["work_package_id"], after["work_package_id"]);
        let mut wrong = value.clone();
        wrong["work_packages"][0]["head"]["evolution"]["commitment_delta"]["before_sources"]["rows"]
            ["plan_sources"] = after.clone();
        let refused = restore_task3_test_value(&cut, wrong, false).unwrap_err();
        assert_eq!(
            refused.code,
            WorkPackageSpecErrorCodeV1::RevisionLineageMismatch
        );
        assert_eq!(
            refused.detail,
            "Plan source descriptor crosses its behavior endpoint"
        );
    }
    fixture
        .work_package("freeze", &fixture.next_work_package(true))
        .unwrap();
    let maintenance_packets = fixture
        .work_package("review-packet", &fixture.work_package_selector(true))
        .unwrap()["facts"]["packets"]
        .as_array()
        .unwrap()
        .clone();
    for facts in maintenance_packets {
        if !facts["packet"]["evolution"]["required_fresh"]
            .as_array()
            .unwrap()
            .is_empty()
        {
            let slot = facts["packet"]["slot"].as_str().unwrap();
            fixture.record_work_package_review(&fixture.review_proposal(
                slot,
                &format!("maintenance-reviewer-{slot}"),
                false,
            ));
        }
    }
    assert_eq!(
        fixture
            .work_package("readiness", &fixture.work_package_selector(true))
            .unwrap()["facts"]["ready"],
        true
    );
    let maintenance_approval = fixture.work_package_approval(
        "human-work_package-owner",
        fixture.human_work_package_decision("human-work_package-owner", "direct", Value::Null),
    );
    let maintenance_saved = fixture
        .work_package("approve", &maintenance_approval)
        .unwrap();
    let maintenance_cut = fixture.cut();
    assert_task4_original_plan_sources(&maintenance_cut);
    let maintenance_owners = maintenance_cut.view.initialized().unwrap();
    let maintenance_qualified = maintenance_owners
        .work_package
        .qualified_approval(&maintenance_owners.planning, &data::work_package_id(0))
        .unwrap()
        .expect("an Approved maintenance WorkPackage remains qualified outside the frontier");
    assert_eq!(
        json!(maintenance_qualified.approved_ref()),
        maintenance_saved["receipt"]["candidate_ref"]
    );
    assert_eq!(
        maintenance_qualified.kind(),
        WorkPackageQualificationKindV1::DirectApproved
    );
    assert!(!maintenance_qualified.in_selected_frontier());
    assert_eq!(
        fixture.query(&maintenance_approval).unwrap()["outcome"],
        "exact"
    );
    let facts = fixture
        .work_package("readiness", &fixture.work_package_selector(true))
        .unwrap();
    assert_eq!(facts["facts"]["execution_ready"], false);
    assert_eq!(facts["facts"]["write_authorized"], false);
}

#[test]
fn scope_only_successor_checks_complete_originals_and_chained_approved_lineage() {
    let fixture = Fixture::new();
    use crate::finding::api::{FindingActionV1, FindingRequestV1};
    let finding_id = keelume_model::FindingId::new("F-APPROVED-ANCESTRY").unwrap();
    let invoke_finding = |action, request: &Value| {
        let request = FindingRequestV1::from_json_v1(action, &Fixture::bytes(request))?;
        crate::finding::api::execute(fixture.roots(), request)
            .map(|output| output.as_json().clone())
    };
    let link_finding = || {
        let cut = fixture.cut();
        let owners = cut.view.initialized().unwrap();
        let qualified = owners
            .work_package
            .qualified_approval(&owners.planning, &data::work_package_id(0))
            .unwrap()
            .unwrap();
        let request = json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
            "project_id":"PROJECT","generation_id":cut.store.generation_id(),
            "operation_id":fixture.operation(),"operation_epoch":owners.bootstrap.operation_epoch(),
            "actor_reference":"human-work_package-observer","work_package_id":data::work_package_id(0),
            "finding_id":finding_id,"expected_planning_root":owners.planning.root(),
            "expected_work_package_root":owners.work_package.root(),"expected_attempt_root":owners.attempt.root(),
            "expected_finding_root":owners.finding.root(),
            "expected_record_root":owners.finding.version_root(&finding_id).unwrap(),
            "work_package_qualification_root":qualified.qualification_root(),
            "action":{"kind":"link_work_package","work_package_spec_ref":qualified.approved_ref()},
            "note":"Link the actual current Approved successor.","confirmation":null
        });
        drop(cut);
        let linked = invoke_finding(FindingActionV1::LinkCorrective, &request).unwrap();
        assert_eq!(linked["receipt"]["route"], "finding_link_corrective");
        assert_eq!(
            fixture.query(&request).unwrap()["receipt"],
            linked["receipt"]
        );
    };
    let approve = || {
        fixture.pass_work_package_reviews();
        let request = fixture.work_package_approval(
            "human-work_package-owner",
            fixture.human_work_package_decision("human-work_package-owner", "direct", Value::Null),
        );
        fixture.work_package("approve", &request).unwrap();
    };
    let preparation = fixture
        .work_package("preparation-context", &fixture.work_package_selector(false))
        .unwrap();
    let milestone = preparation["facts"]["formal_context"]["eligible_milestone_definitions"]
        .as_array()
        .unwrap()
        .first()
        .expect("real eligible milestone definition");
    let milestone_id = milestone["id"].clone();
    let mut initial = fixture.next_work_package(false);
    assert!(
        !initial["milestone_bindings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|binding| binding["definition_id"] == milestone_id)
    );
    let mut unknown = initial.clone();
    unknown["operation_id"] = json!(fixture.operation());
    unknown["milestone_bindings"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "definition_id":fixture.operation(),"verification_ids":["V-1"],
        }));
    assert_eq!(
        fixture.work_package("save", &unknown).unwrap_err().code(),
        "milestone_binding_mismatch"
    );
    initial["milestone_bindings"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "definition_id":milestone_id,"verification_ids":["V-1"],
        }));
    fixture.work_package("save", &initial).unwrap();
    fixture
        .work_package("freeze", &fixture.next_work_package(true))
        .unwrap();
    approve();
    let (old_qualification, old_cut, original_markdown) = {
        let cut = fixture.cut();
        let owners = cut.view.initialized().unwrap();
        let qualified = owners
            .work_package
            .qualified_approval(&owners.planning, &data::work_package_id(0))
            .unwrap()
            .unwrap();
        (
            qualified,
            cut.view.source.cut().last_sequence,
            owners
                .work_package
                .latest(&data::work_package_id(0))
                .unwrap()
                .artifact()
                .markdown_body
                .clone(),
        )
    };
    {
        let cut = fixture.cut();
        let owners = cut.view.initialized().unwrap();
        let request = json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
            "project_id":"PROJECT","generation_id":cut.store.generation_id(),
            "operation_id":fixture.operation(),"operation_epoch":owners.bootstrap.operation_epoch(),
            "actor_reference":"human-work_package-observer","work_package_id":data::work_package_id(0),
            "finding_id":finding_id,"expected_planning_root":owners.planning.root(),
            "expected_work_package_root":owners.work_package.root(),"expected_attempt_root":owners.attempt.root(),
            "expected_finding_root":owners.finding.root(),
            "work_package_qualification_root":old_qualification.qualification_root(),
            "origin":null,"origin_role":"human","category":"current_ac_blocker",
            "acceptance_ids":["AC-1"],"source_reference":"fixture://approved-ancestry",
            "source_excerpt":"Retain the same AC through genuine Approved corrections.",
            "source_digest":null,"summary":"Verify the original and prior linked Approved ancestry."
        });
        drop(cut);
        invoke_finding(FindingActionV1::Record, &request).unwrap();
    }
    let mut middle = fixture.next_work_package(false);
    middle["candidate"]["allowed_paths"]
        .as_array_mut()
        .unwrap()
        .push(json!("tests"));
    middle["markdown_body"] =
        json!("A genuinely approved different commitment, not a scope-only endpoint");
    fixture.work_package("save", &middle).unwrap();
    fixture
        .work_package("freeze", &fixture.next_work_package(true))
        .unwrap();
    approve();
    let (middle_qualification, middle_cut) = {
        let mut cut = fixture.cut();
        let owners = cut.view.initialized().unwrap().clone();
        let qualified = owners
            .work_package
            .qualified_approval(&owners.planning, &data::work_package_id(0))
            .unwrap()
            .unwrap();
        let before = cut
            .view
            .acquire_historical_work_package_approval_original(
                &cut.store,
                old_qualification.start_provenance(),
                old_qualification.approval_coordinate(),
                old_cut,
            )
            .unwrap();
        let target = cut
            .view
            .acquire_qualified_work_package_approval_original(&cut.store, &qualified)
            .unwrap();
        assert!(
            owners
                .work_package
                .scope_only_successor_read_set(&owners.planning, &qualified, &before, &target)
                .is_err(),
            "normal approval does not waive the exact Markdown commitment"
        );
        assert!(
            owners
                .work_package
                .approved_successor(&owners.planning, &qualified, &before, &target)
                .is_err(),
            "mixed scope and Markdown changes are not C"
        );
        let ancestry = owners
            .work_package
            .approved_ancestry_originals(&before, &target)
            .unwrap()
            .expect("A0 is the actual A1 baseline");
        assert!(ancestry.matches_originals(&before, &target));
        assert!(!ancestry.matches_originals(&target, &before));
        assert!(!ancestry.matches_originals(&before, &before));
        assert!(ancestry.matches_qualified_target(&qualified, &target));
        assert!(!ancestry.matches_qualified_target(&old_qualification, &target));
        assert!(!ancestry.matches_qualified_target(&qualified, &before));
        assert!(
            owners
                .work_package
                .approved_ancestry_originals(&target, &before)
                .unwrap()
                .is_none()
        );
        let same = owners
            .work_package
            .approved_ancestry_originals(&target, &target)
            .unwrap()
            .expect("exact self is ancestry, not D admission");
        assert!(same.matches_originals(&target, &target));
        assert!(same.matches_qualified_target(&qualified, &target));
        cut.ensure_current().unwrap();
        (qualified, cut.view.source.cut().last_sequence)
    };
    link_finding();
    let mut final_draft = fixture.next_work_package(false);
    final_draft["markdown_body"] = json!(original_markdown);
    final_draft["candidate"]["allowed_paths"]
        .as_array_mut()
        .unwrap()
        .push(json!("examples"));
    fixture.work_package("save", &final_draft).unwrap();
    fixture
        .work_package("freeze", &fixture.next_work_package(true))
        .unwrap();
    approve();
    // Relinking A1 to A2 traverses both Finding callers of the shared walk:
    // the original A0 and the prior corrective link A1.
    link_finding();
    let mut cut = fixture.cut();
    let owners = cut.view.initialized().unwrap().clone();
    let qualified = owners
        .work_package
        .qualified_approval(&owners.planning, &data::work_package_id(0))
        .unwrap()
        .unwrap();
    let before = cut
        .view
        .acquire_historical_work_package_approval_original(
            &cut.store,
            old_qualification.start_provenance(),
            old_qualification.approval_coordinate(),
            old_cut,
        )
        .unwrap();
    let target = cut
        .view
        .acquire_qualified_work_package_approval_original(&cut.store, &qualified)
        .unwrap();
    let middle = cut
        .view
        .acquire_historical_work_package_approval_original(
            &cut.store,
            middle_qualification.start_provenance(),
            middle_qualification.approval_coordinate(),
            middle_cut,
        )
        .unwrap();
    let ancestry = owners
        .work_package
        .approved_ancestry_originals(&before, &target)
        .unwrap()
        .expect("A0 reaches A2 through the actual A1");
    assert!(ancestry.matches_originals(&before, &target));
    assert!(!ancestry.matches_originals(&middle, &target));
    assert!(!ancestry.matches_originals(&before, &middle));
    assert!(ancestry.matches_qualified_target(&qualified, &target));
    assert!(!ancestry.matches_qualified_target(&middle_qualification, &target));
    assert!(
        owners
            .work_package
            .approved_ancestry_originals(&middle, &target)
            .unwrap()
            .unwrap()
            .matches_originals(&middle, &target)
    );
    assert!(
        owners
            .work_package
            .approved_ancestry_originals(&target, &before)
            .unwrap()
            .is_none()
    );
    for original in [&before, &target] {
        assert!(
            original
                .record()
                .milestone_bindings()
                .iter()
                .any(|binding| json!(binding.definition_id) == milestone_id),
            "both retained endpoints keep the genuinely admitted milestone binding"
        );
    }
    let begin = || {
        owners
            .work_package
            .scope_only_successor_read_set(&owners.planning, &qualified, &before, &target)
            .unwrap()
    };
    assert!(
        begin().finish().is_err(),
        "endpoint equality alone is not genuine lineage"
    );
    assert!(
        owners
            .work_package
            .scope_only_successor_read_set(&owners.planning, &old_qualification, &before, &target)
            .is_err(),
        "the old binding's qualification is not current authority"
    );
    assert!(
        owners
            .work_package
            .scope_only_successor_read_set(&owners.planning, &qualified, &target, &target)
            .is_err(),
        "the same approval is not a successor"
    );
    let original_event = fixture.event(
        &old_qualification
            .approval_coordinate()
            .operation_key(cut.store.generation_id()),
    );
    assert!(
        owners
            .work_package
            .advance_scope_only_successor(begin(), original_event.event(), original_event.payload())
            .is_err(),
        "a caller cannot skip the actual intermediate Approved original"
    );
    let mut read = begin();
    let mut count = 0;
    while let Some(coordinate) = read.next_coordinate() {
        let event = fixture.event(&coordinate.operation_key(cut.store.generation_id()));
        read = owners
            .work_package
            .advance_scope_only_successor(read, event.event(), event.payload())
            .unwrap();
        count += 1;
    }
    let proof = read.finish().unwrap();
    assert_eq!(
        count, 2,
        "both normal Approved successor edges were checked"
    );
    assert_eq!(proof.before_ref(), old_qualification.approved_ref());
    assert_eq!(proof.target_ref(), qualified.approved_ref());
    assert_eq!(proof.qualification_root(), qualified.qualification_root());
    assert_eq!(proof.work_package_root(), owners.work_package.root());
    proof.root().unwrap();
    let originals = owners
        .work_package
        .capture_scope_only_successor_originals(
            &owners.planning,
            &qualified,
            &before,
            &target,
            &proof,
            cut.view.source.cut().last_sequence,
        )
        .unwrap();
    assert!(originals.matches_originals(&before, &target, &qualified, &proof));
    let payload = originals.to_payload().clone();
    let successor = owners
        .work_package
        .approved_successor(&owners.planning, &qualified, &before, &target)
        .unwrap();
    assert_eq!(
        json!(&successor)["basis"],
        json!({"kind":"mechanical_scope_only"})
    );
    assert_eq!(successor.before_ref(), proof.before_ref());
    assert_eq!(successor.target_ref(), proof.target_ref());
    assert_ne!(successor.root().unwrap(), proof.root().unwrap());
    assert!(successor.matches_originals(&before, &target, &qualified));
    let captured = owners
        .work_package
        .capture_approved_successor_originals(
            &owners.planning,
            &qualified,
            &before,
            &target,
            &successor,
            cut.view.source.cut().last_sequence,
        )
        .unwrap();
    assert!(captured.matches_originals(&before, &target, &qualified, &successor));
    let captured_payload = captured.to_payload().clone();
    assert_eq!(captured_payload.as_value()["schema_version"], 1);
    assert_eq!(
        captured_payload.as_value()["domain"],
        "keelume.work_package.approved-successor-originals.v1"
    );
    assert!(
        owners
            .work_package
            .scope_only_successor_originals_read_set(&captured_payload)
            .is_err()
    );
    assert!(
        owners
            .work_package
            .approved_successor_originals_read_set(&payload)
            .is_err()
    );
    cut.ensure_current().unwrap();
    drop(cut);

    // A later real WorkPackage event changes qualification roots. Pending Save can
    // still verify its historical originals, but cannot recapture current
    // authority with the earlier qualification.
    fixture
        .work_package("save", &fixture.next_work_package(false))
        .unwrap();
    let mut later = fixture.cut();
    let later_owners = later.view.initialized().unwrap().clone();
    let read = later_owners
        .work_package
        .approved_successor_originals_read_set(&captured_payload)
        .unwrap();
    let restored_before = later
        .view
        .acquire_historical_work_package_approval_original(
            &later.store,
            read.before_provenance(),
            read.before_coordinate(),
            read.source_cut(),
        )
        .unwrap();
    let restored_target = later
        .view
        .acquire_historical_work_package_approval_original(
            &later.store,
            read.target_provenance(),
            read.target_coordinate(),
            read.source_cut(),
        )
        .unwrap();
    let restored_new = later_owners
        .work_package
        .restore_approved_successor_originals(read, &restored_before, &restored_target)
        .unwrap();
    assert_eq!(restored_new.to_payload(), &captured_payload);
    assert_eq!(restored_new.successor_root(), captured.successor_root());
    let historical_ancestry = later_owners
        .work_package
        .approved_ancestry_originals(&restored_before, &restored_target)
        .unwrap()
        .unwrap();
    assert!(historical_ancestry.matches_originals(&restored_before, &restored_target));
    assert!(
        !historical_ancestry.matches_qualified_target(&qualified, &restored_target),
        "historical originals do not refresh the captured WorkPackage root"
    );
    assert!(
        later_owners
            .work_package
            .capture_approved_successor_originals(
                &later_owners.planning,
                &qualified,
                &before,
                &target,
                &successor,
                later.view.source.cut().last_sequence,
            )
            .is_err()
    );
    for field in [
        "schema_version",
        "basis",
        "lineage",
        "receipt",
        "candidate_root",
    ] {
        let mut wrong = captured_payload.as_value().clone();
        match field {
            "schema_version" => wrong["schema_version"] = json!(2),
            "basis" => wrong["successor"]["basis"] = json!({"kind":"unknown"}),
            "lineage" => {
                wrong["successor"]["approved_lineage"]
                    .as_array_mut()
                    .unwrap()
                    .remove(0);
            }
            "receipt" => wrong["target"]["receipt"]["event_digest"] = json!(fixture.operation()),
            _ => wrong["successor"]["target_candidate_root"] = json!(fixture.operation()),
        }
        let wrong = keelume_model::canonical::CanonicalPayload::from_value(wrong).unwrap();
        let result = later_owners
            .work_package
            .approved_successor_originals_read_set(&wrong)
            .and_then(|read| {
                later_owners
                    .work_package
                    .restore_approved_successor_originals(read, &restored_before, &restored_target)
            });
        assert!(result.is_err(), "changed captured original: {field}");
    }
    assert_ne!(
        later_owners.work_package.root(),
        originals.work_package_root()
    );
    let read = later_owners
        .work_package
        .scope_only_successor_originals_read_set(&payload)
        .unwrap();
    assert_eq!(read.before_coordinate(), before.record().coordinate());
    assert_eq!(read.target_coordinate(), target.record().coordinate());
    let restored = later_owners
        .work_package
        .restore_scope_only_successor_originals(read, &before, &target)
        .unwrap();
    assert_eq!(restored.to_payload(), &payload);
    assert_eq!(restored.successor_root(), originals.successor_root());
    assert!(
        later_owners
            .work_package
            .capture_scope_only_successor_originals(
                &later_owners.planning,
                &qualified,
                &before,
                &target,
                &proof,
                later.view.source.cut().last_sequence,
            )
            .is_err()
    );
    for field in ["lineage", "receipt"] {
        let mut wrong = payload.as_value().clone();
        if field == "lineage" {
            wrong["successor"]["approved_lineage"]
                .as_array_mut()
                .unwrap()
                .remove(0);
        } else {
            wrong["target"]["receipt"]["event_digest"] = json!(fixture.operation());
        }
        let wrong = keelume_model::canonical::CanonicalPayload::from_value(wrong).unwrap();
        let read = later_owners
            .work_package
            .scope_only_successor_originals_read_set(&wrong)
            .unwrap();
        let failure = later_owners
            .work_package
            .restore_scope_only_successor_originals(read, &before, &target)
            .unwrap_err();
        assert_eq!(
            failure.detail,
            if field == "lineage" {
                "Save successor differs from its complete original relation"
            } else {
                "Save original locators differ from the resolved originals"
            }
        );
    }
    later.ensure_current().unwrap();
}

#[test]
fn approved_method_successor_uses_reviewed_sources_and_original_cut() {
    let fixture = Fixture::new();
    fixture.freeze_work_package();
    fixture.pass_work_package_reviews();
    fixture
        .work_package(
            "approve",
            &fixture.work_package_approval(
                "human-work_package-owner",
                fixture.human_work_package_decision(
                    "human-work_package-owner",
                    "direct",
                    Value::Null,
                ),
            ),
        )
        .unwrap();
    let initial = fixture.cut();
    let initial_owners = initial.view.initialized().unwrap();
    let initial_qualified = initial_owners
        .work_package
        .qualified_approval(&initial_owners.planning, &data::work_package_id(0))
        .unwrap()
        .unwrap();
    let initial_cut = initial.view.source.cut().last_sequence;
    drop(initial);
    let mut previous_qualified = initial_qualified.clone();
    let mut previous_cut = initial_cut;
    let mut first_capture = None;

    // One real lifecycle, two direct positives and three independent policy
    // negatives. No Approved record or qualification is synthesized.
    for (round, mode) in [
        "method",
        "method",
        "missing_markdown",
        "mixed_scope",
        "hard_verification",
    ]
    .into_iter()
    .enumerate()
    {
        let mut draft = fixture.next_work_package(false);
        draft["candidate"]["in_scope"] = json!([format!(
            "Method {round}: compare the same original outcome through explicit inputs"
        )]);
        draft["markdown_body"] = json!(format!(
            "# Method {round}\r\nPreserve every existing guarantee and use the stated comparison.\n"
        ));
        if mode == "mixed_scope" {
            draft["candidate"]["allowed_paths"]
                .as_array_mut()
                .unwrap()
                .push(json!("method-extra"));
        }
        if mode == "hard_verification" {
            draft["candidate"]["verifications"][0]["procedure"] =
                json!("A separately approved change to the mandatory Verification procedure");
        }
        let prepared = fixture.work_package("commitment-prepare", &draft).unwrap();
        let delta = &prepared["facts"]["evolution"]["commitment_delta"];
        let before = delta["changed_before"].as_array().unwrap().clone();
        let after = delta["changed_after"].as_array().unwrap().clone();
        assert!(!before.is_empty() && !after.is_empty());
        let markdown_id = delta["before_sources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["key"]["kind"] == "work_package_markdown")
            .unwrap()["id"]
            .clone();
        let scope_id = delta["before_sources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| {
                row["key"]
                    == json!({
                        "kind":"work_package_obligation",
                        "obligation":{"kind":"formal","key":{"kind":"review_scope"}}
                    })
            })
            .unwrap()["id"]
            .clone();
        assert!(before.contains(&markdown_id) && before.contains(&scope_id));
        assert!(after.contains(&markdown_id) && after.contains(&scope_id));
        if mode != "hard_verification" {
            assert_eq!(before.len(), 2, "complete ReviewScope and Markdown sources");
            assert_eq!(after.len(), 2);
        }
        let equivalent_before = before
            .iter()
            .filter(|id| mode != "missing_markdown" || **id != markdown_id)
            .cloned()
            .collect::<Vec<_>>();
        let equivalent_after = after
            .iter()
            .filter(|id| mode != "missing_markdown" || **id != markdown_id)
            .cloned()
            .collect::<Vec<_>>();
        let reason = "The reviewed original sources preserve the complete outcome by this method.";
        let group = json!({
            "before_sources":equivalent_before,"after_sources":equivalent_after,"reason":reason
        });
        draft["evolution"]["equivalences"] = json!([group.clone()]);
        assert_eq!(
            draft["evolution"]["baseline_approved"],
            json!(previous_qualified.approved_ref())
        );
        fixture.work_package("save", &draft).unwrap();
        let second_draft = fixture.next_work_package(false);
        assert_eq!(second_draft["evolution"], draft["evolution"]);
        fixture.work_package("save", &second_draft).unwrap();
        fixture
            .work_package("freeze", &fixture.next_work_package(true))
            .unwrap();
        fixture.pass_work_package_reviews();

        let mut approval = fixture.work_package_approval(
            "human-work_package-owner",
            fixture.human_work_package_decision("human-work_package-owner", "direct", Value::Null),
        );
        let equivalent = json!({
            "before_sources":equivalent_before,"after_sources":equivalent_after,
            "relation":"equivalent","reason":reason,"human_decision":null
        });
        let mut dispositions = vec![equivalent];
        if mode == "missing_markdown" {
            dispositions.push(json!({
                "before_sources":[markdown_id],"after_sources":[markdown_id],
                "relation":"change","reason":"The human approves Markdown without an equivalence claim.",
                "human_decision":null
            }));
        }
        approval["approval"]["evolution_basis"]["commitment_dispositions"] = json!(dispositions);
        // A changed decision subject must be prepared again by the real owner.
        approval["approval"]["decision"]["original"]["subject_root"] = Value::Null;
        let mut selector = fixture.work_package_selector(true);
        selector["request"] = approval;
        let approval =
            fixture.work_package("approval-prepare", &selector).unwrap()["facts"]["request"]
                .clone();
        if round == 0 {
            for alteration in ["reason", "members"] {
                let mut wrong = approval.clone();
                let disposition =
                    &mut wrong["approval"]["evolution_basis"]["commitment_dispositions"][0];
                if alteration == "reason" {
                    disposition["reason"] = json!("Only introduced after the complete review");
                } else {
                    disposition["after_sources"] = json!([fixture.operation()]);
                }
                fixture.assert_work_package_refused("approve", &wrong);
            }
        }
        fixture.work_package("approve", &approval).unwrap();
        let mut cut = fixture.cut();
        let owners = cut.view.initialized().unwrap().clone();
        let qualified = owners
            .work_package
            .qualified_approval(&owners.planning, &data::work_package_id(0))
            .unwrap()
            .unwrap();
        let before = cut
            .view
            .acquire_historical_work_package_approval_original(
                &cut.store,
                previous_qualified.start_provenance(),
                previous_qualified.approval_coordinate(),
                previous_cut,
            )
            .unwrap();
        let target = cut
            .view
            .acquire_qualified_work_package_approval_original(&cut.store, &qualified)
            .unwrap();
        let result =
            owners
                .work_package
                .approved_successor(&owners.planning, &qualified, &before, &target);
        if mode == "method" {
            let successor = result.unwrap();
            let value = json!(&successor);
            assert_eq!(value["basis"]["kind"], "direct_reviewed_method");
            assert_eq!(
                value["basis"]["baseline_approved"],
                json!(before.record().reference())
            );
            assert_eq!(value["basis"]["reviewed_frozen_ref"], approval["previous"]);
            assert_eq!(value["basis"]["correspondence"], draft["evolution"]);
            assert_eq!(
                value["basis"]["commitment_dispositions"],
                approval["approval"]["evolution_basis"]["commitment_dispositions"]
            );
            assert!(successor.matches_originals(&before, &target, &qualified));
            assert!(!successor.matches_originals(&target, &before, &qualified));
            assert!(!successor.matches_originals(&before, &target, &previous_qualified));
            assert!(
                owners
                    .work_package
                    .scope_only_successor_read_set(&owners.planning, &qualified, &before, &target,)
                    .is_err(),
                "new method semantics do not alter old scope-only v1"
            );
            let captured = owners
                .work_package
                .capture_approved_successor_originals(
                    &owners.planning,
                    &qualified,
                    &before,
                    &target,
                    &successor,
                    cut.view.source.cut().last_sequence,
                )
                .unwrap();
            assert!(captured.matches_originals(&before, &target, &qualified, &successor));
            assert_eq!(
                &captured.to_payload().as_value()["before"]["provenance"],
                before.provenance().as_value()
            );
            assert_eq!(
                captured.to_payload().as_value()["target"]["receipt"],
                json!(target.approval_receipt())
            );
            if round == 0 {
                first_capture = Some(captured.to_payload().clone());
            } else {
                let original = cut
                    .view
                    .acquire_historical_work_package_approval_original(
                        &cut.store,
                        initial_qualified.start_provenance(),
                        initial_qualified.approval_coordinate(),
                        initial_cut,
                    )
                    .unwrap();
                assert!(
                    owners
                        .work_package
                        .approved_successor(&owners.planning, &qualified, &original, &target,)
                        .is_err(),
                    "two reviewed direct methods are not a transitive C equivalence"
                );
                assert!(
                    owners
                        .work_package
                        .approved_ancestry_originals(&original, &target)
                        .unwrap()
                        .unwrap()
                        .matches_originals(&original, &target)
                );
            }
        } else {
            assert!(result.is_err(), "normal approval must not waive C: {mode}");
            assert!(
                owners
                    .work_package
                    .approved_ancestry_originals(&before, &target)
                    .unwrap()
                    .unwrap()
                    .matches_qualified_target(&qualified, &target),
                "D remains independent of C's method and hard-constraint policy"
            );
        }
        cut.ensure_current().unwrap();
        previous_cut = cut.view.source.cut().last_sequence;
        previous_qualified = qualified;
    }

    let payload = first_capture.unwrap();
    let mut cold = fixture.cut();
    let owners = cold.view.initialized().unwrap().clone();
    let read = owners
        .work_package
        .approved_successor_originals_read_set(&payload)
        .unwrap();
    let before = cold
        .view
        .acquire_historical_work_package_approval_original(
            &cold.store,
            read.before_provenance(),
            read.before_coordinate(),
            read.source_cut(),
        )
        .unwrap();
    let target = cold
        .view
        .acquire_historical_work_package_approval_original(
            &cold.store,
            read.target_provenance(),
            read.target_coordinate(),
            read.source_cut(),
        )
        .unwrap();
    let restored = owners
        .work_package
        .restore_approved_successor_originals(read, &before, &target)
        .unwrap();
    assert_eq!(restored.to_payload(), &payload);
    assert_ne!(owners.work_package.root(), restored.work_package_root());
    assert!(
        owners
            .work_package
            .approved_successor(&owners.planning, &previous_qualified, &before, &target,)
            .is_err(),
        "a restored original does not become current qualification"
    );
    for field in ["baseline", "correspondence", "disposition", "receipt"] {
        let mut wrong = payload.as_value().clone();
        match field {
            "baseline" => {
                wrong["successor"]["basis"]["baseline_approved"] =
                    json!(target.record().reference())
            }
            "correspondence" => {
                wrong["successor"]["basis"]["correspondence"]["equivalences"] = json!([])
            }
            "disposition" => {
                wrong["successor"]["basis"]["commitment_dispositions"][0]["relation"] =
                    json!("change")
            }
            _ => wrong["before"]["receipt"]["event_digest"] = json!(fixture.operation()),
        }
        let wrong = keelume_model::canonical::CanonicalPayload::from_value(wrong).unwrap();
        let result = owners
            .work_package
            .approved_successor_originals_read_set(&wrong)
            .and_then(|read| {
                owners
                    .work_package
                    .restore_approved_successor_originals(read, &before, &target)
            });
        assert!(result.is_err(), "historical C original changed: {field}");
    }
    cold.ensure_current().unwrap();
}

// One actual Reviewed Method producer shared by the C and D public consumers.
// It neither fabricates Approved nor reuses an implementation review as SPEC review.
pub(crate) fn approve_reviewed_method_successor(fixture: &Fixture, label: &str) {
    approve_reviewed_method_successor_checked(fixture, label, false);
}

fn continuation_basis<'a>(output: &'a Value, kind: &str) -> &'a Value {
    output["continuation_requirements"]["bases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["basis"] == kind)
        .unwrap()
}

fn approve_reviewed_method_successor_checked(
    fixture: &Fixture,
    label: &str,
    check_diagnostic: bool,
) {
    let mut draft = fixture.next_work_package(false);
    draft["candidate"]["in_scope"] = json!([format!(
        "{label}: use explicit original inputs without changing the outcome"
    )]);
    draft["markdown_body"] = json!(format!(
        "# {label}\nPreserve every original guarantee using the reviewed method.\n"
    ));
    let prepared = fixture.work_package("commitment-prepare", &draft).unwrap();
    if check_diagnostic {
        let diagnostic = &prepared["continuation_requirements"];
        assert_eq!(diagnostic["authority"], false);
        assert_eq!(diagnostic["write_authorized"], false);
        assert_eq!(diagnostic["candidate_source"]["kind"], "proposed_request");
        assert_eq!(diagnostic["candidate_source"]["state"], "draft");
        assert_eq!(diagnostic["projection"]["no_approved_reference"], true);
        assert_eq!(
            continuation_basis(&prepared, "direct_reviewed_method")["comparison"],
            "no_known_content_mismatch"
        );
        assert!(
            continuation_basis(&prepared, "direct_reviewed_method")["conditions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["condition"] == "declared_correspondence_members"
                    && row["status"] == "not_established")
        );
        // Independent legal proposals, all still before any candidate save.
        // The existing normal guard below must remain the execution authority.
        let canonical_before = fixture_tree_bytes(&fixture.root.path().join(".keelume"));
        for (field, expected_path) in [
            ("verification", "/candidate/verifications/0/procedure"),
            ("risk", "/risk/rationale"),
            ("scope", "/candidate/allowed_paths"),
        ] {
            let mut wrong = draft.clone();
            match field {
                "verification" => {
                    wrong["candidate"]["verifications"][0]["procedure"] =
                        json!("A different mandatory witness")
                }
                "risk" => wrong["risk"]["rationale"] = json!("A different declared risk basis"),
                _ => wrong["candidate"]["allowed_paths"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!("method-extra")),
            }
            let output = fixture.work_package("commitment-prepare", &wrong).unwrap();
            let basis = continuation_basis(&output, "direct_reviewed_method");
            assert_eq!(
                basis["comparison"], "incompatible_at_observed_candidate",
                "{field}: {output}"
            );
            assert!(
                basis["conditions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|row| row["status"] == "mismatch"
                        && row["field_path"]
                            .as_str()
                            .is_some_and(|path| path.starts_with(expected_path))),
                "{field}: {basis}"
            );
            if field == "verification" {
                assert!(
                    basis["conditions"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|row| row["condition"] == "verification_bindings"
                            && row["status"] == "mismatch")
                );
            }
        }
        assert_eq!(
            fixture_tree_bytes(&fixture.root.path().join(".keelume")),
            canonical_before
        );
    }
    let delta = &prepared["facts"]["evolution"]["commitment_delta"];
    let before = delta["changed_before"].clone();
    let after = delta["changed_after"].clone();
    assert!(!before.as_array().unwrap().is_empty());
    let reason =
        "The complete Reviewed Scope and Markdown originals preserve the same commitments.";
    draft["evolution"]["equivalences"] = json!([{
        "before_sources":before,"after_sources":after,"reason":reason
    }]);
    fixture.work_package("save", &draft).unwrap();
    // An intervening genuine Draft preserves the direct Approved baseline.
    fixture
        .work_package("save", &fixture.next_work_package(false))
        .unwrap();
    fixture
        .work_package("freeze", &fixture.next_work_package(true))
        .unwrap();
    if check_diagnostic {
        let selector = fixture.work_package_selector(true);
        let before = fixture_tree_bytes(&fixture.root.path().join(".keelume"));
        let packet = fixture.work_package("review-packet", &selector).unwrap();
        assert_eq!(
            packet["continuation_requirements"]["candidate_source"]["state"],
            "frozen"
        );
        assert_eq!(
            continuation_basis(&packet, "direct_reviewed_method")["comparison"],
            "no_known_content_mismatch"
        );
        assert!(
            continuation_basis(&packet, "direct_reviewed_method")["conditions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["condition"] == "declared_correspondence_members"
                    && row["status"] == "matched")
        );
        let handoff = crate::context::ContextRequestV1::from_json_v1(
            crate::context::ContextActionV1::ReviewHandoff,
            &Fixture::bytes(
                &json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
                "kind":"work_package","packet_request":selector}),
            ),
        )
        .unwrap();
        let handoff = crate::context::execute(fixture.roots(), handoff).unwrap();
        assert_eq!(
            handoff.as_json()["packet"]["continuation_requirements"],
            packet["continuation_requirements"]
        );
        assert_eq!(
            fixture_tree_bytes(&fixture.root.path().join(".keelume")),
            before
        );
    }
    fixture.pass_work_package_reviews();
    let mut approval = fixture.work_package_approval(
        "human-work_package-owner",
        fixture.human_work_package_decision("human-work_package-owner", "direct", Value::Null),
    );
    approval["approval"]["evolution_basis"]["commitment_dispositions"] = json!([{
        "before_sources":before,"after_sources":after,"relation":"equivalent",
        "reason":reason,"human_decision":null
    }]);
    approval["approval"]["decision"]["original"]["subject_root"] = Value::Null;
    let mut selector = fixture.work_package_selector(true);
    selector["request"] = approval;
    let approval =
        fixture.work_package("approval-prepare", &selector).unwrap()["facts"]["request"].clone();
    match fixture.work_package("approve", &approval) {
        Ok(_) => {}
        Err(error) => {
            let error = json!(error);
            assert_eq!(
                error["committed"]["publication"], "recovery_required",
                "{error}"
            );
            assert_eq!(
                fixture.query(&approval).unwrap()["receipt"],
                error["committed"]["receipt"]
            );
        }
    }
}

#[test]
fn reviewed_method_continue_and_fixed_pending_save_reach_real_submit() {
    use keelume_engine::attempt::live::{
        AttemptCurrentCutV1, AttemptCurrentV2, AttemptHistoryFactsV1,
    };
    let fixture = prepared_evidence_fixture(&[], 1);
    let unbound = fixture
        .work_package("commitment-prepare", &fixture.next_work_package(false))
        .unwrap();
    assert_eq!(
        unbound["continuation_requirements"]["comparison"],
        "not_applicable"
    );
    let id = keelume_model::AttemptId::new("METHOD-A").unwrap();
    let expected = |cut: &crate::planning::service::CurrentPlanSourceV2| {
        AttemptCurrentCutV1::from_roots(
            cut.view.source.profile(),
            cut.view.source.cut().last_sequence,
            cut.view.source.cut().last_digest.clone().unwrap(),
            &cut.view.initialized().unwrap().roots(),
        )
        .unwrap()
    };
    let mutate = |action: &str, request: &Value| {
        let bytes = Fixture::bytes(request);

        let result =
            crate::attempt::mutation::execute_current_json(fixture.roots(), action, &bytes);

        result.map(|output| output.as_json().clone())
    };
    let cut = fixture.cut();
    let start = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":3,"action":"start",
        "operation_epoch":fixture.operation_epoch(),"project_id":"PROJECT","generation_id":cut.store.generation_id(),
        "operation_id":fixture.operation(),"attempt_id":id,"actor_reference":"worker","implementer_reference":"worker",
        "work_package_spec_ref":cut.view.initialized().unwrap().work_package.latest(&data::work_package_id(0)).unwrap().reference(),
        "expected":expected(&cut),"workspace_binding":cut.authority.binding(),
        "expected_delivery_base":cut.authority.binding().base_commit,"continue_from":null,"implementation_successor_from":null,
        "statement":"Implement the real method continuation fixture"});
    drop(cut);
    mutate("start", &start).unwrap();
    for invalid in ["old_version", "missing_mode", "both_modes"] {
        let mut wrong = start.clone();
        if invalid == "old_version" {
            wrong["schema_version"] = json!(2);
        } else if invalid == "missing_mode" {
            wrong
                .as_object_mut()
                .unwrap()
                .remove("implementation_successor_from");
        } else {
            let link = json!({"predecessor_id":id,"predecessor_record_root":start["expected"]["attempt_root"]});
            wrong["continue_from"] = link.clone();
            wrong["implementation_successor_from"] = link;
        }
        assert!(
            keelume_engine::attempt::live::AttemptCurrentRequestV1::from_json(&Fixture::bytes(
                &wrong
            ))
            .is_err(),
            "{invalid}"
        );
    }
    let progress = |action: &str| {
        let cut = fixture.cut();
        let record = cut.view.initialized().unwrap().attempt.record(&id).unwrap();
        let mut request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"action":action,
            "operation_epoch":fixture.operation_epoch(),"project_id":"PROJECT","generation_id":cut.store.generation_id(),
            "operation_id":fixture.operation(),"attempt_id":id,"actor_reference":"worker","expected":expected(&cut),
            "expected_record_root":record.root(),"expected_binding_root":record.binding_root(),"workspace_binding":cut.authority.binding()});
        if action == "checkpoint" {
            request["summary"] = json!("Keep the unfinished original commitment");
            request["unfinished_responsibilities"] = json!(["Complete the method and its review"]);
            request["evidence_limits"] = json!(["No implementation review yet"]);
            request["contributions"] = json!([]);
        } else {
            request["statement"] = json!("Submit the whole original-base candidate");
        }
        request
    };
    mutate("checkpoint", &progress("checkpoint")).unwrap();
    let selected_work_package = || {
        let bytes = Fixture::bytes(&json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "generation_id":start["generation_id"],"project_id":start["project_id"],
            "work_package_id":data::work_package_id(0)
        }));

        let result = crate::query::current_owner_json(fixture.roots(), "work_package", &bytes);

        result.unwrap().as_json().clone()
    };
    let continue_input = || {
        let selected = selected_work_package();
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":4,
            "operation_id":fixture.operation(),"actor_reference":"worker","attempt_id":id,
            "target_work_package_spec_ref":selected["facts"]["latest_approval"]["metadata"]["candidate_ref"],
            "statement":"Continue the directly reviewed method"})
    };
    let continue_request = |input: &Value| {
        let bytes = Fixture::bytes(input);

        let result = crate::attempt::mutation::continuation_prepare(fixture.roots(), &bytes);

        result.map(|output| output.as_json()["request"].clone())
    };
    approve_reviewed_method_successor_checked(&fixture, "Method one", true);
    let mut next_method = fixture.next_work_package(false);
    next_method["candidate"]["in_scope"] = json!(["A later method with the same commitments"]);
    let stale_diagnostic = fixture
        .work_package("commitment-prepare", &next_method)
        .unwrap();
    assert!(
        continuation_basis(&stale_diagnostic, "direct_reviewed_method")["conditions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["condition"] == "exact_direct_baseline" && row["status"] == "mismatch")
    );
    let first_input = continue_input();
    let before_prepare = fixture.authority_bytes();
    let first = continue_request(&first_input).unwrap();
    assert_eq!(first["schema_version"], 3);
    // The old explicit wire produces the identical original writer request.
    let mut legacy = first_input.clone();
    legacy["schema_version"] = json!(3);
    for field in ["project_id", "generation_id", "operation_epoch"] {
        legacy[field] = first[field].clone();
    }
    assert_eq!(continue_request(&legacy).unwrap(), first);
    let mut wrong = legacy.clone();
    wrong["project_id"] = json!("OTHER");
    assert_eq!(
        continue_request(&wrong).unwrap_err().code(),
        "generation_mismatch"
    );
    wrong = first_input.clone();
    wrong["schema_version"] = json!(2);
    assert_eq!(
        continue_request(&wrong).unwrap_err().code(),
        "invalid_request"
    );
    wrong = first_input.clone();
    wrong["operation_epoch"] = json!(null);
    assert_eq!(
        continue_request(&wrong).unwrap_err().code(),
        "invalid_request"
    );
    wrong = first_input.clone();
    wrong["target_work_package_spec_ref"] = start["work_package_spec_ref"].clone();
    assert_eq!(
        continue_request(&wrong).unwrap_err().code(),
        "work_package_spec_not_current"
    );
    assert_eq!(fixture.authority_bytes(), before_prepare);
    let receipt = mutate("continue", &first).unwrap()["receipt"].clone();
    assert_eq!(mutate("continue", &first).unwrap()["receipt"], receipt);
    let fresh_diagnostic = fixture
        .work_package("commitment-prepare", &next_method)
        .unwrap();
    assert_ne!(
        fresh_diagnostic["continuation_requirements"]["observation"]["current_attempt"]["binding_root"],
        stale_diagnostic["continuation_requirements"]["observation"]["current_attempt"]["binding_root"]
    );
    assert_eq!(
        continuation_basis(&fresh_diagnostic, "direct_reviewed_method")["comparison"],
        "no_known_content_mismatch"
    );
    let cut = fixture.cut();
    let record = cut.view.initialized().unwrap().attempt.record(&id).unwrap();
    assert_eq!(
        json!(record.original_delivery_base()),
        start["expected_delivery_base"]
    );
    assert!(
        record.fixed_candidate().is_none(),
        "zero-product-diff Continue is not Submit"
    );
    drop(cut);
    approve_reviewed_method_successor_checked(&fixture, "Method two", true);
    std::fs::write(
        fixture.root.path().join("src/work_package-0.rs"),
        b"// method implementation\n",
    )
    .unwrap();
    let selected = selected_work_package();
    let input = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":4,
        "operation_id":fixture.operation(),"actor_reference":"worker","attempt_id":id,
        "target_work_package_spec_ref":selected["facts"]["latest_approval"]["metadata"]["candidate_ref"],
        "paths":["src/work_package-0.rs"],"metadata":{
            "author":{"name":"Method fixture","email":"method@example.invalid","seconds_since_epoch":1700000000,"utc_offset_minutes":0},
            "committer":{"name":"Method fixture","email":"method@example.invalid","seconds_since_epoch":1700000000,"utc_offset_minutes":0},
            "message":"Save original scope method work","intent_digest":{"kind":"intent_digest"}}});
    let save_prepare = |input: &Value| {
        let bytes = Fixture::bytes(input);

        let result = crate::attempt::mutation::save_prepare(fixture.roots(), &bytes);

        result.map(|output| output.as_json()["save_input"].clone())
    };
    let before_prepare = fixture.authority_bytes();
    let mut save = save_prepare(&input).unwrap();
    let mut legacy = input.clone();
    legacy["schema_version"] = json!(3);
    for field in ["project_id", "generation_id", "operation_epoch"] {
        legacy[field] = selected[field].clone();
    }
    assert_eq!(save_prepare(&legacy).unwrap(), save);
    let mut wrong = legacy.clone();
    wrong["project_id"] = json!("OTHER");
    assert_eq!(
        save_prepare(&wrong).unwrap_err().code(),
        "generation_mismatch"
    );
    wrong = input.clone();
    wrong["schema_version"] = json!(2);
    assert_eq!(save_prepare(&wrong).unwrap_err().code(), "invalid_request");
    wrong = input.clone();
    wrong["generation_id"] = json!(null);
    assert_eq!(save_prepare(&wrong).unwrap_err().code(), "invalid_request");
    wrong = input.clone();
    wrong["target_work_package_spec_ref"] = first_input["target_work_package_spec_ref"].clone();
    assert_eq!(
        save_prepare(&wrong).unwrap_err().code(),
        "work_package_spec_not_current"
    );
    assert_eq!(fixture.authority_bytes(), before_prepare);
    assert_eq!(save["request"]["schema_version"], 3);
    assert_eq!(save["request"]["proposal"]["schema_version"], 2);
    assert_eq!(
        save["request"]["proposal"]["basis"]["kind"],
        "direct_reviewed_method"
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let auth = &mut save["request"]["save_authorization"];
    auth["original_text"] = json!("Save these observed original-scope bytes only.");
    auth["source_locator"] = json!("fixture://method-save");
    auth["issuer_reference"] = json!("human");
    auth["restrictions"]["original_text"] =
        json!("No new scope, editing or ordinary write rights.");
    auth["valid_from_ms"] = json!(now - 1000);
    auth["expires_at_ms"] = json!(now + 300000);
    let guards = tempfile::tempdir().unwrap();
    let guard = guards.path().join("guard.json");
    std::fs::write(&guard, b"[]").unwrap();

    save["prohibition_sources"] = json!([guard]);
    crate::attempt::save::remove_guard_before_canonical(guard.clone());
    assert!(
        mutate("save", &save).is_err(),
        "the deliberate missing guard must stop final canonical Save"
    );
    let candidate = fixture.cut().authority.binding().head.clone();
    assert_pending_has_no_lease(&fixture.roots());
    let query_bytes = Fixture::bytes(&save["request"]);

    let pending = crate::planning::api::query_operation_json(fixture.roots(), &query_bytes);

    let pending = pending.unwrap();
    assert_eq!(pending.as_json()["outcome"], "pending_recovery");
    std::fs::write(&guard, b"[]").unwrap();
    let saved = mutate("save", &save).unwrap();
    assert_eq!(fixture.cut().authority.binding().head, candidate);
    assert_eq!(mutate("save", &save).unwrap()["receipt"], saved["receipt"]);
    let mut conflict = save.clone();
    conflict["request"]["save_authorization"]["original_text"] = json!("A different decision");
    assert!(mutate("save", &conflict).is_err());
    let cut = fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let (state, contents) = owners.attempt.owner_state_with_contents().unwrap();
    let restored = AttemptCurrentV2::from_owner_state(
        cut.view.source.profile(),
        owners.bootstrap.project(),
        cut.store.generation_id(),
        cut.view.source.cut().last_sequence,
        &state,
        &contents,
        AttemptHistoryFactsV1::new(&owners.work_package),
    )
    .unwrap();
    assert_eq!(restored.root(), owners.attempt.root());
    drop(cut);
    let second = continue_request(&continue_input()).unwrap();
    mutate("continue", &second).unwrap();
    mutate("submit", &progress("submit")).unwrap();
    let cut = fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let record = owners.attempt.record(&id).unwrap();
    assert_eq!(record.state(), keelume_model::AttemptState::ReviewPending);
    assert_eq!(
        json!(record.original_delivery_base()),
        start["expected_delivery_base"]
    );
    assert!(owners.attempt.latest_lineage_checkpoint(&id).is_some());
    assert!(record.fixed_candidate().is_some());
    drop(cut);
    let pending_review = fixture
        .work_package("commitment-prepare", &fixture.next_work_package(false))
        .unwrap();
    assert_eq!(
        pending_review["continuation_requirements"]["comparison"],
        "not_applicable"
    );
    assert_eq!(
        pending_review["continuation_requirements"]["observation"]["current_attempt"]["state"],
        "review_pending"
    );
}

#[test]
fn scope_only_continue_preserves_history_old_scope_and_recovers_publication() {
    current_continuation_history(false);
}

#[test]
fn public_current_approval_save_rolls_over_its_own_intent_and_replays_exact() {
    let fixture = prepared_evidence_fixture(&[], 2);
    let root = fixture.root.path();
    let holder = tempfile::tempdir().unwrap();
    let workspace = holder.path().join("workspace");
    support::git(
        root,
        &[
            "worktree",
            "add",
            "-qb",
            "save-rollover",
            workspace.to_str().unwrap(),
        ],
    );
    let roots = crate::OpenRequest {
        canonical_root: root.to_owned(),
        implementation_root: workspace.clone(),
    };
    let approved = json!(
        fixture
            .cut()
            .view
            .initialized()
            .unwrap()
            .work_package
            .latest(&data::work_package_id(0))
            .unwrap()
            .reference()
    );
    let actor = "rollover-worker";
    let attempt = "ROLLOVER-SAVE";
    let path = "src/work_package-0.rs";
    let mutate = |action, request: &Value| {
        crate::attempt::mutation::execute_current_json(
            roots.clone(),
            action,
            &Fixture::bytes(request),
        )
        .unwrap()
        .as_json()
        .clone()
    };
    let start = json!({"protocol":"keelume/1","schema_version":1,"kind":"attempt_operation_preparation",
        "operation_id":fixture.operation(),"actor_reference":actor,"intent":{"action":"start","attempt_id":attempt,
        "work_package_spec_ref":approved,"implementer_reference":actor,"predecessor":null,"statement":"Save one approved file"}});
    let prepared = crate::attempt::mutation::operation_prepare(
        roots.clone(),
        "start",
        &Fixture::bytes(&start),
    )
    .unwrap();
    let grant = mutate("start", &prepared.as_json()["request"])["issued_grant"].clone();

    // Put the real tail just below its byte threshold with a public, unlinked
    // Issue. Measure the cost of one identically shaped change before sizing
    // its text. Neither Store limits nor the stored ledger are modified.
    let issue = |action, route, intent: Value| {
        let input = json!({"protocol":"keelume/1","schema_version":1,"kind":"issue_operation_preparation",
            "operation_id":fixture.operation(),"actor_reference":actor,"confirmation":"Record this synthetic original",
            "intent":intent,"decision":null,"observed_revocations":[]});
        let prepared = crate::planning::api::issue_prepare_json(
            roots.clone(),
            action,
            &Fixture::bytes(&input),
        )
        .unwrap();
        let request =
            PlanningRequestV1::from_json_v1(route, &Fixture::bytes(&prepared.as_json()["request"]))
                .unwrap();
        crate::planning::api::execute(roots.clone(), request)
            .unwrap()
            .as_json()["receipt"]
            .clone()
    };
    let recorded = issue(
        "record",
        PlanAction::IssueRecord,
        json!({"action":"record","record":{
        "kind":"general","source":{"kind":"implementer","original_proposer":actor,"registered_by":actor,
        "relay":[],"source_reference":"fixture://rollover-sizing"},"content":"Observe the rollover boundary",
        "impact_bindings":[],"links":[]}}),
    );
    let change = |receipt: &Value, padding: usize| {
        const ROWS: usize = 260;
        let conditions: Vec<_> = (0..ROWS)
            .map(|i| {
                let n = padding / ROWS + usize::from(i < padding % ROWS);
                format!("Condition {i}: {}", "x".repeat(n))
            })
            .collect();
        issue(
            "change",
            PlanAction::IssueChange,
            json!({"action":"change",
            "subject":{"issue_id":receipt["issue_id"],"issue_root":receipt["issue_root"]},
            "change":{"kind":"general","change":{"fields":{"content":"Observe the rollover boundary",
            "impact_bindings":[],"decision":"deferred","reason":"Keep this independent fixture observation",
            "revisit_conditions":conditions,"links":[]},"provenance_correction":null,"note":null}}}),
        )
    };
    let tail_bytes = || {
        let cut = fixture.cut();
        let source = &cut.view.source;
        let resume = source.resume_position();
        assert_eq!(resume.ordinal, source.active_segment_ordinal());
        let bodies: u64 = source
            .checked_tail()
            .map(|(event, _)| {
                keelume_model::current::CurrentEventEnvelopeV1::from_payload(&event.payload)
                    .unwrap()
                    .body
                    .byte_length()
            })
            .sum();
        usize::try_from(source.active_segment_byte_length() - resume.byte_boundary + bodies)
            .unwrap()
    };
    let initial = tail_bytes();
    let sample = change(&recorded, 0);
    let occupied = tail_bytes();
    let unchanged_size = occupied - initial;
    let target = 4 * 1024 * 1024 - 1024;
    change(&sample, target - occupied - unchanged_size);
    let remaining = (4 * 1024 * 1024usize).checked_sub(tail_bytes()).unwrap();
    assert!(
        (1..2048).contains(&remaining),
        "remaining tail bytes: {remaining}"
    );
    let before = fixture.cut();
    assert!(!before.view.source.rollover_due());
    let previous = before.view.source.cut().last_sequence;
    drop(before);

    std::fs::write(workspace.join(path), b"// delivered\n").unwrap();
    let identity = json!({"name":"Save fixture","email":"save@example.invalid","seconds_since_epoch":1700000000,"utc_offset_minutes":0});
    let input = json!({"protocol":"keelume/1","schema_version":5,"original_grant":grant,
        "operation_id":fixture.operation(),"actor_reference":actor,"attempt_id":attempt,
        "target_work_package_spec_ref":approved,"paths":[path],"metadata":{"author":identity,
        "committer":identity,"message":"Save the rollover candidate","intent_digest":{"kind":"intent_digest"}}});
    let prepared =
        crate::attempt::mutation::save_prepare(roots.clone(), &Fixture::bytes(&input)).unwrap();
    let mut save = prepared.as_json()["save_input"].clone();
    let authorization = &mut save["request"]["save_authorization"];
    authorization["original_text"] = json!("Save the selected fixture source.");
    authorization["source_locator"] = json!("fixture://save-rollover");
    authorization["issuer_reference"] = json!("fixture-owner");
    authorization["restrictions"]["original_text"] = json!("Only the named workspace and file.");
    authorization["valid_from_ms"] = grant["issued_at_ms"].clone();
    authorization["expires_at_ms"] = grant["expires_at_ms"].clone();
    let guard = holder.path().join("prohibitions.json");
    std::fs::write(&guard, b"[]").unwrap();
    save["prohibition_sources"] = json!([guard]);

    let parent = support::head(&workspace);
    let saved = mutate("save", &save);
    let head = support::head(&workspace);
    assert_eq!(
        support::git_text(&workspace, &["rev-parse", "HEAD^"]),
        parent.as_str()
    );
    assert_eq!(
        support::git_text(&workspace, &["show", &format!("HEAD:{path}")]),
        "// delivered"
    );
    assert_eq!(
        saved["original_grant"],
        save["request"]["save_authorization"]["original_grant"]
    );
    assert_eq!(saved["publication"]["status"], "complete");
    let cut = fixture.cut();
    let anchor = cut.view.source.base_event().unwrap();
    assert_eq!(anchor.sequence, previous + 1);
    assert_eq!(
        anchor.action.as_str(),
        keelume_engine::attempt::live::save::intent::SAVE_INTENT_ACTION
    );
    assert_eq!(json!(anchor.operation_id), input["operation_id"]);
    assert_eq!(cut.view.source.cut().last_sequence, previous + 2);
    assert_eq!(saved["receipt"]["event"]["sequence"], previous + 2);
    let record = cut
        .view
        .initialized()
        .unwrap()
        .attempt
        .record(&keelume_model::AttemptId::new(attempt).unwrap())
        .unwrap();
    assert_eq!(
        record.as_json()["saved_candidates"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    drop(cut);
    let queried = crate::planning::api::query_operation_json(
        roots.clone(),
        &Fixture::bytes(&save["request"]),
    )
    .unwrap();
    assert_eq!(queried.as_json()["outcome"], "exact");
    assert_eq!(queried.as_json()["receipt"], saved["receipt"]);
    let exact = mutate("save", &save);
    assert_eq!(exact["receipt"], saved["receipt"]);
    assert_eq!(exact["publication"]["status"], "historical");
    assert_eq!(support::head(&workspace), head);
    assert_eq!(fixture.cut().view.source.cut().last_sequence, previous + 2);
}

/// One or two genuine Approved two-obligation WorkPackages with committed sources.
/// Callers perform their public Start/Submit lifecycle; no owner facts are injected.
pub(crate) fn prepared_evidence_fixture(
    files: &[(&str, &[u8])],
    work_package_count: usize,
) -> Fixture {
    prepared_evidence_fixture_with_runtime_b(
        files,
        work_package_count,
        false,
        false,
        None,
        None,
        None,
    )
}

/// D's downstream consumes the upstream artifact and delivers its own source.
/// Both WorkPackages keep distinct approvals, candidates, runs and independent reviews.
pub(crate) fn prepared_dependent_evidence_fixture(files: &[(&str, &[u8])]) -> Fixture {
    prepared_evidence_fixture_with_runtime_b(files, 2, false, true, None, None, None)
}

/// H1 fixes one WorkPackage with Targeted A and Runtime B before public approval.
pub(crate) fn prepared_h1_evidence_fixture(files: &[(&str, &[u8])]) -> Fixture {
    prepared_evidence_fixture_with_runtime_b(files, 1, true, false, None, None, None)
}

/// Construct material command literals only after the actual canonical root exists.
/// The named raw subtree is part of this fixture's genuinely Approved policy.
pub(crate) fn prepared_material_evidence_fixture(
    split: bool,
    raw_directory: &str,
    files: impl FnOnce(&std::path::Path) -> Vec<(String, Vec<u8>)>,
) -> Fixture {
    if !split {
        return prepared_material_fixture(raw_directory, None, files);
    }
    let workspace = prepared_material_workspace(files);
    prepared_evidence_fixture_with_runtime_b(
        &[],
        1,
        false,
        false,
        Some(raw_directory),
        None,
        Some(workspace),
    )
}

fn prepared_material_workspace(
    files: impl FnOnce(&std::path::Path) -> Vec<(String, Vec<u8>)>,
) -> (tempfile::TempDir, tempfile::TempDir) {
    let canonical = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(canonical.path()).unwrap();
    support::init_repo(&root);
    let files = files(&root);
    if !files.is_empty() {
        commit_material_fixture_files(&root, &files);
    }
    let implementation = tempfile::tempdir().unwrap();
    support::git(
        &root,
        &[
            "worktree",
            "add",
            "--detach",
            implementation.path().to_str().unwrap(),
            "HEAD",
        ],
    );
    (canonical, implementation)
}

fn prepared_material_fixture(
    material_directory: &str,
    delivery_material: Option<&str>,
    files: impl FnOnce(&std::path::Path) -> Vec<(String, Vec<u8>)>,
) -> Fixture {
    let fixture = prepared_evidence_fixture_with_runtime_b(
        &[],
        1,
        false,
        false,
        Some(material_directory),
        delivery_material,
        None,
    );
    let root = std::fs::canonicalize(fixture.root.path()).unwrap();
    commit_material_fixture_files(&root, &files(&root));
    fixture
}

fn commit_material_fixture_files(root: &std::path::Path, files: &[(String, Vec<u8>)]) {
    use crate::test_support::planning;
    for (path, bytes) in files {
        let target = root.join(path);
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(target, bytes).unwrap();
    }
    let mut paths = vec!["add", "--"];
    paths.extend(files.iter().map(|(path, _)| path.as_str()));
    planning::git(root, &paths);
    planning::git(
        root,
        &["commit", "-qm", "Fix canonical material Evidence inputs"],
    );
}

/// Shared by the Attempt material-workset witness and this modern lifecycle fixture.
pub(crate) fn assert_material_drafts_controlled_save_submit() {
    use crate::test_support::planning;
    use keelume_engine::attempt::live::AttemptCurrentCutV1;
    use keelume_engine::attempt::workspace::AttemptWorksetPathDispositionV1 as Disposition;
    use keelume_model::materials::MaterialReservedNameCaseV1;

    let fixture = prepared_material_fixture(
        ".keelume/materials/drafts",
        Some(".keelume/materials/work/manifest-input.md"),
        |_| {
            vec![
                (
                    ".gitignore".into(),
                    b"/.keelume/materials/drafts/\n".to_vec(),
                ),
                (
                    ".keelume/materials/work/manifest-input.md".into(),
                    b"fixed material input\n".to_vec(),
                ),
            ]
        },
    );
    let root = fixture.root.path();
    assert_eq!(
        planning::git_text(
            root,
            &["show", "HEAD:.keelume/materials/work/manifest-input.md"]
        ),
        "fixed material input",
    );
    let id = keelume_model::AttemptId::new("MATERIAL-WORKSET-LIFECYCLE").unwrap();
    std::fs::create_dir_all(root.join(".keelume/materials/drafts")).unwrap();
    std::fs::write(
        root.join(".keelume/materials/drafts/before.md"),
        b"draft before Start\n",
    )
    .unwrap();

    // Acquire the pre-existing reserved spelling through the same modern workset reader.
    let reserved =
        keelume_model::RepoRelativePath::new(".keelume/materials/drafts/.GITIGNORE").unwrap();
    std::fs::write(root.join(reserved.as_str()), b"").unwrap();
    let cut = fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let approved = owners
        .work_package
        .latest(&data::work_package_id(0))
        .unwrap()
        .candidate();
    assert!(
        approved
            .allowed_paths
            .iter()
            .any(|path| path.as_str() == ".keelume/materials/work/manifest-input.md")
    );
    let policy = approved.workset_policy.as_ref().unwrap();
    let (observations, _) = crate::attempt::git_probe::observe_current_workset(
        &cut.store,
        &cut.view.source,
        owners,
        &cut.authority,
        &id,
        &cut.authority.binding().base_commit,
        &[policy],
    )
    .unwrap();
    let scan = &observations.policy_observations.as_ref().unwrap().initial;
    assert!(observations.initial.ignored.contains(&reserved));
    let expected_disposition =
        if scan.reserved_name_cases[&reserved] == MaterialReservedNameCaseV1::Sensitive {
            Disposition::ExcludedAuxiliary
        } else {
            Disposition::Protected
        };
    assert_eq!(
        scan.classify_path(
            &observations.initial,
            policy,
            cut.authority.binding(),
            &reserved
        ),
        expected_disposition
    );
    drop(cut);
    std::fs::remove_file(root.join(reserved.as_str())).unwrap();

    let expected = |cut: &crate::planning::service::CurrentPlanSourceV2| {
        AttemptCurrentCutV1::from_roots(
            cut.view.source.profile(),
            cut.view.source.cut().last_sequence,
            cut.view.source.cut().last_digest.clone().unwrap(),
            &cut.view.initialized().unwrap().roots(),
        )
        .unwrap()
    };
    let mutate = |action: &str, request: &Value| {
        crate::attempt::mutation::execute_current_json(
            fixture.roots(),
            action,
            &Fixture::bytes(request),
        )
        .unwrap()
        .as_json()
        .clone()
    };
    let cut = fixture.cut();
    let start = json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":3,"action":"start",
        "operation_epoch":fixture.operation_epoch(),"project_id":"PROJECT",
        "generation_id":cut.store.generation_id(),"operation_id":fixture.operation(),
        "attempt_id":id,"actor_reference":"worker","implementer_reference":"worker",
        "work_package_spec_ref":cut.view.initialized().unwrap().work_package.latest(&data::work_package_id(0)).unwrap().reference(),
        "expected":expected(&cut),"workspace_binding":cut.authority.binding(),
        "expected_delivery_base":cut.authority.binding().base_commit,"continue_from":null,
        "implementation_successor_from":null,"statement":"Implement with the Approved draft workset policy"
    });
    drop(cut);
    mutate("start", &start);
    std::fs::write(
        root.join(".keelume/materials/drafts/after.md"),
        b"draft after Start\n",
    )
    .unwrap();

    // Controlled Save consumes the existing old-binding successor contract.
    approve_reviewed_method_successor(&fixture, "Retain draft material during controlled Save");
    std::fs::write(root.join("src/work_package-0.rs"), b"// implemented\n").unwrap();
    std::fs::write(
        root.join(".keelume/materials/work/manifest-input.md"),
        b"saved material input\n",
    )
    .unwrap();
    let cut = fixture.cut();
    let input = json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":3,
        "operation_epoch":fixture.operation_epoch(),"project_id":"PROJECT",
        "generation_id":cut.store.generation_id(),"operation_id":fixture.operation(),
        "actor_reference":"worker","attempt_id":id,
        "target_work_package_spec_ref":cut.view.initialized().unwrap().work_package.latest(&data::work_package_id(0)).unwrap().reference(),
        "paths":["src/work_package-0.rs",".keelume/materials/work/manifest-input.md"],
        "metadata":{
            "author":{"name":"Material Save fixture","email":"material-save@example.invalid","seconds_since_epoch":1700000000,"utc_offset_minutes":0},
            "committer":{"name":"Material Save fixture","email":"material-save@example.invalid","seconds_since_epoch":1700000000,"utc_offset_minutes":0},
            "message":"Save product while retaining draft materials","intent_digest":{"kind":"intent_digest"}
        }
    });
    drop(cut);
    let prepared =
        crate::attempt::mutation::save_prepare(fixture.roots(), &Fixture::bytes(&input)).unwrap();
    let mut save = prepared.as_json()["save_input"].clone();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let authorization = &mut save["request"]["save_authorization"];
    authorization["original_text"] = json!("Save the observed original-scope product bytes.");
    authorization["source_locator"] = json!("fixture://material-workset-save");
    authorization["issuer_reference"] = json!("human");
    authorization["restrictions"]["original_text"] =
        json!("Preserve the existing scope and observed content.");
    authorization["valid_from_ms"] = json!(now - 1000);
    authorization["expires_at_ms"] = json!(now + 300000);
    let guards = tempfile::tempdir().unwrap();
    let guard = guards.path().join("prohibitions.json");
    std::fs::write(&guard, b"[]").unwrap();
    save["prohibition_sources"] = json!([guard]);
    let saved = mutate("save", &save);
    assert_eq!(mutate("save", &save)["receipt"], saved["receipt"]);
    assert_eq!(
        planning::git_text(root, &["show", "HEAD:src/work_package-0.rs"]),
        "// implemented"
    );
    assert_eq!(
        planning::git_text(
            root,
            &["show", "HEAD:.keelume/materials/work/manifest-input.md"]
        ),
        "saved material input",
    );

    let cut = fixture.cut();
    let input = json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":3,
        "operation_epoch":fixture.operation_epoch(),"project_id":"PROJECT",
        "generation_id":cut.store.generation_id(),"operation_id":fixture.operation(),
        "actor_reference":"worker","attempt_id":id,
        "target_work_package_spec_ref":cut.view.initialized().unwrap().work_package.latest(&data::work_package_id(0)).unwrap().reference(),
        "statement":"Continue after saving the observed product candidate"
    });
    drop(cut);
    let continued =
        crate::attempt::mutation::continuation_prepare(fixture.roots(), &Fixture::bytes(&input))
            .unwrap();
    mutate("continue", &continued.as_json()["request"]);
    let cut = fixture.cut();
    let record = cut.view.initialized().unwrap().attempt.record(&id).unwrap();
    let submit = json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"action":"submit",
        "operation_epoch":fixture.operation_epoch(),"project_id":"PROJECT",
        "generation_id":cut.store.generation_id(),"operation_id":fixture.operation(),
        "attempt_id":id,"actor_reference":"worker","expected":expected(&cut),
        "expected_record_root":record.root(),"expected_binding_root":record.binding_root(),
        "workspace_binding":cut.authority.binding(),"statement":"Submit the saved product with retained draft materials"
    });
    drop(cut);
    mutate("submit", &submit);
    let cut = fixture.cut();
    let record = cut.view.initialized().unwrap().attempt.record(&id).unwrap();
    assert_eq!(record.state(), keelume_model::AttemptState::ReviewPending);
    assert!(record.fixed_candidate().is_some());
    assert_eq!(
        std::fs::read(root.join(".keelume/materials/drafts/before.md")).unwrap(),
        b"draft before Start\n"
    );
    assert_eq!(
        std::fs::read(root.join(".keelume/materials/drafts/after.md")).unwrap(),
        b"draft after Start\n"
    );
    assert!(planning::git_text(root, &["ls-files", "--", ".keelume/materials/drafts"]).is_empty());
    assert_eq!(
        planning::git_text(
            root,
            &["show", "HEAD:.keelume/materials/work/manifest-input.md"]
        ),
        "saved material input"
    );
}

fn prepared_evidence_fixture_with_runtime_b(
    files: &[(&str, &[u8])],
    work_package_count: usize,
    runtime_b: bool,
    dependent_consumer: bool,
    raw_material_directory: Option<&str>,
    delivery_material: Option<&str>,
    workspace: Option<(tempfile::TempDir, tempfile::TempDir)>,
) -> Fixture {
    prepared_evidence_fixture_with_workspace_paths(
        files,
        work_package_count,
        runtime_b,
        dependent_consumer,
        raw_material_directory,
        delivery_material,
        workspace,
        None,
    )
}

/// Genuine approved workspace edit scope, sharing the existing preparation lifecycle.
pub(crate) fn prepared_workspace_edit_fixture(files: &[(&str, &[u8])], paths: &[&str]) -> Fixture {
    let workspace = prepared_material_workspace(|_| {
        files
            .iter()
            .map(|(path, bytes)| ((*path).to_owned(), bytes.to_vec()))
            .collect()
    });
    prepared_evidence_fixture_with_workspace_paths(
        &[],
        1,
        false,
        false,
        None,
        None,
        Some(workspace),
        Some(paths),
    )
}

fn prepared_evidence_fixture_with_workspace_paths(
    files: &[(&str, &[u8])],
    work_package_count: usize,
    runtime_b: bool,
    dependent_consumer: bool,
    raw_material_directory: Option<&str>,
    delivery_material: Option<&str>,
    workspace: Option<(tempfile::TempDir, tempfile::TempDir)>,
    ordinary_paths: Option<&[&str]>,
) -> Fixture {
    use crate::test_support::planning;
    assert!(
        (1..=2).contains(&work_package_count),
        "bounded controlled fixture"
    );
    let mut plan = data::plan_with_work_packages(work_package_count, None, Vec::new());
    if !dependent_consumer {
        plan.execution_dependencies.clear();
    }
    plan.selected_frontier = (0..work_package_count).map(data::work_package_id).collect();
    let fixture = Fixture::with_plan_seed_operation(
        support::with_responsibilities(plan),
        None,
        false,
        991_000,
        None,
        PlanSeedFlow::Prepared,
        workspace,
    );
    for index in 0..work_package_count {
        let work_package = data::work_package_id(index);
        let mut draft = fixture.next_work_package_for(&work_package, false);
        let mut allowed_paths = ordinary_paths
            .map(|paths| {
                paths
                    .iter()
                    .map(|path| (*path).to_owned())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_else(|| vec![format!("src/work_package-{index}.rs")]);
        if let Some(path) = delivery_material {
            allowed_paths.push(path.to_owned());
        }
        draft["candidate"]["allowed_paths"] = json!(allowed_paths);
        let raw_rules = raw_material_directory
            .into_iter()
            .map(|path| json!({"kind":"directory","path":path}))
            .collect::<Vec<_>>();
        draft["candidate"]["workset_policy"] = json!({"version":1,"profile":"none",
        "effective_rules":raw_rules,"canonical_projection":"verified-authority-v1"});
        if runtime_b {
            draft["risk"] = json!({
                "flags":["false_green","runtime"],
                "rationale":"Receipt correctness and Runtime B's native behavior and source results require false-green and runtime review"
            });
        }
        let (b_tier, b_procedure) = if runtime_b {
            (
                "runtime",
                "Observe native behavior and source results through the complete adapter capture",
            )
        } else {
            (
                "targeted",
                "Verify distinct complete adapter assertion coverage",
            )
        };
        draft["candidate"]["verifications"] = json!([
            {"id":"V-A","acceptance_ids":["AC-1"],"tier":"targeted","procedure":"Verify actual native assertions and controlled capture"},
            {"id":"V-B","acceptance_ids":["AC-1"],"tier":b_tier,"procedure":b_procedure}
        ]);
        for scenario in draft["candidate"]["behavior_contract"]["scenarios"]
            .as_array_mut()
            .unwrap()
        {
            scenario["verification_ids"] = json!(["V-A", "V-B"]);
        }
        for interaction in draft["candidate"]["behavior_contract"]["interactions"]["interactions"]
            .as_array_mut()
            .unwrap()
        {
            interaction["verification_ids"] = json!(["V-A", "V-B"]);
        }
        for binding in draft["milestone_bindings"].as_array_mut().unwrap() {
            binding["verification_ids"] = json!(["V-A", "V-B"]);
        }
        fixture.work_package("save", &draft).unwrap();
        let frozen = fixture.next_work_package_for(&work_package, true);
        if runtime_b {
            // Freeze must inherit the admitted risk, not recreate the default.
            assert_eq!(frozen["risk"]["flags"], json!(["false_green", "runtime"]));
            assert_eq!(frozen["risk"], draft["risk"]);
        }
        fixture.work_package("freeze", &frozen).unwrap();
        fixture.pass_work_package_reviews_for(&work_package);
        let approval = fixture.work_package_approval_for(
            &work_package,
            "human-work_package-owner",
            fixture.human_work_package_decision("human-work_package-owner", "direct", Value::Null),
        );
        if runtime_b {
            assert_eq!(approval["risk"]["flags"], json!(["false_green", "runtime"]));
            assert_eq!(approval["risk"], frozen["risk"]);
        }
        fixture.work_package("approve", &approval).unwrap();
        // Read the actual approved original, independently of producer fields.
        let approved_cut = fixture.cut();
        let approved_record = approved_cut
            .view
            .initialized()
            .unwrap()
            .work_package
            .latest(&work_package)
            .unwrap();
        if runtime_b {
            let approved_risk = json!(approved_record.risk());
            assert_eq!(approved_risk["flags"], json!(["false_green", "runtime"]));
            assert_eq!(approved_risk, approval["risk"]);
        }
        let approved = approved_record.candidate();
        assert_eq!(approved.state, DeclarationState::Approved);
        assert!(
            approved_cut
                .view
                .initialized()
                .unwrap()
                .attempt
                .current_for_work_package(&work_package)
                .is_none()
        );
        let actual_tiers = approved
            .verifications
            .iter()
            .map(|definition| (definition.id.as_str(), definition.tier))
            .collect::<Vec<_>>();
        if runtime_b {
            assert_eq!(
                actual_tiers,
                vec![
                    ("V-A", keelume_model::VerificationTier::Targeted),
                    ("V-B", keelume_model::VerificationTier::Runtime),
                ]
            );
        } else {
            assert_eq!(
                actual_tiers,
                vec![
                    ("V-A", keelume_model::VerificationTier::Targeted),
                    ("V-B", keelume_model::VerificationTier::Targeted),
                ]
            );
        }
    }
    let root = fixture.root.path();
    std::fs::create_dir_all(root.join("src")).unwrap();
    for index in 0..work_package_count {
        std::fs::write(
            root.join(format!("src/work_package-{index}.rs")),
            b"// original\n",
        )
        .unwrap();
    }
    let mut paths = vec!["add", "--", ".keelume", "src"];
    for (path, bytes) in files {
        let target = root.join(path);
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(target, bytes).unwrap();
        paths.push(path);
    }
    planning::git(root, &paths);
    planning::git(
        root,
        &["commit", "-qm", "Commit controlled Evidence prerequisites"],
    );
    if let Some(implementation) = &fixture.implementation {
        assert!(planning::git_text(implementation.path(), &["status", "--porcelain"]).is_empty());
        let canonical_head = planning::head(root);
        planning::git(
            implementation.path(),
            &["merge", "--ff-only", canonical_head.as_str()],
        );
        assert_eq!(planning::head(implementation.path()), canonical_head);
        assert!(planning::git_text(implementation.path(), &["status", "--porcelain"]).is_empty());
    }
    fixture
}

pub(crate) fn submitted_evidence_fixture(
    files: &[(&str, &[u8])],
) -> (Fixture, keelume_model::AttemptId) {
    let fixture = prepared_evidence_fixture(files, 1);
    let roots = fixture.roots();
    submit_prepared_evidence_fixture(fixture, roots)
}

pub(crate) fn submit_prepared_evidence_fixture(
    fixture: Fixture,
    roots: crate::OpenRequest,
) -> (Fixture, keelume_model::AttemptId) {
    use crate::test_support::planning;
    use keelume_engine::attempt::live::AttemptCurrentCutV1;
    let root = roots.implementation_root.as_path();
    let expected = |cut: &crate::planning::service::CurrentPlanSourceV2| {
        AttemptCurrentCutV1::from_roots(
            cut.view.source.profile(),
            cut.view.source.cut().last_sequence,
            cut.view.source.cut().last_digest.clone().unwrap(),
            &cut.view.initialized().unwrap().roots(),
        )
        .unwrap()
    };
    let id = keelume_model::AttemptId::new("EVIDENCE-A").unwrap();
    let cut = crate::planning::service::CurrentPlanSourceV2::open(&roots).unwrap();
    assert!(
        cut.view
            .initialized()
            .unwrap()
            .attempt
            .current_for_work_package(&data::work_package_id(0))
            .is_none()
    );
    let start = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":3,"operation_epoch":fixture.operation_epoch(),"action":"start",
        "project_id":"PROJECT","generation_id":cut.store.generation_id(),"operation_id":fixture.operation(),
        "attempt_id":id,"work_package_spec_ref":cut.view.initialized().unwrap().work_package.latest(&data::work_package_id(0)).unwrap().reference(),
        "actor_reference":"worker","implementer_reference":"worker","expected":expected(&cut),
        "workspace_binding":cut.authority.binding(),"expected_delivery_base":cut.authority.binding().base_commit,
        "continue_from":null,"statement":"Implement the controlled Evidence fixture","implementation_successor_from":null});
    drop(cut);
    crate::attempt::mutation::execute_current_json(roots.clone(), "start", &Fixture::bytes(&start))
        .unwrap();
    std::fs::write(root.join("src/work_package-0.rs"), b"// implemented\n").unwrap();
    planning::git(root, &["add", "--", "src/work_package-0.rs"]);
    planning::git(
        root,
        &["commit", "-qm", "Implement the submitted fixture candidate"],
    );
    let cut = crate::planning::service::CurrentPlanSourceV2::open(&roots).unwrap();
    let record = cut.view.initialized().unwrap().attempt.record(&id).unwrap();
    let submit = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"operation_epoch":fixture.operation_epoch(),"action":"submit",
        "project_id":"PROJECT","generation_id":cut.store.generation_id(),"operation_id":fixture.operation(),
        "attempt_id":id,"actor_reference":"worker","expected":expected(&cut),
        "expected_record_root":record.root(),"expected_binding_root":record.binding_root(),
        "workspace_binding":cut.authority.binding(),"statement":"Submit the complete native and adapter fixture candidate"});
    drop(cut);
    crate::attempt::mutation::execute_current_json(
        roots.clone(),
        "submit",
        &Fixture::bytes(&submit),
    )
    .unwrap();
    let cut = crate::planning::service::CurrentPlanSourceV2::open(&roots).unwrap();
    assert_eq!(
        cut.view
            .initialized()
            .unwrap()
            .attempt
            .record(&id)
            .unwrap()
            .state(),
        keelume_model::AttemptState::ReviewPending
    );
    drop(cut);
    (fixture, id)
}

#[test]
fn controlled_saves_preserve_cold_history_checkpoint_abort_and_terminal_exact() {
    current_continuation_history(true);
}

// Read the persisted locators from actual bindings in the existing lifecycle.
// This is a WorkPackage-provider assertion, never D Start or Accepted evidence.
fn assert_binding_approved_ancestry(roots: &crate::OpenRequest, id: &keelume_model::AttemptId) {
    let (store, mut view) =
        crate::read_view::acquisition::open_current_source(&roots.canonical_root).unwrap();
    let owners = view.initialized().unwrap().clone();
    let record = owners.attempt.record(id).unwrap();
    let origin = record.origin_work_package_approval_original();
    let effective = record.effective_work_package_approval_original();
    let before = view
        .acquire_historical_work_package_approval_original(
            &store,
            origin.provenance(),
            origin.approval_coordinate(),
            origin.source_cut(),
        )
        .unwrap();
    let target = view
        .acquire_historical_work_package_approval_original(
            &store,
            effective.provenance(),
            effective.approval_coordinate(),
            effective.source_cut(),
        )
        .unwrap();
    let relation = owners
        .work_package
        .approved_ancestry_originals(&before, &target)
        .unwrap()
        .expect("original and effective bindings retain their genuine Approved ancestry");
    assert!(relation.matches_originals(&before, &target));
    assert_ne!(
        before.record().reference(),
        target.record().reference(),
        "this existing lifecycle has actually continued to a later Approved binding"
    );
    assert!(!relation.matches_originals(&target, &before));
    assert!(
        owners
            .work_package
            .approved_ancestry_originals(&target, &before)
            .unwrap()
            .is_none()
    );
    let qualified = owners
        .work_package
        .qualified_approval(&owners.planning, record.work_package_id())
        .unwrap();
    if let Some(qualified) = qualified {
        // Original provenance can belong to an older Plan selection occurrence.
        // A matching ref alone cannot refresh that provenance into authority.
        let expected = qualified.approved_ref() == target.record().reference()
            && qualified.start_provenance() == target.provenance();
        assert_eq!(
            relation.matches_qualified_target(&qualified, &target),
            expected
        );
    }
    store.check_current_v2(&view.source).unwrap();
}

fn current_continuation_history(with_saves: bool) {
    use crate::test_support::planning;
    use keelume_engine::attempt::live::{AttemptCurrentCutV1, AttemptCurrentV2};
    let mut incremental_events = Vec::new();
    let mut plan = data::plan_with_work_packages(if with_saves { 2 } else { 1 }, None, Vec::new());
    if with_saves {
        plan.execution_dependencies.clear();
        plan.selected_frontier = vec![data::work_package_id(0), data::work_package_id(1)];
    }
    let plan = support::with_responsibilities(plan);
    let fixture = Fixture::with_plan(plan.clone());
    let mut draft = fixture.next_work_package(false);
    draft["candidate"]["workset_policy"] = json!({"version":1,"profile":"none",
        "effective_rules":[],"canonical_projection":"verified-authority-v1"});
    fixture.work_package("save", &draft).unwrap();
    let approve = |materialize_attempt: bool| {
        fixture
            .work_package("freeze", &fixture.next_work_package(true))
            .unwrap();
        if materialize_attempt {
            pass_reviews_and_materialize_attempt_base(&fixture);
        } else {
            fixture.pass_work_package_reviews();
        }
        let approval = fixture.work_package_approval(
            "human-work_package-owner",
            fixture.human_work_package_decision("human-work_package-owner", "direct", Value::Null),
        );
        match fixture.work_package("approve", &approval) {
            Ok(_) => {}
            Err(error) => {
                // Approving a successor legitimately invalidates the old
                // binding's automatic lease publication after durable commit.
                let error = json!(error);
                assert_eq!(
                    error["committed"]["publication"], "recovery_required",
                    "{error}"
                );
                assert_eq!(
                    fixture.query(&approval).unwrap()["receipt"],
                    error["committed"]["receipt"]
                );
            }
        }
    };
    approve(false);
    if with_saves {
        let work_package = data::work_package_id(1);
        let mut draft = fixture.next_work_package_for(&work_package, false);
        draft["candidate"]["allowed_paths"] = json!(["src/work_package-1.rs"]);
        draft["candidate"]["workset_policy"] = json!({"version":1,"profile":"none",
            "effective_rules":[],"canonical_projection":"verified-authority-v1"});
        fixture.work_package("save", &draft).unwrap();
        fixture
            .work_package(
                "freeze",
                &fixture.next_work_package_for(&work_package, true),
            )
            .unwrap();
        fixture.pass_work_package_reviews_for(&work_package);
        fixture
            .work_package(
                "approve",
                &fixture.work_package_approval_for(
                    &work_package,
                    "human-work_package-owner",
                    fixture.human_work_package_decision(
                        "human-work_package-owner",
                        "direct",
                        Value::Null,
                    ),
                ),
            )
            .unwrap();
    }
    // Start is legitimately carried from P into Q. The subsequent scope-only
    // successor is approved under Q without changing the Attempt's selected
    // Plan. Original approval provenance must not be confused with that Plan.
    let mut carried_plan = plan;
    carried_plan.id = keelume_model::PlanId::new("Q").unwrap();
    fixture.publish_distinct_plan(&carried_plan);
    fixture.decide_named_plan("Q", 3, true);
    {
        let cut = fixture.cut();
        let owners = cut.view.initialized().unwrap();
        let qualified = owners
            .work_package
            .qualified_approval(&owners.planning, &data::work_package_id(0))
            .unwrap()
            .unwrap();
        assert_eq!(
            qualified.kind(),
            WorkPackageQualificationKindV1::CarriedUnchanged
        );
        assert_eq!(qualified.origin_plan_ref().plan_id.as_str(), "P");
        assert_eq!(qualified.selected_plan_ref().plan_id.as_str(), "Q");
    }
    let root = fixture.root.path();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(root.join("src/work_package-0.rs"), b"// original\n").unwrap();
    if with_saves {
        std::fs::write(
            root.join("src/work_package-1.rs"),
            b"// independent original\n",
        )
        .unwrap();
        planning::git(root, &["add", "--", "src/work_package-1.rs"]);
    }
    planning::git(root, &["add", "--", ".keelume", "src/work_package-0.rs"]);
    planning::git(
        root,
        &["commit", "-qm", "Save genuine Approved prerequisites"],
    );
    let expected = |cut: &crate::planning::service::CurrentPlanSourceV2| {
        AttemptCurrentCutV1::from_roots(
            cut.view.source.profile(),
            cut.view.source.cut().last_sequence,
            cut.view.source.cut().last_digest.clone().unwrap(),
            &cut.view.initialized().unwrap().roots(),
        )
        .unwrap()
    };
    let cut = fixture.cut();
    let original_markdown = cut
        .view
        .initialized()
        .unwrap()
        .work_package
        .latest(&data::work_package_id(0))
        .unwrap()
        .artifact()
        .markdown_body
        .clone();
    let start = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":3,"operation_epoch":fixture.operation_epoch(),"action":"start",
        "project_id":"PROJECT","generation_id":cut.store.generation_id(),"operation_id":fixture.operation(),
        "attempt_id":"SCOPE-A","work_package_spec_ref":cut.view.initialized().unwrap().work_package.latest(&data::work_package_id(0)).unwrap().reference(),
        "actor_reference":"worker","implementer_reference":"worker","expected":expected(&cut),
        "workspace_binding":cut.authority.binding(),"expected_delivery_base":cut.authority.binding().base_commit,
        "continue_from":null,"statement":"Implement the original commitment","implementation_successor_from":null});
    drop(cut);
    let mutate = |action: &str, request: &Value| {
        crate::attempt::mutation::execute_current_json(
            fixture.roots(),
            action,
            &Fixture::bytes(request),
        )
        .map(|output| output.as_json().clone())
    };
    mutate("start", &start).unwrap();
    if with_saves {
        let cut = fixture.cut();
        let mut other = start.clone();
        other["attempt_id"] = json!("OTHER-B");
        other["operation_id"] = json!(fixture.operation());
        other["actor_reference"] = json!("other-worker");
        other["implementer_reference"] = json!("other-worker");
        other["work_package_spec_ref"] = json!(
            cut.view
                .initialized()
                .unwrap()
                .work_package
                .latest(&data::work_package_id(1))
                .unwrap()
                .reference()
        );
        other["expected"] = json!(expected(&cut));
        drop(cut);
        mutate("start", &other).unwrap();
    }
    let id = keelume_model::AttemptId::new("SCOPE-A").unwrap();
    let progress = |action: &str| {
        let cut = fixture.cut();
        let record = cut.view.initialized().unwrap().attempt.record(&id).unwrap();
        let mut request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"operation_epoch":fixture.operation_epoch(),"action":action,
            "project_id":"PROJECT","generation_id":cut.store.generation_id(),"operation_id":fixture.operation(),
            "attempt_id":id,"actor_reference":"worker","expected":expected(&cut),
            "expected_record_root":record.root(),"expected_binding_root":record.binding_root(),
            "workspace_binding":cut.authority.binding()});
        if action == "checkpoint" {
            request["summary"] = json!("Retain unfinished work");
            request["unfinished_responsibilities"] = json!(["Complete remaining work"]);
            request["evidence_limits"] = json!(["No independent acceptance claimed"]);
            request["contributions"] = json!([{"declared_reference":"contributor","role":"contributor",
                "source_operation_epoch":request["operation_epoch"],"source_operation_id":request["operation_id"],"target":{"kind":"attempt","attempt_id":id}}]);
        } else {
            request["statement"] = json!("Submit the complete cumulative candidate");
        }
        request
    };
    let checkpoint0 = progress("checkpoint");
    let checkpoint0_result = mutate("checkpoint", &checkpoint0).unwrap();
    if with_saves {
        observe_attempt_increment(&fixture, &checkpoint0, &mut incremental_events);
    }
    let checkpoint_before_continue =
        if with_saves {
            assert_ordinary_attempt_retirement(
                &fixture,
                &checkpoint0,
                &checkpoint0_result["receipt"],
                false,
            );
            retire_twice_before_saving_current_attempts(&fixture);
            assert_ordinary_attempt_retirement(
                &fixture,
                &checkpoint0,
                &checkpoint0_result["receipt"],
                true,
            );
            let retired = fixture.cut();
            assert_eq!(
                retired
                    .view
                    .initialized()
                    .unwrap()
                    .attempt
                    .record(&id)
                    .unwrap()
                    .as_json()["checkpoint"]["request"],
                checkpoint0,
                "physical retirement preserves the original checkpoint facts"
            );
            let retirement_cut = retired.view.source.cut().last_sequence;
            drop(retired);
            // The boundary witness below needs a retained completed T and its
            // actual P. The original checkpoint/Start results were retired above.
            // Both new checkpoints run before the scope successor invalidates this binding.
            let checkpoint_p = progress("checkpoint");
            mutate("checkpoint", &checkpoint_p).unwrap();
            observe_attempt_increment(&fixture, &checkpoint_p, &mut incremental_events);
            let checkpoint_t = progress("checkpoint");
            mutate("checkpoint", &checkpoint_t).unwrap();
            observe_attempt_increment(&fixture, &checkpoint_t, &mut incremental_events);
            let cut = fixture.cut();
            let event = |request: &Value| {
                let key = keelume_engine::attempt::live::AttemptCurrentRequestV1::from_json(
                    &Fixture::bytes(request),
                )
                .unwrap()
                .operation_key();
                cut.store
                    .lookup_current_operation_v2(
                        &cut.view.source,
                        &keelume_model::event::OperationAddress::Public(key),
                    )
                    .unwrap()
                    .expect("post-retirement checkpoint must retain its real event")
            };
            let predecessor = event(&checkpoint_p);
            let target = event(&checkpoint_t);
            let demand = keelume_engine::attempt::live::AttemptEventReadV1::from_payload(
                cut.view.source.profile(),
                target.payload(),
            )
            .unwrap();
            assert!(predecessor.event().sequence > retirement_cut);
            assert_eq!(
                demand.predecessor().unwrap().coordinate().operation_id(),
                &predecessor.event().operation_id
            );
            assert!(cut.view.initialized().unwrap().attempt.current_event_seed(
            cut.view.source.profile(), target.event(), target.payload(),
        ).unwrap().is_some());
            cut.ensure_current().unwrap();
            checkpoint_t
        } else {
            checkpoint0
        };
    let cold = || {
        let cut = fixture.cut();
        let owners = cut.view.initialized().unwrap();
        // The same original base remains needed in InProgress, ReviewPending
        // and Aborted. Multiple current WorkPackages deduplicate it; Save candidates
        // do not become additional retirement projection roots.
        assert_eq!(
            json!(owners.attempt.retirement_delivery_bases_v1()),
            json!([start["expected_delivery_base"]])
        );
        let (state, contents) = owners.attempt.owner_state_with_contents().unwrap();
        let restored = AttemptCurrentV2::from_owner_state(
            cut.view.source.profile(),
            owners.bootstrap.project(),
            cut.store.generation_id(),
            cut.view.source.cut().last_sequence,
            &state,
            &contents,
            keelume_engine::attempt::live::AttemptHistoryFactsV1::new(&owners.work_package),
        )
        .unwrap();
        assert_eq!(restored.root(), owners.attempt.root());
        assert_eq!(
            restored.retirement_delivery_bases_v1(),
            owners.attempt.retirement_delivery_bases_v1()
        );
        assert_eq!(
            restored.record(&id).unwrap().as_json(),
            owners.attempt.record(&id).unwrap().as_json()
        );
        restored.record(&id).unwrap().as_json()
    };
    let before = cold();
    let successor = |path: &str| {
        let mut next = fixture.next_work_package(false);
        // Definition locators are Plan-namespaced. Rebind the same complete
        // definition-to-V-1 contents through the actual Q preparation context.
        let preparation = fixture
            .work_package("preparation-context", &fixture.work_package_selector(false))
            .unwrap();
        next["milestone_bindings"] = json!(preparation["facts"]["formal_context"]
            ["responsibilities"]["definitions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|definition| json!({"definition_id":definition["id"],"verification_ids":["V-1"]}))
            .collect::<Vec<_>>());
        next["candidate"]["allowed_paths"]
            .as_array_mut()
            .unwrap()
            .push(json!(path));
        next["markdown_body"] = json!(original_markdown);
        if !with_saves && path == "tests" {
            let before = fixture.authority_bytes();
            let prepared = fixture.work_package("commitment-prepare", &next).unwrap();
            assert_eq!(
                prepared["continuation_requirements"]["selected_plan"]["plan_id"],
                "Q"
            );
            assert_eq!(
                continuation_basis(&prepared, "mechanical_scope_only")["comparison"],
                "no_known_content_mismatch"
            );
            assert_eq!(
                continuation_basis(&prepared, "direct_reviewed_method")["comparison"],
                "incompatible_at_observed_candidate"
            );
            let mut changed_markdown = next.clone();
            changed_markdown["markdown_body"] = json!("Changed method plus expanded scope");
            let rejected = fixture
                .work_package("commitment-prepare", &changed_markdown)
                .unwrap();
            assert!(
                continuation_basis(&rejected, "mechanical_scope_only")["conditions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|row| row["condition"] == "markdown"
                        && row["status"] == "mismatch"
                        && row["field_path"] == "/markdown_body")
            );
            assert_eq!(fixture.authority_bytes(), before);
        }
        fixture.work_package("save", &next).unwrap();
        approve(with_saves && path == "examples");
    };
    successor("tests");
    let prepare_input = || {
        let cut = fixture.cut();
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":3,"operation_epoch":fixture.operation_epoch(),"project_id":"PROJECT",
            "generation_id":cut.store.generation_id(),"operation_id":fixture.operation(),"actor_reference":"worker",
            "attempt_id":id,"target_work_package_spec_ref":cut.view.initialized().unwrap().work_package.latest(&data::work_package_id(0)).unwrap().reference(),
            "statement":"Continue under the genuine scope-only successor"})
    };
    let prepare = |request: &Value| {
        crate::attempt::mutation::continuation_prepare(fixture.roots(), &Fixture::bytes(request))
            .map(|output| output.as_json().clone())
    };
    let input = prepare_input();
    std::fs::write(root.join("src/work_package-0.rs"), b"// unsaved\n").unwrap();
    assert!(
        prepare(&input).is_err(),
        "dirty work cannot pass clean continuation"
    );
    std::fs::write(root.join("src/work_package-0.rs"), b"// original\n").unwrap();
    std::fs::create_dir_all(root.join("tests")).unwrap();
    std::fs::write(root.join("tests/new.rs"), b"// not yet authorized\n").unwrap();
    assert!(
        prepare(&input).is_err(),
        "new scope cannot authorize existing out-of-scope work"
    );
    planning::git(root, &["add", "--", "tests/new.rs"]);
    planning::git(
        root,
        &[
            "commit",
            "-qm",
            "Negative control: outside the original scope",
        ],
    );
    assert!(
        prepare(&input).is_err(),
        "a clean commit in the expanded scope is still outside the old binding"
    );
    std::fs::remove_file(root.join("tests/new.rs")).unwrap();
    planning::git(root, &["add", "--", "tests/new.rs"]);
    planning::git(
        root,
        &["commit", "-qm", "Restore zero cumulative product diff"],
    );
    // The same genuine carried Approved fixture also exercises retained Save
    // transitions before later checkpoints, bindings, Submit and recovery Abort.
    let mut saved_requests: Vec<(Value, Value)> = Vec::new();
    if with_saves {
        // Establish B's ordinary lease before enabling programs whose
        // non-execution is asserted only for controlled Save acquisition.
        crate::workspace_edit::issue_lease(
            fixture.roots(),
            &Fixture::bytes(&json!({
                "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"project_id":"PROJECT",
                "generation_id":start["generation_id"],"actor_reference":"other-worker",
                "attempt_id":"OTHER-B","ttl_ms":300_000})),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        let external = tempfile::tempdir().unwrap();
        let marker = external.path().join("executed");
        let script = external.path().join("program");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nprintf executed > '{}'\nexit 0\n",
                marker.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let attributes = external.path().join("attributes");
        std::fs::write(&attributes, b".keelume/segments-v1/*.jsonl filter=trap\n").unwrap();
        planning::git(
            root,
            &["config", "core.fsmonitor", script.to_str().unwrap()],
        );
        planning::git(
            root,
            &[
                "config",
                "core.attributesFile",
                attributes.to_str().unwrap(),
            ],
        );
        planning::git(
            root,
            &["config", "filter.trap.clean", script.to_str().unwrap()],
        );
        let guard = external.path().join("prohibitions.json");
        std::fs::write(&guard, b"[]").unwrap();
        let mut pending_retirement = None;
        for content in [
            b"// first controlled save\n".as_slice(),
            b"// second controlled save\n".as_slice(),
        ] {
            std::fs::write(root.join("src/work_package-0.rs"), content).unwrap();
            let cut = fixture.cut();
            let prepared = crate::attempt::mutation::save_prepare(fixture.roots(), &Fixture::bytes(&json!({
                "protocol":keelume_model::NG_PROTOCOL,"schema_version":3,"operation_epoch":fixture.operation_epoch(),"project_id":"PROJECT",
                "generation_id":cut.store.generation_id(),"operation_id":fixture.operation(),
                "actor_reference":"worker","attempt_id":id,
                "target_work_package_spec_ref":cut.view.initialized().unwrap().work_package.latest(&data::work_package_id(0)).unwrap().reference(),
                "paths":["src/work_package-0.rs"],
                "metadata":{"author":{"name":"Save witness","email":"save@example.invalid","seconds_since_epoch":1700000000,"utc_offset_minutes":0},
                    "committer":{"name":"Save witness","email":"save@example.invalid","seconds_since_epoch":1700000000,"utc_offset_minutes":0},
                    "message":"Retain the observed old-scope work","intent_digest":{"kind":"intent_digest"}}
            }))).unwrap();
            drop(cut);
            let mut input = prepared.as_json()["save_input"].clone();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64;
            let auth = &mut input["request"]["save_authorization"];
            auth["original_text"] = json!("Save only the observed original-scope bytes.");
            auth["source_locator"] = json!("fixture://retained-save");
            auth["issuer_reference"] = json!("human");
            auth["restrictions"]["original_text"] =
                json!("No editing, expanded scope or ordinary lease.");
            auth["valid_from_ms"] = json!(now - 1000);
            auth["expires_at_ms"] = json!(now + 300000);
            use keelume_engine::attempt::live::save::request::AttemptSaveRequestV1;
            let original =
                AttemptSaveRequestV1::from_json(&Fixture::bytes(&input["request"])).unwrap();
            let mut changed = input["request"].clone();
            changed["save_authorization"]["original_text"] = json!("A different declaration.");
            assert_ne!(
                original.intent_digest().unwrap(),
                AttemptSaveRequestV1::from_json(&Fixture::bytes(&changed))
                    .unwrap()
                    .intent_digest()
                    .unwrap()
            );
            changed = input["request"].clone();
            changed["metadata"]["intent_digest"] = json!({"kind":"candidate_commit"});
            assert!(AttemptSaveRequestV1::from_json(&Fixture::bytes(&changed)).is_err());
            assert!(!marker.exists(), "save-prepare ran a configured program");
            input["prohibition_sources"] = json!([guard]);
            if saved_requests.is_empty() {
                let mut expired = input.clone();
                expired["request"]["save_authorization"]["expires_at_ms"] = json!(now);
                let error = json!(mutate("save", &expired).unwrap_err());
                assert_eq!(error["code"], "human_confirmation_required");
                assert!(!marker.exists(), "rejected Save ran a configured program");
                // A's scope-only Save may coexist with B's normal lease. An
                // intent-only interruption must invalidate B by owner source,
                // even though no runtime or Git effect has run yet.
                let lease = crate::runtime::acquire_snapshot(&fixture.roots())
                    .unwrap()
                    .lease
                    .unwrap();
                let runtime = || {
                    let (barrier, bundle) = crate::runtime::runtime_paths(root);
                    (
                        std::fs::read(barrier).unwrap(),
                        std::fs::read(bundle).unwrap(),
                    )
                };
                let runtime_before = runtime();
                let git_head = planning::git_text(root, &["rev-parse", "HEAD"]);
                let index_before = std::fs::read(root.join(".git/index")).unwrap();
                let before_record = cold();
                let before_sequence = fixture.cut().view.source.cut().last_sequence;
                crate::mutation::fail_after_save_intent_once();
                let interrupted = json!(mutate("save", &input).unwrap_err());
                assert!(
                    !marker.exists(),
                    "intent-only Save ran a configured program"
                );
                assert_eq!(interrupted["code"], "pending_recovery");
                assert!(interrupted["committed"].is_null());
                assert_eq!(runtime(), runtime_before);
                assert_eq!(planning::git_text(root, &["rev-parse", "HEAD"]), git_head);
                assert_eq!(
                    std::fs::read(root.join(".git/index")).unwrap(),
                    index_before
                );
                let pending_cut = fixture.cut();
                assert_eq!(
                    pending_cut.view.source.cut().last_sequence,
                    before_sequence + 1
                );
                assert_eq!(
                    pending_cut
                        .view
                        .initialized()
                        .unwrap()
                        .attempt
                        .record(&id)
                        .unwrap()
                        .as_json(),
                    before_record
                );
                assert_attempt_retirement_boundary_with_pending_save(&fixture, &pending_cut, &id);
                drop(pending_cut);
                let revoked = crate::runtime::acquire_snapshot(&fixture.roots())
                    .err()
                    .unwrap();
                assert_eq!(revoked.code(), "context_revoked");
                assert_eq!(revoked.stage(), Some("runtime_current_attempt"));
                // The unchanged serialized pair retains its original TTL.
                assert_eq!(runtime(), runtime_before);
                assert!(lease.expires_at_ms() > lease.issued_at_ms());
                let key = json!({"generation_id":start["generation_id"],
                    "operation_epoch":input["request"]["operation_epoch"],"operation_id":input["request"]["operation_id"]});
                let query = |selection: Value| {
                    crate::query::pending_json(
                        fixture.roots(),
                        &Fixture::bytes(&json!({
                    "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"project_id":"PROJECT",
                    "generation_id":start["generation_id"],"selection":selection})),
                    )
                    .unwrap()
                    .as_json()
                    .clone()
                };
                let listed = query(json!({"mode":"list","limit":1,"continuation":null}));
                assert_eq!(listed["result"]["pending"][0]["operation"], key);
                let recovered = query(json!({"mode":"request","operation":key}));
                assert_eq!(recovered["result"]["request"], input["request"]);
                // Capture the genuinely admitted pending state once. Consume
                // this isolated branch only after both normal Saves finish.
                let isolated = tempfile::tempdir().unwrap();
                copy_fixture_tree(root, isolated.path());
                pending_retirement = Some((
                    isolated,
                    input.clone(),
                    recovered["result"]["intent_receipt"].clone(),
                    Fixture::bytes(&recovered["result"]["request"]),
                ));
                let changed = {
                    let mut request = input["request"].clone();
                    request["save_authorization"]["original_text"] = json!("Conflicting intent");
                    request
                };
                assert_eq!(fixture.query(&changed).unwrap()["outcome"], "conflict");
                assert_eq!(
                    fixture.query(&input["request"]).unwrap()["outcome"],
                    "pending_recovery"
                );
                assert_eq!(
                    runtime(),
                    runtime_before,
                    "read-only pending queries changed runtime"
                );
                // The current retirement base still requires its then-current
                // Approved raw. Here isolate the tail intent's own authority
                // chunk; the copied B helper tests historical raw retirement.
                // Keep live intact and restore this synthetic index afterwards.
                {
                    use keelume_engine::attempt::workspace::AttemptCanonicalContentV2 as Content;
                    use keelume_model::CanonicalSegmentedContentV1 as Segment;
                    let cut = fixture.cut();
                    let intent = cut
                        .store
                        .lookup_current_operation_v2(
                            &cut.view.source,
                            &keelume_model::event::OperationAddress::SaveIntent(
                                original.operation_key(),
                            ),
                        )
                        .unwrap()
                        .expect("the durable Save intent remains in the tail");
                    assert_eq!(intent.event().sequence, before_sequence + 1);
                    let demand = keelume_engine::attempt::live::save::intent::AttemptSaveIntentReadV1::from_payload(
                        cut.view.source.profile(), intent.payload(),
                    ).unwrap();
                    let authority_sequence = demand.proposal().authority_cut().sequence;
                    assert_eq!(authority_sequence, before_sequence);
                    let required = keelume_store::Store::content_chunk_relative_path_v1(
                        demand.authority_reference(),
                        0,
                    )
                    .unwrap();
                    cut.ensure_current().unwrap();
                    drop(cut);
                    planning::git(
                        root,
                        &[
                            "-c",
                            "core.fsmonitor=false",
                            "-c",
                            "core.attributesFile=/dev/null",
                            "add",
                            "-f",
                            "--",
                            ".keelume/project.md",
                            ".keelume/plans",
                            ".keelume/work_packages",
                            ".keelume/current-v3",
                            ".keelume/content-v1",
                            ".keelume/segments-v1",
                        ],
                    );
                    let observe = || {
                        let cut = fixture.cut();
                        let repository =
                            keelume_git::candidate_save::repository::SaveRepositoryV1::observe(
                                &cut.authority,
                            )
                            .unwrap();
                        let universe = repository.scan_path_universe(&cut.authority).unwrap();
                        crate::attempt::git_probe::observe_current_save_canonical_for_test(
                            &cut.store,
                            &cut.view.source,
                            cut.view.initialized().unwrap(),
                            &cut.authority,
                            &repository,
                            &universe,
                            &cut.authority.binding().base_commit,
                        )
                        .unwrap()
                    };
                    let complete = observe();
                    let segment = complete
                        .paths
                        .iter()
                        .find_map(
                            |(path, fact)| match fact.index.as_ref()?.content.as_ref()? {
                                Content::Segmented(Segment::SegmentPrefix { prefix })
                                    if prefix.through.sequence == before_sequence + 1 =>
                                {
                                    Some(path.clone())
                                }
                                _ => None,
                            },
                        )
                        .expect("index includes the durable intent");
                    assert!(
                        complete.paths[&segment]
                            .live
                            .as_ref()
                            .unwrap()
                            .content
                            .is_some()
                    );
                    // Consume the actual stage acquisition, which already
                    // handles ordinary, retirement and carried retirement bases.
                    let bases = complete
                        .paths
                        .values()
                        .filter_map(|fact| match fact.index.as_ref()?.content.as_ref()? {
                            Content::Segmented(Segment::CurrentBase { coordinate, .. }) => {
                                Some(coordinate)
                            }
                            _ => None,
                        })
                        .collect::<Vec<_>>();
                    assert!(!bases.is_empty());
                    assert!(
                        bases
                            .iter()
                            .all(|base| base.cut.sequence < authority_sequence),
                        "all admitted bases precede this exact tail authority cut"
                    );
                    let (head_segment, head_sequence) = complete
                        .paths
                        .iter()
                        .filter_map(|(path, fact)| match fact.head.as_ref()?.content.as_ref()? {
                            Content::Segmented(Segment::SegmentPrefix { prefix }) => {
                                Some((path.clone(), prefix.through.sequence))
                            }
                            _ => None,
                        })
                        .max_by_key(|(_, sequence)| *sequence)
                        .expect("older saved HEAD has its own complete segment prefix");
                    assert!(head_sequence <= before_sequence);
                    assert!(
                        complete.paths[&required]
                            .index
                            .as_ref()
                            .unwrap()
                            .content
                            .is_some()
                    );
                    planning::git(
                        root,
                        &[
                            "-c",
                            "core.fsmonitor=false",
                            "update-index",
                            "--force-remove",
                            "--",
                            required.as_str(),
                        ],
                    );
                    assert!(root.join(required.as_str()).is_file());
                    let missing = observe();
                    assert!(
                        !marker.exists(),
                        "Save stage witness ran a configured program"
                    );
                    assert!(
                        missing.paths[&segment]
                            .index
                            .as_ref()
                            .unwrap()
                            .content
                            .is_none()
                    );
                    assert_eq!(missing.paths[&segment].live, complete.paths[&segment].live);
                    assert_eq!(missing.paths[&segment].head, complete.paths[&segment].head);
                    assert_eq!(missing.paths[&segment].base, complete.paths[&segment].base);
                    assert_eq!(
                        missing.paths[&head_segment].head,
                        complete.paths[&head_segment].head
                    );
                    std::fs::write(root.join(".git/index"), &index_before).unwrap();
                    assert_eq!(runtime(), runtime_before);
                }
                // Lose a required observation after Git has actually completed.
                // The failure must retain effects and allow the same original retry.
                crate::attempt::save::remove_guard_before_canonical(guard.clone());
                let before_root = before_record["record_root"].clone();
                let failed = json!(mutate("save", &input).unwrap_err());
                assert!(
                    !marker.exists(),
                    "interrupted Git Save ran a configured program"
                );
                assert_eq!(failed["code"], "pending_recovery");
                assert!(failed.to_string().contains("save_guard_unavailable"));
                assert_eq!(failed["write_observation"], "may_have_written");
                assert!(failed.to_string().contains("completed_and_synced"));
                assert!(failed.to_string().contains("runtime_remains_revoked"));
                assert_eq!(
                    fixture
                        .cut()
                        .view
                        .initialized()
                        .unwrap()
                        .attempt
                        .record(&id)
                        .unwrap()
                        .as_json()["record_root"],
                    before_root
                );
                let queried = fixture.query(&input["request"]).unwrap();
                assert_eq!(queried["outcome"], "pending_recovery");
                assert_eq!(
                    queried["save_observation"]["observed_effects"]["git"]["state"],
                    "git_complete_needs_sync"
                );
                std::fs::write(&guard, b"[]").unwrap();
            }
            let saved = mutate("save", &input).unwrap();
            assert!(
                !marker.exists(),
                "Save workset/canonical observation ran a configured program"
            );
            assert_eq!(saved["receipt"]["ordinary_write_authorized"], false);
            observe_attempt_increment(&fixture, &input["request"], &mut incremental_events);
            assert_attempt_save_exact_seed(&fixture, &input["request"], true);
            if let Some((older, _)) = saved_requests.first() {
                assert_attempt_save_exact_seed(&fixture, &older["request"], false);
            }
            saved_requests.push((input, saved["receipt"].clone()));
            let restored = cold();
            assert_eq!(restored["binding"], before["binding"]);
            assert_eq!(restored["checkpoint"], before["checkpoint"]);
            assert_eq!(
                restored["saved_candidates"].as_array().unwrap().len(),
                before["saved_candidates"].as_array().unwrap().len() + saved_requests.len()
            );
        }
        for key in ["core.fsmonitor", "core.attributesFile", "filter.trap.clean"] {
            planning::git(root, &["config", "--unset", key]);
        }
        let (isolated, input, intent_receipt, recovered_request_bytes) =
            pending_retirement.unwrap();
        assert_public_pending_save_retirement_and_clone(
            &fixture,
            isolated.path(),
            &input,
            &intent_receipt,
            &recovered_request_bytes,
        );
        assert!(
            !marker.exists(),
            "isolated pending witness ran a configured program"
        );
    }
    // Save has advanced the canonical cut, so Continue uses a fresh proposal.
    let input = if with_saves { prepare_input() } else { input };
    let authority_before = fixture.authority_bytes();
    let proposed = prepare(&input).unwrap();
    assert_eq!(proposed["write_authorized"], false);
    assert_eq!(
        fixture.authority_bytes(),
        authority_before,
        "preparation wrote canonical state"
    );
    let first = proposed["request"].clone();
    let mut wrong = first.clone();
    wrong["actor_reference"] = json!("another-worker");
    assert!(mutate("continue", &wrong).is_err());
    wrong = first.clone();
    wrong["expected_successor_root"] = json!(fixture.operation());
    assert!(mutate("continue", &wrong).is_err());
    assert_eq!(fixture.authority_bytes(), authority_before);
    crate::runtime::fail_next_at("runtime_before_bundle_staging");
    let failed = json!(mutate("continue", &first).unwrap_err());
    assert_eq!(failed["committed"]["publication"], "recovery_required");
    let receipt = failed["committed"]["receipt"].clone();
    let before_exact = fixture.authority_bytes();
    assert_eq!(fixture.query(&first).unwrap()["receipt"], receipt);
    assert_eq!(mutate("continue", &first).unwrap()["receipt"], receipt);
    assert_eq!(
        fixture.authority_bytes(),
        before_exact,
        "Exact repaired publication or appended"
    );
    let mut conflict = first.clone();
    conflict["statement"] = json!("Different intent with the same operation");
    assert!(mutate("continue", &conflict).is_err());
    assert_eq!(fixture.authority_bytes(), before_exact);
    let continued = cold();
    assert_eq!(continued["bindings"].as_array().unwrap().len(), 2);
    assert_eq!(continued["delivery_base"], before["delivery_base"]);
    assert_eq!(continued["baseline_root"], before["baseline_root"]);
    assert_eq!(
        continued["checkpoint"]["request"],
        checkpoint_before_continue
    );
    assert_eq!(
        continued["bindings"][1]["continuation"]["progress"]["cumulative_paths"],
        if with_saves {
            json!(["src/work_package-0.rs"])
        } else {
            json!([])
        }
    );
    crate::workspace_edit::issue_lease(fixture.roots(), &Fixture::bytes(&json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"project_id":"PROJECT","generation_id":start["generation_id"],
        "actor_reference":"worker","attempt_id":id,"ttl_ms":60_000}))).unwrap();
    std::fs::write(
        root.join("src/work_package-0.rs"),
        b"// original scope delivery\n",
    )
    .unwrap();
    let checkpoint1 = progress("checkpoint");
    mutate("checkpoint", &checkpoint1).unwrap();
    if with_saves {
        observe_attempt_increment(&fixture, &checkpoint1, &mut incremental_events);
    }
    planning::git(root, &["add", "--", "src/work_package-0.rs"]);
    planning::git(root, &["commit", "-qm", "Save original scope work"]);
    let checkpoint2 = progress("checkpoint");
    mutate("checkpoint", &checkpoint2).unwrap();
    if with_saves {
        observe_attempt_increment(&fixture, &checkpoint2, &mut incremental_events);
    }
    successor("examples");
    let second = prepare(&prepare_input()).unwrap()["request"].clone();
    let second_receipt = mutate("continue", &second).unwrap();
    assert_eq!(second_receipt["publication"]["status"], "complete");
    let twice = cold();
    assert_eq!(twice["bindings"].as_array().unwrap().len(), 3);
    assert_eq!(twice["checkpoint"]["request"], checkpoint2);
    assert!(
        twice["participant_basis"]["participants"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["declared_reference"] == "contributor")
    );
    let history = fixture.history("attempt", 100, Value::Null).unwrap();
    assert!(history.to_string().contains("attempt_continue"));
    if with_saves {
        let saves = history["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["route"] == "attempt_save")
            .collect::<Vec<_>>();
        assert_eq!(saves.len(), 2);
        for row in saves {
            assert_eq!(row["judgment"]["request_summary"]["action"], "save");
            assert!(row["judgment"].get("request").is_none());
            assert!(!row["judgment"].to_string().contains("raw_index"));
        }
    }

    std::fs::write(
        root.join("tests/permitted.rs"),
        b"// now within the effective binding\n",
    )
    .unwrap();
    planning::git(root, &["add", "--", "tests/permitted.rs"]);
    planning::git(root, &["commit", "-qm", "Use lawfully expanded scope"]);
    let checkpoint3 = progress("checkpoint");
    mutate("checkpoint", &checkpoint3).unwrap();
    if with_saves {
        observe_attempt_increment(&fixture, &checkpoint3, &mut incremental_events);
    }
    assert_eq!(cold()["bindings"].as_array().unwrap().len(), 3);
    let submit = progress("submit");
    mutate("submit", &submit).unwrap();
    let submitted = cold();
    assert_eq!(submitted["state"], "review_pending");
    assert_eq!(
        submitted["candidate"]["base_commit"],
        before["delivery_base"]
    );
    assert_eq!(
        submitted["candidate"]["changed_paths"],
        json!(["src/work_package-0.rs", "tests/permitted.rs"])
    );
    let cut = fixture.cut();
    let record = cut.view.initialized().unwrap().attempt.record(&id).unwrap();
    let abort = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"operation_epoch":fixture.operation_epoch(),"action":"abort",
        "project_id":"PROJECT","generation_id":cut.store.generation_id(),"operation_id":fixture.operation(),
        "attempt_id":id,"actor_reference":"worker","expected":expected(&cut),"expected_record_root":record.root(),
        "mode":"canonical_only_recovery","reason":"Retain the complete scope continuation candidate"});
    drop(cut);
    mutate("recover", &abort).unwrap();
    assert_eq!(cold()["state"], "aborted");
    if !with_saves {
        let before = fixture.authority_bytes();
        let diagnostic = fixture
            .work_package("commitment-prepare", &fixture.next_work_package(false))
            .unwrap();
        assert_eq!(
            diagnostic["continuation_requirements"]["comparison"],
            "not_applicable"
        );
        assert_eq!(
            diagnostic["continuation_requirements"]["observation"]["current_attempt"]["state"],
            "aborted"
        );
        assert_eq!(fixture.authority_bytes(), before);
    }
    if let Some((input, _)) = saved_requests.first() {
        assert_attempt_save_same_stage_content_closure(&fixture, &input["request"]);
    }
    let before_terminal_exact = fixture.authority_bytes();
    for (input, receipt) in saved_requests {
        assert_eq!(
            fixture.query(&input["request"]).unwrap()["receipt"],
            receipt
        );
        assert_eq!(mutate("save", &input).unwrap()["receipt"], receipt);
    }
    assert_eq!(fixture.query(&first).unwrap()["receipt"], receipt);
    assert_eq!(mutate("continue", &first).unwrap()["receipt"], receipt);
    assert_eq!(
        fixture.authority_bytes(),
        before_terminal_exact,
        "terminal Exact changed runtime or authority"
    );
    assert_eq!(
        cold()["state"],
        "aborted",
        "Exact revived a terminal Attempt"
    );
    assert_binding_approved_ancestry(&fixture.roots(), &id);
    if with_saves {
        // Only ordinary branch history and explicitly saved canonical files
        // enter the clone. Private Save pins, runtime and original inodes do not.
        planning::git(root, CANONICAL_HANDOFF_ADD_ARGS);
        // The same-stage closure witness already commits the complete handoff.
        // Commit only when the explicit staging above adds anything further.
        if !planning::git_text(root, &["diff", "--cached", "--name-only"]).is_empty() {
            planning::git(
                root,
                &["commit", "-qm", "Save post-retirement current handoff"],
            );
        }
        let clone_parent = tempfile::tempdir().unwrap();
        let clone = clone_parent.path().join("consumer");
        planning::git(
            root,
            &[
                "clone",
                "--no-local",
                "-q",
                root.to_str().unwrap(),
                clone.to_str().unwrap(),
            ],
        );
        assert!(
            planning::git_text(
                &clone,
                &[
                    "for-each-ref",
                    "--format=%(refname)",
                    "refs/cpb/save-candidates/"
                ]
            )
            .trim()
            .is_empty()
        );
        let roots = crate::OpenRequest {
            canonical_root: clone.clone(),
            implementation_root: clone.clone(),
        };
        let runtime = clone.join(".keelume/.runtime");
        assert!(!runtime.exists());
        let probe = keelume_store::fsops::StoreIoProbe::start(&runtime).unwrap();
        crate::project::status(roots.clone()).unwrap();
        let clone_validation = crate::project::validate(roots.clone()).unwrap();
        assert_binding_approved_ancestry(&roots, &id);
        // Canonical current reads work without the derived locator. An
        // operation query refuses until explicit repair; it cannot imply Missing.
        assert!(
            crate::planning::api::query_operation_json(roots.clone(), &Fixture::bytes(&first))
                .is_err()
        );
        assert!(!runtime.exists());
        assert_eq!(probe.snapshot().write_chunks, 0);
        assert_eq!(probe.snapshot().sync_attempts, 0);
        drop(probe);
        let rebuild = json!({
            "protocol":keelume_model::NG_PROTOCOL,
            "generation_id":clone_validation.as_json()["generation_id"],
            "expected_last_sequence":clone_validation.as_json()["read_prefix"]["last_sequence"],
            "expected_last_digest":clone_validation.as_json()["read_prefix"]["last_digest"],
            "confirmation":"rebuild_cache"
        });
        let rebuilt = crate::recovery::mutation::RecoverySessionV1::open(&clone)
            .unwrap()
            .execute(
                crate::recovery::mutation::RecoveryMutationV1::CacheRebuild,
                &Fixture::bytes(&rebuild),
            )
            .unwrap();
        assert_eq!(rebuilt.as_json()["locator"], "rebuilt");
        assert_eq!(rebuilt.as_json()["domain_mutation"], false);
        assert_eq!(rebuilt.as_json()["write_authorized"], false);
        assert_eq!(
            rebuilt.as_json()["read_prefix"],
            clone_validation.as_json()["read_prefix"]
        );
        assert!(
            planning::git_text(
                &clone,
                &[
                    "status",
                    "--porcelain",
                    "--untracked-files=all",
                    "--",
                    ".keelume"
                ]
            )
            .is_empty(),
            "cache rebuild changed canonical files or restored retired inputs"
        );
        let queried =
            crate::planning::api::query_operation_json(roots.clone(), &Fixture::bytes(&first))
                .unwrap();
        assert_eq!(queried.as_json()["receipt"], receipt);
        let mut new_work = fixture.next_work_package(false);
        assert_eq!(
            new_work["expected_work_package_root"],
            clone_validation.as_json()["work_package_root"]
        );
        assert_eq!(
            new_work["expected_planning_root"],
            clone_validation.as_json()["planning_root"]
        );
        assert_ne!(
            new_work["workspace_binding_digest"],
            clone_validation.as_json()["workspace_binding_digest"]
        );
        // A new operation declares the clone's workspace; historical Exact
        // above still uses the unchanged original Continue request.
        new_work["workspace_binding_digest"] =
            clone_validation.as_json()["workspace_binding_digest"].clone();
        match crate::work_package_spec::live::execute_json(
            roots.clone(),
            "save",
            &Fixture::bytes(&new_work),
        ) {
            Ok(_) => {}
            Err(error) => {
                // The clone does not inherit another workspace's ordinary
                // lease. A durable new WorkPackage still has its exact own result.
                let error = json!(error);
                assert_eq!(
                    error["committed"]["publication"], "recovery_required",
                    "{error}"
                );
                let queried =
                    crate::planning::api::query_operation_json(roots, &Fixture::bytes(&new_work))
                        .unwrap();
                assert_eq!(queried.as_json()["receipt"], error["committed"]["receipt"]);
            }
        }
        assert_eq!(
            cold()["state"],
            "aborted",
            "clone work changed original authority"
        );
        // The managed runner supplies the fixed-candidate/source binding.
        // These event observations do not establish latency or performance PASS.
        eprintln!(
            "{}",
            json!({"attempt_incremental_events":incremental_events})
        );
    }
}

#[test]
fn public_retirement_preserves_reselectable_approved_originals() {
    let p = support::with_responsibilities(data::plan_with_work_packages(1, None, Vec::new()));
    let fixture = Fixture::with_plan(p.clone());
    let mut q = p;
    q.id = keelume_model::PlanId::new("Q").unwrap();
    fixture.publish_distinct_plan(&q);
    fixture.decide_named_plan("Q", 3, true);
    let references = ["P", "Q"].map(|id| keelume_model::PlanRef {
        plan_id: keelume_model::PlanId::new(id).unwrap(),
        revision: keelume_model::Revision::new(3).unwrap(),
    });
    let originals = {
        let cut = fixture.cut();
        let planning = &cut.view.initialized().unwrap().planning;
        let dependencies = planning.dependencies();
        let hydration = keelume_engine::planning::draft::PlanningCurrentV2::required_artifacts(
            &planning.owner_state().unwrap(),
        )
        .unwrap();
        let originals = references.each_ref().map(|reference| {
            let artifact = planning.approval_dependency(reference).unwrap().clone();
            assert!(dependencies.contains(&artifact));
            let bytes = std::fs::read(fixture.root.path().join(&artifact.path)).unwrap();
            (artifact, bytes)
        });
        assert!(!hydration.contains(&originals[0].0));
        assert!(hydration.contains(&originals[1].0));
        for revision in [1, 2] {
            let unapproved = keelume_model::PlanRef {
                plan_id: references[0].plan_id.clone(),
                revision: keelume_model::Revision::new(revision).unwrap(),
            };
            assert!(planning.approval_dependency(&unapproved).is_err());
        }
        originals
    };
    retire_twice_before_saving_current_attempts(&fixture);
    for (artifact, bytes) in &originals {
        assert_eq!(
            std::fs::read(fixture.root.path().join(&artifact.path))
                .unwrap()
                .as_slice(),
            bytes.as_slice()
        );
    }
    {
        let mut cut = fixture.cut();
        let wrong = cut
            .view
            .acquire_dependency(&cut.store, &originals[1].0)
            .unwrap();
        assert!(
            cut.view
                .initialized()
                .unwrap()
                .planning
                .resolve_approved(&references[0], wrong)
                .is_err(),
            "Q's valid original cannot satisfy P's retained approval"
        );
    }
    for reference in &references {
        fixture.decide_named_plan(reference.plan_id.as_str(), reference.revision.get(), true);
        assert_eq!(
            fixture
                .cut()
                .view
                .initialized()
                .unwrap()
                .planning
                .selection()
                .unwrap()
                .selected_plan(),
            reference
        );
    }
}

/// Ordinary Attempt completion and protected pending Save are distinct. This
/// uses the original public Checkpoint and receipt from the existing lifecycle;
/// the pending/retirement/clone witness later in that lifecycle stays intact.
fn assert_ordinary_attempt_retirement(
    fixture: &Fixture,
    original: &Value,
    receipt: &Value,
    retired: bool,
) {
    let before = fixture_tree_bytes(fixture.root.path());
    let query = |request: &Value| {
        crate::planning::api::query_operation_json(fixture.roots(), &Fixture::bytes(request))
            .unwrap()
            .as_json()
            .clone()
    };
    let mutate = |request: &Value| {
        crate::attempt::mutation::execute_current_json(
            fixture.roots(),
            "checkpoint",
            &Fixture::bytes(request),
        )
    };
    let observed = query(original);
    assert_eq!(observed["write_authorized"], false);
    assert_eq!(observed["publication"], "not_attempted");
    if retired {
        assert_eq!(observed["outcome"], "operation_retired");
        assert!(observed["receipt"].is_null());
        assert!(observed["audit_event"].is_null());
        let refused = mutate(original).unwrap_err();
        assert_eq!(refused.code(), "operation_retired");
        assert!(refused.committed_response().is_none());
    } else {
        assert_eq!(observed["outcome"], "exact");
        assert_eq!(&observed["receipt"], receipt);
        assert_eq!(&mutate(original).unwrap().as_json()["receipt"], receipt);
    }
    let mut changed = original.clone();
    changed["summary"] = json!("Different checkpoint meaning under the same operation");
    assert_eq!(
        query(&changed)["outcome"],
        if retired {
            "operation_retired"
        } else {
            "conflict"
        }
    );
    let refused = mutate(&changed).unwrap_err();
    assert_eq!(
        refused.code(),
        if retired {
            "operation_retired"
        } else {
            "operation_conflict"
        }
    );
    assert!(refused.committed_response().is_none());
    assert_eq!(
        fixture_tree_bytes(fixture.root.path()),
        before,
        "Attempt query/Exact/refusal changed canonical, Git, worktree or runtime"
    );
}

// Extend the existing genuine Approved/Start fixture; no duplicate long setup
// or synthetic retirement decision. Both generations retire before any Git Save.
fn retire_twice_before_saving_current_attempts(fixture: &Fixture) {
    let head = crate::test_support::planning::git_text(fixture.root.path(), &["rev-parse", "HEAD"]);
    let index = std::fs::read(fixture.root.path().join(".git/index")).unwrap();
    for _ in 0..2 {
        fixture
            .operation_epoch
            .set(Some(retire_current_attempt_segment(
                fixture.roots(),
                fixture.operation(),
                None,
            )));
    }
    assert_eq!(
        crate::test_support::planning::git_text(fixture.root.path(), &["rev-parse", "HEAD"]),
        head
    );
    assert_eq!(
        std::fs::read(fixture.root.path().join(".git/index")).unwrap(),
        index
    );
}

pub(crate) fn retire_current_attempt_segment(
    roots: crate::OpenRequest,
    operation_id: keelume_model::Sha256Digest,
    retired_through: Option<u64>,
) -> keelume_model::OperationEpoch {
    let cut = crate::planning::service::CurrentPlanSourceV2::open(&roots).unwrap();
    let ordinal = cut.view.source.active_segment_ordinal();
    let old_segment = roots
        .canonical_root
        .join(format!(".keelume/segments-v1/{ordinal:020}.jsonl"));
    assert!(old_segment.is_file());
    let selector = json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "project_id":"PROJECT","generation_id":cut.store.generation_id(),
        "expected_read_prefix":cut.view.source.cut(),
        "history_start_ordinal":ordinal + 1,
        "retired_through":retired_through.unwrap_or_else(||
            cut.view.initialized().unwrap().bootstrap.operation_epoch().get()),
    });
    drop(cut);
    let preview =
        crate::retention::preview_json(roots.clone(), &Fixture::bytes(&selector)).unwrap();
    let result = &preview.as_json()["result"];
    let request = json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"project_id":"PROJECT",
        "generation_id":selector["generation_id"],
        "operation_epoch":result["subject"]["source_operation_epoch"],
        "operation_id":operation_id,"actor_reference":"retirement-declarant",
        "subject":result["subject"],
        "declaration":{"kind":"human","issuer_reference":"retirement-declarant",
            "subject_root":result["subject_root"],"source_reference":"fixture:retirement",
            "original_text":"Retire exactly this preview subject and its listed cleanup."},
    });
    let output =
        crate::project_bootstrap::retire(roots.clone(), &Fixture::bytes(&request)).unwrap();
    assert_eq!(output.as_json()["commit"], "committed");
    assert_eq!(output.as_json()["cleanup"]["complete"], true);
    assert_eq!(output.as_json()["publication"]["status"], "revoked_only");
    assert_eq!(
        output.as_json()["receipt"]["retired_through"],
        selector["retired_through"]
    );
    assert!(
        !old_segment.exists(),
        "public retirement retained its deleted segment"
    );
    crate::project::status(roots).unwrap();
    keelume_model::OperationEpoch::new(
        output.as_json()["receipt"]["next_operation_epoch"]
            .as_u64()
            .unwrap(),
    )
    .unwrap()
}

// Use the existing public WorkPackage-review body threshold witness at the second
// scope successor. The Attempt already has real Saves, Checkpoints and Continue;
// no threshold override or fabricated history is used to create its disk base.
fn pass_reviews_and_materialize_attempt_base(fixture: &Fixture) {
    use keelume_model::current::profile::CurrentOwner;
    let slot = "decomposition_primary";
    let reviewer = "work_package-reviewer-decomposition_primary";
    let packet = fixture.work_package_packet(slot);
    let obligation = packet["packet"]["obligations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| {
            row["key"]["kind"] == "behavior"
                && row["key"]["key"]["kind"] == "partition"
                && row["key"]["key"]["id"] == "P1"
        })
        .expect("the genuine scope successor retains partition P1")
        .clone();
    let mut negative = fixture.review_proposal(slot, reviewer, false);
    negative["passed_obligations"]
        .as_array_mut()
        .unwrap()
        .retain(|row| row["obligation_key"] != obligation["key"]);
    negative["findings"] = json!([{
        "obligation_key":obligation["key"],"obligation_root":obligation["obligation_root"],
        "severity":"minor","summary":"Review the complete retained original segments",
        "required_risk_flags":["authority"]
    }]);
    negative["verdict"] = json!("changes_requested");
    fixture.record_work_package_review(&negative);
    let proposal = fixture.review_proposal(slot, reviewer, true);
    let mut correction = fixture.prepare_work_package_review(&proposal);
    assert_eq!(
        correction["predecessor_dispositions"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let mut use_binding = correction["predecessor_dispositions"][0].clone();
    use_binding.as_object_mut().unwrap().remove("decision");
    use_binding["candidate_ref"] = correction["candidate_ref"].clone();
    use_binding["candidate_root"] = correction["candidate_root"].clone();
    // Same supported text dimensions as the existing public WorkPackage Review
    // rollover witness; raw originals total only 129 bytes and all are used.
    const SEGMENTS: usize = 129;
    const TEXT_BYTES: usize = 16_300;
    const RETAINED_TEXT_BYTES: usize = SEGMENTS * 2 * TEXT_BYTES;
    assert!(RETAINED_TEXT_BYTES > 4 * 1024 * 1024);
    let mut originals = Vec::with_capacity(SEGMENTS);
    let mut uses = Vec::with_capacity(SEGMENTS);
    for index in 0..SEGMENTS {
        let label = format!("Attempt base support {index}: {}", "x".repeat(TEXT_BYTES));
        let reason = format!(
            "Attempt base applicability {index}: {}",
            "y".repeat(TEXT_BYTES)
        );
        assert!(label.len() <= 16_384 && reason.len() <= 16_384);
        let raw = [u8::try_from(index).unwrap()];
        originals.push(json!({"source":{"kind":"submitted_original","label":label,
            "declared_location":format!("fixture://attempt-base-original/{index}"),"declared_version":"v1"},
            "encoding":"hex","byte_length":raw.len(),"content_digest":support::digest_bytes(&raw),
            "content_hex":format!("{:02x}",raw[0])}));
        let mut use_ = use_binding.clone();
        use_["original_index"] = json!(index);
        use_["applicability_reason"] = json!(reason);
        uses.push(use_);
    }
    correction["verdict"] = json!("pass");
    correction["predecessor_dispositions"][0]["decision"] = json!("resolved");
    correction["predecessor_dispositions"][0]["resolution_reason"] =
        json!("The complete original segments support this exact retained obligation");
    correction["predecessor_dispositions"][0]["supporting_uses"] = json!(uses);
    correction["supporting_originals"] = json!(originals);
    let before = fixture.cut();
    assert!(!before.view.source.rollover_due());
    let previous_cut = before.view.source.cut().clone();
    drop(before);
    fixture.work_package("review-correct", &correction).unwrap();
    drop(correction);
    let before_base = fixture.cut();
    let cut = before_base.view.source.cut().clone();
    assert_eq!(cut.last_sequence, previous_cut.last_sequence + 1);
    let (event, _) = before_base.view.source.checked_tail().last().unwrap();
    let body = keelume_model::current::CurrentEventEnvelopeV1::from_payload(&event.payload)
        .unwrap()
        .body;
    assert!(body.byte_length() >= RETAINED_TEXT_BYTES as u64);
    assert!(before_base.view.source.rollover_due());
    let owners = before_base.view.initialized().unwrap();
    let id = keelume_model::AttemptId::new("SCOPE-A").unwrap();
    let expected = owners.attempt.record(&id).unwrap().as_json();
    // The original, two post-retirement and two later checkpoints retain their
    // observed candidates, separately from the two controlled Save transitions.
    assert_eq!(expected["saved_candidates"].as_array().unwrap().len(), 7);
    assert_eq!(expected["bindings"].as_array().unwrap().len(), 2);
    assert!(!expected["checkpoint"].is_null());
    let expected_attempt_state = owners.attempt.owner_state().unwrap();
    let saved_record = expected_attempt_state.payload.as_value()["records"]
        .as_array()
        .unwrap()
        .iter()
        .find(|record| record["start_request"]["attempt_id"] == "SCOPE-A")
        .expect("retained SCOPE-A owner record");
    assert_eq!(
        saved_record["controlled_saves"].as_array().unwrap().len(),
        2
    );
    assert!(
        !keelume_engine::attempt::live::AttemptCurrentV2::owner_content_references(
            &expected_attempt_state,
        )
        .unwrap()
        .is_empty()
    );
    let roots = owners.roots();
    let rebuild = json!({"protocol":keelume_model::NG_PROTOCOL,
        "generation_id":before_base.store.generation_id(),
        "expected_last_sequence":cut.last_sequence,"expected_last_digest":cut.last_digest,
        "confirmation":"rebuild_cache"});
    drop(before_base);
    let rebuilt = crate::recovery::mutation::RecoverySessionV1::open(fixture.root.path())
        .unwrap()
        .execute(
            crate::recovery::mutation::RecoveryMutationV1::CacheRebuild,
            &Fixture::bytes(&rebuild),
        )
        .unwrap();
    assert_eq!(rebuilt.as_json()["current_base_repaired"], true);
    assert_eq!(rebuilt.as_json()["domain_mutation"], false);
    // A genuinely new Store must use the complete nonempty Attempt base with
    // no genesis-tail replay, previous-base fallback or in-memory owner inputs.
    let cold = fixture.cut();
    assert!(!cold.view.source.used_previous_base());
    assert!(!cold.view.source.rollover_due());
    assert_eq!(cold.view.source.cut(), &cut);
    assert_eq!(
        cold.view.source.base_event().unwrap().sequence,
        cut.last_sequence
    );
    assert!(cold.view.source.tail().is_empty());
    assert_eq!(cold.view.source.roots(), roots.as_slice());
    let disk_attempt = cold
        .view
        .source
        .owner_states()
        .iter()
        .find(|state| state.owner == CurrentOwner::Attempt)
        .unwrap();
    assert_eq!(disk_attempt, &expected_attempt_state);
    let restored = &cold.view.initialized().unwrap().attempt;
    assert_eq!(restored.root(), &expected_attempt_state.root);
    assert_eq!(restored.record(&id).unwrap().as_json(), expected);
    cold.ensure_current().unwrap();
    drop(cold);
    // The recorded risk escalation may require additional slots. Consume the
    // public packet's actual set instead of assuming only two primary slots.
    let packets = fixture
        .work_package("review-packet", &fixture.work_package_selector(true))
        .unwrap();
    for packet in packets["facts"]["packets"].as_array().unwrap() {
        let required = packet["packet"]["slot"].as_str().unwrap();
        if required != slot {
            fixture.record_work_package_review(&fixture.review_proposal(
                required,
                &format!("work_package-reviewer-{required}"),
                false,
            ));
        }
    }
    assert_eq!(
        fixture
            .work_package("readiness", &fixture.work_package_selector(true))
            .unwrap()["facts"]["ready"],
        true
    );
}

// Ref reuse means reuse among these sampled events, not new disk content,
// complete transitive closure, or total IO. Existing semantic witnesses and
// source inspection separately establish the increment representation.
fn observe_attempt_increment(fixture: &Fixture, request: &Value, rows: &mut Vec<Value>) {
    use crate::attempt::originals::AttemptOriginalsV1;
    use keelume_engine::attempt::live::{
        AttemptCurrentRequestV1, AttemptEventReadV1, save::intent::AttemptSaveIntentReadV1,
    };
    use keelume_model::event::OperationAddress;
    use std::io::{Read, Seek, SeekFrom};
    let command = AttemptCurrentRequestV1::from_json(&Fixture::bytes(request)).unwrap();
    let key = command.operation_key();
    let mut addresses = Vec::new();
    if matches!(&command, AttemptCurrentRequestV1::Save(_)) {
        addresses.push(OperationAddress::SaveIntent(key.clone()));
    }
    addresses.push(OperationAddress::Public(key.clone()));
    let cut = fixture.cut();
    let mut loader = AttemptOriginalsV1::default();
    for address in addresses {
        let event = cut
            .store
            .lookup_current_operation_v2(&cut.view.source, &address)
            .unwrap()
            .expect("the selected increment has its actual event");
        let range = event
            .event_range()
            .expect("observe the event before it is retired");
        let mut segment = std::fs::File::open(
            fixture
                .root
                .path()
                .join(format!(".keelume/segments-v1/{:020}.jsonl", range.ordinal,)),
        )
        .unwrap();
        segment.seek(SeekFrom::Start(range.byte_offset)).unwrap();
        let mut wire = vec![0; usize::try_from(range.byte_boundary - range.byte_offset).unwrap()];
        segment.read_exact(&mut wire).unwrap();
        let mut expected_wire =
            keelume_model::canonicalize_json_value_v1(&json!(event.event())).unwrap();
        expected_wire.push(b'\n');
        assert_eq!(wire, expected_wire);
        let body =
            keelume_model::current::CurrentEventEnvelopeV1::from_payload(&event.event().payload)
                .unwrap()
                .body;
        let body_original = loader.content(&cut.store, &body).unwrap();
        assert_eq!(
            body_original.payload().as_bytes().len() as u64,
            body.byte_length()
        );
        let route = event.payload().route.as_str();
        let (references, request_reference) = if route == "attempt_save_intent" {
            let read =
                AttemptSaveIntentReadV1::from_payload(cut.view.source.profile(), event.payload())
                    .unwrap();
            (read.content_references(), read.request_reference().clone())
        } else {
            assert!(matches!(route, "attempt_save" | "attempt_checkpoint"));
            let read = AttemptEventReadV1::from_payload(cut.view.source.profile(), event.payload())
                .unwrap();
            (read.content_references(), read.request_reference().clone())
        };
        let contents = loader.contents(&cut.store, &references).unwrap();
        if route == "attempt_save" {
            let intent = rows
                .iter()
                .find(|row| row["operation"] == json!(key) && row["route"] == "attempt_save_intent")
                .expect("the same operation's intent was observed first");
            assert_eq!(intent["request_reference"], json!(request_reference));
        }
        // Shared authority may recur; an earlier completed Save's own
        // request/transition originals must not be relisted by the new event.
        for previous in rows
            .iter()
            .filter(|row| row["route"] == "attempt_save" && row["operation"] != json!(key))
        {
            for reference in &references {
                assert!(
                    previous["direct_refs"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .all(|old| old["reference"] != json!(reference)),
                    "new increment relists an earlier Save's own originals"
                );
            }
        }
        let direct_refs = contents
            .iter()
            .map(|content| {
                let reference = content.reference();
                let reused = rows.iter().any(|row| {
                    row["direct_refs"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|old| old["reference"] == json!(reference))
                });
                json!({"reference":reference,"bytes":content.payload().as_bytes().len(),
                "reused_in_prior_sample":reused})
            })
            .collect::<Vec<_>>();
        let record = cut
            .view
            .initialized()
            .unwrap()
            .attempt
            .record(command.attempt_id())
            .unwrap()
            .as_json();
        rows.push(json!({
            "operation":key,"route":route,
            "event_receipt":keelume_model::event::EventReceipt::from(event.event()),
            "wire_bytes_with_lf":wire.len(),"body":body,
            "body_bytes":body_original.payload().as_bytes().len(),
            "request_reference":request_reference,"direct_refs":direct_refs,
            "saved_candidate_count_at_observation":record["saved_candidates"].as_array().unwrap().len(),
        }));
    }
    loader.check(&cut.store, &cut.view.source).unwrap();
    cut.ensure_current().unwrap();
}

fn fixture_tree_bytes(
    root: &std::path::Path,
) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> {
    fn visit(
        root: &std::path::Path,
        path: &std::path::Path,
        output: &mut std::collections::BTreeMap<std::path::PathBuf, Vec<u8>>,
    ) {
        let metadata = std::fs::symlink_metadata(path).unwrap();
        let key = path.strip_prefix(root).unwrap().to_owned();
        if metadata.is_dir() {
            output.insert(key, Vec::new());
            for entry in std::fs::read_dir(path).unwrap() {
                visit(root, &entry.unwrap().path(), output);
            }
        } else {
            assert!(
                metadata.is_file(),
                "isolated fixture must not follow symlinks"
            );
            output.insert(key, std::fs::read(path).unwrap());
        }
    }
    let mut output = std::collections::BTreeMap::new();
    visit(root, root, &mut output);
    output
}

fn assert_pending_has_no_lease(roots: &crate::OpenRequest) {
    match crate::runtime::acquire_snapshot(roots) {
        Ok(snapshot) => assert!(
            snapshot.lease.is_none(),
            "pending recovery granted an ordinary lease"
        ),
        Err(error) => assert!(
            error.code() == "context_revoked"
                || (error.code() == "io"
                    && matches!(
                        error.stage(),
                        Some("runtime_barrier_read" | "runtime_bundle_read")
                    )
                    && json!(error)["object"]["raw_os_error"] == 2)
        ),
    }
}

fn assert_pending_save_observation(
    roots: &crate::OpenRequest,
    original: &Value,
    intent_receipt: &Value,
    recovered_request_bytes: &[u8],
) -> Value {
    use keelume_engine::attempt::live::save::request::AttemptSaveRequestV1;
    let before = fixture_tree_bytes(&roots.canonical_root);
    let save = AttemptSaveRequestV1::from_json(&Fixture::bytes(original)).unwrap();
    let key = save.operation_key();
    let query = |selection: Value| {
        crate::query::pending_json(
            roots.clone(),
            &Fixture::bytes(&json!({
                "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
                "project_id":"PROJECT","generation_id":key.generation_id,"selection":selection,
            })),
        )
        .unwrap()
        .as_json()
        .clone()
    };
    let listed = query(json!({"mode":"list","limit":1,"continuation":null}));
    assert_eq!(listed["result"]["pending"].as_array().unwrap().len(), 1);
    assert_eq!(listed["result"]["pending"][0]["operation"], json!(key));
    let recovered = query(json!({"mode":"request","operation":key}));
    assert_eq!(recovered["result"]["outcome"], "pending_recovery");
    // Recovery preserves the complete request, not the caller's JSON key order.
    assert_eq!(&recovered["result"]["request"], original);
    assert_eq!(
        Fixture::bytes(&recovered["result"]["request"]),
        recovered_request_bytes,
        "retained recovery request differs from the original pending query"
    );
    assert_eq!(&recovered["result"]["intent_receipt"], intent_receipt);
    assert!(recovered["result"]["saved_result"].is_null());
    let queried =
        crate::planning::api::query_operation_json(roots.clone(), &Fixture::bytes(original))
            .unwrap()
            .as_json()
            .clone();
    assert_eq!(queried["outcome"], "pending_recovery");
    assert!(queried["receipt"].is_null());
    assert!(queried["audit_event"].is_null());
    assert_eq!(queried["publication"], "not_attempted");
    assert_eq!(queried["write_authorized"], false);
    let observation = &queried["save_observation"];
    assert_eq!(&observation["intent_receipt"], intent_receipt);
    assert!(observation["saved_result"].is_null());
    assert_eq!(observation["write_authorized"], false);
    assert_eq!(observation["effect_checks_still_required"], true);
    // The complete canonical closure does not prove Git effects in a new inode.
    assert_eq!(observation["observed_effects"]["state"], "unavailable");
    assert_eq!(
        observation["observed_effects"]["reason"]["code"],
        "save_git_observation"
    );
    assert!(
        observation["observed_effects"]["reason"]["detail"]
            .as_str()
            .unwrap()
            .contains("original repository or interpretation differs")
    );
    assert_pending_has_no_lease(roots);
    assert_eq!(
        fixture_tree_bytes(&roots.canonical_root),
        before,
        "pending query changed canonical, Git, worktree or runtime bytes"
    );
    queried
}

fn assert_pending_save_prefix_refused(roots: &crate::OpenRequest, input: &Value) {
    let before = fixture_tree_bytes(&roots.canonical_root);
    let error = json!(
        crate::attempt::mutation::execute_current_json(
            roots.clone(),
            "save",
            &Fixture::bytes(input),
        )
        .unwrap_err()
    );
    assert_eq!(error["code"], "pending_recovery");
    assert!(error["committed"].is_null());
    assert!(error["object"]["saved_result"].is_null());
    assert_eq!(error["object"]["ordinary_write_authorized"], false);
    let mut cause = &error;
    while cause["code"] != "stale_state_root" {
        cause = &cause["cause"];
        assert!(
            cause.is_object(),
            "retired Save lost exact prefix refusal: {error}"
        );
    }
    assert_eq!(
        cause["detail"],
        "only the exact own intent may advance the original Save proposal"
    );
    assert_pending_has_no_lease(roots);
    assert_eq!(
        fixture_tree_bytes(&roots.canonical_root),
        before,
        "refused Save changed canonical, Git, worktree or runtime"
    );
}

fn assert_public_pending_save_retirement_and_clone(
    fixture: &Fixture,
    isolated: &std::path::Path,
    original_input: &Value,
    intent_receipt: &Value,
    recovered_request_bytes: &[u8],
) {
    use crate::test_support::planning;
    use keelume_engine::attempt::live::{AttemptCurrentCutV1, save::request::AttemptSaveRequestV1};
    use std::os::unix::fs::MetadataExt;
    let roots = crate::OpenRequest {
        canonical_root: isolated.to_owned(),
        implementation_root: isolated.to_owned(),
    };
    // This copied barrier belongs to another physical workspace. The locator
    // remains; no canonical content or recovery input is removed.
    std::fs::remove_dir_all(isolated.join(".keelume/.runtime/codex")).unwrap();
    for key in ["core.fsmonitor", "core.attributesFile", "filter.trap.clean"] {
        planning::git(
            isolated,
            &[
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.attributesFile=/dev/null",
                "config",
                "--unset",
                key,
            ],
        );
    }
    let guard_root = tempfile::tempdir().unwrap();
    let guard = guard_root.path().join("prohibitions.json");
    std::fs::write(&guard, b"[]").unwrap();
    let original = &original_input["request"];
    let original_bytes = Fixture::bytes(original);
    let save = AttemptSaveRequestV1::from_json(&original_bytes).unwrap();
    let id = save.proposal().attempt_id().clone();
    let mut input = original_input.clone();
    // Transport observation only; original authorization and TTL are unchanged.
    input["prohibition_sources"] = json!([guard]);
    assert_eq!(Fixture::bytes(&input["request"]), original_bytes);
    assert!(
        planning::git_text(
            isolated,
            &[
                "for-each-ref",
                "--format=%(refname)",
                "refs/cpb/save-candidates/"
            ]
        )
        .is_empty()
    );
    let before =
        assert_pending_save_observation(&roots, original, intent_receipt, recovered_request_bytes);
    let admission = &before["save_observation"]["current_save_admission"];
    match admission["state"].as_str().unwrap() {
        "eligible_at_observation" => assert_eq!(admission["external_prohibitions"], "not_supplied"),
        "refused" => {
            // Reaching the finite-interval check proves exact-own-intent passed,
            // but does not claim that an expired authorization remains eligible.
            assert_eq!(admission["reason"]["code"], "human_confirmation_required");
            assert_eq!(
                admission["reason"]["detail"],
                "save authorization is outside its original finite interval"
            );
        }
        state => panic!("unexpected pre-retirement canonical admission: {state}"),
    }
    for _ in 0..2 {
        let git_before = fixture_tree_bytes(&isolated.join(".git"));
        let next = retire_current_attempt_segment(roots.clone(), fixture.operation(), None);
        assert!(next.get() > save.operation_epoch().get());
        assert_eq!(fixture_tree_bytes(&isolated.join(".git")), git_before);
        let observed = assert_pending_save_observation(
            &roots,
            original,
            intent_receipt,
            recovered_request_bytes,
        );
        let admission = &observed["save_observation"]["current_save_admission"];
        assert_eq!(admission["state"], "refused");
        assert_eq!(admission["reason"]["code"], "stale_state_root");
        assert_eq!(
            admission["reason"]["detail"],
            "only the exact own intent may advance the original Save proposal"
        );
        assert_pending_save_prefix_refused(&roots, &input);
    }
    // An ordinary Git handoff saves canonical pending closure, not a completed
    // Save, inherited runtime, or private candidate pin.
    assert!(planning::git_text(isolated, &["ls-files", "--", ".keelume/.runtime"]).is_empty());
    planning::git(isolated, CANONICAL_HANDOFF_ADD_ARGS);
    planning::git(
        isolated,
        &[
            "commit",
            "-qm",
            "Retain unresolved Save after public retirement",
        ],
    );
    let clone_parent = tempfile::tempdir().unwrap();
    let clone = clone_parent.path().join("consumer");
    planning::git(
        isolated,
        &[
            "clone",
            "--no-local",
            "-q",
            isolated.to_str().unwrap(),
            clone.to_str().unwrap(),
        ],
    );
    for relative in ["", ".git", ".keelume"] {
        let old = std::fs::metadata(isolated.join(relative)).unwrap();
        let new = std::fs::metadata(clone.join(relative)).unwrap();
        assert_ne!((old.dev(), old.ino()), (new.dev(), new.ino()));
    }
    let clone_roots = crate::OpenRequest {
        canonical_root: clone.clone(),
        implementation_root: clone.clone(),
    };
    assert!(!clone.join(".keelume/.runtime").exists());
    assert!(
        planning::git_text(
            &clone,
            &[
                "for-each-ref",
                "--format=%(refname)",
                "refs/cpb/save-candidates/"
            ]
        )
        .is_empty()
    );
    let observed = assert_pending_save_observation(
        &clone_roots,
        original,
        intent_receipt,
        recovered_request_bytes,
    );
    let admission = &observed["save_observation"]["current_save_admission"];
    assert_eq!(admission["state"], "refused");
    assert_eq!(admission["reason"]["code"], "stale_state_root");
    assert_eq!(
        admission["reason"]["detail"],
        "only the exact own intent may advance the original Save proposal"
    );
    assert_pending_save_prefix_refused(&clone_roots, &input);
    assert!(!clone.join(".keelume/.runtime").exists());
    // Pending reads needed no locator. The new Abort uses explicit public
    // recovery of that derived cache, without a domain mutation or lease.
    let before_rebuild = fixture_tree_bytes(&clone);
    let validation = crate::project::validate(clone_roots.clone()).unwrap();
    let rebuild = json!({"protocol":keelume_model::NG_PROTOCOL,
        "generation_id":validation.as_json()["generation_id"],
        "expected_last_sequence":validation.as_json()["read_prefix"]["last_sequence"],
        "expected_last_digest":validation.as_json()["read_prefix"]["last_digest"],
        "confirmation":"rebuild_cache"});
    let rebuilt = crate::recovery::mutation::RecoverySessionV1::open(&clone)
        .unwrap()
        .execute(
            crate::recovery::mutation::RecoveryMutationV1::CacheRebuild,
            &Fixture::bytes(&rebuild),
        )
        .unwrap();
    assert_eq!(rebuilt.as_json()["locator"], "rebuilt");
    assert_eq!(rebuilt.as_json()["domain_mutation"], false);
    assert_eq!(rebuilt.as_json()["write_authorized"], false);
    assert_eq!(
        rebuilt.as_json()["read_prefix"],
        validation.as_json()["read_prefix"]
    );
    let without_runtime = |files: std::collections::BTreeMap<std::path::PathBuf, Vec<u8>>| {
        files
            .into_iter()
            .filter(|(path, _)| !path.starts_with(".keelume/.runtime"))
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    assert_eq!(
        without_runtime(fixture_tree_bytes(&clone)),
        without_runtime(before_rebuild)
    );
    for branch in [roots, clone_roots] {
        let (store, view) =
            crate::read_view::acquisition::open_current_source(&branch.canonical_root).unwrap();
        let owners = view.initialized().unwrap();
        let record = owners.attempt.record(&id).unwrap();
        let expected = AttemptCurrentCutV1::from_roots(
            view.source.profile(),
            view.source.cut().last_sequence,
            view.source.cut().last_digest.clone().unwrap(),
            &owners.roots(),
        )
        .unwrap();
        let abort = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
            "operation_epoch":owners.bootstrap.operation_epoch(),"action":"abort",
            "project_id":"PROJECT","generation_id":store.generation_id(),
            "operation_id":fixture.operation(),"attempt_id":id,
            "actor_reference":record.implementer_reference(),"expected":expected,
            "expected_record_root":record.root(),"mode":"canonical_only_recovery",
            "reason":"Exit this moved workspace while retaining unresolved Save recovery"});
        drop(view);
        drop(store);
        let git_before = fixture_tree_bytes(&branch.canonical_root.join(".git"));
        let aborted = crate::attempt::mutation::execute_current_json(
            branch.clone(),
            "recover",
            &Fixture::bytes(&abort),
        )
        .unwrap();
        assert_eq!(aborted.as_json()["commit"], "committed");
        assert_eq!(aborted.as_json()["publication"]["status"], "revoked_only");
        assert_eq!(
            fixture_tree_bytes(&branch.canonical_root.join(".git")),
            git_before
        );
        let (_, after) =
            crate::read_view::acquisition::open_current_source(&branch.canonical_root).unwrap();
        assert_eq!(
            after
                .initialized()
                .unwrap()
                .attempt
                .record(&id)
                .unwrap()
                .as_json()["state"],
            "aborted"
        );
        drop(after);
        let retained = assert_pending_save_observation(
            &branch,
            original,
            intent_receipt,
            recovered_request_bytes,
        );
        assert_eq!(
            retained["save_observation"]["current_save_admission"]["state"],
            "refused"
        );
        assert_pending_save_prefix_refused(&branch, &input);
    }
    assert_eq!(Fixture::bytes(&input["request"]), original_bytes);
}

fn copy_fixture_tree(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let kind = entry.file_type().unwrap();
        let target = to.join(entry.file_name());
        if kind.is_dir() {
            copy_fixture_tree(&entry.path(), &target);
        } else {
            assert!(kind.is_file(), "fixture copy must not follow symlinks");
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn content_chunk(
    root: &std::path::Path,
    reference: &keelume_model::canonical::ContentRefV1,
) -> std::path::PathBuf {
    assert!(reference.chunk_count() > 0);
    root.join(".keelume/content-v1")
        .join(&reference.digest().as_str()[7..])
        .join("00000000000000000000.raw")
}

// Reuse the genuine pending Save data once during the existing public fixture.
// Only the copied Store receives a synthetic retirement decision. The subsequent
// Abort is prepared/completed by Engine and appended by Store, so current and B
// hold different real record coordinates. This is an App loader/source witness,
// not public maintenance admission, cleanup authorization or Git clone closure.
fn assert_attempt_retirement_boundary_with_pending_save(
    fixture: &Fixture,
    pending: &crate::planning::service::CurrentPlanSourceV2,
    attempt_id: &keelume_model::AttemptId,
) {
    use crate::attempt::originals::{
        AttemptOriginalsV1, AttemptReconstructionBasisV1, publish_contents,
    };
    use crate::read_view::acquisition::{acquire_current, prepare_attempt_retirement_boundary_v1};
    use keelume_engine::attempt::live::{
        AttemptCurrentCutV1, AttemptCurrentRequestV1, AttemptCurrentV2,
    };
    use keelume_model::{
        ObjectRef, OperationEpoch, Sha256Digest, ValidatedText,
        canonical::{CanonicalPayload, ContentRefV1},
        current::{
            BeforeRoots, CURRENT_RETIREMENT_ROUTE, CurrentEventPayload, OwnerDelta,
            profile::CurrentOwner,
        },
        event::{EventReceipt, OperationAddress, OperationKey},
    };
    use keelume_store::{Store, StoreErrorCode, StoreRoot, ledger::EventDraft};

    let isolated = tempfile::tempdir().unwrap();
    copy_fixture_tree(
        &fixture.root.path().join(".keelume"),
        &isolated.path().join(".keelume"),
    );
    let profile = pending.view.source.profile().clone();
    let (store, _) = Store::open_current_v2(
        StoreRoot::new(isolated.path().canonicalize().unwrap()),
        &profile,
    )
    .unwrap();
    let original = acquire_current(&store).unwrap();
    assert_eq!(original.source.cut(), pending.view.source.cut());
    let mut owners = original.initialized().unwrap().clone();
    let expected_record = owners.attempt.record(attempt_id).unwrap().as_json();
    let old_work_package = owners
        .attempt
        .record(attempt_id)
        .unwrap()
        .work_package_spec_ref();
    let historical_raw = format!(
        ".keelume/work_packages/{}/revisions/{}.md",
        old_work_package.work_package_id.as_str(),
        old_work_package.revision.get(),
    );
    let coordinate = &expected_record["last_coordinate"];
    let target_address = OperationAddress::Public(OperationKey {
        generation_id: store.generation_id().clone(),
        operation_epoch: OperationEpoch::new(coordinate["operation_epoch"].as_u64().unwrap())
            .unwrap(),
        operation_id: Sha256Digest::new(coordinate["operation_id"].as_str().unwrap()).unwrap(),
    });
    let (mut lease, source) = store
        .acquire_current_writer_with_source_v2(&profile, Some(&original.source))
        .unwrap();
    assert_eq!(source.roots(), owners.roots().as_slice());
    let target = store
        .lookup_current_operation_v2(&source, &target_address)
        .unwrap()
        .unwrap();
    assert_eq!(
        target.event().sequence,
        coordinate["sequence"].as_u64().unwrap()
    );
    assert!(
        owners
            .attempt
            .current_event_seed(&profile, target.event(), target.payload())
            .unwrap()
            .is_some()
    );
    let original_receipt = EventReceipt::from(target.event());
    let original_result = target.payload().first_result.clone();
    let source_epoch = owners.bootstrap.operation_epoch();

    // Exercise real Bootstrap state preparation while keeping this E explicitly
    // synthetic: no public maintenance declaration is manufactured by the test.
    owners.bootstrap = owners
        .bootstrap
        .prepare_retention(owners.bootstrap.root(), owners.bootstrap.retired_through())
        .unwrap();
    let (states, contents) = owners.owner_states_with_contents().unwrap();
    let attempt_state = states
        .iter()
        .find(|state| state.owner == CurrentOwner::Attempt)
        .unwrap();
    let intent_references =
        AttemptCurrentV2::owner_save_intent_anchor_references(attempt_state).unwrap();
    let authority_references =
        AttemptCurrentV2::owner_save_authority_references(attempt_state).unwrap();
    assert_eq!(intent_references.len(), 1);
    assert_eq!(authority_references.len(), 1);
    assert!(
        !attempt_state.payload.as_value()["records"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let publications =
        crate::read_view::acquisition::publish_current_contents(&store, &lease, &contents).unwrap();
    store.check_content_publications_v1(&publications).unwrap();
    let dependencies = owners.dependencies(store.project_artifact()).unwrap();
    assert!(
        dependencies
            .iter()
            .all(|reference| reference.path != historical_raw),
        "the replacement B keeps the successor head/reviewed raw, not this historical Approved"
    );
    let catalog = store
        .publish_current_retained_operations_v1(&lease, &source, std::slice::from_ref(&target))
        .unwrap();
    // Preserve the actual retained suffix in this copied loader witness.
    // The outer fixture has already removed the earlier segments publicly.
    let history_seed = store
        .current_retained_history_seed_v1(&source)
        .unwrap()
        .expect("the fixture has a real post-retirement history boundary");
    let history = store
        .observe_current_retirement_history_boundary_v1(&source, history_seed.position().ordinal)
        .unwrap();
    let empty_seeds = owners
        .attempt
        .prepare_retirement_record_seeds_v1(&profile, &[])
        .unwrap();
    let plan_bytes = keelume_model::canonicalize_json_value_v1(&json!({
        "fixture":"App boundary owner with genuine pending Save",
        "cleanup_authorized":false,
        "attempt_reconstruction_seeds_v1":empty_seeds.descriptor()
    }))
    .unwrap();
    let plan =
        ContentRefV1::new(support::digest_bytes(&plan_bytes), plan_bytes.len() as u64).unwrap();
    let mut plan_input = plan_bytes.as_slice();
    store
        .publish_content_v1(&lease, &plan, &mut plan_input)
        .unwrap();
    let prepared_base = store
        .prepare_current_retirement_base_with_retention_v1(
            &lease,
            &source,
            &states,
            &dependencies,
            &plan,
            &catalog,
            &history,
        )
        .unwrap();
    let retirement_operation = support::digest_bytes(b"isolated pending boundary retirement");
    let retirement_payload = CurrentEventPayload {
        payload_version: 3,
        profile: profile.clone(),
        operation_address: OperationAddress::Public(OperationKey {
            generation_id: store.generation_id().clone(),
            operation_epoch: source_epoch,
            operation_id: retirement_operation.clone(),
        }),
        route: ValidatedText::new(CURRENT_RETIREMENT_ROUTE).unwrap(),
        request_fingerprint: support::digest_bytes(b"synthetic loader fixture decision"),
        before_roots: BeforeRoots::Initialized(source.roots().to_vec()),
        after_roots: owners.roots(),
        deltas: states
            .iter()
            .map(|state| OwnerDelta {
                owner: state.owner,
                delta_version: 1,
                payload: CanonicalPayload::from_value(json!({
                    "kind":"retirement_state_reference",
                    "state_version":state.state_version,
                    "root":state.root,
                }))
                .unwrap(),
            })
            .collect(),
        first_result: CanonicalPayload::new(
            keelume_model::canonicalize_json_value_v1(&json!({
                "fixture":"synthetic B/E only",
                "public_maintenance_admission":false
            }))
            .unwrap(),
        )
        .unwrap(),
    };
    let retirement_draft = EventDraft {
        protocol: keelume_model::NG_PROTOCOL.into(),
        generation_id: store.generation_id().clone(),
        operation_id: retirement_operation,
        actor: keelume_model::DeclaredRef::new("fixture-maintainer").unwrap(),
        action: ValidatedText::new(CURRENT_RETIREMENT_ROUTE).unwrap(),
        subjects: vec![ObjectRef::Project {
            project_id: owners.bootstrap.project().id.clone(),
        }],
        artifacts: Vec::new(),
        payload: retirement_payload.to_payload().unwrap(),
    };
    // Finding is unchanged at this cut. Generic changed-owner coverage still
    // accepts its omission, but retirement must reference every owner in B.
    let mut incomplete = retirement_payload.clone();
    let finding_index = incomplete
        .deltas
        .iter()
        .position(|delta| delta.owner == CurrentOwner::Finding)
        .unwrap();
    let omitted = incomplete.deltas.remove(finding_index);
    assert_eq!(omitted.owner, CurrentOwner::Finding);
    assert!(incomplete.validate().is_ok());
    let rejected = store
        .append_current_retirement_v1(
            &mut lease,
            &source,
            EventDraft {
                payload: incomplete.to_payload().unwrap(),
                ..retirement_draft.clone()
            },
            &prepared_base,
        )
        .err()
        .unwrap();
    assert_eq!(
        rejected.observation(),
        keelume_store::error::AppendObservation::NotStarted,
    );
    assert_eq!(
        rejected.stage(),
        keelume_store::error::AppendStage::DraftIdentity,
    );
    let unchanged = store.acquire_current_v2(&profile).unwrap();
    assert_eq!(unchanged.cut(), source.cut());
    assert_eq!(
        unchanged.active_segment_ordinal(),
        source.active_segment_ordinal()
    );
    let committed = store
        .append_current_retirement_v1(&mut lease, &source, retirement_draft, &prepared_base)
        .unwrap();
    let (_, is_new, locator_update) = committed.into_parts();
    assert!(is_new);
    if let Err(error) = locator_update {
        assert_eq!(error.code, StoreErrorCode::RecoveryRequired);
    }
    let uninstalled = store.acquire_current_v2(&profile).unwrap();
    let installed = store
        .publish_current_retirement_v1(&lease, &uninstalled)
        .unwrap();
    store
        .rebuild_current_locator_v2(&lease, &installed)
        .unwrap();
    let pointer = store.current_git_pointer_bytes_v2(&installed).unwrap();
    let keelume_model::CanonicalSegmentedContentV1::CurrentPointer { previous, .. } = store
        .inspect_current_git_pointer_v2(&installed, &pointer)
        .unwrap()
    else {
        panic!("published retirement has a real current pointer");
    };
    assert!(
        previous.is_none(),
        "the replacement B cannot fall back to the old B"
    );

    // A genuine Engine transition makes the current record newer than B.
    // Canonical-only Abort needs no implementation/Git observation, and it
    // preserves the independent unresolved Save obligation.
    let expected = AttemptCurrentCutV1::from_roots(
        &profile,
        installed.cut().last_sequence,
        installed.cut().last_digest.clone().unwrap(),
        &owners.roots(),
    )
    .unwrap();
    let request = AttemptCurrentRequestV1::from_json(&Fixture::bytes(&json!({
        "protocol":keelume_model::NG_PROTOCOL,
        "schema_version":2,
        "operation_epoch":owners.bootstrap.operation_epoch(),
        "action":"abort",
        "project_id":owners.bootstrap.project().id,
        "generation_id":store.generation_id(),
        "operation_id":support::digest_bytes(b"isolated pending boundary abort"),
        "attempt_id":attempt_id,
        "actor_reference":owners.attempt.record(attempt_id).unwrap().implementer_reference(),
        "expected":expected,
        "expected_record_root":owners.attempt.record(attempt_id).unwrap().root(),
        "mode":"canonical_only_recovery",
        "reason":"Advance only this isolated owner witness"
    })))
    .unwrap();
    let AttemptCurrentRequestV1::Abort(abort) = request.clone() else {
        panic!("Abort request required")
    };
    let prepared = owners
        .attempt
        .prepare_abort(&profile, abort, &expected, None)
        .unwrap();
    let mut next = owners.clone();
    next.attempt = prepared.next().clone();
    let abort_payload = CurrentEventPayload {
        payload_version: 3,
        profile: profile.clone(),
        operation_address: OperationAddress::Public(request.operation_key()),
        route: ValidatedText::new(request.route()).unwrap(),
        request_fingerprint: prepared.request_fingerprint().clone(),
        before_roots: BeforeRoots::Initialized(owners.roots()),
        after_roots: next.roots(),
        deltas: vec![prepared.delta().clone()],
        first_result: prepared.first_result().clone(),
    };
    let publications = publish_contents(&store, &lease, prepared.contents()).unwrap();
    store.check_content_publications_v1(&publications).unwrap();
    let appended = store
        .append_current_v2(
            &mut lease,
            &installed,
            EventDraft {
                protocol: keelume_model::NG_PROTOCOL.into(),
                generation_id: store.generation_id().clone(),
                operation_id: request.operation_id().clone(),
                actor: request.actor_reference().clone(),
                action: ValidatedText::new(request.event_action()).unwrap(),
                subjects: vec![ObjectRef::Attempt {
                    attempt_id: attempt_id.clone(),
                }],
                artifacts: Vec::new(),
                payload: abort_payload.to_payload().unwrap(),
            },
            None,
        )
        .unwrap();
    prepared
        .completed(&profile, appended.event(), &abort_payload)
        .unwrap();
    let (_, is_new, locator_update) = appended.into_parts();
    assert!(is_new);
    locator_update.unwrap();
    drop(lease);

    // This is only the copied Store: the new B has replaced the earlier
    // current-required raw dependency. Cold restoration must now resolve the
    // pending authority from retained WorkPackage facts without that historical raw.
    let historical_path = isolated.path().join(&historical_raw);
    assert!(historical_path.is_file());
    std::fs::remove_file(&historical_path).unwrap();
    let (store, _) = Store::open_current_v2(
        StoreRoot::new(isolated.path().canonicalize().unwrap()),
        &profile,
    )
    .unwrap();
    let after = acquire_current(&store).unwrap();
    assert!(!historical_path.exists());
    let current_attempt = &after.initialized().unwrap().attempt;
    assert_eq!(
        AttemptCurrentV2::owner_save_intent_anchor_references(
            &current_attempt.owner_state().unwrap(),
        )
        .unwrap()
        .len(),
        1,
        "Abort must not erase pending Save"
    );
    let target = store
        .lookup_current_operation_v2(&after.source, &target_address)
        .unwrap()
        .unwrap();
    assert!(
        current_attempt
            .current_event_seed(&profile, target.event(), target.payload())
            .unwrap()
            .is_none(),
        "newer current record must not substitute for B"
    );
    let mut loader = AttemptOriginalsV1::default();
    let basis = prepare_attempt_retirement_boundary_v1(
        &store,
        &after.source,
        current_attempt,
        &target,
        &mut loader,
    )
    .unwrap();
    let AttemptReconstructionBasisV1::Boundary(first) = &basis else {
        panic!("the exact target must use the nonempty pending B boundary")
    };
    let again = prepare_attempt_retirement_boundary_v1(
        &store,
        &after.source,
        current_attempt,
        &target,
        &mut loader,
    )
    .unwrap();
    let AttemptReconstructionBasisV1::Boundary(second) = &again else {
        panic!("the second target must reuse B")
    };
    assert!(std::sync::Arc::ptr_eq(first, second));
    let (originals, historical) = loader
        .reconstruct(
            &store,
            &after.source,
            current_attempt,
            &target,
            &basis,
            &after.initialized().unwrap().work_package,
        )
        .unwrap();
    assert_eq!(historical.record().as_json(), expected_record);
    let exact = current_attempt
        .lookup_operation(
            &profile,
            originals.request(),
            Some((target.event(), target.payload(), &originals, &historical)),
        )
        .unwrap()
        .unwrap();
    assert_eq!(exact.0, original_result);
    assert_eq!(exact.1, original_receipt);
    loader.check(&store, &after.source).unwrap();

    // A later retirement must lift T from the previous complete B owner.
    // P's event body is deliberately unavailable: retaining T may not depend
    // on replaying P after P's original has lawfully left the live history.
    {
        use crate::read_view::acquisition::prepare_current_retirement_attempt_v1;
        use keelume_engine::attempt::live::AttemptEventReadV1;
        use keelume_engine::attempt::live::retirement::{
            AttemptRetirementSeedPageV1, AttemptRetirementSeedsDescriptorV1,
        };
        let mut reseed_view = acquire_current(&store).unwrap();
        let retained_target = store
            .lookup_current_operation_v2(&reseed_view.source, &target_address)
            .unwrap()
            .unwrap();
        let target_link = reseed_view
            .initialized()
            .unwrap()
            .attempt
            .event_record_link(&profile, retained_target.event(), retained_target.payload())
            .unwrap();
        let demand = AttemptEventReadV1::from_payload(&profile, retained_target.payload()).unwrap();
        let predecessor = demand
            .predecessor()
            .expect("checkpoint T has predecessor P");
        let predecessor_address = OperationAddress::Public(OperationKey {
            generation_id: store.generation_id().clone(),
            operation_epoch: predecessor.coordinate().operation_epoch(),
            operation_id: predecessor.coordinate().operation_id().clone(),
        });
        let original_predecessor = store
            .lookup_current_operation_v2(&reseed_view.source, &predecessor_address)
            .unwrap()
            .unwrap();
        let predecessor_body = keelume_model::current::CurrentEventEnvelopeV1::from_payload(
            &original_predecessor.event().payload,
        )
        .unwrap()
        .body;
        let target_body = keelume_model::current::CurrentEventEnvelopeV1::from_payload(
            &retained_target.event().payload,
        )
        .unwrap()
        .body;
        assert_ne!(predecessor_body, target_body);
        assert!(!intent_references.contains(&predecessor_body));
        assert!(!authority_references.contains(&predecessor_body));
        let path = content_chunk(isolated.path(), &predecessor_body);
        let previous_bytes = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();

        let retained = prepare_current_retirement_attempt_v1(
            &store,
            &mut reseed_view,
            std::slice::from_ref(&retained_target),
        )
        .unwrap();
        assert_eq!(retained.seeds.descriptor().count(), 1);
        let bucket = AttemptRetirementSeedsDescriptorV1::bucket_for(&target_link).unwrap();
        let page_reference = retained
            .seeds
            .descriptor()
            .bucket(bucket)
            .unwrap()
            .first()
            .expect("T has its own planned seed page");
        let page_content = retained
            .seeds
            .contents()
            .iter()
            .find(|content| content.reference() == page_reference)
            .unwrap();
        let page = AttemptRetirementSeedPageV1::from_content(page_content).unwrap();
        let [entry] = page.entries() else {
            panic!("one retained T seed");
        };
        assert_eq!(
            entry.link(),
            &target_link,
            "copy T rather than requiring missing P"
        );
        let state_content = retained
            .seeds
            .contents()
            .iter()
            .find(|content| content.reference() == entry.state_reference())
            .unwrap();
        let state = entry.owner_state(state_content).unwrap();
        for reference in AttemptCurrentV2::owner_content_references(&state).unwrap() {
            assert!(
                retained
                    .seeds
                    .contents()
                    .iter()
                    .any(|content| content.reference() == &reference),
                "planned T seed includes its complete inner content closure"
            );
        }
        let current = &reseed_view.initialized().unwrap().attempt;
        let seed = AttemptCurrentV2::restore_record_seed(
            &profile,
            current.project(),
            store.generation_id(),
            reseed_view.source.cut().last_sequence,
            &target_link,
            &state,
            retained.seeds.contents(),
            keelume_engine::attempt::live::AttemptHistoryFactsV1::new(
                &reseed_view.initialized().unwrap().work_package,
            ),
        )
        .unwrap();
        let mut target_originals = AttemptOriginalsV1::default();
        let originals = target_originals
            .event(&store, &profile, retained_target.payload())
            .unwrap();
        let restored = current
            .bind_record_seed(
                &profile,
                retained_target.event(),
                retained_target.payload(),
                &originals,
                &seed,
            )
            .unwrap();
        assert_eq!(restored.record().as_json(), expected_record);
        let exact = current
            .lookup_operation(
                &profile,
                originals.request(),
                Some((
                    retained_target.event(),
                    retained_target.payload(),
                    &originals,
                    &restored,
                )),
            )
            .unwrap()
            .unwrap();
        assert_eq!(exact.0, original_result);
        assert_eq!(exact.1, original_receipt);
        target_originals.check(&store, &reseed_view.source).unwrap();
        reseed_view.check(&store).unwrap();
        std::fs::write(&path, previous_bytes).unwrap();
    }

    // Removing either required pending original must fail full B restoration.
    // It must not become Originals/None merely because the target is completed.
    for reference in [&intent_references[0], &authority_references[0]] {
        // Each case starts with valid, freshly acquired observations. Restoring
        // the previous case's file must not make the next refusal vacuous.
        let before_missing = acquire_current(&store).unwrap();
        let before_owner = &before_missing.initialized().unwrap().attempt;
        let before_target = store
            .lookup_current_operation_v2(&before_missing.source, &target_address)
            .unwrap()
            .unwrap();
        let mut observed = AttemptOriginalsV1::default();
        prepare_attempt_retirement_boundary_v1(
            &store,
            &before_missing.source,
            before_owner,
            &before_target,
            &mut observed,
        )
        .unwrap();
        observed.check(&store, &before_missing.source).unwrap();
        let path = content_chunk(isolated.path(), reference);
        let bytes = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let mut missing = AttemptOriginalsV1::default();
        assert!(
            prepare_attempt_retirement_boundary_v1(
                &store,
                &before_missing.source,
                before_owner,
                &before_target,
                &mut missing,
            )
            .is_err()
        );
        assert!(observed.check(&store, &before_missing.source).is_err());
        std::fs::write(&path, bytes).unwrap();
    }

    // Reacquire after restoring the negative controls; old observations remain
    // invalid. Then change a transitive pending content at the same logical cut.
    let fresh = acquire_current(&store).unwrap();
    let current_attempt = &fresh.initialized().unwrap().attempt;
    let target = store
        .lookup_current_operation_v2(&fresh.source, &target_address)
        .unwrap()
        .unwrap();
    let mut drift = AttemptOriginalsV1::default();
    let basis = prepare_attempt_retirement_boundary_v1(
        &store,
        &fresh.source,
        current_attempt,
        &target,
        &mut drift,
    )
    .unwrap();
    assert!(matches!(basis, AttemptReconstructionBasisV1::Boundary(_)));
    drift.check(&store, &fresh.source).unwrap();
    let cut = fresh.source.cut().clone();
    let path = content_chunk(isolated.path(), &authority_references[0]);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[0] ^= 1;
    std::fs::write(path, bytes).unwrap();
    assert_eq!(fresh.source.cut(), &cut);
    assert!(drift.check(&store, &fresh.source).is_err());
    pending.ensure_current().unwrap();
}

// Reuse a genuine historical Save in the existing fixture. The final reduction
// receives only the target original and the restored predecessor subset.
fn assert_attempt_retirement_seed_roundtrip(fixture: &Fixture, request: &Value) {
    use crate::attempt::originals::{
        AttemptOriginalsV1, AttemptReconstructionBasisV1, publish_contents,
    };
    use crate::read_view::acquisition::{
        acquire_attempt_retirement_boundary_v1, acquire_current,
        prepare_attempt_retirement_boundary_v1, prepare_current_retirement_attempt_v1,
    };
    use keelume_engine::attempt::live::retirement::{
        AttemptRetirementSeedPageV1, AttemptRetirementSeedsDescriptorV1,
    };
    use keelume_engine::attempt::live::{AttemptCurrentV2, AttemptEventReadV1};
    use keelume_model::{
        ObjectRef, ValidatedText,
        canonical::{CanonicalPayload, ContentRefV1},
        current::{BeforeRoots, CURRENT_RETIREMENT_ROUTE, CurrentEventPayload, OwnerDelta},
        event::{EventReceipt, OperationAddress, OperationKey},
    };
    use keelume_store::{Store, StoreErrorCode, StoreRoot, ledger::EventDraft};

    let mut cut = fixture.cut();
    let key = keelume_engine::attempt::live::save::request::AttemptSaveRequestV1::from_json(
        &Fixture::bytes(request),
    )
    .unwrap()
    .operation_key();
    let target = cut
        .store
        .lookup_current_operation_v2(&cut.view.source, &OperationAddress::Public(key))
        .unwrap()
        .unwrap();
    let mut baseline = AttemptOriginalsV1::default();
    let owner = &cut.view.initialized().unwrap().attempt;
    let basis = prepare_attempt_retirement_boundary_v1(
        &cut.store,
        &cut.view.source,
        owner,
        &target,
        &mut baseline,
    )
    .unwrap();
    assert!(matches!(&basis, AttemptReconstructionBasisV1::Boundary(_)));
    let (originals, expected) = baseline
        .reconstruct(
            &cut.store,
            &cut.view.source,
            owner,
            &target,
            &basis,
            &cut.view.initialized().unwrap().work_package,
        )
        .unwrap();
    baseline.check(&cut.store, &cut.view.source).unwrap();
    let prepared = prepare_current_retirement_attempt_v1(
        &cut.store,
        &mut cut.view,
        std::slice::from_ref(&target),
    )
    .unwrap();
    assert!(!prepared.original_contents.is_empty());
    let prepared = prepared.seeds;
    assert_eq!(
        prepared.descriptor().count(),
        1,
        "one uncovered direct predecessor"
    );
    let owner = &cut.view.initialized().unwrap().attempt;
    let profile = cut.view.source.profile();
    let link = AttemptEventReadV1::from_payload(profile, target.payload())
        .unwrap()
        .predecessor()
        .unwrap()
        .clone();
    let bucket = AttemptRetirementSeedsDescriptorV1::bucket_for(&link).unwrap();
    let first = prepared
        .descriptor()
        .bucket(bucket)
        .unwrap()
        .first()
        .unwrap();
    let page_content = prepared
        .contents()
        .iter()
        .find(|c| c.reference() == first)
        .unwrap();
    let page = AttemptRetirementSeedPageV1::from_content(page_content).unwrap();
    assert!(page.next().is_none());
    let [entry] = page.entries() else {
        panic!("one necessary predecessor entry");
    };
    assert_eq!(entry.link(), &link);
    let state_content = prepared
        .contents()
        .iter()
        .find(|c| c.reference() == entry.state_reference())
        .unwrap();
    let state = entry.owner_state(state_content).unwrap();
    let refs = AttemptCurrentV2::owner_content_references(&state).unwrap();
    let contents = refs
        .iter()
        .map(|reference| {
            prepared
                .contents()
                .iter()
                .find(|c| c.reference() == reference)
                .unwrap()
                .clone()
        })
        .collect::<Vec<_>>();
    let restore = |contents: &[keelume_engine::attempt::live::AttemptContentV1]| {
        AttemptCurrentV2::restore_record_seed(
            profile,
            owner.project(),
            owner.generation_id(),
            cut.view.source.cut().last_sequence,
            &link,
            &state,
            contents,
            keelume_engine::attempt::live::AttemptHistoryFactsV1::new(
                &cut.view.initialized().unwrap().work_package,
            ),
        )
    };
    let seed = restore(&contents).unwrap();
    assert!(!contents.is_empty());
    assert!(
        restore(&contents[1..]).is_err(),
        "missing necessary subset content must fail"
    );
    let actual = owner
        .reconstruct_event(
            profile,
            target.event(),
            target.payload(),
            &originals,
            Some(&seed),
            keelume_engine::attempt::live::AttemptHistoryFactsV1::new(
                &cut.view.initialized().unwrap().work_package,
            ),
        )
        .unwrap();
    assert_eq!(actual.link(), expected.link());
    assert_eq!(actual.record().as_json(), expected.record().as_json());
    assert!(
        owner
            .prepare_retirement_record_seeds_v1(profile, &[seed.clone(), seed],)
            .is_err(),
        "duplicate full links must not encode repeated lineages"
    );
    let mut changed = serde_json::to_value(prepared.descriptor()).unwrap();
    changed["count"] = json!(2);
    assert!(AttemptRetirementSeedsDescriptorV1::from_value(&changed).is_err());
    cut.view.check(&cut.store).unwrap();

    // Bind these same genuine historical facts through a real synthetic B/E.
    // The current owner already has a newer Save, so no extra lifecycle event
    // is needed to force the nonempty historical-seed consumer.
    let target_address = target.payload().operation_address.clone();
    let expected_receipt = EventReceipt::from(target.event());
    let expected_result = target.payload().first_result.clone();
    let expected_record = expected.record().as_json();
    let required = [
        first.clone(),
        entry.state_reference().clone(),
        refs[0].clone(),
    ];
    let profile = cut.view.source.profile().clone();
    let isolated = tempfile::tempdir().unwrap();
    copy_fixture_tree(
        &fixture.root.path().join(".keelume"),
        &isolated.path().join(".keelume"),
    );
    let (store, _) = Store::open_current_v2(
        StoreRoot::new(isolated.path().canonicalize().unwrap()),
        &profile,
    )
    .unwrap();
    let before = acquire_current(&store).unwrap();
    let mut owners = before.initialized().unwrap().clone();
    let (mut lease, source) = store
        .acquire_current_writer_with_source_v2(&profile, Some(&before.source))
        .unwrap();
    let target = store
        .lookup_current_operation_v2(&source, &target_address)
        .unwrap()
        .unwrap();
    assert!(
        owners
            .attempt
            .current_event_seed(&profile, target.event(), target.payload())
            .unwrap()
            .is_none()
    );
    assert!(owners.attempt.record_seed(&link).unwrap().is_none());
    let epoch = owners.bootstrap.operation_epoch();
    owners.bootstrap = owners
        .bootstrap
        .prepare_retention(owners.bootstrap.root(), owners.bootstrap.retired_through())
        .unwrap();
    let (states, contents) = owners.owner_states_with_contents().unwrap();
    for contents in [
        contents,
        prepared
            .contents()
            .iter()
            .map(|content| content.as_current())
            .collect(),
    ] {
        let published =
            crate::read_view::acquisition::publish_current_contents(&store, &lease, &contents)
                .unwrap();
        store.check_content_publications_v1(&published).unwrap();
    }
    let plan_bytes = keelume_model::canonicalize_json_value_v1(&json!({
        "fixture":"nonempty historical Attempt seed consumer",
        "cleanup_authorized":false,
        "attempt_reconstruction_seeds_v1":prepared.descriptor()
    }))
    .unwrap();
    let plan =
        ContentRefV1::new(support::digest_bytes(&plan_bytes), plan_bytes.len() as u64).unwrap();
    store
        .publish_content_v1(&lease, &plan, &mut plan_bytes.as_slice())
        .unwrap();
    let catalog = store
        .publish_current_retained_operations_v1(&lease, &source, std::slice::from_ref(&target))
        .unwrap();
    let history_seed = store
        .current_retained_history_seed_v1(&source)
        .unwrap()
        .expect("the fixture has a real post-retirement history boundary");
    let history = store
        .observe_current_retirement_history_boundary_v1(&source, history_seed.position().ordinal)
        .unwrap();
    let base = store
        .prepare_current_retirement_base_with_retention_v1(
            &lease,
            &source,
            &states,
            &owners.dependencies(store.project_artifact()).unwrap(),
            &plan,
            &catalog,
            &history,
        )
        .unwrap();
    let operation = support::digest_bytes(b"isolated historical seed retirement");
    let payload = CurrentEventPayload {
        payload_version: 3,
        profile: profile.clone(),
        operation_address: OperationAddress::Public(OperationKey {
            generation_id: store.generation_id().clone(),
            operation_epoch: epoch,
            operation_id: operation.clone(),
        }),
        route: ValidatedText::new(CURRENT_RETIREMENT_ROUTE).unwrap(),
        request_fingerprint: operation.clone(),
        before_roots: BeforeRoots::Initialized(source.roots().to_vec()),
        after_roots: owners.roots(),
        deltas: states
            .iter()
            .map(|state| OwnerDelta {
                owner: state.owner,
                delta_version: 1,
                payload: CanonicalPayload::from_value(json!({
                    "kind":"retirement_state_reference",
                    "state_version":state.state_version,
                    "root":state.root,
                }))
                .unwrap(),
            })
            .collect(),
        first_result: CanonicalPayload::from_value(json!({
            "fixture":"synthetic B/E only",
            "public_maintenance_admission":false
        }))
        .unwrap(),
    };
    let committed = store
        .append_current_retirement_v1(
            &mut lease,
            &source,
            EventDraft {
                protocol: keelume_model::NG_PROTOCOL.into(),
                generation_id: store.generation_id().clone(),
                operation_id: operation,
                actor: keelume_model::DeclaredRef::new("fixture-maintainer").unwrap(),
                action: ValidatedText::new(CURRENT_RETIREMENT_ROUTE).unwrap(),
                subjects: vec![ObjectRef::Project {
                    project_id: owners.bootstrap.project().id.clone(),
                }],
                artifacts: Vec::new(),
                payload: payload.to_payload().unwrap(),
            },
            &base,
        )
        .unwrap();
    let (_, is_new, locator) = committed.into_parts();
    assert!(is_new);
    if let Err(error) = locator {
        assert_eq!(error.code, StoreErrorCode::RecoveryRequired);
    }
    let uninstalled = store.acquire_current_v2(&profile).unwrap();
    let installed = store
        .publish_current_retirement_v1(&lease, &uninstalled)
        .unwrap();
    store
        .rebuild_current_locator_v2(&lease, &installed)
        .unwrap();
    drop(lease);

    let after = acquire_current(&store).unwrap();
    let owner = &after.initialized().unwrap().attempt;
    let target = store
        .lookup_current_operation_v2(&after.source, &target_address)
        .unwrap()
        .unwrap();
    let mut loader = AttemptOriginalsV1::default();
    let basis =
        prepare_attempt_retirement_boundary_v1(&store, &after.source, owner, &target, &mut loader)
            .unwrap();
    assert!(matches!(&basis, AttemptReconstructionBasisV1::Boundary(_)));
    let decoded = loader
        .retirement_record_seed_v1(&store, &after.source, &link)
        .unwrap()
        .expect("nonempty B.plan must supply this exact historical predecessor");
    assert_eq!(decoded.link(), link);
    let (originals, historical) = loader
        .reconstruct(
            &store,
            &after.source,
            owner,
            &target,
            &basis,
            &after.initialized().unwrap().work_package,
        )
        .unwrap();
    assert_eq!(historical.record().as_json(), expected_record);
    let exact = owner
        .lookup_operation(
            &profile,
            originals.request(),
            Some((target.event(), target.payload(), &originals, &historical)),
        )
        .unwrap()
        .unwrap();
    assert_eq!(exact.0, expected_result);
    assert_eq!(exact.1, expected_receipt);
    loader.check(&store, &after.source).unwrap();

    let mut closure_view = acquire_current(&store).unwrap();
    let previous_contents = crate::read_view::acquisition::previous_attempt_retirement_contents_v1(
        &store,
        &mut closure_view,
    )
    .unwrap();
    for reference in &required {
        assert!(
            previous_contents.contains(reference),
            "previous retirement closure must include seed page, state and inner content"
        );
    }
    closure_view.check(&store).unwrap();

    // Historical E's exact B/owner closure is deliberately smaller than the
    // newest B's live seed-reconstruction closure. The old plan and catalog
    // descriptor remain, but a seed-only page/state is not an Exact input.
    let retirement_address = closure_view
        .source
        .retirement_membership_v1()
        .unwrap()
        .decision_payload()
        .operation_address
        .clone();
    let retirement_event = store
        .lookup_current_operation_v2(&closure_view.source, &retirement_address)
        .unwrap()
        .unwrap();
    let exact_closure = crate::read_view::acquisition::current_retirement_event_closure_v1(
        &store,
        &closure_view.source,
        &retirement_event,
    )
    .unwrap()
    .unwrap();
    assert!(exact_closure.files().any(|file| file.role()
        == keelume_store::current_state::CurrentRetirementFileRoleV1::RetirementBase));
    assert!(
        exact_closure
            .content_references()
            .any(|reference| reference == &plan)
    );
    assert!(exact_closure.content_references().any(|reference| {
        reference
            == closure_view
                .source
                .retirement_membership_v1()
                .unwrap()
                .catalog_reference()
                .unwrap()
    }));
    for seed_only in &required[..2] {
        assert!(
            !exact_closure
                .content_references()
                .any(|reference| reference == seed_only),
            "historical E must not pin old reconstruction seed controls"
        );
    }
    store
        .check_current_retirement_closure_v1(&closure_view.source, &exact_closure)
        .unwrap();

    let seed_page_path = content_chunk(isolated.path(), &required[0]);
    let seed_page_bytes = std::fs::read(&seed_page_path).unwrap();
    std::fs::remove_file(&seed_page_path).unwrap();
    let without_seed = acquire_current(&store).unwrap();
    let retirement_event = store
        .lookup_current_operation_v2(&without_seed.source, &retirement_address)
        .unwrap()
        .unwrap();
    let exact_without_seed = crate::read_view::acquisition::current_retirement_event_closure_v1(
        &store,
        &without_seed.source,
        &retirement_event,
    )
    .unwrap()
    .unwrap();
    store
        .check_current_retirement_closure_v1(&without_seed.source, &exact_without_seed)
        .unwrap();
    std::fs::write(seed_page_path, seed_page_bytes).unwrap();

    // Replace only an owner inner chunk between semantic decoding and the
    // physical closure acquisition. B's own direct sources remain untouched,
    // so its guards alone cannot cover this observation handoff.
    let handoff_view = acquire_current(&store).unwrap();
    let handoff_event = store
        .lookup_current_operation_v2(&handoff_view.source, &retirement_address)
        .unwrap()
        .unwrap();
    let handoff_base = store
        .read_current_retirement_event_base_v1(&handoff_view.source, &handoff_event)
        .unwrap()
        .unwrap();
    let attempt_state = handoff_base
        .base()
        .owner_states()
        .iter()
        .find(|state| state.owner == keelume_model::current::profile::CurrentOwner::Attempt)
        .unwrap();
    let inner_reference = AttemptCurrentV2::owner_content_references(attempt_state)
        .unwrap()
        .into_iter()
        .find(|reference| {
            reference.chunk_count() != 0
                && !handoff_base
                    .base()
                    .direct_content_references()
                    .contains(reference)
        })
        .expect("fixture has an Attempt inner content outside B's direct decoder closure");
    let handoff_path = content_chunk(isolated.path(), &inner_reference);
    let handoff_fired = std::rc::Rc::new(std::cell::Cell::new(false));
    let fired = std::rc::Rc::clone(&handoff_fired);
    crate::read_view::acquisition::set_retirement_event_semantic_handoff_for_test(move || {
        let bytes = std::fs::read(&handoff_path).unwrap();
        let replacement = handoff_path.with_extension("semantic-handoff-replacement");
        assert!(!replacement.exists());
        std::fs::write(&replacement, &bytes).unwrap();
        #[cfg(unix)]
        let previous_inode = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&handoff_path).unwrap().ino()
        };
        std::fs::rename(replacement, &handoff_path).unwrap();
        assert_eq!(std::fs::read(&handoff_path).unwrap(), bytes);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_ne!(
                std::fs::metadata(&handoff_path).unwrap().ino(),
                previous_inode
            );
        }
        fired.set(true);
    });
    let rejected = crate::read_view::acquisition::current_retirement_event_closure_v1(
        &store,
        &handoff_view.source,
        &handoff_event,
    )
    .err()
    .expect("semantic reads must not adopt a replacement inode during handoff");
    assert!(
        handoff_fired.get(),
        "the defect must occur at the intended handoff"
    );
    assert_eq!(rejected.code(), "read_source_changed");
    store
        .check_current_retirement_base_v1(handoff_base.base())
        .unwrap();
    store
        .resolve_current_retirement_closure_v1(
            &handoff_view.source,
            std::slice::from_ref(&inner_reference),
            &[],
        )
        .unwrap();

    // The one-shot hook is consumed. An independent acquisition accepts the
    // unchanged canonical bytes with the new, consistently observed identity.
    let fresh_handoff = acquire_current(&store).unwrap();
    let fresh_event = store
        .lookup_current_operation_v2(&fresh_handoff.source, &retirement_address)
        .unwrap()
        .unwrap();
    let fresh_closure = crate::read_view::acquisition::current_retirement_event_closure_v1(
        &store,
        &fresh_handoff.source,
        &fresh_event,
    )
    .unwrap()
    .unwrap();
    store
        .check_current_retirement_closure_v1(&fresh_handoff.source, &fresh_closure)
        .unwrap();
    fresh_handoff.check(&store).unwrap();

    for (kind, reference) in ["page", "state", "inner"].into_iter().zip(&required) {
        // Restore and reacquire between cases: no refusal may rely on the
        // previous case's stale observation. B is restored before the defect.
        let fresh = acquire_current(&store).unwrap();
        let mut observed = AttemptOriginalsV1::default();
        acquire_attempt_retirement_boundary_v1(&store, &fresh.source, &mut observed)
            .unwrap()
            .unwrap();
        assert!(
            observed
                .retirement_record_seed_v1(&store, &fresh.source, &link)
                .unwrap()
                .is_some()
        );
        observed.check(&store, &fresh.source).unwrap();
        let mut missing = AttemptOriginalsV1::default();
        acquire_attempt_retirement_boundary_v1(&store, &fresh.source, &mut missing)
            .unwrap()
            .unwrap();
        let path = content_chunk(isolated.path(), reference);
        let bytes = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let result = missing
            .retirement_record_seed_v1(&store, &fresh.source, &link)
            .and_then(|seed| {
                assert!(seed.is_some(), "missing {kind} must not become absent seed");
                // Shared B inner contents may already be pooled; their
                // physical observations must still reject a missing source.
                missing.check(&store, &fresh.source)
            });
        assert!(result.is_err(), "missing required seed {kind} must fail");
        assert!(observed.check(&store, &fresh.source).is_err());
        std::fs::write(path, bytes).unwrap();
    }

    let fresh = acquire_current(&store).unwrap();
    let mut drift = AttemptOriginalsV1::default();
    acquire_attempt_retirement_boundary_v1(&store, &fresh.source, &mut drift)
        .unwrap()
        .unwrap();
    assert!(
        drift
            .retirement_record_seed_v1(&store, &fresh.source, &link)
            .unwrap()
            .is_some()
    );
    drift.check(&store, &fresh.source).unwrap();
    let path = content_chunk(isolated.path(), &required[0]);
    let replacement = path.with_extension("replacement");
    std::fs::write(&replacement, std::fs::read(&path).unwrap()).unwrap();
    std::fs::rename(replacement, path).unwrap();
    assert!(
        drift.check(&store, &fresh.source).is_err(),
        "same bytes in another inode must invalidate the acquired seed page"
    );
    cut.view.check(&cut.store).unwrap();
}

// Extend the genuine Save fixture rather than publishing a synthetic owner
// event. Live originals stay intact while index/HEAD lose individual dependencies.
fn assert_attempt_save_exact_seed(fixture: &Fixture, request: &Value, is_current: bool) {
    use crate::attempt::originals::{AttemptOriginalsV1, AttemptReconstructionBasisV1};
    use crate::read_view::acquisition::prepare_attempt_retirement_boundary_v1;
    use keelume_engine::attempt::live::{AttemptContentV1, AttemptCurrentV2, AttemptEventReadV1};
    use keelume_model::{
        canonical::{CanonicalPayload, ContentRefV1},
        event::OperationAddress,
    };
    let cut = fixture.cut();
    let profile = cut.view.source.profile();
    let owner = &cut.view.initialized().unwrap().attempt;
    let key = keelume_engine::attempt::live::save::request::AttemptSaveRequestV1::from_json(
        &Fixture::bytes(request),
    )
    .unwrap()
    .operation_key();
    let event = cut
        .store
        .lookup_current_operation_v2(&cut.view.source, &OperationAddress::Public(key))
        .unwrap()
        .unwrap();
    let seed = owner
        .current_event_seed(profile, event.event(), event.payload())
        .unwrap();
    if !is_current {
        assert!(
            seed.is_none(),
            "newer record must not stand for an old Save"
        );
        assert_attempt_retirement_seed_roundtrip(fixture, request);
        return;
    }
    let seed = seed.expect("the exact current Save has a checked record");
    let mut loader = AttemptOriginalsV1::default();
    let originals = loader.event(&cut.store, profile, event.payload()).unwrap();
    let bound = owner
        .bind_record_seed(profile, event.event(), event.payload(), &originals, &seed)
        .unwrap();
    let link = originals.predecessor().unwrap();
    let predecessor = cut
        .store
        .lookup_current_operation_v2(
            &cut.view.source,
            &OperationAddress::Public(keelume_model::event::OperationKey {
                generation_id: cut.store.generation_id().clone(),
                operation_epoch: link.coordinate().operation_epoch(),
                operation_id: link.coordinate().operation_id().clone(),
            }),
        )
        .unwrap()
        .unwrap();
    let basis = prepare_attempt_retirement_boundary_v1(
        &cut.store,
        &cut.view.source,
        owner,
        &predecessor,
        &mut loader,
    )
    .unwrap();
    assert!(matches!(&basis, AttemptReconstructionBasisV1::Boundary(_)));
    let (_, previous) = loader
        .reconstruct(
            &cut.store,
            &cut.view.source,
            owner,
            &predecessor,
            &basis,
            &cut.view.initialized().unwrap().work_package,
        )
        .unwrap();
    let reduced = owner
        .reconstruct_event(
            profile,
            event.event(),
            event.payload(),
            &originals,
            Some(previous.seed()),
            keelume_engine::attempt::live::AttemptHistoryFactsV1::new(
                &cut.view.initialized().unwrap().work_package,
            ),
        )
        .unwrap();
    assert_eq!(bound.record().as_json(), reduced.record().as_json());
    assert_eq!(bound.link(), reduced.link());

    let (state, seed_contents) = owner.record_seed_state(profile, &seed).unwrap();
    assert!(!seed_contents.is_empty());
    let restore = |contents: &[AttemptContentV1]| {
        AttemptCurrentV2::restore_record_seed(
            profile,
            cut.view.initialized().unwrap().bootstrap.project(),
            cut.store.generation_id(),
            cut.view.source.cut().last_sequence,
            &seed.link(),
            &state,
            contents,
            keelume_engine::attempt::live::AttemptHistoryFactsV1::new(
                &cut.view.initialized().unwrap().work_package,
            ),
        )
    };
    assert_eq!(
        restore(&seed_contents).unwrap().record().as_json(),
        seed.record().as_json()
    );
    assert!(
        restore(&seed_contents[1..]).is_err(),
        "a necessary seed content cannot disappear"
    );

    let demand = AttemptEventReadV1::from_payload(profile, event.payload()).unwrap();
    let mut contents = loader
        .contents(&cut.store, &demand.content_references())
        .unwrap();
    let metadata = contents
        .iter()
        .find(|c| c.reference() == demand.request_reference())
        .unwrap();
    let request_refs = demand
        .request_content_references(metadata.payload())
        .unwrap();
    for reference in request_refs {
        if !contents
            .iter()
            .any(|content| content.reference() == &reference)
        {
            contents.push(loader.content(&cut.store, &reference).unwrap());
        }
    }
    for defect in ["predecessor", "transition", "result", "record_root"] {
        let mut altered = event.payload().clone();
        let mut delta = altered.deltas[0].payload.as_value().clone();
        let mut bad_contents = contents.clone();
        match defect {
            "predecessor" => {
                delta["predecessor"]["record_root"] =
                    json!(support::digest_bytes(b"another predecessor"))
            }
            "transition" => {
                let bad =
                    CanonicalPayload::from_value(json!({"action":"not the original transition"}))
                        .unwrap();
                let reference = ContentRefV1::new(
                    support::digest_bytes(bad.as_bytes()),
                    bad.as_bytes().len() as u64,
                )
                .unwrap();
                delta["transition_ref"] = json!(reference);
                bad_contents.push(AttemptContentV1::new(reference, bad).unwrap());
            }
            "result" => altered.first_result = CanonicalPayload::from_value(json!({})).unwrap(),
            "record_root" => delta["record_root"] = json!(support::digest_bytes(b"another record")),
            _ => unreachable!(),
        }
        altered.deltas[0].payload = CanonicalPayload::from_value(delta).unwrap();
        if defect == "record_root" {
            assert!(
                owner
                    .current_event_seed(profile, event.event(), &altered)
                    .is_err()
            );
        }
        let bad_originals = AttemptEventReadV1::from_payload(profile, &altered)
            .unwrap()
            .resolve(&bad_contents)
            .unwrap();
        assert!(
            owner
                .bind_record_seed(profile, event.event(), &altered, &bad_originals, &seed)
                .is_err(),
            "exact seed accepted a different {defect}"
        );
    }
    loader.check(&cut.store, &cut.view.source).unwrap();
    cut.ensure_current().unwrap();
}

fn assert_attempt_save_same_stage_content_closure(fixture: &Fixture, request: &Value) {
    use crate::test_support::planning;
    use keelume_engine::attempt::live::AttemptEventReadV1;
    use keelume_model::event::OperationAddress;
    let root = fixture.root.path();
    let cut = fixture.cut();
    let generation = cut.store.generation_id().clone();
    let key = keelume_engine::attempt::live::save::request::AttemptSaveRequestV1::from_json(
        &Fixture::bytes(request),
    )
    .unwrap()
    .operation_key();
    let event = cut
        .store
        .lookup_current_operations_v2(&cut.view.source, &[OperationAddress::Public(key)])
        .unwrap()
        .pop()
        .unwrap()
        .unwrap()
        .unwrap();
    let demand =
        AttemptEventReadV1::from_payload(cut.view.source.profile(), event.payload()).unwrap();
    let mut batch = cut
        .store
        .begin_current_git_source_batch_v1(&cut.view.source)
        .unwrap();
    let (metadata, _) = cut
        .store
        .read_current_git_content_payload_in_batch_v1(
            &cut.view.source,
            &mut batch,
            demand.request_reference(),
        )
        .unwrap();
    let mut references = demand.content_references();
    let originals = demand.request_content_references(&metadata).unwrap();
    assert_eq!(
        originals.len(),
        1,
        "Save requires its separate exact originals"
    );
    references.extend(originals.clone());
    let mut required = Vec::new();
    for reference in &references {
        let chunks = cut
            .store
            .inspect_current_git_content_in_batch_v1(&cut.view.source, &mut batch, reference)
            .unwrap();
        assert!(!chunks.is_empty());
        required.push(chunks[0].path().as_str().to_owned());
    }
    cut.store
        .finish_current_git_segment_batch_v1(&cut.view.source, &batch)
        .unwrap();
    cut.ensure_current().unwrap();
    drop(cut);
    planning::git(root, &["add", "--", ".keelume"]);
    planning::git(
        root,
        &["commit", "-qm", "Save complete Attempt content closure"],
    );
    let check = |complete: bool| {
        let authority = fixture.authority_bytes();
        let index = std::fs::read(root.join(".git/index")).unwrap();
        let head = planning::head(root);
        let result = crate::attempt::acquire_saved_generation_baseline(
            fixture.roots(),
            &generation,
            head.clone(),
        );
        assert_eq!(
            result.is_ok(),
            complete,
            "same-stage Attempt closure: {result:?}"
        );
        assert_eq!(fixture.authority_bytes(), authority);
        assert_eq!(std::fs::read(root.join(".git/index")).unwrap(), index);
        assert_eq!(planning::head(root), head);
    };
    check(true);
    // The request, transition and nested Save originals are independent edges.
    for relative in &required {
        let bytes = std::fs::read(root.join(relative)).unwrap();
        planning::git(root, &["rm", "--cached", "--", relative]);
        check(false);
        assert_eq!(std::fs::read(root.join(relative)).unwrap(), bytes);
        planning::git(root, &["add", "-f", "--", relative]);
    }
    let original = required.last().unwrap();
    planning::git(root, &["rm", "--cached", "--", original]);
    planning::git(
        root,
        &["commit", "-qm", "Omit saved Attempt Save originals"],
    );
    check(false);
    planning::git(root, &["add", "-f", "--", original]);
    planning::git(
        root,
        &["commit", "-qm", "Restore saved Attempt Save originals"],
    );
    check(true);
}

impl Fixture {
    // Only this named fixture: complete public P@3 -> P@6 and Frozen@2 -> @3.
    // Originals/returns are retained by the caller, never replaced by roots here.
    pub(crate) fn rf_count_history_rebase(&self, mut declaration: Value) -> Value {
        assert!(self.setup_request_journal.is_some() && self.setup_outcome_journal.is_some());
        let work_package = keelume_model::WorkPackageId::new("T-1").unwrap();
        let before = self.cut();
        let before_cut = before.view.source.cut().clone();
        assert_eq!(
            before
                .view
                .initialized()
                .unwrap()
                .work_package
                .current_records()
                .count(),
            1
        );
        assert_eq!(
            before
                .view
                .initialized()
                .unwrap()
                .work_package
                .latest(&work_package)
                .unwrap()
                .reference()
                .revision
                .get(),
            2
        );
        declaration["project_id"] = json!("PROJECT");
        for (revision, state, action, route) in [
            (4, "draft", PlanAction::SavePlan, "plan_save_draft"),
            (5, "frozen", PlanAction::Freeze, "plan_freeze"),
        ] {
            declaration["revision"] = json!(revision);
            declaration["state"] = json!(state);
            let cut = self.cut();
            let request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"operation_epoch":self.operation_epoch(),
                "generation_id":cut.store.generation_id(),"project_id":"PROJECT","operation_id":self.operation(),"route":route,
                "actor_reference":"plan-courier","author_reference":"plan-author",
                "confirmation":{"actor_reference":"plan-courier","statement":"Publish the complete RF successor"},
                "expected_planning_root":cut.view.initialized().unwrap().planning.root(),
                "workspace_binding_digest":crate::planning::service::declared_binding_digest(&cut.authority).unwrap(),
                "previous":{"plan_id":"P","revision":revision-1},"candidate":declaration,
                "markdown_body":"# Complete RF successor\r\n","additional_contributions":[]});
            assert_eq!(self.plan(action, &request).unwrap()["commit"], "committed");
        }
        let packets = {
            let output = self
                .plan_output(PlanAction::ReviewPacket, &self.plan_selector(5))
                .unwrap();
            let wire = output.as_json();
            plan_seed_packet_identities(wire)
                .into_iter()
                .zip(wire["packets"].as_array().unwrap())
                .map(|(mut packet, facts)| {
                    packet["current_result"] = facts["current_result"].clone();
                    packet
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(
            packets.len(),
            4,
            "actual successor slots, not a guessed event allowance"
        );
        for (index, packet) in packets.into_iter().enumerate() {
            let mut request = json!({"operation_epoch":self.operation_epoch(),"operation_id":self.operation(),"route":"plan_review_record",
                "candidate_ref":{"plan_id":"P","revision":5},"packet_root":packet["packet_root"],"slot":packet["slot"],
                "reviewer_reference":format!("independent-plan-reviewer-{index}"),"courier_reference":"review-courier",
                "verdict":"pass","summary":"Review the complete successor and original commitment delta",
                "passed_obligations":packet["passed_obligations"],"findings":[],"predecessor_dispositions":[],"supporting_context":[]});
            let correct = !packet["current_result"].is_null();
            if correct {
                request["route"] = json!("plan_review_correct");
                request["reviewer_reference"] =
                    packet["current_result"]["metadata"]["reviewer_reference"].clone();
                request["previous_result_root"] = packet["current_result"]["result_root"].clone();
                request["correction_reason"] = json!("Fresh complete successor review");
            }
            let bindings = crate::review::input::SUBMISSION_BINDINGS
                .into_iter()
                .map(|key| (key.to_owned(), Value::Null))
                .collect::<serde_json::Map<_, _>>();
            let input = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":3,
                "generation_id":self.cut().store.generation_id(),"project_id":"PROJECT","bindings":bindings,"request":request});
            let prepared = self.plan(PlanAction::SubmissionPrepare, &input).unwrap();
            self.plan(
                if correct {
                    PlanAction::ReviewCorrect
                } else {
                    PlanAction::ReviewRecord
                },
                &prepared["request_template"],
            )
            .unwrap();
        }
        self.decide_named_plan("P", 5, false);
        self.decide_named_plan("P", 6, true);
        let cut = self.cut();
        let old = cut
            .view
            .initialized()
            .unwrap()
            .work_package
            .latest(&work_package)
            .unwrap();
        assert!(
            cut.view
                .initialized()
                .unwrap()
                .work_package
                .latest_approved(&work_package)
                .is_none()
        );
        let selector = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "generation_id":cut.store.generation_id(),"project_id":"PROJECT","work_package_id":work_package});
        let preparation = self
            .work_package_wire("preparation-context", &selector)
            .unwrap();
        let facts = &preparation.as_json()["facts"];
        let sources = facts["required_sources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| {
                let pointer = row["$ref"].as_str().expect("public Plan-source reference");
                assert_eq!(row.as_object().unwrap().len(), 1);
                assert!(
                    pointer.starts_with("/common/plan_facts/")
                        && pointer.contains("/facts/commitment_sources/")
                );
                facts.pointer(pointer).unwrap()["id"].clone()
            })
            .collect::<Vec<_>>();
        assert!(!sources.is_empty());
        let mut request = candidate_input(old, cut.store.generation_id(), self.operation_epoch());
        request["operation_id"] = json!(self.operation());
        request["route"] = json!("work_package_revise_frozen");
        request["actor_reference"] = json!("human-rebase");
        request["confirmation"] = json!({"actor_reference":"human-rebase","statement":"Transmit the exact fixture baseline-change decision"});
        request["previous"] = json!(old.reference());
        request["candidate"]["revision"] = json!(3);
        request["candidate"]["state"] = json!("frozen");
        request["candidate"]["behavior_contract"]["sources"] = json!(sources.iter().map(|id|
            json!({"source_id":id,"applicability":{"kind":"applicable","scenario_ids":["S1"]}})).collect::<Vec<_>>());
        request["candidate"]["behavior_contract"]["scenarios"][0]["basis"] = json!(
            sources
                .iter()
                .map(|id| json!({"kind":"plan_source","source_id":id}))
                .collect::<Vec<_>>()
        );
        request["plan_ref"] = facts["plan_ref"].clone();
        request["selection_event_digest"] = facts["selection_event_digest"].clone();
        request["expected_planning_root"] = json!(cut.view.initialized().unwrap().planning.root());
        request["expected_work_package_root"] =
            json!(cut.view.initialized().unwrap().work_package.root());
        request["workspace_binding_digest"] =
            json!(crate::planning::service::declared_binding_digest(&cut.authority).unwrap());
        request["milestone_bindings"] = json!(
            facts["formal_context"]["responsibilities"]["definitions"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| json!({"definition_id":row["id"],"verification_ids":["V-1"]}))
                .collect::<Vec<_>>()
        );
        request["additional_contributions"] = json!([]);
        request["evolution"] = json!({"baseline_approved":null,"equivalences":[]});
        request["baseline_change"] = json!({"bindings":null,"decision":self.human_rebase_decision(),"observed_revocations":[]});
        drop(preparation);
        let prepared = self.work_package_wire("rebase-prepare", &request).unwrap();
        let request = prepared.as_json()["facts"]["request"].clone();
        assert!(
            request.is_object(),
            "complete producer request, not a fabricated binding"
        );
        drop(prepared);
        let result = self.work_package_wire("revise-frozen", &request).unwrap();
        assert_eq!(result.as_json()["commit"], "committed");
        let after = self.cut();
        assert_eq!(
            after.view.source.cut().last_sequence - before_cut.last_sequence,
            9
        );
        assert_eq!(
            after
                .view
                .initialized()
                .unwrap()
                .work_package
                .current_records()
                .count(),
            1
        );
        assert!(
            after
                .view
                .initialized()
                .unwrap()
                .work_package
                .latest_approved(&work_package)
                .is_none()
        );
        json!({"before":before_cut,"after":after.view.source.cut(),"request":request,"receipt":result.as_json()["receipt"],
            "public_mutation_events":9,"plan_review_slots":4,"new_source_count":sources.len()})
    }

    fn select_empty_frontier(&self) {
        let cut = self.cut();
        let selected = cut
            .view
            .initialized()
            .unwrap()
            .planning
            .selected_approved()
            .unwrap();
        let mut candidate = json!(selected.approval().candidate().unwrap());
        assert_eq!(candidate["revision"], 3);
        candidate["selected_frontier"] = json!([]);
        let markdown = json!(selected.approval().artifact().unwrap().markdown_body);
        for (revision, state, route, action) in [
            (4, "draft", "plan_save_draft", PlanAction::SavePlan),
            (5, "frozen", "plan_freeze", PlanAction::Freeze),
        ] {
            candidate["revision"] = json!(revision);
            candidate["state"] = json!(state);
            let cut = self.cut();
            let request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"operation_epoch":self.operation_epoch(),
                "generation_id":cut.store.generation_id(),"project_id":"PROJECT","operation_id":self.operation(),"route":route,
                "actor_reference":"plan-courier","author_reference":"plan-author",
                "confirmation":{"actor_reference":"plan-courier","statement":"Retain commitments while changing only the declared frontier"},
                "expected_planning_root":cut.view.initialized().unwrap().planning.root(),
                "workspace_binding_digest":crate::planning::service::declared_binding_digest(&cut.authority).unwrap(),
                "previous":{"plan_id":"P","revision":revision-1},"candidate":candidate,
                "markdown_body":markdown,"additional_contributions":[]});
            self.plan(action, &request).unwrap();
        }
        let packets = self
            .plan(PlanAction::ReviewPacket, &self.plan_selector(5))
            .unwrap()["packets"]
            .as_array()
            .unwrap()
            .clone();
        for (index, facts) in packets.iter().enumerate() {
            let packet = &facts["packet"];
            let bindings = crate::review::input::SUBMISSION_BINDINGS
                .into_iter()
                .map(|key| (key.to_owned(), Value::Null))
                .collect::<serde_json::Map<_, _>>();
            let mut request = json!({"operation_epoch":self.operation_epoch(),"operation_id":self.operation(),"route":"plan_review_record",
                "candidate_ref":{"plan_id":"P","revision":5},"packet_root":packet["packet_root"],"slot":packet["slot"],
                "reviewer_reference":format!("independent-plan-reviewer-{index}"),"courier_reference":"review-courier",
                "verdict":"pass","summary":"Review the complete frontier-only Plan successor and original commitment delta",
                "passed_obligations":packet["obligations"].as_array().unwrap().iter()
                    .map(|row|json!({"obligation_key":row["key"],"obligation_root":row["obligation_root"]})).collect::<Vec<_>>(),
                "findings":[],"predecessor_dispositions":[],"supporting_context":[]});
            if !facts["current_result"].is_null() {
                request["route"] = json!("plan_review_correct");
                request["reviewer_reference"] =
                    facts["current_result"]["metadata"]["reviewer_reference"].clone();
                request["previous_result_root"] = facts["current_result"]["result_root"].clone();
                request["correction_reason"] = json!("Fresh review of the complete current packet");
            }
            let input = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":3,"generation_id":self.cut().store.generation_id(),
                "project_id":"PROJECT","bindings":bindings,"request":request});
            let prepared = self.plan(PlanAction::SubmissionPrepare, &input).unwrap();
            let action = if request["route"] == "plan_review_correct" {
                PlanAction::ReviewCorrect
            } else {
                PlanAction::ReviewRecord
            };
            self.plan(action, &prepared["request_template"]).unwrap();
        }
        self.decide(5, false);
        self.decide(6, true);
    }
}

fn support_responsibility_plan() -> keelume_model::PlanRevision {
    let mut declaration = data::plan_with_work_packages(3, None, Vec::new());
    declaration.execution_dependencies = vec![keelume_model::ExecutionDependency {
        upstream_work_package_id: data::work_package_id(2),
        downstream_work_package_id: data::work_package_id(0),
        intent: keelume_model::ValidatedText::new("Consume the exact provider execution guarantee")
            .unwrap(),
    }];
    declaration.selected_frontier = (0..3).map(data::work_package_id).collect();
    let mut value = json!(support::with_responsibilities(declaration));
    let sources = value["responsibility_contract"]["definitions"][0]["source_refs"]
        .as_array()
        .unwrap();
    let independent = json!({"kind":"requirement","requirement_id":data::requirement_id(2)});
    let local = json!({"kind":"requirement","requirement_id":data::requirement_id(0)});
    let dependency = json!({"kind":"dependency","upstream_work_package_id":data::work_package_id(2),"downstream_work_package_id":data::work_package_id(0)});
    let common = sources
        .iter()
        .filter(|source| **source != independent && **source != local && **source != dependency)
        .cloned()
        .collect::<Vec<_>>();
    value["responsibility_contract"]["definitions"] = json!([
        {"id":"common","source_refs":common,"owner_work_package_id":data::work_package_id(1),
            "required_support":{"kind":"work_packages","work_package_ids":[data::work_package_id(0),data::work_package_id(2)]}},
        {"id":"independent","source_refs":[dependency,independent],"owner_work_package_id":data::work_package_id(2),
            "required_support":{"kind":"work_packages","work_package_ids":[]}},
        {"id":"local","source_refs":[local],"owner_work_package_id":data::work_package_id(0),
            "required_support":{"kind":"work_packages","work_package_ids":[]}}
    ]);
    value["responsibility_contract"]["guarantee_uses"] = json!([{
        "consumer_work_package_id":data::work_package_id(0),"consumer_definition":"common",
        "provider_work_package_id":data::work_package_id(2),"provider_definition":"independent","source_refs":[independent]},
        {"consumer_work_package_id":data::work_package_id(0),"consumer_definition":"local",
        "provider_work_package_id":data::work_package_id(2),"provider_definition":"independent","source_refs":[dependency]}]);
    let document = json!({"kind":"other","locator":"fixture://guarantee-normative","observed_digest":data::digest('8')});
    value["sources"] = json!([document]);
    value["responsibility_contract"]["source_document_roles"] =
        json!([{"source":document,"purpose":"normative","source_refs":[local,independent]}]);
    keelume_model::PlanRevision::from_json_v1(&Fixture::bytes(&value)).unwrap()
}
fn assert_completed_qualification_work(
    work: &keelume_engine::planning::coverage::CoverageWorkSnapshot,
) {
    assert!(!work.overflowed, "coverage observation is incomplete");
    assert!(work.totals.compile_completed > 0);
    assert!(work.totals.proof_completed > 0);
    assert!(work.totals.endpoint_completed > 0);
    for counts in std::iter::once(&work.totals).chain(work.inputs.iter().map(|row| &row.counts)) {
        assert_eq!(counts.compile_started, counts.compile_completed);
        assert_eq!(counts.proof_started, counts.proof_completed);
        assert_eq!(counts.endpoint_started, counts.endpoint_completed);
    }
}

// Test-only wrapper around actual public reads. The probe observes producers;
// the wrapper does not calculate policy, compile inputs or manufacture counts.
fn observed_qualification_read<T>(
    label: &str,
    read: impl FnOnce() -> Result<T, crate::error::AppError>,
) -> Result<T, crate::error::AppError> {
    let probe = keelume_engine::planning::coverage::CoverageWorkProbe::start()
        .expect("this public call owns its same-thread coverage observation");
    let result = read();
    let work = probe.snapshot();
    drop(probe);
    println!(
        "{}",
        json!({
            "schema_version":1,
            "kind":"ng003-qualification-original-observation",
            "label":label,
            "success":result.is_ok(),
            "error":result.as_ref().err().map(|error|error.to_string()),
            "coverage_work":work,
            "scope":"Actual same-thread producer work during this public read, including acquisition. Compile, proof and endpoint overlap and must not be added. Each public acquisition and Git stage retains its own first validation.",
            "limitations":["No performance PASS, latency comparison or cross-thread/CLI observation. Failed or incomplete producers are not completed work."],
            "authority":false
        })
    );
    if result.is_ok() {
        assert_completed_qualification_work(&work);
    }
    result
}

impl Fixture {
    // Only the bounded public witness opts into observation. Request authoring
    // and parsing precede the timer; this calls the same public App API as
    // plan_output and never enables the retained fixture's alternate consumer.
    fn observed_qualification_preview(
        &self,
        selector: &Value,
        observations: &mut Vec<Value>,
    ) -> Result<crate::AppOutput, crate::error::AppError> {
        let bytes = Self::bytes(selector);
        let request = PlanningRequestV1::from_json_v1(PlanAction::CommitmentPrepare, &bytes)?;
        let probe = keelume_engine::planning::coverage::CoverageWorkProbe::start()
            .expect("this public call owns its same-thread coverage observation");
        let started = std::time::Instant::now();
        let result = crate::planning::api::execute(self.roots(), request);
        let app_call_ns = started.elapsed().as_nanos();
        let coverage_work = probe.snapshot();
        drop(probe);
        let encoding = result.as_ref().ok().map(|output| {
            let started = std::time::Instant::now();
            let wire = serde_json::to_vec(output.as_json()).unwrap();
            (started.elapsed().as_nanos(), wire.len())
        });
        // Inspection/counting and JSON observation emission are outside both
        // timers. Read only fields actually present in the original wire.
        let null = Value::Null;
        let raw = result
            .as_ref()
            .ok()
            .map(crate::AppOutput::as_json)
            .unwrap_or(&null);
        let preview = &raw["qualification_preview"];
        let facts = preview["common"]["plan_facts"]
            .as_array()
            .and_then(|entries| {
                entries.iter().find(|entry| {
                    entry["facts"]["plan_ref"] == preview["candidate_ref"]
                        && entry["facts"]["plan_artifact"] == preview["candidate_artifact"]
                })
            })
            .map(|entry| &entry["facts"])
            .unwrap_or(&null);
        let uses = facts["responsibility_contract"]["guarantee_uses"].as_array();
        let roles = facts["responsibility_contract"]["source_document_roles"].as_array();
        let rows = preview["work_packages"].as_array();
        let reference_count = |rows: &[Value]| {
            rows.iter().try_fold(0usize, |total, row| {
                row["source_refs"].as_array().map(|refs| total + refs.len())
            })
        };
        let normative_bindings = roles.and_then(|rows| {
            rows.iter()
                .filter(|row| row["purpose"] == "normative")
                .try_fold(0usize, |total, row| {
                    row["source_refs"].as_array().map(|refs| total + refs.len())
                })
        });
        let preview_work_package_scope = rows.map(|rows| {
            rows.iter()
                .map(|row| row["work_package_id"].clone())
                .collect::<Vec<_>>()
        });
        let proof_cuts = rows.map(|rows| {
            rows.iter()
                .map(|row| {
                    let proof = if row["proof"].is_null() {
                        Value::Null
                    } else {
                        json!({
                            "approved_ref":row["proof"]["approved_ref"],
                            "artifact":row["proof"]["artifact"],
                            "coordinate":row["proof"]["coordinate"],
                            "plan_ref":row["proof"]["plan_ref"],
                            "selection_coordinate":row["proof"]["selection_coordinate"],
                            "selection_occurrence_root":row["proof"]["selection_occurrence_root"]
                        })
                    };
                    json!({
                        "work_package_id":row["work_package_id"],
                        "qualified":row["qualified"],
                        "status":row["status"],
                        "proof":proof
                    })
                })
                .collect::<Vec<_>>()
        });
        observations.push(json!({
            "candidate_ref":preview["candidate_ref"],"candidate_state":preview["candidate_state"],
            "candidate_artifact":preview["candidate_artifact"],"read_prefix":raw["read_prefix"],
            "planning_root":preview["planning_root"],"work_package_root":preview["work_package_root"],
            "build_profile":{"debug_assertions":cfg!(debug_assertions),"cargo_profile":option_env!("PROFILE"),
                "scope":"Observed cfg only; exact Cargo profile/toolchain/source are bound by the retaining runner."},
            "result":{"success":result.is_ok(),"status":raw["status"],
                "error":result.as_ref().err().map(|error| error.to_string())},
            "request_bytes":bytes.len(),"app_call_ns":app_call_ns,
            "coverage_work":coverage_work,
            "coverage_work_scope":"Actual same-thread compile, proof and endpoint producer starts/completions during this public execute, including acquisition. These phases overlap and must not be added. Input labels and observed roots are not cache identities; a new public call has its own original validation.",
            "wire_encoding_ns":encoding.map(|(ns,_)|ns),"wire_bytes":encoding.map(|(_,len)|len),
            "timing_scope":"App execute includes acquisition and complete preview production; request encoding/parsing, complete wire encoding, counting, decoder, assertions and stdout are outside App time. Wire encoding is measured separately and is not nested in App time.",
            "candidate_work_package_count":facts["work_package_ids"].as_array().map(Vec::len),
            "candidate_source_universe_count":facts["commitment_sources"].as_array().map(Vec::len),
            "preview_plan_endpoint_count":preview["common"]["plan_facts"].as_array().map(Vec::len),
            "candidate_execution_dependency_count":facts["execution_dependencies"].as_array().map(Vec::len),
            "required_source_count":Value::Null,
            "required_source_count_scope":"Preview does not expose a required_sources list; no policy is rerun to infer it.",
            "use_count":uses.map(Vec::len),"use_source_ref_count":uses.and_then(|rows|reference_count(rows)),
            "normative_declaration_count":roles.map(|rows|rows.iter().filter(|row|row["purpose"]=="normative").count()),
            "declared_normative_source_binding_count":normative_bindings,
            "normative_binding_scope":"Count of declared normative document/source-ref pairs, not per-WorkPackage formal Verification bindings.",
            "scoped_normative_formal_binding_count":Value::Null,"unique_original_text_bytes":Value::Null,
            "candidate_model_canonical_bytes":raw["candidate_artifact"].get("model_json")
                .map(|model|keelume_model::canonicalize_json_value_v1(model).unwrap().len()),
            "preview_work_package_scope":preview_work_package_scope,
            "proof_cuts":proof_cuts,
            "limitations":["One unaggregated libtest sample per existing preview call; no performance PASS, release latency, p95, RSS or growth claim.",
                "Coverage work excludes other threads and fresh CLI processes; failed/incomplete producers are not completed work. No historical sample is backfilled with these counts.",
                "Unique original text bytes and per-WorkPackage required/formal-binding work remain unobserved; model bytes and whole raw wire bytes are separately labelled.",
                "This observer adds no product call, candidate, lifecycle, benchmark or C1/C2 restart."]
        }));
        if result.is_ok() {
            assert_completed_qualification_work(&coverage_work);
        }
        result
    }

    /// A distinct Plan ID, still published/reviewed/approved by the public path.
    pub(crate) fn publish_distinct_plan(&self, plan: &keelume_model::PlanRevision) {
        self.publish_distinct_plan_observed(plan, None);
    }
    fn publish_distinct_plan_observed(
        &self,
        plan: &keelume_model::PlanRevision,
        mut observations: Option<&mut Vec<Value>>,
    ) {
        let mut candidate = json!(plan);
        let id = plan.id.as_str();
        for (revision, state, action, route) in [
            (1, "draft", PlanAction::SavePlan, "plan_save_draft"),
            (2, "frozen", PlanAction::Freeze, "plan_freeze"),
        ] {
            candidate["revision"] = json!(revision);
            candidate["state"] = json!(state);
            let cut = self.cut();
            let request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"operation_epoch":self.operation_epoch(),
                "generation_id":cut.store.generation_id(),"project_id":"PROJECT","operation_id":self.operation(),"route":route,
                "actor_reference":"plan-courier","author_reference":"plan-author",
                "confirmation":{"actor_reference":"plan-courier","statement":"Publish this complete distinct Plan"},
                "expected_planning_root":cut.view.initialized().unwrap().planning.root(),
                "workspace_binding_digest":crate::planning::service::declared_binding_digest(&cut.authority).unwrap(),
                "previous":if revision==1 {Value::Null} else {json!({"plan_id":id,"revision":1})},
                "candidate":candidate,"markdown_body":"# Complete distinct Plan original\r\n","additional_contributions":[]});
            self.plan(action, &request).unwrap();
            let mut preview_selector = self.plan_selector(revision);
            preview_selector["candidate_ref"]["plan_id"] = json!(id);
            let original_bytes = self.authority_bytes();
            let preview = match observations.as_deref_mut() {
                Some(observations) => expand_bundle(
                    self.observed_qualification_preview(&preview_selector, observations)
                        .unwrap()
                        .as_json(),
                ),
                None => self
                    .plan(PlanAction::CommitmentPrepare, &preview_selector)
                    .unwrap(),
            };
            assert_eq!(self.authority_bytes(), original_bytes);
            assert_eq!(preview["qualification_preview"]["candidate_state"], state);
            assert_eq!(preview["qualification_preview"]["write_authorized"], false);
            assert_eq!(preview["qualification_preview"]["execution_ready"], false);
            assert_eq!(
                preview["qualification_preview"]["candidate_artifact"],
                preview["candidate_artifact"]["reference"]
            );
            assert!(
                preview["qualification_preview"]["work_packages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|row| row["known_missing_or_unobserved_prerequisites"]
                        .as_array()
                        .unwrap()
                        .contains(&json!("candidate_not_approved")))
            );
        }
        let mut selector = self.plan_selector(2);
        selector["candidate_ref"]["plan_id"] = json!(id);
        let packets = self.plan(PlanAction::ReviewPacket, &selector).unwrap()["packets"]
            .as_array()
            .unwrap()
            .clone();
        for (index, facts) in packets.iter().enumerate() {
            let packet = &facts["packet"];
            let bindings = crate::review::input::SUBMISSION_BINDINGS
                .into_iter()
                .map(|key| (key.to_owned(), Value::Null))
                .collect::<serde_json::Map<_, _>>();
            let input = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":3,
                "generation_id":self.cut().store.generation_id(),"project_id":"PROJECT","bindings":bindings,
                "request":{"operation_epoch":self.operation_epoch(),"operation_id":self.operation(),"route":"plan_review_record",
                    "candidate_ref":{"plan_id":id,"revision":2},"packet_root":packet["packet_root"],"slot":packet["slot"],
                    "reviewer_reference":format!("independent-plan-reviewer-{index}"),"courier_reference":"review-courier",
                    "verdict":"pass","summary":"Review complete actual distinct Plan and its responsibility declarations",
                    "passed_obligations":packet["obligations"].as_array().unwrap().iter()
                        .map(|row|json!({"obligation_key":row["key"],"obligation_root":row["obligation_root"]})).collect::<Vec<_>>(),
                    "findings":[],"predecessor_dispositions":[],"supporting_context":[]}});
            let prepared = self.plan(PlanAction::SubmissionPrepare, &input).unwrap();
            self.plan(PlanAction::ReviewRecord, &prepared["request_template"])
                .unwrap();
        }
        self.decide_named_plan(id, 2, false);
    }
    fn human_rebase_decision(&self) -> Value {
        let mut decision = self.human_work_package_decision("human-rebase", "direct", Value::Null);
        decision["original"]["statement"] =
            json!("Authorize this exact Frozen Plan baseline change");
        decision["original"]["original_text"] = json!(
            "I authorize the exact old Frozen, source and target Plan contexts, selected lineage/cut, replacement, participants and retained Findings as a Frozen baseline change, not an approval.\r\n"
        );
        decision
    }
    fn rebase_proposal(&self, actor: &str, decision: Value) -> Value {
        let cut = self.cut();
        let old = cut
            .view
            .initialized()
            .unwrap()
            .work_package
            .latest(&data::work_package_id(0))
            .unwrap();
        let preparation = self
            .work_package("preparation-context", &self.work_package_selector(false))
            .unwrap();
        let mut request = candidate_input(old, cut.store.generation_id(), self.operation_epoch());
        request.as_object_mut().unwrap().remove("approval");
        request.as_object_mut().unwrap().remove("baseline_change");
        request["operation_id"] = json!(self.operation());
        request["route"] = json!("work_package_revise_frozen");
        request["actor_reference"] = json!(actor);
        request["author_reference"] = json!("work_package-rebase-author");
        request["confirmation"] = json!({"actor_reference":actor,"statement":"Transmit the exact original baseline-change decision"});
        request["previous"] = json!(old.reference());
        request["candidate"]["revision"] = json!(old.candidate().revision.get() + 1);
        request["candidate"]["state"] = json!("frozen");
        request["plan_ref"] = preparation["facts"]["plan_ref"].clone();
        request["selection_event_digest"] = preparation["facts"]["selection_event_digest"].clone();
        request["expected_planning_root"] = json!(cut.view.initialized().unwrap().planning.root());
        request["expected_work_package_root"] =
            json!(cut.view.initialized().unwrap().work_package.root());
        request["workspace_binding_digest"] =
            json!(crate::planning::service::declared_binding_digest(&cut.authority).unwrap());
        request["milestone_bindings"] = json!(preparation["facts"]["formal_context"]["responsibilities"]["definitions"]
            .as_array().unwrap().iter().map(|definition|json!({"definition_id":definition["id"],"verification_ids":["V-1"]})).collect::<Vec<_>>());
        request["additional_contributions"] = json!([]);
        request["evolution"] = json!({"baseline_approved":cut.view.initialized().unwrap().work_package.latest_approved(&data::work_package_id(0))
            .map(|row|row.reference()),"equivalences":[]});
        request["baseline_change"] =
            json!({"bindings":null,"decision":decision,"observed_revocations":[]});
        request
    }
    fn same_cut_applicability(&self) -> Value {
        let before = self.authority_bytes();
        let cut = self.cut();
        let status = crate::project::status(self.roots()).unwrap();
        assert_task5_public_bundle(
            &status.as_json()["current_work_package_applicability"],
            &cut,
        );
        let expected = applicability_semantics(&expand_work_package_facts_oracle(
            &status.as_json()["current_work_package_applicability"],
        ));
        // Packet consumers require a real Frozen record, even when the latest
        // WorkPackage is Approved. Applicability must still describe this current cut.
        let work_package = &cut.view.initialized().unwrap().work_package;
        let head = work_package.latest(&data::work_package_id(0)).unwrap();
        let frozen_reference = if head.candidate().state == DeclarationState::Frozen {
            head.reference().clone()
        } else {
            head.reviewed_frozen_ref()
                .expect("Approved WorkPackage retains reviewed Frozen")
                .clone()
        };
        let frozen = work_package.record(&frozen_reference).unwrap();
        assert_eq!(frozen.candidate().state, DeclarationState::Frozen);
        let packet_selector = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "generation_id":cut.store.generation_id(),"project_id":"PROJECT",
            "work_package_spec_ref":frozen.reference()});
        for (action, selector) in [
            ("preparation-context", self.work_package_selector(false)),
            ("readiness", self.work_package_selector(true)),
            ("review-packet", packet_selector.clone()),
        ] {
            let raw = crate::work_package_spec::live::execute_json(
                self.roots(),
                action,
                &Self::bytes(&selector),
            )
            .unwrap();
            assert_task5_public_bundle(&raw.as_json()["facts"], &cut);
            let mut output = raw.as_json().clone();
            output["facts"] = expand_work_package_facts_oracle(&raw.as_json()["facts"]);
            assert_work_package_json_eq(
                &applicability_semantics(&output["facts"]["current_applicability"]),
                &expected,
                &format!("same-cut {action}"),
            );
            assert_eq!(output["write_authorized"], false);
        }
        let handoff = crate::context::ContextRequestV1::from_json_v1(
            crate::context::ContextActionV1::ReviewHandoff,&Self::bytes(&json!({
                "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"work_package","packet_request":packet_selector
            }))).unwrap();
        let handoff = crate::context::execute(self.roots(), handoff).unwrap();
        assert_task5_public_bundle(&handoff.as_json()["packet"]["facts"], &cut);
        let handoff_facts = expand_work_package_facts_oracle(&handoff.as_json()["packet"]["facts"]);
        assert_work_package_json_eq(
            &applicability_semantics(&handoff_facts["current_applicability"]),
            &expected,
            "same-cut review handoff",
        );
        assert_eq!(self.authority_bytes(), before);
        expected
    }
}
fn work_package_applicability_row(facts: &Value) -> &Value {
    facts["work_packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["work_package_id"] == json!(data::work_package_id(0)))
        .unwrap()
}
fn assert_qualified_task0(
    cut: &crate::planning::service::CurrentPlanSourceV2,
    approval_receipt: &Value,
    selected_plan: &str,
    kind: WorkPackageQualificationKindV1,
) -> WorkPackageQualifiedApprovalV1 {
    let owners = cut.view.initialized().unwrap();
    let qualified = owners
        .work_package
        .qualified_approval(&owners.planning, &data::work_package_id(0))
        .unwrap()
        .expect("this public approval qualifies at the specified selection");
    // Identity comes from the original public approve result, independently of
    // the current applicability presentation.
    assert_eq!(
        json!(qualified.approved_ref()),
        approval_receipt["candidate_ref"]
    );
    assert_eq!(
        json!(qualified.artifact_reference()),
        approval_receipt["artifact"]
    );
    assert_eq!(
        json!(qualified.approval_coordinate()),
        json!({
            "operation_epoch": approval_receipt["operation_epoch"],
            "operation_id": approval_receipt["event"]["operation_id"],
            "sequence": approval_receipt["event"]["sequence"]
        })
    );
    assert_eq!(
        json!(qualified.origin_plan_ref()),
        json!({"plan_id":"P","revision":3})
    );
    assert_eq!(
        json!(qualified.selected_plan_ref()),
        json!({"plan_id":selected_plan,"revision":3})
    );
    let selection = owners.planning.selection().unwrap();
    assert_eq!(
        json!(qualified.selection_coordinate()),
        json!(selection.coordinate())
    );
    assert_eq!(
        qualified.selection_occurrence_root(),
        selection.occurrence_root()
    );
    assert_eq!(qualified.work_package_root(), owners.work_package.root());
    assert_eq!(
        qualified.planning_root(),
        owners.planning.root().as_digest()
    );
    assert_eq!(qualified.kind(), kind);
    assert!(qualified.in_selected_frontier());
    qualified
}
fn original_cut(fixture: &Fixture, digest: &Value) -> Value {
    let conclusion = fixture.history("work_package", 10000, Value::Null).unwrap()["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["route"] == "plan_select" && &row["event"]["event_digest"] == digest)
        .unwrap()["judgment"]["work_package_applicability"]
        .clone();
    assert_eq!(conclusion["kind"], "work_package_selection_cut");
    assert!(!conclusion["decisions"].as_array().unwrap().is_empty());
    conclusion
}

// Return only the existing filesystem fixture and plain wire data. Every
// acquired owner, qualification and original Arc dies at this function boundary.
// Fixture has no checked owner/artifact handle; this path also leaves its
// optional CLI transport disabled.
fn precise_selection_cuts_and_first_frozen_rebase_fixture() -> (Fixture, Value) {
    // One JSON record survives normal completion or an assertion unwind. It
    // contains only these three existing Q preview calls, never decoder sizes.
    struct PreviewObservations(Vec<Value>);
    impl Drop for PreviewObservations {
        fn drop(&mut self) {
            println!(
                "{}",
                json!({"schema_version":1,"kind":"ng003-bounded-preview-observations",
                "observations":self.0,"authority":false})
            );
        }
    }
    let mut preview_observations = PreviewObservations(Vec::new());
    let p = support_responsibility_plan();
    let fixture = Fixture::with_plan(p.clone());
    // One real sibling Draft adds only the required multi-track/facts witness;
    // it is not synthetic approval or another independently reviewed lifecycle.
    fixture
        .work_package(
            "save",
            &fixture.next_work_package_for(&data::work_package_id(1), false),
        )
        .unwrap();
    // The requirement use needs common's V; the exact dependency use needs
    // local's V, and normative needs both. Every negative retains full unions.
    {
        let mut request = fixture.next_work_package(false);
        let shared_candidate = request["candidate"].clone();
        let shared_bindings = request["milestone_bindings"].clone();
        let preparation = fixture
            .work_package("preparation-context", &fixture.work_package_selector(false))
            .unwrap();
        let definitions = preparation["facts"]["formal_context"]["responsibilities"]["definitions"]
            .as_array()
            .unwrap();
        let common_id = definitions
            .iter()
            .find(|row| row["declared_id"] == "common")
            .unwrap()["id"]
            .clone();
        let local_id = definitions
            .iter()
            .find(|row| row["declared_id"] == "local")
            .unwrap()["id"]
            .clone();
        assert_eq!(
            request["candidate"]["owned_requirements"],
            json!([data::requirement_id(0)])
        );
        assert_eq!(
            definitions.len(),
            2,
            "consumer formal context excludes the provider-only definition"
        );
        let sources = preparation["facts"]["required_sources"].as_array().unwrap();
        let use_id = sources
            .iter()
            .find(|source| {
                source["key"]["kind"] == "guarantee_use"
                    && source["key"]["consumer_definition"] == "common"
            })
            .unwrap()["id"]
            .clone();
        let edge = sources
            .iter()
            .find(|source| {
                source["key"]["kind"] == "responsibility_source"
                    && source["key"]["source_ref"]["kind"] == "dependency"
            })
            .unwrap();
        let edge_id = edge["id"].clone();
        assert_eq!(
            edge["key"]["source_ref"],
            json!({"kind":"dependency",
            "upstream_work_package_id":data::work_package_id(2),"downstream_work_package_id":data::work_package_id(0)})
        );
        let edge_use = sources
            .iter()
            .find(|source| {
                source["key"]["kind"] == "guarantee_use"
                    && source["key"]["consumer_definition"] == "local"
            })
            .unwrap();
        assert_eq!(
            edge_use["key"]["source_refs"],
            json!([edge["key"]["source_ref"]])
        );
        assert_eq!(
            edge_use["key"]["provider_work_package_id"],
            json!(data::work_package_id(2))
        );
        let norm_id = sources
            .iter()
            .find(|source| source["key"]["kind"] == "source_purpose")
            .unwrap()["id"]
            .clone();
        let mut ac = request["candidate"]["acceptance"][0].clone();
        ac["id"] = json!("AC-2");
        request["candidate"]["acceptance"]
            .as_array_mut()
            .unwrap()
            .push(ac);
        let mut verification = request["candidate"]["verifications"][0].clone();
        verification["id"] = json!("V-2");
        verification["acceptance_ids"] = json!(["AC-2"]);
        request["candidate"]["verifications"]
            .as_array_mut()
            .unwrap()
            .push(verification);
        for binding in request["milestone_bindings"].as_array_mut().unwrap() {
            assert!(binding["definition_id"] == common_id || binding["definition_id"] == local_id);
            binding["verification_ids"] = if binding["definition_id"] == common_id {
                json!(["V-1"])
            } else {
                json!(["V-2"])
            };
        }
        let contract = &mut request["candidate"]["behavior_contract"];
        let mut own = contract["scenarios"][0].clone();
        own["basis"].as_array_mut().unwrap().retain(|basis| {
            basis["source_id"] != use_id
                && basis["source_id"] != norm_id
                && basis["source_id"] != edge_id
        });
        own["verification_ids"] = json!(["V-1", "V-2"]);
        own["acceptance_ids"] = json!(["AC-1", "AC-2"]);
        let mut usage = own.clone();
        usage["id"] = json!("S-USE");
        usage["basis"] = json!([{"kind":"plan_source","source_id":use_id}]);
        usage["verification_ids"] = json!(["V-1"]);
        usage["acceptance_ids"] = json!(["AC-1"]);
        let mut normative = own.clone();
        normative["id"] = json!("S-NORM");
        normative["basis"] = json!([{"kind":"plan_source","source_id":norm_id}]);
        let mut dependency = own.clone();
        dependency["id"] = json!("S-EDGE");
        dependency["basis"] = json!([{"kind":"plan_source","source_id":edge_id}]);
        dependency["verification_ids"] = json!(["V-2"]);
        dependency["acceptance_ids"] = json!(["AC-2"]);
        contract["scenarios"] = json!([own, usage, normative, dependency]);
        for mapping in contract["sources"].as_array_mut().unwrap() {
            mapping["applicability"]["scenario_ids"] = if mapping["source_id"] == use_id {
                json!(["S-USE"])
            } else if mapping["source_id"] == norm_id {
                json!(["S-NORM"])
            } else if mapping["source_id"] == edge_id {
                json!(["S-EDGE"])
            } else {
                json!(["S1"])
            };
        }
        let before = fixture.authority_bytes();
        fixture.prepare_candidate(&request).unwrap();
        for (label, scenario, verification, acceptance) in [
            (
                "use cannot borrow another scoped definition",
                1,
                "V-2",
                "AC-2",
            ),
            ("normative must retain local binding", 2, "V-1", "AC-1"),
            (
                "normative must retain use consumer binding",
                2,
                "V-2",
                "AC-2",
            ),
            (
                "dependency cannot borrow a same-provider different-source use",
                3,
                "V-1",
                "AC-1",
            ),
        ] {
            let mut wrong = request.clone();
            wrong["candidate"]["behavior_contract"]["scenarios"][scenario]["verification_ids"] =
                json!([verification]);
            wrong["candidate"]["behavior_contract"]["scenarios"][scenario]["acceptance_ids"] =
                json!([acceptance]);
            let error = fixture.work_package("save", &wrong).unwrap_err();
            assert_eq!(
                error.code(),
                "behavior_contract_incomplete",
                "{label}: {error:?}"
            );
            assert!(
                error
                    .to_string()
                    .contains("applicable source scenario lacks its own bound Verification"),
                "{label}: {error:?}"
            );
            assert!(error.committed_response().is_none());
            assert_eq!(fixture.authority_bytes(), before, "{label}");
        }
        // First publish the split-binding success. A complete shared-witness
        // successor must itself be saved as Draft before Freeze can preserve
        // that exact latest candidate for the existing rebase lifecycle.
        fixture.work_package("save", &request).unwrap();
        let mut shared_draft = fixture.next_work_package(false);
        let revision = shared_draft["candidate"]["revision"].clone();
        shared_draft["candidate"] = shared_candidate;
        shared_draft["candidate"]["revision"] = revision;
        shared_draft["milestone_bindings"] = shared_bindings;
        fixture.work_package("save", &shared_draft).unwrap();
        fixture
            .work_package("freeze", &fixture.next_work_package(true))
            .unwrap();
    }
    let source_track_digest = {
        let cut = fixture.cut();
        assert_typed_work_package_roundtrip(&cut.view.initialized().unwrap().work_package, &cut);
        assert_task4_original_plan_sources(&cut);
        assert_task3_complete_facts_negatives(&cut);
        cut.view
            .initialized()
            .unwrap()
            .work_package
            .owner_state()
            .unwrap()
            .payload
            .as_value()["work_packages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|track| track["work_package_id"] == json!(data::work_package_id(0)))
            .unwrap()["track_digest"]
            .clone()
    };
    let source = fixture
        .cut()
        .view
        .initialized()
        .unwrap()
        .work_package
        .latest(&data::work_package_id(0))
        .unwrap()
        .clone();
    let source_cut = fixture.cut();
    let source_owners = source_cut.view.initialized().unwrap();
    assert!(
        source_owners
            .work_package
            .qualified_approval(&source_owners.planning, &data::work_package_id(0))
            .unwrap()
            .is_none(),
        "a genuine Frozen candidate is not an Approved qualification"
    );
    let source_json = expand_work_package_facts_oracle(
        &source_owners
            .work_package
            .query_facts(&source_owners.planning, &data::work_package_id(0))
            .unwrap(),
    )["candidate"]
        .clone();
    let source_artifact = fixture.root.path().join(&source.artifact().reference.path);
    let source_bytes = std::fs::read(&source_artifact).unwrap();
    assert!(source_json["metadata"]["approval"].is_null());
    assert_eq!(
        fixture
            .work_package("readiness", &fixture.work_package_selector(true))
            .unwrap()["facts"]["open_findings"],
        json!([])
    );

    let mut q_value = json!(p);
    q_value["id"] = json!("Q");
    q_value["responsibility_contract"]["definitions"][0]["required_support"]["work_package_ids"] =
        json!([data::work_package_id(0)]);
    let q = keelume_model::PlanRevision::from_json_v1(&Fixture::bytes(&q_value)).unwrap();
    fixture.publish_distinct_plan_observed(&q, Some(&mut preview_observations.0));
    fixture.decide_named_plan("Q", 3, true);
    fixture.decide_named_plan("P", 3, true);
    // Same PlanRef after P -> Q -> P is explicitly stale, not a new rebase exit.
    let same_plan = fixture.rebase_proposal("human-rebase", fixture.human_rebase_decision());
    fixture.assert_work_package_refused("rebase-prepare", &same_plan);
    let mut ordinary_same_plan = same_plan.clone();
    ordinary_same_plan
        .as_object_mut()
        .unwrap()
        .remove("baseline_change");
    fixture.assert_work_package_refused("revise-frozen", &ordinary_same_plan);
    fixture.decide_named_plan("Q", 3, true);

    let grant = json!({"grant_id":fixture.operation(),"issuer_reference":"human-grantor","delegate_reference":"work_package-rebase-delegate",
        "project_id":"PROJECT","plan_ref":{"plan_id":"Q","revision":3},"work_package_id":data::work_package_id(0),
        "allowed_operations":["work_package_frozen_plan_rebase"],"maximum_revision":null,
        "not_before_unix_ms":null,"expires_at_unix_ms":null,"permitted_couriers":null,
        "statement":"Authorize only the explicit Frozen baseline-change decision",
        "source_reference":"fixture://baseline-change-grant",
        "original_text":"I authorize work_package-rebase-delegate to decide this WorkPackage's Frozen Plan baseline change to Q@3, subject to all retained limits.\r\n"});
    let decision = json!({"authority":"delegated","transport":"direct","decision_id":fixture.operation(),
        "decision_maker_reference":"work_package-rebase-delegate","subject_root":null,
        "statement":"Authorize this exact Frozen baseline-change replacement",
        "source_reference":"fixture://baseline-change-decision",
        "original_text":"I authorize the exact disclosed old Frozen, both Plan contexts, selection lineage, replacement, participants and Findings.",
        "grant":{"kind":"inline","grant":grant}});
    let proposal = fixture.rebase_proposal("work_package-rebase-delegate", decision);
    let before_prepare = fixture.authority_bytes();
    let mut facts_only = proposal.clone();
    facts_only["baseline_change"]["decision"] = Value::Null;
    let prepared_facts = fixture.work_package("rebase-prepare", &facts_only).unwrap();
    assert_eq!(prepared_facts["facts"]["complete"], false);
    assert_eq!(
        prepared_facts["facts"]["facts"]["responsibility_comparison"]["status"], "unchanged",
        "an unrelated sibling support change does not invalidate T0000's responsibility"
    );
    let request =
        fixture.work_package("rebase-prepare", &proposal).unwrap()["facts"]["request"].clone();
    assert_eq!(fixture.authority_bytes(), before_prepare);
    assert_eq!(
        request["candidate"]["behavior_contract"],
        source_json["candidate"]["behavior_contract"]
    );
    assert_eq!(request["markdown_body"], source_json["markdown_body"]);
    let mut unchanged = request["candidate"].clone();
    unchanged["revision"] = source_json["candidate"]["revision"].clone();
    assert_eq!(
        unchanged, source_json["candidate"],
        "only Plan baseline/bindings, not WorkPackage body semantics, changed"
    );
    // Reuse one real public prefix for pure admission variants. Do not replay
    // the entire legal lifecycle for every independent binding/grant limit.
    let before_matrix = fixture.authority_bytes();
    let cut = fixture.cut();
    let original = WorkPackageCandidateRequestV1::from_json(&Fixture::bytes(&request)).unwrap();
    let owners = cut.view.initialized().unwrap();
    let selected = owners.planning.selected_approved().unwrap();
    let plan = selected.approval().artifact().unwrap();
    let observed = crate::mutation::current_work_package_observation(
        &cut.view,
        cut.authority.binding(),
        Some(crate::mutation::current_admission_time().unwrap()),
    )
    .unwrap();
    let admit = |candidate: &WorkPackageCandidateRequestV1| {
        owners.work_package.prepare_candidate(
            &owners.planning,
            plan,
            cut.store.project_artifact(),
            candidate,
            observed.clone(),
            None,
        )
    };
    // Positive control for this exact source/time; also supplies the real
    // prepared orphan below without another full-prefix acquisition.
    let owner = admit(&original).unwrap();
    let mut public_context_refusal = None;
    for pointer in [
        "/baseline_change/bindings/source_candidate_root",
        "/baseline_change/bindings/source_context_root",
        "/baseline_change/bindings/target_context_root",
        "/baseline_change/bindings/selection_lineage_root",
        "/baseline_change/bindings/target_selection_event_digest",
        "/baseline_change/bindings/target_participant_basis_root",
        "/baseline_change/bindings/finding_batch_root",
        "/baseline_change/bindings/responsibility_comparison_root",
    ] {
        let mut wrong = request.clone();
        *wrong.pointer_mut(pointer).unwrap() = json!(fixture.operation());
        // This is a decision over the changed declaration, not merely a stale
        // decision subject. The independently recomputed binding must refuse it.
        wrong["baseline_change"]["decision"]["subject_root"] = Value::Null;
        let wrong =
            WorkPackageCandidateRequestV1::prepare_baseline_change_subjects_json(&wrong).unwrap();
        let error: crate::error::AppError = admit(&wrong).unwrap_err().into();
        assert_eq!(
            error.code(),
            "plan_provenance_mismatch",
            "{pointer}: {error:?}"
        );
        if pointer == "/baseline_change/bindings/target_context_root" {
            public_context_refusal = Some(json!(wrong));
        }
    }
    let mut public_purpose_refusal = None;
    for (pointer, value) in [
        (
            "/baseline_change/decision/grant/grant/allowed_operations",
            json!(["work_package_approve"]),
        ),
        (
            "/baseline_change/decision/grant/grant/expires_at_unix_ms",
            json!(1),
        ),
        (
            "/baseline_change/decision/grant/grant/not_before_unix_ms",
            json!(u64::MAX),
        ),
        (
            "/baseline_change/decision/grant/grant/maximum_revision",
            json!(1),
        ),
        (
            "/baseline_change/decision/grant/grant/plan_ref/plan_id",
            json!("P"),
        ),
        (
            "/baseline_change/decision/grant/grant/work_package_id",
            json!("OTHER"),
        ),
        ("/baseline_change/decision/transport", json!("relayed")),
    ] {
        let mut wrong = request.clone();
        *wrong.pointer_mut(pointer).unwrap() = value;
        wrong["baseline_change"]["decision"]["subject_root"] = Value::Null;
        let wrong =
            WorkPackageCandidateRequestV1::prepare_baseline_change_subjects_json(&wrong).unwrap();
        let error: crate::error::AppError = admit(&wrong).unwrap_err().into();
        assert_eq!(error.code(), "approval_mismatch", "{pointer}: {error:?}");
        if pointer == "/baseline_change/decision/grant/grant/allowed_operations" {
            public_purpose_refusal = Some(json!(wrong));
        }
    }
    // The exact otherwise-valid grant is ineffective after its issuer's
    // retained revocation; reuse this admitted cut and its observed time.
    let grant_root = support::digest_bytes(
        &keelume_model::canonicalize_json_value_v1(&json!({
            "algorithm":"keelume.work_package.decision-grant.v1","grant":grant
        }))
        .unwrap(),
    );
    let revocation_root = support::digest_bytes(
        &keelume_model::canonicalize_json_value_v1(&json!({
            "algorithm":"keelume.work_package.grant-revocation.v1",
            "grant_root":grant_root,"effective_at_unix_ms":0
        }))
        .unwrap(),
    );
    let mut revoked = request.clone();
    revoked["baseline_change"]["observed_revocations"] = json!([{
        "grant_root":grant_root,"effective_at_unix_ms":0,
        "original":{
            "decision_id":fixture.operation(),"actor_reference":"human-grantor",
            "subject_root":revocation_root,"statement":"Revoke this exact retained grant",
            "source_reference":"fixture://baseline-change-revocation-original",
            "original_text":"I revoke the exact grant identified here effective at the stated time.",
            "permitted_couriers":null
        }
    }]);
    revoked["baseline_change"]["decision"]["subject_root"] = Value::Null;
    let revoked =
        WorkPackageCandidateRequestV1::prepare_baseline_change_subjects_json(&revoked).unwrap();
    let error: crate::error::AppError = admit(&revoked).unwrap_err().into();
    assert_eq!(
        error.code(),
        "approval_mismatch",
        "effective revocation: {error:?}"
    );
    let mut wrong_predecessor = request.clone();
    wrong_predecessor["previous"]["revision"] = json!(1);
    wrong_predecessor["baseline_change"]["decision"]["subject_root"] = Value::Null;
    let wrong_predecessor =
        WorkPackageCandidateRequestV1::prepare_baseline_change_subjects_json(&wrong_predecessor)
            .unwrap();
    let error: crate::error::AppError = admit(&wrong_predecessor).unwrap_err().into();
    assert_eq!(error.code(), "revision_lineage_mismatch", "{error:?}");
    assert_eq!(fixture.authority_bytes(), before_matrix);

    // Representative public zero-effect witnesses cover the context binding
    // boundary, decision-purpose separation and the ordinary route without
    // explicit baseline-change authorization. The rest are owner-only policy.
    fixture.assert_work_package_refused("revise-frozen", &public_context_refusal.unwrap());
    fixture.assert_work_package_refused("revise-frozen", &public_purpose_refusal.unwrap());
    let mut no_authorization = request.clone();
    no_authorization
        .as_object_mut()
        .unwrap()
        .remove("baseline_change");
    fixture.assert_work_package_refused("revise-frozen", &no_authorization);

    // A genuine prepared rebase orphan is not an event or a receipt.
    cut.ensure_current().unwrap();
    let before_events = cut.view.source.cut().last_sequence as usize;
    let mut lease = cut
        .store
        .acquire_current_writer_v2(cut.view.source.profile())
        .unwrap();
    let orphan = cut
        .store
        .publish_artifact(&mut lease, Fixture::draft(&owner))
        .unwrap()
        .artifact_ref()
        .clone();
    drop(lease);
    assert!(crate::project::status(fixture.roots()).is_err());
    assert_eq!(fixture.query(&request).unwrap()["outcome"], "unsettled");
    let mut conflict = request.clone();
    conflict["baseline_change"]["decision"]["original_text"] =
        json!("Different complete original under the same operation");
    fixture.assert_work_package_refused("revise-frozen", &conflict);
    crate::runtime::fail_next_at("runtime_before_bundle_staging");
    let interrupted = json!(fixture.work_package("revise-frozen", &request).unwrap_err());
    assert_eq!(interrupted["committed"]["publication"], "recovery_required");
    let receipt = interrupted["committed"]["receipt"].clone();
    assert_eq!(receipt["artifact"], json!(orphan));
    assert_eq!(fixture.query(&request).unwrap()["receipt"], receipt);
    let exact = fixture.work_package("revise-frozen", &request).unwrap();
    assert_eq!(exact["receipt"], receipt);
    assert_eq!(exact["publication"], json!({"status":"historical"}));
    assert_eq!(
        fixture.cut().view.source.cut().last_sequence as usize,
        before_events + 1
    );
    let rebase_cut = fixture.cut();
    let rebase_owners = rebase_cut.view.initialized().unwrap();
    let rebased = expand_work_package_facts_oracle(
        &rebase_owners
            .work_package
            .query_facts(&rebase_owners.planning, &data::work_package_id(0))
            .unwrap(),
    )["candidate"]
        .clone();
    assert_task4_original_plan_sources(&fixture.cut());
    assert_eq!(rebased["candidate"]["state"], "frozen");
    assert!(rebased["metadata"]["approval"].is_null());
    assert!(rebased["evolution"]["lineage"]["baseline_approved"].is_null());
    assert_eq!(
        rebased["metadata"]["baseline_change"]["resolved_grant"],
        grant
    );
    assert_eq!(
        rebased["candidate"]["behavior_contract"],
        source_json["candidate"]["behavior_contract"]
    );
    assert_eq!(
        fixture
            .work_package("readiness", &fixture.work_package_selector(true))
            .unwrap()["facts"]["open_findings"],
        json!([])
    );
    assert_eq!(std::fs::read(&source_artifact).unwrap(), source_bytes);
    let participants = rebased["participant_basis"]["participants"]
        .as_array()
        .unwrap();
    assert!(
        participants
            .iter()
            .any(|row| row["declared_reference"] == "work_package-author-1")
    );
    assert!(
        participants
            .iter()
            .any(|row| row["declared_reference"] == "work_package-rebase-author")
    );
    assert!(
        !participants
            .iter()
            .any(|row| row["declared_reference"] == "work_package-rebase-delegate")
    );

    // A real current review Finding survives the next baseline change; no
    // synthetic Finding was needed for the first Frozen exit above.
    let mut question =
        fixture.review_proposal("decomposition_primary", "rebase-source-reviewer", false);
    let questioned = question["passed_obligations"]
        .as_array_mut()
        .unwrap()
        .remove(0);
    question["verdict"] = json!("changes_requested");
    question["findings"] = json!([{"obligation_key":questioned["obligation_key"],"obligation_root":questioned["obligation_root"],
        "severity":"major","summary":"Recheck this exact original obligation after the Plan baseline change",
        "required_risk_flags":["false_green"]}]);
    let (question_original, _) = fixture.record_work_package_review(&question);
    let inherited = fixture
        .work_package("readiness", &fixture.work_package_selector(true))
        .unwrap()["facts"]["open_findings"][0]["finding"]
        .clone();
    assert!(!inherited.is_null());

    // A competing complete baseline-change decision wins under the writer.
    // The losing original receives Conflict, never an invented receipt.
    fixture.decide_named_plan("P", 3, true);
    let human = fixture.human_rebase_decision();
    let proposal2 = fixture.rebase_proposal("human-rebase", human);
    let request2 =
        fixture.work_package("rebase-prepare", &proposal2).unwrap()["facts"]["request"].clone();
    let mut winner = request2.clone();
    winner["baseline_change"]["decision"]["original"]["original_text"] =
        json!("A distinct complete human baseline decision wins the writer race.");
    winner["baseline_change"]["decision"]["original"]["subject_root"] = Value::Null;
    let winner =
        WorkPackageCandidateRequestV1::prepare_baseline_change_subjects_json(&winner).unwrap();
    let before_events = fixture.cut().view.source.cut().last_sequence as usize;
    crate::mutation::intervene_before_current_plan_writer_once(
        fixture.roots(),
        crate::mutation::CurrentPlanMutationRequestV2::WorkPackageCandidate(winner.clone()),
    );
    let error = fixture
        .work_package("revise-frozen", &request2)
        .unwrap_err();
    assert_eq!(error.code(), "operation_conflict");
    assert!(error.committed_response().is_none());
    let winner_runtime = crate::mutation::take_plan_intervention_runtime();
    let (barrier, bundle) = crate::runtime::runtime_paths(fixture.root.path());
    assert_eq!(
        (
            std::fs::read(barrier).unwrap(),
            std::fs::read(bundle).unwrap()
        ),
        winner_runtime
    );
    assert_eq!(
        fixture.cut().view.source.cut().last_sequence as usize,
        before_events + 1
    );
    assert_eq!(fixture.query(&request2).unwrap()["outcome"], "conflict");
    assert_eq!(fixture.query(&json!(winner)).unwrap()["outcome"], "exact");
    assert_eq!(
        fixture
            .work_package("readiness", &fixture.work_package_selector(true))
            .unwrap()["facts"]["open_findings"][0]["finding"],
        inherited
    );
    let packets = fixture
        .work_package("review-packet", &fixture.work_package_selector(true))
        .unwrap()["facts"]["packets"]
        .as_array()
        .unwrap()
        .clone();
    for facts in packets {
        let slot = facts["packet"]["slot"].as_str().unwrap();
        let mut review =
            fixture.review_proposal(slot, &format!("work_package-reviewer-{slot}"), false);
        if !review["predecessor_dispositions"]
            .as_array()
            .unwrap()
            .is_empty()
        {
            fixture.resolve_all_work_package_findings(&mut review);
        }
        fixture.record_work_package_review(&review);
    }
    assert_eq!(
        fixture.query(&question_original).unwrap()["outcome"],
        "exact"
    );
    let approval0 = fixture.work_package_approval(
        "human-work_package-owner",
        fixture.human_work_package_decision("human-work_package-owner", "direct", Value::Null),
    );
    let saved0 = fixture.work_package("approve", &approval0).unwrap();
    let approved0 = saved0["receipt"]["candidate_ref"].clone();
    let mut direct_cut0 = fixture.cut();
    let direct0 = assert_qualified_task0(
        &direct_cut0,
        &saved0["receipt"],
        "P",
        WorkPackageQualificationKindV1::DirectApproved,
    );
    assert!(
        direct0.approval_coordinate().sequence() > direct0.selection_coordinate().sequence(),
        "the current direct approval overlays an earlier fixed selection"
    );

    // P -> Q cut1 -> P -> later approval on P -> Q cut2. Both Plans
    // remain latest Approved revisions of distinct IDs throughout.
    let mut preview_selector = fixture.plan_selector(3);
    preview_selector["candidate_ref"]["plan_id"] = json!("Q");
    let before_preview = fixture.authority_bytes();
    let preview_wire = fixture
        .observed_qualification_preview(&preview_selector, &mut preview_observations.0)
        .unwrap();
    let preview_envelope = preview_wire.as_json();
    let preview = expand_bundle(preview_envelope)["qualification_preview"].clone();
    assert_eq!(fixture.authority_bytes(), before_preview);
    assert_eq!(preview["candidate_state"], "approved");
    assert_eq!(
        preview_envelope["read_prefix"],
        json!(direct_cut0.view.source.cut())
    );
    assert_eq!(
        preview["planning_root"],
        json!(direct_cut0.view.initialized().unwrap().planning.root())
    );
    assert_eq!(
        preview["work_package_root"],
        json!(direct_cut0.view.initialized().unwrap().work_package.root())
    );
    // Approved Q is both candidate and one necessary baseline in this actual
    // public call. Both positions must name the same complete source endpoint.
    let preparation = &preview_envelope["preparation"];
    let self_baseline = preparation["baselines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["approved"]["reference"] == preview["candidate_ref"])
        .expect("Approved candidate is also an explicit baseline");
    assert_eq!(
        self_baseline["before_sources"],
        preparation["after_sources"]
    );
    let endpoint = &preparation["after_sources"]["endpoint_ref"];
    assert!(endpoint.is_string());
    assert_eq!(
        preparation["source_bundle"]["endpoints"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| &row["endpoint_root"] == endpoint)
            .count(),
        1,
        "one complete bundle endpoint serves both declared positions"
    );
    let self_original = preview_envelope["baseline_artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["reference"] == preview["candidate_artifact"])
        .unwrap();
    assert_eq!(self_original, &preview_envelope["candidate_artifact"]);
    assert_qualification_preparation_reuses_checked_sources(&mut direct_cut0, preview_envelope);
    assert_eq!(preview["execution_ready"], false);
    let preview0 = preview["work_packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["work_package_id"] == json!(data::work_package_id(0)))
        .unwrap();
    assert_eq!(preview0["qualified"], true);
    assert_eq!(preview0["status"], "unchanged");
    assert!(preview0["proof"]["plan_basis"]["responsibility"]["work_package"].is_object());
    assert!(preview0["comparison"]["before"]["work_package"].is_object());
    assert!(preview0["comparison"]["after_source_documents"].is_array());
    // Decode the actual nested public bundle against its own base. These
    // wire-only perturbations never become a declaration or admitted state.
    let raw_preview = &preview_envelope["qualification_preview"];
    let raw_work_package = raw_preview["work_packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["work_package_id"] == json!(data::work_package_id(0)))
        .unwrap();
    let documents = raw_work_package["proof"]["plan_basis"]["source_documents"]["$ref"]
        .as_str()
        .unwrap();
    assert!(raw_preview.pointer(documents).is_some());
    assert!(preview_envelope.pointer(documents).is_none());
    let literal = json!({"$ref":"/opaque-plan-original-not-a-transport-reference"});
    let mut nested = preview_envelope.clone();
    nested["candidate_artifact"]["semantic_json"] = literal.clone();
    nested["common"] = raw_preview["common"].clone();
    let decoded = expand_bundle(&nested);
    assert_eq!(decoded["qualification_preview"], preview);
    assert_eq!(decoded["candidate_artifact"]["semantic_json"], literal);
    // Even a valid same-named outer target cannot rescue a missing inner leaf.
    let (parent, field) = documents.rsplit_once('/').unwrap();
    nested["qualification_preview"]
        .pointer_mut(parent)
        .unwrap()
        .as_object_mut()
        .unwrap()
        .remove(field)
        .unwrap();
    assert!(nested.pointer(documents).is_some());
    assert!(std::panic::catch_unwind(|| expand_bundle(&nested)).is_err());
    fixture.decide_named_plan("Q", 3, true);
    let cut1 = fixture.cut();
    let carried0 = assert_qualified_task0(
        &cut1,
        &saved0["receipt"],
        "Q",
        WorkPackageQualificationKindV1::CarriedUnchanged,
    );
    assert!(
        carried0.approval_coordinate().sequence() < carried0.selection_coordinate().sequence(),
        "carried provenance retains the earlier approval coordinate"
    );
    let cut1_event = fixture.event(&original_operation_key(
        &json!(cut1.store.generation_id()),
        &json!(
            cut1.view
                .initialized()
                .unwrap()
                .planning
                .selection()
                .unwrap()
                .coordinate()
        ),
    ));
    let cut1_digest = json!(cut1_event.event().event_digest);
    let at_cut1 = fixture.same_cut_applicability();
    for expected in preview["work_packages"].as_array().unwrap() {
        let actual = at_cut1["work_packages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["work_package_id"] == expected["work_package_id"])
            .unwrap();
        for field in [
            "work_package_id",
            "qualified",
            "status",
            "proof",
            "comparison",
        ] {
            assert_work_package_json_eq(
                &actual[field],
                &expected[field],
                &format!("same-cut preview to selection {field}"),
            );
        }
    }
    // Both endpoints and the existing sibling's owner/provider locals coexist
    // in one real public query. These are wire substitutions, not persisted
    // descriptor negatives and not new lifecycle setup.
    let wire_selector = Fixture::bytes(
        &json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "generation_id":cut1.store.generation_id(),"project_id":"PROJECT","work_package_id":data::work_package_id(1)}),
    );
    let public_query =
        crate::query::current_owner_json(fixture.roots(), "work_package", &wire_selector).unwrap();
    assert_task5_public_ref_negatives(&public_query.as_json()["facts"], &cut1);
    let status_wire = crate::project::status(fixture.roots()).unwrap();
    assert_task5_status_table_ordering(
        &status_wire.as_json()["current_work_package_applicability"],
        &cut1,
    );
    let frozen_cut1 = original_cut(&fixture, &cut1_digest);
    let original_decision = frozen_cut1["decisions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["work_package_id"] == json!(data::work_package_id(0)))
        .unwrap();
    assert_eq!(
        original_decision["approval_source"]["approved_ref"],
        approved0
    );
    assert_eq!(original_decision["comparison"]["status"], "unchanged");
    assert_eq!(
        preview0["comparison"]["root"], original_decision["comparison"]["root"],
        "preview and formal selection use the same exact endpoint/proof policy when no domain change intervenes"
    );
    assert_eq!(preview0["proof"]["approved_ref"], approved0);
    assert_ne!(
        original_decision["comparison"]["before_facts_ref"],
        original_decision["comparison"]["after_facts_ref"]
    );
    assert!(
        work_package_applicability_row(&at_cut1)["comparison"]["before"]["work_package"]
            .is_object()
    );
    assert!(
        work_package_applicability_row(&at_cut1)["comparison"]["after_source_documents"].is_array()
    );
    assert_eq!(work_package_applicability_row(&at_cut1)["qualified"], true);
    assert_eq!(
        work_package_applicability_row(&at_cut1)["proof"]["approved_ref"],
        approved0
    );
    assert_eq!(
        work_package_applicability_row(&at_cut1)["comparison"]["status"],
        "unchanged"
    );
    fixture.decide_named_plan("P", 3, true);
    let mut successor = fixture.next_work_package(false);
    let returned_cut = fixture.cut();
    let returned0 = assert_qualified_task0(
        &returned_cut,
        &saved0["receipt"],
        "P",
        WorkPackageQualificationKindV1::DirectApproved,
    );
    assert_eq!(
        returned0.approval_coordinate(),
        direct0.approval_coordinate()
    );
    assert_ne!(
        returned0.selection_occurrence_root(),
        direct0.selection_occurrence_root()
    );
    assert_ne!(returned0.qualification_root(), direct0.qualification_root());
    assert!(
        returned_cut
            .view
            .initialized()
            .unwrap()
            .work_package
            .qualified_approval(
                &direct_cut0.view.initialized().unwrap().planning,
                &data::work_package_id(0),
            )
            .is_err(),
        "the same PlanRef cannot join WorkPackage and Planning from different selection occurrences"
    );
    successor["candidate"]["goal"] =
        json!("Retain the same source responsibilities in a new explicitly reviewed WorkPackage");
    fixture.work_package("save", &successor).unwrap();
    fixture
        .work_package("freeze", &fixture.next_work_package(true))
        .unwrap();
    fixture.pass_work_package_reviews();
    let approval1 = fixture.work_package_approval(
        "human-work_package-owner",
        fixture.human_work_package_decision("human-work_package-owner", "direct", Value::Null),
    );
    let saved1 = fixture.work_package("approve", &approval1).unwrap();
    let approved1 = saved1["receipt"]["candidate_ref"].clone();
    assert_ne!(approved0, approved1);
    let direct_cut1 = fixture.cut();
    let direct1 = assert_qualified_task0(
        &direct_cut1,
        &saved1["receipt"],
        "P",
        WorkPackageQualificationKindV1::DirectApproved,
    );
    assert_eq!(
        direct1.selection_coordinate(),
        returned0.selection_coordinate()
    );
    assert_eq!(
        direct1.selection_occurrence_root(),
        returned0.selection_occurrence_root()
    );
    assert_ne!(direct1.qualification_root(), returned0.qualification_root());
    fixture.same_cut_applicability();
    assert_eq!(
        original_cut(&fixture, &cut1_digest),
        frozen_cut1,
        "a later old-Plan approval cannot backfill cut1"
    );
    fixture.decide_named_plan("Q", 3, true);
    let at_cut2 = fixture.same_cut_applicability();
    let cut2 = fixture.cut();
    let carried1 = assert_qualified_task0(
        &cut2,
        &saved1["receipt"],
        "Q",
        WorkPackageQualificationKindV1::CarriedUnchanged,
    );
    assert_ne!(
        carried1.selection_occurrence_root(),
        carried0.selection_occurrence_root()
    );
    assert_eq!(original_cut(&fixture, &cut1_digest), frozen_cut1);
    assert_eq!(
        work_package_applicability_row(&at_cut2)["proof"]["approved_ref"],
        approved1
    );
    assert_eq!(work_package_applicability_row(&at_cut2)["qualified"], true);

    // A = P, B = the new Plan below, C = existing Q. Do not approve a
    // WorkPackage on Q: its retired-facts witness below must remain valid.
    let mut newer_plan = json!(&p);
    newer_plan["id"] = json!("B");
    // P/Q consume WorkPackage2's exact guarantee. B instead names WorkPackage1 as its
    // execution dependency; WorkPackage2 remains required support, not readiness.
    newer_plan["execution_dependencies"] = json!([{
        "upstream_work_package_id": data::work_package_id(1),
        "downstream_work_package_id": data::work_package_id(0),
        "intent": "WorkPackage0 requires WorkPackage1's accepted delivery"
    }]);
    newer_plan["responsibility_contract"]["definitions"][1]["source_refs"]
        .as_array_mut()
        .unwrap()
        .retain(|reference| reference["kind"] != "dependency");
    newer_plan["responsibility_contract"]["guarantee_uses"]
        .as_array_mut()
        .unwrap()
        .retain(|usage| usage["consumer_definition"] != "local");
    {
        let common = &mut newer_plan["responsibility_contract"]["definitions"][0];
        common["owner_work_package_id"] = json!(data::work_package_id(0));
        common["required_support"] = json!({
            "kind": "work_packages",
            "work_package_ids": [data::work_package_id(1), data::work_package_id(2)]
        });
        common["source_refs"].as_array_mut().unwrap().push(json!({
            "kind": "dependency",
            "upstream_work_package_id": data::work_package_id(1),
            "downstream_work_package_id": data::work_package_id(0)
        }));
    }
    let newer_plan =
        keelume_model::PlanRevision::from_json_v1(&Fixture::bytes(&newer_plan)).unwrap();
    fixture.publish_distinct_plan(&newer_plan);
    fixture.decide_named_plan("B", 3, true);
    let mut newer_work_package = fixture.next_work_package(false);
    assert_eq!(
        newer_work_package["evolution"]["baseline_approved"],
        approved1
    );
    let newer_preparation = fixture
        .work_package("preparation-context", &fixture.work_package_selector(false))
        .unwrap();
    let newer_sources = newer_preparation["facts"]["required_sources"]
        .as_array()
        .unwrap();
    assert!(!newer_sources.is_empty());
    newer_work_package["candidate"]["behavior_contract"]["scenarios"][0]["basis"] = json!(
        newer_sources
            .iter()
            .map(|source| json!({
                "kind": "plan_source", "source_id": source["id"]
            }))
            .collect::<Vec<_>>()
    );
    newer_work_package["candidate"]["behavior_contract"]["sources"] = json!(
        newer_sources
            .iter()
            .map(|source| json!({
                "source_id": source["id"],
                "applicability": {"kind":"applicable","scenario_ids":["S1"]}
            }))
            .collect::<Vec<_>>()
    );
    newer_work_package["milestone_bindings"] = json!(
        newer_preparation["facts"]["formal_context"]["responsibilities"]["definitions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|definition| json!({
                "definition_id": definition["id"],
                "verification_ids": ["V-1"]
            }))
            .collect::<Vec<_>>()
    );
    fixture.work_package("save", &newer_work_package).unwrap();
    fixture
        .work_package("freeze", &fixture.next_work_package(true))
        .unwrap();
    fixture.pass_work_package_reviews();
    let newer_approval = fixture.work_package_approval(
        "human-work_package-owner",
        fixture.human_work_package_decision("human-work_package-owner", "direct", Value::Null),
    );
    let newer_saved = fixture.work_package("approve", &newer_approval).unwrap();
    let newer_approved = newer_saved["receipt"]["candidate_ref"].clone();
    assert_ne!(newer_approved, approved1);
    let (newer_coordinate, newer_provenance, newer_source_cut) = {
        let mut cut = fixture.cut();
        let owners = cut.view.initialized().unwrap().clone();
        let direct = owners
            .work_package
            .qualified_approval(&owners.planning, &data::work_package_id(0))
            .unwrap()
            .unwrap();
        assert_eq!(
            direct.kind(),
            WorkPackageQualificationKindV1::DirectApproved
        );
        assert_eq!(json!(direct.approved_ref()), newer_approved);
        assert_eq!(
            direct.required_upstream_work_package_ids().unwrap(),
            vec![data::work_package_id(1)],
            "WorkPackage2 is responsibility support, not an acceptance dependency"
        );
        assert_eq!(
            json!(direct.origin_plan_ref()),
            json!({"plan_id":"B","revision":3})
        );
        let before = cut
            .view
            .acquire_historical_work_package_approval_original(
                &cut.store,
                direct1.start_provenance(),
                direct1.approval_coordinate(),
                direct_cut1.view.source.cut().last_sequence,
            )
            .unwrap();
        let target = cut
            .view
            .acquire_qualified_work_package_approval_original(&cut.store, &direct)
            .unwrap();
        assert_ne!(before.record().plan_ref(), target.record().plan_ref());
        let ancestry = owners
            .work_package
            .approved_ancestry_originals(&before, &target)
            .unwrap()
            .expect("the actual P-approved baseline reaches the B-approved target");
        assert!(ancestry.matches_originals(&before, &target));
        assert!(ancestry.matches_qualified_target(&direct, &target));
        assert!(!ancestry.matches_qualified_target(&direct1, &target));
        assert!(
            owners
                .work_package
                .approved_successor(&owners.planning, &direct, &before, &target,)
                .is_err(),
            "D does not inherit C's same-selected-Plan restriction"
        );
        cut.ensure_current().unwrap();
        (
            direct.approval_coordinate().clone(),
            target.provenance().clone(),
            cut.view.source.cut().last_sequence,
        )
    };

    fixture.decide_named_plan("P", 3, true);
    {
        let cut = fixture.cut();
        let old_direct = assert_qualified_task0(
            &cut,
            &saved1["receipt"],
            "P",
            WorkPackageQualificationKindV1::DirectApproved,
        );
        assert_eq!(
            old_direct.required_upstream_work_package_ids().unwrap(),
            vec![data::work_package_id(2)],
            "P's direct qualification retains its own dependency, not latest B's"
        );
        let latest = cut
            .view
            .initialized()
            .unwrap()
            .work_package
            .latest_approved(&data::work_package_id(0))
            .unwrap();
        assert_eq!(json!(latest.reference()), newer_approved);
        assert_ne!(old_direct.approved_ref(), latest.reference());
    }

    fixture.decide_named_plan("Q", 3, true);
    let (historical_qualification, historical_provenance, historical_source_cut) = {
        let mut cut = fixture.cut();
        let carried = assert_qualified_task0(
            &cut,
            &saved1["receipt"],
            "Q",
            WorkPackageQualificationKindV1::CarriedUnchanged,
        );
        assert_eq!(
            carried.required_upstream_work_package_ids().unwrap(),
            vec![data::work_package_id(2)],
            "Q's carried qualification retains its own dependency, not latest B's"
        );
        {
            let owners = cut.view.initialized().unwrap();
            let latest = owners
                .work_package
                .latest_approved(&data::work_package_id(0))
                .unwrap();
            assert_eq!(json!(latest.reference()), newer_approved);
            assert_ne!(
                carried.approved_ref(),
                latest.reference(),
                "the same cut carries P's actual proof despite B's newer approval"
            );
            assert!(
                owners.work_package.record(carried.approved_ref()).is_none(),
                "the qualified original is no longer the current head or reviewed Frozen"
            );
        }
        let source_cut = cut.view.source.cut().last_sequence;
        let resolved = cut
            .view
            .acquire_qualified_work_package_approval_original(&cut.store, &carried)
            .unwrap();
        assert_eq!(
            json!(resolved.record().reference()),
            saved1["receipt"]["candidate_ref"]
        );
        assert_eq!(
            json!(resolved.approval_receipt()),
            saved1["receipt"]["event"]
        );
        assert_eq!(json!(resolved.record().candidate()), approval1["candidate"]);
        assert_eq!(
            resolved.record().markdown_body().as_bytes(),
            approval1["markdown_body"].as_str().unwrap().as_bytes()
        );
        assert_eq!(
            resolved.record().artifact_reference(),
            carried.artifact_reference()
        );

        // Reuse the same acquired originals for pure owner-input refusals.
        // No altered event is appended or substituted into the Store.
        let approval_event = cut
            .store
            .lookup_current_operation_v2(
                &cut.view.source,
                &keelume_model::event::OperationAddress::Public(
                    carried
                        .approval_coordinate()
                        .operation_key(cut.store.generation_id()),
                ),
            )
            .unwrap()
            .unwrap();
        let owners = cut.view.initialized().unwrap();
        let read_set = owners
            .work_package
            .current_approval_original_read_set(
                &owners.planning,
                &carried,
                approval_event.event(),
                approval_event.payload(),
                source_cut,
            )
            .unwrap();
        let lineage_events = read_set
            .lineage_coordinates()
            .map(|coordinate| {
                cut.store
                    .lookup_current_operation_v2(
                        &cut.view.source,
                        &keelume_model::event::OperationAddress::Public(
                            coordinate.operation_key(cut.store.generation_id()),
                        ),
                    )
                    .unwrap()
                    .unwrap()
            })
            .collect::<Vec<_>>();
        let inputs = owners
            .work_package
            .approval_original_plan_inputs(
                read_set,
                &lineage_events
                    .iter()
                    .map(|event| (event.event(), event.payload()))
                    .collect::<Vec<_>>(),
            )
            .unwrap();
        let plan_references = inputs.plan_references().cloned().collect::<Vec<_>>();
        assert!(
            plan_references
                .iter()
                .any(|reference| reference == carried.origin_plan_ref())
        );
        let q_ref = owners.planning.selection().unwrap().selected_plan().clone();
        let q_artifact_ref = owners.planning.approval_dependency(&q_ref).unwrap().clone();
        let q_artifact = cut
            .view
            .acquire_dependency(&cut.store, &q_artifact_ref)
            .unwrap();
        let work_package_artifact = cut
            .view
            .acquire_dependency(&cut.store, carried.artifact_reference())
            .unwrap();
        let q_approved = cut
            .view
            .initialized()
            .unwrap()
            .planning
            .resolve_approved(&q_ref, std::sync::Arc::clone(&q_artifact))
            .unwrap();
        let q_context = keelume_engine::work_package_spec::WorkPackageSpecPlanContextV1::from_approved_original(
            &q_approved,
            cut.store.project_artifact(),
        )
        .unwrap();
        let mut wrong_contexts = Vec::new();
        for reference in plan_references {
            if &reference == carried.origin_plan_ref() {
                wrong_contexts.push(q_context.clone());
            } else {
                let original_ref = cut
                    .view
                    .initialized()
                    .unwrap()
                    .planning
                    .approval_dependency(&reference)
                    .unwrap()
                    .clone();
                let original = cut
                    .view
                    .acquire_dependency(&cut.store, &original_ref)
                    .unwrap();
                let approved = cut
                    .view
                    .initialized()
                    .unwrap()
                    .planning
                    .resolve_approved(&reference, original)
                    .unwrap();
                wrong_contexts.push(
                    keelume_engine::work_package_spec::WorkPackageSpecPlanContextV1::from_approved_original(
                        &approved,
                        cut.store.project_artifact(),
                    )
                    .unwrap(),
                );
            }
        }
        let owners = cut.view.initialized().unwrap();
        assert!(
            owners
                .planning
                .resolve_approved(carried.origin_plan_ref(), q_artifact)
                .is_err(),
            "a valid Q artifact cannot satisfy the exact P approval dependency"
        );
        assert!(
            owners
                .work_package
                .resolve_approval_original(inputs, work_package_artifact, &wrong_contexts)
                .is_err(),
            "a valid Q context cannot replace P even with the required context count"
        );

        let mut wrong_coordinate = synthetic_work_package_policy_event(&approval_event);
        wrong_coordinate.raw.sequence += 1;
        assert!(
            owners
                .work_package
                .current_approval_original_read_set(
                    &owners.planning,
                    &carried,
                    wrong_coordinate.event(),
                    wrong_coordinate.payload(),
                    source_cut,
                )
                .is_err(),
            "the exact approval coordinate is required"
        );
        assert!(
            owners
                .work_package
                .current_approval_original_read_set(
                    &owners.planning,
                    &carried,
                    approval_event.event(),
                    approval_event.payload(),
                    approval_event.event().sequence - 1,
                )
                .is_err(),
            "an approval outside the supplied source cut is not an original"
        );

        let mut wrong_lineage = lineage_events.clone();
        *wrong_lineage
            .first_mut()
            .expect("this actual Approved successor has a lineage source") = cut
            .store
            .lookup_current_operation_v2(
                &cut.view.source,
                &keelume_model::event::OperationAddress::Public(
                    newer_coordinate.operation_key(cut.store.generation_id()),
                ),
            )
            .unwrap()
            .unwrap();
        let read_set = owners
            .work_package
            .current_approval_original_read_set(
                &owners.planning,
                &carried,
                approval_event.event(),
                approval_event.payload(),
                source_cut,
            )
            .unwrap();
        assert!(
            owners
                .work_package
                .approval_original_plan_inputs(
                    read_set,
                    &wrong_lineage
                        .iter()
                        .map(|event| (event.event(), event.payload()))
                        .collect::<Vec<_>>()
                )
                .is_err(),
            "a newer same-WorkPackage approval cannot replace a named lineage source"
        );
        cut.ensure_current().unwrap();
        (carried, resolved.provenance().clone(), source_cut)
    };
    assert_eq!(
        original_cut(&fixture, &cut1_digest),
        frozen_cut1,
        "later approvals and selections cannot rewrite the earlier fixed cut"
    );

    let mut relevant = q_value.clone();
    relevant["id"] = json!("R");
    relevant["goal"] = json!("A materially different relevant source commitment");
    let relevant = keelume_model::PlanRevision::from_json_v1(&Fixture::bytes(&relevant)).unwrap();
    fixture.publish_distinct_plan(&relevant);
    fixture.decide_named_plan("R", 3, true);
    let changed = fixture.same_cut_applicability();
    let changed_cut = fixture.cut();
    let changed_owners = changed_cut.view.initialized().unwrap();
    assert!(
        changed_owners
            .work_package
            .qualified_approval(&changed_owners.planning, &data::work_package_id(0))
            .unwrap()
            .is_none(),
        "a relevant Plan change cannot reuse the retained approval"
    );
    assert_task3_selection_endpoint_negatives(&changed_cut);
    let changed_event = fixture.event(&original_operation_key(
        &json!(changed_cut.store.generation_id()),
        &json!(
            changed_cut
                .view
                .initialized()
                .unwrap()
                .planning
                .selection()
                .unwrap()
                .coordinate()
        ),
    ));
    let changed_summary = changed_cut
        .view
        .initialized()
        .unwrap()
        .work_package
        .history_conclusion(changed_event.event(), changed_event.payload())
        .unwrap();
    assert_eq!(changed_summary["kind"], "work_package_selection_cut");
    let retired_comparison_facts = changed_summary["decisions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["work_package_id"] == json!(data::work_package_id(0)))
        .unwrap()["comparison"]["after_facts_ref"]
        .clone();
    assert!(retired_comparison_facts.is_string());
    assert_eq!(work_package_applicability_row(&changed)["qualified"], false);
    assert_eq!(
        work_package_applicability_row(&changed)["comparison"]["status"],
        "changed"
    );
    assert_eq!(
        fixture.query(&approval0).unwrap()["receipt"],
        saved0["receipt"]
    );
    assert_eq!(
        fixture.query(&approval1).unwrap()["receipt"],
        saved1["receipt"]
    );
    fixture.decide_named_plan("P", 3, true);
    let mut unknown = q_value;
    unknown["id"] = json!("U");
    // Keep the classified normative original intact. An additional document
    // with no purpose reaches RC3 unknown without deleting a relevant source.
    unknown["sources"].as_array_mut().unwrap().push(json!({
        "kind":"other","locator":"fixture://unscoped-source-change","observed_digest":fixture.operation()
    }));
    let unknown = keelume_model::PlanRevision::from_json_v1(&Fixture::bytes(&unknown)).unwrap();
    fixture.publish_distinct_plan(&unknown);
    fixture.decide_named_plan("U", 3, true);
    let unknown = fixture.same_cut_applicability();
    assert_eq!(work_package_applicability_row(&unknown)["qualified"], false);
    assert_eq!(
        work_package_applicability_row(&unknown)["comparison"]["status"],
        "unknown"
    );
    assert_eq!(
        work_package_applicability_row(&unknown)["comparison"]["reason"],
        "unclassified_source_purpose:fixture://unscoped-source-change"
    );

    // Q's Frozen remains a named original in the first P approval's lineage.
    // R's superseded selection-only comparison must leave the current facts
    // table; historical Exact and summary remain independent of current selection.
    let retired_request =
        WorkPackageCandidateRequestV1::from_json(&Fixture::bytes(&request)).unwrap();
    let retired_event = fixture.event(&retired_request.operation_key());
    let retained_candidate_facts =
        work_package_event_record(retired_event.payload())["plan_basis"]["facts_ref"].clone();
    assert!(retained_candidate_facts.is_string());
    let mut final_cut = fixture.cut();
    let final_owners = final_cut.view.initialized().unwrap();
    assert!(
        final_owners
            .work_package
            .qualified_approval(&final_owners.planning, &data::work_package_id(0))
            .unwrap()
            .is_none(),
        "unknown responsibility applicability is not a typed qualification"
    );
    // This fixture records a prior resolver cut, not an Attempt Start.
    // Historical original acquisition does not recreate current qualification.
    let restored_coordinate =
        keelume_engine::work_package_spec::live::WorkPackageCurrentCoordinateV2::from_json(
            &Fixture::bytes(&json!(historical_qualification.approval_coordinate())),
        )
        .unwrap();
    assert_eq!(
        &restored_coordinate,
        historical_qualification.approval_coordinate()
    );
    assert!(
        keelume_engine::work_package_spec::live::WorkPackageCurrentCoordinateV2::from_parts(
            restored_coordinate.operation_epoch(),
            restored_coordinate.operation_id().clone(),
            1,
        )
        .is_err()
    );
    let mut unknown_field = json!(&restored_coordinate);
    unknown_field["qualification"] = json!(true);
    assert!(
        keelume_engine::work_package_spec::live::WorkPackageCurrentCoordinateV2::from_json(
            &Fixture::bytes(&unknown_field),
        )
        .is_err()
    );
    let historical = final_cut
        .view
        .acquire_historical_work_package_approval_original(
            &final_cut.store,
            &historical_provenance,
            &restored_coordinate,
            historical_source_cut,
        )
        .unwrap();
    assert_eq!(
        json!(historical.record().reference()),
        saved1["receipt"]["candidate_ref"]
    );
    assert_eq!(
        json!(historical.approval_receipt()),
        saved1["receipt"]["event"]
    );
    assert_work_package_json_eq(
        &json!(historical.record().candidate()),
        &approval1["candidate"],
        "U historical P approval candidate",
    );
    assert_eq!(historical.provenance(), &historical_provenance);
    let newer_historical = final_cut
        .view
        .acquire_historical_work_package_approval_original(
            &final_cut.store,
            &newer_provenance,
            &newer_coordinate,
            newer_source_cut,
        )
        .unwrap();
    let historical_owners = final_cut.view.initialized().unwrap();
    let historical_ancestry = historical_owners
        .work_package
        .approved_ancestry_originals(&historical, &newer_historical)
        .unwrap()
        .unwrap();
    assert!(historical_ancestry.matches_originals(&historical, &newer_historical));
    assert!(
        !historical_ancestry.matches_qualified_target(&historical_qualification, &newer_historical)
    );
    assert!(
        historical_owners
            .work_package
            .qualified_approval(&historical_owners.planning, &data::work_package_id(0),)
            .unwrap()
            .is_none(),
        "historical cross-Plan ancestry does not qualify the unknown U cut"
    );
    let wrong_original =
        keelume_engine::work_package_spec::live::WorkPackageCurrentCoordinateV2::from_parts(
            newer_coordinate.operation_epoch(),
            newer_coordinate.operation_id().clone(),
            newer_coordinate.sequence(),
        )
        .unwrap();
    assert!(
        final_cut
            .view
            .acquire_historical_work_package_approval_original(
                &final_cut.store,
                &historical_provenance,
                &wrong_original,
                historical_source_cut,
            )
            .is_err(),
        "a structurally valid locator cannot substitute another approval"
    );
    assert!(
        final_cut
            .view
            .acquire_qualified_work_package_approval_original(
                &final_cut.store,
                &historical_qualification,
            )
            .is_err(),
        "the earlier Q qualification is not current on unknown U"
    );
    let current_source_cut = final_cut.view.source.cut().last_sequence;
    assert!(historical_source_cut < current_source_cut);
    assert!(
        final_cut
            .view
            .acquire_historical_work_package_approval_original(
                &final_cut.store,
                &historical_provenance,
                historical_qualification.approval_coordinate(),
                current_source_cut,
            )
            .is_err(),
        "historical acquisition requires an actual earlier source cut"
    );
    assert!(
        final_cut
            .view
            .initialized()
            .unwrap()
            .work_package
            .qualified_approval(
                &final_cut.view.initialized().unwrap().planning,
                &data::work_package_id(0),
            )
            .unwrap()
            .is_none(),
        "successful historical resolution grants no current qualification"
    );
    final_cut.ensure_current().unwrap();
    let final_work_package = &final_cut.view.initialized().unwrap().work_package;
    let final_state = final_work_package.owner_state().unwrap();
    let current_facts = final_state.payload.as_value()["plan_facts"]
        .as_array()
        .unwrap();
    let tracks = final_state.payload.as_value()["work_packages"]
        .as_array()
        .unwrap();
    let work_package_index = tracks
        .iter()
        .position(|track| track["work_package_id"] == json!(data::work_package_id(0)))
        .unwrap();
    let originals = tracks[work_package_index]["originals"].as_array().unwrap();
    let q_original = originals
        .iter()
        .map(|row| &row["record"])
        .find(|record| record["metadata"]["candidate_ref"] == receipt["candidate_ref"])
        .expect("the first P approval retains its named Q Frozen original");
    let p_approval = originals
        .iter()
        .map(|row| &row["record"])
        .find(|record| record["metadata"]["candidate_ref"] == approved0)
        .expect("the genuine first P approval remains addressable");
    assert_eq!(
        p_approval["evolution"]["lineage"]["previous_frozen"]["reference"],
        q_original["metadata"]["candidate_ref"],
    );
    assert_eq!(
        p_approval["evolution"]["lineage"]["previous_frozen"]["coordinate"],
        q_original["metadata"]["coordinate"],
    );
    assert_eq!(
        q_original["plan_basis"]["facts_ref"],
        retained_candidate_facts
    );
    assert!(
        current_facts
            .iter()
            .any(|entry| entry["facts_root"] == retained_candidate_facts)
    );
    assert!(
        !current_facts
            .iter()
            .any(|entry| entry["facts_root"] == retired_comparison_facts),
        "superseded selection-only R facts must leave the necessary closure",
    );
    let mut missing_required = final_state.payload.as_value().clone();
    missing_required["plan_facts"]
        .as_array_mut()
        .unwrap()
        .retain(|entry| entry["facts_root"] != retained_candidate_facts);
    assert!(
        restore_task3_test_value(&final_cut, missing_required, false).is_err(),
        "a named retained Q Frozen original cannot lose its Plan facts",
    );
    assert_typed_work_package_roundtrip(final_work_package, &final_cut);
    assert_work_package_json_eq(
        &final_work_package
            .history_conclusion(changed_event.event(), changed_event.payload())
            .unwrap(),
        &changed_summary,
        "U retained R history conclusion",
    );
    assert_work_package_json_eq(
        &original_cut(&fixture, &json!(changed_event.event().event_digest)),
        &changed_summary,
        "U original R selection cut",
    );
    let mut stale_track = final_state.payload.as_value().clone();
    assert_ne!(
        stale_track["work_packages"][work_package_index]["track_digest"],
        source_track_digest
    );
    stale_track["work_packages"][work_package_index]["track_digest"] = source_track_digest;
    let error = restore_task3_test_value(&final_cut, stale_track, false).unwrap_err();
    assert_eq!(error.code, WorkPackageSpecErrorCodeV1::InvalidTransition);
    assert_eq!(
        error.detail,
        "WorkPackage track digest differs from its complete normalized original"
    );
    let missing_summary = changed_work_package_event(&changed_event, |delta| {
        delta.as_object_mut().unwrap().remove("summary");
    });
    let error = final_work_package
        .history_conclusion(missing_summary.event(), missing_summary.payload())
        .unwrap_err();
    assert_eq!(error.code, WorkPackageSpecErrorCodeV1::InvalidRequest);
    assert_eq!(error.detail, "missing or unknown WorkPackage request field");
    let wrong_summary = changed_work_package_event(&changed_event, |delta| {
        delta["summary"]["coordinate"]["sequence"] = json!(changed_event.event().sequence + 1);
    });
    let error = final_work_package
        .history_conclusion(wrong_summary.event(), wrong_summary.payload())
        .unwrap_err();
    assert_eq!(error.code, WorkPackageSpecErrorCodeV1::InvalidEvent);
    assert_eq!(
        error.detail,
        "historical WorkPackage selection summary is missing, malformed or inconsistent"
    );

    // History retains readable decisions and exact event coordinates; original
    // artifact bytes remain unchanged without reopening bodies for history.
    let history = fixture.history("work_package", 100, Value::Null).unwrap();
    let retained = history["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| {
            row["event"]["operation_id"] == source_json["metadata"]["coordinate"]["operation_id"]
        })
        .unwrap();
    assert_eq!(
        retained["judgment"]["candidate_ref"],
        source_json["metadata"]["candidate_ref"]
    );
    assert_eq!(retained["artifacts"], json!([source.artifact().reference]));
    assert_eq!(fixture.query(&request).unwrap()["receipt"], receipt);
    assert_eq!(
        fixture.work_package("revise-frozen", &request).unwrap()["receipt"],
        receipt
    );
    assert_eq!(std::fs::read(&source_artifact).unwrap(), source_bytes);
    let before_reopen = fixture.authority_bytes();
    assert_work_package_json_eq(
        &fixture.same_cut_applicability(),
        &unknown,
        "U before reopen applicability",
    );
    assert_work_package_json_eq(
        &fixture.history("work_package", 100, Value::Null).unwrap(),
        &history,
        "U before reopen history",
    );
    assert_eq!(fixture.authority_bytes(), before_reopen);
    let readiness = fixture
        .work_package("readiness", &fixture.work_package_selector(true))
        .unwrap();
    assert_eq!(readiness["facts"]["execution_ready"], false);
    assert_eq!(readiness["write_authorized"], false);
    assert_eq!(
        crate::project::validate(fixture.roots()).unwrap().as_json()["valid"],
        true
    );

    // Retired aggregate-index corruption/unavailability cannot affect the
    // current projection or trigger an implicit legacy repair.
    let index = fixture.root.path().join(".keelume/.runtime/index.json");
    for state in ["corrupt", "unavailable"] {
        if index.exists() {
            std::fs::remove_file(&index).unwrap();
        }
        match state {
            "corrupt" => std::fs::write(&index, b"not a cache").unwrap(),
            "unavailable" => std::fs::create_dir(&index).unwrap(),
            _ => unreachable!(),
        }
        let before = fixture.authority_bytes();
        assert_work_package_json_eq(
            &fixture.same_cut_applicability(),
            &unknown,
            &format!("U retired index {state} applicability"),
        );
        assert_work_package_json_eq(
            &fixture.history("work_package", 100, Value::Null).unwrap(),
            &history,
            &format!("U retired index {state} history"),
        );
        assert_eq!(
            fixture.query(&request).unwrap()["receipt"],
            receipt,
            "{state}"
        );
        assert_eq!(
            std::fs::read(&source_artifact).unwrap(),
            source_bytes,
            "{state}"
        );
        assert_eq!(fixture.authority_bytes(), before, "read-only: {state}");
    }

    let owners = final_cut.view.initialized().unwrap();
    let selection = owners.planning.selection().unwrap();
    let selected_original = owners
        .planning
        .approval_dependency(selection.selected_plan())
        .unwrap();
    let selection_event = fixture.event(&original_operation_key(
        &json!(final_cut.store.generation_id()),
        &json!(selection.coordinate()),
    ));
    assert_eq!(selection_event.payload().route.as_str(), "plan_select");
    assert_eq!(
        selection_event.event().sequence,
        final_cut.view.source.cut().last_sequence,
        "the final U SelectPlan is the actual final event"
    );
    let (tail_event, tail_payload) = final_cut
        .view
        .source
        .checked_tail()
        .find(|(event, _)| {
            event.sequence == selection_event.event().sequence
                && event.event_digest == selection_event.event().event_digest
        })
        .expect("the final exact SelectPlan must require real Store tail admission");
    assert_eq!(tail_payload.route.as_str(), "plan_select");
    assert!(
        final_cut
            .view
            .source
            .base_event()
            .is_none_or(|base| base.sequence < tail_event.sequence)
    );
    let store_select_tail = json!({
        "read_prefix":final_cut.view.source.cut(),
        "sequence":tail_event.sequence,
        "event_digest":tail_event.event_digest,
        "route":tail_payload.route
    });
    let retained_original = current_facts
        .iter()
        .find(|entry| entry["facts_root"] == retained_candidate_facts)
        .unwrap()["facts"]["plan_artifact"]
        .clone();
    assert!(retained_original["path"].is_string());
    assert_ne!(retained_original, json!(selected_original));
    let cold = json!({
        "read_prefix":final_cut.view.source.cut(),
        "owner_roots":final_cut.view.source.roots(),
        "applicability":unknown,
        "history":history,
        "request":request,
        "receipt":receipt,
        "plan_originals":[selected_original,retained_original],
        "selected_plan_original":selected_original,
        "selection_event":{
            "sequence":selection_event.event().sequence,
            "event_digest":selection_event.event().event_digest
        },
        "store_select_tail":store_select_tail
    });
    (fixture, cold)
}

fn assert_qualification_preparation_reuses_checked_sources(
    cut: &mut crate::planning::service::CurrentPlanSourceV2,
    public: &Value,
) {
    use keelume_engine::planning::coverage::CoverageWorkProbe;

    cut.view.require_settled().unwrap();
    assert_eq!(json!(cut.view.source.cut()), public["read_prefix"]);
    let owners = cut.view.initialized().unwrap().clone();
    let candidate = &public["qualification_preview"]["candidate_ref"];
    let reference = keelume_model::PlanRef {
        plan_id: keelume_model::PlanId::new(candidate["plan_id"].as_str().unwrap()).unwrap(),
        revision: keelume_model::Revision::new(candidate["revision"].as_u64().unwrap()).unwrap(),
    };
    // Acquisition/resolution is deliberately outside this operation-only
    // observation. The separate public samples include that necessary work.
    let sources = owners
        .planning
        .commitment_preparation_dependencies(&reference)
        .unwrap()
        .into_iter()
        .map(|(reference, dependency)| {
            let original = cut
                .view
                .acquire_dependency(&cut.store, &dependency)
                .unwrap();
            owners
                .planning
                .resolve_approved(&reference, original)
                .unwrap()
        })
        .collect::<Vec<_>>();
    cut.ensure_current().unwrap();

    let probe = CoverageWorkProbe::start()
        .expect("operation-only reuse witness owns this same-thread observation");
    let preparation = owners
        .planning
        .commitment_source_preparation(&reference, &sources)
        .unwrap();
    let after_preparation = probe.snapshot();
    let preparation_json = preparation.as_json().unwrap();
    let preview = owners
        .work_package
        .preview_plan_qualification(&owners.planning, &preparation)
        .unwrap();
    let after_consumers = probe.snapshot();
    drop(probe);

    let prepared_work = serde_json::to_value(&after_preparation).unwrap();
    let consumed_work = serde_json::to_value(&after_consumers).unwrap();
    println!(
        "{}",
        json!({
            "schema_version":1,
            "kind":"ng003-checked-preparation-reuse",
            "candidate_ref":reference,
            "read_prefix":public["read_prefix"],
            "after_preparation":prepared_work,
            "after_serialization_and_work_package_preview":consumed_work,
            "scope":"Operation-only observation after real sources were acquired/resolved. Serialization and WorkPackage preview consume the same checked preparation; no additional compile, proof or endpoint production is permitted.",
            "limitations":["This is not the complete public-call cost. Acquisition, other public calls and Git stages keep their own first validation."],
            "authority":false
        })
    );
    assert!(!after_preparation.overflowed);
    assert!(!after_consumers.overflowed);
    assert_eq!(
        prepared_work, consumed_work,
        "the same checked preparation must add zero compile/proof/endpoint work, including per-input roots"
    );
    for counts in std::iter::once(&after_preparation.totals)
        .chain(after_preparation.inputs.iter().map(|row| &row.counts))
    {
        assert_eq!(counts.compile_started, counts.compile_completed);
        assert_eq!(counts.proof_started, counts.proof_completed);
        assert_eq!(counts.endpoint_started, counts.endpoint_completed);
    }
    // Preparation may already inherit checked sources, so its local counts
    // need not be nonzero. Public-call observations separately require work.
    assert_eq!(
        json!(preparation.candidate_original().reference),
        public["candidate_artifact"]["reference"]
    );
    assert_work_package_json_eq(
        &preparation_json,
        &public["preparation"],
        "direct checked preparation versus actual public preparation",
    );
    assert_work_package_json_eq(
        &applicability_semantics(&expand_work_package_facts_oracle(&preview)),
        &applicability_semantics(&expand_work_package_facts_oracle(
            &public["qualification_preview"],
        )),
        "same checked preparation preserves complete public preview semantics",
    );
    cut.ensure_current().unwrap();
}

fn assert_cold_qualification_status(fixture: &Fixture, cold: &Value, label: &str) {
    let before = fixture.authority_bytes();
    let status =
        observed_qualification_read(label, || crate::project::status(fixture.roots())).unwrap();
    assert_eq!(status.as_json()["read_prefix"], cold["read_prefix"]);
    assert_eq!(status.as_json()["owner_roots"], cold["owner_roots"]);
    assert_work_package_json_eq(
        &applicability_semantics(&expand_work_package_facts_oracle(
            &status.as_json()["current_work_package_applicability"],
        )),
        &cold["applicability"],
        label,
    );
    assert_eq!(fixture.authority_bytes(), before, "cold read is read-only");
}

fn assert_qualification_stage_originals(fixture: &Fixture, cold: &Value) {
    use keelume_engine::attempt::workspace::AttemptCanonicalContentV2 as V;
    use keelume_model::{CanonicalSegmentedContentV1 as C, RepoRelativePath};

    let root = fixture.root.path();
    let generation = {
        let cut = fixture.cut();
        assert_eq!(json!(cut.view.source.cut()), cold["read_prefix"]);
        cut.store.generation_id().clone()
    };
    // This is the already completed public lifecycle, with its real original
    // bytes and events. No synthetic owner delta or second lifecycle is added.
    support::git(root, &["add", "--", ".keelume"]);
    support::git(
        root,
        &[
            "commit",
            "-qm",
            "Retain public qualification original closure",
        ],
    );
    let observe = |label: &str| {
        let before = fixture.authority_bytes();
        let index = std::fs::read(root.join(".git/index")).unwrap();
        let head = support::head(root);
        let result = observed_qualification_read(label, || {
            crate::attempt::acquire_saved_generation_baseline(
                fixture.roots(),
                &generation,
                head.clone(),
            )
        });
        assert_eq!(fixture.authority_bytes(), before);
        assert_eq!(std::fs::read(root.join(".git/index")).unwrap(), index);
        assert_eq!(support::head(root), head);
        result
    };
    let complete = observe("complete Git stages and live acquisition").unwrap();
    let sequence = cold["selection_event"]["sequence"].as_u64().unwrap();
    assert_eq!(complete.source.sequence(), sequence);
    let pointer = RepoRelativePath::new(".keelume/current-v3/pointer.json").unwrap();
    let Some(V::Segmented(C::CurrentPointer { current, .. })) = complete
        .paths
        .get(&pointer)
        .and_then(|row| row.index.as_ref())
        .and_then(|version| version.content.as_ref())
    else {
        panic!("the real index must contain its admitted current pointer");
    };
    assert!(
        current.cut.sequence < sequence,
        "the actual index current base must require the final SelectPlan tail"
    );
    assert!(
        complete.paths.values().any(|row| {
            matches!(
                row.index.as_ref().and_then(|version| version.content.as_ref()),
                Some(V::Segmented(C::SegmentPrefix { prefix }))
                    if prefix.start.before.sequence < sequence
                        && prefix.through.sequence == sequence
                        && json!(prefix.through.event_digest)
                            == cold["selection_event"]["event_digest"]
            )
        }),
        "an admitted index segment must end at the exact real SelectPlan event"
    );
    drop(complete);

    let relative = cold["selected_plan_original"]["path"].as_str().unwrap();
    let path = root.join(relative);
    let original = std::fs::read(&path).unwrap();
    support::git(root, &["rm", "--cached", "--", relative]);
    assert_eq!(std::fs::read(&path).unwrap(), original);
    assert_cold_qualification_status(
        fixture,
        cold,
        "live Store succeeds while the index lacks the selected Plan original",
    );
    assert!(
        observe("index missing the selected Plan original").is_err(),
        "a successful live original cannot satisfy a different Git stage"
    );
    assert_eq!(std::fs::read(&path).unwrap(), original);
    support::git(root, &["add", "-f", "--", relative]);
    let restored = observe("restored Git-stage original").unwrap();
    assert_eq!(restored.source.sequence(), sequence);
}

#[test]
fn public_work_package_precise_selection_cuts_and_authorized_first_frozen_rebase() {
    let (fixture, cold) = precise_selection_cuts_and_first_frozen_rebase_fixture();
    // No typed cut, qualification, checked compilation or original Arc escaped
    // the helper. The following calls must reacquire complete original bytes.
    assert_cold_qualification_status(&fixture, &cold, "cold after all typed handles drop");
    assert_work_package_json_eq(
        &fixture.history("work_package", 100, Value::Null).unwrap(),
        &cold["history"],
        "cold historical conclusions",
    );
    assert_eq!(
        fixture.query(&cold["request"]).unwrap()["receipt"],
        cold["receipt"]
    );
    for reference in cold["plan_originals"].as_array().unwrap() {
        let path = fixture
            .root
            .path()
            .join(reference["path"].as_str().unwrap());
        let original = std::fs::read(&path).unwrap();
        for defect in ["missing", "corrupt"] {
            match defect {
                "missing" => std::fs::remove_file(&path).unwrap(),
                "corrupt" => std::fs::write(&path, b"not the complete original Plan").unwrap(),
                _ => unreachable!(),
            }
            let before = fixture.authority_bytes();
            let result = crate::project::status(fixture.roots());
            assert!(
                result.is_err(),
                "cold admission accepted a {defect} necessary Plan original: {reference}"
            );
            assert_eq!(
                fixture.authority_bytes(),
                before,
                "cold refusal must not repair or publish"
            );
            std::fs::write(&path, &original).unwrap();
        }
        assert_cold_qualification_status(&fixture, &cold, "cold restored necessary Plan original");
    }
    assert_qualification_stage_originals(&fixture, &cold);
}

// Bounded no-append witness for deferred public Exact; no sealed-history rescan.
fn current_segment_tip(root: &std::path::Path) -> (Vec<u8>, Vec<u8>) {
    let head = std::fs::read(root.join(".keelume/segments-v1/head.json")).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&head).unwrap();
    let ordinal = value["active"]["ordinal"].as_u64().unwrap();
    let active =
        std::fs::read(root.join(format!(".keelume/segments-v1/{ordinal:020}.jsonl"))).unwrap();
    (head, active)
}

#[test]
fn ng007_work_package_candidate_intent_pins_selection_review_and_never_refreshes_subject() {
    let fixture = Fixture::new();
    fixture.freeze_work_package();
    // Normal Frozen correction requires a genuine completed CR with an open
    // Finding. Use the existing public review producer/writer in this fixture.
    let mut review =
        fixture.review_proposal("decomposition_primary", "candidate-intent-reviewer", false);
    let obligation = review["passed_obligations"]
        .as_array_mut()
        .unwrap()
        .remove(0);
    review["verdict"] = json!("changes_requested");
    review["findings"] = json!([{
        "obligation_key":obligation["obligation_key"],"obligation_root":obligation["obligation_root"],
        "severity":"minor","summary":"Specify stale concurrent correction refusal and unchanged canonical state",
        "required_risk_flags":[]
    }]);
    fixture.record_work_package_review(&review);
    // Read the selected predecessor and review basis after the actual review.
    let selector = fixture.work_package_selector(true);
    let original = fixture.work_package("review-packet", &selector).unwrap();
    assert!(
        !original["facts"]["readiness"]["open_findings"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let packet = &original["facts"]["packets"][0]["packet"];
    // The existing complete basis remains valid; normal callers transport the
    // whole owner-produced subject rather than mapping these fields themselves.
    let legacy_basis = json!({"work_package_spec_ref":selector["work_package_spec_ref"],
        "work_package_root":original["work_package_root"],
        "candidate_root":packet["candidate_root"],"participant_basis_root":packet["participant_basis_root"],
        "finding_batch_root":original["facts"]["readiness"]["finding_batch_root"]});
    assert_eq!(original["facts"]["revision_subject"], legacy_basis);
    let readiness = fixture.work_package("readiness", &selector).unwrap();
    assert_eq!(readiness["facts"]["revision_subject"], legacy_basis);
    let context = fixture
        .work_package("preparation-context", &fixture.work_package_selector(false))
        .unwrap();
    let query = crate::query::current_owner_json(
        fixture.roots(),
        "plan",
        &Fixture::bytes(&json!({
        "protocol":"keelume/1","schema_version":1,"generation_id":original["generation_id"],
        "project_id":"PROJECT","plan_id":context["facts"]["plan_ref"]["plan_id"]})),
    )
    .unwrap();
    let mut candidate = original["facts"]["common"]["candidate"].clone();
    assert!(candidate.is_object());
    candidate["revision"] = json!(3);
    let mut intent = json!({"protocol":"keelume/1","schema_version":1,"operation_id":fixture.operation(),
        "route":"work_package_revise_frozen","actor_reference":"work_package-courier","author_reference":"new-author",
        "confirmation":{"actor_reference":"work_package-courier","statement":"Publish this exact raw Frozen successor"},
        "selected_plan":query.as_json()["facts"]["selection"],"previous":selector["work_package_spec_ref"],
        "candidate":candidate,"risk":original["facts"]["common"]["coverage"]["risk"],
        "milestone_bindings":original["facts"]["common"]["coverage"]["milestone_bindings"].as_array().unwrap().iter()
            .map(|row|json!({"definition_id":row["definition_id"],"verification_ids":row["verification_ids"]})).collect::<Vec<_>>(),
        "markdown_body":original["facts"]["common"]["markdown_body"],"additional_contributions":[],
        "revision_basis":original["facts"]["revision_subject"]});
    let before = fixture.authority_bytes();
    // The real review does not make an unchanged revision a correction.
    assert_eq!(
        fixture
            .work_package("candidate-prepare", &intent)
            .unwrap_err()
            .code(),
        "semantic_unchanged"
    );
    assert_eq!(fixture.authority_bytes(), before);
    intent["candidate"]["goal"] = json!(format!(
        "{} A stale concurrently prepared correction must be refused without changing canonical state.",
        original["facts"]["common"]["candidate"]["goal"]
            .as_str()
            .unwrap()
    ));
    assert_ne!(
        intent["candidate"]["goal"],
        original["facts"]["common"]["candidate"]["goal"]
    );
    for (pointer, value) in [
        ("/selected_plan/occurrence_root", json!(fixture.operation())),
        ("/previous/revision", json!(99)),
        (
            "/revision_basis/finding_batch_root",
            json!(fixture.operation()),
        ),
        (
            "/confirmation/actor_reference",
            json!("unconfirmed-courier"),
        ),
    ] {
        let mut wrong = intent.clone();
        *wrong.pointer_mut(pointer).unwrap() = value;
        assert!(fixture.work_package("candidate-prepare", &wrong).is_err());
        assert_eq!(fixture.authority_bytes(), before);
    }
    let mut wrong = intent.clone();
    wrong["unknown"] = json!(true);
    assert!(fixture.work_package("candidate-prepare", &wrong).is_err());
    let duplicate = String::from_utf8(Fixture::bytes(&intent))
        .unwrap()
        .replacen(
            "\"statement\":",
            "\"statement\":\"extra\",\"statement\":",
            1,
        );
    assert!(
        crate::work_package_spec::live::execute_json(
            fixture.roots(),
            "candidate-prepare",
            duplicate.as_bytes()
        )
        .is_err()
    );
    // The schema-2 correction path fixes defaults before participant targets;
    // retain the schema-1 writer/Exact witness below as compatibility coverage.
    let mut defaulted = intent.clone();
    defaulted["schema_version"] = json!(2);
    defaulted["candidate"]
        .as_object_mut()
        .unwrap()
        .remove("workset_policy");
    let defaulted = fixture
        .work_package("candidate-prepare", &defaulted)
        .unwrap();
    assert_eq!(
        defaulted["request"]["candidate"]["workset_policy"]["canonical_projection"],
        "verified-authority-v1"
    );
    assert_eq!(fixture.authority_bytes(), before);
    let prepared = fixture.work_package("candidate-prepare", &intent).unwrap();
    assert_eq!(fixture.authority_bytes(), before);
    for field in [
        "candidate",
        "risk",
        "milestone_bindings",
        "confirmation",
        "markdown_body",
    ] {
        assert_eq!(prepared["request"][field], intent[field]);
    }
    let original_request = prepared["request"].clone();
    let mut concurrent = intent.clone();
    concurrent["operation_id"] = json!(fixture.operation());
    let stale = fixture
        .work_package("candidate-prepare", &concurrent)
        .unwrap()["request"]
        .clone();
    let saved = fixture
        .work_package("revise-frozen", &original_request)
        .unwrap();
    assert_eq!(saved["receipt"]["candidate_ref"]["revision"], 3);
    let before = fixture.authority_bytes();
    assert!(fixture.work_package("revise-frozen", &stale).is_err());
    assert_eq!(
        fixture
            .work_package("candidate-prepare", &intent)
            .unwrap_err()
            .code(),
        "prepare_operation_already_recorded"
    );
    intent["operation_id"] = json!(fixture.operation());
    assert!(fixture.work_package("candidate-prepare", &intent).is_err());
    assert_eq!(
        fixture
            .work_package("revise-frozen", &original_request)
            .unwrap()["receipt"],
        saved["receipt"]
    );
    assert_eq!(fixture.authority_bytes(), before);
}

fn ng007_candidate_intent(fixture: &Fixture, freeze: bool) -> Value {
    ng007_candidate_intent_for(fixture, &data::work_package_id(0), freeze)
}

fn ng007_candidate_intent_for(
    fixture: &Fixture,
    work: &keelume_model::WorkPackageId,
    freeze: bool,
) -> Value {
    let mut request = fixture.next_work_package_for(work, freeze);
    let selection = crate::query::current_owner_json(
        fixture.roots(),
        "plan",
        &Fixture::bytes(&json!({
            "protocol":"keelume/1","schema_version":1,
            "generation_id":request["generation_id"],"project_id":request["project_id"],
            "plan_id":request["plan_ref"]["plan_id"]
        })),
    )
    .unwrap();
    for field in [
        "generation_id",
        "project_id",
        "operation_epoch",
        "expected_planning_root",
        "expected_work_package_root",
        "workspace_binding_digest",
        "plan_ref",
        "selection_event_digest",
    ] {
        request.as_object_mut().unwrap().remove(field);
    }
    request["schema_version"] = json!(2);
    request["selected_plan"] = selection.as_json()["facts"]["selection"].clone();
    request["candidate"]
        .as_object_mut()
        .unwrap()
        .remove("workset_policy");
    request
}

#[test]
fn ng007_workset_defaults_are_fixed_by_candidate_preparation_and_saved_freeze() {
    fn directories(policy: &Value) -> std::collections::BTreeSet<String> {
        policy["effective_rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|rule| {
                assert_eq!(rule["kind"], "directory");
                rule["path"].as_str().unwrap().to_owned()
            })
            .collect()
    }
    for split in [false, true] {
        let fixture = if split {
            Fixture::with_plan_seed_operation(
                support::with_responsibilities(data::plan_with_work_packages(1, None, Vec::new())),
                None,
                false,
                991_000,
                None,
                PlanSeedFlow::Prepared,
                Some(prepared_material_workspace(|_| Vec::new())),
            )
        } else {
            Fixture::new()
        };
        let preferences = fixture
            .root
            .path()
            .join(".keelume/materials/preferences.toml");
        std::fs::remove_file(&preferences).unwrap();
        let mut initial = ng007_candidate_intent(&fixture, false);
        initial["additional_contributions"] =
            json!([{"declared_reference":"settings-contributor","role":"contributor"}]);
        let missing = fixture.work_package("candidate-prepare", &initial).unwrap();
        assert_eq!(
            missing["workset_policy_preparation"]["preferences"]["status"],
            "missing"
        );
        let mut expected = std::collections::BTreeSet::new();
        if !split {
            expected.extend(
                [
                    ".keelume-local",
                    ".keelume/materials/reports/reviews",
                    ".keelume/materials/evidence/runs",
                ]
                .into_iter()
                .map(str::to_owned),
            );
        }
        assert_eq!(
            directories(&missing["request"]["candidate"]["workset_policy"]),
            expected
        );
        let settings = br#"schema_version = 3
[workset]
auxiliary_directories = [".cache", ".codegraph"]
[roles.OldReviewer]
model = 7
reasoning = ""
"#;
        std::fs::write(&preferences, settings).unwrap();
        let before = fixture.authority_bytes();
        let prepared = fixture.work_package("candidate-prepare", &initial).unwrap();
        assert_eq!(fixture.authority_bytes(), before);
        let policy = prepared["request"]["candidate"]["workset_policy"].clone();
        expected.extend([".cache", ".codegraph"].into_iter().map(str::to_owned));
        assert_eq!(directories(&policy), expected);
        assert_eq!(
            policy["effective_rules"].as_array().unwrap().len(),
            expected.len()
        );
        assert_eq!(policy["profile"], "none");
        assert_eq!(
            policy["canonical_projection"].as_str(),
            (!split).then_some("verified-authority-v1")
        );
        assert_eq!(
            prepared["workset_policy_preparation"]["selection"],
            "project_defaults"
        );
        let delta = &prepared["workset_policy_preparation"]["delta"];
        assert!(delta["previous"].is_null() && delta["before"].is_null());
        assert_eq!(delta["changed"], true);
        assert_eq!(delta["added_rules"], policy["effective_rules"]);
        assert_eq!(delta["removed_rules"], json!([]));
        if !split {
            for settings in [
                "invalid TOML = [",
                "schema_version = 3\n[workset]\nauxiliary_directories = [\".cache\", \".cache\"]",
                "schema_version = 3\n[workset]\nauxiliary_directories = [\"cache/*\"]",
                "schema_version = 3\n[workset]\nauxiliary_directories = [\".keelume/materials/reports\"]",
            ] {
                std::fs::write(&preferences, settings).unwrap();
                let before = fixture.authority_bytes();
                assert!(fixture.work_package("candidate-prepare", &initial).is_err());
                assert_eq!(fixture.authority_bytes(), before);
            }
            let mut explicit = initial.clone();
            let empty = json!({"version":1,"profile":"none","effective_rules":[]});
            explicit["candidate"]["workset_policy"] = empty.clone();
            let mut legacy = initial.clone();
            legacy["schema_version"] = json!(1);
            // An invalid materials entry violates the whole managed-root
            // layout, even when the request does not consume preferences.
            std::fs::remove_file(&preferences).unwrap();
            std::fs::create_dir(&preferences).unwrap();
            let before = fixture.authority_bytes();
            for request in [&initial, &explicit, &legacy] {
                let error = fixture
                    .work_package("candidate-prepare", request)
                    .unwrap_err();
                assert_eq!(error.code(), "already_initialized_differently");
                assert_eq!(fixture.authority_bytes(), before);
            }
            std::fs::remove_dir(&preferences).unwrap();
            // A regular file preserves that physical contract. Its unusable
            // content is irrelevant to explicit policy and schema-1 requests.
            std::fs::write(&preferences, b"invalid TOML = [").unwrap();
            let before = fixture.authority_bytes();
            let output = fixture
                .work_package("candidate-prepare", &explicit)
                .unwrap();
            assert_eq!(output["request"]["candidate"]["workset_policy"], empty);
            assert_eq!(
                output["workset_policy_preparation"]["selection"],
                "explicit"
            );
            explicit["candidate"]["workset_policy"] = Value::Null;
            assert!(
                fixture
                    .work_package("candidate-prepare", &explicit)
                    .is_err()
            );
            let output = fixture.work_package("candidate-prepare", &legacy).unwrap();
            assert!(
                output["request"]["candidate"]
                    .get("workset_policy")
                    .is_none()
            );
            assert!(output.get("workset_policy_preparation").is_none());
            assert_eq!(fixture.authority_bytes(), before);
        }
        std::fs::write(
            &preferences,
            b"schema_version = 3\n[workset]\nauxiliary_directories = [\".next-cache\"]\n",
        )
        .unwrap();
        let changed = fixture.work_package("candidate-prepare", &initial).unwrap();
        assert!(
            directories(&changed["request"]["candidate"]["workset_policy"]).contains(".next-cache")
        );
        // The saved complete request consumes its fixed policy after settings change.
        fixture.work_package("save", &prepared["request"]).unwrap();
        let successor = ng007_candidate_intent(&fixture, false);
        let changed = fixture
            .work_package("candidate-prepare", &successor)
            .unwrap();
        let delta = &changed["workset_policy_preparation"]["delta"];
        assert_eq!(delta["previous"], successor["previous"]);
        assert_eq!(delta["before"], policy);
        assert_eq!(delta["changed"], true);
        assert_eq!(
            delta["added_rules"],
            json!([{"kind":"directory","path":".next-cache"}])
        );
        assert_eq!(delta["removed_rules"].as_array().unwrap().len(), 2);
        std::fs::write(&preferences, b"invalid TOML = [").unwrap();
        let freeze = ng007_candidate_intent(&fixture, true);
        let before = fixture.authority_bytes();
        let frozen = fixture.work_package("candidate-prepare", &freeze).unwrap();
        assert_eq!(fixture.authority_bytes(), before);
        assert_eq!(frozen["request"]["candidate"]["workset_policy"], policy);
        assert_eq!(
            frozen["workset_policy_preparation"]["selection"],
            "saved_predecessor"
        );
        let delta = &frozen["workset_policy_preparation"]["delta"];
        assert_eq!(delta["previous"], freeze["previous"]);
        assert_eq!(delta["before"], policy);
        assert_eq!(delta["changed"], false);
        assert_eq!(delta["added_rules"], json!([]));
        assert_eq!(delta["removed_rules"], json!([]));
        fixture.work_package("freeze", &frozen["request"]).unwrap();
    }
}

#[test]
fn ng007_default_workset_preserves_review_text_and_submitted_head_on_resume() {
    use keelume_engine::attempt::workspace::AttemptWorksetPathDispositionV1;
    use keelume_model::{AttemptState, FindingId, RepoRelativePath};
    let fixture = Fixture::new();
    let root = fixture.root.path();
    let preferences = root.join(".keelume/materials/preferences.toml");
    std::fs::write(&preferences,
        b"schema_version = 3\n[workset]\nauxiliary_directories = [\".generated\", \".keelume-local\"]\n[assessment_triggers]\npolicy_nodes = false\nprimary_initiated = false\n"
    ).unwrap();
    let draft = fixture
        .work_package(
            "candidate-prepare",
            &ng007_candidate_intent(&fixture, false),
        )
        .unwrap();
    let policy = draft["request"]["candidate"]["workset_policy"].clone();
    assert_eq!(policy["profile"], "none");
    assert_eq!(policy["canonical_projection"], "verified-authority-v1");
    assert_eq!(policy["effective_rules"].as_array().unwrap().len(), 4);
    fixture.work_package("save", &draft["request"]).unwrap();
    let frozen = fixture
        .work_package("candidate-prepare", &ng007_candidate_intent(&fixture, true))
        .unwrap();
    assert_eq!(frozen["request"]["candidate"]["workset_policy"], policy);
    fixture.work_package("freeze", &frozen["request"]).unwrap();
    fixture.pass_work_package_reviews();
    let approval = fixture.work_package_approval(
        "human-work_package-owner",
        fixture.human_work_package_decision("human-work_package-owner", "direct", Value::Null),
    );
    fixture.work_package("approve", &approval).unwrap();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(root.join("src/work_package-0.rs"), b"// original\n").unwrap();
    support::git(root, &["add", "--", ".keelume", "src"]);
    support::git(
        root,
        &[
            "commit",
            "-qm",
            "Commit policy-bearing public prerequisites",
        ],
    );
    let roots = fixture.roots();
    let (fixture, attempt) = submit_prepared_evidence_fixture(fixture, roots);
    let root = fixture.root.path();
    let submitted_head = support::head(root);
    let submitted = {
        let cut = fixture.cut();
        let record = cut
            .view
            .initialized()
            .unwrap()
            .attempt
            .record(&attempt)
            .unwrap();
        assert_eq!(record.state(), AttemptState::ReviewPending);
        assert_eq!(json!(record.workset_policy()), policy);
        record.as_json()
    };
    let finding_id = FindingId::new("F-REPORT-ROUNDTRIP").unwrap();
    let finding_input = json!({"protocol":"keelume/1","schema_version":1,
        "kind":"finding_record_preparation","operation_id":fixture.operation(),
        "actor_reference":"implementation-reviewer",
        "subject":{"attempt_id":attempt,"submission_root":submitted["submission"]["root"]},
        "finding_id":finding_id,"origin_role":"reviewer","category":"edge_case","acceptance_ids":[],
        "source_reference":"fixture://project-data-roundtrip",
        "source_excerpt":"Retain the review Report while the same candidate resumes for correction.",
        "source_digest":null,"summary":"Exercise the real nonblocking review correction lifecycle"});
    let finding =
        crate::finding::api::record_prepare_json(fixture.roots(), &Fixture::bytes(&finding_input))
            .unwrap();
    crate::finding::api::record_current_json(
        fixture.roots(),
        &Fixture::bytes(&finding.as_json()["request"]),
    )
    .unwrap();
    let (generation, finding_original, finding_version) = {
        let cut = fixture.cut();
        let owners = cut.view.initialized().unwrap();
        (
            cut.store.generation_id().clone(),
            json!(owners.finding.record(&finding_id).unwrap().request()),
            owners.finding.version_root(&finding_id).unwrap().clone(),
        )
    };
    let review_input = json!({"protocol":"keelume/1","schema_version":2,"kind":"implementation",
        "generation_id":generation,"project_id":"PROJECT","attempt_id":attempt,
        "reviewer_reference":"implementation-reviewer","review_intent":{
            "operation_id":fixture.operation(),"verdict":"changes_requested",
            "findings":[{"finding_id":finding_id,"disposition":"open"}],
            "statement":"Request this exact correction while preserving the original Finding",
            "evidence_manifest_path":null}});
    let handoff = crate::context::execute(
        fixture.roots(),
        crate::context::ContextRequestV1::from_json_v1(
            crate::context::ContextActionV1::ReviewHandoff,
            &Fixture::bytes(&review_input),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(handoff.as_json()["gaps"], json!([]));
    crate::attempt::mutation::execute_current_json(
        fixture.roots(),
        "review",
        &Fixture::bytes(&handoff.as_json()["review_proposal"]),
    )
    .unwrap();
    let changed = {
        let cut = fixture.cut();
        let record = cut
            .view
            .initialized()
            .unwrap()
            .attempt
            .record(&attempt)
            .unwrap();
        assert_eq!(record.state(), AttemptState::ChangesRequested);
        record.as_json()
    };
    assert_eq!(changed["submission"], submitted["submission"]);
    assert_eq!(support::head(root), submitted_head);

    // The three generated outputs are inventory inputs, not native-write or
    // Evidence receipts. Their exact selected rules must survive this Resume.
    let generated = [
        ".keelume-local/work/roundtrip/note.txt",
        ".generated/cache.txt",
        ".keelume/materials/evidence/runs/roundtrip/stdout.txt",
    ];
    for path in generated {
        let target = root.join(path);
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(target, b"generated after review\n").unwrap();
    }
    let report_path = ".keelume/materials/reports/reviews/roundtrip.md";
    let report_text =
        "# Complete review\nThe Finding remains open; resume the original submitted candidate.\n";
    // This fixture supplies review text as a workset input. The separate
    // materials journey qualifies publication and re-reading of a real Report.
    let path = root.join(report_path);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, report_text).unwrap();
    assert_eq!(
        std::fs::read_to_string(root.join(report_path)).unwrap(),
        report_text
    );
    assert_eq!(support::head(root), submitted_head);
    let resume_input = json!({"protocol":"keelume/1","schema_version":1,
        "kind":"attempt_resume_preparation","operation_id":fixture.operation(),
        "actor_reference":"worker","subject":{"attempt_id":attempt,"review_root":changed["active_review"]["root"]},
        "statement":"Resume at the original submitted HEAD with the retained review Report"});
    {
        let cut = fixture.cut();
        let owners = cut.view.initialized().unwrap();
        let record = owners.attempt.record(&attempt).unwrap();
        let fixed_policy = record.workset_policy().unwrap();
        let (observed, _) = crate::attempt::git_probe::observe_current_workset(
            &cut.store,
            &cut.view.source,
            owners,
            &cut.authority,
            &attempt,
            record.original_delivery_base(),
            &[fixed_policy],
        )
        .unwrap();
        assert!(observed.canonical.as_ref().unwrap().source_revalidated);
        // Ordinary appends change segment data; head.json changes on rotation.
        // Select actual authority paths from this cut, then require a nonzero
        // committed change before checking the verified delivery projection.
        let changed_authority = cut
            .store
            .current_git_segment_paths_v1(&cut.view.source)
            .unwrap()
            .into_iter()
            .filter(|path| observed.tracked_changes.contains(path))
            .collect::<Vec<_>>();
        assert!(
            !changed_authority.is_empty(),
            "Submit, Finding and review must change committed segment authority"
        );
        let mut raw = observed.tracked_changes.clone();
        raw.extend(
            observed
                .initial
                .untracked
                .union(&observed.initial.ignored)
                .cloned(),
        );
        let projection = observed
            .project_delivery_paths(
                &attempt,
                Some(fixed_policy),
                cut.authority.binding(),
                record.original_delivery_base(),
                &raw,
            )
            .unwrap()
            .unwrap();
        for path in &changed_authority {
            assert!(observed.initial.tracked.contains_key(path));
            assert!(projection.exclusion_reason(path).is_some(), "{path:?}");
        }
        let scan = &observed.policy_observations.as_ref().unwrap().initial;
        for path in generated.into_iter().chain([report_path]) {
            let path = RepoRelativePath::new(path).unwrap();
            assert_eq!(
                scan.classify_path(
                    &observed.initial,
                    fixed_policy,
                    cut.authority.binding(),
                    &path
                ),
                AttemptWorksetPathDispositionV1::ExcludedAuxiliary
            );
            assert!(projection.exclusion_reason(&path).is_none());
        }
        cut.finish_read(Ok(())).unwrap();
    }
    let resumed =
        crate::attempt::mutation::resume_prepare(fixture.roots(), &Fixture::bytes(&resume_input))
            .unwrap();
    crate::attempt::mutation::execute_current_json(
        fixture.roots(),
        "resume",
        &Fixture::bytes(&resumed.as_json()["request"]),
    )
    .unwrap();
    let cut = fixture.cut();
    let owners = cut.view.initialized().unwrap();
    let record = owners.attempt.record(&attempt).unwrap();
    assert_eq!(record.state(), AttemptState::InProgress);
    let current = record.as_json();
    assert_eq!(current["delivery_base"], submitted["delivery_base"]);
    assert_eq!(current["participant_basis"], submitted["participant_basis"]);
    assert_eq!(
        current["closed_review_cycles"][0]["submission_root"],
        submitted["submission"]["root"]
    );
    assert_eq!(
        current["closed_review_cycles"][0]["candidate_root"],
        submitted["candidate"]["root"]
    );
    assert_eq!(json!(record.workset_policy()), policy);
    assert_eq!(
        owners.finding.version_root(&finding_id),
        Some(&finding_version)
    );
    assert_eq!(
        json!(owners.finding.record(&finding_id).unwrap().request()),
        finding_original
    );
    assert_eq!(support::head(root), submitted_head);
    assert_eq!(
        std::fs::read_to_string(root.join(report_path)).unwrap(),
        report_text
    );
}

#[test]
fn proposal_comparison_uses_direct_approved_facts_before_freeze() {
    let fixture = Fixture::new();
    let prepare = |intent: &Value| {
        let result = fixture.work_package("candidate-prepare", intent).unwrap();
        assert_eq!(result["schema_version"], 2);
        let request =
            WorkPackageCandidateRequestV1::from_json(&Fixture::bytes(&result["request"])).unwrap();
        assert_eq!(
            result["proposal_comparison"]["candidate_content_root"],
            json!(request.candidate_content_root().unwrap())
        );
        result
    };
    let initial = prepare(&ng007_candidate_intent(&fixture, false));
    assert!(initial["proposal_comparison"]["baseline_approved"].is_null());
    assert!(initial["proposal_comparison"]["changes"].is_null());
    assert_eq!(
        initial["proposal_comparison"]["structural_node"],
        json!({"status":"first","basis":"no_approved_predecessor"})
    );
    fixture.work_package("save", &initial["request"]).unwrap();
    let first_freeze = prepare(&ng007_candidate_intent(&fixture, true));
    assert!(first_freeze["proposal_comparison"]["baseline_approved"].is_null());
    assert_eq!(
        first_freeze["proposal_comparison"]["structural_node"],
        initial["proposal_comparison"]["structural_node"]
    );
    fixture
        .work_package("freeze", &first_freeze["request"])
        .unwrap();
    fixture.pass_work_package_reviews();
    let approval = fixture.work_package_approval(
        "human-work_package-owner",
        fixture.human_work_package_decision("human-work_package-owner", "direct", Value::Null),
    );
    fixture.work_package("approve", &approval).unwrap();
    let head = fixture
        .work_package("preparation-context", &fixture.work_package_selector(false))
        .unwrap()["facts"]["latest"]
        .clone();
    let compare = |result: &Value, fields: Value, markdown: bool| {
        let comparison = &result["proposal_comparison"];
        assert_eq!(
            comparison["baseline_approved"]["reference"],
            head["metadata"]["candidate_ref"]
        );
        assert_eq!(
            comparison["baseline_approved"]["coordinate"],
            head["metadata"]["coordinate"]
        );
        assert_eq!(
            comparison["baseline_approved"]["artifact"],
            head["metadata"]["artifact"]
        );
        let (status, basis) = if fields.as_array().unwrap().is_empty() {
            (
                "no_relevant_change",
                if markdown {
                    "markdown_changed_without_structural_change"
                } else {
                    "no_structural_change"
                },
            )
        } else {
            ("relevant_change", "work_package_commitment_fields_changed")
        };
        assert_eq!(
            comparison["structural_node"],
            json!({"status":status,"basis":basis})
        );
        assert_eq!(
            comparison["changes"],
            json!({"request_fields":fields,
            "plan_sources_changed":false,"plan_responsibility":{"status":"same_endpoint"},"markdown_changed":markdown})
        );
    };
    let mut intent = ng007_candidate_intent(&fixture, false);
    compare(&prepare(&intent), json!([]), false);
    intent["markdown_body"] = json!("# A revised explanation");
    let body = prepare(&intent);
    compare(&body, json!([]), true);
    fixture.work_package("save", &body["request"]).unwrap();
    let frozen = prepare(&ng007_candidate_intent(&fixture, true));
    assert_ne!(
        frozen["request"]["previous"],
        head["metadata"]["candidate_ref"]
    );
    compare(&frozen, json!([]), true);
    let mut ac = ng007_candidate_intent(&fixture, false);
    ac["markdown_body"] = head["markdown_body"].clone();
    ac["candidate"]["acceptance"][0]["statement"] =
        json!("Refuse completion when its target is absent");
    compare(&prepare(&ac), json!(["/candidate/acceptance"]), false);
}

#[test]
fn proposal_comparison_uses_approved_plan_responsibility_across_selections() {
    let plan = support::with_responsibilities(data::plan_with_work_packages(2, None, Vec::new()));
    let fixture = Fixture::with_plan(plan.clone());
    // Establish the same explicitly prepared workset at P and at its
    // successors so a real scope change cannot mask a Plan-local ID rename.
    for (successor, action) in [(false, "save"), (true, "freeze")] {
        let prepared = fixture
            .work_package(
                "candidate-prepare",
                &ng007_candidate_intent(&fixture, successor),
            )
            .unwrap();
        fixture.work_package(action, &prepared["request"]).unwrap();
    }
    fixture.pass_work_package_reviews();
    let approval = fixture.work_package_approval(
        "human-work_package-owner",
        fixture.human_work_package_decision("human-work_package-owner", "direct", Value::Null),
    );
    fixture.work_package("approve", &approval).unwrap();

    let mut equivalent = plan.clone();
    equivalent.id = keelume_model::PlanId::new("Q").unwrap();
    equivalent.selected_frontier.push(data::work_package_id(1));
    fixture.publish_distinct_plan(&equivalent);
    let mut changed = plan.clone();
    changed.id = keelume_model::PlanId::new("R").unwrap();
    changed.goal =
        keelume_model::ValidatedText::new("Deliver an independently checked requirement").unwrap();
    fixture.publish_distinct_plan(&changed);
    let mut unknown = json!(equivalent);
    unknown["id"] = json!("U");
    unknown["sources"].as_array_mut().unwrap().push(json!({
        "kind":"other","locator":"fixture://unclassified-input","observed_digest":fixture.operation()
    }));
    let unknown = keelume_model::PlanRevision::from_json_v1(&Fixture::bytes(&unknown)).unwrap();
    fixture.publish_distinct_plan(&unknown);

    let inspect = |plan_id: &str, status: &str, stored: bool| {
        fixture.decide_named_plan(plan_id, 3, true);
        let context = fixture
            .work_package("preparation-context", &fixture.work_package_selector(false))
            .unwrap();
        let facts = &context["facts"];
        let mut intent = ng007_candidate_intent(&fixture, false);
        // Bind this proposal to the selected Plan's actual sources and definitions.
        let required = facts["required_sources"].as_array().unwrap();
        let contract = &mut intent["candidate"]["behavior_contract"];
        contract["scenarios"][0]["basis"] = json!(
            required
                .iter()
                .map(|source| json!({
                    "kind":"plan_source","source_id":source["id"]
                }))
                .collect::<Vec<_>>()
        );
        contract["sources"] = json!(required.iter().map(|source| json!({
            "source_id":source["id"],"applicability":{"kind":"applicable","scenario_ids":["S1"]}
        })).collect::<Vec<_>>());
        intent["milestone_bindings"] = json!(
            facts["formal_context"]["responsibilities"]["definitions"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| json!({"definition_id":row["id"],"verification_ids":["V-1"]}))
                .collect::<Vec<_>>()
        );
        let output = fixture.work_package("candidate-prepare", &intent).unwrap();
        let comparison = &output["proposal_comparison"];
        assert_eq!(comparison["baseline_approved"]["plan_ref"]["plan_id"], "P");
        assert_eq!(output["request"]["plan_ref"]["plan_id"], plan_id);
        let responsibility = &comparison["changes"]["plan_responsibility"];
        assert_eq!(responsibility["status"], status);
        let node = &comparison["structural_node"];
        match status {
            "changed" => assert_eq!(
                node,
                &json!({"status":"relevant_change","basis":"plan_responsibility_changed"})
            ),
            "unknown" => assert_eq!(
                node,
                &json!({"status":"unknown","basis":"plan_responsibility_unresolved"})
            ),
            "unchanged" => {
                assert_eq!(
                    comparison["changes"]["request_fields"],
                    json!(["/milestone_bindings"])
                );
                assert_eq!(
                    comparison["changes"]["milestone_binding_contents_changed"],
                    false
                );
                assert_eq!(node["status"], "no_relevant_change");
            }
            other => panic!("unexpected responsibility status {other}"),
        }
        assert!(responsibility["comparison_root"].is_string());
        if status == "unknown" {
            assert!(output.get("assessment_support_for_work").is_none());
            assert_eq!(
                responsibility["reason"],
                "unclassified_source_purpose:fixture://unclassified-input"
            );
            assert_eq!(
                comparison["changes"]["milestone_binding_contents_changed"],
                false
            );
            // A confirmed direct AC change is sufficient even while this Plan
            // responsibility remains unknown. The unresolved reason survives.
            let mut with_ac = intent.clone();
            with_ac["candidate"]["acceptance"][0]["statement"] =
                json!("Refuse completion when its target is absent");
            let mixed = fixture.work_package("candidate-prepare", &with_ac).unwrap();
            let mixed_comparison = &mixed["proposal_comparison"];
            assert_eq!(
                mixed_comparison["structural_node"],
                json!({"status":"relevant_change","basis":"work_package_commitment_fields_changed"})
            );
            assert_eq!(
                mixed_comparison["changes"]["plan_responsibility"],
                *responsibility
            );
            assert_eq!(
                mixed_comparison["changes"]["request_fields"],
                json!(["/candidate/acceptance", "/milestone_bindings"])
            );
        }
        assert_eq!(comparison["changes"]["plan_sources_changed"], true);
        let at_selection =
            &work_package_applicability_row(&facts["current_applicability"])["comparison"];
        if stored {
            assert_eq!(at_selection["status"], status);
            assert_eq!(at_selection["root"], responsibility["comparison_root"]);
        } else {
            assert!(at_selection.is_null());
        }
        responsibility["comparison_root"].clone()
    };
    let original = inspect("Q", "unchanged", true);
    inspect("R", "changed", true);
    // R has no qualified predecessor to carry into Q, but the proposed WP
    // still has its genuine direct P approval. Recompute that exact pair.
    assert_eq!(inspect("Q", "unchanged", false), original);
    inspect("U", "unknown", false);
}

#[test]
fn candidate_assessment_support_preserves_independent_report_and_named_disposition() {
    let fixture = Fixture::new();
    let mut intent = ng007_candidate_intent(&fixture, false);
    let root = fixture.root.path().canonicalize().unwrap();
    let method: keelume_model::AssessmentMethod =
        serde_json::from_value(json!({"kind":"git","repository":root,
        "version":"v1","commit":support::head(&root),"files":["tracked.txt"]}))
        .unwrap();
    let preferences = root.join(".keelume/materials/preferences.toml");
    let prefs = format!(
        "schema_version = 3\n[assessment_method]\nkind = \"git\"\nrepository = {}\ncommit = {}\nversion = \"v1\"\nfiles = [\"tracked.txt\"]\n",
        json!(root),
        json!(support::head(&root))
    );
    std::fs::write(&preferences, &prefs).unwrap();
    let prepare = |intent: &Value| fixture.work_package("candidate-prepare", intent).unwrap();
    let subject = |data: &Value| {
        let mut cut = fixture.cut();
        let request =
            WorkPackageCandidateRequestV1::from_json(&Fixture::bytes(&data["request"])).unwrap();
        let prepared = crate::mutation::prepare_current_work_package_candidate(
            &cut.store,
            &mut cut.view,
            cut.authority.binding(),
            &request,
            None,
        )
        .unwrap();
        prepared
            .assessment_subject(&data["proposal_comparison"])
            .unwrap()
    };
    let subject_digest = subject(&prepare(&intent)).digest().clone();
    let pinned = crate::assessment_method::method_report(&method, "project");
    let missing = super::assessment::observe(
        &fixture.cut().authority,
        &subject(&prepare(&intent)),
        &pinned,
    )
    .unwrap();
    let path = ".keelume/materials/reports/independent-assessment.md";
    let physical = root.join(path);
    std::fs::create_dir_all(physical.parent().unwrap()).unwrap();
    let original =
        "  # Independent assessment\r\nClaim and counterevidence — recorded.\nThe primary's preference is unsupported.  \n";
    std::fs::write(&physical, original).unwrap();
    let disposition = "  Keep the disagreement.\r\nNarrow the change and verify its effect.  ";
    intent["candidate"]["behavior_contract"]["assessment_support"] = json!({"schema_version":1,"report":{
        "material":{"path":path,"content_sha256":crate::materials::text::digest(original.as_bytes())},
        "author_reference":"independent/researcher","source":"independent original A","subject_digest":subject_digest,
        "method_digest":missing["subject"]["method_digest"]},"disposition":{"author_reference":intent["author_reference"],
        "content":{"kind":"inline","original_text":disposition}},"applicability":null});
    let saved = prepare(&intent);
    let fixed_support = |data: &Value| {
        let req =
            WorkPackageCandidateRequestV1::from_json(&Fixture::bytes(&data["request"])).unwrap();
        super::assessment::require_current_assessment(
            &fixture.cut().authority,
            &req,
            &subject(data),
        )
    };
    let mut conflicting = intent.clone();
    conflicting["candidate"]["behavior_contract"]["assessment_support"]["report"]["author_reference"] =
        intent["author_reference"].clone();
    assert_eq!(
        fixed_support(&prepare(&conflicting)).unwrap_err().code(),
        "work_package_assessment_inapplicable"
    );
    fixture.work_package("save", &saved["request"]).unwrap();
    let freeze = prepare(&ng007_candidate_intent(&fixture, true));
    std::fs::write(&physical, "changed bytes").unwrap();
    assert_eq!(
        fixture
            .work_package("freeze", &freeze["request"])
            .unwrap_err()
            .code(),
        "materials_content_changed"
    );
    std::fs::write(&physical, original).unwrap();
    std::fs::write(
        &preferences,
        prefs.replace("version = \"v1\"", "version = \"other\""),
    )
    .unwrap();
    assert_eq!(
        fixture
            .work_package("freeze", &freeze["request"])
            .unwrap_err()
            .code(),
        "work_package_assessment_inapplicable"
    );
    std::fs::write(&preferences, prefs).unwrap();
    fixture.work_package("freeze", &freeze["request"]).unwrap();
    let selector = fixture.work_package_selector(true);
    let packet = fixture
        .work_package_wire("review-packet", &selector)
        .unwrap();
    let originals = &packet.as_json()["facts"]["assessment_originals"];
    assert_eq!(originals["assessment"]["text"], original);
    assert_eq!(originals["disposition"]["text"], disposition);
    std::fs::write(&physical, "changed again").unwrap();
    assert_eq!(
        fixture
            .work_package_wire("review-packet", &selector)
            .unwrap_err()
            .code(),
        "materials_content_changed"
    );
    std::fs::write(&physical, original).unwrap();
    fixture.pass_work_package_reviews();
    let approval = fixture.work_package_approval(
        "human-work_package-owner",
        fixture.human_work_package_decision("human-work_package-owner", "direct", Value::Null),
    );
    fixture.work_package("approve", &approval).unwrap();
    let mut successor = ng007_candidate_intent(&fixture, false);
    successor["candidate"]["goal"] = json!("A newly scoped consequence to evaluate");
    let changed = prepare(&successor);
    assert_eq!(
        fixed_support(&changed).unwrap_err().code(),
        "work_package_assessment_inapplicable"
    );
    successor["candidate"]["behavior_contract"]["assessment_support"]["applicability"] = json!({
        "subject_digest":subject(&changed).digest(),"statement":"The earlier counterexample applies because both require the same assumption."});
    let carried = prepare(&successor);
    let mut substituted = successor;
    substituted["candidate"]["behavior_contract"]["assessment_support"]["report"]["source"] =
        json!("another original");
    assert_eq!(
        fixed_support(&prepare(&substituted)).unwrap_err().code(),
        "work_package_assessment_inapplicable"
    );
    fixed_support(&carried).unwrap();
    fixture.work_package("save", &carried["request"]).unwrap();
}

