//! Store-free owner observations: real Planning/Review admission and ordered
//! fold, but no Store hash-chain, fsync, publication or public-route claim.
use super::*;
use crate::planning::coverage::test_data;
use crate::planning::draft::{
    CandidateRevisionAuthorization, DeclaredPlanningReviewOriginV1, PlanCandidateRequestV1,
    PlanCandidateRouteV1, PlanningReplayV1,
};
use keelume_model::artifact::{ArtifactRef, PublishedArtifact};
use keelume_model::event::StoredEvent;
use keelume_model::{
    DeclarationState, PlanRef, PlanRevision, Revision, Sha256Digest, ValidatedText,
    canonicalize_json_value_v1,
};
use serde_json::{Value, json};

#[test]
fn optional_correspondence_preserves_old_preimages_and_is_strict_when_present() {
    let fixture = Fixture::new();
    let wire = fixture.plan_wire(
        &fixture.plan,
        "plan_save_draft",
        Some(&reference(&fixture.plan)),
    );
    let decode =
        |value: &Value| PlanCandidateRequestV1::from_json(&serde_json::to_vec(value).unwrap());
    let old = decode(&wire).unwrap();
    assert!(json!(&old).get("commitment_correspondence").is_none());
    let old_preimage = json!({
        "algorithm":"keelume.plan.candidate-content.v1", "protocol":keelume_model::NG_PROTOCOL,
        "generation_id":wire["generation_id"], "project_id":wire["project_id"],
        "candidate":wire["candidate"], "markdown_body":wire["markdown_body"],
    });
    assert_eq!(
        old.candidate_content_root().unwrap(),
        crate::compile::sha256(&canonicalize_json_value_v1(&old_preimage).unwrap())
    );
    assert_eq!(
        old.request_digest().unwrap(),
        crate::compile::sha256(
            &canonicalize_json_value_v1(
                &json!({"algorithm":"keelume.plan.request.v1", "request":wire})
            )
            .unwrap()
        )
    );
    let mut valid = wire.clone();
    valid["commitment_correspondence"] = json!([{
        "baseline_approved":reference(&fixture.plan), "baseline_candidate_root":digest(850),
        "equivalences":[{"before_sources":[digest(851)], "after_sources":[digest(852)],
            "reason":"Same complete outcome and limits"}],
    }]);
    let changed = decode(&valid).unwrap();
    assert_ne!(
        old.candidate_content_root().unwrap(),
        changed.candidate_content_root().unwrap()
    );
    assert_ne!(
        old.request_digest().unwrap(),
        changed.request_digest().unwrap()
    );
    for variant in 0..9 {
        let mut invalid = valid.clone();
        match variant {
            0 => invalid["commitment_correspondence"] = Value::Null,
            1 => invalid["commitment_correspondence"] = json!([]),
            2 => invalid["commitment_correspondence"][0]["unknown"] = json!(true),
            3 => invalid["commitment_correspondence"][0]["equivalences"] = json!([]),
            4 => {
                invalid["commitment_correspondence"][0]["equivalences"][0]["before_sources"] =
                    json!([])
            }
            5 => {
                invalid["commitment_correspondence"][0]["equivalences"][0]["after_sources"] =
                    json!([])
            }
            6 => invalid["commitment_correspondence"][0]["equivalences"][0]["reason"] = json!(""),
            7 => {
                let duplicate = invalid["commitment_correspondence"][0].clone();
                invalid["commitment_correspondence"]
                    .as_array_mut()
                    .unwrap()
                    .push(duplicate);
            }
            8 => {
                let duplicate = invalid["commitment_correspondence"][0]["equivalences"][0].clone();
                invalid["commitment_correspondence"][0]["equivalences"]
                    .as_array_mut()
                    .unwrap()
                    .push(duplicate);
            }
            _ => unreachable!(),
        }
        assert!(
            decode(&invalid).is_err(),
            "strict correspondence variant {variant}"
        );
    }
}

#[test]
fn freeze_cannot_remove_or_rewrite_saved_correspondence() {
    let (project, genesis) = crate::project_bootstrap::test_observation::genesis("PRJ");
    let mut fixture = Fixture {
        planning: PlanningReplayV1::from_generation(project.clone(), genesis.generation_id.clone())
            .unwrap(),
        review: PlanReviewReplayV1::new(project.id, genesis.generation_id.clone()).unwrap(),
        plan: test_data::with_responsibilities(test_data::corpus(DeclarationState::Draft)),
        tip: genesis,
        observations: Vec::new(),
    };
    let mut save = fixture.plan_wire(&fixture.plan, "plan_save_draft", None);
    // Draft may retain a proposed correspondence before its baseline is valid;
    // this test exercises preservation, not baseline admission or approval.
    save["commitment_correspondence"] = json!([{
        "baseline_approved":reference(&fixture.plan), "baseline_candidate_root":digest(850),
        "equivalences":[{"before_sources":[digest(851)], "after_sources":[digest(852)], "reason":"Original reason"}],
    }]);
    fixture.publish(&save, None);
    let previous = reference(&fixture.plan);
    let mut frozen = fixture.plan.clone();
    frozen.revision = Revision::new(2).unwrap();
    frozen.state = DeclarationState::Frozen;
    let mut freeze = fixture.plan_wire(&frozen, "plan_freeze", Some(&previous));
    let before = fixture.planning.state().root.clone();
    for variant in 0..3 {
        if variant != 0 {
            freeze["commitment_correspondence"] = save["commitment_correspondence"].clone();
            if variant == 1 {
                freeze["commitment_correspondence"][0]["equivalences"][0]["reason"] =
                    json!("Changed reason");
            } else {
                freeze["commitment_correspondence"][0]["baseline_candidate_root"] =
                    json!(digest(853));
            }
        }
        let request =
            PlanCandidateRequestV1::from_json(&serde_json::to_vec(&freeze).unwrap()).unwrap();
        assert_eq!(
            fixture
                .planning
                .prepare_candidate(&request, &workspace(), None)
                .unwrap_err()
                .code,
            crate::planning::draft::PlanningErrorCode::SemanticTransitionChanged
        );
        assert_eq!(fixture.planning.state().root, before);
    }
}

fn digest(number: u64) -> Sha256Digest {
    Sha256Digest::new(format!("sha256:{number:064x}")).unwrap()
}

fn workspace() -> Sha256Digest {
    digest(800)
}

fn reference(plan: &PlanRevision) -> PlanRef {
    PlanRef {
        plan_id: plan.id.clone(),
        revision: plan.revision,
    }
}

fn decode_review(value: &Value, raw: &[Vec<u8>]) -> PlanReviewRequestV1 {
    PlanReviewRequestV1::from_json(&serde_json::to_vec(value).unwrap(), raw).unwrap()
}

#[derive(Clone)]
enum Observation {
    Plan(StoredEvent, PublishedArtifact),
    Review(StoredEvent, Vec<Vec<u8>>),
}

#[derive(Clone)]
struct Fixture {
    planning: PlanningReplayV1,
    review: PlanReviewReplayV1,
    plan: PlanRevision,
    tip: StoredEvent,
    observations: Vec<Observation>,
}

impl Fixture {
    fn new() -> Self {
        Self::from_plan(test_data::with_responsibilities(test_data::corpus(
            DeclarationState::Draft,
        )))
    }

    fn from_plan(plan: PlanRevision) -> Self {
        let (project, genesis) = crate::project_bootstrap::test_observation::genesis("PRJ");
        let planning =
            PlanningReplayV1::from_generation(project.clone(), genesis.generation_id.clone())
                .unwrap();
        let review = PlanReviewReplayV1::new(project.id, genesis.generation_id.clone()).unwrap();
        let mut fixture = Self {
            planning,
            review,
            plan,
            tip: genesis,
            observations: Vec::new(),
        };
        let save = fixture.plan_wire(&fixture.plan, "plan_save_draft", None);
        fixture.publish(&save, None);
        let previous = reference(&fixture.plan);
        let mut frozen = fixture.plan.clone();
        frozen.state = DeclarationState::Frozen;
        frozen.revision = Revision::new(2).unwrap();
        let freeze = fixture.plan_wire(&frozen, "plan_freeze", Some(&previous));
        fixture.publish(&freeze, None);
        fixture
    }

    fn origin(&self) -> DeclaredPlanningReviewOriginV1 {
        self.planning
            .declared_review_origin(&reference(&self.plan), &workspace())
            .unwrap()
    }

    fn plan_wire(&self, plan: &PlanRevision, route: &str, previous: Option<&PlanRef>) -> Value {
        json!({
            "protocol":keelume_model::NG_PROTOCOL, "schema_version":2,
            "generation_id":self.tip.generation_id, "project_id":plan.project_id,
            "operation_epoch":1,
            "operation_id":digest(100 + self.tip.sequence), "route":route,
            "actor_reference":"plan-courier", "author_reference":"plan-author",
            "confirmation":{"actor_reference":"plan-courier","statement":"Publish this candidate"},
            "expected_planning_root":self.planning.state().root,
            "workspace_binding_digest":workspace(), "previous":previous, "candidate":plan,
            "markdown_body":"# Complete Plan\n", "additional_contributions":[],
        })
    }

    fn revision_wire(&self, plan: &PlanRevision) -> Value {
        let origin = self.origin();
        let ready = self.review.readiness(&origin).unwrap();
        let mut wire = self.plan_wire(plan, "plan_revise", Some(&reference(&self.plan)));
        wire["revision_basis"] = json!({
            "expected_review_state_root":self.review.root(),
            "finding_batch_root":ready.finding_batch_root(),
            "participant_basis_root":origin.participant_basis().root(),
        });
        wire
    }

    fn publish(&mut self, wire: &Value, authorization: Option<&CandidateRevisionAuthorization>) {
        let request =
            PlanCandidateRequestV1::from_json(&serde_json::to_vec(wire).unwrap()).unwrap();
        let prepared = self
            .planning
            .prepare_candidate(&request, &workspace(), authorization)
            .unwrap();
        let sequence = self.tip.sequence + 1;
        let artifact = PublishedArtifact {
            reference: ArtifactRef {
                protocol: keelume_model::NG_PROTOCOL.into(),
                generation_id: request.generation_id().clone(),
                path: format!(
                    ".keelume/plans/{}/revisions/{}.md",
                    request.candidate().id.as_str(),
                    request.candidate().revision.get()
                ),
                raw_digest: digest(1000 + sequence),
                content_digest: crate::compile::sha256(
                    &canonicalize_json_value_v1(&json!(request.candidate())).unwrap(),
                ),
                semantic_digest: crate::compile::sha256(prepared.semantic_json().as_bytes()),
            },
            work_package_candidate_publication: None,
            plan_candidate_publication: Some(prepared.publication_binding().unwrap()),
            project_init: None,
            payload: prepared.declaration(),
            semantic_json: prepared.semantic_json().clone(),
            markdown_body: prepared.markdown_body().into(),
        };
        let admitted = prepared.bind_artifact(&artifact).unwrap();
        let event = StoredEvent {
            schema_version: 1,
            protocol: keelume_model::NG_PROTOCOL.into(),
            generation_id: request.generation_id().clone(),
            sequence,
            previous_digest: Some(self.tip.event_digest.clone()),
            operation_id: request.operation_id().clone(),
            draft_digest: digest(2000 + sequence),
            actor: request.actor_reference().clone(),
            action: admitted.event_action(),
            subjects: admitted.event_subjects(),
            artifacts: vec![artifact.reference.clone()],
            payload: admitted.event_payload().clone(),
            event_digest: digest(3000 + sequence),
        };
        admitted.completed_receipt(&event).unwrap();
        self.planning
            .append_candidate_event(&event, &artifact, authorization)
            .unwrap();
        self.plan = request.candidate().clone();
        if self.plan.state == DeclarationState::Frozen {
            self.review.observe_frozen(&self.origin()).unwrap();
        }
        self.tip = event.clone();
        self.observations.push(Observation::Plan(event, artifact));
    }

    fn review_wire(&self, packet: &ReviewPacketV1) -> Value {
        let origin = self.origin();
        let facts = self
            .review
            .packet_facts(&origin, packet.packet_root())
            .unwrap();
        let reviewer = format!("reviewer-{:?}-{:?}", packet.slot.lens, packet.slot.role);
        let mut wire = json!({
            "protocol":keelume_model::NG_PROTOCOL, "schema_version":1,
            "generation_id":self.tip.generation_id, "project_id":self.plan.project_id,
            "operation_id":digest(100 + self.tip.sequence), "route":"plan_review_record",
            "workspace_binding_digest":workspace(), "candidate_ref":reference(&self.plan),
            "candidate_root":origin.candidate_root(),
            "participant_basis_root":origin.participant_basis().root(),
            "review_coverage_root":self.review.coverage(&reference(&self.plan)).unwrap().review_coverage_root(),
            "packet_root":packet.packet_root(), "slot":packet.slot,
            "reviewer_reference":reviewer,
            "expected_planning_root":self.planning.state().root,
            "expected_review_state_root":self.review.root(),
            "predecessor_batch_root":facts.predecessor_batch_root(),
            "verdict":"pass", "summary":"Review completed against this complete packet",
            "passed_obligations":packet.obligations.iter().map(|row| json!({
                "obligation_key":row.key, "obligation_root":row.obligation_root,
            })).collect::<Vec<_>>(),
            "findings":[], "predecessor_dispositions":[], "supporting_originals":[],
            "courier_reference":"first-courier",
        });
        if let Some(previous) = facts.current_result() {
            wire["route"] = json!("plan_review_correct");
            wire["previous_result_root"] = json!(previous.result().result_root());
            wire["correction_reason"] = json!("Reconsider the previous result against these facts");
            wire["reviewer_reference"] = json!(previous.request().reviewer_reference());
        }
        wire
    }

    fn prepared_event(&self, prepared: &PreparedPlanReviewV1) -> StoredEvent {
        let sequence = self.tip.sequence + 1;
        StoredEvent {
            schema_version: 1,
            protocol: keelume_model::NG_PROTOCOL.into(),
            generation_id: prepared.generation_id().clone(),
            sequence,
            previous_digest: Some(self.tip.event_digest.clone()),
            operation_id: prepared.operation_id().clone(),
            draft_digest: digest(2000 + sequence),
            actor: prepared.courier_reference().clone(),
            action: prepared.event_action(),
            subjects: prepared.event_subjects(),
            artifacts: Vec::new(),
            payload: prepared.event_payload().clone(),
            event_digest: digest(3000 + sequence),
        }
    }

    fn record(&mut self, wire: &Value, raw: &[Vec<u8>]) -> PlanReviewReceiptV1 {
        let request = decode_review(wire, raw);
        let origin = self.origin();
        let prepared = self.review.prepare_review(&origin, &request).unwrap();
        let event = self.prepared_event(&prepared);
        let receipt = prepared.completed_receipt(&event).unwrap();
        assert_eq!(
            self.review.append_event(&origin, &event, raw).unwrap(),
            receipt
        );
        self.tip = event.clone();
        self.observations
            .push(Observation::Review(event, raw.to_vec()));
        receipt
    }

    fn all_packets(&self) -> Vec<ReviewPacketV1> {
        self.review
            .coverage(&reference(&self.plan))
            .unwrap()
            .packets()
            .to_vec()
    }

    fn record_all_with_finding(
        &mut self,
        packet_index: usize,
        obligation_index: usize,
    ) -> ReviewPacketV1 {
        let packets = self.all_packets();
        for (index, packet) in packets.iter().enumerate() {
            let mut wire = self.review_wire(packet);
            if index == packet_index {
                let row = &packet.obligations[obligation_index];
                wire["passed_obligations"]
                    .as_array_mut()
                    .unwrap()
                    .remove(obligation_index);
                wire["verdict"] = json!("changes_requested");
                wire["findings"] = json!([{
                    "obligation_key":row.key, "obligation_root":row.obligation_root,
                    "severity":"minor", "summary":"The original question remains unresolved",
                }]);
            }
            self.record(&wire, &[]);
        }
        packets[packet_index].clone()
    }

    fn reopen(&self) -> (PlanningReplayV1, PlanReviewReplayV1) {
        let (project, genesis) = crate::project_bootstrap::test_observation::genesis("PRJ");
        let mut planning =
            PlanningReplayV1::from_generation(project.clone(), genesis.generation_id.clone())
                .unwrap();
        let mut review = PlanReviewReplayV1::new(project.id, genesis.generation_id).unwrap();
        for observation in &self.observations {
            match observation {
                Observation::Plan(event, artifact) => {
                    let payload: Value = serde_json::from_slice(event.payload.as_bytes()).unwrap();
                    let request = PlanCandidateRequestV1::from_json(
                        &serde_json::to_vec(&payload["request"]).unwrap(),
                    )
                    .unwrap();
                    let authorization = if request.route() == PlanCandidateRouteV1::ReviseFrozen {
                        let origin = planning
                            .declared_review_origin(request.previous().unwrap(), &workspace())
                            .unwrap();
                        Some(review.authorize_revision(&origin, &request).unwrap())
                    } else {
                        None
                    };
                    planning
                        .append_candidate_event(event, artifact, authorization.as_ref())
                        .unwrap();
                    if request.candidate().state == DeclarationState::Frozen {
                        let origin = planning
                            .declared_review_origin(&request.candidate_ref(), &workspace())
                            .unwrap();
                        review.observe_frozen(&origin).unwrap();
                    }
                }
                Observation::Review(event, raw) => {
                    let request = PlanReviewRequestV1::from_stored_event(event, raw).unwrap();
                    let origin = planning
                        .declared_review_origin(request.candidate_ref(), &workspace())
                        .unwrap();
                    review.append_event(&origin, event, raw).unwrap();
                }
            }
        }
        (planning, review)
    }
}

fn disposition(binding: &PlanFindingBindingV1, decision: &str) -> Value {
    let mut value = json!(binding);
    value["decision"] = json!(decision);
    value
}

fn resolved_wire(fixture: &Fixture, packet: &ReviewPacketV1, raw: &[Vec<u8>]) -> Value {
    let mut wire = fixture.review_wire(packet);
    let facts = fixture
        .review
        .packet_facts(&fixture.origin(), packet.packet_root())
        .unwrap();
    assert_eq!(facts.predecessor_findings().len(), 1);
    let binding = facts.predecessor_findings()[0].binding();
    let mut resolved = disposition(&binding, "resolved");
    resolved["resolution_reason"] =
        json!("The attached complete originals support this resolution");
    resolved["supporting_uses"] = json!(
        raw.iter()
            .enumerate()
            .map(|(index, _)| {
                let mut use_ = json!(binding);
                use_["original_index"] = json!(index);
                use_["candidate_ref"] = wire["candidate_ref"].clone();
                use_["candidate_root"] = wire["candidate_root"].clone();
                use_["applicability_reason"] =
                    json!("This original directly addresses the bound question");
                use_
            })
            .collect::<Vec<_>>()
    );
    wire["predecessor_dispositions"] = json!([resolved]);
    wire["supporting_originals"] = json!(
        raw.iter()
            .enumerate()
            .map(|(index, bytes)| {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                let hex = bytes
                    .iter()
                    .flat_map(|byte| {
                        [
                            char::from(HEX[usize::from(byte >> 4)]),
                            char::from(HEX[usize::from(byte & 15)]),
                        ]
                    })
                    .collect::<String>();
                json!({
                    "source":{"kind":"submitted_original", "label":format!("original-{index}"),
                        "declared_location":null, "declared_version":null},
                    "encoding":"hex", "byte_length":bytes.len(),
                    "content_digest":crate::compile::sha256(bytes), "content_hex":hex,
                })
            })
            .collect::<Vec<_>>()
    );
    wire
}

#[test]
fn declared_review_exact_retains_first_courier_and_conflicts_on_all_other_semantics() {
    let mut fixture = Fixture::new();
    let packet = fixture.all_packets()[0].clone();
    let wire = fixture.review_wire(&packet);
    let receipt = fixture.record(&wire, &[]);
    let original_history = json!(fixture.review.history());
    let mut retry = wire.clone();
    retry["courier_reference"] = json!("different-courier");
    assert_eq!(
        fixture
            .review
            .lookup_operation(&decode_review(&retry, &[]))
            .unwrap(),
        Some(receipt.clone())
    );
    assert_eq!(json!(fixture.review.history()), original_history);
    assert_eq!(
        fixture.review.history()[0]
            .request()
            .courier_reference()
            .as_str(),
        "first-courier"
    );
    for field in [
        "reviewer_reference",
        "workspace_binding_digest",
        "candidate_root",
        "participant_basis_root",
        "review_coverage_root",
        "packet_root",
        "expected_planning_root",
        "expected_review_state_root",
        "predecessor_batch_root",
        "summary",
    ] {
        let mut conflict = wire.clone();
        conflict[field] = if matches!(field, "reviewer_reference" | "summary") {
            json!("different")
        } else {
            json!(digest(999))
        };
        assert_eq!(
            fixture
                .review
                .lookup_operation(&decode_review(&conflict, &[]))
                .unwrap_err()
                .code,
            ReviewErrorCodeV1::OperationConflict,
            "{field}"
        );
    }
    let mut wrong_route = wire.clone();
    wrong_route["route"] = json!("plan_review_correct");
    wrong_route["previous_result_root"] = json!(receipt.result_root());
    wrong_route["correction_reason"] = json!("Changed route is not an Exact retry");
    assert_eq!(
        fixture
            .review
            .lookup_operation(&decode_review(&wrong_route, &[]))
            .unwrap_err()
            .code,
        ReviewErrorCodeV1::OperationConflict
    );
    let mut missing = fixture.review_wire(&packet);
    missing["route"] = json!("plan_review_record");
    missing
        .as_object_mut()
        .unwrap()
        .remove("previous_result_root");
    missing.as_object_mut().unwrap().remove("correction_reason");
    assert_eq!(
        fixture
            .review
            .prepare_review(&fixture.origin(), &decode_review(&missing, &[]))
            .unwrap_err()
            .code,
        ReviewErrorCodeV1::ResultChainBroken
    );
    let (planning, reopened) = fixture.reopen();
    assert_eq!(planning.state().root, fixture.planning.state().root);
    assert_eq!(reopened.root(), fixture.review.root());
    assert_eq!(
        reopened
            .lookup_operation(&decode_review(&retry, &[]))
            .unwrap(),
        Some(receipt)
    );
}

#[test]
fn declared_review_complete_dispositions_and_any_open_severity_control_readiness() {
    let mut fixture = Fixture::new();
    let packet = fixture.record_all_with_finding(0, 0);
    let origin = fixture.origin();
    let ready = fixture.review.readiness(&origin).unwrap();
    assert!(ready.missing_packets().is_empty());
    assert_eq!(ready.open_findings().len(), 1);
    assert_eq!(
        ready.open_findings()[0].finding.severity,
        keelume_model::FindingSeverity::Minor
    );
    assert!(!ready.is_ready());
    let original_finding = ready.open_findings()[0].clone();
    let mut wire = fixture.review_wire(&packet);
    let before = fixture.review.root().clone();
    assert_eq!(
        fixture
            .review
            .prepare_review(&origin, &decode_review(&wire, &[]))
            .unwrap_err()
            .code,
        ReviewErrorCodeV1::FindingTargetMismatch
    );
    wire["predecessor_dispositions"] = json!([disposition(&original_finding.binding(), "open")]);
    for variant in 0..7 {
        let mut bad = wire.clone();
        match variant {
            0 => bad["predecessor_dispositions"][0]["finding_root"] = json!(digest(998)),
            1 => {
                let duplicate = bad["predecessor_dispositions"][0].clone();
                bad["predecessor_dispositions"]
                    .as_array_mut()
                    .unwrap()
                    .push(duplicate);
            }
            2 => {
                bad["predecessor_dispositions"][0]["obligation_key"] =
                    json!({"kind":"review_requirement","requirement_id":"NOT-IN-CANDIDATE"})
            }
            3 => bad["predecessor_batch_root"] = json!(digest(997)),
            4 => bad["previous_result_root"] = json!(digest(996)),
            5 | 6 => {
                let field = if variant == 5 {
                    "source_slot"
                } else {
                    "disposition_slot"
                };
                bad["predecessor_dispositions"][0][field]["role"] = json!(
                    if wire["predecessor_dispositions"][0][field]["role"] == "primary" {
                        "secondary"
                    } else {
                        "primary"
                    }
                );
            }
            _ => unreachable!(),
        }
        assert_ne!(bad, wire);
        assert!(
            fixture
                .review
                .prepare_review(&origin, &decode_review(&bad, &[]))
                .is_err()
        );
        assert_eq!(fixture.review.root(), &before);
    }
    // Even an explicit PASS does not close a retained minor finding.
    let open_receipt = fixture.record(&wire, &[]);
    let ready = fixture.review.readiness(&fixture.origin()).unwrap();
    assert!(!ready.is_ready());
    assert_eq!(ready.open_findings(), &[original_finding.clone()]);
    let mut not_applicable = fixture.review_wire(&packet);
    let mut closed = disposition(&original_finding.binding(), "not_applicable");
    closed["applicability_reason"] =
        json!("The original question does not apply to the stated boundary");
    not_applicable["predecessor_dispositions"] = json!([closed]);
    let mut wrong_reviewer = not_applicable.clone();
    wrong_reviewer["reviewer_reference"] = json!("replacement-reviewer");
    assert_eq!(
        fixture
            .review
            .prepare_review(&fixture.origin(), &decode_review(&wrong_reviewer, &[]))
            .unwrap_err()
            .code,
        ReviewErrorCodeV1::ResultChainBroken
    );
    let mut stale = not_applicable.clone();
    stale["previous_result_root"] = wire["previous_result_root"].clone();
    assert_ne!(
        stale["previous_result_root"],
        json!(open_receipt.result_root())
    );
    assert_eq!(
        fixture
            .review
            .prepare_review(&fixture.origin(), &decode_review(&stale, &[]))
            .unwrap_err()
            .code,
        ReviewErrorCodeV1::StaleResult
    );
    fixture.record(&not_applicable, &[]);
    assert!(
        fixture
            .review
            .readiness(&fixture.origin())
            .unwrap()
            .is_ready()
    );
    let (_, reopened) = fixture.reopen();
    assert_eq!(reopened.root(), fixture.review.root());
    assert!(reopened.readiness(&fixture.origin()).unwrap().is_ready());
}

#[test]
fn declared_review_strict_wire_and_exact_production_exclusion() {
    let mut fixture = Fixture::new();
    let packets = fixture.all_packets();
    assert!(packets.len() > 1);
    let wire = fixture.review_wire(&packets[0]);
    for field in wire.as_object().unwrap().keys() {
        let mut missing = wire.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert_eq!(
            PlanReviewRequestV1::from_json(&serde_json::to_vec(&missing).unwrap(), &[])
                .unwrap_err()
                .code,
            ReviewErrorCodeV1::InvalidRequest,
            "{field}"
        );
    }
    for field in [
        "author_reference",
        "actor",
        "native_source",
        "confirmation",
        "authorization",
    ] {
        let mut retired = wire.clone();
        retired[field] = json!(null);
        assert!(
            PlanReviewRequestV1::from_json(&serde_json::to_vec(&retired).unwrap(), &[]).is_err()
        );
    }
    let encoded = serde_json::to_string(&wire).unwrap();
    let duplicate = encoded.replacen(
        "\"slot\":{\"lens\":",
        "\"slot\":{\"\\u006cens\":\"coverage\",\"lens\":",
        1,
    );
    assert_ne!(duplicate, encoded);
    assert_eq!(
        PlanReviewRequestV1::from_json(duplicate.as_bytes(), &[])
            .unwrap_err()
            .code,
        ReviewErrorCodeV1::InvalidRequest
    );
    let mut producer = wire.clone();
    producer["reviewer_reference"] = json!("plan-author");
    assert_eq!(
        fixture
            .review
            .prepare_review(&fixture.origin(), &decode_review(&producer, &[]))
            .unwrap_err()
            .code,
        ReviewErrorCodeV1::ReviewerIsParticipant
    );
    // Transport does not automatically become a production participant.
    let mut transport_reviewer = wire.clone();
    transport_reviewer["reviewer_reference"] = json!("plan-courier");
    fixture
        .review
        .prepare_review(&fixture.origin(), &decode_review(&transport_reviewer, &[]))
        .unwrap();
    fixture.record(&wire, &[]);
    let mut reused = fixture.review_wire(&packets[1]);
    reused["reviewer_reference"] = wire["reviewer_reference"].clone();
    assert_eq!(
        fixture
            .review
            .prepare_review(&fixture.origin(), &decode_review(&reused, &[]))
            .unwrap_err()
            .code,
        ReviewErrorCodeV1::ReviewerIdentityReuse
    );
}

#[test]
fn declared_review_resolved_originals_preserve_raw_bytes_and_reject_incomplete_or_corrupt_bindings()
{
    let mut fixture = Fixture::new();
    let packet = fixture.record_all_with_finding(0, 0);
    let raw = vec![
        b"\0\xff\r\nno-final-newline".to_vec(),
        Vec::new(),
        vec![0xa5; 16_385],
    ];
    let wire = resolved_wire(&fixture, &packet, &raw);
    let request = decode_review(&wire, &raw);
    for (original, bytes) in request.supporting_originals().iter().zip(&raw) {
        assert_eq!(original.bytes(), bytes);
        assert_eq!(original.byte_length(), bytes.len() as u64);
        assert_eq!(original.content_digest(), &crate::compile::sha256(bytes));
    }
    for variant in 0..19 {
        let mut bad = wire.clone();
        match variant {
            0 => bad["supporting_originals"][0]["content_hex"] = json!("00FF"),
            1 => bad["supporting_originals"][0]["byte_length"] = json!(u64::MAX),
            2 => bad["supporting_originals"][0]["content_digest"] = json!(digest(992)),
            3 => bad["supporting_originals"][0]["content_hex"]
                .as_str()
                .map(str::to_owned)
                .map(|mut hex| {
                    hex.push('0');
                    bad["supporting_originals"][0]["content_hex"] = json!(hex);
                })
                .unwrap(),
            4 => bad["supporting_originals"][0]["encoding"] = json!("utf8"),
            5 => bad["supporting_originals"][0]["source"]["kind"] = json!("fixed_git"),
            6 => {
                bad["supporting_originals"][0]["source"]
                    .as_object_mut()
                    .unwrap()
                    .remove("declared_location");
            }
            7 => {
                bad["predecessor_dispositions"][0]["supporting_uses"][0]["original_index"] =
                    json!(99)
            }
            8 => {
                bad["predecessor_dispositions"][0]["supporting_uses"][0]["candidate_root"] =
                    json!(digest(991))
            }
            9 => {
                bad["predecessor_dispositions"][0]["supporting_uses"][0]["finding_root"] =
                    json!(digest(990))
            }
            10 => {
                bad["predecessor_dispositions"][0]["supporting_uses"][0]["applicability_reason"] =
                    json!("")
            }
            11 => bad["predecessor_dispositions"][0]["resolution_reason"] = json!(""),
            12 => bad["predecessor_dispositions"][0]["supporting_uses"] = json!([]),
            13 => {
                let duplicate = bad["predecessor_dispositions"][0]["supporting_uses"][0].clone();
                bad["predecessor_dispositions"][0]["supporting_uses"]
                    .as_array_mut()
                    .unwrap()
                    .push(duplicate);
            }
            14 => {
                bad["predecessor_dispositions"][0]["supporting_uses"]
                    .as_array_mut()
                    .unwrap()
                    .pop();
            }
            15 => {
                bad["predecessor_dispositions"][0]["supporting_uses"][0]["candidate_ref"]["revision"] =
                    json!(wire["candidate_ref"]["revision"].as_u64().unwrap() + 1);
            }
            16 => {
                bad["predecessor_dispositions"][0]["supporting_uses"][0]["obligation_key"] =
                    json!({"kind":"review_requirement","requirement_id":"NOT-IN-CANDIDATE"});
            }
            17 | 18 => {
                let field = if variant == 17 {
                    "source_slot"
                } else {
                    "disposition_slot"
                };
                bad["predecessor_dispositions"][0]["supporting_uses"][0][field]["role"] = json!(
                    if wire["predecessor_dispositions"][0]["supporting_uses"][0][field]["role"]
                        == "primary"
                    {
                        "secondary"
                    } else {
                        "primary"
                    }
                );
            }
            _ => unreachable!(),
        }
        assert!(
            PlanReviewRequestV1::from_json(&serde_json::to_vec(&bad).unwrap(), &raw).is_err(),
            "variant {variant}"
        );
    }
    let mut changed_raw = raw.clone();
    changed_raw[0][0] = 1;
    assert!(
        PlanReviewRequestV1::from_json(&serde_json::to_vec(&wire).unwrap(), &changed_raw).is_err()
    );
    assert!(
        PlanReviewRequestV1::from_json(&serde_json::to_vec(&wire).unwrap(), &raw[..2]).is_err()
    );

    let origin = fixture.origin();
    let prepared = fixture.review.prepare_review(&origin, &request).unwrap();
    let event = fixture.prepared_event(&prepared);
    let before = fixture.review.root().clone();
    for field in [
        "result_root",
        "resulting_review_state_root",
        "previous_review_state_root",
    ] {
        let mut corrupted = event.clone();
        let mut payload: Value = serde_json::from_slice(corrupted.payload.as_bytes()).unwrap();
        payload[field] = json!(digest(989));
        corrupted.payload = keelume_model::canonical::CanonicalPayload::new(
            canonicalize_json_value_v1(&payload).unwrap(),
        )
        .unwrap();
        let mut attempted = fixture.review.clone();
        assert!(
            attempted.append_event(&origin, &corrupted, &raw).is_err(),
            "{field}"
        );
        assert_eq!(attempted.root(), &before);
        assert_eq!(json!(attempted.history()), json!(fixture.review.history()));
    }
    // A syntactically valid outer event cannot rescue inconsistent originals.
    let mut corrupted = event;
    let mut payload: Value = serde_json::from_slice(corrupted.payload.as_bytes()).unwrap();
    payload["request_semantics"]["supporting_originals"][0]["content_digest"] = json!(digest(988));
    corrupted.payload = keelume_model::canonical::CanonicalPayload::new(
        canonicalize_json_value_v1(&payload).unwrap(),
    )
    .unwrap();
    assert!(
        fixture
            .review
            .append_event(&origin, &corrupted, &raw)
            .is_err()
    );
    assert_eq!(fixture.review.root(), &before);

    let receipt = fixture.record(&wire, &raw);
    assert!(
        fixture
            .review
            .readiness(&fixture.origin())
            .unwrap()
            .is_ready()
    );
    let (_, reopened) = fixture.reopen();
    let stored = reopened.history().last().unwrap();
    for (original, bytes) in stored.request().supporting_originals().iter().zip(&raw) {
        assert_eq!(original.bytes(), bytes);
    }
    assert_eq!(reopened.root(), fixture.review.root());
    let mut retry = wire.clone();
    retry["courier_reference"] = json!("second-courier");
    assert_eq!(
        reopened
            .lookup_operation(&decode_review(&retry, &raw))
            .unwrap(),
        Some(receipt)
    );
    for field in ["correction_reason", "summary"] {
        let mut conflict = wire.clone();
        conflict[field] = json!("different reasoning");
        assert_eq!(
            reopened
                .lookup_operation(&decode_review(&conflict, &raw))
                .unwrap_err()
                .code,
            ReviewErrorCodeV1::OperationConflict
        );
    }
    let mut changed = wire.clone();
    changed["supporting_originals"][0]["source"]["declared_location"] =
        json!("different provenance");
    assert_eq!(
        reopened
            .lookup_operation(&decode_review(&changed, &raw))
            .unwrap_err()
            .code,
        ReviewErrorCodeV1::OperationConflict
    );
}

#[test]
fn declared_review_original_larger_than_checkpoint_threshold_is_complete_in_owner_event_and_reopen()
{
    let mut fixture = Fixture::new();
    let packet = fixture.record_all_with_finding(0, 0);
    let raw = vec![vec![0xfe; 4_194_305]];
    let wire = resolved_wire(&fixture, &packet, &raw);
    let receipt = fixture.record(&wire, &raw);
    let Observation::Review(event, _) = fixture.observations.last().unwrap() else {
        unreachable!()
    };
    assert!(event.payload.as_bytes().len() > 4_194_304);
    let saved: Value = serde_json::from_slice(event.payload.as_bytes()).unwrap();
    assert_eq!(
        saved["request_semantics"]["supporting_originals"][0]["byte_length"],
        json!(4_194_305)
    );
    assert_eq!(
        saved["request_semantics"]["supporting_originals"][0]["content_hex"]
            .as_str()
            .unwrap()
            .len(),
        8_388_610
    );
    let (_, reopened) = fixture.reopen();
    assert_eq!(
        reopened
            .history()
            .last()
            .unwrap()
            .request()
            .supporting_originals()[0]
            .bytes(),
        raw[0]
    );
    assert_eq!(
        reopened
            .lookup_operation(&decode_review(&wire, &raw))
            .unwrap(),
        Some(receipt)
    );
}

fn finding_position(
    fixture: &Fixture,
    key: &crate::CoverageObligationKeyV1,
    slot: Option<ReviewSlotKeyV1>,
) -> (usize, usize) {
    fixture
        .all_packets()
        .iter()
        .enumerate()
        .find_map(|(packet_index, packet)| {
            if slot.is_some_and(|slot| packet.slot != slot) {
                return None;
            }
            packet
                .obligations
                .iter()
                .position(|row| &row.key == key)
                .map(|obligation_index| (packet_index, obligation_index))
        })
        .expect("the actual compiled candidate contains the requested assignment")
}

fn revised_plan(fixture: &Fixture) -> PlanRevision {
    let mut plan = fixture.plan.clone();
    plan.revision = Revision::new(plan.revision.get() + 1).unwrap();
    plan
}

fn publish_revision(fixture: &mut Fixture, wire: &Value) {
    let request = PlanCandidateRequestV1::from_json(&serde_json::to_vec(wire).unwrap()).unwrap();
    let authorization = fixture
        .review
        .authorize_revision(&fixture.origin(), &request)
        .unwrap();
    fixture.publish(wire, Some(&authorization));
}

fn close_predecessors_not_applicable(fixture: &Fixture, packet: &ReviewPacketV1) -> Value {
    let mut wire = fixture.review_wire(packet);
    let facts = fixture
        .review
        .packet_facts(&fixture.origin(), packet.packet_root())
        .unwrap();
    wire["predecessor_dispositions"] = json!(
        facts
            .predecessor_findings()
            .iter()
            .map(|finding| {
                let mut item = disposition(&finding.binding(), "not_applicable");
                item["applicability_reason"] =
                    json!("The explicitly revised boundary removes this original issue");
                item
            })
            .collect::<Vec<_>>()
    );
    wire
}

#[test]
fn declared_review_revision_uses_real_prefix_and_preserves_only_still_independent_carry() {
    let mut fixture = Fixture::new();
    let mut replacement = revised_plan(&fixture);
    replacement.goal = ValidatedText::new("Ship the corrected CLI").unwrap();
    let incomplete = fixture.revision_wire(&replacement);
    let incomplete =
        PlanCandidateRequestV1::from_json(&serde_json::to_vec(&incomplete).unwrap()).unwrap();
    assert_eq!(
        fixture
            .review
            .authorize_revision(&fixture.origin(), &incomplete)
            .unwrap_err()
            .code,
        ReviewErrorCodeV1::InvalidPreviousEvaluation
    );
    let (packet_index, obligation_index) = finding_position(
        &fixture,
        &crate::CoverageObligationKeyV1::ReviewGoalContract,
        None,
    );
    let source_packet = fixture.record_all_with_finding(packet_index, obligation_index);
    let prefix = fixture.clone();
    let old_origin = fixture.origin();
    let old_participation = old_origin.participant_basis().root().clone();
    let wire = fixture.revision_wire(&replacement);
    let request = PlanCandidateRequestV1::from_json(&serde_json::to_vec(&wire).unwrap()).unwrap();
    let authorization = fixture
        .review
        .authorize_revision(&old_origin, &request)
        .unwrap();
    fixture.publish(&wire, Some(&authorization));
    let new_origin = fixture.origin();
    assert_ne!(new_origin.participant_basis().root(), &old_participation);
    let matrix = fixture.review.coverage(&reference(&fixture.plan)).unwrap();
    assert!(
        !matrix.carried().is_empty(),
        "bookkeeping root changes do not invalidate independent unaffected PASS"
    );
    assert!(
        !matrix.packets().is_empty(),
        "changed semantics still require fresh review"
    );
    for carry in matrix.carried() {
        let source = prefix
            .review
            .history()
            .iter()
            .find(|result| result.result().result_root() == &carry.source_result_root)
            .expect("carry retains an actual earlier saved result");
        assert_eq!(source.receipt().event(), &carry.source_event);
        assert_eq!(
            source.request().candidate_ref(),
            &carry.source_candidate_ref
        );
        assert_eq!(
            source.request().candidate_root(),
            &carry.source_candidate_root
        );
    }
    // A real addition of a previously independent reviewer to production is
    // materially different from the unavoidable per-operation bookkeeping.
    let invalidated = matrix.carried()[0].clone();
    let mut participation_branch = prefix.clone();
    let mut with_contributor = wire.clone();
    with_contributor["additional_contributions"] = json!([{
        "declared_reference":invalidated.reviewer_reference, "role":"contributor",
        "source_operation_epoch":request.operation_epoch(),
        "source_operation_id":request.operation_id(),
        "target":{"kind":"candidate_content","content_root":request.candidate_content_root().unwrap()},
    }]);
    publish_revision(&mut participation_branch, &with_contributor);
    let changed_matrix = participation_branch
        .review
        .coverage(&reference(&participation_branch.plan))
        .unwrap();
    assert!(
        !changed_matrix
            .carried()
            .iter()
            .any(|carry| carry.reviewer_reference == invalidated.reviewer_reference)
    );
    assert!(changed_matrix.packets().iter().any(|packet| {
        packet.slot == invalidated.slot
            && packet
                .obligations
                .iter()
                .any(|row| row.key == invalidated.obligation_key)
    }));
    assert!(changed_matrix.carried().len() < matrix.carried().len());

    // A later correction can close the old question, but cannot be used as
    // the pre-event authorization for an earlier, differently bound revision.
    let mut future = prefix.clone();
    let closed = close_predecessors_not_applicable(&future, &source_packet);
    future.record(&closed, &[]);
    assert!(
        future
            .review
            .readiness(&future.origin())
            .unwrap()
            .is_ready()
    );
    assert_eq!(
        future
            .review
            .authorize_revision(&future.origin(), &request)
            .unwrap_err()
            .code,
        ReviewErrorCodeV1::InvalidPreviousEvaluation
    );
    for packet in fixture.all_packets() {
        let wire = close_predecessors_not_applicable(&fixture, &packet);
        fixture.record(&wire, &[]);
    }
    assert!(
        fixture
            .review
            .readiness(&fixture.origin())
            .unwrap()
            .is_ready()
    );
    let historical = fixture
        .planning
        .declared_historical_origin(&old_origin.record().reference, &workspace())
        .unwrap();
    assert!(!fixture.review.readiness(&historical).unwrap().is_ready());
    let original = prefix.review.history()[0].request();
    assert_eq!(
        fixture.review.lookup_operation(original).unwrap(),
        Some(prefix.review.history()[0].receipt().clone())
    );
    let (reopened_planning, reopened_review) = fixture.reopen();
    assert_eq!(
        reopened_planning.state().root,
        fixture.planning.state().root
    );
    assert_eq!(reopened_review.root(), fixture.review.root());
    assert!(
        reopened_review
            .readiness(&fixture.origin())
            .unwrap()
            .is_ready()
    );
}

#[test]
fn declared_review_deleted_obligation_is_not_a_pass_requirement_but_its_question_remains_mandatory()
{
    let mut fixture = Fixture::new();
    let removed = crate::CoverageObligationKeyV1::ReviewRequirement {
        requirement_id: keelume_model::RequirementId::new("R-D").unwrap(),
    };
    let (packet_index, obligation_index) = finding_position(&fixture, &removed, None);
    fixture.record_all_with_finding(packet_index, obligation_index);
    let original = fixture
        .review
        .readiness(&fixture.origin())
        .unwrap()
        .open_findings()[0]
        .clone();
    let mut replacement = revised_plan(&fixture);
    replacement
        .requirements
        .retain(|item| item.id.as_str() != "R-D");
    replacement = test_data::with_responsibilities(replacement);
    let wire = fixture.revision_wire(&replacement);
    publish_revision(&mut fixture, &wire);
    let matrix = fixture.review.coverage(&reference(&fixture.plan)).unwrap();
    assert!(!matrix.obligations().iter().any(|row| row.key == removed));
    assert!(
        !matrix
            .packets()
            .iter()
            .flat_map(|packet| &packet.obligations)
            .any(|row| row.key == removed)
    );
    assert_eq!(matrix.predecessor_findings(), &[original.clone()]);
    assert!(
        matrix
            .continuations()
            .iter()
            .any(|item| item.binding == original.binding() && !item.reason.is_empty())
    );
    let packet = matrix
        .packets()
        .iter()
        .find(|packet| packet.slot == original.disposition_slot)
        .unwrap()
        .clone();
    let facts = fixture
        .review
        .packet_facts(&fixture.origin(), packet.packet_root())
        .unwrap();
    assert_eq!(facts.predecessor_findings(), &[original.clone()]);
    let mut omission = fixture.review_wire(&packet);
    assert_eq!(
        fixture
            .review
            .prepare_review(&fixture.origin(), &decode_review(&omission, &[]))
            .unwrap_err()
            .code,
        ReviewErrorCodeV1::FindingTargetMismatch
    );
    omission["predecessor_dispositions"] = json!([disposition(&original.binding(), "open")]);
    fixture.record(&omission, &[]);
    for other in fixture
        .all_packets()
        .into_iter()
        .filter(|other| other.packet_root() != packet.packet_root())
    {
        let wire = close_predecessors_not_applicable(&fixture, &other);
        fixture.record(&wire, &[]);
    }
    let ready = fixture.review.readiness(&fixture.origin()).unwrap();
    assert!(ready.missing_packets().is_empty());
    assert_eq!(ready.open_findings(), &[original]);
    assert!(!ready.is_ready());
    let closed = close_predecessors_not_applicable(&fixture, &packet);
    fixture.record(&closed, &[]);
    assert!(
        fixture
            .review
            .readiness(&fixture.origin())
            .unwrap()
            .is_ready()
    );
    let (_, reopened) = fixture.reopen();
    assert_eq!(reopened.root(), fixture.review.root());
}

#[test]
fn declared_review_removed_normal_slot_assignment_has_explicit_successor_and_preserves_identity() {
    let mut plan = test_data::corpus(DeclarationState::Draft);
    plan.requirements[0].kind = keelume_model::RequirementKind::Governance;
    let mut fixture = Fixture::from_plan(test_data::with_responsibilities(plan));
    let key = crate::CoverageObligationKeyV1::ReviewRequirement {
        requirement_id: keelume_model::RequirementId::new("R-A").unwrap(),
    };
    let old_slot = ReviewSlotKeyV1 {
        lens: ReviewLensV1::Adversarial,
        role: ReviewSlotRoleV1::Secondary,
    };
    let (packet_index, obligation_index) = finding_position(&fixture, &key, Some(old_slot));
    fixture.record_all_with_finding(packet_index, obligation_index);
    let original = fixture
        .review
        .readiness(&fixture.origin())
        .unwrap()
        .open_findings()[0]
        .clone();
    let old_matrix = fixture.review.coverage(&reference(&fixture.plan)).unwrap();
    assert!(
        old_matrix
            .obligations()
            .iter()
            .find(|row| row.key == key)
            .unwrap()
            .required_slots
            .contains(&old_slot)
    );
    let mut replacement = revised_plan(&fixture);
    replacement.requirements[0].kind = keelume_model::RequirementKind::Behavior;
    replacement = test_data::with_responsibilities(replacement);
    let wire = fixture.revision_wire(&replacement);
    publish_revision(&mut fixture, &wire);
    let matrix = fixture.review.coverage(&reference(&fixture.plan)).unwrap();
    assert!(
        !matrix
            .obligations()
            .iter()
            .find(|row| row.key == key)
            .unwrap()
            .required_slots
            .contains(&old_slot)
    );
    let continuation = matrix
        .continuations()
        .iter()
        .find(|item| item.binding.finding_root() == original.binding().finding_root())
        .unwrap();
    assert_eq!(continuation.binding.source_slot(), old_slot);
    assert_eq!(continuation.binding.disposition_slot(), old_slot);
    assert!(!continuation.reason.is_empty());
    let packet = matrix
        .packets()
        .iter()
        .find(|packet| packet.slot == old_slot)
        .unwrap()
        .clone();
    assert!(
        !packet.obligations.iter().any(|row| row.key == key),
        "removed normal assignment must not return as an obsolete PASS requirement"
    );
    assert_eq!(
        fixture
            .review
            .packet_facts(&fixture.origin(), packet.packet_root())
            .unwrap()
            .predecessor_findings(),
        &[original]
    );
    let omission = fixture.review_wire(&packet);
    assert_eq!(
        fixture
            .review
            .prepare_review(&fixture.origin(), &decode_review(&omission, &[]))
            .unwrap_err()
            .code,
        ReviewErrorCodeV1::FindingTargetMismatch
    );
    let closed = close_predecessors_not_applicable(&fixture, &packet);
    fixture.record(&closed, &[]);
    for other in fixture
        .all_packets()
        .into_iter()
        .filter(|other| other.packet_root() != packet.packet_root())
    {
        let wire = close_predecessors_not_applicable(&fixture, &other);
        fixture.record(&wire, &[]);
    }
    assert!(
        fixture
            .review
            .readiness(&fixture.origin())
            .unwrap()
            .is_ready()
    );
    let (_, reopened) = fixture.reopen();
    assert_eq!(reopened.root(), fixture.review.root());
}
