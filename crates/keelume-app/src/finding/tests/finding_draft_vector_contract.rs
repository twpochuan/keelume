use keelume_model::canonical::CanonicalPayload;
use keelume_model::{DeclaredRef, FindingId, GenerationId, ObjectRef, Sha256Digest, ValidatedText};
use keelume_store::ledger::EventDraft;

#[test]
fn finding_draft_vector_contract() {
    // Retained payload bytes are opaque input to the new common event digest.
    // This vector is not Finding admission, native proof or a durable write.
    // Fixed opaque payload from f1e1fb4f; the current Engine decoder has its own fixture.
    const RETAINED_PAYLOAD: &[u8] = br#"{"previous_record_root":null,"record":{"acceptance_ids":["AC-1"],"category":"current_ac_blocker","correction_mode":"new_task_revision","corrective_plan_ref":null,"corrective_task_spec_ref":null,"disposition_note":null,"finding_id":"F-1","impact":"task","opened_by":{"agent_id":null,"session_id":"S-1"},"origin_attempt_id":null,"origin_role":"human","plan_ref":{"plan_id":"P-1","revision":1},"promotion_plan_ref":null,"record_root":"sha256:7cdcfef3e5e337555a4a4f1212acc89dd94518a5296535d6e53678854f308201","resolution_attempt_id":null,"resolution_readiness_root":null,"schema_version":1,"severity":"blocking","state":"open","summary":"accepted behavior regressed","task_spec_ref":{"revision":1,"task_id":"T-1"}},"request":{"confirmation":null,"mutation_quote":{"actor":{"agent_id":null,"session_id":"S-1"},"affected_attempt_ids":[],"basis":{"active_root":"sha256:2222222222222222222222222222222222222222222222222222222222222222","attempt_state_root":null,"finding_record_root":null,"origin_attempt_baseline":null,"plan_ref":{"plan_id":"P-1","revision":1},"project_id":"CPBN","task_spec_ref":{"revision":1,"task_id":"T-1"},"task_spec_state_root":"sha256:3333333333333333333333333333333333333333333333333333333333333333"},"command":{"action":"record","draft":{"acceptance_ids":["AC-1"],"category":"current_ac_blocker","finding_id":"F-1","origin_attempt_id":null,"plan_ref":{"plan_id":"P-1","revision":1},"summary":"accepted behavior regressed","task_spec_ref":{"revision":1,"task_id":"T-1"}},"origin_role":"human"},"command_root":"sha256:cc0e38614feb2a027749bf1c932e94101f33350bef2a4960688953a3b1a63a0b","expected_finding_state_root":"sha256:71deb47e8ce07a60fd6d8ab03523f078c7a7a6d574e767f3467803bb7dec5005","finding_id":"F-1","quote_root":"sha256:69a2f76489e50003d19eeb17350995747667591bc16be17476d625fb40ee4fa9","resolution_readiness":null,"schema_version":1},"operation_id":"sha256:4444444444444444444444444444444444444444444444444444444444444444","schema_version":1},"request_digest":"sha256:67eb05f61598787722c2ca71ef1b3b9b1854b95b02779540d9c896c79c91d863","resulting_state_root":"sha256:d4e42448f3c3899a90cc72e416e3bd109e401774708876553db1353213ddaf22","schema_version":1}"#;
    let payload = CanonicalPayload::new(RETAINED_PAYLOAD.to_vec()).unwrap();
    let draft = EventDraft {
        protocol: keelume_model::NG_PROTOCOL.to_owned(),
        generation_id: GenerationId::new(format!("sha256:{}", "9".repeat(64))).unwrap(),
        operation_id: Sha256Digest::new(
            "sha256:4444444444444444444444444444444444444444444444444444444444444444",
        )
        .unwrap(),
        actor: DeclaredRef::new("S-1").unwrap(),
        action: ValidatedText::new("finding.record.v1").unwrap(),
        subjects: vec![ObjectRef::Finding {
            finding_id: FindingId::new("F-1").unwrap(),
        }],
        artifacts: Vec::new(),
        payload,
    };
    assert_eq!(
        draft.draft_digest().unwrap().as_str(),
        "sha256:9ef17305472e747b8c6e716516a47350c1fbd7791249ccc9d228df67e06fe0ee"
    );
    assert_eq!(
        draft.operation_id.as_str(),
        draft.payload.value()["request"]["operation_id"]
            .as_str()
            .unwrap()
    );
}
