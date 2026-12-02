use std::error::Error as _;

use keelume_model::*;
use proptest::prelude::*;
use serde_json::{Value, json};

const DIGEST: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
const COMMIT: &str = "0000000000000000000000000000000000000000";

// Model shape fixture, deliberately not an admitted WorkPackage or a digest witness.
fn live_work_package_wire() -> Value {
    json!({
        "schema_version": 1, "work_package_id": "T1", "revision": 1, "state": "draft",
        "goal": "Observe a declared behavior", "in_scope": ["Observe"],
        "out_of_scope": ["No publication"], "allowed_paths": ["src/work_package.rs"],
        "owned_requirements": ["R1"], "integration_outcome": null,
        "acceptance": [{"id": "AC1", "requirement_ids": ["R1"],
            "scenario": "success", "statement": "Observation is retained"}],
        "verifications": [{"id": "V1", "acceptance_ids": ["AC1"],
            "tier": "targeted", "procedure": "Read original observation"}],
        "stop_conditions": ["Stop if the owner is unavailable"],
        "behavior_contract": {
            "version": 1,
            "scenarios": [{"id": "S1", "preconditions": ["A source is available"],
                "action": "Observe", "outcome": "Original bytes remain available",
                "basis": [{"kind": "plan_source", "source_id": DIGEST},
                    {"kind": "external", "basis_id": "EXT1"},
                    {"kind": "existing_behavior", "basis_id": "EXIST1"}],
                "acceptance_ids": ["AC1"], "verification_ids": ["V1"],
                "effects": ["receipt"]}],
            "sources": [{"source_id": DIGEST,
                "applicability": {"kind": "applicable", "scenario_ids": ["S1"]}}],
            "decisions": {"kind": "applicable", "decisions": [{"id": "D1",
                "statement": "Choose an observable outcome", "partitions": [{"id": "P1",
                    "statement": "Observation exists", "scenario_ids": ["S1"]}]}]},
            "interactions": {"kind": "applicable", "selection_rationale": "One shared observation",
                "interactions": [{"id": "I1", "statement": "Observation and receipt agree",
                    "participant_partition_ids": ["P1"], "scenario_ids": ["S1"],
                    "verification_ids": ["V1"]}]},
            "external_bases": [{"id": "EXT1", "url": "https://example.invalid/contract",
                "observed_on": "2026-10-15", "applicable_version": "v1",
                "excerpt": format!("{}tail", "original\r\n\0".repeat(2000)),
                "excerpt_digest": DIGEST, "full_document_digest": null}],
            "existing_behavior_bases": [{"id": "EXIST1", "source_reference": "retained/local/original",
                "statement": "Original observation", "original_text": "before\r\nafter\0tail",
                "original_digest": DIGEST}],
            "method_limits": [{"out_of_scope": "No publication",
                "basis": [{"kind": "external", "basis_id": "EXT1"}]}],
            "unfinished_capabilities": [{"statement": "Qualification is a later owner behavior",
                "source_ids": [DIGEST], "stop_conditions": ["Stop if the owner is unavailable"],
                "acceptance_ids": ["AC1"]}]
        }
    })
}

#[test]
fn live_work_package_wire_preserves_exact_originals_and_keeps_history_separate() {
    let wire = live_work_package_wire();
    let parsed = WorkPackageSpecRevision::from_live_json_v1(&bytes(wire.clone())).unwrap();
    assert_eq!(serde_json::to_value(&parsed).unwrap(), wire);
    assert_eq!(
        WorkPackageSpecRevision::from_live_json_v1(&parsed.to_canonical_json_v1().unwrap())
            .unwrap(),
        parsed,
    );
    assert!(parsed.semantic_inventory.is_none());
    let contract = parsed.behavior_contract.as_ref().unwrap();
    assert!(contract.external_bases[0].excerpt.len() > 16_384);
    assert_eq!(
        contract.existing_behavior_bases[0].original_text,
        "before\r\nafter\0tail"
    );
    assert!(WorkPackageSpecRevision::from_json_v1(&bytes(wire.clone())).is_err());

    let mut historical = wire;
    historical
        .as_object_mut()
        .unwrap()
        .remove("behavior_contract");
    historical["semantic_inventory"] = Value::Null;
    let old = WorkPackageSpecRevision::from_json_v1(&bytes(historical.clone())).unwrap();
    assert!(old.behavior_contract.is_none());
    assert_eq!(
        old.to_canonical_json_v1().unwrap(),
        canonicalize_json_value_v1(&historical).unwrap()
    );
    assert!(WorkPackageSpecRevision::from_live_json_v1(&bytes(historical)).is_err());

    let mut mixed = parsed;
    mixed.semantic_inventory = Some(SemanticInventoryV1::NotApplicable {
        rationale: ValidatedText::new("Historical inventory cannot be silently discarded").unwrap(),
        verification_witness_ids: vec![VerificationId::new("V1").unwrap()],
    });
    assert!(serde_json::to_value(&mixed).is_err());
    assert!(mixed.to_canonical_json_v1().is_err());
}

#[test]
fn live_work_package_wire_rejects_retired_missing_unknown_and_duplicate_fields() {
    let wire = live_work_package_wire();
    for old_inventory in [Value::Null, json!({"kind": "not_applicable"})] {
        let mut invalid = wire.clone();
        invalid["semantic_inventory"] = old_inventory;
        let error = WorkPackageSpecRevision::from_live_json_v1(&bytes(invalid)).unwrap_err();
        assert_eq!(
            (error.code, error.path.as_str()),
            (ErrorCode::InvalidWireShape, "/semantic_inventory")
        );
    }
    for remove in [false, true] {
        let mut invalid = wire.clone();
        if remove {
            invalid.as_object_mut().unwrap().remove("behavior_contract");
        } else {
            invalid["behavior_contract"] = Value::Null;
        }
        let error = WorkPackageSpecRevision::from_live_json_v1(&bytes(invalid)).unwrap_err();
        assert_eq!(error.path.as_str(), "/behavior_contract");
    }
    for pointer in [
        "",
        "/behavior_contract",
        "/behavior_contract/scenarios/0",
        "/behavior_contract/scenarios/0/basis/0",
        "/behavior_contract/sources/0/applicability",
        "/behavior_contract/decisions/decisions/0/partitions/0",
        "/behavior_contract/interactions/interactions/0",
        "/behavior_contract/external_bases/0",
        "/behavior_contract/existing_behavior_bases/0",
        "/behavior_contract/method_limits/0",
        "/behavior_contract/unfinished_capabilities/0",
    ] {
        let mut invalid = wire.clone();
        invalid
            .pointer_mut(pointer)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("extra".into(), json!(true));
        assert!(
            WorkPackageSpecRevision::from_live_json_v1(&bytes(invalid)).is_err(),
            "{pointer}"
        );
    }
    let mut missing = wire.clone();
    missing["behavior_contract"]["external_bases"][0]
        .as_object_mut()
        .unwrap()
        .remove("full_document_digest");
    let error = WorkPackageSpecRevision::from_live_json_v1(&bytes(missing)).unwrap_err();
    assert_eq!(
        error.path.as_str(),
        "/behavior_contract/external_bases/0/full_document_digest"
    );

    let original = serde_json::to_string(&wire).unwrap();
    let duplicate = original.replacen(
        "\"action\":\"Observe\"",
        "\"action\":\"Observe\",\"act\\u0069on\":\"Other\"",
        1,
    );
    assert_ne!(duplicate, original);
    assert_eq!(
        WorkPackageSpecRevision::from_live_json_v1(duplicate.as_bytes())
            .unwrap_err()
            .code,
        ErrorCode::InvalidJson
    );

    let mut bad_id = wire.clone();
    bad_id["behavior_contract"]["scenarios"][0]["verification_ids"][0] = json!("bad/id");
    let error = WorkPackageSpecRevision::from_live_json_v1(&bytes(bad_id)).unwrap_err();
    assert_eq!(
        (error.code, error.path.as_str()),
        (
            ErrorCode::InvalidId,
            "/behavior_contract/scenarios/0/verification_ids/0"
        )
    );
    let mut bad_shape = wire;
    bad_shape["acceptance"][0]["statement"] = json!(123);
    let error = WorkPackageSpecRevision::from_live_json_v1(&bytes(bad_shape)).unwrap_err();
    assert_eq!(
        (error.code, error.path.as_str()),
        (ErrorCode::InvalidWireShape, "/acceptance/0/statement")
    );
}

#[test]
fn live_work_package_non_applicability_is_explicit_data_not_an_omitted_section() {
    let mut wire = live_work_package_wire();
    let not_applicable = json!({"kind": "not_applicable", "justification": {
        "rationale": "This declared section has no applicable member",
        "basis": [{"kind": "plan_source", "source_id": DIGEST}],
        "witness_scenario_ids": ["S1"]
    }});
    wire["behavior_contract"]["decisions"] = not_applicable.clone();
    wire["behavior_contract"]["interactions"] = not_applicable.clone();
    wire["behavior_contract"]["sources"][0]["applicability"] = not_applicable;
    let parsed = WorkPackageSpecRevision::from_live_json_v1(&bytes(wire.clone())).unwrap();
    assert_eq!(serde_json::to_value(parsed).unwrap(), wire);
    wire["behavior_contract"]["decisions"]["justification"]
        .as_object_mut()
        .unwrap()
        .remove("basis");
    assert!(WorkPackageSpecRevision::from_live_json_v1(&bytes(wire)).is_err());
}

#[test]
fn declared_ref_accepts_one_to_three_domain_id_segments_without_normalization() {
    for value in ["A", "Org-1/Team_2", "Org-1/Team_2/Plan.3"] {
        let reference = DeclaredRef::new(value).unwrap();
        assert_eq!(reference.as_str(), value);
        assert_eq!(reference.as_ref(), value);
        assert_eq!(reference.to_string(), value);
        assert_eq!(serde_json::to_value(&reference).unwrap(), json!(value));
        assert_eq!(DeclaredRef::try_from(value).unwrap(), reference);
        assert_eq!(DeclaredRef::try_from(value.to_owned()).unwrap(), reference);
    }

    let segment = "A".repeat(64);
    let longest = format!("{segment}/{segment}/{segment}");
    let reference = DeclaredRef::new(longest.clone()).unwrap();
    assert_eq!(reference.as_str(), longest);
    assert_eq!(reference.as_str().len(), 194);
    assert_ne!(
        DeclaredRef::new("Org/Plan").unwrap(),
        DeclaredRef::new("org/Plan").unwrap(),
    );
}

#[test]
fn declared_ref_rejects_invalid_segments_and_excess_depth() {
    for value in [
        "", "/", "/A", "A/", "A//B", "A/B/C/D", ".A", "A.", "-A", "A_", "A..B", "A/B..C", "A B",
        "A\\B", "host:A", "Org@A", "Ⓐ", " A", "A ", "A/\nB",
    ] {
        assert_eq!(
            DeclaredRef::new(value).unwrap_err().code,
            ErrorCode::InvalidId,
            "{value:?}",
        );
    }

    let overlong = "A".repeat(65);
    for value in [overlong.clone(), format!("A/{overlong}/B")] {
        assert_eq!(
            DeclaredRef::new(value).unwrap_err().code,
            ErrorCode::InvalidId,
        );
    }
}

#[test]
fn generation_id_preserves_valid_sha256_digest_representation() {
    let nonzero = format!("sha256:{}", "0123456789abcdef".repeat(4));
    for value in [DIGEST, nonzero.as_str()] {
        let generation = GenerationId::new(value).unwrap();
        assert_eq!(generation.as_str(), value);
        assert_eq!(serde_json::to_value(&generation).unwrap(), json!(value));
        assert_eq!(GenerationId::new(value.to_owned()).unwrap(), generation);
    }
    assert_ne!(
        GenerationId::new(DIGEST).unwrap(),
        GenerationId::new(nonzero).unwrap(),
    );
}

#[test]
fn generation_id_rejects_noncanonical_digest_representation() {
    for value in [
        String::new(),
        "0".repeat(64),
        format!("SHA256:{}", "0".repeat(64)),
        format!("sha256:{}", "0".repeat(63)),
        format!("sha256:{}", "0".repeat(65)),
        format!("sha256:{}", "A".repeat(64)),
        format!("sha256:{}", "g".repeat(64)),
        format!("sha256:{}", "é".repeat(32)),
        format!(" {DIGEST}"),
        format!("{DIGEST}\n"),
    ] {
        assert_eq!(
            GenerationId::new(value).unwrap_err().code,
            ErrorCode::InvalidDigest,
        );
    }
}

#[test]
fn declared_contribution_wire_is_strict_and_role_separated() {
    let candidate = json!({
        "declared_reference": "Org/Author",
        "role": "preparer",
        "source_operation_epoch": 1,
        "source_operation_id": DIGEST,
        "target": {"kind": "candidate_content", "content_root": DIGEST},
    });
    for role in ["preparer", "implementer", "contributor"] {
        for target in [
            json!({"kind": "candidate_content", "content_root": DIGEST}),
            json!({"kind": "attempt", "attempt_id": "A1"}),
        ] {
            let mut value = candidate.clone();
            value["role"] = json!(role);
            value["target"] = target;
            let parsed = DeclaredContributionV1::from_json_v1(&bytes(value.clone())).unwrap();
            assert_eq!(serde_json::to_value(parsed).unwrap(), value);
        }
    }
    for field in [
        "declared_reference",
        "role",
        "source_operation_epoch",
        "source_operation_id",
        "target",
    ] {
        let mut value = candidate.clone();
        value.as_object_mut().unwrap().remove(field);
        assert!(
            DeclaredContributionV1::from_json_v1(&bytes(value)).is_err(),
            "missing {field}"
        );
    }
    for (pointer, invalid) in [
        ("/declared_reference", json!(" Org/Author")),
        (
            "/declared_reference",
            json!({"session_id": "author", "agent_id": null}),
        ),
        ("/role", json!("reviewer")),
        ("/role", json!("courier")),
        ("/role", json!({"preparer": null})),
        ("/role", json!({"implementer": null})),
        ("/role", json!({"contributor": null})),
        ("/role", Value::Null),
        ("/source_operation_epoch", json!(0)),
        ("/source_operation_epoch", Value::Null),
        ("/source_operation_epoch", json!("1")),
        ("/source_operation_id", json!("operation")),
        ("/source_operation_id", Value::Null),
        ("/target", Value::Null),
        ("/target/kind", json!("unbounded_owner_payload")),
        ("/target/content_root", json!("content")),
    ] {
        let mut value = candidate.clone();
        *value.pointer_mut(pointer).unwrap() = invalid;
        assert!(
            DeclaredContributionV1::from_json_v1(&bytes(value)).is_err(),
            "{pointer}"
        );
    }
    for target in [
        json!({"kind": "candidate_content"}),
        json!({"kind": "attempt"}),
        json!({"kind": "attempt", "attempt_id": "bad/id"}),
        json!({"kind": "attempt", "attempt_id": "A1", "content_root": DIGEST}),
        json!({"kind": "candidate_content", "content_root": DIGEST, "attempt_id": "A1"}),
    ] {
        let mut value = candidate.clone();
        value["target"] = target;
        assert!(DeclaredContributionV1::from_json_v1(&bytes(value)).is_err());
    }
    for retired in [
        "actor",
        "executor",
        "source",
        "locator",
        "proof",
        "independent",
    ] {
        let mut value = candidate.clone();
        value[retired] = Value::Null;
        assert!(
            DeclaredContributionV1::from_json_v1(&bytes(value)).is_err(),
            "{retired}"
        );
    }
    let encoded = serde_json::to_string(&candidate).unwrap();
    for (original, replacement) in [
        (
            r#""declared_reference":"Org/Author""#,
            r#""declared_reference":"Org/Author","declared_\u0072eference":"Org/Author""#,
        ),
        (
            r#""kind":"candidate_content""#,
            r#""kind":"candidate_content","kind":"candidate_content""#,
        ),
    ] {
        let duplicate = encoded.replacen(original, replacement, 1);
        assert_ne!(duplicate, encoded);
        assert!(DeclaredContributionV1::from_json_v1(duplicate.as_bytes()).is_err());
    }
    let mut extra_nested = candidate.clone();
    extra_nested["target"]["proof"] = Value::Null;
    assert!(DeclaredContributionV1::from_json_v1(&bytes(extra_nested)).is_err());
    let null_reference = json!({
        "declared_reference": null, "role": "contributor",
        "source_operation_epoch": 1, "source_operation_id": DIGEST, "target": {"kind": "attempt", "attempt_id": "A1"}
    });
    assert!(
        DeclaredContributionV1::from_json_v1(&bytes(null_reference)).is_err(),
        "unresolved old identities are not manufactured declarations"
    );
}

#[test]
fn modern_executor_values_are_strict_and_do_not_replace_actor_ref() {
    let facts = json!({"schema_version":3,
        "actor":{"session_id":"parent","agent_id":"child"},
        "executor":{"qualification_domain":DIGEST,"namespace":"codex","executor_id":"child"},
        "context_id":"child","parent_context_id":"parent",
        "source":{"relative_path":"sessions/child.jsonl","record_line":1,
            "metadata_digest":DIGEST,"record_digest":DIGEST}});
    let parsed = ExecutorFactsV3::from_json_v3(&bytes(facts.clone())).unwrap();
    assert_eq!(serde_json::to_value(parsed).unwrap(), facts);
    let participant = json!({"actor":facts["actor"],"role":"contributor","executor":facts});
    let parsed = ParticipantV3::from_json_v3(&bytes(participant.clone())).unwrap();
    assert_eq!(serde_json::to_value(parsed).unwrap(), participant);
    for (pointer, value) in [
        ("/schema_version", json!(2)),
        ("/schema_version", Value::Null),
        ("/executor/qualification_domain", json!("unverified")),
        ("/executor/namespace", json!("")),
        ("/source/record_line", json!(0)),
        ("/source/relative_path", json!("../outside.jsonl")),
        ("/actor/agent_id", json!("bad/actor")),
    ] {
        let mut changed = facts.clone();
        *changed.pointer_mut(pointer).unwrap() = value;
        assert!(
            ExecutorFactsV3::from_json_v3(&bytes(changed.clone())).is_err(),
            "{pointer}"
        );
        let mut nested = participant.clone();
        nested["executor"] = changed;
        assert!(
            ParticipantV3::from_json_v3(&bytes(nested)).is_err(),
            "nested {pointer}"
        );
    }
    let encoded = serde_json::to_string(&participant).unwrap();
    let duplicate = encoded.replacen(
        "\"schema_version\":3",
        "\"schema_version\":3,\"schema_version\":3",
        1,
    );
    assert_ne!(duplicate, encoded);
    assert!(ParticipantV3::from_json_v3(duplicate.as_bytes()).is_err());
    let mut extra_nested = participant.clone();
    extra_nested["executor"]["independent"] = json!(true);
    assert!(ParticipantV3::from_json_v3(&bytes(extra_nested)).is_err());
    let mut missing_nested = participant;
    missing_nested["executor"]
        .as_object_mut()
        .unwrap()
        .remove("parent_context_id");
    assert!(ParticipantV3::from_json_v3(&bytes(missing_nested)).is_err());
    let unknown = json!({"actor":{"session_id":"known","agent_id":null},"role":"contributor","executor":null});
    assert!(
        ParticipantV3::from_json_v3(&bytes(unknown.clone()))
            .unwrap()
            .executor
            .is_none()
    );
    let mut missing = unknown.clone();
    missing.as_object_mut().unwrap().remove("executor");
    assert!(ParticipantV3::from_json_v3(&bytes(missing)).is_err());
    let mut extra = unknown;
    extra["independent"] = json!(true);
    assert!(ParticipantV3::from_json_v3(&bytes(extra)).is_err());
}

fn bytes(value: Value) -> Vec<u8> {
    serde_json::to_vec(&value).expect("fixture must serialize")
}

#[test]
fn responsibility_contract_preserves_absence_and_strict_nested_values() {
    let mut value = json!({
        "schema_version":1,"id":"P","project_id":"PRJ","revision":1,"state":"draft",
        "goal":"goal","observable_success":[],"non_goals":[],"constraints":[],
        "assumptions":[],"unacceptable_failures":[],"requirements":[],"milestones":[],
        "execution_dependencies":[],"selected_frontier":[],"sources":[]
    });
    let legacy = PlanRevision::from_json_v1(&bytes(value.clone())).unwrap();
    assert!(legacy.responsibility_contract.is_none());
    assert_eq!(
        legacy.to_canonical_json_v1().unwrap(),
        canonicalize_json_value_v1(&value).unwrap()
    );
    let digest = format!("sha256:{}", "a".repeat(64));
    let contract = json!({"version":1,"definitions":[{
        "id":"delivery","owner_work_package_id":"T","required_support":{"kind":"work_packages","work_package_ids":[]},
        "source_refs":[{"kind":"goal"},
            {"kind":"text","section":"observable_success","text_digest":digest},
            {"kind":"requirement","requirement_id":"R"},
            {"kind":"milestone_outcome","milestone_id":"M"},
            {"kind":"milestone_exit","milestone_id":"M","text_digest":digest},
            {"kind":"dependency","upstream_work_package_id":"T","downstream_work_package_id":"U"}]
    }]});
    value["responsibility_contract"] = contract.clone();
    let parsed = PlanRevision::from_json_v1(&bytes(value.clone())).unwrap();
    assert_eq!(serde_json::to_value(&parsed).unwrap(), value);
    for (pointer, invalid) in [
        ("", Value::Null),
        ("/version", json!(2)),
        ("/version", Value::Null),
        ("/definitions/0/id", json!("")),
        (
            "/definitions/0/owner_work_package_id",
            json!("bad/work_package"),
        ),
        (
            "/definitions/0/required_support",
            json!({"kind":"frontier"}),
        ),
        (
            "/definitions/0/required_support",
            json!({"kind":"all_work_packages","work_package_ids":[]}),
        ),
        (
            "/definitions/0/source_refs/0",
            json!({"kind":"goal","extra":true}),
        ),
        ("/definitions/0/source_refs/1/text_digest", json!("invalid")),
        ("/definitions/0/source_refs/1/section", json!("unknown")),
    ] {
        let mut changed = contract.clone();
        *changed.pointer_mut(pointer).unwrap() = invalid;
        value["responsibility_contract"] = changed;
        assert!(
            PlanRevision::from_json_v1(&bytes(value.clone())).is_err(),
            "{pointer}"
        );
    }
    value["responsibility_contract"] = contract;
    value["responsibility_contract"]["definitions"][0]["required_support"] =
        json!({"kind":"all_work_packages"});
    assert!(PlanRevision::from_json_v1(&bytes(value.clone())).is_ok());
    value["responsibility_contract"]["extra"] = json!(true);
    assert!(PlanRevision::from_json_v1(&bytes(value)).is_err());
}

#[test]
fn workset_policy_wire_distinguishes_legacy_omission_and_strict_present_values() {
    let mut value = json!({
        "schema_version": 1, "work_package_id": "T", "revision": 1, "state": "draft",
        "goal": "goal", "in_scope": [], "out_of_scope": [], "allowed_paths": ["src"],
        "owned_requirements": [], "integration_outcome": null, "acceptance": [],
        "verifications": [], "semantic_inventory": null, "stop_conditions": []
    });
    let legacy = WorkPackageSpecRevision::from_json_v1(&bytes(value.clone())).unwrap();
    assert!(legacy.workset_policy.is_none());
    assert_eq!(
        legacy.to_canonical_json_v1().unwrap(),
        canonicalize_json_value_v1(&value).unwrap()
    );
    let policy = json!({"version":1,"profile":"none","effective_rules":[
        {"kind":"exact_file","path":"tmp/file"},
        {"kind":"directory","path":"tmp/cache"},
        {"kind":"basename","scope":{"kind":"directory","path":"pkg"},"name":".DS_Store"},
        {"kind":"suffix","directory":"pkg","suffix":".pyc"}
    ]});
    value["workset_policy"] = policy.clone();
    let parsed = WorkPackageSpecRevision::from_json_v1(&bytes(value.clone())).unwrap();
    assert_eq!(serde_json::to_value(&parsed).unwrap(), value);
    value["workset_policy"]["canonical_projection"] = json!("verified-authority-v1");
    let projected = WorkPackageSpecRevision::from_json_v1(&bytes(value.clone())).unwrap();
    assert_eq!(serde_json::to_value(&projected).unwrap(), value);
    for invalid in [Value::Null, json!("latest"), json!({}), json!(1)] {
        value["workset_policy"]["canonical_projection"] = invalid;
        assert!(WorkPackageSpecRevision::from_json_v1(&bytes(value.clone())).is_err());
    }
    value["workset_policy"] = policy.clone();
    assert_eq!(
        WorkPackageSpecRevision::from_json_v1(&bytes(value.clone()))
            .unwrap()
            .to_canonical_json_v1()
            .unwrap(),
        parsed.to_canonical_json_v1().unwrap(),
        "omission retains the original policy bytes"
    );
    for invalid in [
        Value::Null,
        json!({}),
        json!({"version":2,"profile":"none","effective_rules":[]}),
        json!({"version":1,"profile":"latest","effective_rules":[]}),
        json!({"version":1,"profile":"none","effective_rules":[{"kind":"glob","path":"*.tmp"}]}),
        json!({"version":1,"profile":"none","effective_rules":[],"extra":true}),
        json!({"version":1,"profile":"none","effective_rules":[{"kind":"directory","path":"../tmp"}]}),
    ] {
        value["workset_policy"] = invalid;
        assert!(WorkPackageSpecRevision::from_json_v1(&bytes(value.clone())).is_err());
    }
    value["workset_policy"] = json!({"version":1,"profile":"none","effective_rules":[]});
    assert!(
        WorkPackageSpecRevision::from_json_v1(&bytes(value))
            .unwrap()
            .workset_policy
            .is_some()
    );
}

fn assert_wire_id(expected_path: &str, parse: impl Fn(&str) -> Result<(), ModelError>) {
    for valid in ["A".to_owned(), "A.B_c-9".to_owned(), "A".repeat(64)] {
        parse(&valid).unwrap_or_else(|error| panic!("valid ID {valid:?} failed: {error}"));
    }
    for invalid in [
        String::new(),
        "A".repeat(65),
        ".A".into(),
        "A.".into(),
        "A..B".into(),
        "A/B".into(),
        "A\\B".into(),
        "A B".into(),
        "✻".into(),
    ] {
        let error = parse(&invalid).expect_err("invalid wire ID must fail");
        assert_eq!(error.code, ErrorCode::InvalidId, "input={invalid:?}");
        assert_eq!(error.path.as_str(), expected_path, "input={invalid:?}");
    }
}

macro_rules! assert_id_constructor {
    ($kind:ty) => {{
        for valid in ["A".to_owned(), "A.B_c-9".to_owned(), "A".repeat(64)] {
            let parsed = <$kind>::new(valid.clone()).expect("valid constructor ID");
            assert_eq!(parsed.as_str(), valid);
        }
        for invalid in [
            String::new(),
            "A".repeat(65),
            ".A".into(),
            "A.".into(),
            "A..B".into(),
            "A/B".into(),
            "A\\B".into(),
            "A B".into(),
            "✻".into(),
        ] {
            let error = <$kind>::new(invalid).expect_err("invalid constructor ID must fail");
            assert_eq!(error.code, ErrorCode::InvalidId);
            assert_eq!(error.path.as_str(), "");
        }
    }};
}

#[test]
fn validation_contract_vectors() {
    assert_id_constructor!(ProjectId);
    assert_id_constructor!(PlanId);
    assert_id_constructor!(WorkPackageId);
    assert_id_constructor!(AttemptId);
    assert_id_constructor!(FindingId);
    assert_id_constructor!(EvidenceId);
    assert_id_constructor!(ReviewId);
    assert_id_constructor!(SurveyId);
    assert_id_constructor!(RequirementId);
    assert_id_constructor!(MilestoneId);
    assert_id_constructor!(AcceptanceId);
    assert_id_constructor!(VerificationId);
    assert_id_constructor!(ActorId);

    assert_wire_id("/id", |id| {
        Project::from_json_v1(&bytes(
            json!({"schema_version": 1, "id": id, "name": "name"}),
        ))
        .map(|_| ())
    });
    assert_wire_id("/plan_id", |id| {
        PlanRef::from_json_v1(&bytes(json!({"plan_id": id, "revision": 1}))).map(|_| ())
    });
    assert_wire_id("/id", |id| {
        WorkPackage::from_json_v1(&bytes(json!({
            "schema_version": 1, "id": id, "project_id": "P", "title": "title",
            "kind": "implementation"
        })))
        .map(|_| ())
    });
    assert_wire_id("/attempt_id", |id| {
        ObjectRef::from_json_v1(&bytes(json!({"kind": "attempt", "attempt_id": id}))).map(|_| ())
    });
    assert_wire_id("/finding_id", |id| {
        ObjectRef::from_json_v1(&bytes(json!({"kind": "finding", "finding_id": id}))).map(|_| ())
    });
    assert_wire_id("/evidence_id", |id| {
        ObjectRef::from_json_v1(&bytes(json!({"kind": "evidence", "evidence_id": id}))).map(|_| ())
    });
    assert_wire_id("/id", |id| {
        ReviewResult::from_json_v1(&bytes(json!({
            "schema_version": 1, "id": id,
            "subject": {"kind": "project", "project_id": "P"},
            "candidate_digest": DIGEST,
            "reviewer": {"session_id": "S", "agent_id": null},
            "verdict": "pass", "findings": []
        })))
        .map(|_| ())
    });
    assert_wire_id("/id", |id| {
        SurveyDraftRevision::from_json_v1(&bytes(json!({
            "schema_version": 1, "id": id, "project_id": "P", "revision": 1,
            "state": "draft", "body": "body", "sources": []
        })))
        .map(|_| ())
    });
    assert_wire_id("/id", |id| {
        RequirementClaim::from_json_v1(&bytes(json!({
            "id": id, "title": "title", "kind": "governance", "owner_work_package_id": "T"
        })))
        .map(|_| ())
    });
    assert_wire_id("/id", |id| {
        Milestone::from_json_v1(&bytes(json!({
            "id": id, "title": "title", "outcome": "outcome",
            "exit_conditions": [], "work_package_ids": []
        })))
        .map(|_| ())
    });
    assert_wire_id("/id", |id| {
        AcceptanceCriterion::from_json_v1(&bytes(json!({
            "id": id, "requirement_ids": [], "scenario": "success", "statement": "statement"
        })))
        .map(|_| ())
    });
    assert_wire_id("/id", |id| {
        VerificationDefinition::from_json_v1(&bytes(json!({
            "id": id, "acceptance_ids": [], "tier": "targeted", "procedure": "procedure"
        })))
        .map(|_| ())
    });
    assert_wire_id("/session_id", |id| {
        ActorRef::from_json_v1(&bytes(json!({"session_id": id, "agent_id": null}))).map(|_| ())
    });

    assert_eq!(Revision::new(1).expect("revision 1").get(), 1);
    assert_eq!(
        Revision::new(u64::MAX).expect("max revision").get(),
        u64::MAX
    );
    let zero = Revision::new(0).expect_err("zero revision");
    assert_eq!(
        (zero.code, zero.path.as_str()),
        (ErrorCode::InvalidRevision, "")
    );
    for raw in ["0", "-1", "1.5", "\"1\"", "18446744073709551616"] {
        let error =
            PlanRef::from_json_v1(format!(r#"{{"plan_id":"P","revision":{raw}}}"#).as_bytes())
                .expect_err("invalid wire revision");
        assert_eq!(error.code, ErrorCode::InvalidRevision, "raw={raw}");
        assert_eq!(error.path.as_str(), "/revision", "raw={raw}");
    }
    for revision in [1_u64, u64::MAX] {
        let plan = PlanRef::from_json_v1(&bytes(json!({"plan_id": "P", "revision": revision})))
            .expect("valid revision wire");
        assert_eq!(plan.revision.get(), revision);
    }

    assert_eq!(
        ModelSchemaVersion::new(1).expect("V1"),
        ModelSchemaVersion::V1
    );
    for raw in ["0", "2", "-1", "1.0", "\"1\"", "null"] {
        let error = Project::from_json_v1(
            format!(r#"{{"schema_version":{raw},"id":"P","name":"name"}}"#).as_bytes(),
        )
        .expect_err("unsupported schema");
        assert_eq!(error.code, ErrorCode::UnsupportedSchema, "raw={raw}");
        assert_eq!(error.path.as_str(), "/schema_version", "raw={raw}");
    }

    let long_text = "a".repeat(16_384);
    assert_eq!(
        ValidatedText::new(long_text.clone())
            .expect("max text")
            .as_str(),
        long_text
    );
    for (input, code) in [
        (String::new(), ErrorCode::EmptyText),
        (" \t\n".into(), ErrorCode::EmptyText),
        ("a".repeat(16_385), ErrorCode::TextTooLong),
        ("a\0b".into(), ErrorCode::InvalidText),
    ] {
        let constructor = ValidatedText::new(input.clone()).expect_err("invalid text constructor");
        assert_eq!((constructor.code, constructor.path.as_str()), (code, ""));
        let wire = Project::from_json_v1(&bytes(json!({
            "schema_version": 1, "id": "P", "name": input
        })))
        .expect_err("invalid text wire");
        assert_eq!((wire.code, wire.path.as_str()), (code, "/name"));
    }

    assert_eq!(Sha256Digest::new(DIGEST).expect("digest").as_str(), DIGEST);
    for digest in [
        "",
        "sha256:ABC",
        &format!("sha256:{}", "0".repeat(63)),
        &"0".repeat(64),
    ] {
        let error = Sha256Digest::new(digest).expect_err("invalid digest constructor");
        assert_eq!(error.code, ErrorCode::InvalidDigest);
    }
    let digest_error = SourceRef::from_json_v1(&bytes(json!({
        "kind": "file", "locator": "source", "observed_digest": "sha256:ABC"
    })))
    .expect_err("invalid digest wire");
    assert_eq!(
        (digest_error.code, digest_error.path.as_str()),
        (ErrorCode::InvalidDigest, "/observed_digest")
    );

    assert_eq!(GitCommitId::new(COMMIT).expect("commit").as_str(), COMMIT);
    assert!(GitCommitId::new("0".repeat(64)).is_ok());
    for commit in [
        "0".repeat(39),
        "0".repeat(41),
        "A".repeat(40),
        format!("g{}", "0".repeat(39)),
    ] {
        let error = GitCommitId::new(commit).expect_err("invalid commit");
        assert_eq!(error.code, ErrorCode::InvalidGitCommit);
    }
    let commit_error = GitHead::from_json_v1(&bytes(json!({
        "kind": "detached", "commit": "ABC"
    })))
    .expect_err("invalid commit wire");
    assert_eq!(
        (commit_error.code, commit_error.path.as_str()),
        (ErrorCode::InvalidGitCommit, "/commit")
    );

    for path in ["src/lib.rs", "snow-◇/file-◆.rs", &"a".repeat(4_096)] {
        assert_eq!(
            RepoRelativePath::new(path)
                .expect("valid repo path")
                .as_str(),
            path
        );
    }
    for path in [
        "", "/a", "a/", "a//b", ".", "..", "a/./b", "a/../b", "a\\b", "a\0b",
    ] {
        let error = RepoRelativePath::new(path).expect_err("invalid repo path");
        assert_eq!(error.code, ErrorCode::InvalidRepoPath, "path={path:?}");
    }
    let path_error = WorkPackageSpecRevision::from_json_v1(&bytes(json!({
        "schema_version": 1, "work_package_id": "T", "revision": 1, "state": "draft",
        "goal": "goal", "in_scope": [], "out_of_scope": [], "allowed_paths": ["../bad"],
        "owned_requirements": [], "integration_outcome": null, "acceptance": [],
        "verifications": [], "semantic_inventory": null, "stop_conditions": []
    })))
    .expect_err("invalid path wire");
    assert_eq!(
        (path_error.code, path_error.path.as_str()),
        (ErrorCode::InvalidRepoPath, "/allowed_paths/0")
    );

    let unknown_enum = WorkPackage::from_json_v1(&bytes(json!({
        "schema_version": 1, "id": "T", "project_id": "P", "title": "title", "kind": "future"
    })))
    .expect_err("unknown enum");
    assert_eq!(unknown_enum.code, ErrorCode::InvalidWireShape);
    assert_eq!(unknown_enum.path.as_str(), "/kind");

    for invalid_json in [b"{".as_slice(), &[0xff, 0xfe]] {
        let error = Project::from_json_v1(invalid_json).expect_err("invalid JSON");
        assert_eq!(
            (error.code, error.path.as_str()),
            (ErrorCode::InvalidJson, "")
        );
    }
    for invalid_shape in [
        br#"{"schema_version":1,"id":"P","name":"name","extra":true}"#.as_slice(),
        br#"{"schema_version":1,"id":"P"}"#.as_slice(),
        br#"{"schema_version":1,"id":"P","id":"Q","name":"name"}"#.as_slice(),
        br#"{"schema_version":1,"id":1,"name":"name"}"#.as_slice(),
    ] {
        let error = Project::from_json_v1(invalid_shape).expect_err("invalid shape");
        assert_eq!(error.code, ErrorCode::InvalidWireShape);
    }

    let nested = PlanRevision::from_json_v1(&bytes(json!({
        "schema_version": 1, "id": "PLAN", "project_id": "P", "revision": 1,
        "state": "draft", "goal": "goal", "observable_success": [], "non_goals": [],
        "constraints": [], "assumptions": [], "unacceptable_failures": [],
        "requirements": [{"id": "bad/id", "title": "title", "kind": "behavior", "owner_work_package_id": "T"}],
        "milestones": [], "execution_dependencies": [], "selected_frontier": [], "sources": []
    })))
    .expect_err("nested invalid ID");
    assert_eq!(
        (nested.code, nested.path.as_str()),
        (ErrorCode::InvalidId, "/requirements/0/id")
    );

    let display_error = ProjectId::new("bad/id").expect_err("display error");
    let displayed = display_error.to_string();
    assert!(displayed.contains("invalid_id"));
    assert!(display_error.source().is_none());
}

proptest! {
    #[test]
    fn valid_project_ids_round_trip_without_normalization(
        id in prop::string::string_regex("([A-Za-z0-9])|([A-Za-z0-9][A-Za-z0-9_-]{0,62}[A-Za-z0-9])").unwrap()
    ) {
        let project = Project {
            schema_version: ModelSchemaVersion::V1,
            id: ProjectId::new(id.clone()).unwrap(),
            name: ValidatedText::new("name").unwrap(),
        };
        let encoded = project.to_canonical_json_v1().unwrap();
        let decoded = Project::from_json_v1(&encoded).unwrap();
        prop_assert_eq!(decoded.id.as_str(), id);
    }
}

#[test]
fn current_v3_profiles_and_vectors_are_complete_strict_and_cut_bound() {
    use keelume_model::current::{CurrentEventPayload, profile::CurrentProfile};
    use serde_json::json;
    let root = format!("sha256:{}", "1".repeat(64));
    let valid = json!({
        "payload_version":3, "profile":{"state_format":3,"enabled_owners":["bootstrap"]},
        "operation_address":{"namespace":"public","operation":{
            "generation_id":root,"operation_epoch":1,"operation_id":root}},
        "route":"project_init","request_fingerprint":root,
        "before_roots":{"kind":"uninitialized"},
        "after_roots":[{"owner":"bootstrap","root":root}],
        "deltas":[{"owner":"bootstrap","delta_version":3,"payload":{"opaque":true}}],
        "first_result":{"opaque":true}
    });
    let decode = |value: &serde_json::Value| {
        let payload =
            keelume_model::canonical::CanonicalPayload::from_value(value.clone()).unwrap();
        let original = CurrentEventPayload::from_json(payload.as_bytes());
        let sealed = CurrentEventPayload::from_payload(&payload);
        assert_eq!(original, sealed);
        original
    };
    // Both fields are invalid. Canonical payload_version precedes route,
    // regardless of the order in which the input Value was constructed.
    let reversed_errors =
        keelume_model::canonical::parse_json_strict(br#"{"route":123,"payload_version":false}"#)
            .unwrap();
    assert!(decode(&reversed_errors).is_err());
    let genesis = decode(&valid).unwrap();
    assert!(
        genesis
            .validate_against(&CurrentProfile::bootstrap(), None)
            .is_ok()
    );
    assert!(
        genesis
            .validate_against(&CurrentProfile::bootstrap(), Some(&genesis.after_roots))
            .is_err()
    );
    for profile in [
        json!({"state_format":1,"enabled_owners":["bootstrap"]}),
        json!({"state_format":2,"enabled_owners":["bootstrap"]}),
        json!({"state_format":3,"enabled_owners":[]}),
        json!({"state_format":3,"enabled_owners":["bootstrap","bootstrap"]}),
        json!({"state_format":3,"enabled_owners":["planning","bootstrap"]}),
        json!({"state_format":3,"enabled_owners":["unknown"]}),
        json!({"state_format":3}),
    ] {
        assert!(CurrentProfile::from_json(&serde_json::to_vec(&profile).unwrap()).is_err());
    }
    for key in [
        "payload_version",
        "profile",
        "operation_address",
        "route",
        "request_fingerprint",
        "before_roots",
        "after_roots",
        "deltas",
        "first_result",
    ] {
        let mut missing = valid.clone();
        missing.as_object_mut().unwrap().remove(key);
        assert!(decode(&missing).is_err(), "{key}");
    }
    for pointer in [
        "",
        "/profile",
        "/operation_address",
        "/operation_address/operation",
        "/before_roots",
        "/after_roots/0",
        "/deltas/0",
    ] {
        let mut unknown = valid.clone();
        unknown
            .pointer_mut(pointer)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("unexpected".into(), json!(true));
        assert!(decode(&unknown).is_err(), "{pointer}");
    }
    for (field, bad) in [
        ("payload_version", json!(2)),
        ("operation_address", Value::Null),
        ("after_roots", json!([])),
        ("after_roots", json!([{"owner":"planning","root":root}])),
        ("deltas", json!([])),
        (
            "deltas",
            json!([{"owner":"bootstrap","delta_version":3,"payload":{}},{"owner":"bootstrap","delta_version":3,"payload":{}}]),
        ),
    ] {
        let mut value = valid.clone();
        value[field] = bad;
        assert!(decode(&value).is_err(), "{field}");
    }
    let mut continuation = valid.clone();
    continuation["before_roots"] = json!({"kind":"initialized","roots":valid["after_roots"]});
    let delta = decode(&continuation).unwrap();
    assert!(
        delta
            .validate_against(&CurrentProfile::bootstrap(), Some(&genesis.after_roots))
            .is_ok()
    );
    let mut wrong_before = genesis.after_roots.clone();
    wrong_before[0].root =
        keelume_model::Sha256Digest::new(format!("sha256:{}", "2".repeat(64))).unwrap();
    assert!(
        delta
            .validate_against(&CurrentProfile::bootstrap(), Some(&wrong_before))
            .is_err()
    );

    let mut multiple = continuation;
    multiple["profile"]["enabled_owners"] = json!(["bootstrap", "planning"]);
    multiple["before_roots"]["roots"]
        .as_array_mut()
        .unwrap()
        .push(json!({"owner":"planning","root":root}));
    multiple["after_roots"]
        .as_array_mut()
        .unwrap()
        .push(json!({"owner":"planning","root":root}));
    assert!(decode(&multiple).is_ok());
    multiple["after_roots"][1]["root"] = json!(format!("sha256:{}", "3".repeat(64)));
    assert!(decode(&multiple).is_err()); // untouched owner root cannot change.
    let bytes = serde_json::to_string(&valid).unwrap();
    let duplicate = bytes.replacen(
        "\"state_format\":3",
        "\"state_format\":3,\"state_format\":3",
        1,
    );
    assert_ne!(duplicate, bytes);
    assert!(CurrentEventPayload::from_json(duplicate.as_bytes()).is_err());
}

#[test]
fn current_v2_owner_value_transport_preserves_raw_schema_and_payload_rejections() {
    use keelume_model::current::OwnerState;
    use serde_json::json;

    let valid = json!({
        "owner":"bootstrap",
        "state_version":2,
        "root":format!("sha256:{}", "1".repeat(64)),
        "payload":{"z":{"y":1,"a":2},"a":[{"z":3,"a":4}],"opaque":true}
    });
    let decode = |value: &serde_json::Value| {
        let original = OwnerState::from_json(&serde_json::to_vec(value).unwrap());
        let parsed = OwnerState::from_value(value.clone());
        assert_eq!(original, parsed);
        original
    };
    let state = decode(&valid).unwrap();
    assert_eq!(state.payload.as_value(), &valid["payload"]);
    assert_eq!(
        state.payload.as_bytes(),
        br#"{"a":[{"a":4,"z":3}],"opaque":true,"z":{"a":2,"y":1}}"#
    );
    for serialized in [
        serde_json::to_vec(&state.payload).unwrap(),
        serde_json::to_vec(state.payload.as_value()).unwrap(),
        serde_json::to_vec(&state.payload.value()).unwrap(),
    ] {
        assert_eq!(serialized, state.payload.as_bytes());
    }
    for key in ["owner", "state_version", "root", "payload"] {
        let mut missing = valid.clone();
        missing.as_object_mut().unwrap().remove(key);
        assert!(decode(&missing).is_err(), "{key}");
    }
    for (field, replacement) in [
        ("owner", json!("unknown")),
        ("state_version", json!(0)),
        ("root", json!("not-a-digest")),
        ("payload", json!([])),
        ("payload", json!({"number":1.5})),
    ] {
        let mut invalid = valid.clone();
        invalid[field] = replacement;
        assert!(decode(&invalid).is_err(), "{field}");
    }
    let mut unknown = valid.clone();
    unknown["unexpected"] = json!(true);
    assert!(decode(&unknown).is_err());
    let bytes = serde_json::to_string(&valid).unwrap();
    let duplicate = bytes.replacen("\"opaque\":true", "\"opaque\":true,\"opaque\":true", 1);
    assert_ne!(duplicate, bytes);
    assert_eq!(
        OwnerState::from_json(duplicate.as_bytes())
            .unwrap_err()
            .code,
        ErrorCode::InvalidJson
    );
}

#[test]
fn retirement_envelope_binds_the_prior_cut_without_a_future_event_reference() {
    use keelume_model::canonical::{CanonicalPayload, ContentRefV1};
    use keelume_model::current::{
        BeforeRoots, CurrentEventBodyV1, CurrentEventEnvelopeV1, CurrentEventPayload,
        CurrentRetirementTransitionV1,
    };
    use keelume_model::{
        CanonicalEventCutV1, DeclaredRef, GenerationId, Sha256Digest, ValidatedText,
    };
    let d = |c: char| Sha256Digest::new(format!("sha256:{}", c.to_string().repeat(64))).unwrap();
    let logical = CurrentEventPayload::from_json(
        &serde_json::to_vec(&serde_json::json!({
            "payload_version":3,"profile":{"state_format":3,"enabled_owners":["bootstrap"]},
            "operation_address":{"namespace":"public","operation":{
                "generation_id":d('a'),"operation_epoch":1,"operation_id":d('b')}},
            "route":"history_retire","request_fingerprint":d('c'),
            "before_roots":{"kind":"initialized","roots":[{"owner":"bootstrap","root":d('a')}]},
            "after_roots":[{"owner":"bootstrap","root":d('b')}],
            "deltas":[{"owner":"bootstrap","delta_version":3,"payload":{"retired_through":1}}],
            "first_result":{"operation_epoch":2}
        }))
        .unwrap(),
    )
    .unwrap();
    let body = logical.to_body_payload().unwrap();
    let body_ref = ContentRefV1::new(d('d'), body.as_bytes().len() as u64).unwrap();
    let source = CanonicalEventCutV1 {
        sequence: 10,
        event_digest: Some(d('e')),
        encoded_byte_count: 4096,
    };
    let transition = CurrentRetirementTransitionV1::new(source.clone(), d('f')).unwrap();
    let envelope =
        CurrentEventEnvelopeV1::new_retirement(&logical, body_ref.clone(), transition.clone())
            .unwrap();
    let wire = envelope.to_payload().unwrap();
    assert_eq!(wire.as_value()["retirement"]["source"]["sequence"], 10);
    assert_eq!(
        wire.as_value()["retirement"]["base_digest"],
        serde_json::json!(d('f'))
    );
    assert_eq!(
        CurrentEventEnvelopeV1::from_payload(&wire).unwrap(),
        envelope
    );
    assert_eq!(
        envelope
            .resolve_body(CurrentEventBodyV1::from_payload(&body).unwrap())
            .unwrap(),
        logical
    );
    let mut event = keelume_model::event::StoredEvent {
        schema_version: 1,
        protocol: keelume_model::NG_PROTOCOL.into(),
        generation_id: GenerationId::new(d('a').as_str()).unwrap(),
        sequence: 11,
        previous_digest: source.event_digest.clone(),
        operation_id: d('b'),
        draft_digest: d('c'),
        actor: DeclaredRef::new("maintainer").unwrap(),
        action: ValidatedText::new("RetirementCommitted").unwrap(),
        subjects: vec![],
        artifacts: vec![],
        payload: wire.clone(),
        event_digest: d('d'),
    };
    envelope.validate_event_identity(&event).unwrap();
    event.sequence = 12;
    assert!(envelope.validate_event_identity(&event).is_err());
    event.sequence = 11;
    event.previous_digest = Some(d('a'));
    assert!(envelope.validate_event_identity(&event).is_err());
    let mut invalid = logical.clone();
    invalid.before_roots = BeforeRoots::Uninitialized;
    assert!(
        CurrentEventEnvelopeV1::new_retirement(&invalid, body_ref.clone(), transition.clone())
            .is_err()
    );
    invalid = logical.clone();
    invalid.route = ValidatedText::new("attempt_checkpoint").unwrap();
    assert!(CurrentEventEnvelopeV1::new_retirement(&invalid, body_ref, transition).is_err());
    for (field, value) in [
        ("sequence", serde_json::json!(0)),
        ("sequence", serde_json::json!(u64::MAX)),
        ("event_digest", serde_json::json!(null)),
        ("encoded_byte_count", serde_json::json!(0)),
    ] {
        let mut wrong = wire.value();
        wrong["retirement"]["source"][field] = value;
        assert!(
            CurrentEventEnvelopeV1::from_payload(&CanonicalPayload::from_value(wrong).unwrap())
                .is_err()
        );
    }
    // No E coordinate or digest may be smuggled into the C/B declaration.
    let mut circular = wire.value();
    circular["retirement"]["event_digest"] = serde_json::json!(d('d'));
    assert!(
        CurrentEventEnvelopeV1::from_payload(&CanonicalPayload::from_value(circular).unwrap())
            .is_err()
    );
    let mut null = wire.value();
    null["retirement"] = serde_json::json!(null);
    assert!(
        CurrentEventEnvelopeV1::from_payload(&CanonicalPayload::from_value(null).unwrap()).is_err()
    );
}

#[test]
fn current_event_envelope_and_single_body_preserve_complete_logical_payload() {
    use keelume_model::canonical::{CanonicalPayload, ContentRefV1};
    use keelume_model::current::{CurrentEventBodyV1, CurrentEventEnvelopeV1, CurrentEventPayload};
    let digest = format!("sha256:{}", "a".repeat(64));
    let logical = CurrentEventPayload::from_json(
        &serde_json::to_vec(&serde_json::json!({
            "payload_version":3,"profile":{"state_format":3,"enabled_owners":["bootstrap"]},
            "operation_address":{"namespace":"public","operation":{
                "generation_id":digest,"operation_epoch":1,"operation_id":digest}},
            "route":"project_init","request_fingerprint":digest,
            "before_roots":{"kind":"uninitialized"},
            "after_roots":[{"owner":"bootstrap","root":digest}],
            "deltas":[{"owner":"bootstrap","delta_version":3,"payload":{"value":"original"}}],
            "first_result":{"answer":"original"}
        }))
        .unwrap(),
    )
    .unwrap();
    let body = logical.to_body_payload().unwrap();
    assert_eq!(body.as_value().as_object().unwrap().len(), 2);
    assert_eq!(body.as_value()["first_result"]["answer"], "original");
    let reference = ContentRefV1::new(
        keelume_model::Sha256Digest::new(digest).unwrap(),
        body.as_bytes().len() as u64,
    )
    .unwrap();
    let envelope = CurrentEventEnvelopeV1::new(&logical, reference).unwrap();
    let wire = envelope.to_payload().unwrap();
    assert_eq!(wire.as_value()["wire_version"], 1);
    assert_eq!(wire.as_value()["payload_version"], 3);
    assert!(wire.as_value().get("deltas").is_none());
    assert!(wire.as_value().get("first_result").is_none());
    assert!(wire.as_value().get("retirement").is_none());
    assert_eq!(
        CurrentEventEnvelopeV1::from_payload(&wire).unwrap(),
        envelope
    );
    assert_eq!(
        envelope
            .resolve_body(CurrentEventBodyV1::from_payload(&body).unwrap())
            .unwrap(),
        logical
    );
    assert!(CurrentEventPayload::from_payload(&wire).is_err());
    assert!(CurrentEventEnvelopeV1::from_payload(&logical.to_payload().unwrap()).is_err());
    for field in [
        "wire_version",
        "payload_version",
        "profile",
        "operation_address",
        "route",
        "request_fingerprint",
        "before_roots",
        "after_roots",
        "body",
    ] {
        let mut missing = wire.value();
        missing.as_object_mut().unwrap().remove(field);
        assert!(
            CurrentEventEnvelopeV1::from_payload(&CanonicalPayload::from_value(missing).unwrap())
                .is_err()
        );
    }
    for (field, value) in [
        ("wire_version", serde_json::json!(2)),
        ("payload_version", serde_json::json!(4)),
        ("unknown", serde_json::json!(null)),
    ] {
        let mut wrong = wire.value();
        wrong[field] = value;
        assert!(
            CurrentEventEnvelopeV1::from_payload(&CanonicalPayload::from_value(wrong).unwrap())
                .is_err()
        );
    }
    for value in [
        serde_json::json!({"deltas":[]}),
        serde_json::json!({"first_result":{}}),
        serde_json::json!({"deltas":[],"first_result":{},"extra":0}),
    ] {
        assert!(
            CurrentEventBodyV1::from_payload(&CanonicalPayload::from_value(value).unwrap())
                .is_err()
        );
    }
    let mut wrong = body.value();
    wrong["deltas"][0]["owner"] = serde_json::json!("planning");
    assert!(
        envelope
            .resolve_body(
                CurrentEventBodyV1::from_payload(&CanonicalPayload::from_value(wrong).unwrap())
                    .unwrap()
            )
            .is_err()
    );
}

#[test]
fn responsibility_v2_requires_explicit_use_and_purpose_declarations() {
    use keelume_model::PlanResponsibilityContractV1;
    let valid = json!({"version":2,"definitions":[{"id":"consumer","owner_work_package_id":"T",
        "required_support":{"kind":"work_packages","work_package_ids":[]},"source_refs":[{"kind":"goal"}]}],
        "guarantee_uses":[{"consumer_work_package_id":"T","consumer_definition":"consumer",
            "provider_work_package_id":"U","provider_definition":"provider","source_refs":[{"kind":"requirement","requirement_id":"R"}]}],
        "source_document_roles":[{"source":{"kind":"other","locator":"fixture://normative","observed_digest":null},
            "purpose":"normative","source_refs":[{"kind":"goal"}]}]});
    let parsed = PlanResponsibilityContractV1::from_json_v1(&bytes(valid.clone())).unwrap();
    assert_eq!(serde_json::to_value(parsed).unwrap(), valid);
    for field in ["guarantee_uses", "source_document_roles"] {
        let mut absent = valid.clone();
        absent.as_object_mut().unwrap().remove(field);
        assert!(PlanResponsibilityContractV1::from_json_v1(&bytes(absent)).is_err());
        let mut null = valid.clone();
        null[field] = Value::Null;
        assert!(PlanResponsibilityContractV1::from_json_v1(&bytes(null)).is_err());
    }
    for (pointer, value) in [
        ("/version", json!(3)),
        ("/version", json!(1)),
        (
            "/guarantee_uses/0/consumer_work_package_id",
            json!("bad/work_package"),
        ),
        ("/source_document_roles/0/purpose", json!("optional")),
    ] {
        let mut bad = valid.clone();
        *bad.pointer_mut(pointer).unwrap() = value;
        assert!(
            PlanResponsibilityContractV1::from_json_v1(&bytes(bad)).is_err(),
            "{pointer}"
        );
    }
    let mut empty = valid;
    empty["guarantee_uses"] = json!([]);
    empty["source_document_roles"] = json!([]);
    assert!(PlanResponsibilityContractV1::from_json_v1(&bytes(empty)).is_ok());
}
