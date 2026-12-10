use super::decode::{DecodeError, MAX_BYTES, MAX_DEPTH};
use super::{EvidenceReceipt, Report};
use alloc::{format, string::String, vec, vec::Vec};
use serde_json::{Value, json};

const RECEIPT: &str = include_str!("../../tests/golden/receipt-v1.json");
const REPORT: &str = include_str!("../../tests/golden/report-v1.json");

fn report_with(update: impl FnOnce(&mut Value)) -> Result<Report, DecodeError> {
    let mut value: Value = serde_json::from_str(REPORT).unwrap();
    update(&mut value);
    Report::from_json(&serde_json::to_vec(&value).unwrap())
}

#[test]
fn published_examples_round_trip_without_losing_unknown_counts_or_provenance() {
    let receipt = EvidenceReceipt::from_json(RECEIPT.as_bytes()).unwrap();
    let report = Report::from_json(REPORT.as_bytes()).unwrap();
    assert_eq!(
        serde_json::to_string_pretty(&receipt).unwrap(),
        RECEIPT.trim_end()
    );
    assert_eq!(
        serde_json::to_string_pretty(&report).unwrap(),
        REPORT.trim_end()
    );
    assert_eq!(report.exit_code(), 2);
}

#[test]
fn both_protocols_inspect_version_before_interpreting_schema_fields() {
    for raw in [
        r#"{"future_only":{"v":4},"schema_version":2}"#,
        r#"{"schema_version":99,"unknown":{"schema_version":1}}"#,
        r#"{"results":"a different type","schema_version":256}"#,
    ] {
        assert_eq!(
            EvidenceReceipt::from_json(raw.as_bytes()).err(),
            Some(DecodeError::UnsupportedVersion)
        );
        assert_eq!(
            Report::from_json(raw.as_bytes()).err(),
            Some(DecodeError::UnsupportedVersion)
        );
    }
    for raw in [
        r#"{"schema_version":1,"unknown":7}"#,
        r#"{"schema_version":1} null"#,
        r#"{"schema_version":"1"}"#,
        r#"{"schema_version":null}"#,
        r#"{"nested":{"schema_version":1}}"#,
    ] {
        assert!(EvidenceReceipt::from_json(raw.as_bytes()).is_err());
        assert!(Report::from_json(raw.as_bytes()).is_err());
    }
}

#[test]
fn duplicate_keys_are_seen_before_any_json_map_can_overwrite_them() {
    for raw in [
        r#"{"schema_version":1,"schema_version":2}"#,
        r#"{"x":[{"key":1,"\u006bey":2}],"schema_version":1}"#,
    ] {
        assert_eq!(
            Report::from_json(raw.as_bytes()).err(),
            Some(DecodeError::DuplicateKey)
        );
        assert_eq!(
            EvidenceReceipt::from_json(raw.as_bytes()).err(),
            Some(DecodeError::DuplicateKey)
        );
    }
    let invalid = RECEIPT.replace(
        "\"outcome\": \"pass\"",
        "\"outcome\": \"skip\", \"outcome\": \"pass\"",
    );
    assert_eq!(
        EvidenceReceipt::from_json(invalid.as_bytes()).err(),
        Some(DecodeError::DuplicateKey)
    );
}

#[test]
fn exact_byte_and_container_limits_apply_even_to_unrecognized_versions() {
    let mut bytes = Vec::from(REPORT.as_bytes());
    bytes.resize(MAX_BYTES, b' ');
    assert!(Report::from_json(&bytes).is_ok());
    bytes.push(b' ');
    assert_eq!(
        Report::from_json(&bytes).err(),
        Some(DecodeError::SizeLimit)
    );

    for (depth, error) in [
        (MAX_DEPTH, DecodeError::UnsupportedVersion),
        (MAX_DEPTH + 1, DecodeError::DepthLimit),
    ] {
        let value = format!(
            r#"{{"x":{}null{},"schema_version":2}}"#,
            "[".repeat(depth - 1),
            "]".repeat(depth - 1)
        );
        assert_eq!(Report::from_json(value.as_bytes()).err(), Some(error));
    }
}

#[test]
fn preview_receipts_cannot_supply_missing_provenance_by_default() {
    let preview = br#"{"schema_version":1,"policy_digest":"policy","tree_sha":"tree",
        "commit_sha":"commit","producer":"sample","results":[{"check_id":"example",
        "surface":"web","outcome":"pass","counts":{"passed":1,"failed":0,"skipped":0}}]}"#;
    assert!(EvidenceReceipt::from_json(preview).is_err());
    for field in [
        "execution_env",
        "raw_sha256",
        "run_id",
        "commit_sha",
        "tree_sha",
    ] {
        let mut value: Value = serde_json::from_str(RECEIPT).unwrap();
        value.as_object_mut().unwrap().remove(field);
        assert!(EvidenceReceipt::from_json(&serde_json::to_vec(&value).unwrap()).is_err());
    }
}

#[test]
fn conflict_preserves_both_witness_chains_and_overlap() {
    let edit = |v: &mut Value| {
        v["verdict"] = json!("CONFLICT");
        v["obligations"][0]["verdict"] = json!("CONFLICT");
        v["obligations"][0]["conflict"] = json!({
            "supporting_chain": ["EV-01","DEC-01"],
            "opposing_chain": ["EV-02"], "overlap": ["booking::limit"]
        });
    };
    let conflict = report_with(edit).unwrap();
    assert_eq!(conflict.exit_code(), 2);
    assert_eq!(
        conflict.obligations[0]
            .conflict
            .as_ref()
            .unwrap()
            .supporting_chain
            .len(),
        2
    );
    for key in ["supporting_chain", "opposing_chain", "overlap"] {
        assert!(
            report_with(|v| {
                edit(v);
                v["obligations"][0]["conflict"][key] = json!([]);
            })
            .is_err()
        );
    }
}

#[test]
fn observed_requires_explicit_unconfigured_non_release_check() {
    let observe = |v: &mut Value| {
        v["verdict"] = json!("OBSERVED");
        v["policy_digest"] = Value::Null;
        v["obligations"] = json!([]);
        v["allow_unconfigured"] = json!(true);
    };
    assert_eq!(report_with(observe).unwrap().exit_code(), 0);
    for (key, value) in [
        ("command", json!("release-check")),
        ("allow_unconfigured", json!(false)),
        ("policy_digest", json!("configured")),
    ] {
        assert!(
            report_with(|v| {
                observe(v);
                v[key] = value;
            })
            .is_err()
        );
    }
    assert!(
        report_with(|v| {
            observe(v);
            v["verdict"] = json!("PASS");
        })
        .is_err()
    );
}

#[test]
fn lower_level_breaches_cannot_be_hidden_by_a_passing_header() {
    assert!(report_with(|v| v["verdict"] = json!("PASS")).is_err());
    for (verdict, code) in [
        ("PASS", 0),
        ("VIOLATION", 1),
        ("INCOMPLETE", 2),
        ("CONFIG_ERROR", 3),
    ] {
        let report = report_with(|v| {
            v["verdict"] = json!(verdict);
            v["obligations"].as_array_mut().unwrap().truncate(1);
            v["obligations"][0]["verdict"] = json!(verdict);
        })
        .unwrap();
        assert_eq!(report.exit_code(), code);
    }
}

#[test]
fn invalid_fields_never_appear_in_diagnostics() {
    let canary = "PRIVATE_FIELD_CANARY";
    let mut input = String::from(RECEIPT);
    input = input.replace(
        "\"schema_version\": 1",
        &format!(r#""{canary}":true,"schema_version":1"#),
    );
    let err = EvidenceReceipt::from_json(input.as_bytes()).err().unwrap();
    assert_eq!(err.code(), "invalid_document");
    assert!(!format!("{err:?}").contains(canary));
    assert_eq!(
        EvidenceReceipt::from_json(&vec![b' '; MAX_BYTES + 1]).err(),
        Some(DecodeError::SizeLimit)
    );
}

#[test]
fn keyed_pass_needs_coherent_identity_witnesses_and_no_unresolved_gaps() {
    for (at, replacement) in [
        ("/tree_sha", json!("")),
        ("/policy_digest", json!("")),
        ("/obligations/0/obligation_id", json!(" ")),
        ("/obligations/0/surface", json!("")),
        (
            "/obligations/0/missing",
            json!([{"code":"missing_required_id","id":"booking::limit"}]),
        ),
        ("/obligations/0/evidence_refs", json!([])),
        ("/obligations/0/evidence_refs/0/tree_sha", json!("short")),
        (
            "/obligations/0/evidence_refs/0/observed_ids",
            json!(["another::case"]),
        ),
    ] {
        assert!(
            report_with(|v| {
                v["verdict"] = json!("PASS");
                v["obligations"].as_array_mut().unwrap().truncate(1);
                *v.pointer_mut(at).unwrap() = replacement;
            })
            .is_err()
        );
    }

    let mut report = Report::from_json(REPORT.as_bytes()).unwrap();
    report.obligations[0].evidence_refs[0].observed_ids.clear();
    assert!(serde_json::to_vec(&report).is_err());
    assert_eq!(report.exit_code(), 3);
}

#[test]
fn contradictory_measured_receipt_cannot_round_trip_as_a_pass() {
    let mut receipt = EvidenceReceipt::from_json(RECEIPT.as_bytes()).unwrap();
    receipt.results[0].counts.as_mut().unwrap().failed = Some(1);
    assert!(serde_json::to_vec(&receipt).is_err());
    let mut value: Value = serde_json::from_str(RECEIPT).unwrap();
    value["results"][0]["counts"]["failed"] = json!(1);
    assert!(EvidenceReceipt::from_json(&serde_json::to_vec(&value).unwrap()).is_err());
}

#[test]
fn release_pass_requires_a_committed_candidate_in_one_git_object_format() {
    let pass = |v: &mut Value| {
        v["command"] = json!("release-check");
        v["verdict"] = json!("PASS");
        v["obligations"].as_array_mut().unwrap().truncate(1);
    };
    for size in [40, 64] {
        let report = report_with(|v| {
            pass(v);
            v["commit_sha"] = json!("f".repeat(size));
            v["tree_sha"] = json!("b".repeat(size));
            let r = &mut v["obligations"][0]["evidence_refs"][0];
            r["commit_sha"] = json!("a".repeat(size));
            r["tree_sha"] = json!("b".repeat(size));
        })
        .unwrap();
        assert_eq!(report.exit_code(), 0);
    }
    for (at, bad) in [
        ("/commit_sha", Value::Null),
        ("/commit_sha", json!("a".repeat(64))),
        (
            "/obligations/0/evidence_refs/0/commit_sha",
            json!("a".repeat(64)),
        ),
    ] {
        assert!(
            report_with(|v| {
                pass(v);
                *v.pointer_mut(at).unwrap() = bad;
            })
            .is_err()
        );
    }
    let worktree = report_with(|v| {
        pass(v);
        v["command"] = json!("check");
        v["commit_sha"] = Value::Null;
        v["head"] = json!("WORKTREE");
    })
    .unwrap();
    assert_eq!(worktree.exit_code(), 0);
}
