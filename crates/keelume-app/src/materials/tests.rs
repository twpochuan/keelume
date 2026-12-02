use super::text::digest;
use super::*;
use crate::host_config::HostV1;
use std::path::Path;

fn operation(value: u64) -> String {
    format!("sha256:{value:064x}")
}
fn input(host: HostV1, id: u64, path: &str, text: &str) -> Value {
    json!({"protocol":"keelume/1","schema_version":1,"host":host,"operation_id":operation(id),
        "path":path,"action":"create","text":text})
}
#[test]
fn materials_requests_are_strict_and_bind_complete_original() {
    let value = input(
        HostV1::Codex,
        1,
        ".keelume/materials/work/current.md",
        "text",
    );
    let request =
        MaterialsWriteRequestV1::from_json_v1(&serde_json::to_vec_pretty(&value).unwrap()).unwrap();
    assert_eq!(
        request.original,
        canonicalize_json_value_v1(&value).unwrap()
    );
    assert_eq!(request.digest, digest(&request.original));
    assert_eq!(
        serde_json::from_slice::<Value>(&request.original).unwrap()["host"],
        "codex"
    );
    for (key, bad) in [
        ("protocol", json!("cpbn-ng/1")),
        ("schema_version", json!(2)),
        ("host", json!("other")),
        ("path", json!("../outside")),
        ("action", json!("remove")),
        ("generation_id", json!("invented")),
        ("expected_content_sha256", Value::Null),
    ] {
        let mut altered = value.clone();
        altered[key] = bad;
        assert!(
            MaterialsWriteRequestV1::from_json_v1(&serde_json::to_vec(&altered).unwrap()).is_err(),
            "{key}"
        );
    }
    let duplicate = serde_json::to_string(&value)
        .unwrap()
        .replacen('{', r#"{"host":"codex","#, 1);
    assert!(MaterialsWriteRequestV1::from_json_v1(duplicate.as_bytes()).is_err());
    let mut replace = value.clone();
    replace["action"] = json!("replace");
    assert!(MaterialsWriteRequestV1::from_json_v1(&serde_json::to_vec(&replace).unwrap()).is_err());
    replace["expected_content_sha256"] = json!(digest(b"before"));
    assert!(MaterialsWriteRequestV1::from_json_v1(&serde_json::to_vec(&replace).unwrap()).is_ok());
    let read = json!({"protocol":"keelume/1","schema_version":1,"host":"codex","path":".keelume/materials/work/current.md"});
    let typed = MaterialsReadRequestV1::from_json_v1(&serde_json::to_vec(&read).unwrap()).unwrap();
    assert_eq!(typed.path.as_str(), ".keelume/materials/work/current.md");
    let duplicate = serde_json::to_string(&read)
        .unwrap()
        .replacen('{', r#"{"host":"codex","#, 1);
    assert!(MaterialsReadRequestV1::from_json_v1(duplicate.as_bytes()).is_err());
    let mut outside = read;
    outside["path"] = json!("../outside");
    assert!(MaterialsReadRequestV1::from_json_v1(&serde_json::to_vec(&outside).unwrap()).is_err());
}

#[test]
fn material_read_selections_are_constraints_not_root_overrides() {
    let selected = selected_read_request(
        HostV1::Codex,
        Path::new("/selected/project"),
        ".keelume/materials/reports/v1.md",
        Some(&digest(b"complete")),
    );
    let request =
        MaterialsReadRequestV1::from_json_v1(&serde_json::to_vec(&selected).unwrap()).unwrap();
    assert_eq!(
        request.expected_canonical_root.as_deref(),
        Some(Path::new("/selected/project"))
    );
    assert_eq!(request.expected_content_sha256, Some(digest(b"complete")));
    let mut unselected = selected.clone();
    unselected.as_object_mut().unwrap().remove("host");
    assert!(
        MaterialsReadRequestV1::from_json_v1(&serde_json::to_vec(&unselected).unwrap()).is_err()
    );

    for (key, bad) in [
        ("host", Value::Null),
        ("host", json!("unsupported")),
        ("expected_canonical_root", Value::Null),
        ("expected_canonical_root", json!("relative")),
        ("expected_content_sha256", Value::Null),
        ("expected_content_sha256", json!("not-a-digest")),
    ] {
        let mut invalid = selected.clone();
        invalid[key] = bad;
        assert!(
            MaterialsReadRequestV1::from_json_v1(&serde_json::to_vec(&invalid).unwrap()).is_err(),
            "{key}"
        );
    }
}

#[test]
fn historical_work_reopens_its_exact_public_report_with_current_authorization() {
    let project = json!({"project_id":"HISTORICAL","generation_id":operation(8)});
    let path = keelume_model::RepoRelativePath::new(".keelume/materials/work/earlier.md").unwrap();
    let report_path = ".keelume/materials/reports/result.md";
    let content = operation(12);
    let material = json!({"path":report_path,"content_sha256":content});
    let record = json!({"project":project,"path":path,"local_changes":[operation(21)],
        "reports":[{"author_reference":"reviewer/original","material":material}]});
    let text = format!("{}{}", super::project_work::HEADER, record);
    let read = json!({"authorization":{"kind":"local_project_owner","ordinary_checkout":"/sample"},
        "path":path,"expected_workspace_sha256":operation(30),"expected_content_sha256":operation(31)});
    let view = super::project_work::historical_work(&path, &text, &project, &read).unwrap();
    let entry = &view["report_originals"][0];
    assert_eq!(entry["author_reference"], "reviewer/original");
    assert_eq!(entry["material"], material);
    let mut report_read = read.clone();
    report_read["path"] = json!(report_path);
    report_read["expected_content_sha256"] = json!(content);
    assert_eq!(entry["next_requests"]["read"], report_read);
    assert_eq!(view["private_originals"], json!([operation(21)]));
    assert_eq!(view["executed"], false);
    let mut other = project;
    other["generation_id"] = json!(operation(45));
    assert!(super::project_work::historical_work(&path, &text, &other, &read).is_err());
}

#[test]
fn native_destinations_cannot_prepare_a_new_disclosure() {
    for destination in [
        json!({"kind":"herdr","host":"codex","request":{}}),
        json!({"kind":"same_host","host":"claude","recipient":"old-receiver"}),
    ] {
        let delivery = json!({"kind":"deliver","destination":destination,
            "purpose":"review","choice_digest":operation(42)});
        assert!(serde_json::from_value::<DisclosureAction>(delivery).is_err());
    }
    let ordinary = json!({"kind":"deliver","purpose":"review","choice_digest":operation(42),
        "destination":{"kind":"public","relative_path":"excerpt.md",
        "checkout":{"delivery_root":"/selected/checkout","recipient":"named-reader"}}});
    assert!(serde_json::from_value::<DisclosureAction>(ordinary.clone()).is_ok());
    let mut legacy_preparation = ordinary;
    for choice in [false, true] {
        legacy_preparation["retain_preparation"] = json!(choice);
        assert!(serde_json::from_value::<DisclosureAction>(legacy_preparation.clone()).is_ok());
    }
    legacy_preparation["retain_preparation"] = json!("false");
    assert!(serde_json::from_value::<DisclosureAction>(legacy_preparation).is_err());
}

#[test]
fn local_work_retains_the_reason_and_evidence_for_each_producer() {
    let project = keelume_model::ProjectId::new("REWORK").unwrap();
    for (kind, producer) in [
        ("workset_boundary_recurrence", "managed-architecture-driver"),
        ("repeated_full_verification", "managed-node-runner/1"),
    ] {
        let signal = json!({
            "kind":kind, "generation_id":operation(1), "status":"recurring",
            "candidate_commit":"1111111111111111111111111111111111111111",
            "observations":[{"operation_id":operation(2)},{"operation_id":operation(3)}],
            "evidence_limits":["Local producer originals only."],
            "decision":"Which original should the maintainer inspect?",
            "work_path":".keelume/materials/work/rework/observed.md"
        });
        let output = super::project_work::rework::render_work(&project, &signal).unwrap();
        let public = output.as_json();
        let material = &public["material"];
        let text = material["text"].as_str().unwrap();
        let work: Value = serde_json::from_str(text).unwrap();
        assert_eq!(work, public["work"]);
        assert_eq!(material["content_sha256"], json!(digest(text.as_bytes())));
        assert_eq!(work["attribution"]["producer"], producer);
        assert_eq!(work["source"], signal);
        assert_eq!(work["decision"]["state"], "pending");
        assert_eq!(work["decision"]["question"], signal["decision"]);
        assert_eq!(work["evidence_limits"], signal["evidence_limits"]);
        assert_eq!(public["write_authorized"], false);
    }
}
