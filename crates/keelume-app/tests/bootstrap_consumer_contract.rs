use std::{fs, path::Path, process::Command};

use keelume_app::{
    OpenRequest,
    project_bootstrap::{BootstrapRequest, initialize},
    recovery,
};
use serde_json::json;

#[test]
fn opaque_bootstrap_and_doctor_need_no_domain_or_storage_handles() {
    let root = tempfile::tempdir().unwrap();
    git(root.path(), &["init", "-q"]);
    git(
        root.path(),
        &[
            "-c",
            "user.name=App consumer",
            "-c",
            "user.email=app@example.invalid",
            "commit",
            "--allow-empty",
            "-q",
            "-m",
            "base",
        ],
    );
    let roots = OpenRequest {
        canonical_root: root.path().to_owned(),
        implementation_root: root.path().to_owned(),
    };
    let raw = json!({
        "schema_version": 2, "protocol": "keelume/1",
        "generation_id": null, "operation_epoch": null,
        "project": {"schema_version": 1, "id": "P", "name": "Project P"},
        "markdown_body": "# P",
        "actor_reference": "app-consumer", "provenance": [],
        "operation_id": format!("sha256:{}", "1".repeat(64)),
    });
    let bytes = serde_json::to_vec(&raw).unwrap();
    let output = initialize(roots.clone(), BootstrapRequest::from_json(&bytes).unwrap()).unwrap();
    assert_eq!(output.as_json()["project_id"], "P");
    assert_eq!(output.as_json()["event"]["sequence"], 1);
    assert_eq!(serde_json::to_value(&output).unwrap(), *output.as_json());
    let before = current_segment_snapshot(root.path());
    let retry = initialize(roots.clone(), BootstrapRequest::from_json(&bytes).unwrap()).unwrap();
    assert_eq!(retry.as_json(), output.as_json());
    assert_eq!(current_segment_snapshot(root.path()), before);
    let inspection = recovery::inspect(root.path()).unwrap();
    assert_eq!(inspection.as_json()["authority"]["last_sequence"], 1);
    assert_eq!(current_segment_snapshot(root.path()), before);

    // The same consumer can inspect project and query outputs using only App
    // requests. No Engine/Store/Git handles or domain types are required.
    let status = keelume_app::project::status(roots.clone()).unwrap();
    assert_eq!(status.as_json()["project"]["id"], "P");
    assert_eq!(status.as_json()["operation_epoch"], 1);
    assert_eq!(status.as_json()["read_prefix"]["last_sequence"], 1);
    assert_eq!(
        status.as_json()["generation_id"],
        output.as_json()["generation_id"]
    );
    assert_eq!(status.as_json()["receipt"], *output.as_json());
    assert_eq!(
        status.as_json()["profile"],
        json!({"state_format":3,"enabled_owners":["bootstrap","planning","review","work_package","attempt","finding","evidence","release"]})
    );
    assert_eq!(
        status.as_json()["current_owner_versions"],
        json!([
            {"owner":"bootstrap","state_version":3},
            {"owner":"planning","state_version":6},
            {"owner":"review","state_version":3},
            {"owner":"work_package","state_version":8},
            {"owner":"attempt","state_version":4},
            {"owner":"finding","state_version":4},
            {"owner":"evidence","state_version":1},
            {"owner":"release","state_version":2}
        ])
    );
    assert_eq!(status.as_json()["capabilities"]["planning"], "current_v2");
    assert_eq!(
        status.as_json()["capabilities"]["planning_issues"],
        "record_change_read_current_v1"
    );
    assert_eq!(
        status.as_json()["capabilities"]["issue_gate"],
        "approval_pass_release_current_v1"
    );
    assert_eq!(status.as_json()["capabilities"]["review"], "current_v2");
    for owner in ["plan_approval_selection", "work_package"] {
        assert_eq!(status.as_json()["capabilities"][owner], "current_v2");
    }
    assert_eq!(
        status.as_json()["capabilities"]["attempt"],
        "review_resume_current_v3"
    );
    assert_eq!(
        status.as_json()["capabilities"]["attempt_review"],
        "current_v3"
    );
    assert_eq!(
        status.as_json()["capabilities"]["attempt_resume"],
        "current_v2"
    );
    assert_eq!(
        status.as_json()["capabilities"]["evidence"],
        "controlled_run_current_v1"
    );
    assert_eq!(
        status.as_json()["capabilities"]["finding"],
        "record_link_resolve_invalidate_current_v4"
    );
    assert_eq!(status.as_json()["capabilities"]["postreview"], "current_v2");
    assert_eq!(status.as_json()["capabilities"]["release"], "current_v1");
    use keelume_app::attempt::{AttemptReadRequestV1, AttemptReadV1};
    use keelume_app::evidence::{EvidenceReadV1, VerificationPlanRequestV1};
    use keelume_app::query::{QueryRequestV1, QuerySessionV1};
    assert_eq!(
        QuerySessionV1::open(roots.clone())
            .err()
            .expect("aggregate profile is unavailable")
            .code(),
        "not_yet_migrated"
    );
    let active = keelume_app::read_view::ReadView::acquire(
        roots.clone(),
        keelume_app::read_view::CurrentReadDemand::Active,
    )
    .unwrap();
    assert_eq!(active.active().unwrap()["attempts"], json!([]));
    assert_eq!(active.active().unwrap()["write_authorized"], false);
    assert_eq!(active.version(), active.refresh().unwrap().version());
    assert_eq!(current_segment_snapshot(root.path()), before);
    assert!(
        QueryRequestV1::why_json_v1(br#"{"schema_version":2,"claim":{"kind":"project"}}"#).is_err()
    );
    let valid = keelume_app::project::validate(roots.clone()).unwrap();
    assert_eq!(valid.as_json()["valid"], true);
    assert_eq!(
        valid.as_json()["operation_epoch"],
        status.as_json()["operation_epoch"]
    );
    assert_eq!(
        valid.as_json()["profile"],
        json!({"state_format":3,"enabled_owners":["bootstrap","planning","review","work_package","attempt","finding","evidence","release"]})
    );
    assert!(valid.as_json().get("selected_plan").is_none());
    let read_bytes = br#"{"schema_version":1,"work_package_id":"T-1"}"#;
    for kind in [AttemptReadV1::Current, AttemptReadV1::History] {
        assert_eq!(
            keelume_app::attempt::read(
                roots.clone(),
                AttemptReadRequestV1::from_json_v1(kind, read_bytes).unwrap()
            )
            .err()
            .expect("Attempt unavailable")
            .code(),
            "not_yet_migrated"
        );
    }
    let evidence_before = canonical_snapshot(root.path());
    let evidence = keelume_app::evidence::read(roots.clone(), EvidenceReadV1::Current).unwrap();
    assert_eq!(evidence.as_json()["kind"], "evidence_current");
    assert_eq!(
        evidence.as_json()["generation_id"],
        output.as_json()["generation_id"]
    );
    assert_eq!(evidence.as_json()["project_id"], "P");
    assert_eq!(
        evidence.as_json()["source_cut"],
        json!({"sequence":1,"event_digest":output.as_json()["event"]["event_digest"]})
    );
    assert_eq!(evidence.as_json()["runs"], json!([]));
    assert_eq!(evidence.as_json()["write_authorized"], false);
    assert_eq!(canonical_snapshot(root.path()), evidence_before);
    assert_eq!(current_segment_snapshot(root.path()), before);
    assert_eq!(
        keelume_app::evidence::read(roots.clone(), EvidenceReadV1::History)
            .err()
            .expect("legacy Evidence History remains unavailable")
            .code(),
        "not_yet_migrated"
    );
    assert_eq!(
        keelume_app::release::read(roots.clone(), keelume_app::release::ReleaseReadV1::History)
            .err()
            .expect("Release unavailable")
            .code(),
        "not_yet_migrated"
    );
    assert!(
        AttemptReadRequestV1::from_json_v1(
            AttemptReadV1::Current,
            br#"{"schema_version":1,"work_package_id":""}"#
        )
        .is_err()
    );
    assert!(
        VerificationPlanRequestV1::from_json_v1(
            br#"{"schema_version":2,"work_package_id":"T-1","attempt_id":"A-1","inputs":[]}"#
        )
        .is_err()
    );
    assert_eq!(current_segment_snapshot(root.path()), before);

    let mut wrong = raw;
    wrong["extra"] = json!(true);
    let error = BootstrapRequest::from_json(&serde_json::to_vec(&wrong).unwrap()).unwrap_err();
    assert_eq!(error.source_kind().as_str(), "cli");
    assert_eq!(error.code(), "invalid_request");
}

#[test]
fn unavailable_aggregate_entries_refuse_before_opening_a_workspace() {
    use keelume_app::query::QuerySessionV1;
    use keelume_app::read_view::{
        BatchReadDemand, BatchReadView, CapsuleReadDemand, ControlledEvidenceReadDemandV1,
        CurrentExecutionReadSelectorV1, CurrentReadDemand, EffectiveReadView, ReadVersion,
        ReadView, ReleaseReadDemand,
    };

    let parent = tempfile::tempdir().unwrap();
    let missing = parent.path().join("absent");
    let roots = OpenRequest {
        canonical_root: missing.clone(),
        implementation_root: missing.clone(),
    };
    let aggregate = ReadVersion::acquire(roots.clone()).unwrap_err();
    assert_eq!(aggregate.code(), "not_yet_migrated");
    assert_eq!(aggregate.stage(), Some("contract_admission"));
    let expected = serde_json::to_value(aggregate).unwrap();
    for open in [
        QuerySessionV1::open,
        QuerySessionV1::open_current,
        QuerySessionV1::open_pages,
        QuerySessionV1::open_effective,
        QuerySessionV1::open_release,
    ] {
        let refusal = open(roots.clone()).err().expect("aggregate session");
        assert_eq!(serde_json::to_value(refusal).unwrap(), expected);
    }
    for refusal in [
        EffectiveReadView::acquire(roots.clone()).unwrap_err(),
        ReadView::acquire(roots.clone(), CurrentReadDemand::Summary).unwrap_err(),
        BatchReadView::acquire(roots.clone(), BatchReadDemand::default()).unwrap_err(),
    ] {
        assert_eq!(serde_json::to_value(refusal).unwrap(), expected);
    }
    let mut mixed = BatchReadDemand {
        effective: true,
        capsule: Some(CapsuleReadDemand::CurrentExecution(
            CurrentExecutionReadSelectorV1 {
                generation: keelume_model::GenerationId::new(format!("sha256:{}", "1".repeat(64)))
                    .unwrap(),
                project: keelume_model::ProjectId::new("P").unwrap(),
                actor: keelume_model::DeclaredRef::new("actor").unwrap(),
                attempt: keelume_model::AttemptId::new("A").unwrap(),
                expected_context_digest: None,
            },
        )),
        ..Default::default()
    };
    let refusal = BatchReadView::acquire(roots.clone(), mixed.clone()).unwrap_err();
    assert!(refusal.detail().contains("mixed execution context family"));
    mixed.controlled_evidence = Some(ControlledEvidenceReadDemandV1::default());
    let refusal = BatchReadView::acquire(roots.clone(), mixed.clone()).unwrap_err();
    assert_eq!(refusal.code(), "invalid_request");
    assert_eq!(refusal.detail(), "controlled Evidence demand is empty");
    mixed.release = Some(ReleaseReadDemand::Current);
    let refusal = BatchReadView::acquire(roots, mixed).unwrap_err();
    assert_eq!(refusal.code(), "invalid_request");
    assert_eq!(refusal.detail(), "controlled Evidence demand is empty");
    assert!(!missing.exists());
}

#[test]
fn retired_source_reference_validates_wire_and_refuses_independently_of_transcript_contents() {
    use keelume_app::context::{self, ContextActionV1, ContextRequestV1};

    let temp = tempfile::tempdir().unwrap();
    let missing = temp.path().join("absent-project");
    let roots = OpenRequest {
        canonical_root: missing.clone(),
        implementation_root: missing.clone(),
    };
    let transcript = temp.path().join("native.jsonl");
    let mut request = json!({
        "schema_version": 1,
        "transmitter": {"session_id": "primary", "agent_id": null},
        "locator": {
            "kind": "codex_native", "transcript_path": transcript,
            "actor": {"session_id": "primary", "agent_id": "reviewer"},
            "metadata_digest": format!("sha256:{}", "1".repeat(64))
        },
        "purpose": {"kind": "actor_metadata"}
    });
    let decode = |value: &serde_json::Value| {
        ContextRequestV1::from_json_v1(
            ContextActionV1::SourceReference,
            &serde_json::to_vec(value).unwrap(),
        )
    };
    let execute = || context::execute(roots.clone(), decode(&request).unwrap()).unwrap_err();
    assert_eq!(execute().code(), "not_yet_migrated");
    fs::write(&transcript, b"invalid transcript bytes").unwrap();
    assert_eq!(execute().code(), "not_yet_migrated");
    assert!(!missing.exists());

    request["locator"]["transcript_path"] = json!("relative.jsonl");
    assert_eq!(decode(&request).err().unwrap().code(), "review_source_path");
}

#[test]
fn retired_recovery_decodes_participant_and_review_claims_and_rejects_extra_source_fields() {
    use keelume_app::attempt::mutation::{AttemptRecoveryRequestV1, recover};

    let temp = tempfile::tempdir().unwrap();
    let missing = temp.path().join("absent-project");
    let digest = format!("sha256:{}", "1".repeat(64));
    let actor = json!({"session_id": "primary", "agent_id": null});
    let mut request = json!({
        "schema_version": 3, "mode": "abort", "reason": "recovery",
        "operation_id": digest, "actor": actor, "project_id": "P", "attempt_id": "A-1",
        "expected_root": digest, "previous_binding_root": digest,
        "expected_authority_head": {"sequence": 0, "event_digest": digest}
    });
    let participation = json!({
        "kind": "participation", "participants": {
            "schema_version": 3, "contributors": [],
            "actor_source": {"kind": "codex_native", "relative_path": "missing.jsonl",
                "record_line": 1, "metadata_digest": digest, "record_digest": digest}
        }
    });
    let review = json!({
        "kind": "review", "review": {
            "reviewer": {"session_id": "primary", "agent_id": "reviewer"},
            "source": {"schema_version": 3, "kind": "codex_native", "relative_path": "missing.jsonl",
                "final_line": 2, "metadata_digest": digest, "report_digest": digest}
        }
    });
    for (source, nested_claim) in [
        (participation, "/source/participants/actor_source"),
        (review, "/source/review/source"),
    ] {
        request["source"] = source;
        let decode = |value: &serde_json::Value| {
            AttemptRecoveryRequestV1::from_json_v1(&serde_json::to_vec(value).unwrap())
        };
        let refusal = recover(&missing, decode(&request).unwrap()).unwrap_err();
        assert_eq!(refusal.code(), "not_yet_migrated");
        request.pointer_mut(nested_claim).unwrap()["executor"] = json!("injected");
        assert_eq!(decode(&request).err().unwrap().code(), "invalid_request");
    }
    assert!(!missing.exists());
}

fn git(root: &Path, args: &[&str]) {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn canonical_snapshot(
    root: &Path,
) -> std::collections::BTreeMap<std::path::PathBuf, Option<Vec<u8>>> {
    fn visit(
        root: &Path,
        path: &Path,
        result: &mut std::collections::BTreeMap<std::path::PathBuf, Option<Vec<u8>>>,
    ) {
        for entry in fs::read_dir(path).unwrap() {
            let path = entry.unwrap().path();
            let relative = path.strip_prefix(root).unwrap().to_owned();
            if path.is_dir() {
                result.insert(relative, None);
                visit(root, &path, result);
            } else {
                result.insert(relative, Some(fs::read(path).unwrap()));
            }
        }
    }
    let root = root.join(".keelume");
    let mut result = std::collections::BTreeMap::new();
    visit(&root, &root, &mut result);
    result
}

// Physical observation of this small disposable fixture, including rotation controls.
fn current_segment_snapshot(root: &std::path::Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(root.join(".keelume/segments-v1"))
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            (
                path.file_name().unwrap().to_str().unwrap().to_owned(),
                std::fs::read(path).unwrap(),
            )
        })
        .collect()
}
