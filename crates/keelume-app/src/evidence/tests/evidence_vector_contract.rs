use keelume_engine::{
    EvidenceErrorCodeV1, EvidenceErrorObjectV1, EvidenceErrorV1, EvidenceInputDeclarationV1,
};
use keelume_model::canonicalize_json_value_v1;
use sha2::{Digest, Sha256};

#[test]
fn evidence_canonical_bytes_roots_and_error_vectors() {
    let roots = [
        (
            r#"{"digest_kind":"keelume_evidence_procedure_v1","procedure":"cargo test -p keelume-engine --test evidence_contract","schema_version":1}"#,
            "sha256:ba0d96889cfb85eee232b1701de444664072c8c5e1084c76fbb4d410632bb72b",
        ),
        (
            r#"{"acceptance_slices":[{"id":"AC-01","requirement_ids":["R-012"],"scenario":"success","statement":"Evidence manifest is reusable only when compatible"}],"digest_kind":"keelume_evidence_obligation_v1","procedure":"cargo test -p keelume-engine --test evidence_contract","schema_version":1,"semantic_witness_roots":["sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"],"tier":"targeted","verification_acceptance_ids":["AC-01"],"verification_id":"V-01","work_package_id":"CPBN-012"}"#,
            "sha256:67d2d76f5bc2f6f3c2262fea3a54767ae3b0932e9af13898d5d59bbd7dbeb9c4",
        ),
        (
            r#"{"content_digest":"sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","digest_kind":"keelume_evidence_input_entry_v1","git_mode":33188,"git_object_id":"1111111111111111111111111111111111111111","path":"crates/keelume-engine/src/evidence/mod.rs","schema_version":1}"#,
            "sha256:711d06f3946f9815b68d08d42f7da10cabaea8520a1eb70da6e25b6d3a904ff8",
        ),
        (
            r#"{"digest_kind":"keelume_evidence_read_set_v1","external_input_roots":[],"input_entry_roots":["sha256:711d06f3946f9815b68d08d42f7da10cabaea8520a1eb70da6e25b6d3a904ff8"],"schema_version":1}"#,
            "sha256:6fffd15c70376956ef623e1da472c7d05054682b8dfb9441890502b023c0ac24",
        ),
        (
            r#"{"cargo_version":"cargo 1.91.0","digest_kind":"keelume_evidence_toolchain_v1","git_version":"git version 2.50.1","rust_host":"aarch64-apple-darwin","rust_llvm":"20.1.8","rust_release":"1.91.0","schema_version":1}"#,
            "sha256:9b8df63da3cd4f713f7eb810833e9ff377770489a0bcf9783c262fd1ee8986d4",
        ),
        (
            r#"{"architecture":"aarch64","declared_environment":[],"digest_kind":"keelume_evidence_environment_v1","operating_system":"macos","schema_version":1}"#,
            "sha256:c09d63047a08e669e1d56297377c287e7cf1b9227506d1f4dc87c0cfc5dc9331",
        ),
        (
            r#"{"approval_fresh":true,"digest_kind":"keelume_evidence_policy_v1","packaging_fresh":true,"reusable_classes":["structural","targeted","regression"],"runtime_fresh":true,"schema_version":1}"#,
            "sha256:52f72472d58833b68c24378d372a8cc8c1f14f86c173d618be60e1722604aefb",
        ),
        (
            r#"{"digest_kind":"keelume_evidence_input_closure_v1","environment_root":"sha256:c09d63047a08e669e1d56297377c287e7cf1b9227506d1f4dc87c0cfc5dc9331","obligation_root":"sha256:67d2d76f5bc2f6f3c2262fea3a54767ae3b0932e9af13898d5d59bbd7dbeb9c4","policy_root":"sha256:52f72472d58833b68c24378d372a8cc8c1f14f86c173d618be60e1722604aefb","read_set_root":"sha256:6fffd15c70376956ef623e1da472c7d05054682b8dfb9441890502b023c0ac24","schema_version":1,"toolchain_root":"sha256:9b8df63da3cd4f713f7eb810833e9ff377770489a0bcf9783c262fd1ee8986d4"}"#,
            "sha256:9cffb7a48be0ace3924290f6f8f94a003bbf08d73246c87cd93eb0275c48eb7c",
        ),
        (
            r#"{"declared_hermeticity":"hermetic","digest_kind":"keelume_evidence_observation_v1","exit_code":0,"input_declaration":{"class":"targeted","external_inputs":[],"read_paths":["crates/keelume-engine/src/evidence/mod.rs"],"schema_version":1,"verification_id":"V-01"},"observation":null,"output_digest":"sha256:6666666666666666666666666666666666666666666666666666666666666666","result":"pass","schema_version":1}"#,
            "sha256:990324d605c7b3de4d6513f0d5c298a8145958ba02722ddd761fa9c5c3de8cfe",
        ),
        (
            r#"{"actor":{"agent_id":null,"session_id":"SESSION-1"},"attempt_id":"A-1","digest_kind":"keelume_evidence_record_request_v1","evidence_id":"E-1","expected_state_root":"sha256:3b5f51d491e8bd3ab6383c80f603ac470238a54f0a51cfa346099657982e75b9","observation":{"declared_hermeticity":"hermetic","exit_code":0,"input_declaration":{"class":"targeted","external_inputs":[],"read_paths":["crates/keelume-engine/src/evidence/mod.rs"],"schema_version":1,"verification_id":"V-01"},"observation":null,"output_digest":"sha256:6666666666666666666666666666666666666666666666666666666666666666","result":"pass","schema_version":1},"project_id":"P-1","schema_version":1,"verification_id":"V-01","work_package_id":"CPBN-012"}"#,
            "sha256:acd66bde9ada411ad8d190dd7dabc2771355a3021d42dbad1834959263030e76",
        ),
        (
            r#"{"action":"record_evidence_v1","digest_kind":"keelume_evidence_command_v1","operation_id":"sha256:7777777777777777777777777777777777777777777777777777777777777777","request":{"actor":{"agent_id":null,"session_id":"SESSION-1"},"attempt_id":"A-1","evidence_id":"E-1","expected_state_root":"sha256:3b5f51d491e8bd3ab6383c80f603ac470238a54f0a51cfa346099657982e75b9","observation":{"declared_hermeticity":"hermetic","exit_code":0,"input_declaration":{"class":"targeted","external_inputs":[],"read_paths":["crates/keelume-engine/src/evidence/mod.rs"],"schema_version":1,"verification_id":"V-01"},"observation":null,"output_digest":"sha256:6666666666666666666666666666666666666666666666666666666666666666","result":"pass","schema_version":1},"project_id":"P-1","schema_version":1,"verification_id":"V-01","work_package_id":"CPBN-012"},"request_digest":"sha256:acd66bde9ada411ad8d190dd7dabc2771355a3021d42dbad1834959263030e76","schema_version":1}"#,
            "sha256:761a9c15640e1e030412b604dcd9c75bb0202ed4b31b7b2534f9aedf7069cf31",
        ),
        (
            r#"{"attempt_readiness_root":null,"attempt_record_root":"sha256:4444444444444444444444444444444444444444444444444444444444444444","attempt_state_at_capture":"review_pending","digest_kind":"keelume_evidence_quote_v1","environment_root":"sha256:c09d63047a08e669e1d56297377c287e7cf1b9227506d1f4dc87c0cfc5dc9331","expected_state_root":"sha256:3b5f51d491e8bd3ab6383c80f603ac470238a54f0a51cfa346099657982e75b9","fixed_diff_root":"sha256:5555555555555555555555555555555555555555555555555555555555555555","implementation_commit":"2222222222222222222222222222222222222222","input_closure_root":"sha256:9cffb7a48be0ace3924290f6f8f94a003bbf08d73246c87cd93eb0275c48eb7c","obligation_root":"sha256:67d2d76f5bc2f6f3c2262fea3a54767ae3b0932e9af13898d5d59bbd7dbeb9c4","observation_root":"sha256:990324d605c7b3de4d6513f0d5c298a8145958ba02722ddd761fa9c5c3de8cfe","policy_root":"sha256:52f72472d58833b68c24378d372a8cc8c1f14f86c173d618be60e1722604aefb","read_set_root":"sha256:6fffd15c70376956ef623e1da472c7d05054682b8dfb9441890502b023c0ac24","request_digest":"sha256:acd66bde9ada411ad8d190dd7dabc2771355a3021d42dbad1834959263030e76","schema_version":1,"toolchain_root":"sha256:9b8df63da3cd4f713f7eb810833e9ff377770489a0bcf9783c262fd1ee8986d4","work_package_spec_artifact_raw_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","work_package_spec_readiness_root":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","work_package_spec_semantic_digest":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","workspace_receipt_root":"sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"}"#,
            "sha256:803ccdcb9478ec0952b1f25bfaf08c3f986569ea54f3c6f779e8082fce68a9ee",
        ),
        (
            r#"{"actor":{"agent_id":null,"session_id":"SESSION-1"},"attempt_id":"A-1","attempt_readiness_root":null,"attempt_state_at_capture":"review_pending","class":"targeted","digest_kind":"keelume_evidence_manifest_v1","environment":{"architecture":"aarch64","declared_environment":[],"operating_system":"macos"},"environment_root":"sha256:c09d63047a08e669e1d56297377c287e7cf1b9227506d1f4dc87c0cfc5dc9331","evidence_id":"E-1","exit_code":0,"external_input_roots":[],"fixed_attempt_record_root":"sha256:4444444444444444444444444444444444444444444444444444444444444444","fixed_diff_root":"sha256:5555555555555555555555555555555555555555555555555555555555555555","hermeticity":"hermetic","implementation_commit":"2222222222222222222222222222222222222222","input_closure_root":"sha256:9cffb7a48be0ace3924290f6f8f94a003bbf08d73246c87cd93eb0275c48eb7c","obligation_root":"sha256:67d2d76f5bc2f6f3c2262fea3a54767ae3b0932e9af13898d5d59bbd7dbeb9c4","observation":null,"output_digest":"sha256:6666666666666666666666666666666666666666666666666666666666666666","policy_root":"sha256:52f72472d58833b68c24378d372a8cc8c1f14f86c173d618be60e1722604aefb","procedure":"cargo test -p keelume-engine --test evidence_contract","procedure_digest":"sha256:ba0d96889cfb85eee232b1701de444664072c8c5e1084c76fbb4d410632bb72b","project_id":"P-1","read_entries":[{"content_digest":"sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","git_mode":33188,"git_object_id":"1111111111111111111111111111111111111111","path":"crates/keelume-engine/src/evidence/mod.rs"}],"read_set_root":"sha256:6fffd15c70376956ef623e1da472c7d05054682b8dfb9441890502b023c0ac24","result":"pass","schema_version":1,"semantic_witness_roots":["sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"],"toolchain":{"cargo_version":"cargo 1.91.0","git_version":"git version 2.50.1","rust_host":"aarch64-apple-darwin","rust_llvm":"20.1.8","rust_release":"1.91.0"},"toolchain_root":"sha256:9b8df63da3cd4f713f7eb810833e9ff377770489a0bcf9783c262fd1ee8986d4","verification_id":"V-01","work_package_id":"CPBN-012","work_package_spec_artifact_raw_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","work_package_spec_readiness_root":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","work_package_spec_ref":{"revision":1,"work_package_id":"CPBN-012"},"work_package_spec_semantic_digest":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","workspace_receipt_root":"sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"}"#,
            "sha256:6bc3834a2be8eac0a7a0dd704219adcddd15d1c97fc0a3d98b8bfe70c8ab55ce",
        ),
        (
            r#"{"digest_kind":"keelume_evidence_state_v1","record_roots":[],"schema_version":1}"#,
            "sha256:3b5f51d491e8bd3ab6383c80f603ac470238a54f0a51cfa346099657982e75b9",
        ),
        (
            r#"{"command_root":"sha256:761a9c15640e1e030412b604dcd9c75bb0202ed4b31b7b2534f9aedf7069cf31","digest_kind":"keelume_evidence_record_v1","manifest_root":"sha256:6bc3834a2be8eac0a7a0dd704219adcddd15d1c97fc0a3d98b8bfe70c8ab55ce","quote_root":"sha256:803ccdcb9478ec0952b1f25bfaf08c3f986569ea54f3c6f779e8082fce68a9ee","schema_version":1}"#,
            "sha256:0aaf156bdd14aef98a574bed7787e6805a6715435ec466e3d8858656351d9191",
        ),
        (
            r#"{"digest_kind":"keelume_evidence_state_v1","record_roots":["sha256:0aaf156bdd14aef98a574bed7787e6805a6715435ec466e3d8858656351d9191"],"schema_version":1}"#,
            "sha256:0de3dfc651918c50a44e6aa0bf0b6ef47a44e065d206383c385bd915b527e163",
        ),
        (
            r#"{"digest_kind":"keelume_evidence_current_projection_v1","rows":[{"record_root":"sha256:0aaf156bdd14aef98a574bed7787e6805a6715435ec466e3d8858656351d9191","verification_id":"V-01","work_package_id":"CPBN-012"}],"schema_version":1}"#,
            "sha256:52b047718856f5361dad9d8fee41941a1c9da071ec96dda30aac6e5e7cf7e7b0",
        ),
        (
            r#"{"digest_kind":"keelume_evidence_history_projection_v1","record_roots":["sha256:0aaf156bdd14aef98a574bed7787e6805a6715435ec466e3d8858656351d9191"],"schema_version":1}"#,
            "sha256:dd2a0f28d60866a8d27beed19d143d89c7bafcd27247e0854dfb3d2811739ca6",
        ),
        (
            r#"{"digest_kind":"keelume_evidence_event_payload_v1","previous_state_root":"sha256:3b5f51d491e8bd3ab6383c80f603ac470238a54f0a51cfa346099657982e75b9","record_root":"sha256:0aaf156bdd14aef98a574bed7787e6805a6715435ec466e3d8858656351d9191","resulting_state_root":"sha256:0de3dfc651918c50a44e6aa0bf0b6ef47a44e065d206383c385bd915b527e163","schema_version":1}"#,
            "sha256:a548bd7a03a5c98e276d2db842333790335fa134686b9d104e26997c1adb782c",
        ),
        (
            r#"{"digest_kind":"keelume_evidence_verification_plan_v1","prerequisite_edges":[{"from":"V-01","to":"V-02"}],"schema_version":1,"steps":[{"class":"targeted","state":{"reason":"missing","status":"fresh_required"},"verification_id":"V-01"},{"class":"regression","state":{"blocker_step_ids":["V-01"],"reason":"prerequisite_unsatisfied","status":"blocked"},"verification_id":"V-02"}],"work_package_id":"CPBN-012","work_package_spec_ref":{"revision":1,"work_package_id":"CPBN-012"}}"#,
            "sha256:316c7b027e7c34cb9c321a14adb92c74d98c57384b8b27315797b87c506522e3",
        ),
        (
            r#"{"digest_kind":"keelume_evidence_reuse_decision_v1","reason":"compatible_hermetic_pass","record_root":"sha256:9999999999999999999999999999999999999999999999999999999999999999","schema_version":1,"status":"reusable","verification_id":"V-01"}"#,
            "sha256:76d6c4c452a250289533db969546473dd2aaa8a99049f645cbcadebffa9414e7",
        ),
        (
            r#"{"digest_kind":"keelume_evidence_reuse_decision_v1","reason":"missing","record_root":null,"schema_version":1,"status":"fresh_required","verification_id":"V-01"}"#,
            "sha256:85162774a25ed4a8dbba216ee6f24b24ee4cd5d9107c49ec934bdad3bafb0f44",
        ),
    ];
    for (preimage, expected) in roots {
        let value: serde_json::Value = serde_json::from_str(preimage).unwrap();
        assert_eq!(
            canonicalize_json_value_v1(&value).unwrap(),
            preimage.as_bytes()
        );
        assert_eq!(
            format!("sha256:{:x}", Sha256::digest(preimage.as_bytes())),
            expected
        );
    }

    let declaration_wire = r#"{"class":"targeted","external_inputs":[],"read_paths":["crates/keelume-engine/src/evidence/mod.rs"],"schema_version":1,"verification_id":"V-01"}"#;
    let declaration: EvidenceInputDeclarationV1 = serde_json::from_str(declaration_wire).unwrap();
    let encoded = canonicalize_json_value_v1(&serde_json::to_value(declaration).unwrap()).unwrap();
    assert_eq!(encoded, declaration_wire.as_bytes());
    for wire in [
        r#"{"reason":"missing","status":"fresh_required"}"#,
        r#"{"blocker_step_ids":["V-01"],"reason":"prerequisite_unsatisfied","status":"blocked"}"#,
    ] {
        let value: serde_json::Value = serde_json::from_str(wire).unwrap();
        assert_eq!(canonicalize_json_value_v1(&value).unwrap(), wire.as_bytes());
    }

    let path = "crates/keelume-engine/src/evidence/mod.rs";
    let cases = vec![
        (EvidenceErrorCodeV1::StoreUnavailable, "store authority is unavailable", Some(EvidenceErrorObjectV1::Store("evidence_store".into())), r#"{"code":"store_unavailable","detail":"store authority is unavailable","object":{"store":"evidence_store"}}"#),
        (EvidenceErrorCodeV1::WorkspaceMismatch, "workspace authority does not match fixed attempt", Some(EvidenceErrorObjectV1::Workspace("implementation".into())), r#"{"code":"workspace_mismatch","detail":"workspace authority does not match fixed attempt","object":{"workspace":"implementation"}}"#),
        (EvidenceErrorCodeV1::WorkPackageSpecNotApproved, "work_package spec is not approved", Some(EvidenceErrorObjectV1::WorkPackageSpec("CPBN-012@1".into())), r#"{"code":"work_package_spec_not_approved","detail":"work_package spec is not approved","object":{"work_package_spec":"CPBN-012@1"}}"#),
        (EvidenceErrorCodeV1::WorkPackageSpecArtifactMismatch, "work_package spec artifact provenance does not match", Some(EvidenceErrorObjectV1::WorkPackageSpec("CPBN-012@1".into())), r#"{"code":"work_package_spec_artifact_mismatch","detail":"work_package spec artifact provenance does not match","object":{"work_package_spec":"CPBN-012@1"}}"#),
        (EvidenceErrorCodeV1::AttemptNotFixed, "attempt does not have a reviewable fixed diff", Some(EvidenceErrorObjectV1::Attempt("A-1".into())), r#"{"code":"attempt_not_fixed","detail":"attempt does not have a reviewable fixed diff","object":{"attempt":"A-1"}}"#),
        (EvidenceErrorCodeV1::AttemptWorkPackageSpecMismatch, "attempt work_package spec does not match evidence definition", Some(EvidenceErrorObjectV1::Attempt("A-1".into())), r#"{"code":"attempt_work_package_spec_mismatch","detail":"attempt work_package spec does not match evidence definition","object":{"attempt":"A-1"}}"#),
        (EvidenceErrorCodeV1::DefinitionNotFound, "verification definition does not exist", Some(EvidenceErrorObjectV1::Verification("V-01".into())), r#"{"code":"definition_not_found","detail":"verification definition does not exist","object":{"verification":"V-01"}}"#),
        (EvidenceErrorCodeV1::DefinitionMismatch, "verification definition provenance does not match", Some(EvidenceErrorObjectV1::Verification("V-01".into())), r#"{"code":"definition_mismatch","detail":"verification definition provenance does not match","object":{"verification":"V-01"}}"#),
        (EvidenceErrorCodeV1::ClassMismatch, "evidence class is incompatible with verification tier", Some(EvidenceErrorObjectV1::Verification("V-01".into())), r#"{"code":"class_mismatch","detail":"evidence class is incompatible with verification tier","object":{"verification":"V-01"}}"#),
        (EvidenceErrorCodeV1::InputPathDuplicate, "implementation read path is duplicated", Some(EvidenceErrorObjectV1::Input(path.into())), Box::leak(format!(r#"{{"code":"input_path_duplicate","detail":"implementation read path is duplicated","object":{{"input":"{path}"}}}}"#).into_boxed_str())),
        (EvidenceErrorCodeV1::InputPathInvalid, "implementation read path is invalid", Some(EvidenceErrorObjectV1::Input(path.into())), Box::leak(format!(r#"{{"code":"input_path_invalid","detail":"implementation read path is invalid","object":{{"input":"{path}"}}}}"#).into_boxed_str())),
        (EvidenceErrorCodeV1::InputNotTracked, "input path is not a tracked blob at implementation commit", Some(EvidenceErrorObjectV1::Input(path.into())), Box::leak(format!(r#"{{"code":"input_not_tracked","detail":"input path is not a tracked blob at implementation commit","object":{{"input":"{path}"}}}}"#).into_boxed_str())),
        (EvidenceErrorCodeV1::GitlinkUnsupported, "gitlink cannot be an evidence input blob", Some(EvidenceErrorObjectV1::Input(path.into())), Box::leak(format!(r#"{{"code":"gitlink_unsupported","detail":"gitlink cannot be an evidence input blob","object":{{"input":"{path}"}}}}"#).into_boxed_str())),
        (EvidenceErrorCodeV1::GitObjectMismatch, "git object changed while resolving evidence input", Some(EvidenceErrorObjectV1::Input(path.into())), Box::leak(format!(r#"{{"code":"git_object_mismatch","detail":"git object changed while resolving evidence input","object":{{"input":"{path}"}}}}"#).into_boxed_str())),
        (EvidenceErrorCodeV1::WorkspaceChanged, "workspace changed while resolving evidence input", Some(EvidenceErrorObjectV1::Workspace("implementation".into())), r#"{"code":"workspace_changed","detail":"workspace changed while resolving evidence input","object":{"workspace":"implementation"}}"#),
        (EvidenceErrorCodeV1::EnvironmentProbeFailed, "environment or toolchain probe failed", Some(EvidenceErrorObjectV1::Environment("host".into())), r#"{"code":"environment_probe_failed","detail":"environment or toolchain probe failed","object":{"environment":"host"}}"#),
        (EvidenceErrorCodeV1::HermeticPolicyMismatch, "observation does not satisfy hermetic policy", Some(EvidenceErrorObjectV1::Environment("policy".into())), r#"{"code":"hermetic_policy_mismatch","detail":"observation does not satisfy hermetic policy","object":{"environment":"policy"}}"#),
        (EvidenceErrorCodeV1::OperationConflict, "operation id is already bound to a different evidence request", Some(EvidenceErrorObjectV1::Operation(format!("sha256:{}", "7".repeat(64)))), r#"{"code":"operation_conflict","detail":"operation id is already bound to a different evidence request","object":{"operation":"sha256:7777777777777777777777777777777777777777777777777777777777777777"}}"#),
        (EvidenceErrorCodeV1::StaleState, "expected evidence state root is stale", Some(EvidenceErrorObjectV1::Evidence("E-1".into())), r#"{"code":"stale_state","detail":"expected evidence state root is stale","object":{"evidence":"E-1"}}"#),
        (EvidenceErrorCodeV1::ObservationMismatch, "observation does not match evidence quote", Some(EvidenceErrorObjectV1::Evidence("E-1".into())), r#"{"code":"observation_mismatch","detail":"observation does not match evidence quote","object":{"evidence":"E-1"}}"#),
        (EvidenceErrorCodeV1::InvalidEvent, "stored evidence event is invalid", Some(EvidenceErrorObjectV1::Store("evidence_store".into())), r#"{"code":"invalid_event","detail":"stored evidence event is invalid","object":{"store":"evidence_store"}}"#),
        (EvidenceErrorCodeV1::StatsOverflow, "evidence statistics overflowed", None, r#"{"code":"stats_overflow","detail":"evidence statistics overflowed","object":null}"#),
        (EvidenceErrorCodeV1::UpstreamError, "upstream authority rejected evidence input", Some(EvidenceErrorObjectV1::Store("evidence_store".into())), r#"{"code":"upstream_error","detail":"upstream authority rejected evidence input","object":{"store":"evidence_store"}}"#),
    ];
    for (code, detail, object, expected) in cases {
        let error = EvidenceErrorV1 {
            code,
            detail: detail.to_owned(),
            object,
        };
        assert_eq!(error.to_canonical_json_v1().unwrap(), expected.as_bytes());
    }
}
