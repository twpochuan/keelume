mod common;

use std::fs;

use keelume_model::artifact::PublishedArtifact;
use keelume_store::{Store, StoreRoot, artifact::PublishOutcome, error::StoreErrorCode};
use serde_json::json;
use sha2::{Digest, Sha256};

fn live_work_package_codec_draft() -> keelume_store::artifact::ArtifactDraft {
    let mut draft = common::work_package_spec_draft(2);
    let keelume_model::declaration::DeclarationPayload::WorkPackageSpec(spec) = &mut draft.payload
    else {
        panic!("WorkPackage codec fixture");
    };
    // Store-only wire fixture. No source completeness or WorkPackage owner qualification.
    let non_applicable = json!({"kind": "not_applicable", "justification": {
        "rationale": "Codec fixture has no owner admission claim", "basis": [], "witness_scenario_ids": []
    }});
    spec.behavior_contract = Some(
        keelume_model::WorkPackageBehaviorContractV1::from_json_v1(
            &serde_json::to_vec(&json!({
                "version": 1, "scenarios": [], "sources": [],
                "decisions": non_applicable, "interactions": non_applicable,
                "external_bases": [], "existing_behavior_bases": [],
                "method_limits": [], "unfinished_capabilities": []
            }))
            .unwrap(),
        )
        .unwrap(),
    );
    draft.work_package_candidate_publication = Some(
        keelume_model::artifact::WorkPackageCandidatePublicationBindingV1 {
            operation_epoch: keelume_model::OperationEpoch::INITIAL,
            operation_id: keelume_model::Sha256Digest::new(format!("sha256:{}", "1".repeat(64)))
                .unwrap(),
            request_digest: keelume_model::Sha256Digest::new(format!("sha256:{}", "2".repeat(64)))
                .unwrap(),
        },
    );
    draft.markdown_body = "# WorkPackage codec\r\nOriginal body without final LF".into();
    draft
}

#[test]
fn uncommitted_artifact_preview_matches_real_publication_without_io() {
    let temp = tempfile::tempdir().unwrap();
    let root = StoreRoot::new(temp.path().to_owned());
    let (store, mut lease) = Store::initialize(root, common::initial_project()).unwrap();
    // Store codec fixtures only: these bindings do not claim Engine admission.
    let mut live_plan = common::plan_draft(2);
    live_plan.plan_candidate_publication =
        Some(keelume_model::artifact::PlanCandidatePublicationBindingV1 {
            operation_epoch: keelume_model::OperationEpoch::INITIAL,
            operation_id: keelume_model::Sha256Digest::new(format!("sha256:{}", "3".repeat(64)))
                .unwrap(),
            request_digest: keelume_model::Sha256Digest::new(format!("sha256:{}", "4".repeat(64)))
                .unwrap(),
        });
    for draft in [
        common::initial_project(),
        common::survey_draft(1),
        common::plan_draft(1),
        live_plan,
        common::work_package_spec_draft(1),
        live_work_package_codec_draft(),
    ] {
        let before = common::tree_manifest(temp.path());
        let probe =
            keelume_store::fsops::StoreIoProbe::start(&temp.path().join(".keelume/.runtime"))
                .unwrap();
        let decode = keelume_store::artifact::ArtifactDecodeProbe::start().unwrap();
        let preview = draft.canonical_bytes_preview().unwrap();
        assert_eq!(
            probe.snapshot(),
            keelume_store::fsops::StoreIoWork::default()
        );
        assert_eq!(
            decode.snapshot(),
            keelume_store::artifact::ArtifactDecodeWork::default()
        );
        drop(decode);
        drop(probe);
        assert_eq!(common::tree_manifest(temp.path()), before);
        let outcome = store.publish_artifact(&mut lease, draft.clone()).unwrap();
        if matches!(
            &draft.payload,
            keelume_model::declaration::DeclarationPayload::Project(_)
        ) {
            assert!(matches!(&outcome, PublishOutcome::AlreadyPresent(_)));
        } else {
            assert!(matches!(&outcome, PublishOutcome::Published(_)));
        }
        assert_eq!(outcome.artifact_ref(), preview.anticipated_reference());
        assert_eq!(
            fs::read(temp.path().join(&outcome.artifact_ref().path)).unwrap(),
            preview.bytes()
        );
        let actual = store.read_artifact(outcome.artifact_ref()).unwrap();
        assert_eq!(&actual.reference, preview.anticipated_reference());
        assert_eq!(actual.payload, draft.payload);
        assert_eq!(actual.semantic_json, draft.semantic_json);
        assert_eq!(actual.markdown_body, draft.markdown_body);
        assert_eq!(actual.project_init, draft.project_init);
        assert_eq!(
            actual.plan_candidate_publication,
            draft.plan_candidate_publication
        );
        assert_eq!(
            actual.work_package_candidate_publication,
            draft.work_package_candidate_publication
        );
    }
}

#[test]
fn uncommitted_artifact_preview_preserves_protocol_and_nul_rejections_without_io() {
    let temp = tempfile::tempdir().unwrap();
    let mut unsupported = common::survey_draft(1);
    unsupported.protocol = "unsupported/1".into();
    let mut nul = common::survey_draft(1);
    nul.markdown_body = "before\0after".into();
    let before = common::tree_manifest(temp.path());
    let probe =
        keelume_store::fsops::StoreIoProbe::start(&temp.path().join(".keelume/.runtime")).unwrap();
    for (draft, expected) in [
        (unsupported, StoreErrorCode::ArtifactCorrupt),
        (nul, StoreErrorCode::InvalidMarkdownBody),
    ] {
        assert_eq!(draft.canonical_bytes_preview().unwrap_err().code, expected);
        assert_eq!(draft.canonical_preview().unwrap_err().code, expected);
    }
    assert_eq!(
        probe.snapshot(),
        keelume_store::fsops::StoreIoWork::default()
    );
    drop(probe);
    assert_eq!(common::tree_manifest(temp.path()), before);
}

#[test]
fn full_artifact_preview_keeps_decode_validation_distinct_from_bytes_preview() {
    let temp = tempfile::tempdir().unwrap();
    let valid = common::survey_draft(1);
    // Typed Revision accepts this value, but the canonical TOML header cannot
    // decode its out-of-range signed integer. Encoding is not full validation.
    let oversized = common::survey_draft(u64::MAX);
    let before = common::tree_manifest(temp.path());
    let probe =
        keelume_store::fsops::StoreIoProbe::start(&temp.path().join(".keelume/.runtime")).unwrap();
    let decode = keelume_store::artifact::ArtifactDecodeProbe::start().unwrap();
    let valid_bytes = valid.canonical_bytes_preview().unwrap();
    let oversized_bytes = oversized.canonical_bytes_preview().unwrap();
    assert_eq!(
        decode.snapshot(),
        keelume_store::artifact::ArtifactDecodeWork::default()
    );
    let full = valid.canonical_preview().unwrap();
    assert_eq!(&full.reference, valid_bytes.anticipated_reference());
    assert_eq!(full.payload, valid.payload);
    assert_eq!(full.semantic_json, valid.semantic_json);
    assert_eq!(full.markdown_body, valid.markdown_body);
    assert_eq!(decode.snapshot().attempts, 1);
    assert_eq!(
        oversized.canonical_preview().unwrap_err().code,
        StoreErrorCode::ArtifactCorrupt
    );
    assert_eq!(
        decode.snapshot(),
        keelume_store::artifact::ArtifactDecodeWork {
            attempts: 2,
            input_bytes: (valid_bytes.bytes().len() + oversized_bytes.bytes().len()) as u64,
        }
    );
    assert_eq!(
        probe.snapshot(),
        keelume_store::fsops::StoreIoWork::default()
    );
    drop(decode);
    drop(probe);
    assert_eq!(common::tree_manifest(temp.path()), before);
}

#[test]
fn work_package_header_selects_live_codec_and_preserves_historical_bytes() {
    let temp = tempfile::tempdir().unwrap();
    let root = StoreRoot::new(temp.path().to_owned());
    let (store, mut lease) = Store::initialize(root, common::initial_project()).unwrap();
    let historical = common::work_package_spec_draft(1);
    let historical_ref = store
        .publish_artifact(&mut lease, historical)
        .unwrap()
        .artifact_ref()
        .clone();
    let historical_path = temp.path().join(&historical_ref.path);
    let historical_bytes = fs::read(&historical_path).unwrap();
    assert!(String::from_utf8_lossy(&historical_bytes).starts_with("+++\nschema_version = 1\n"));

    let draft = live_work_package_codec_draft();
    let preview = draft.canonical_preview().unwrap();
    assert_eq!(preview.payload, draft.payload);
    assert_eq!(
        preview.work_package_candidate_publication,
        draft.work_package_candidate_publication
    );
    assert!(preview.plan_candidate_publication.is_none());
    assert_eq!(preview.markdown_body, draft.markdown_body);
    let published = store
        .publish_artifact(&mut lease, draft.clone())
        .unwrap()
        .artifact_ref()
        .clone();
    assert_eq!(published, preview.reference);
    assert_eq!(store.read_artifact(&published).unwrap(), preview);
    let path = temp.path().join(&published.path);
    let raw = fs::read_to_string(&path).unwrap();
    assert!(raw.starts_with("+++\nschema_version = 3\n"));
    assert!(raw.contains("\nwork_package_candidate_publication_json = "));
    assert!(!raw.contains("\nplan_candidate_publication_json = "));
    assert!(!raw.contains("semantic_inventory"));

    let mut rebound = draft;
    rebound
        .work_package_candidate_publication
        .as_mut()
        .unwrap()
        .operation_id =
        keelume_model::Sha256Digest::new(format!("sha256:{}", "3".repeat(64))).unwrap();
    let rebound = rebound.reference().unwrap();
    assert_ne!(rebound.raw_digest, published.raw_digest);
    assert_eq!(rebound.content_digest, published.content_digest);
    assert_eq!(rebound.semantic_digest, published.semantic_digest);

    let (header, body) = raw
        .strip_prefix("+++\n")
        .unwrap()
        .split_once("+++\n\n")
        .unwrap();
    let without_binding = header
        .lines()
        .filter(|line| !line.starts_with("work_package_candidate_publication_json = "))
        .collect::<Vec<_>>()
        .join("\n");
    let downgrade = format!(
        "+++\n{}\n+++\n\n{body}",
        without_binding.replace("schema_version = 3", "schema_version = 1")
    );
    let missing_binding = format!("+++\n{without_binding}\n+++\n\n{body}");
    let wrong_owner = raw
        .replace("schema_version = 3", "schema_version = 2")
        .replace(
            "work_package_candidate_publication_json = ",
            "plan_candidate_publication_json = ",
        );
    for invalid in [downgrade, missing_binding, wrong_owner] {
        fs::write(&path, invalid).unwrap();
        assert_eq!(
            store.read_artifact(&published).unwrap_err().code,
            StoreErrorCode::ArtifactCorrupt
        );
    }
    fs::write(&path, &raw).unwrap();
    assert_eq!(store.read_artifact(&published).unwrap(), preview);
    assert_eq!(fs::read(&historical_path).unwrap(), historical_bytes);
    assert_eq!(
        store.read_artifact(&historical_ref).unwrap().reference,
        historical_ref
    );
}

#[test]
fn work_package_publication_binding_cannot_mix_owners_or_select_historical_payload() {
    let valid = live_work_package_codec_draft();
    let binding = valid.work_package_candidate_publication.clone().unwrap();
    let mut absent = valid.clone();
    absent.work_package_candidate_publication = None;
    let mut mixed_plan = valid.clone();
    mixed_plan.plan_candidate_publication =
        Some(keelume_model::artifact::PlanCandidatePublicationBindingV1 {
            operation_epoch: binding.operation_epoch,
            operation_id: binding.operation_id.clone(),
            request_digest: binding.request_digest.clone(),
        });
    let mut mixed_init = valid.clone();
    mixed_init.project_init = common::initial_project().project_init;
    let mut wrong_owner = common::plan_draft(1);
    wrong_owner.work_package_candidate_publication = Some(binding.clone());
    let mut historical = common::work_package_spec_draft(1);
    historical.work_package_candidate_publication = Some(binding);
    for invalid in [absent, mixed_plan, mixed_init, wrong_owner, historical] {
        assert_eq!(
            invalid.reference().unwrap_err().code,
            StoreErrorCode::ArtifactCorrupt
        );
        assert_eq!(
            invalid.canonical_preview().unwrap_err().code,
            StoreErrorCode::ArtifactCorrupt
        );
    }
}

#[test]
fn artifact_publish_contract() {
    let temp = tempfile::tempdir().unwrap();
    let root = StoreRoot::new(temp.path().to_owned());
    let draft = common::project_draft("star ✻ \"q\" \\ path", "# ✻ \"Q\"\nline");
    let (store, mut lease) = Store::initialize(root.clone(), draft.clone()).unwrap();
    assert_eq!(
        fs::read(temp.path().join(".keelume/.gitignore")).unwrap(),
        b".runtime/\n"
    );
    assert_eq!(
        fs::read(temp.path().join(".keelume/events.jsonl")).unwrap(),
        b""
    );
    assert_eq!(
        fs::read(temp.path().join(".keelume/.runtime/writer.lock")).unwrap(),
        b""
    );
    let index_bytes = fs::read(temp.path().join(".keelume/.runtime/index.json")).unwrap();
    let mut index: serde_json::Value = serde_json::from_slice(&index_bytes).unwrap();
    assert_eq!(index["cache_version"], json!(3));
    assert_eq!(
        index["artifact_digests"],
        json!({".keelume/project.md": store.project_artifact().reference})
    );
    assert_eq!(index["referenced_artifacts"], json!({}));
    assert_eq!(index["last_digest"], serde_json::Value::Null);
    assert_eq!(index["last_sequence"], json!(0));
    assert_eq!(index["ledger_len"], json!(0));
    assert_eq!(
        index["authority_file_stamps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|stamp| (
                stamp["relative_path"].as_str().unwrap(),
                stamp["file_kind"].as_str().unwrap(),
            ))
            .collect::<Vec<_>>(),
        vec![
            (".keelume/artifacts", "directory"),
            (".keelume/events.jsonl", "file"),
            (".keelume/project.md", "file")
        ]
    );
    assert_eq!(index["authority_file_stamps"][1]["length"], json!(0));
    let actual_root = index["index_digest"].as_str().unwrap().to_owned();
    let object = index.as_object_mut().unwrap();
    object.remove("index_digest");
    object.insert(
        "digest_kind".into(),
        json!("keelume_verified_replay_index_v3"),
    );
    let preimage = keelume_model::canonicalize_json_value_v1(&index).unwrap();
    assert_eq!(
        actual_root,
        format!("sha256:{:x}", Sha256::digest(preimage))
    );

    let published = store.publish_artifact(&mut lease, draft.clone()).unwrap();
    let reference = published.artifact_ref().clone();
    assert!(
        matches!(published, PublishOutcome::AlreadyPresent(_)),
        "initialize has already published this complete Project"
    );
    assert_eq!(
        reference.raw_digest.as_str(),
        "sha256:930e535ff2452fe57d6d8b361b116b9b19db722420ab10838448706500784df8"
    );
    assert_eq!(
        reference.content_digest.as_str(),
        "sha256:cb87df3157279e7da6947b50b938f6c19f583cd6f89644ad0c75fdc71750d6bd"
    );
    assert_eq!(
        reference.semantic_digest.as_str(),
        "sha256:a50596c869c707c1fc9f5396abdc349b69b9cd7bf810e2629f35a922c2875938"
    );
    let expected = r##"+++
schema_version = 1
protocol = "keelume/1"
generation_id = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
project_init_json = "{\"actor_reference\":\"fixture/author\",\"operation_id\":\"sha256:1111111111111111111111111111111111111111111111111111111111111111\",\"provenance\":[]}"
kind = "project"
id = "CPBN"
content_digest = "sha256:cb87df3157279e7da6947b50b938f6c19f583cd6f89644ad0c75fdc71750d6bd"
semantic_digest = "sha256:a50596c869c707c1fc9f5396abdc349b69b9cd7bf810e2629f35a922c2875938"
model_json = "{\"id\":\"CPBN\",\"name\":\"star ✻ \\\"q\\\" \\\\ path\",\"schema_version\":1}"
semantic_json = "{\"goal\":\"deliver\",\"id\":\"CPBN\"}"
+++

# ✻ "Q"
line"##;
    assert_eq!(
        fs::read(temp.path().join(".keelume/project.md")).unwrap(),
        expected.as_bytes()
    );
    assert!(matches!(
        store.publish_artifact(&mut lease, draft).unwrap(),
        PublishOutcome::AlreadyPresent(_)
    ));
    let roundtrip: PublishedArtifact = store.read_artifact(&reference).unwrap();
    assert_eq!(roundtrip.reference, reference);
    assert_eq!(
        roundtrip.markdown_body, "# ✻ \"Q\"\nline",
        "new format preserves original Markdown bytes without appending LF"
    );

    let conflict = store
        .publish_artifact(
            &mut lease,
            common::project_draft("different", "# different\n"),
        )
        .unwrap_err();
    assert_eq!(conflict.code, StoreErrorCode::ArtifactConflict);
    assert_eq!(
        fs::read(temp.path().join(".keelume/project.md")).unwrap(),
        expected.as_bytes()
    );

    for draft in [
        common::survey_draft(1),
        common::plan_draft(1),
        common::work_package_spec_draft(1),
    ] {
        let outcome = store.publish_artifact(&mut lease, draft.clone()).unwrap();
        assert!(
            matches!(outcome, PublishOutcome::Published(_)),
            "a fresh immutable declaration still exercises actual publication"
        );
        store.read_artifact(outcome.artifact_ref()).unwrap();
        assert!(matches!(
            store.publish_artifact(&mut lease, draft).unwrap(),
            PublishOutcome::AlreadyPresent(_)
        ));
    }
    drop(lease);
    let reopened = Store::open(root).unwrap();
    assert_eq!(
        reopened.read_artifact(&reference).unwrap().reference,
        reference
    );

    let project_path = temp.path().join(".keelume/project.md");
    let canonical = String::from_utf8(fs::read(&project_path).unwrap()).unwrap();
    let alternates = [
        canonical.replace("star ✻", "star \\u273B"),
        canonical.replace("schema_version = 1", "schema_version =  1"),
        canonical.replace("id = \"CPBN\"", "id = 'CPBN'"),
        canonical.replace(
            "schema_version = 1\nprotocol = \"keelume/1\"",
            "protocol = \"keelume/1\"\nschema_version = 1",
        ),
    ];
    for alternate in alternates {
        assert_ne!(
            alternate, canonical,
            "each canonical-form negative must mutate bytes"
        );
        fs::write(&project_path, alternate).unwrap();
        assert_eq!(
            reopened.read_artifact(&reference).unwrap_err().code,
            StoreErrorCode::ArtifactCorrupt
        );
    }
    fs::write(&project_path, canonical).unwrap();
}
