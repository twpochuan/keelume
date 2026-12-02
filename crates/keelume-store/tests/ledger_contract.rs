mod common;

use std::fs;

use keelume_model::canonical::CanonicalPayload;
use keelume_store::{Store, StoreRoot, error::StoreErrorCode};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[test]
fn uncommitted_event_preview_matches_two_real_appends_without_io() {
    let temp = tempfile::tempdir().unwrap();
    let root = StoreRoot::new(temp.path().to_owned());
    let (store, mut lease) = Store::initialize(root, common::initial_project()).unwrap();
    let mut first_draft = common::event('0', "preview_first");
    first_draft
        .artifacts
        .push(store.project_artifact().reference.clone());
    let second_draft = common::event('1', "preview_second");
    let before = common::tree_manifest(temp.path());
    let probe =
        keelume_store::fsops::StoreIoProbe::start(&temp.path().join(".keelume/.runtime")).unwrap();
    let first_preview = first_draft
        .clone()
        .canonical_bytes_preview(1, None)
        .unwrap();
    let second_preview = second_draft
        .clone()
        .canonical_bytes_preview(2, Some(first_preview.anticipated_event_digest().clone()))
        .unwrap();
    assert_eq!(
        probe.snapshot(),
        keelume_store::fsops::StoreIoWork::default()
    );
    drop(probe);
    assert_eq!(common::tree_manifest(temp.path()), before);
    assert_eq!(first_preview.bytes().last(), Some(&b'\n'));
    assert_eq!(second_preview.bytes().last(), Some(&b'\n'));

    let first = store.append_event(&mut lease, first_draft.clone()).unwrap();
    let second = store
        .append_event(&mut lease, second_draft.clone())
        .unwrap();
    assert!(first.is_new());
    assert!(second.is_new());
    assert_eq!(first.receipt().sequence, 1);
    assert_eq!(second.receipt().sequence, 2);
    assert_eq!(
        &first.receipt().event_digest,
        first_preview.anticipated_event_digest()
    );
    assert_eq!(
        &second.receipt().event_digest,
        second_preview.anticipated_event_digest()
    );
    let mut expected = first_preview.bytes().to_vec();
    expected.extend_from_slice(second_preview.bytes());
    assert_eq!(
        fs::read(temp.path().join(".keelume/events.jsonl")).unwrap(),
        expected
    );
    let replay = store.replay_authority().unwrap();
    assert_eq!(replay.events.len(), 2);
    assert_eq!(replay.events[0].sequence, 1);
    assert_eq!(replay.events[0].previous_digest, None);
    assert_eq!(
        replay.events[0].draft_digest,
        first_draft.draft_digest().unwrap()
    );
    assert_eq!(replay.events[1].sequence, 2);
    assert_eq!(
        replay.events[1].previous_digest.as_ref(),
        Some(first_preview.anticipated_event_digest())
    );
    assert_eq!(
        replay.events[1].draft_digest,
        second_draft.draft_digest().unwrap()
    );
    assert_eq!(
        &replay.events[1].event_digest,
        second_preview.anticipated_event_digest()
    );
}

#[test]
fn uncommitted_event_preview_preserves_envelope_rejections_without_io() {
    let temp = tempfile::tempdir().unwrap();
    let mut unsupported = common::event('0', "unsupported");
    unsupported.protocol = "unsupported/1".into();
    let mut cross_generation = common::event('1', "cross_generation");
    let mut foreign = common::survey_draft(1).reference().unwrap();
    foreign.generation_id =
        keelume_model::GenerationId::new(format!("sha256:{}", "f".repeat(64))).unwrap();
    cross_generation.artifacts.push(foreign);
    let mut cross_protocol = common::event('2', "cross_protocol");
    let mut foreign = common::survey_draft(1).reference().unwrap();
    foreign.protocol = "unsupported/1".into();
    cross_protocol.artifacts.push(foreign);
    let before = common::tree_manifest(temp.path());
    let probe =
        keelume_store::fsops::StoreIoProbe::start(&temp.path().join(".keelume/.runtime")).unwrap();
    for draft in [unsupported, cross_generation, cross_protocol] {
        assert_eq!(
            draft.draft_digest().unwrap_err().code,
            StoreErrorCode::InvalidEvent
        );
        assert_eq!(
            draft.canonical_bytes_preview(1, None).unwrap_err().code,
            StoreErrorCode::InvalidEvent
        );
    }
    assert_eq!(
        probe.snapshot(),
        keelume_store::fsops::StoreIoWork::default()
    );
    drop(probe);
    assert_eq!(common::tree_manifest(temp.path()), before);
}

#[test]
fn hash_chain_and_idempotency_contract() {
    assert!(CanonicalPayload::new(b"[]".to_vec()).is_err());
    assert!(CanonicalPayload::new(br#"{"z":1,"a":2}"#.to_vec()).is_err());
    assert!(CanonicalPayload::new(br#"{"n":1.5}"#.to_vec()).is_err());

    let temp = tempfile::tempdir().unwrap();
    let root = StoreRoot::new(temp.path().to_owned());
    let (store, mut lease) = Store::initialize(root.clone(), common::initial_project()).unwrap();
    let first_draft = common::event('0', "publish_plan");
    assert_eq!(
        first_draft.draft_digest().unwrap().as_str(),
        "sha256:35f93c974d4db36dd21749ef260988ebf131b49a924e5c9fcab0d09b5572fb77"
    );
    let first = store.append_event(&mut lease, first_draft.clone()).unwrap();
    assert!(first.is_new());
    let first = first.into_receipt();
    assert_eq!(first.sequence, 1);
    assert_eq!(
        first.event_digest.as_str(),
        "sha256:a1537b986c2d9103cc7598473313261672e9d44ab207ca3e474e5f5050272fa4"
    );
    assert_eq!(
        store
            .append_event(&mut lease, first_draft.clone())
            .unwrap()
            .into_receipt(),
        first
    );
    assert_eq!(store.replay_authority().unwrap().events.len(), 1);

    let second = store
        .append_event(&mut lease, common::event('1', "unrelated"))
        .unwrap();
    assert!(second.is_new());
    assert_eq!(second.receipt().sequence, 2);
    assert_eq!(
        store
            .append_event(&mut lease, first_draft.clone())
            .unwrap()
            .into_receipt(),
        first
    );
    assert_eq!(store.replay_authority().unwrap().events.len(), 2);
    let mut conflict = first_draft;
    conflict.action = keelume_model::ValidatedText::new("different").unwrap();
    assert_eq!(
        store
            .append_event(&mut lease, conflict)
            .unwrap_err()
            .store_error()
            .code,
        StoreErrorCode::OperationConflict
    );

    let artifact_outcome = store
        .publish_artifact(&mut lease, common::survey_draft(1))
        .unwrap();
    // A referenced non-Project declaration reaches the original replay error;
    // Project corruption has its own earlier Store-binding refusal below.
    let mut referencing = common::event('2', "publish_survey");
    referencing
        .artifacts
        .push(artifact_outcome.artifact_ref().clone());
    let reference_offset = fs::metadata(temp.path().join(".keelume/events.jsonl"))
        .unwrap()
        .len();
    store.append_event(&mut lease, referencing).unwrap();
    let snapshot = store.replay_authority().unwrap();
    assert_eq!(snapshot.last_sequence, 3);
    assert_eq!(snapshot.referenced_artifacts.len(), 1);
    drop(lease);
    assert_eq!(
        Store::open(root.clone())
            .unwrap()
            .replay_authority()
            .unwrap(),
        snapshot
    );

    let artifact_path = temp.path().join(&artifact_outcome.artifact_ref().path);
    let original_artifact = fs::read(&artifact_path).unwrap();
    fs::write(&artifact_path, b"corrupt\n").unwrap();
    let before_refusal = common::tree_manifest(temp.path());
    let error = Store::open(root.clone()).unwrap_err();
    assert_eq!(error.code, StoreErrorCode::MissingOrCorruptArtifact);
    assert_eq!(error.offset, Some(reference_offset));
    assert_eq!(common::tree_manifest(temp.path()), before_refusal);
    fs::write(&artifact_path, original_artifact).unwrap();

    fs::write(temp.path().join(".keelume/project.md"), b"corrupt\n").unwrap();
    let before_refusal = common::tree_manifest(temp.path());
    let error = Store::open(root).unwrap_err();
    assert_eq!(error.code, StoreErrorCode::ArtifactCorrupt);
    assert_eq!(
        error.offset, None,
        "initial Project decoding precedes replay"
    );
    assert_eq!(common::tree_manifest(temp.path()), before_refusal);

    let tampered = tempfile::tempdir().unwrap();
    let tampered_root = StoreRoot::new(tampered.path().to_owned());
    let (tampered_store, mut tampered_lease) =
        Store::initialize(tampered_root.clone(), common::initial_project()).unwrap();
    tampered_store
        .append_event(&mut tampered_lease, common::event('0', "publish_plan"))
        .unwrap();
    drop(tampered_lease);
    let path = tampered.path().join(".keelume/events.jsonl");
    let line = fs::read_to_string(&path).unwrap();
    let mut missing_previous: Value = serde_json::from_str(line.trim_end()).unwrap();
    missing_previous
        .as_object_mut()
        .unwrap()
        .remove("previous_digest");
    let mut missing_line = keelume_model::canonicalize_json_value_v1(&missing_previous).unwrap();
    missing_line.push(b'\n');
    fs::write(&path, missing_line).unwrap();
    assert_eq!(
        Store::open(tampered_root.clone()).unwrap_err().code,
        StoreErrorCode::CorruptLedger
    );

    let mut event: Value = serde_json::from_str(line.trim_end()).unwrap();
    event["draft_digest"] = json!(format!("sha256:{}", "f".repeat(64)));
    let mut preimage = event.clone();
    preimage.as_object_mut().unwrap().remove("event_digest");
    preimage["digest_kind"] = json!("keelume_stored_event_v1");
    let canonical = keelume_model::canonicalize_json_value_v1(&preimage).unwrap();
    event["event_digest"] = json!(digest(&canonical));
    let mut rewritten = keelume_model::canonicalize_json_value_v1(&event).unwrap();
    rewritten.push(b'\n');
    fs::write(path, rewritten).unwrap();
    let error = Store::open(tampered_root).unwrap_err();
    assert_eq!(error.code, StoreErrorCode::CorruptLedger);
    assert_eq!(error.offset, Some(0));
}

#[test]
fn ledger_payload_transport_keeps_original_byte_and_object_rejections() {
    let temp = tempfile::tempdir().unwrap();
    let root = StoreRoot::new(temp.path().to_owned());
    let (store, mut lease) = Store::initialize(root.clone(), common::initial_project()).unwrap();
    store
        .append_event(&mut lease, common::event('0', "publish_plan"))
        .unwrap();
    drop(lease);
    let path = temp.path().join(".keelume/events.jsonl");
    let original = fs::read_to_string(&path).unwrap();
    let value: Value = serde_json::from_str(original.trim_end()).unwrap();
    let needle = format!(
        "\"payload\":{}",
        serde_json::to_string(&value["payload"]).unwrap()
    );
    for (payload, diagnostic) in [
        (
            r#"{"nested":{"key":1,"key":1}}"#,
            "duplicate JSON object key",
        ),
        (r#"{"number":1.5}"#, "unsupported_number"),
        (r#"{"z":1,"a":2}"#, "ledger line is not Canonical JSON V1"),
        ("[]", "event payload must be a top-level JSON object"),
    ] {
        let invalid = original.replacen(&needle, &format!("\"payload\":{payload}"), 1);
        assert_ne!(invalid, original);
        fs::write(&path, invalid).unwrap();
        let before = common::tree_manifest(temp.path());
        let error = Store::open(root.clone()).unwrap_err();
        assert_eq!(error.code, StoreErrorCode::CorruptLedger);
        assert_eq!(error.offset, Some(0));
        assert!(error.detail.contains(diagnostic), "{error}");
        assert_eq!(common::tree_manifest(temp.path()), before);
    }
    fs::write(&path, original).unwrap();
    assert_eq!(
        Store::open(root)
            .unwrap()
            .replay_authority()
            .unwrap()
            .events
            .len(),
        1
    );
}

fn digest(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    format!("sha256:{digest:x}")
}
