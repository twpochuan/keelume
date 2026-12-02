use keelume_model::canonical::CanonicalPayload;
use keelume_model::event::StoredEvent;
use keelume_model::{ProjectId, Sha256Digest, canonicalize_json_value_v1};

use super::{ReleaseErrorCodeV1, ReleaseErrorV1, ReleaseReconcileRequestV1, ReleaseRecordV1};

pub(crate) const ACTION: &str = "keelume.release.reconciled.v1";

pub(crate) struct DecodedReleaseEvent {
    pub record: ReleaseRecordV1,
    pub previous_state_root: Sha256Digest,
    pub resulting_state_root: Sha256Digest,
}

pub(crate) fn encode_payload(
    record: &ReleaseRecordV1,
    previous_state_root: &Sha256Digest,
    resulting_state_root: &Sha256Digest,
) -> Result<CanonicalPayload, ReleaseErrorV1> {
    let value = serde_json::json!({
        "schema_version": record.schema_version,
        "record": record,
        "previous_state_root": previous_state_root,
        "resulting_state_root": resulting_state_root,
    });
    let bytes =
        canonicalize_json_value_v1(&value).map_err(|_| ReleaseErrorV1::canonicalization())?;
    CanonicalPayload::new(bytes).map_err(|_| invalid())
}

pub(crate) fn decode_event(_event: &StoredEvent) -> Result<DecodedReleaseEvent, ReleaseErrorV1> {
    // Retired event binding is not a DeclaredRef conversion or an Exact path.
    Err(ReleaseErrorV1 {
        schema_version: 1,
        code: ReleaseErrorCodeV1::InvalidEvent,
        detail: "not_yet_migrated: release event binding belongs to NG-004".to_owned(),
        object: None,
    })
}

pub(crate) fn inferred_request(
    project_id: ProjectId,
    previous_state_root: Sha256Digest,
    record: &ReleaseRecordV1,
) -> ReleaseReconcileRequestV1 {
    ReleaseReconcileRequestV1 {
        schema_version: record.schema_version,
        command_intent_digest: record.command_intent_digest.clone(),
        project_id,
        expected_release_state_root: previous_state_root,
        release_basis_root: record.snapshot.release_basis_root.clone(),
        review: record.review.clone(),
        human_approval: record.human_approval.clone(),
    }
}

fn invalid() -> ReleaseErrorV1 {
    ReleaseErrorV1::store(ReleaseErrorCodeV1::InvalidEvent)
}

#[cfg(test)]
mod retired_binding_contract {
    use super::*;
    use crate::release::ReleaseReviewConfirmationV1;
    use serde::Deserialize;

    // Schema 1 negative control for an empty matrix; reject extra fields or rows.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RawPayload {
        schema_version: u64,
        record: RawRecord,
        previous_state_root: String,
        resulting_state_root: String,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RawRecord {
        schema_version: u64,
        snapshot: RawSnapshot,
        request_digest: String,
        review: ReleaseReviewConfirmationV1,
        review_confirmation_root: String,
        human_approval: RawHuman,
        human_approval_root: String,
        record_root: String,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RawSnapshot {
        schema_version: u64,
        project_id: String,
        target_plan_ref: RawPlanRef,
        authority_last_sequence: u64,
        #[serde(deserialize_with = "required_option")]
        authority_last_event_digest: Option<String>,
        target_active_root: String,
        effective_projection_root: String,
        evidence_state_root: String,
        attempt_state_root: String,
        capability_rows: [(); 0],
        requirement_rows: [(); 0],
        release_basis_root: String,
        ready_for_reconciliation: bool,
        snapshot_root: String,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RawPlanRef {
        plan_id: String,
        revision: u64,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RawActor {
        session_id: String,
        #[serde(deserialize_with = "required_option")]
        agent_id: Option<String>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RawHuman {
        schema_version: u64,
        actor: RawActor,
        observed_snapshot_root: String,
        release_basis_root: String,
        review_confirmation_root: String,
        statement: String,
    }

    fn required_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
    where
        D: serde::Deserializer<'de>,
        T: Deserialize<'de>,
    {
        Option::<T>::deserialize(deserializer)
    }

    #[test]
    fn retired_release_binding_refuses_decoder_and_replay_not_empty_success() {
        use serde_json::json;
        let (project, genesis) = crate::project_bootstrap::test_observation::genesis("P");
        let original = [genesis.clone()];
        let empty = super::super::ReleaseReplayV1::replay(&project.id, &original).unwrap();
        assert!(empty.state().records.is_empty());
        assert!(empty.state().record_roots.is_empty());
        let digest = genesis.draft_digest.clone();
        let actor = json!({"session_id":"retired-release-policy","agent_id":null});
        let value = json!({
            "schema_version":1,"previous_state_root":empty.state().state_root,"resulting_state_root":digest,
            "record":{"schema_version":1,"request_digest":digest,"review_confirmation_root":digest,"human_approval_root":digest,"record_root":digest,
                "snapshot":{"schema_version":1,"project_id":project.id,"target_plan_ref":{"plan_id":"P","revision":1},
                    "authority_last_sequence":1,"authority_last_event_digest":genesis.event_digest,
                    "target_active_root":digest,"effective_projection_root":digest,"evidence_state_root":digest,"attempt_state_root":digest,
                    "capability_rows":[],"requirement_rows":[],"release_basis_root":digest,"ready_for_reconciliation":false,"snapshot_root":digest},
                "review":{"schema_version":1,"actor":actor,"observed_snapshot_root":digest,"release_basis_root":digest,"statement":"Raw old wire negative control"},
                "human_approval":{"schema_version":1,"actor":actor,"observed_snapshot_root":digest,"release_basis_root":digest,"review_confirmation_root":digest,"statement":"Raw value, not human authority"}}
        });
        // Complete retired shape only. No ReleaseSnapshotContext or completed
        // reconciliation is fabricated; placeholder roots are not validated facts.
        let _: RawPayload = serde_json::from_value(value.clone()).unwrap();
        let event = StoredEvent {
            sequence: 2,
            previous_digest: Some(genesis.event_digest.clone()),
            operation_id: Sha256Digest::new(format!("sha256:{:064x}", 700)).unwrap(),
            actor: keelume_model::DeclaredRef::new("engine-retired-release").unwrap(),
            action: keelume_model::ValidatedText::new(ACTION).unwrap(),
            subjects: vec![],
            artifacts: vec![],
            payload: CanonicalPayload::new(canonicalize_json_value_v1(&value).unwrap()).unwrap(),
            ..genesis.clone()
        };
        let reject = |error: ReleaseErrorV1| {
            assert_eq!(error.code, ReleaseErrorCodeV1::InvalidEvent);
            assert!(error.detail.starts_with("not_yet_migrated:"));
        };
        reject(
            decode_event(&event)
                .err()
                .expect("decoder must refuse retired binding"),
        );
        reject(
            super::super::ReleaseReplayV1::replay(&project.id, &[genesis, event])
                .err()
                .expect("present owner event cannot become empty state or an Exact receipt"),
        );
    }
}
