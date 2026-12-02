use crate::test_support::planning as support;

use keelume_engine::PlanningState;
use serde_json::json;

#[test]
fn planning_state_preimages_keep_genesis_and_historical_root_vectors() {
    let fixture = support::Fixture::new();
    let state = fixture.state();
    assert_eq!(
        support::digest_bytes(&independent_state_preimage(&state)),
        state.root.0
    );
    let historical: serde_json::Value = serde_json::from_slice(EXPECTED_STATE_PREIMAGE).unwrap();
    assert_eq!(
        keelume_model::canonicalize_json_value_v1(&historical).unwrap(),
        EXPECTED_STATE_PREIMAGE
    );
    assert_eq!(
        support::digest_bytes(EXPECTED_STATE_PREIMAGE).as_str(),
        "sha256:5ccdcae6e2090581613726d4078ccbc05b3ad7eb464a955e86d1dc2c488767f8"
    );
}

const EXPECTED_STATE_PREIMAGE: &[u8] = br#"{"algorithm":"keelume-planning-state-v1","plans":[{"artifact":{"content_digest":"sha256:cd62300ad72d7d20da191ec2917010fa6788fdd5552cd1a8c6968ceaf5a514d4","path":".keelume/plans/P-A/revisions/1.md","raw_digest":"sha256:909de273a95a09e1f770698abf47dfb899503341bb2d6a2bc3f46f4829b98ffc","semantic_digest":"sha256:9f27a5d535c76bf14fd7f1c4b2b8636393ae044307e018c3571defd2190c8d75"},"previous":null,"reference":{"plan_id":"P-A","revision":1},"semantic_digest":"sha256:9f27a5d535c76bf14fd7f1c4b2b8636393ae044307e018c3571defd2190c8d75","state":"draft"},{"artifact":{"content_digest":"sha256:f28d8851904e5e102accd4b46bf7eab6e31ec24e41fc12e917cd1cc0c99f9c65","path":".keelume/plans/P-A/revisions/2.md","raw_digest":"sha256:d19bacc50c9c030894ba92c007558e292eb4c51dab53834d5eebfdc06bb5685c","semantic_digest":"sha256:9f27a5d535c76bf14fd7f1c4b2b8636393ae044307e018c3571defd2190c8d75"},"previous":{"plan_id":"P-A","revision":1},"reference":{"plan_id":"P-A","revision":2},"semantic_digest":"sha256:9f27a5d535c76bf14fd7f1c4b2b8636393ae044307e018c3571defd2190c8d75","state":"draft"},{"artifact":{"content_digest":"sha256:a204676ea3b7f7b4bec34ba44c4d9915f9fa47b330214f67ec5f27876172bc6c","path":".keelume/plans/P-B/revisions/1.md","raw_digest":"sha256:b063b5899b723ea71fb81840b08ea9381036e7d634dc9bcc125769d29340d29c","semantic_digest":"sha256:82465d33380cd8e5556be8d4754453547739c964f4f1f4ddfbb1418e2c82148b"},"previous":null,"reference":{"plan_id":"P-B","revision":1},"semantic_digest":"sha256:82465d33380cd8e5556be8d4754453547739c964f4f1f4ddfbb1418e2c82148b","state":"draft"}],"project_id":"PROJECT","selected_plan":null,"surveys":[{"artifact":{"content_digest":"sha256:dcaf362af580ec97241e0ffea7075c33bfa835a51975af4f09534592d07ab642","path":".keelume/surveys/S-A/revisions/1.md","raw_digest":"sha256:83be05905317cc4f11a6074f233d7f44d1b56588ea4557e432cbdb7717979ac3","semantic_digest":"sha256:28d65c5bd863a6daa5f4846010be469c3c400853bf50e74d4a1a794569f24cff"},"previous":null,"reference":{"revision":1,"survey_id":"S-A"},"semantic_digest":"sha256:28d65c5bd863a6daa5f4846010be469c3c400853bf50e74d4a1a794569f24cff","state":"draft"},{"artifact":{"content_digest":"sha256:ad788e671bc058ef56d4d138876920d0c9b139476af37151a4225ba81e23dfae","path":".keelume/surveys/S-A/revisions/2.md","raw_digest":"sha256:fb7bf86b79d9fae42a61c5718779689cb145d663a22495aeee43371228f2bd13","semantic_digest":"sha256:28d65c5bd863a6daa5f4846010be469c3c400853bf50e74d4a1a794569f24cff"},"previous":{"revision":1,"survey_id":"S-A"},"reference":{"revision":2,"survey_id":"S-A"},"semantic_digest":"sha256:28d65c5bd863a6daa5f4846010be469c3c400853bf50e74d4a1a794569f24cff","state":"draft"},{"artifact":{"content_digest":"sha256:fcb5cedad53c3b26bfc03cfd8c9251aa9069a8c29d8cb53f872a89cc8c0eaa91","path":".keelume/surveys/S-B/revisions/1.md","raw_digest":"sha256:7c7d0d7eb4b49c55c0bd4080240087852c1f5efdade5aa3fb1dc5ceda9230a4c","semantic_digest":"sha256:95578234c3d17a33a7a4f023662acf2bbca1d33ffd96a584f569d26eea6b5525"},"previous":null,"reference":{"revision":1,"survey_id":"S-B"},"semantic_digest":"sha256:95578234c3d17a33a7a4f023662acf2bbca1d33ffd96a584f569d26eea6b5525","state":"draft"}]}"#;

fn independent_state_preimage(state: &PlanningState) -> Vec<u8> {
    let plans = state
        .plans
        .values()
        .flatten()
        .map(|record| {
            json!({
                "artifact": record.artifact,
                "previous": record.previous,
                "reference": record.reference,
                "semantic_digest": record.semantic_digest,
                "state": record.state,
            })
        })
        .collect::<Vec<_>>();
    let surveys = state
        .surveys
        .values()
        .flatten()
        .map(|record| {
            json!({
                "artifact": record.artifact,
                "previous": record.previous,
                "reference": record.reference,
                "semantic_digest": record.semantic_digest,
                "state": record.state,
            })
        })
        .collect::<Vec<_>>();
    keelume_model::canonicalize_json_value_v1(&json!({
        "algorithm": "keelume-planning-state-v1",
        "plans": plans,
        "project_id": state.project_id,
        "selected_plan": state.selected_plan,
        "surveys": surveys,
    }))
    .unwrap()
}
