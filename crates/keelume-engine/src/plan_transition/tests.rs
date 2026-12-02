use keelume_model::{
    ActorId, ActorRef, AttemptId, PlanId, PlanRef, ProjectId, Revision, Sha256Digest,
    WorkPackageId, WorkPackageSpecRef,
};
use sha2::{Digest, Sha256};

use crate::{ChangeImpact, ClaimKey, ImpactStats};

use super::*;

#[test]
fn plan_transition_vector_contract() {
    let plan_a = plan("P-A", 1);
    let plan_b = plan("P-B", 1);
    let work_package_1 = work_package("T-1");
    let work_package_2 = work_package("T-2");
    let work_package_3 = work_package("T-3");

    let mut occurrence_a = SelectionOccurrenceV1 {
        sequence: 10,
        previous_selection: None,
        selected_plan: plan_a.clone(),
        event_digest: digest('1'),
        occurrence_root: zero(),
    };
    occurrence_a.occurrence_root = roots::occurrence_root(&occurrence_a).unwrap();
    assert_eq!(
        occurrence_a.occurrence_root,
        expected("e36084a479fb7bb4eb0aed425a4bf1f92c2b6006266fcd5d2a755eed42aed580")
    );

    let mut occurrence_b = SelectionOccurrenceV1 {
        sequence: 20,
        previous_selection: Some(plan_a.clone()),
        selected_plan: plan_b.clone(),
        event_digest: digest('2'),
        occurrence_root: zero(),
    };
    occurrence_b.occurrence_root = roots::occurrence_root(&occurrence_b).unwrap();
    assert_eq!(
        occurrence_b.occurrence_root,
        expected("6f7a2c9125c9f5c22413779a3d3b539f2e1cdb6c9b75d7fab9b86ffa702eda81")
    );

    let mut history = SelectionHistoryV1 {
        schema_version: 1,
        project_id: project("CPBN"),
        occurrences: vec![occurrence_a.clone(), occurrence_b.clone()],
        latest_sequence: Some(20),
        current_target: Some(plan_b.clone()),
        history_root: zero(),
    };
    history.history_root = roots::history_root(&history).unwrap();
    assert_eq!(
        history.history_root,
        expected("66f7ab709911635bab16e9047dbbf6e84efe0306af305b3642fd565aebe9e11c")
    );

    let impact = ChangeImpact {
        direct_changed: vec![ClaimKey::PlanGoal],
        affected: vec![
            ClaimKey::PlanGoal,
            ClaimKey::WorkPackageSpecRoot {
                work_package_id: work_package_2.clone(),
            },
        ],
        selection_changed: true,
        history_changed: false,
        old_active_root: digest('a'),
        new_active_root: digest('b'),
        stats: ImpactStats::default(),
    };
    let impact_root = roots::impact_root(&impact).unwrap();
    assert_eq!(
        impact_root,
        expected("a19838051ff296ab833bbc5650e3429e742d872aaa13078727afdfaffb9332ab")
    );

    let mut direct = EffectiveWorkPackageSpecProofV1 {
        mode: EffectiveProofModeV1::Direct,
        work_package_id: work_package_2.clone(),
        target_plan_ref: plan_b.clone(),
        source_plan_ref: plan_b.clone(),
        source_selection_sequence: 20,
        source_event_sequence: 21,
        carried_selection_sequences: vec![],
        provenance_plan_refs: vec![plan_b.clone()],
        work_package_spec_ref: work_package_spec("T-2", 2),
        work_package_spec_semantic_digest: digest('3'),
        approved_record_root: digest('4'),
        approval_authorization_root: digest('5'),
        readiness_root: digest('6'),
        effective_work_package_spec_root: zero(),
    };
    direct.effective_work_package_spec_root = roots::work_package_spec_root(&direct).unwrap();
    assert_eq!(
        direct.effective_work_package_spec_root,
        expected("e12025dafbbcb3392e43f7604a1b32109b6377d1945b21529539aa799b6c88ac")
    );

    let mut carried = EffectiveWorkPackageSpecProofV1 {
        mode: EffectiveProofModeV1::Carried,
        work_package_id: work_package_1.clone(),
        target_plan_ref: plan_b.clone(),
        source_plan_ref: plan_a.clone(),
        source_selection_sequence: 10,
        source_event_sequence: 9,
        carried_selection_sequences: vec![20],
        provenance_plan_refs: vec![plan_a.clone(), plan_b.clone()],
        work_package_spec_ref: work_package_spec("T-1", 1),
        work_package_spec_semantic_digest: digest('3'),
        approved_record_root: digest('4'),
        approval_authorization_root: digest('5'),
        readiness_root: digest('6'),
        effective_work_package_spec_root: zero(),
    };
    carried.effective_work_package_spec_root = roots::work_package_spec_root(&carried).unwrap();
    assert_eq!(
        carried.effective_work_package_spec_root,
        expected("25bd4bd53db17b619105a54af8ba16e254d2de92d9f62acf5beacb3d78bbbc35")
    );

    let mut accepted = EffectiveAcceptedCapabilityV1 {
        mode: EffectiveProofModeV1::Carried,
        target_plan_ref: plan_b.clone(),
        source_plan_ref: plan_a.clone(),
        source_event_sequence: 12,
        carried_selection_sequences: vec![20],
        attempt_id: attempt("A-1"),
        work_package_spec_ref: work_package_spec("T-1", 1),
        attempt_readiness_root: digest('9'),
        accepted_record_root: digest('8'),
        effective_work_package_spec_root: carried.effective_work_package_spec_root.clone(),
        effective_accepted_root: zero(),
    };
    accepted.effective_accepted_root = roots::accepted_root(&accepted).unwrap();
    assert_eq!(
        accepted.effective_accepted_root,
        expected("18e482c1e5b4676cb5080e7ded0d5f2700e735d2039217e2ec4909e40e1fcec9")
    );

    // Preserve the timeline family's v1 carried+accepted row oracle here:
    // current App evaluation now adds qualification and explicitly uses v2.
    // This is a synthetic pure-format witness, not original-binary history.
    let mut historical_row = EffectiveWorkPackageRowV1 {
        work_package_id: work_package_1.clone(),
        work_package_spec: Some(carried.clone()),
        accepted: Some(accepted.clone()),
        responsibility_qualification: None,
        active_work_package_blocker_roots: vec![],
        active_plan_blocker_roots: vec![],
        dependency_work_package_ids: vec![],
        dependency_ready: true,
        accepted_usable: true,
        start_eligible: true,
        row_root: zero(),
    };
    let mut historical_wire = serde_json::json!({
        "accepted": accepted,
        "accepted_usable": true,
        "active_plan_blocker_roots": [],
        "active_work_package_blocker_roots": [],
        "algorithm": "keelume-plan-transition-effective-work_package-row-root-v1",
        "dependency_ready": true,
        "dependency_work_package_ids": [],
        "start_eligible": true,
        "work_package_id": work_package_1,
        "work_package_spec": carried,
    });
    let historical_bytes = keelume_model::canonicalize_json_value_v1(&historical_wire).unwrap();
    historical_row.row_root = roots::row_root(&historical_row).unwrap();
    assert_eq!(
        historical_row.row_root.as_str(),
        test_owned_digest(&historical_bytes)
    );
    historical_wire.as_object_mut().unwrap().remove("algorithm");
    historical_wire["row_root"] = serde_json::json!(historical_row.row_root);
    assert_eq!(
        serde_json::to_value(&historical_row).unwrap(),
        historical_wire
    );

    let mut fold = PlanTransitionFoldV1 {
        selection_sequence: 20,
        selection_occurrence_root: occurrence_b.occurrence_root.clone(),
        source_plan_ref: Some(plan_a.clone()),
        target_plan_ref: plan_b.clone(),
        source_active_root: digest('a'),
        source_effective_root: digest('c'),
        target_candidate_active_root: digest('b'),
        change_impact_root: impact_root,
        direct_work_package_ids: vec![work_package_2.clone()],
        carried_work_package_ids: vec![work_package_1.clone()],
        invalidated_work_package_ids: vec![work_package_3],
        fold_root: zero(),
        impact: Some(impact),
    };
    fold.fold_root = roots::fold_root(&fold).unwrap();
    assert_eq!(
        fold.fold_root,
        expected("45cf01716e1b91c27b8985a3abddc133f0988564ec491cd8bd7a491829775d33")
    );

    let head = roots::head_overlay_root(&plan_b, 30, &[digest('a')], &[digest('b')]).unwrap();
    assert_eq!(
        head,
        expected("6a6644dc22da87f81243e7f3dde931345e11a2fa08e3d738123c4b22eb2f8f41")
    );

    let mut blocked = EffectiveWorkPackageRowV1 {
        work_package_id: work_package_2.clone(),
        work_package_spec: None,
        accepted: None,
        responsibility_qualification: None,
        active_work_package_blocker_roots: vec![],
        active_plan_blocker_roots: vec![digest('a')],
        dependency_work_package_ids: vec![work_package("T-0")],
        dependency_ready: false,
        accepted_usable: false,
        start_eligible: false,
        row_root: zero(),
    };
    blocked.row_root = roots::row_root(&blocked).unwrap();
    assert_eq!(
        blocked.row_root,
        expected("b39442bfc36277792791ae4b5f621b54e1f2fe54493289e37a50689821f65219")
    );

    let mut eligible = EffectiveWorkPackageRowV1 {
        work_package_id: work_package_2,
        work_package_spec: Some(direct),
        accepted: None,
        responsibility_qualification: None,
        active_work_package_blocker_roots: vec![],
        active_plan_blocker_roots: vec![],
        dependency_work_package_ids: vec![],
        dependency_ready: true,
        accepted_usable: false,
        start_eligible: true,
        row_root: zero(),
    };
    eligible.row_root = roots::row_root(&eligible).unwrap();
    assert_eq!(
        eligible.row_root,
        expected("a550d06a6b3b058b3f0e544d0b7cd168d79d3c30ff581d6a67c0e1158e698fec")
    );
    assert!(
        serde_json::to_value(&eligible)
            .unwrap()
            .get("responsibility_qualification")
            .is_none()
    );
    let mut qualified = eligible.clone();
    qualified.responsibility_qualification = Some(
        crate::work_package_spec::WorkPackageSpecResponsibilityQualificationV1::Known {
            required_root: digest('1'),
            missing_definition_ids: vec![],
            changed_definition_ids: vec![],
        },
    );
    let qualified_root = roots::row_root(&qualified).unwrap();
    assert_ne!(qualified_root, eligible.row_root);
    if let Some(crate::work_package_spec::WorkPackageSpecResponsibilityQualificationV1::Known {
        required_root,
        changed_definition_ids,
        ..
    }) = &mut qualified.responsibility_qualification
    {
        *required_root = digest('2');
        changed_definition_ids.push(digest('3'));
    }
    assert_ne!(qualified_root, roots::row_root(&qualified).unwrap());

    let mut projection = PlanTransitionProjectionV1 {
        schema_version: 1,
        project_id: project("CPBN"),
        target_plan_ref: plan_b.clone(),
        target_active_root: digest('b'),
        selection_history: history,
        snapshot_last_sequence: 30,
        snapshot_last_event_digest: Some(digest('a')),
        latest_selection_sequence: 20,
        latest_selection_event_digest: digest('2'),
        folds: vec![fold],
        head_overlay_root: head,
        work_package_spec_state_root: digest('7'),
        attempt_state_root: digest('9'),
        finding_state_root: digest('f'),
        active_plan_blocker_roots: vec![],
        rows: vec![eligible.clone()],
        projection_root: zero(),
        stats: PlanTransitionStatsV1::default(),
    };
    projection.projection_root = roots::projection_root(&projection).unwrap();
    assert_eq!(
        projection.projection_root,
        expected("ebc5314458a6b4ca8c023a6fe703e47c412bb9ba90defd630e9caad77226d16c")
    );

    let start = roots::start_authority_root(
        &actor("S-1"),
        &attempt("A-2"),
        &projection.projection_root,
        None,
        &eligible.row_root,
        &plan_b,
        &digest('e'),
    )
    .unwrap();
    assert_eq!(
        start,
        expected("113f4e59acae472f09e542bbf4c98cf99a70f15a27a4231c055b3560d898635b")
    );

    for (preimage, root) in SYNTHETIC_VECTORS {
        let parsed: serde_json::Value = serde_json::from_slice(preimage).unwrap();
        let canonical = keelume_model::canonicalize_json_value_v1(&parsed).unwrap();
        assert_eq!(&canonical, preimage, "vector must already be canonical");
        assert_eq!(test_owned_digest(&canonical), *root);
    }

    let error = PlanTransitionErrorV1::new(
        PlanTransitionErrorCodeV1::SelectionChainMismatch,
        Some(PlanTransitionObjectKeyV1::Selection { sequence: Some(20) }),
    );
    assert_eq!(error.to_canonical_json_v1().unwrap(), ERROR_WIRE);
    let codes = [
        PlanTransitionErrorCodeV1::CanonicalizationFailure,
        PlanTransitionErrorCodeV1::UpstreamAuthority,
        PlanTransitionErrorCodeV1::InvalidSelectionEvent,
        PlanTransitionErrorCodeV1::SelectionChainMismatch,
        PlanTransitionErrorCodeV1::NoCurrentSelection,
        PlanTransitionErrorCodeV1::SelectionProjectMismatch,
        PlanTransitionErrorCodeV1::SelectionTargetNotApproved,
        PlanTransitionErrorCodeV1::TargetCandidateInvalid,
        PlanTransitionErrorCodeV1::WorkPackageSpecTimelineMismatch,
        PlanTransitionErrorCodeV1::AttemptTimelineMismatch,
        PlanTransitionErrorCodeV1::FindingStateMismatch,
        PlanTransitionErrorCodeV1::EffectiveProofMismatch,
        PlanTransitionErrorCodeV1::EffectiveWorkPackageNotReady,
        PlanTransitionErrorCodeV1::EffectiveProjectionStale,
        PlanTransitionErrorCodeV1::ActorMismatch,
        PlanTransitionErrorCodeV1::CommandNotAllowed,
        PlanTransitionErrorCodeV1::StatsOverflow,
    ];
    assert_eq!(codes.len(), 17);
    for code in codes {
        assert_eq!(serde_json::to_value(code).unwrap(), code.as_str());
        assert_eq!(
            PlanTransitionErrorV1::new(code, None).detail(),
            code.as_str()
        );
    }
}

const SYNTHETIC_VECTORS: &[(&[u8], &str)] = &[
    (br#"{"algorithm":"keelume-plan-transition-selection-occurrence-root-v1","event_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","previous_selection":null,"selected_plan":{"plan_id":"P-A","revision":1},"sequence":10}"#, "sha256:e36084a479fb7bb4eb0aed425a4bf1f92c2b6006266fcd5d2a755eed42aed580"),
    (br#"{"algorithm":"keelume-plan-transition-selection-occurrence-root-v1","event_digest":"sha256:2222222222222222222222222222222222222222222222222222222222222222","previous_selection":{"plan_id":"P-A","revision":1},"selected_plan":{"plan_id":"P-B","revision":1},"sequence":20}"#, "sha256:6f7a2c9125c9f5c22413779a3d3b539f2e1cdb6c9b75d7fab9b86ffa702eda81"),
    (br#"{"algorithm":"keelume-plan-transition-selection-history-root-v1","current_target":{"plan_id":"P-B","revision":1},"latest_sequence":20,"occurrences":[{"event_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","occurrence_root":"sha256:e36084a479fb7bb4eb0aed425a4bf1f92c2b6006266fcd5d2a755eed42aed580","previous_selection":null,"selected_plan":{"plan_id":"P-A","revision":1},"sequence":10},{"event_digest":"sha256:2222222222222222222222222222222222222222222222222222222222222222","occurrence_root":"sha256:6f7a2c9125c9f5c22413779a3d3b539f2e1cdb6c9b75d7fab9b86ffa702eda81","previous_selection":{"plan_id":"P-A","revision":1},"selected_plan":{"plan_id":"P-B","revision":1},"sequence":20}],"project_id":"CPBN"}"#, "sha256:66f7ab709911635bab16e9047dbbf6e84efe0306af305b3642fd565aebe9e11c"),
    (br#"{"affected":[{"kind":"plan_goal"},{"kind":"work_package_spec_root","work_package_id":"T-2"}],"algorithm":"keelume-plan-transition-change-impact-root-v1","direct_changed":[{"kind":"plan_goal"}],"new_active_root":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","old_active_root":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#, "sha256:a19838051ff296ab833bbc5650e3429e742d872aaa13078727afdfaffb9332ab"),
    (br#"{"algorithm":"keelume-plan-transition-effective-work_package-spec-root-v1","approval_authorization_root":"sha256:5555555555555555555555555555555555555555555555555555555555555555","approved_record_root":"sha256:4444444444444444444444444444444444444444444444444444444444444444","carried_selection_sequences":[],"mode":"direct","provenance_plan_refs":[{"plan_id":"P-B","revision":1}],"readiness_root":"sha256:6666666666666666666666666666666666666666666666666666666666666666","source_event_sequence":21,"source_plan_ref":{"plan_id":"P-B","revision":1},"source_selection_sequence":20,"target_plan_ref":{"plan_id":"P-B","revision":1},"work_package_id":"T-2","work_package_spec_ref":{"revision":2,"work_package_id":"T-2"},"work_package_spec_semantic_digest":"sha256:3333333333333333333333333333333333333333333333333333333333333333"}"#, "sha256:e12025dafbbcb3392e43f7604a1b32109b6377d1945b21529539aa799b6c88ac"),
    (br#"{"algorithm":"keelume-plan-transition-effective-work_package-spec-root-v1","approval_authorization_root":"sha256:5555555555555555555555555555555555555555555555555555555555555555","approved_record_root":"sha256:4444444444444444444444444444444444444444444444444444444444444444","carried_selection_sequences":[20],"mode":"carried","provenance_plan_refs":[{"plan_id":"P-A","revision":1},{"plan_id":"P-B","revision":1}],"readiness_root":"sha256:6666666666666666666666666666666666666666666666666666666666666666","source_event_sequence":9,"source_plan_ref":{"plan_id":"P-A","revision":1},"source_selection_sequence":10,"target_plan_ref":{"plan_id":"P-B","revision":1},"work_package_id":"T-1","work_package_spec_ref":{"revision":1,"work_package_id":"T-1"},"work_package_spec_semantic_digest":"sha256:3333333333333333333333333333333333333333333333333333333333333333"}"#, "sha256:25bd4bd53db17b619105a54af8ba16e254d2de92d9f62acf5beacb3d78bbbc35"),
    (br#"{"accepted_record_root":"sha256:8888888888888888888888888888888888888888888888888888888888888888","algorithm":"keelume-plan-transition-effective-accepted-root-v1","attempt_id":"A-1","attempt_readiness_root":"sha256:9999999999999999999999999999999999999999999999999999999999999999","carried_selection_sequences":[20],"effective_work_package_spec_root":"sha256:25bd4bd53db17b619105a54af8ba16e254d2de92d9f62acf5beacb3d78bbbc35","mode":"carried","source_event_sequence":12,"source_plan_ref":{"plan_id":"P-A","revision":1},"target_plan_ref":{"plan_id":"P-B","revision":1},"work_package_spec_ref":{"revision":1,"work_package_id":"T-1"}}"#, "sha256:18e482c1e5b4676cb5080e7ded0d5f2700e735d2039217e2ec4909e40e1fcec9"),
    (br#"{"algorithm":"keelume-plan-transition-fold-root-v1","carried_work_package_ids":["T-1"],"change_impact_root":"sha256:a19838051ff296ab833bbc5650e3429e742d872aaa13078727afdfaffb9332ab","direct_work_package_ids":["T-2"],"invalidated_work_package_ids":["T-3"],"selection_occurrence_root":"sha256:6f7a2c9125c9f5c22413779a3d3b539f2e1cdb6c9b75d7fab9b86ffa702eda81","selection_sequence":20,"source_active_root":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","source_effective_root":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","source_plan_ref":{"plan_id":"P-A","revision":1},"target_candidate_active_root":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","target_plan_ref":{"plan_id":"P-B","revision":1}}"#, "sha256:45cf01716e1b91c27b8985a3abddc133f0988564ec491cd8bd7a491829775d33"),
    (br#"{"accepted_roots":["sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"],"algorithm":"keelume-plan-transition-head-overlay-root-v1","approval_roots":["sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],"at_sequence":30,"target_plan_ref":{"plan_id":"P-B","revision":1}}"#, "sha256:6a6644dc22da87f81243e7f3dde931345e11a2fa08e3d738123c4b22eb2f8f41"),
    (br#"{"accepted":null,"accepted_usable":false,"active_plan_blocker_roots":["sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],"active_work_package_blocker_roots":[],"algorithm":"keelume-plan-transition-effective-work_package-row-root-v1","dependency_ready":false,"dependency_work_package_ids":["T-0"],"start_eligible":false,"work_package_id":"T-2","work_package_spec":null}"#, "sha256:b39442bfc36277792791ae4b5f621b54e1f2fe54493289e37a50689821f65219"),
    (br#"{"accepted":null,"accepted_usable":false,"active_plan_blocker_roots":[],"active_work_package_blocker_roots":[],"algorithm":"keelume-plan-transition-effective-work_package-row-root-v1","dependency_ready":true,"dependency_work_package_ids":[],"start_eligible":true,"work_package_id":"T-2","work_package_spec":{"approval_authorization_root":"sha256:5555555555555555555555555555555555555555555555555555555555555555","approved_record_root":"sha256:4444444444444444444444444444444444444444444444444444444444444444","carried_selection_sequences":[],"effective_work_package_spec_root":"sha256:e12025dafbbcb3392e43f7604a1b32109b6377d1945b21529539aa799b6c88ac","mode":"direct","provenance_plan_refs":[{"plan_id":"P-B","revision":1}],"readiness_root":"sha256:6666666666666666666666666666666666666666666666666666666666666666","source_event_sequence":21,"source_plan_ref":{"plan_id":"P-B","revision":1},"source_selection_sequence":20,"target_plan_ref":{"plan_id":"P-B","revision":1},"work_package_id":"T-2","work_package_spec_ref":{"revision":2,"work_package_id":"T-2"},"work_package_spec_semantic_digest":"sha256:3333333333333333333333333333333333333333333333333333333333333333"}}"#, "sha256:a550d06a6b3b058b3f0e544d0b7cd168d79d3c30ff581d6a67c0e1158e698fec"),
    (br#"{"active_plan_blocker_roots":[],"algorithm":"keelume-plan-transition-projection-root-v1","attempt_state_root":"sha256:9999999999999999999999999999999999999999999999999999999999999999","finding_state_root":"sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","folds":[{"fold_root":"sha256:45cf01716e1b91c27b8985a3abddc133f0988564ec491cd8bd7a491829775d33","selection_sequence":20}],"head_overlay_root":"sha256:6a6644dc22da87f81243e7f3dde931345e11a2fa08e3d738123c4b22eb2f8f41","latest_selection_event_digest":"sha256:2222222222222222222222222222222222222222222222222222222222222222","latest_selection_sequence":20,"project_id":"CPBN","rows":[{"row_root":"sha256:a550d06a6b3b058b3f0e544d0b7cd168d79d3c30ff581d6a67c0e1158e698fec","work_package_id":"T-2"}],"selection_history_root":"sha256:66f7ab709911635bab16e9047dbbf6e84efe0306af305b3642fd565aebe9e11c","snapshot_last_event_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","snapshot_last_sequence":30,"target_active_root":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","target_plan_ref":{"plan_id":"P-B","revision":1},"work_package_spec_state_root":"sha256:7777777777777777777777777777777777777777777777777777777777777777"}"#, "sha256:ebc5314458a6b4ca8c023a6fe703e47c412bb9ba90defd630e9caad77226d16c"),
    (br#"{"actor":{"agent_id":null,"session_id":"S-1"},"algorithm":"keelume-plan-transition-start-authority-root-v1","attempt_id":"A-2","effective_projection_root":"sha256:ebc5314458a6b4ca8c023a6fe703e47c412bb9ba90defd630e9caad77226d16c","finding_pending_authorization_root":null,"row_root":"sha256:a550d06a6b3b058b3f0e544d0b7cd168d79d3c30ff581d6a67c0e1158e698fec","target_plan_ref":{"plan_id":"P-B","revision":1},"workspace_binding_digest":"sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"}"#, "sha256:113f4e59acae472f09e542bbf4c98cf99a70f15a27a4231c055b3560d898635b"),
];

const ERROR_WIRE: &[u8] = br#"{"code":"selection_chain_mismatch","detail":"selection_chain_mismatch","object":{"kind":"selection","sequence":20},"schema_version":1}"#;

fn plan(id: &str, revision: u64) -> PlanRef {
    PlanRef {
        plan_id: PlanId::new(id).unwrap(),
        revision: Revision::new(revision).unwrap(),
    }
}
fn work_package_spec(id: &str, revision: u64) -> WorkPackageSpecRef {
    WorkPackageSpecRef {
        work_package_id: work_package(id),
        revision: Revision::new(revision).unwrap(),
    }
}
fn work_package(id: &str) -> WorkPackageId {
    WorkPackageId::new(id).unwrap()
}
fn attempt(id: &str) -> AttemptId {
    AttemptId::new(id).unwrap()
}
fn project(id: &str) -> ProjectId {
    ProjectId::new(id).unwrap()
}
fn actor(session: &str) -> ActorRef {
    ActorRef {
        session_id: ActorId::new(session).unwrap(),
        agent_id: None,
    }
}
fn zero() -> Sha256Digest {
    Sha256Digest::zero()
}
fn digest(value: char) -> Sha256Digest {
    Sha256Digest::new(format!("sha256:{}", value.to_string().repeat(64))).unwrap()
}
fn expected(hex: &str) -> Sha256Digest {
    Sha256Digest::new(format!("sha256:{hex}")).unwrap()
}
fn test_owned_digest(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}
